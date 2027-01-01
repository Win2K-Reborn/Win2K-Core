#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef struct {
    DWORD pid;
    HANDLE hProc;
} ProcEntry;

typedef struct {
    DWORD pid;
    DWORD base;
    DWORD size;
    char name[96];
} ModInfo;

static ProcEntry g_procs[64];
static int g_proc_count = 0;
static ModInfo g_mods[1024];
static int g_mod_count = 0;
static HANDLE g_log = INVALID_HANDLE_VALUE;
static HANDLE g_stdout = INVALID_HANDLE_VALUE;

#pragma function(memset)
void * __cdecl memset(void *p, int v, size_t n) {
    volatile BYTE *b = (volatile BYTE *)p;
    while (n--) *b++ = (BYTE)v;
    return p;
}

static void log_raw(const char *s) {
    DWORD len = (DWORD)lstrlenA(s);
    DWORD w = 0;
    if (g_stdout != INVALID_HANDLE_VALUE) WriteFile(g_stdout, s, len, &w, NULL);
    if (g_log != INVALID_HANDLE_VALUE) WriteFile(g_log, s, len, &w, NULL);
}

static void log_fmt(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    wvsprintfA(buf, fmt, ap);
    va_end(ap);
    log_raw(buf);
}

static HANDLE find_proc(DWORD pid) {
    for (int i = 0; i < g_proc_count; i++) {
        if (g_procs[i].pid == pid) return g_procs[i].hProc;
    }
    return NULL;
}

static void add_proc(DWORD pid, HANDLE hProc) {
    for (int i = 0; i < g_proc_count; i++) {
        if (g_procs[i].pid == pid) { g_procs[i].hProc = hProc; return; }
    }
    if (g_proc_count < 64) {
        g_procs[g_proc_count].pid = pid;
        g_procs[g_proc_count].hProc = hProc;
        g_proc_count++;
    }
}

static void get_module_name_from_pe(HANDLE hProc, DWORD base, char *out, DWORD out_sz, DWORD *out_size) {
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS32 nt;
    SIZE_T rd = 0;
    out[0] = 0;
    *out_size = 0x10000;
    if (!ReadProcessMemory(hProc, (LPCVOID)base, &dos, sizeof(dos), &rd) || dos.e_magic != IMAGE_DOS_SIGNATURE) return;
    if (!ReadProcessMemory(hProc, (LPCVOID)(base + dos.e_lfanew), &nt, sizeof(nt), &rd) || nt.Signature != IMAGE_NT_SIGNATURE) return;
    *out_size = nt.OptionalHeader.SizeOfImage;
    DWORD exp_rva = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (exp_rva) {
        IMAGE_EXPORT_DIRECTORY exp;
        if (ReadProcessMemory(hProc, (LPCVOID)(base + exp_rva), &exp, sizeof(exp), &rd) && exp.Name) {
            if (ReadProcessMemory(hProc, (LPCVOID)(base + exp.Name), out, out_sz - 1, &rd)) out[out_sz - 1] = 0;
        }
    }
}

static void record_module(DWORD pid, HANDLE hProc, DWORD base, LPVOID lpImageName, WORD fUnicode, const char *fallback) {
    char name[128];
    DWORD img_size = 0;
    name[0] = 0;
    get_module_name_from_pe(hProc, base, name, sizeof(name), &img_size);
    if (name[0] == 0 && lpImageName) {
        LPVOID ptr = NULL;
        SIZE_T rd = 0;
        if (ReadProcessMemory(hProc, lpImageName, &ptr, sizeof(ptr), &rd) && ptr) {
            if (fUnicode) {
                WCHAR wbuf[260];
                if (ReadProcessMemory(hProc, ptr, wbuf, sizeof(wbuf) - 2, &rd)) {
                    wbuf[259] = 0;
                    WideCharToMultiByte(CP_ACP, 0, wbuf, -1, name, sizeof(name), NULL, NULL);
                }
            } else {
                if (ReadProcessMemory(hProc, ptr, name, sizeof(name) - 1, &rd)) name[sizeof(name) - 1] = 0;
            }
        }
    }
    if (name[0] == 0 && fallback) lstrcpynA(name, fallback, sizeof(name));
    if (name[0] == 0) wsprintfA(name, "mod_%08X", base);
    const char *p = name, *last = name;
    while (*p) { if (*p == '\\' || *p == '/') last = p + 1; p++; }

    if (g_mod_count < 1024) {
        g_mods[g_mod_count].pid = pid;
        g_mods[g_mod_count].base = base;
        g_mods[g_mod_count].size = img_size;
        lstrcpynA(g_mods[g_mod_count].name, last, sizeof(g_mods[g_mod_count].name));
        g_mod_count++;
    }
    log_fmt("[PID %u LOAD] %08X %s\r\n", pid, base, last);
}

static const ModInfo* find_mod(DWORD pid, DWORD addr) {
    for (int i = g_mod_count - 1; i >= 0; i--) {
        if (g_mods[i].pid == pid && addr >= g_mods[i].base && addr < g_mods[i].base + g_mods[i].size)
            return &g_mods[i];
    }
    return NULL;
}

static void dump_exception(DWORD pid, HANDLE hProc, DWORD tid, const EXCEPTION_DEBUG_INFO *ex) {
    DWORD code = ex->ExceptionRecord.ExceptionCode;
    DWORD addr = (DWORD)ex->ExceptionRecord.ExceptionAddress;
    const ModInfo *m = find_mod(pid, addr);

    log_fmt("\r\n======== EXCEPTION [PID %u TID %u] ========\r\n", pid, tid);
    log_fmt("Code: 0x%08X | FirstChance: %d\r\n", code, ex->dwFirstChance);
    if (m) log_fmt("Addr: 0x%08X (%s + 0x%X)\r\n", addr, m->name, addr - m->base);
    else log_fmt("Addr: 0x%08X (unknown)\r\n", addr);
    if (code == EXCEPTION_ACCESS_VIOLATION && ex->ExceptionRecord.NumberParameters >= 2) {
        log_fmt("AV Type: %u | Target: 0x%08X\r\n",
            (DWORD)ex->ExceptionRecord.ExceptionInformation[0],
            (DWORD)ex->ExceptionRecord.ExceptionInformation[1]);
    }

    HANDLE hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
    if (hThread) {
        CONTEXT ctx;
        ctx.ContextFlags = CONTEXT_FULL;
        if (GetThreadContext(hThread, &ctx)) {
            log_fmt("EIP=%08X ESP=%08X EBP=%08X EAX=%08X\r\n", ctx.Eip, ctx.Esp, ctx.Ebp, ctx.Eax);
            SIZE_T rd = 0;
            log_raw("EBP backtrace:\r\n");
            DWORD cur_ebp = ctx.Ebp;
            for (int f = 0; f < 16 && cur_ebp >= 0x10000 && cur_ebp < 0x7FFF0000; f++) {
                DWORD frame[2];
                if (!ReadProcessMemory(hProc, (LPCVOID)cur_ebp, frame, 8, &rd) || rd != 8) break;
                const ModInfo *fm = find_mod(pid, frame[1]);
                if (fm) log_fmt("  #%02d %08X -> %s + 0x%X\r\n", f, frame[1], fm->name, frame[1] - fm->base);
                else log_fmt("  #%02d %08X\r\n", f, frame[1]);
                if (frame[0] <= cur_ebp) break;
                cur_ebp = frame[0];
            }
        }
        CloseHandle(hThread);
    }
    log_raw("===========================================\r\n");
    if (g_log != INVALID_HANDLE_VALUE) FlushFileBuffers(g_log);
}

static const char* next_arg(const char *p, char *out, int max_len) {
    int i = 0;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '"') {
        p++;
        while (*p && *p != '"' && i < max_len - 1) out[i++] = *p++;
        if (*p == '"') p++;
    } else {
        while (*p && *p != ' ' && *p != '\t' && i < max_len - 1) out[i++] = *p++;
    }
    out[i] = 0;
    return p;
}

void mainCRTStartup(void) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    char self[260], target[512], logpath[260];
    const char *cmd = GetCommandLineA();
    cmd = next_arg(cmd, self, sizeof(self));
    cmd = next_arg(cmd, target, sizeof(target));
    cmd = next_arg(cmd, logpath, sizeof(logpath));
    if (target[0] == 0) { log_raw("Usage: w2k_trace_all.exe <exe> [log]\r\n"); ExitProcess(1); }
    if (logpath[0] == 0) { CreateDirectoryA("E:\\crash_logs", NULL); lstrcpyA(logpath, "E:\\crash_logs\\trace_all.txt"); }

    g_log = CreateFileA(logpath, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    char workdir[512];
    lstrcpynA(workdir, target, sizeof(workdir));
    int ls = -1;
    for (int i = 0; workdir[i]; i++) if (workdir[i] == '\\' || workdir[i] == '/') ls = i;
    if (ls > 0) workdir[ls] = 0; else workdir[0] = 0;

    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(target, NULL, NULL, NULL, FALSE, DEBUG_PROCESS, NULL, workdir[0] ? workdir : NULL, &si, &pi)) {
        log_fmt("CreateProcessA failed: %u\r\n", GetLastError());
        ExitProcess(2);
    }
    log_fmt("=== w2k_trace_all started root PID=%u ===\r\n", pi.dwProcessId);

    DEBUG_EVENT de;
    int alive = 0;
    DWORD bp_seen[64];
    int bp_cnt = 0;

    while (WaitForDebugEvent(&de, INFINITE)) {
        DWORD cont = DBG_CONTINUE;
        HANDLE hp = find_proc(de.dwProcessId);
        switch (de.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            alive++;
            add_proc(de.dwProcessId, de.u.CreateProcessInfo.hProcess);
            log_fmt(">>> CREATE PROCESS PID=%u <<<\r\n", de.dwProcessId);
            record_module(de.dwProcessId, de.u.CreateProcessInfo.hProcess, (DWORD)de.u.CreateProcessInfo.lpBaseOfImage,
                de.u.CreateProcessInfo.lpImageName, de.u.CreateProcessInfo.fUnicode, "child.exe");
            if (de.u.CreateProcessInfo.hFile) CloseHandle(de.u.CreateProcessInfo.hFile);
            break;
        case LOAD_DLL_DEBUG_EVENT:
            if (hp) record_module(de.dwProcessId, hp, (DWORD)de.u.LoadDll.lpBaseOfDll, de.u.LoadDll.lpImageName, de.u.LoadDll.fUnicode, NULL);
            if (de.u.LoadDll.hFile) CloseHandle(de.u.LoadDll.hFile);
            break;
        case OUTPUT_DEBUG_STRING_EVENT: {
            if (hp && !de.u.DebugString.fUnicode) {
                char dbuf[512];
                SIZE_T rd = 0;
                DWORD n = de.u.DebugString.nDebugStringLength;
                if (n > 500) n = 500;
                if (ReadProcessMemory(hp, de.u.DebugString.lpDebugStringData, dbuf, n, &rd)) {
                    dbuf[rd] = 0;
                    log_fmt("[PID %u DBG] %s\r\n", de.dwProcessId, dbuf);
                }
            }
            break;
        }
        case EXCEPTION_DEBUG_EVENT: {
            DWORD code = de.u.Exception.ExceptionRecord.ExceptionCode;
            if (code == EXCEPTION_BREAKPOINT) {
                BOOL seen = FALSE;
                for (int i = 0; i < bp_cnt; i++) if (bp_seen[i] == de.dwProcessId) seen = TRUE;
                if (!seen && bp_cnt < 64) { bp_seen[bp_cnt++] = de.dwProcessId; cont = DBG_CONTINUE; break; }
            }
            cont = DBG_EXCEPTION_NOT_HANDLED;
            if (code != 0x406D1388 && code != 0xE06D7363 && hp) {
                dump_exception(de.dwProcessId, hp, de.dwThreadId, &de.u.Exception);
            }
            break;
        }
        case EXIT_PROCESS_DEBUG_EVENT:
            log_fmt("<<< EXIT PROCESS PID=%u code=0x%08X >>>\r\n", de.dwProcessId, de.u.ExitProcess.dwExitCode);
            if (g_log != INVALID_HANDLE_VALUE) FlushFileBuffers(g_log);
            alive--;
            ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE);
            if (alive <= 0) goto done;
            continue;
        }
        ContinueDebugEvent(de.dwProcessId, de.dwThreadId, cont);
    }
done:
    if (g_log != INVALID_HANDLE_VALUE) CloseHandle(g_log);
    ExitProcess(0);
}
