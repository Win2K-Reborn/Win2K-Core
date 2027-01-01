#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// Zero-CRT Win2000-native crash tracer (imports only kernel32.dll + user32.dll)

typedef struct {
    DWORD base;
    DWORD size;
    char name[128];
} ModInfo;

static ModInfo g_mods[512];
static int g_mod_count = 0;
static HANDLE g_log = INVALID_HANDLE_VALUE;
static HANDLE g_stdout = INVALID_HANDLE_VALUE;
static DWORD g_tp_addr = 0;
static BYTE g_tp_orig = 0;
static DWORD g_ep_addr = 0;
static BYTE g_ep_orig = 0;

#pragma function(memset)
void * __cdecl memset(void *p, int v, size_t n) {
    volatile BYTE *b = (volatile BYTE *)p;
    while (n--) *b++ = (BYTE)v;
    return p;
}

static void zero_mem(void *p, DWORD n) {
    memset(p, 0, n);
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

static void get_module_name_from_pe(HANDLE hProc, DWORD base, char *out, DWORD out_sz, DWORD *out_size) {
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS32 nt;
    SIZE_T rd = 0;
    out[0] = 0;
    *out_size = 0x10000;
    if (!ReadProcessMemory(hProc, (LPCVOID)base, &dos, sizeof(dos), &rd) || dos.e_magic != IMAGE_DOS_SIGNATURE)
        return;
    if (!ReadProcessMemory(hProc, (LPCVOID)(base + dos.e_lfanew), &nt, sizeof(nt), &rd) || nt.Signature != IMAGE_NT_SIGNATURE)
        return;
    *out_size = nt.OptionalHeader.SizeOfImage;
    DWORD exp_rva = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (exp_rva) {
        IMAGE_EXPORT_DIRECTORY exp;
        if (ReadProcessMemory(hProc, (LPCVOID)(base + exp_rva), &exp, sizeof(exp), &rd) && exp.Name) {
            if (ReadProcessMemory(hProc, (LPCVOID)(base + exp.Name), out, out_sz - 1, &rd)) {
                out[out_sz - 1] = 0;
            }
        }
    }
}

static void record_module(HANDLE hProc, DWORD base, LPVOID lpImageName, WORD fUnicode, const char *fallback) {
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
                if (ReadProcessMemory(hProc, ptr, name, sizeof(name) - 1, &rd)) {
                    name[sizeof(name) - 1] = 0;
                }
            }
        }
    }
    if (name[0] == 0 && fallback) {
        lstrcpynA(name, fallback, sizeof(name));
    }
    if (name[0] == 0) {
        wsprintfA(name, "mod_%08X", base);
    }

    // Keep only basename if full path
    const char *p = name, *last = name;
    while (*p) {
        if (*p == '\\' || *p == '/') last = p + 1;
        p++;
    }

    if (g_mod_count < 512) {
        g_mods[g_mod_count].base = base;
        g_mods[g_mod_count].size = img_size;
        lstrcpynA(g_mods[g_mod_count].name, last, sizeof(g_mods[g_mod_count].name));
        g_mod_count++;
    }
    log_fmt("[LOAD] %08X (size %08X) %s\r\n", base, img_size, last);

    if (g_tp_addr == 0 && (lstrcmpiA(last, "kernel32.dll") == 0)) {
        HMODULE hK32 = GetModuleHandleA("kernel32.dll");
        DWORD fn = (DWORD)GetProcAddress(hK32, "TerminateProcess");
        if (hK32 && fn) {
            DWORD rva = fn - (DWORD)hK32;
            DWORD target_tp = base + rva;
            SIZE_T rd = 0, wr = 0;
            BYTE orig = 0, cc = 0xCC;
            DWORD oldp = 0;
            if (ReadProcessMemory(hProc, (LPCVOID)target_tp, &orig, 1, &rd) && rd == 1) {
                if (VirtualProtectEx(hProc, (LPVOID)target_tp, 1, PAGE_EXECUTE_READWRITE, &oldp)) {
                    if (WriteProcessMemory(hProc, (LPVOID)target_tp, &cc, 1, &wr) && wr == 1) {
                        FlushInstructionCache(hProc, (LPCVOID)target_tp, 1);
                        g_tp_addr = target_tp;
                        g_tp_orig = orig;
                        log_fmt("[BP] Set TerminateProcess BP at %08X\r\n", g_tp_addr);
                    }
                }
            }
        }
        DWORD fn_ep = (DWORD)GetProcAddress(hK32, "ExitProcess");
        if (hK32 && fn_ep) {
            DWORD rva = fn_ep - (DWORD)hK32;
            DWORD target_ep = base + rva;
            SIZE_T rd = 0, wr = 0;
            BYTE orig = 0, cc = 0xCC;
            DWORD oldp = 0;
            if (ReadProcessMemory(hProc, (LPCVOID)target_ep, &orig, 1, &rd) && rd == 1) {
                if (VirtualProtectEx(hProc, (LPVOID)target_ep, 1, PAGE_EXECUTE_READWRITE, &oldp)) {
                    if (WriteProcessMemory(hProc, (LPVOID)target_ep, &cc, 1, &wr) && wr == 1) {
                        FlushInstructionCache(hProc, (LPCVOID)target_ep, 1);
                        g_ep_addr = target_ep;
                        g_ep_orig = orig;
                        log_fmt("[BP] Set ExitProcess BP at %08X\r\n", g_ep_addr);
                    }
                }
            }
        }
    }
}

static const ModInfo* find_mod(DWORD addr) {
    int i;
    for (i = 0; i < g_mod_count; i++) {
        if (addr >= g_mods[i].base && addr < g_mods[i].base + g_mods[i].size)
            return &g_mods[i];
    }
    return NULL;
}

static void dump_exception(HANDLE hProc, DWORD tid, const EXCEPTION_DEBUG_INFO *ex) {
    DWORD code = ex->ExceptionRecord.ExceptionCode;
    DWORD addr = (DWORD)ex->ExceptionRecord.ExceptionAddress;
    const ModInfo *m = find_mod(addr);

    log_fmt("\r\n================ EXCEPTION ================\r\n");
    log_fmt("Code: 0x%08X | FirstChance: %d | TID: %u\r\n", code, ex->dwFirstChance, tid);
    if (m) {
        log_fmt("Addr: 0x%08X (%s + 0x%X)\r\n", addr, m->name, addr - m->base);
    } else {
        log_fmt("Addr: 0x%08X (unknown module)\r\n", addr);
    }
    if (code == EXCEPTION_ACCESS_VIOLATION && ex->ExceptionRecord.NumberParameters >= 2) {
        log_fmt("AV Type: %u (0=Read,1=Write,8=DEP) | TargetAddr: 0x%08X\r\n",
            (DWORD)ex->ExceptionRecord.ExceptionInformation[0],
            (DWORD)ex->ExceptionRecord.ExceptionInformation[1]);
    }

    HANDLE hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
    if (hThread) {
        CONTEXT ctx;
        ctx.ContextFlags = CONTEXT_FULL;
        if (GetThreadContext(hThread, &ctx)) {
            log_fmt("EIP=%08X ESP=%08X EBP=%08X\r\n", ctx.Eip, ctx.Esp, ctx.Ebp);
            log_fmt("EAX=%08X EBX=%08X ECX=%08X EDX=%08X\r\n", ctx.Eax, ctx.Ebx, ctx.Ecx, ctx.Edx);
            log_fmt("ESI=%08X EDI=%08X EFLAGS=%08X\r\n", ctx.Esi, ctx.Edi, ctx.EFlags);

            BYTE code_bytes[48];
            SIZE_T rd = 0;
            DWORD start_ip = (ctx.Eip >= 16) ? (ctx.Eip - 16) : ctx.Eip;
            if (ReadProcessMemory(hProc, (LPCVOID)start_ip, code_bytes, sizeof(code_bytes), &rd) && rd > 0) {
                char hexbuf[256];
                DWORD i;
                int pos = 0;
                log_fmt("Code around EIP (%08X..):\r\n  ", start_ip);
                for (i = 0; i < rd; i++) {
                    if (start_ip + i == ctx.Eip) {
                        hexbuf[pos++] = '[';
                    }
                    wsprintfA(hexbuf + pos, "%02X", code_bytes[i]);
                    pos += 2;
                    if (start_ip + i == ctx.Eip) {
                        hexbuf[pos++] = ']';
                    }
                    hexbuf[pos++] = ' ';
                }
                hexbuf[pos] = 0;
                log_fmt("%s\r\n", hexbuf);
            }

            // EBP chain backtrace (up to 16 frames)
            log_raw("EBP backtrace:\r\n");
            DWORD cur_ebp = ctx.Ebp;
            for (int f = 0; f < 16 && cur_ebp >= 0x10000 && cur_ebp < 0x7FFF0000; f++) {
                DWORD frame[2];
                if (!ReadProcessMemory(hProc, (LPCVOID)cur_ebp, frame, 8, &rd) || rd != 8) break;
                DWORD ret_addr = frame[1];
                const ModInfo *fm = find_mod(ret_addr);
                if (fm) {
                    log_fmt("  #%02d %08X -> %s + 0x%X\r\n", f, ret_addr, fm->name, ret_addr - fm->base);
                } else {
                    log_fmt("  #%02d %08X (unknown)\r\n", f, ret_addr);
                }
                if (frame[0] <= cur_ebp) break;
                cur_ebp = frame[0];
            }

            // Stack scan for return addresses in loaded modules
            DWORD stack[128];
            if (ReadProcessMemory(hProc, (LPCVOID)ctx.Esp, stack, sizeof(stack), &rd) && rd >= 4) {
                DWORD n = (DWORD)(rd / 4);
                DWORD i;
                int printed = 0;
                log_raw("Stack module hits (ESP..+0x200):\r\n");
                for (i = 0; i < n && printed < 32; i++) {
                    const ModInfo *sm = find_mod(stack[i]);
                    if (sm) {
                        log_fmt("  [ESP+%03X] %08X -> %s + 0x%X\r\n", i * 4, stack[i], sm->name, stack[i] - sm->base);
                        printed++;
                    }
                }
            }
        }
        CloseHandle(hThread);
    }
    log_raw("===========================================\r\n");
    if (g_log != INVALID_HANDLE_VALUE) FlushFileBuffers(g_log);
}

static const char* skip_spaces(const char *p) {
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

static const char* next_arg(const char *p, char *out, int max_len) {
    int i = 0;
    p = skip_spaces(p);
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

    if (target[0] == 0) {
        log_raw("Usage: w2k_trace.exe <target_exe> [log_file]\r\n");
        ExitProcess(1);
    }
    if (logpath[0] == 0) {
        CreateDirectoryA("E:\\crash_logs", NULL);
        lstrcpyA(logpath, "E:\\crash_logs\\trace.txt");
    }

    g_log = CreateFileA(logpath, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    log_fmt("=== w2k_trace starting: %s ===\r\n", target);
    log_fmt("Log file: %s\r\n", logpath);

    // Derive working dir from target path
    char workdir[512];
    lstrcpynA(workdir, target, sizeof(workdir));
    int last_slash = -1;
    for (int i = 0; workdir[i]; i++) {
        if (workdir[i] == '\\' || workdir[i] == '/') last_slash = i;
    }
    if (last_slash > 0) workdir[last_slash] = 0;
    else workdir[0] = 0;

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    zero_mem(&si, sizeof(si));
    si.cb = sizeof(si);
    zero_mem(&pi, sizeof(pi));

    if (!CreateProcessA(target, NULL, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, workdir[0] ? workdir : NULL, &si, &pi)) {
        log_fmt("CreateProcessA failed! GetLastError=%u\r\n", GetLastError());
        ExitProcess(2);
    }

    log_fmt("Started PID=%u TID=%u\r\n", pi.dwProcessId, pi.dwThreadId);

    DEBUG_EVENT de;
    BOOL seen_initial_bp = FALSE;
    int cpp_ex_count = 0;

    while (WaitForDebugEvent(&de, INFINITE)) {
        DWORD cont = DBG_CONTINUE;
        switch (de.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            record_module(pi.hProcess, (DWORD)de.u.CreateProcessInfo.lpBaseOfImage, NULL, 0, target);
            if (de.u.CreateProcessInfo.hFile) CloseHandle(de.u.CreateProcessInfo.hFile);
            break;
        case LOAD_DLL_DEBUG_EVENT:
            record_module(pi.hProcess, (DWORD)de.u.LoadDll.lpBaseOfDll, de.u.LoadDll.lpImageName, de.u.LoadDll.fUnicode, NULL);
            if (de.u.LoadDll.hFile) CloseHandle(de.u.LoadDll.hFile);
            break;
        case OUTPUT_DEBUG_STRING_EVENT: {
            char dbuf[512];
            SIZE_T rd = 0;
            DWORD n = de.u.DebugString.nDebugStringLength;
            if (n > 500) n = 500;
            if (!de.u.DebugString.fUnicode && ReadProcessMemory(pi.hProcess, de.u.DebugString.lpDebugStringData, dbuf, n, &rd)) {
                dbuf[rd] = 0;
                log_fmt("[DBG] %s\r\n", dbuf);
            }
            break;
        }
        case EXCEPTION_DEBUG_EVENT: {
            DWORD code = de.u.Exception.ExceptionRecord.ExceptionCode;
            DWORD ex_addr = (DWORD)de.u.Exception.ExceptionRecord.ExceptionAddress;
            if (code == EXCEPTION_BREAKPOINT && !seen_initial_bp) {
                seen_initial_bp = TRUE;
                cont = DBG_CONTINUE;
            } else if (code == EXCEPTION_BREAKPOINT && g_tp_addr && ex_addr == g_tp_addr) {
                log_raw("\r\n>>> HIT TerminateProcess BREAKPOINT! <<<\r\n");
                dump_exception(pi.hProcess, de.dwThreadId, &de.u.Exception);
                // Restore original byte and rewind EIP by 1 so process finishes exiting
                SIZE_T wr = 0;
                WriteProcessMemory(pi.hProcess, (LPVOID)g_tp_addr, &g_tp_orig, 1, &wr);
                FlushInstructionCache(pi.hProcess, (LPCVOID)g_tp_addr, 1);
                HANDLE hT = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, de.dwThreadId);
                if (hT) {
                    CONTEXT c;
                    c.ContextFlags = CONTEXT_CONTROL;
                    if (GetThreadContext(hT, &c)) {
                        c.Eip = g_tp_addr;
                        SetThreadContext(hT, &c);
                    }
                    CloseHandle(hT);
                }
                cont = DBG_CONTINUE;
            } else if (code == EXCEPTION_BREAKPOINT && g_ep_addr && ex_addr == g_ep_addr) {
                log_raw("\r\n>>> HIT ExitProcess BREAKPOINT! <<<\r\n");
                dump_exception(pi.hProcess, de.dwThreadId, &de.u.Exception);
                SIZE_T wr = 0;
                WriteProcessMemory(pi.hProcess, (LPVOID)g_ep_addr, &g_ep_orig, 1, &wr);
                FlushInstructionCache(pi.hProcess, (LPCVOID)g_ep_addr, 1);
                HANDLE hT = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, de.dwThreadId);
                if (hT) {
                    CONTEXT c;
                    c.ContextFlags = CONTEXT_CONTROL;
                    if (GetThreadContext(hT, &c)) {
                        c.Eip = g_ep_addr;
                        SetThreadContext(hT, &c);
                    }
                    CloseHandle(hT);
                }
                cont = DBG_CONTINUE;
            } else {
                cont = DBG_EXCEPTION_NOT_HANDLED;
                if (code == 0x406D1388) {
                    // MSVC SetThreadName - ignore
                } else if (code == 0xE06D7363) {
                    // C++ exception - log first 5 only
                    if (cpp_ex_count < 5) {
                        cpp_ex_count++;
                        log_fmt("[CPP_EX #%d] FirstChance=%d Addr=%08X\r\n", cpp_ex_count, de.u.Exception.dwFirstChance, (DWORD)de.u.Exception.ExceptionRecord.ExceptionAddress);
                    }
                } else {
                    dump_exception(pi.hProcess, de.dwThreadId, &de.u.Exception);
                }
            }
            break;
        }
        case EXIT_PROCESS_DEBUG_EVENT:
            log_fmt("=== Process exited with code 0x%08X ===\r\n", de.u.ExitProcess.dwExitCode);
            ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE);
            goto done;
        }
        ContinueDebugEvent(de.dwProcessId, de.dwThreadId, cont);
    }

done:
    if (g_log != INVALID_HANDLE_VALUE) CloseHandle(g_log);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    ExitProcess(0);
}
