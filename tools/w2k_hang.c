#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>

static void log_str(HANDLE hFile, const char *s) {
    DWORD n = (DWORD)lstrlenA(s), w = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, n, &w, NULL);
    if (hFile != INVALID_HANDLE_VALUE) WriteFile(hFile, s, n, &w, NULL);
}

static void log_fmt(HANDLE hFile, const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    wvsprintfA(buf, fmt, ap);
    va_end(ap);
    log_str(hFile, buf);
}

typedef struct { DWORD base; DWORD size; char name[64]; } Mod;
static Mod g_mods[256];
static int g_nmods = 0;

static void load_mods(DWORD pid) {
    g_nmods = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
    if (snap == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32 me; me.dwSize = sizeof(me);
    if (Module32First(snap, &me)) {
        do {
            if (g_nmods < 256) {
                g_mods[g_nmods].base = (DWORD)me.modBaseAddr;
                g_mods[g_nmods].size = me.modBaseSize;
                lstrcpynA(g_mods[g_nmods].name, me.szModule, 64);
                g_nmods++;
            }
        } while (Module32Next(snap, &me));
    }
    CloseHandle(snap);
}

static void fmt_addr(DWORD addr, char *out) {
    for (int i = 0; i < g_nmods; i++) {
        if (addr >= g_mods[i].base && addr < g_mods[i].base + g_mods[i].size) {
            wsprintfA(out, "%s + 0x%X", g_mods[i].name, addr - g_mods[i].base);
            return;
        }
    }
    wsprintfA(out, "0x%08X", addr);
}

static int is_steam_proc(const char *s) {
    // Match steam.exe or steamwebhelper* (Win2000 truncates to 15 chars: "steamwebhelper.")
    if (lstrcmpiA(s, "steam.exe") == 0) return 1;
    const char *p = "steamwebhelper";
    for (int i = 0; p[i]; i++) {
        char c = s[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        if (c != p[i]) return 0;
    }
    return 1;
}

static void dump_proc(HANDLE hLog, DWORD pid, const char *exe) {
    HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProc) return;
    load_mods(pid);
    log_fmt(hLog, "\r\n=== [PID %u] %s (%d mods) ===\r\n", pid, exe, g_nmods);

    // Check chrome_elf.dll + 0xC68F0 (Crashpad EXCEPTION_POINTERS*)
    for (int m = 0; m < g_nmods; m++) {
        if (lstrcmpiA(g_mods[m].name, "chrome_elf.dll") == 0) {
            DWORD ep_ptr = 0, tid_crash = 0;
            SIZE_T rd = 0;
            ReadProcessMemory(hProc, (LPCVOID)(g_mods[m].base + 0xC68F0), &ep_ptr, 4, &rd);
            ReadProcessMemory(hProc, (LPCVOID)(g_mods[m].base + 0xC68F8), &tid_crash, 4, &rd);
            if (ep_ptr > 0x10000) {
                DWORD ep[2] = {0, 0};
                if (ReadProcessMemory(hProc, (LPCVOID)ep_ptr, ep, 8, &rd) && rd == 8) {
                    EXCEPTION_RECORD er;
                    CONTEXT cr;
                    if (ReadProcessMemory(hProc, (LPCVOID)ep[0], &er, sizeof(er), &rd) && rd >= 28) {
                        char s[128];
                        fmt_addr((DWORD)er.ExceptionAddress, s);
                        log_fmt(hLog, "  !!! CRASHPAD CAUGHT CRASH (TID %u) !!!\r\n", tid_crash);
                        log_fmt(hLog, "  Code=0x%08X Addr=%08X (%s) NParams=%u P0=%X P1=%X\r\n",
                                er.ExceptionCode, (DWORD)er.ExceptionAddress, s, er.NumberParameters,
                                er.NumberParameters > 0 ? (DWORD)er.ExceptionInformation[0] : 0,
                                er.NumberParameters > 1 ? (DWORD)er.ExceptionInformation[1] : 0);
                    }
                    if (ReadProcessMemory(hProc, (LPCVOID)ep[1], &cr, sizeof(cr), &rd) && rd >= sizeof(cr)) {
                        char s[128];
                        fmt_addr(cr.Eip, s);
                        log_fmt(hLog, "  CRASH EIP=%08X (%s) EBP=%08X ESP=%08X\r\n", cr.Eip, s, cr.Ebp, cr.Esp);
                        log_fmt(hLog, "  EAX=%08X EBX=%08X ECX=%08X EDX=%08X ESI=%08X EDI=%08X\r\n",
                                cr.Eax, cr.Ebx, cr.Ecx, cr.Edx, cr.Esi, cr.Edi);
                        DWORD ebp = cr.Ebp;
                        for (int f = 0; f < 16 && ebp > 0x10000; f++) {
                            DWORD frame[2];
                            if (!ReadProcessMemory(hProc, (LPCVOID)ebp, frame, 8, &rd) || rd != 8) break;
                            fmt_addr(frame[1], s);
                            log_fmt(hLog, "    CRASH #%02d %08X -> %s\r\n", f, frame[1], s);
                            if (frame[0] <= ebp || frame[0] > ebp + 0x100000) break;
                            ebp = frame[0];
                        }
                    }
                }
            }
            break;
        }
    }

    HANDLE ts = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (ts != INVALID_HANDLE_VALUE) {
        THREADENTRY32 te; te.dwSize = sizeof(te);
        int idx = 0;
        if (Thread32First(ts, &te)) {
            do {
                if (te.th32OwnerProcessID != pid) continue;
                if (idx < 5) { // Main thread + first 4 worker/UI threads
                    HANDLE ht = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                    if (ht) {
                        SuspendThread(ht);
                        CONTEXT ctx; ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                        if (GetThreadContext(ht, &ctx)) {
                            char s[128];
                            fmt_addr(ctx.Eip, s);
                            log_fmt(hLog, "  [T%d TID %u] EIP=%08X (%s)\r\n", idx, te.th32ThreadID, ctx.Eip, s);
                            DWORD ebp = ctx.Ebp;
                            for (int f = 0; f < 8 && ebp > 0x10000; f++) {
                                DWORD frame[2]; SIZE_T rd = 0;
                                if (!ReadProcessMemory(hProc, (LPCVOID)ebp, frame, 8, &rd) || rd != 8) break;
                                fmt_addr(frame[1], s);
                                log_fmt(hLog, "    #%02d %08X -> %s\r\n", f, frame[1], s);
                                if (frame[0] <= ebp || frame[0] > ebp + 0x100000) break;
                                ebp = frame[0];
                            }
                            if (idx == 0) {
                                DWORD stk[128]; SIZE_T rd = 0;
                                if (ReadProcessMemory(hProc, (LPCVOID)ctx.Esp, stk, sizeof(stk), &rd) && rd >= 16) {
                                    int n = (int)(rd / 4), shown = 0;
                                    log_str(hLog, "    [ESP scan]:\r\n");
                                    for (int k = 0; k < n && shown < 24; k++) {
                                        for (int m = 0; m < g_nmods; m++) {
                                            if (stk[k] >= g_mods[m].base && stk[k] < g_mods[m].base + g_mods[m].size) {
                                                log_fmt(hLog, "      [ESP+%03X] %08X -> %s + 0x%X\r\n", k*4, stk[k], g_mods[m].name, stk[k] - g_mods[m].base);
                                                shown++;
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        ResumeThread(ht);
                        CloseHandle(ht);
                    }
                }
                idx++;
            } while (Thread32Next(ts, &te));
        }
        log_fmt(hLog, "  (total threads: %d)\r\n", idx);
        CloseHandle(ts);
    }
    CloseHandle(hProc);
}

void mainCRTStartup(void) {
    HANDLE hLog = CreateFileA("E:\\steam_hang.txt", GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    log_str(hLog, "=== w2k_hang: dumping Steam UI & worker thread stacks ===\r\n");
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32 pe; pe.dwSize = sizeof(pe);
        if (Process32First(snap, &pe)) {
            do {
                if (is_steam_proc(pe.szExeFile)) {
                    dump_proc(hLog, pe.th32ProcessID, pe.szExeFile);
                }
            } while (Process32Next(snap, &pe));
        }
        CloseHandle(snap);
    }
    log_str(hLog, "\r\n=== DONE -> E:\\steam_hang.txt ===\r\n");
    if (hLog != INVALID_HANDLE_VALUE) CloseHandle(hLog);
    ExitProcess(0);
}
