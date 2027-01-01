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
    MODULEENTRY32 me;
    me.dwSize = sizeof(me);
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

static DWORD ft_ms_diff(FILETIME k0, FILETIME u0, FILETIME k1, FILETIME u1) {
    ULARGE_INTEGER a, b, c, d;
    a.LowPart = k0.dwLowDateTime; a.HighPart = k0.dwHighDateTime;
    b.LowPart = u0.dwLowDateTime; b.HighPart = u0.dwHighDateTime;
    c.LowPart = k1.dwLowDateTime; c.HighPart = k1.dwHighDateTime;
    d.LowPart = u1.dwLowDateTime; d.HighPart = u1.dwHighDateTime;
    ULONGLONG diff = (c.QuadPart + d.QuadPart) - (a.QuadPart + b.QuadPart);
    return (DWORD)(diff >> 13);
}

typedef struct { DWORD pid; HANDLE h; char exe[64]; FILETIME k0; FILETIME u0; DWORD ms; } ProcInfo;
static ProcInfo g_procs[128];

typedef struct { DWORD tid; HANDLE h; FILETIME k0; FILETIME u0; } Thr;
static Thr g_thr[256];

static void dump_hot_threads(HANDLE hLog, DWORD pid, HANDLE hProc, const char *exe) {
    int nt = 0;
    HANDLE ts = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (ts != INVALID_HANDLE_VALUE) {
        THREADENTRY32 te; te.dwSize = sizeof(te);
        if (Thread32First(ts, &te)) {
            do {
                if (te.th32OwnerProcessID == pid && nt < 256) {
                    HANDLE ht = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
                    if (ht) {
                        FILETIME tc, tx, tk, tu;
                        if (GetThreadTimes(ht, &tc, &tx, &tk, &tu)) {
                            g_thr[nt].tid = te.th32ThreadID;
                            g_thr[nt].h = ht;
                            g_thr[nt].k0 = tk;
                            g_thr[nt].u0 = tu;
                            nt++;
                        } else {
                            CloseHandle(ht);
                        }
                    }
                }
            } while (Thread32Next(ts, &te));
        }
        CloseHandle(ts);
    }

    Sleep(500);
    load_mods(pid);
    log_fmt(hLog, ">>> Sampling threads of [PID %u] %s (%d threads, %d mods) <<<\r\n", pid, exe, nt, g_nmods);
    for (int i = 0; i < nt; i++) {
        FILETIME tc, tx, tk, tu;
        if (!GetThreadTimes(g_thr[i].h, &tc, &tx, &tk, &tu)) continue;
        DWORD tMs = ft_ms_diff(g_thr[i].k0, g_thr[i].u0, tk, tu);
        if (tMs >= 30) {
            DWORD kMs = ft_ms_diff(g_thr[i].k0, g_thr[i].k0, tk, tk) >> 1;
            DWORD uMs = ft_ms_diff(g_thr[i].u0, g_thr[i].u0, tu, tu) >> 1;
            log_fmt(hLog, "  HOT TID %u: total ~%u ms (kernel ~%u, user ~%u)\r\n", g_thr[i].tid, tMs, kMs, uMs);
            for (int sample = 0; sample < 2; sample++) {
                if (sample > 0) Sleep(100);
                SuspendThread(g_thr[i].h);
                CONTEXT ctx; ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                if (GetThreadContext(g_thr[i].h, &ctx)) {
                    char s[128];
                    fmt_addr(ctx.Eip, s);
                    log_fmt(hLog, "    [sample %d] EIP=%08X (%s) EBP=%08X ESP=%08X\r\n", sample, ctx.Eip, s, ctx.Ebp, ctx.Esp);
                    DWORD ebp = ctx.Ebp;
                    for (int f = 0; f < 10 && ebp > 0x10000; f++) {
                        DWORD frame[2]; SIZE_T rd = 0;
                        if (!ReadProcessMemory(hProc, (LPCVOID)ebp, frame, 8, &rd) || rd != 8) break;
                        fmt_addr(frame[1], s);
                        log_fmt(hLog, "      #%02d %08X -> %s\r\n", f, frame[1], s);
                        if (frame[0] <= ebp || frame[0] > ebp + 0x100000) break;
                        ebp = frame[0];
                    }
                }
                ResumeThread(g_thr[i].h);
            }
        }
    }
    for (int i = 0; i < nt; i++) CloseHandle(g_thr[i].h);
}

void mainCRTStartup(void) {
    HANDLE hLog = CreateFileA("E:\\steam_cpu.txt", GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    log_str(hLog, "=== w2k_cpu v2: profiling ALL processes (800ms) ===\r\n");

    int np = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32 pe; pe.dwSize = sizeof(pe);
        if (Process32First(snap, &pe)) {
            do {
                if (pe.th32ProcessID <= 8 || np >= 128) continue;
                HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pe.th32ProcessID);
                if (!h) continue;
                FILETIME c0, e0, k0, u0;
                if (GetProcessTimes(h, &c0, &e0, &k0, &u0)) {
                    g_procs[np].pid = pe.th32ProcessID;
                    g_procs[np].h = h;
                    lstrcpynA(g_procs[np].exe, pe.szExeFile, 64);
                    g_procs[np].k0 = k0;
                    g_procs[np].u0 = u0;
                    g_procs[np].ms = 0;
                    np++;
                } else {
                    CloseHandle(h);
                }
            } while (Process32Next(snap, &pe));
        }
        CloseHandle(snap);
    }

    Sleep(800);
    for (int i = 0; i < np; i++) {
        FILETIME c1, e1, k1, u1;
        if (GetProcessTimes(g_procs[i].h, &c1, &e1, &k1, &u1)) {
            g_procs[i].ms = ft_ms_diff(g_procs[i].k0, g_procs[i].u0, k1, u1);
            if (g_procs[i].ms >= 20) {
                log_fmt(hLog, "[PID %4u] %-20s : ~%u ms CPU in 800ms\r\n", g_procs[i].pid, g_procs[i].exe, g_procs[i].ms);
            }
        }
    }

    for (int i = 0; i < np; i++) {
        if (g_procs[i].ms >= 80) {
            dump_hot_threads(hLog, g_procs[i].pid, g_procs[i].h, g_procs[i].exe);
        }
        CloseHandle(g_procs[i].h);
    }

    log_str(hLog, "=== DONE -> E:\\steam_cpu.txt ===\r\n");
    if (hLog != INVALID_HANDLE_VALUE) CloseHandle(hLog);
    ExitProcess(0);
}
