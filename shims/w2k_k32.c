#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// Zero-CRT Windows 2000 SP4 native kernel32 shim (w2k_k32.dll)
// Implements 37 missing XP/Vista APIs + PEB XP SP3 spoof

#pragma function(memset)
void * __cdecl memset(void *p, int v, size_t n) {
    volatile BYTE *b = (volatile BYTE *)p;
    while (n--) *b++ = (BYTE)v;
    return p;
}

// ---- Pointer encoding ----
PVOID WINAPI W2K_EncodePointer(PVOID Ptr) {
    return (PVOID)((ULONG_PTR)Ptr ^ 0x5A3C7E19UL);
}
PVOID WINAPI W2K_DecodePointer(PVOID Ptr) {
    return (PVOID)((ULONG_PTR)Ptr ^ 0x5A3C7E19UL);
}

// ---- GetModuleHandleExA/W ----
BOOL WINAPI W2K_GetModuleHandleExA(DWORD dwFlags, LPCSTR lpModuleName, HMODULE *phModule) {
    if (!phModule) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *phModule = NULL;
    HMODULE h = NULL;
    if (dwFlags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(lpModuleName, &mbi, sizeof(mbi))) return FALSE;
        h = (HMODULE)mbi.AllocationBase;
        if (!h) { SetLastError(ERROR_MOD_NOT_FOUND); return FALSE; }
        if (!(dwFlags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)) {
            char buf[MAX_PATH];
            if (GetModuleFileNameA(h, buf, MAX_PATH)) LoadLibraryA(buf);
        }
    } else {
        if (!lpModuleName) {
            h = GetModuleHandleA(NULL);
        } else if (dwFlags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT) {
            h = GetModuleHandleA(lpModuleName);
        } else {
            h = GetModuleHandleA(lpModuleName);
            if (h) LoadLibraryA(lpModuleName);
        }
    }
    if (!h) return FALSE;
    *phModule = h;
    return TRUE;
}

BOOL WINAPI W2K_GetModuleHandleExW(DWORD dwFlags, LPCWSTR lpModuleName, HMODULE *phModule) {
    if (!phModule) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *phModule = NULL;
    HMODULE h = NULL;
    if (dwFlags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(lpModuleName, &mbi, sizeof(mbi))) return FALSE;
        h = (HMODULE)mbi.AllocationBase;
        if (!h) { SetLastError(ERROR_MOD_NOT_FOUND); return FALSE; }
        if (!(dwFlags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)) {
            WCHAR buf[MAX_PATH];
            if (GetModuleFileNameW(h, buf, MAX_PATH)) LoadLibraryW(buf);
        }
    } else {
        if (!lpModuleName) {
            h = GetModuleHandleW(NULL);
        } else if (dwFlags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT) {
            h = GetModuleHandleW(lpModuleName);
        } else {
            h = GetModuleHandleW(lpModuleName);
            if (h) LoadLibraryW(lpModuleName);
        }
    }
    if (!h) return FALSE;
    *phModule = h;
    return TRUE;
}

// ---- System / Process info ----
VOID WINAPI W2K_GetNativeSystemInfo(LPSYSTEM_INFO lpSystemInfo) {
    GetSystemInfo(lpSystemInfo);
}

typedef LONG (WINAPI *PFN_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef struct {
    LONG ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} W2K_PBI;

DWORD WINAPI W2K_GetProcessId(HANDLE Process) {
    if (Process == GetCurrentProcess()) return GetCurrentProcessId();
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    if (hNt) {
        PFN_NtQueryInformationProcess fn = (PFN_NtQueryInformationProcess)GetProcAddress(hNt, "NtQueryInformationProcess");
        if (fn) {
            W2K_PBI pbi;
            ULONG ret = 0;
            if (fn(Process, 0, &pbi, sizeof(pbi), &ret) == 0) {
                return (DWORD)pbi.UniqueProcessId;
            }
        }
    }
    return 0;
}

BOOL WINAPI W2K_GetProcessHandleCount(HANDLE hProcess, PDWORD pdwHandleCount) {
    if (!pdwHandleCount) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    *pdwHandleCount = 0;
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    if (hNt) {
        PFN_NtQueryInformationProcess fn = (PFN_NtQueryInformationProcess)GetProcAddress(hNt, "NtQueryInformationProcess");
        if (fn) {
            DWORD cnt = 0;
            ULONG ret = 0;
            if (fn(hProcess, 20 /*ProcessHandleCount*/, &cnt, sizeof(cnt), &ret) == 0) {
                *pdwHandleCount = cnt;
                return TRUE;
            }
        }
    }
    *pdwHandleCount = 64;
    return TRUE;
}

BOOL WINAPI W2K_GetLogicalProcessorInformation(PSYSTEM_LOGICAL_PROCESSOR_INFORMATION Buffer, PDWORD ReturnLength) {
    if (!ReturnLength) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD n = si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
    DWORD needed = n * sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION);
    if (!Buffer || *ReturnLength < needed) {
        *ReturnLength = needed;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    memset(Buffer, 0, needed);
    for (DWORD i = 0; i < n; i++) {
        Buffer[i].ProcessorMask = (ULONG_PTR)1 << (i & 31);
        Buffer[i].Relationship = RelationProcessorCore;
        Buffer[i].ProcessorCore.Flags = 0;
    }
    *ReturnLength = needed;
    return TRUE;
}

BOOL WINAPI W2K_GetNumaHighestNodeNumber(PULONG HighestNodeNumber) {
    if (!HighestNodeNumber) return FALSE;
    *HighestNodeNumber = 0;
    return TRUE;
}

BOOL WINAPI W2K_GetSystemTimes(LPFILETIME lpIdleTime, LPFILETIME lpKernelTime, LPFILETIME lpUserTime) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    if (lpIdleTime) { lpIdleTime->dwLowDateTime = 0; lpIdleTime->dwHighDateTime = 0; }
    if (lpKernelTime) *lpKernelTime = ft;
    if (lpUserTime) *lpUserTime = ft;
    return TRUE;
}

DWORD WINAPI W2K_WTSGetActiveConsoleSessionId(void) {
    return 0;
}

BOOL WINAPI W2K_SetFileValidData(HANDLE hFile, LONGLONG ValidDataLength) {
    (void)hFile; (void)ValidDataLength;
    return TRUE;
}

BOOL WINAPI W2K_FindActCtxSectionGuid(DWORD dwFlags, const GUID *lpExtensionGuid, ULONG ulSectionId, const GUID *lpGuidToFind, PVOID ReturnedData) {
    (void)dwFlags; (void)lpExtensionGuid; (void)ulSectionId; (void)lpGuidToFind; (void)ReturnedData;
    SetLastError(ERROR_SXS_KEY_NOT_FOUND);
    return FALSE;
}

ULONGLONG WINAPI W2K_GetTickCount64(void) {
    return (ULONGLONG)GetTickCount();
}

// ---- SList (lock-protected, 100% safe on all Win2000 CPUs) ----
static CRITICAL_SECTION g_slist_cs;
static CRITICAL_SECTION g_cv_cs;
static LONG g_inited = 0;

#define MAX_CV_WAITERS 128
typedef struct {
    PVOID cv;
    HANDLE hEvent;
    int waiting;
    int in_use;
} CvWaiter;
static CvWaiter g_waiters[MAX_CV_WAITERS];

static void ensure_init(void) {
    if (InterlockedCompareExchange(&g_inited, 1, 0) == 0) {
        InitializeCriticalSection(&g_slist_cs);
        InitializeCriticalSection(&g_cv_cs);
        memset(g_waiters, 0, sizeof(g_waiters));
        InterlockedExchange(&g_inited, 2);
    } else {
        while (g_inited != 2) Sleep(0);
    }
}

typedef struct {
    PSLIST_ENTRY Next;
    WORD Depth;
    WORD Sequence;
} W2K_SLIST_HDR;

VOID WINAPI W2K_InitializeSListHead(PSLIST_HEADER ListHead) {
    if (ListHead) {
        W2K_SLIST_HDR *h = (W2K_SLIST_HDR *)ListHead;
        h->Next = NULL; h->Depth = 0; h->Sequence = 0;
    }
}

PSLIST_ENTRY WINAPI W2K_InterlockedPushEntrySList(PSLIST_HEADER ListHead, PSLIST_ENTRY ListEntry) {
    ensure_init();
    EnterCriticalSection(&g_slist_cs);
    W2K_SLIST_HDR *h = (W2K_SLIST_HDR *)ListHead;
    PSLIST_ENTRY old_first = h->Next;
    ListEntry->Next = old_first;
    h->Next = ListEntry;
    h->Depth++;
    h->Sequence++;
    LeaveCriticalSection(&g_slist_cs);
    return old_first;
}

PSLIST_ENTRY WINAPI W2K_InterlockedPopEntrySList(PSLIST_HEADER ListHead) {
    ensure_init();
    EnterCriticalSection(&g_slist_cs);
    W2K_SLIST_HDR *h = (W2K_SLIST_HDR *)ListHead;
    PSLIST_ENTRY first = h->Next;
    if (first) {
        h->Next = first->Next;
        h->Depth--;
        h->Sequence++;
    }
    LeaveCriticalSection(&g_slist_cs);
    return first;
}

PSLIST_ENTRY WINAPI W2K_InterlockedFlushSList(PSLIST_HEADER ListHead) {
    ensure_init();
    EnterCriticalSection(&g_slist_cs);
    W2K_SLIST_HDR *h = (W2K_SLIST_HDR *)ListHead;
    PSLIST_ENTRY first = h->Next;
    h->Next = NULL;
    h->Depth = 0;
    h->Sequence++;
    LeaveCriticalSection(&g_slist_cs);
    return first;
}

USHORT WINAPI W2K_QueryDepthSList(PSLIST_HEADER ListHead) {
    return ListHead ? ((W2K_SLIST_HDR *)ListHead)->Depth : 0;
}

// ---- Misc XP APIs ----
WORD WINAPI W2K_RtlCaptureStackBackTrace(DWORD FramesToSkip, DWORD FramesToCapture, PVOID *BackTrace, PDWORD BackTraceHash) {
    (void)FramesToSkip; (void)FramesToCapture; (void)BackTrace;
    if (BackTraceHash) *BackTraceHash = 0;
    return 0;
}

BOOL WINAPI W2K_ConvertFiberToThread(void) {
    return TRUE;
}

static WCHAR g_dll_dir[MAX_PATH] = { 0 };
DWORD WINAPI W2K_GetDllDirectoryW(DWORD nBufferLength, LPWSTR lpBuffer) {
    DWORD len = (DWORD)lstrlenW(g_dll_dir);
    if (!lpBuffer || nBufferLength <= len) return len + 1;
    lstrcpyW(lpBuffer, g_dll_dir);
    return len;
}

BOOL WINAPI W2K_SetDllDirectoryW(LPCWSTR lpPathName) {
    if (!lpPathName) g_dll_dir[0] = 0;
    else lstrcpynW(g_dll_dir, lpPathName, MAX_PATH);
    return TRUE;
}

PVOID WINAPI W2K_AddVectoredExceptionHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler) {
    (void)First;
    return (PVOID)Handler;
}

ULONG WINAPI W2K_RemoveVectoredExceptionHandler(PVOID Handle) {
    (void)Handle;
    return 1;
}

// ---- Vista+ Sync APIs (CriticalSectionEx, SRWLock, CV, InitOnce) ----
BOOL WINAPI W2K_InitializeCriticalSectionEx(LPCRITICAL_SECTION lpCriticalSection, DWORD dwSpinCount, DWORD Flags) {
    (void)Flags;
    return InitializeCriticalSectionAndSpinCount(lpCriticalSection, dwSpinCount);
}

// SRWLock bit layout: bit 0 (1) = exclusive held, bits 1..30 (val >> 1) = shared reader count
VOID WINAPI W2K_InitializeSRWLock(PSRWLOCK SRWLock) {
    if (SRWLock) SRWLock->Ptr = NULL;
}

VOID WINAPI W2K_AcquireSRWLockExclusive(PSRWLOCK SRWLock) {
    int spins = 0;
    while (InterlockedCompareExchange((volatile LONG *)&SRWLock->Ptr, 1, 0) != 0) {
        if (spins < 32) { spins++; Sleep(0); }
        else Sleep(1);
    }
}

BOOLEAN WINAPI W2K_TryAcquireSRWLockExclusive(PSRWLOCK SRWLock) {
    return (InterlockedCompareExchange((volatile LONG *)&SRWLock->Ptr, 1, 0) == 0) ? TRUE : FALSE;
}

VOID WINAPI W2K_ReleaseSRWLockExclusive(PSRWLOCK SRWLock) {
    InterlockedExchange((volatile LONG *)&SRWLock->Ptr, 0);
}

VOID WINAPI W2K_AcquireSRWLockShared(PSRWLOCK SRWLock) {
    int spins = 0;
    for (;;) {
        LONG cur = (LONG)SRWLock->Ptr;
        if ((cur & 1) == 0) {
            if (InterlockedCompareExchange((volatile LONG *)&SRWLock->Ptr, cur + 2, cur) == cur)
                return;
        } else {
            if (spins < 32) { spins++; Sleep(0); }
            else Sleep(1);
        }
    }
}

BOOLEAN WINAPI W2K_TryAcquireSRWLockShared(PSRWLOCK SRWLock) {
    for (;;) {
        LONG cur = (LONG)SRWLock->Ptr;
        if (cur & 1) return FALSE;
        if (InterlockedCompareExchange((volatile LONG *)&SRWLock->Ptr, cur + 2, cur) == cur)
            return TRUE;
    }
}

VOID WINAPI W2K_ReleaseSRWLockShared(PSRWLOCK SRWLock) {
    for (;;) {
        LONG cur = (LONG)SRWLock->Ptr;
        if (cur < 2) return;
        if (InterlockedCompareExchange((volatile LONG *)&SRWLock->Ptr, cur - 2, cur) == cur)
            return;
    }
}

VOID WINAPI W2K_InitializeConditionVariable(PCONDITION_VARIABLE ConditionVariable) {
    if (ConditionVariable) ConditionVariable->Ptr = NULL;
}

BOOL WINAPI W2K_SleepConditionVariableSRW(PCONDITION_VARIABLE ConditionVariable, PSRWLOCK SRWLock, DWORD dwMilliseconds, ULONG Flags) {
    int shared = (Flags & CONDITION_VARIABLE_LOCKMODE_SHARED) != 0;
    ensure_init();
    EnterCriticalSection(&g_cv_cs);
    int idx = -1;
    for (int i = 0; i < MAX_CV_WAITERS; i++) if (!g_waiters[i].in_use) { idx = i; break; }
    HANDLE hEv = NULL;
    if (idx >= 0) {
        if (!g_waiters[idx].hEvent) g_waiters[idx].hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
        else ResetEvent(g_waiters[idx].hEvent);
        g_waiters[idx].cv = ConditionVariable;
        g_waiters[idx].waiting = 1;
        g_waiters[idx].in_use = 1;
        hEv = g_waiters[idx].hEvent;
    }
    LeaveCriticalSection(&g_cv_cs);
    if (shared) W2K_ReleaseSRWLockShared(SRWLock);
    else W2K_ReleaseSRWLockExclusive(SRWLock);
    DWORD r = WAIT_TIMEOUT;
    if (hEv) {
        r = WaitForSingleObject(hEv, dwMilliseconds);
        EnterCriticalSection(&g_cv_cs);
        g_waiters[idx].waiting = 0;
        g_waiters[idx].in_use = 0;
        g_waiters[idx].cv = NULL;
        LeaveCriticalSection(&g_cv_cs);
    } else {
        Sleep(dwMilliseconds == INFINITE ? 1 : dwMilliseconds);
    }
    if (shared) W2K_AcquireSRWLockShared(SRWLock);
    else W2K_AcquireSRWLockExclusive(SRWLock);
    if (r == WAIT_OBJECT_0) return TRUE;
    SetLastError(ERROR_TIMEOUT);
    return FALSE;
}

BOOL WINAPI W2K_SleepConditionVariableCS(PCONDITION_VARIABLE ConditionVariable, PCRITICAL_SECTION CriticalSection, DWORD dwMilliseconds) {
    ensure_init();
    EnterCriticalSection(&g_cv_cs);
    int idx = -1;
    for (int i = 0; i < MAX_CV_WAITERS; i++) if (!g_waiters[i].in_use) { idx = i; break; }
    HANDLE hEv = NULL;
    if (idx >= 0) {
        if (!g_waiters[idx].hEvent) g_waiters[idx].hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
        else ResetEvent(g_waiters[idx].hEvent);
        g_waiters[idx].cv = ConditionVariable;
        g_waiters[idx].waiting = 1;
        g_waiters[idx].in_use = 1;
        hEv = g_waiters[idx].hEvent;
    }
    LeaveCriticalSection(&g_cv_cs);
    LeaveCriticalSection(CriticalSection);
    DWORD r = WAIT_TIMEOUT;
    if (hEv) {
        r = WaitForSingleObject(hEv, dwMilliseconds);
        EnterCriticalSection(&g_cv_cs);
        g_waiters[idx].waiting = 0;
        g_waiters[idx].in_use = 0;
        g_waiters[idx].cv = NULL;
        LeaveCriticalSection(&g_cv_cs);
    } else {
        Sleep(dwMilliseconds == INFINITE ? 1 : dwMilliseconds);
    }
    EnterCriticalSection(CriticalSection);
    if (r == WAIT_OBJECT_0) return TRUE;
    SetLastError(ERROR_TIMEOUT);
    return FALSE;
}

VOID WINAPI W2K_WakeConditionVariable(PCONDITION_VARIABLE ConditionVariable) {
    ensure_init();
    EnterCriticalSection(&g_cv_cs);
    for (int i = 0; i < MAX_CV_WAITERS; i++) {
        if (g_waiters[i].waiting && g_waiters[i].cv == ConditionVariable) {
            g_waiters[i].waiting = 0; g_waiters[i].cv = NULL;
            SetEvent(g_waiters[i].hEvent);
            break;
        }
    }
    LeaveCriticalSection(&g_cv_cs);
}

VOID WINAPI W2K_WakeAllConditionVariable(PCONDITION_VARIABLE ConditionVariable) {
    ensure_init();
    EnterCriticalSection(&g_cv_cs);
    for (int i = 0; i < MAX_CV_WAITERS; i++) {
        if (g_waiters[i].waiting && g_waiters[i].cv == ConditionVariable) {
            g_waiters[i].waiting = 0; g_waiters[i].cv = NULL;
            SetEvent(g_waiters[i].hEvent);
        }
    }
    LeaveCriticalSection(&g_cv_cs);
}

BOOL WINAPI W2K_InitOnceBeginInitialize(LPINIT_ONCE lpInitOnce, DWORD dwFlags, PBOOL fPending, LPVOID *lpContext) {
    if (!lpInitOnce || !fPending) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (;;) {
        LONG v = (LONG)lpInitOnce->Ptr;
        if ((v & 3) == 2) {
            *fPending = FALSE;
            if (lpContext) *lpContext = (LPVOID)(v & ~3);
            return TRUE;
        }
        if (dwFlags & INIT_ONCE_CHECK_ONLY) { SetLastError(ERROR_GEN_FAILURE); return FALSE; }
        if (v == 0) {
            if (InterlockedCompareExchange((volatile LONG *)&lpInitOnce->Ptr, 1, 0) == 0) {
                *fPending = TRUE;
                return TRUE;
            }
        } else {
            Sleep(1);
        }
    }
}

BOOL WINAPI W2K_InitOnceComplete(LPINIT_ONCE lpInitOnce, DWORD dwFlags, LPVOID lpContext) {
    if (!lpInitOnce) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (dwFlags & INIT_ONCE_INIT_FAILED) {
        InterlockedExchange((volatile LONG *)&lpInitOnce->Ptr, 0);
        return TRUE;
    }
    InterlockedExchange((volatile LONG *)&lpInitOnce->Ptr, ((LONG)lpContext & ~3) | 2);
    return TRUE;
}

BOOL WINAPI W2K_InitOnceExecuteOnce(PINIT_ONCE InitOnce, PINIT_ONCE_FN InitFn, PVOID Parameter, LPVOID *Context) {
    BOOL pending = FALSE;
    if (!W2K_InitOnceBeginInitialize(InitOnce, 0, &pending, Context)) return FALSE;
    if (!pending) return TRUE;
    LPVOID ctx = NULL;
    BOOL ok = InitFn ? InitFn(InitOnce, Parameter, &ctx) : TRUE;
    W2K_InitOnceComplete(InitOnce, ok ? 0 : INIT_ONCE_INIT_FAILED, ctx);
    if (ok && Context) *Context = ctx;
    return ok;
}

// ---- Additional XP/Vista APIs for ark.dll / Camera.dll / WeChatApp.exe / qbcore.dll ----
BOOL WINAPI W2K_IsWow64Process(HANDLE hProcess, PBOOL Wow64Process) {
    (void)hProcess;
    if (Wow64Process) *Wow64Process = FALSE;
    return TRUE;
}

LONG WINAPI W2K_GetUserGeoID(DWORD GeoClass) {
    (void)GeoClass;
    return 45; // China
}

int WINAPI W2K_GetGeoInfoW(LONG Location, DWORD GeoType, LPWSTR lpGeoData, int cchData, LANGID LangId) {
    (void)Location; (void)LangId;
    const WCHAR *val = (GeoType == 4) ? L"CN" : (GeoType == 5) ? L"CHN" : L"CN";
    int len = lstrlenW(val) + 1;
    if (!lpGeoData || cchData == 0) return len;
    if (cchData < len) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    lstrcpyW(lpGeoData, val);
    return len;
}

BOOL WINAPI W2K_TzSpecificLocalTimeToSystemTime(const TIME_ZONE_INFORMATION *lpTzi, const SYSTEMTIME *lpLocalTime, LPSYSTEMTIME lpUniversalTime) {
    if (!lpLocalTime || !lpUniversalTime) return FALSE;
    TIME_ZONE_INFORMATION tzi;
    if (!lpTzi) {
        GetTimeZoneInformation(&tzi);
        lpTzi = &tzi;
    }
    FILETIME ft;
    if (!SystemTimeToFileTime(lpLocalTime, &ft)) return FALSE;
    ULARGE_INTEGER ui;
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    LONGLONG bias_100ns = (LONGLONG)lpTzi->Bias * 60LL * 10000000LL;
    ui.QuadPart = (ULONGLONG)((LONGLONG)ui.QuadPart + bias_100ns);
    ft.dwLowDateTime = ui.LowPart;
    ft.dwHighDateTime = ui.HighPart;
    return FileTimeToSystemTime(&ft, lpUniversalTime);
}

int WINAPI W2K_GetLocaleInfoEx(LPCWSTR lpLocaleName, LCTYPE LCType, LPWSTR lpLCData, int cchData) {
    (void)lpLocaleName;
    return GetLocaleInfoW(LOCALE_USER_DEFAULT, LCType, lpLCData, cchData);
}

int WINAPI W2K_GetDateFormatEx(LPCWSTR lpLocaleName, DWORD dwFlags, const SYSTEMTIME *lpDate, LPCWSTR lpFormat, LPWSTR lpDateStr, int cchDate, LPCWSTR lpCalendar) {
    (void)lpLocaleName; (void)lpCalendar;
    return GetDateFormatW(LOCALE_USER_DEFAULT, dwFlags, lpDate, lpFormat, lpDateStr, cchDate);
}

int WINAPI W2K_GetTimeFormatEx(LPCWSTR lpLocaleName, DWORD dwFlags, const SYSTEMTIME *lpTime, LPCWSTR lpFormat, LPWSTR lpTimeStr, int cchTime) {
    (void)lpLocaleName;
    return GetTimeFormatW(LOCALE_USER_DEFAULT, dwFlags, lpTime, lpFormat, lpTimeStr, cchTime);
}

int WINAPI W2K_GetNumberFormatEx(LPCWSTR lpLocaleName, DWORD dwFlags, LPCWSTR lpValue, const NUMBERFMTW *lpFormat, LPWSTR lpNumberStr, int cchNumber) {
    (void)lpLocaleName;
    return GetNumberFormatW(LOCALE_USER_DEFAULT, dwFlags, lpValue, lpFormat, lpNumberStr, cchNumber);
}

int WINAPI W2K_GetCurrencyFormatEx(LPCWSTR lpLocaleName, DWORD dwFlags, LPCWSTR lpValue, const CURRENCYFMTW *lpFormat, LPWSTR lpCurrencyStr, int cchCurrency) {
    (void)lpLocaleName;
    return GetCurrencyFormatW(LOCALE_USER_DEFAULT, dwFlags, lpValue, lpFormat, lpCurrencyStr, cchCurrency);
}

int WINAPI W2K_LCMapStringEx(LPCWSTR lpLocaleName, DWORD dwMapFlags, LPCWSTR lpSrcStr, int cchSrc, LPWSTR lpDestStr, int cchDest, LPVOID lpVersionInformation, LPVOID lpReserved, LPARAM sortHandle) {
    (void)lpLocaleName; (void)lpVersionInformation; (void)lpReserved; (void)sortHandle;
    return LCMapStringW(LOCALE_USER_DEFAULT, dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest);
}

int WINAPI W2K_ResolveLocaleName(LPCWSTR lpNameToResolve, LPWSTR lpLocaleName, int cchLocaleName) {
    const WCHAR *src = (lpNameToResolve && lpNameToResolve[0]) ? lpNameToResolve : L"zh-CN";
    int len = lstrlenW(src) + 1;
    if (!lpLocaleName || cchLocaleName == 0) return len;
    if (cchLocaleName < len) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    lstrcpyW(lpLocaleName, src);
    return len;
}

BOOL WINAPI W2K_AttachConsole(DWORD dwProcessId) {
    (void)dwProcessId;
    SetLastError(ERROR_INVALID_HANDLE);
    return FALSE;
}

BOOL WINAPI W2K_IsProcessInJob(HANDLE ProcessHandle, HANDLE JobHandle, PBOOL Result) {
    (void)ProcessHandle; (void)JobHandle;
    if (Result) *Result = FALSE;
    return TRUE;
}

BOOL WINAPI W2K_SetThreadErrorMode(DWORD dwNewMode, LPDWORD lpOldMode) {
    UINT old = SetErrorMode(dwNewMode);
    if (lpOldMode) *lpOldMode = (DWORD)old;
    return TRUE;
}

typedef struct {
    LONG ExitStatus;
    PVOID TebBaseAddress;
    DWORD UniqueProcess;
    DWORD UniqueThread;
    ULONG_PTR AffinityMask;
    LONG Priority;
    LONG BasePriority;
} W2K_TBI;

typedef LONG (WINAPI *PFN_NtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);

DWORD WINAPI W2K_GetThreadId(HANDLE Thread) {
    if (Thread == GetCurrentThread()) return GetCurrentThreadId();
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    if (hNt) {
        PFN_NtQueryInformationThread pfn = (PFN_NtQueryInformationThread)GetProcAddress(hNt, "NtQueryInformationThread");
        if (pfn) {
            W2K_TBI tbi;
            memset(&tbi, 0, sizeof(tbi));
            if (pfn(Thread, 0, &tbi, sizeof(tbi), NULL) == 0) return tbi.UniqueThread;
        }
    }
    return 0;
}

BOOL WINAPI W2K_GetProductInfo(DWORD dwOSMajor, DWORD dwOSMinor, DWORD dwSpMajor, DWORD dwSpMinor, PDWORD pdwReturnedProductType) {
    (void)dwOSMajor; (void)dwOSMinor; (void)dwSpMajor; (void)dwSpMinor;
    if (pdwReturnedProductType) *pdwReturnedProductType = 1;
    return TRUE;
}

VOID WINAPI W2K_RtlCaptureContext(PCONTEXT ContextRecord) {
    if (!ContextRecord) return;
    memset(ContextRecord, 0, sizeof(CONTEXT));
    ContextRecord->ContextFlags = CONTEXT_FULL;
}

BOOL WINAPI W2K_QueryThreadCycleTime(HANDLE ThreadHandle, PULONG64 CycleTime) {
    if (!CycleTime) return FALSE;
    FILETIME ct, et, kt, ut;
    if (GetThreadTimes(ThreadHandle, &ct, &et, &kt, &ut)) {
        ULARGE_INTEGER k, u;
        k.LowPart = kt.dwLowDateTime; k.HighPart = kt.dwHighDateTime;
        u.LowPart = ut.dwLowDateTime; u.HighPart = ut.dwHighDateTime;
        *CycleTime = (k.QuadPart + u.QuadPart) * 100ULL;
        return TRUE;
    }
    *CycleTime = 0;
    return TRUE;
}

BOOL WINAPI W2K_K32QueryWorkingSetEx(HANDLE hProcess, PVOID pv, DWORD cb) {
    (void)hProcess; (void)pv; (void)cb;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI W2K_InitializeProcThreadAttributeList(LPVOID lpAttributeList, DWORD dwAttributeCount, DWORD dwFlags, PSIZE_T lpSize) {
    (void)dwAttributeCount; (void)dwFlags;
    if (!lpSize) return FALSE;
    if (!lpAttributeList || *lpSize < 16) {
        *lpSize = 16;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    memset(lpAttributeList, 0, 16);
    return TRUE;
}

BOOL WINAPI W2K_UpdateProcThreadAttribute(LPVOID lpAttributeList, DWORD dwFlags, DWORD_PTR Attribute, PVOID lpValue, SIZE_T cbSize, PVOID lpPreviousValue, PSIZE_T lpReturnSize) {
    (void)lpAttributeList; (void)dwFlags; (void)Attribute; (void)lpValue; (void)cbSize; (void)lpPreviousValue; (void)lpReturnSize;
    return TRUE;
}

VOID WINAPI W2K_DeleteProcThreadAttributeList(LPVOID lpAttributeList) {
    (void)lpAttributeList;
}

// ---- Dynamic GetProcAddress fallback to our shims ----
static HMODULE g_self_hmod = NULL;

static FARPROC lookup_shim_export(const char *shim_dll, LPCSTR proc_name) {
    HMODULE h = GetModuleHandleA(shim_dll);
    if (!h) h = LoadLibraryA(shim_dll);
    if (!h) return NULL;
    return GetProcAddress(h, proc_name);
}

// ---- In-memory fix for Win2000 USER32!UserCallWinProc bug ----
// Win2000 UserCallWinProc does: push 0xDCBAABCD; push esi; call WndProc; ...; add esp, 8 (forgets pop esi!)
// When TSSafeEdit.dat's WndProc clobbers ESI on WM_LBUTTONDOWN, DispatchMessageWorker crashes at mov [esi], eax.
// Patching "83 C4 08 5D C2 14 00" -> "5E 5A 90 5D C2 14 00" (pop esi; pop edx; nop) in-memory fixes it cleanly!
static LONG g_u32_fixed = 0;

static void fix_win2k_user32_esi(void) {
    if (g_u32_fixed) return;
    HMODULE hU32 = GetModuleHandleA("user32.dll");
    if (!hU32) return;
    if (InterlockedCompareExchange(&g_u32_fixed, 1, 0) != 0) return;

    BYTE *base = (BYTE *)hU32;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(base + dos->e_lfanew);
    DWORD code_sz = nt->OptionalHeader.SizeOfCode;
    BYTE *p = base + nt->OptionalHeader.BaseOfCode;
    if (code_sz < 64 || code_sz > 0x200000) return;

    for (DWORD i = 0; i + 64 < code_sz; i++) {
        // Match: 68 CD AB BA DC 56  (push 0xDCBAABCD; push esi)
        if (p[i] == 0x68 && p[i+1] == 0xCD && p[i+2] == 0xAB &&
            p[i+3] == 0xBA && p[i+4] == 0xDC && p[i+5] == 0x56) {
            for (DWORD j = 20; j < 64 && i + j + 7 <= code_sz; j++) {
                // Match: 83 C4 08 5D C2 14 00  (add esp, 8; pop ebp; ret 14h)
                if (p[i+j] == 0x83 && p[i+j+1] == 0xC4 && p[i+j+2] == 0x08 &&
                    p[i+j+3] == 0x5D && p[i+j+4] == 0xC2 && p[i+j+5] == 0x14 && p[i+j+6] == 0x00) {
                    DWORD oldp = 0;
                    if (VirtualProtect(p + i + j, 3, PAGE_EXECUTE_READWRITE, &oldp)) {
                        p[i+j]   = 0x5E; // pop esi
                        p[i+j+1] = 0x5A; // pop edx
                        p[i+j+2] = 0x90; // nop
                        VirtualProtect(p + i + j, 3, oldp, &oldp);
                        FlushInstructionCache(GetCurrentProcess(), p + i + j, 3);
                    }
                    return;
                }
            }
        }
    }
}

FARPROC WINAPI W2K_GetProcAddress(HMODULE hModule, LPCSTR lpProcName) {
    if (!g_u32_fixed) fix_win2k_user32_esi();
    // Win2000 ntdll!RtlCaptureStackBackTrace crashes if BackTraceHash == NULL!
    if (lpProcName && ((ULONG_PTR)lpProcName > 0xFFFF) &&
        lstrcmpA(lpProcName, "RtlCaptureStackBackTrace") == 0) {
        return (FARPROC)W2K_RtlCaptureStackBackTrace;
    }
    FARPROC p = GetProcAddress(hModule, lpProcName);
    if (p) return p;
    if (!lpProcName || ((ULONG_PTR)lpProcName <= 0xFFFF)) return NULL;

    // 1. If querying kernel32.dll, check our own w2k_k32.dll exports
    if (g_self_hmod && hModule == GetModuleHandleA("kernel32.dll")) {
        p = GetProcAddress(g_self_hmod, lpProcName);
        if (p) return p;
    }

    // 2. Fallback for commonly GetProcAddress'd XP/Vista APIs in other system DLLs
    if (lstrcmpA(lpProcName, "SystemFunction036") == 0 ||
        lstrcmpA(lpProcName, "RegGetValueW") == 0 ||
        lstrcmpA(lpProcName, "EventRegister") == 0 ||
        lstrcmpA(lpProcName, "EventUnregister") == 0 ||
        lstrcmpA(lpProcName, "EventWrite") == 0) {
        return lookup_shim_export("w2k_adv.dll", lpProcName);
    }
    if (lstrcmpA(lpProcName, "WTSRegisterSessionNotification") == 0 ||
        lstrcmpA(lpProcName, "WTSUnRegisterSessionNotification") == 0) {
        return lookup_shim_export("w2kwts.dll", lpProcName);
    }
    if (lstrcmpA(lpProcName, "GetAddrInfoW") == 0 ||
        lstrcmpA(lpProcName, "FreeAddrInfoW") == 0 ||
        lstrcmpA(lpProcName, "GetNameInfoW") == 0 ||
        lstrcmpA(lpProcName, "getaddrinfo") == 0 ||
        lstrcmpA(lpProcName, "freeaddrinfo") == 0 ||
        lstrcmpA(lpProcName, "getnameinfo") == 0 ||
        lstrcmpA(lpProcName, "inet_pton") == 0 ||
        lstrcmpA(lpProcName, "inet_ntop") == 0) {
        return lookup_shim_export("w2kws2.dll", lpProcName);
    }
    if (lstrcmpA(lpProcName, "GetAdaptersAddresses") == 0 ||
        lstrcmpA(lpProcName, "CancelIPChangeNotify") == 0) {
        return lookup_shim_export("w2k_iph.dll", lpProcName);
    }
    if (lstrcmpA(lpProcName, "PrintWindow") == 0) {
        return lookup_shim_export("w2ku32.dll", lpProcName);
    }
    if (lstrcmpA(lpProcName, "ImmDisableTextFrameService") == 0) {
        return lookup_shim_export("w2kim.dll", lpProcName);
    }
    if (lstrcmpA(lpProcName, "GetPerformanceInfo") == 0 ||
        lstrcmpA(lpProcName, "GetProcessImageFileNameW") == 0) {
        return lookup_shim_export("w2kps.dll", lpProcName);
    }
    if (lstrcmpA(lpProcName, "SHCreateShellItem") == 0) {
        return lookup_shim_export("w2k_shl.dll", lpProcName);
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return NULL;
}

// ---- SteamXP additional kernel32 APIs ----
int WINAPI W2K_GetGeoInfoA(LONG Location, DWORD GeoType, LPSTR lpGeoData, int cchData, LANGID LangId) {
    (void)Location; (void)LangId;
    const char *val = "US";
    if (GeoType == 4 /*GEO_ISO2*/) val = "US";
    else if (GeoType == 5 /*GEO_ISO3*/) val = "USA";
    else if (GeoType == 8 /*GEO_FRIENDLYNAME*/ || GeoType == 9 /*GEO_OFFICIALNAME*/) val = "United States";
    int len = lstrlenA(val) + 1;
    if (cchData == 0) return len;
    if (!lpGeoData || cchData < len) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    lstrcpynA(lpGeoData, val, cchData);
    return len;
}

BOOL WINAPI W2K_GetVolumePathNamesForVolumeNameW(LPCWSTR lpszVolumeName, LPWCH lpszVolumePathNames, DWORD cchBufferLength, PDWORD lpcchReturnLength) {
    (void)lpszVolumeName; (void)lpszVolumePathNames; (void)cchBufferLength;
    if (lpcchReturnLength) *lpcchReturnLength = 0;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

// ---- Global IOCP socket tracking for w2kws2 ConnectEx / DisconnectEx ----
#define W2K_IOCP_SLOTS 512
typedef struct {
    HANDLE sock;
    HANDLE iocp;
    ULONG_PTR key;
} W2kIocpEntry;

static CRITICAL_SECTION g_iocp_cs;
static LONG g_iocp_init = 0;
static W2kIocpEntry g_iocp_tab[W2K_IOCP_SLOTS];

static void ensure_iocp_cs(void) {
    if (InterlockedCompareExchange(&g_iocp_init, 1, 0) == 0) {
        InitializeCriticalSection(&g_iocp_cs);
        InterlockedExchange(&g_iocp_init, 2);
    } else {
        while (g_iocp_init != 2) Sleep(0);
    }
}

HANDLE WINAPI W2K_CreateIoCompletionPort(HANDLE FileHandle, HANDLE ExistingCompletionPort, ULONG_PTR CompletionKey, DWORD NumberOfConcurrentThreads) {
    HANDLE ret = CreateIoCompletionPort(FileHandle, ExistingCompletionPort, CompletionKey, NumberOfConcurrentThreads);
    if (ret && FileHandle != INVALID_HANDLE_VALUE && ExistingCompletionPort != NULL) {
        ensure_iocp_cs();
        EnterCriticalSection(&g_iocp_cs);
        int free_idx = -1;
        for (int i = 0; i < W2K_IOCP_SLOTS; i++) {
            if (g_iocp_tab[i].sock == FileHandle) { free_idx = i; break; }
            if (free_idx < 0 && g_iocp_tab[i].sock == NULL) free_idx = i;
        }
        if (free_idx < 0) free_idx = (int)(((ULONG_PTR)FileHandle >> 2) % W2K_IOCP_SLOTS);
        g_iocp_tab[free_idx].sock = FileHandle;
        g_iocp_tab[free_idx].iocp = ret;
        g_iocp_tab[free_idx].key = CompletionKey;
        LeaveCriticalSection(&g_iocp_cs);
    }
    return ret;
}

BOOL WINAPI W2K_LookupSockIocp(HANDLE sock, HANDLE *pIocp, ULONG_PTR *pKey) {
    if (pIocp) *pIocp = NULL;
    if (pKey) *pKey = 0;
    if (g_iocp_init != 2) return FALSE;
    BOOL found = FALSE;
    EnterCriticalSection(&g_iocp_cs);
    for (int i = 0; i < W2K_IOCP_SLOTS; i++) {
        if (g_iocp_tab[i].sock == sock) {
            if (pIocp) *pIocp = g_iocp_tab[i].iocp;
            if (pKey) *pKey = g_iocp_tab[i].key;
            found = TRUE;
            break;
        }
    }
    LeaveCriticalSection(&g_iocp_cs);
    return found;
}

void WINAPI W2K_ForgetSockIocp(HANDLE sock) {
    if (g_iocp_init != 2) return;
    EnterCriticalSection(&g_iocp_cs);
    for (int i = 0; i < W2K_IOCP_SLOTS; i++) {
        if (g_iocp_tab[i].sock == sock) {
            g_iocp_tab[i].sock = NULL;
            g_iocp_tab[i].iocp = NULL;
            g_iocp_tab[i].key = 0;
        }
    }
    LeaveCriticalSection(&g_iocp_cs);
}

// ---- Vista/Win7 APIs for SteamW7 & CEF 85 ----
int WINAPI W2K_CompareStringEx(LPCWSTR lpLocaleName, DWORD dwCmpFlags, LPCWCH lpString1, int cchCount1, LPCWCH lpString2, int cchCount2, PVOID lpVersionInformation, LPVOID lpReserved, LPARAM lParam) {
    (void)lpLocaleName; (void)lpVersionInformation; (void)lpReserved; (void)lParam;
    return CompareStringW(LOCALE_USER_DEFAULT, dwCmpFlags, lpString1, cchCount1, lpString2, cchCount2);
}

HANDLE WINAPI W2K_CreateEventExW(LPSECURITY_ATTRIBUTES lpEventAttributes, LPCWSTR lpName, DWORD dwFlags, DWORD dwDesiredAccess) {
    (void)dwDesiredAccess;
    return CreateEventW(lpEventAttributes, (dwFlags & 1) ? TRUE : FALSE, (dwFlags & 2) ? TRUE : FALSE, lpName);
}

HANDLE WINAPI W2K_CreateSemaphoreExW(LPSECURITY_ATTRIBUTES lpSemaphoreAttributes, LONG lInitialCount, LONG lMaximumCount, LPCWSTR lpName, DWORD dwFlags, DWORD dwDesiredAccess) {
    (void)dwFlags; (void)dwDesiredAccess;
    return CreateSemaphoreW(lpSemaphoreAttributes, lInitialCount, lMaximumCount, lpName);
}

HANDLE WINAPI W2K_CreateWaitableTimerExW(LPSECURITY_ATTRIBUTES lpTimerAttributes, LPCWSTR lpTimerName, DWORD dwFlags, DWORD dwDesiredAccess) {
    (void)dwDesiredAccess;
    return CreateWaitableTimerW(lpTimerAttributes, (dwFlags & 1) ? TRUE : FALSE, lpTimerName);
}

BOOL WINAPI W2K_SetWaitableTimerEx(HANDLE hTimer, const LARGE_INTEGER *lpDueTime, LONG lPeriod, PTIMERAPCROUTINE pfnCompletionRoutine, LPVOID lpArgToCompletionRoutine, PVOID WakeContext, ULONG TolerableDelay) {
    (void)WakeContext; (void)TolerableDelay;
    return SetWaitableTimer(hTimer, lpDueTime, lPeriod, pfnCompletionRoutine, lpArgToCompletionRoutine, FALSE);
}

UINT WINAPI W2K_GetErrorMode(void) {
    UINT m = SetErrorMode(0);
    SetErrorMode(m);
    return m;
}

BOOL WINAPI W2K_DebugActiveProcessStop(DWORD dwProcessId) {
    (void)dwProcessId;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

BOOL WINAPI W2K_CheckRemoteDebuggerPresent(HANDLE hProcess, PBOOL pbDebuggerPresent) {
    (void)hProcess;
    if (pbDebuggerPresent) *pbDebuggerPresent = IsDebuggerPresent();
    return TRUE;
}

BOOL WINAPI W2K_CancelIoEx(HANDLE hFile, LPOVERLAPPED lpOverlapped) {
    (void)lpOverlapped;
    return CancelIo(hFile);
}

LPVOID WINAPI W2K_ConvertThreadToFiberEx(LPVOID lpParameter, DWORD dwFlags) {
    (void)dwFlags;
    return ConvertThreadToFiber(lpParameter);
}

HANDLE WINAPI W2K_CreateRemoteThreadEx(HANDLE hProcess, LPSECURITY_ATTRIBUTES lpThreadAttributes, SIZE_T dwStackSize, LPTHREAD_START_ROUTINE lpStartAddress, LPVOID lpParameter, DWORD dwCreationFlags, PVOID lpAttributeList, LPDWORD lpThreadId) {
    (void)lpAttributeList;
    return CreateRemoteThread(hProcess, lpThreadAttributes, dwStackSize, lpStartAddress, lpParameter, dwCreationFlags, lpThreadId);
}

BOOLEAN WINAPI W2K_CreateSymbolicLinkW(LPCWSTR lpSymlinkFileName, LPCWSTR lpTargetFileName, DWORD dwFlags) {
    (void)lpSymlinkFileName; (void)lpTargetFileName; (void)dwFlags;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

void WINAPI W2K_FlushProcessWriteBuffers(void) {
    static volatile LONG dummy = 0;
    InterlockedExchange(&dummy, 0);
}

DWORD WINAPI W2K_GetCurrentProcessorNumber(void) {
    return 0;
}

DWORD WINAPI W2K_GetDynamicTimeZoneInformation(PVOID pTimeZoneInformation) {
    if (!pTimeZoneInformation) return TIME_ZONE_ID_INVALID;
    volatile BYTE *p = (volatile BYTE *)pTimeZoneInformation;
    for (int i = 0; i < 432; i++) p[i] = 0;
    return GetTimeZoneInformation((LPTIME_ZONE_INFORMATION)pTimeZoneInformation);
}

BOOL WINAPI W2K_GetFileInformationByHandleEx(HANDLE hFile, int FileInformationClass, LPVOID lpFileInformation, DWORD dwBufferSize) {
    if (!lpFileInformation) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (FileInformationClass == 2 /*FileNameInfo*/) {
        typedef LONG (NTAPI *PFN_NtQueryInformationFile)(HANDLE, PVOID, PVOID, ULONG, ULONG);
        HMODULE hNt = GetModuleHandleA("ntdll.dll");
        PFN_NtQueryInformationFile pNtQIF = hNt ? (PFN_NtQueryInformationFile)GetProcAddress(hNt, "NtQueryInformationFile") : NULL;
        if (!pNtQIF || dwBufferSize < 8) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        ULONG_PTR iosb[2] = { 0, 0 };
        LONG st = pNtQIF(hFile, iosb, lpFileInformation, dwBufferSize, 9 /*FileNameInformation*/);
        if (st == 0) {
            ULONG byteLen = *(ULONG *)lpFileInformation;
            if (4 + byteLen + 2 <= dwBufferSize) {
                *(WCHAR *)((BYTE *)lpFileInformation + 4 + byteLen) = 0;
            }
            return TRUE;
        }
        SetLastError((st == (LONG)0x80000005L) ? ERROR_MORE_DATA : ERROR_INVALID_FUNCTION);
        return FALSE;
    }
    BY_HANDLE_FILE_INFORMATION bhfi;
    if (!GetFileInformationByHandle(hFile, &bhfi)) return FALSE;
    if (FileInformationClass == 0 /*FileBasicInfo*/ && dwBufferSize >= 40) {
        DWORD *d = (DWORD *)lpFileInformation;
        d[0] = bhfi.ftCreationTime.dwLowDateTime;   d[1] = bhfi.ftCreationTime.dwHighDateTime;
        d[2] = bhfi.ftLastAccessTime.dwLowDateTime; d[3] = bhfi.ftLastAccessTime.dwHighDateTime;
        d[4] = bhfi.ftLastWriteTime.dwLowDateTime;  d[5] = bhfi.ftLastWriteTime.dwHighDateTime;
        d[6] = bhfi.ftLastWriteTime.dwLowDateTime;  d[7] = bhfi.ftLastWriteTime.dwHighDateTime;
        d[8] = bhfi.dwFileAttributes;               d[9] = 0;
        return TRUE;
    }
    if (FileInformationClass == 1 /*FileStandardInfo*/ && dwBufferSize >= 24) {
        DWORD *d = (DWORD *)lpFileInformation;
        d[0] = bhfi.nFileSizeLow; d[1] = bhfi.nFileSizeHigh;
        d[2] = bhfi.nFileSizeLow; d[3] = bhfi.nFileSizeHigh;
        d[4] = bhfi.nNumberOfLinks;
        BYTE *b = (BYTE *)&d[5];
        b[0] = 0; b[1] = (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0; b[2] = 0; b[3] = 0;
        return TRUE;
    }
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

BOOL WINAPI W2K_SetFileInformationByHandle(HANDLE hFile, int FileInformationClass, LPVOID lpFileInformation, DWORD dwBufferSize) {
    if (FileInformationClass == 0 /*FileBasicInfo*/ && lpFileInformation && dwBufferSize >= 40) {
        const FILETIME *ft = (const FILETIME *)lpFileInformation;
        return SetFileTime(hFile, &ft[0], &ft[1], &ft[2]);
    }
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

DWORD WINAPI W2K_GetFinalPathNameByHandleW(HANDLE hFile, LPWSTR lpszFilePath, DWORD cchFilePath, DWORD dwFlags) {
    (void)hFile; (void)lpszFilePath; (void)cchFilePath; (void)dwFlags;
    SetLastError(ERROR_NOT_SUPPORTED);
    return 0;
}

BOOL WINAPI W2K_GetLogicalProcessorInformationEx(int RelationshipType, PVOID Buffer, PDWORD ReturnedLength) {
    (void)RelationshipType; (void)Buffer;
    if (ReturnedLength) *ReturnedLength = 0;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

BOOL WINAPI W2K_EnumSystemLocalesEx(PVOID lpLocaleEnumProcEx, DWORD dwFlags, LPARAM lParam, LPVOID lpReserved) {
    (void)lpLocaleEnumProcEx; (void)dwFlags; (void)lParam; (void)lpReserved;
    return TRUE;
}

BOOL WINAPI W2K_GetThreadPreferredUILanguages(DWORD dwFlags, PULONG pulNumLanguages, PZZWSTR pwszLanguagesBuffer, PULONG pcchLanguagesBuffer) {
    (void)dwFlags;
    const WCHAR *lang = L"zh-CN";
    ULONG need = 7; // "zh-CN\0\0"
    if (pulNumLanguages) *pulNumLanguages = 1;
    if (!pcchLanguagesBuffer) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!pwszLanguagesBuffer || *pcchLanguagesBuffer < need) {
        *pcchLanguagesBuffer = need;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    for (int i = 0; i < 6; i++) pwszLanguagesBuffer[i] = lang[i];
    pwszLanguagesBuffer[6] = 0;
    *pcchLanguagesBuffer = need;
    return TRUE;
}

int WINAPI W2K_GetUserDefaultLocaleName(LPWSTR lpLocaleName, int cchLocaleName) {
    const WCHAR *loc = (GetUserDefaultLangID() == 0x0804) ? L"zh-CN" : L"en-US";
    int len = 6;
    if (!lpLocaleName || cchLocaleName < len) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    for (int i = 0; i < len; i++) lpLocaleName[i] = loc[i];
    return len;
}

int WINAPI W2K_LCIDToLocaleName(LCID Locale, LPWSTR lpName, int cchName, DWORD dwFlags) {
    (void)dwFlags;
    const WCHAR *loc = ((Locale & 0xFFFF) == 0x0804) ? L"zh-CN" : L"en-US";
    int len = 6;
    if (cchName == 0) return len;
    if (!lpName || cchName < len) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    for (int i = 0; i < len; i++) lpName[i] = loc[i];
    return len;
}

LCID WINAPI W2K_LocaleNameToLCID(LPCWSTR lpName, DWORD dwFlags) {
    (void)dwFlags;
    if (!lpName || !lpName[0]) return LOCALE_USER_DEFAULT;
    if ((lpName[0] == L'z' || lpName[0] == L'Z') && (lpName[1] == L'h' || lpName[1] == L'H')) return 0x0804;
    return 0x0409;
}

HANDLE WINAPI W2K_PowerCreateRequest(PVOID Context) { (void)Context; return (HANDLE)1; }
BOOL WINAPI W2K_PowerSetRequest(HANDLE PowerRequest, int RequestType) { (void)PowerRequest; (void)RequestType; return TRUE; }
BOOL WINAPI W2K_PowerClearRequest(HANDLE PowerRequest, int RequestType) { (void)PowerRequest; (void)RequestType; return TRUE; }

BOOL WINAPI W2K_QueryFullProcessImageNameW(HANDLE hProcess, DWORD dwFlags, LPWSTR lpExeName, PDWORD lpdwSize) {
    (void)dwFlags;
    if (!lpExeName || !lpdwSize || *lpdwSize == 0) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (hProcess == GetCurrentProcess() || W2K_GetProcessId(hProcess) == GetCurrentProcessId()) {
        DWORD n = GetModuleFileNameW(NULL, lpExeName, *lpdwSize);
        if (n > 0 && n < *lpdwSize) { *lpdwSize = n; return TRUE; }
    }
    typedef DWORD (WINAPI *PFN_GMFNEW)(HANDLE, HMODULE, LPWSTR, DWORD);
    HMODULE hp = LoadLibraryA("psapi.dll");
    if (hp) {
        PFN_GMFNEW pfn = (PFN_GMFNEW)GetProcAddress(hp, "GetModuleFileNameExW");
        if (pfn) {
            DWORD n = pfn(hProcess, NULL, lpExeName, *lpdwSize);
            if (n > 0 && n < *lpdwSize) { *lpdwSize = n; return TRUE; }
        }
    }
    return FALSE;
}

BOOL WINAPI W2K_QueryUnbiasedInterruptTime(PULONGLONG UnbiasedTime) {
    if (!UnbiasedTime) return FALSE;
    // Approximate in 100ns units without __allmul: ms * 10000 = (ms<<13) + (ms<<10) + (ms<<9) + (ms<<8) + (ms<<4)
    ULONGLONG ms = W2K_GetTickCount64();
    *UnbiasedTime = (ms << 13) + (ms << 10) + (ms << 9) + (ms << 8) + (ms << 4);
    return TRUE;
}

void WINAPI W2K_RaiseFailFastException(PEXCEPTION_RECORD pExceptionRecord, PCONTEXT pContextRecord, DWORD dwFlags) {
    (void)pExceptionRecord; (void)pContextRecord; (void)dwFlags;
    TerminateProcess(GetCurrentProcess(), 0xC0000409);
}

BOOL WINAPI W2K_SetProcessDEPPolicy(DWORD dwFlags) { (void)dwFlags; return TRUE; }

// ---- FLS (backed by TLS) ----
DWORD WINAPI W2K_FlsAlloc(PFLS_CALLBACK_FUNCTION lpCallback) { (void)lpCallback; return TlsAlloc(); }
BOOL WINAPI W2K_FlsSetValue(DWORD dwFlsIndex, PVOID lpFlsData) { return TlsSetValue(dwFlsIndex, lpFlsData); }
PVOID WINAPI W2K_FlsGetValue(DWORD dwFlsIndex) { return TlsGetValue(dwFlsIndex); }
BOOL WINAPI W2K_FlsFree(DWORD dwFlsIndex) { return TlsFree(dwFlsIndex); }

// ---- K32* PSAPI wrappers ----
static FARPROC get_psapi_proc(const char *name) {
    HMODULE h = GetModuleHandleA("psapi.dll");
    if (!h) h = LoadLibraryA("psapi.dll");
    return h ? GetProcAddress(h, name) : NULL;
}

BOOL WINAPI W2K_K32EmptyWorkingSet(HANDLE hProcess) {
    typedef BOOL (WINAPI *F)(HANDLE);
    F f = (F)get_psapi_proc("EmptyWorkingSet");
    return f ? f(hProcess) : FALSE;
}
BOOL WINAPI W2K_K32EnumProcessModules(HANDLE hProcess, HMODULE *lphModule, DWORD cb, LPDWORD lpcbNeeded) {
    typedef BOOL (WINAPI *F)(HANDLE, HMODULE *, DWORD, LPDWORD);
    F f = (F)get_psapi_proc("EnumProcessModules");
    return f ? f(hProcess, lphModule, cb, lpcbNeeded) : FALSE;
}
DWORD WINAPI W2K_K32GetMappedFileNameW(HANDLE hProcess, LPVOID lpv, LPWSTR lpFilename, DWORD nSize) {
    typedef DWORD (WINAPI *F)(HANDLE, LPVOID, LPWSTR, DWORD);
    F f = (F)get_psapi_proc("GetMappedFileNameW");
    return f ? f(hProcess, lpv, lpFilename, nSize) : 0;
}
DWORD WINAPI W2K_K32GetModuleFileNameExW(HANDLE hProcess, HMODULE hModule, LPWSTR lpFilename, DWORD nSize) {
    typedef DWORD (WINAPI *F)(HANDLE, HMODULE, LPWSTR, DWORD);
    F f = (F)get_psapi_proc("GetModuleFileNameExW");
    return f ? f(hProcess, hModule, lpFilename, nSize) : 0;
}
BOOL WINAPI W2K_K32GetModuleInformation(HANDLE hProcess, HMODULE hModule, LPVOID lpmodinfo, DWORD cb) {
    typedef BOOL (WINAPI *F)(HANDLE, HMODULE, LPVOID, DWORD);
    F f = (F)get_psapi_proc("GetModuleInformation");
    return f ? f(hProcess, hModule, lpmodinfo, cb) : FALSE;
}
BOOL WINAPI W2K_K32GetPerformanceInfo(LPVOID pPerformanceInformation, DWORD cb) {
    typedef BOOL (WINAPI *F)(LPVOID, DWORD);
    HMODULE h = GetModuleHandleA("w2kps.dll");
    if (!h) h = LoadLibraryA("w2kps.dll");
    F f = h ? (F)GetProcAddress(h, "GetPerformanceInfo") : NULL;
    return f ? f(pPerformanceInformation, cb) : FALSE;
}
BOOL WINAPI W2K_K32GetProcessMemoryInfo(HANDLE hProcess, LPVOID ppsmemCounters, DWORD cb) {
    typedef BOOL (WINAPI *F)(HANDLE, LPVOID, DWORD);
    F f = (F)get_psapi_proc("GetProcessMemoryInfo");
    return f ? f(hProcess, ppsmemCounters, cb) : FALSE;
}

// ---- Vista ThreadPool (implemented on Win2000 native QueueUserWorkItem / TimerQueue / RegisterWait) ----
typedef void (WINAPI *PFN_TpWorkCb)(PVOID Instance, PVOID Context, PVOID Work);
typedef void (WINAPI *PFN_TpTimerCb)(PVOID Instance, PVOID Context, PVOID Timer);
typedef void (WINAPI *PFN_TpWaitCb)(PVOID Instance, PVOID Context, PVOID Wait, ULONG WaitResult);

typedef struct { PFN_TpWorkCb cb; PVOID ctx; volatile LONG pending; } W2kTpWork;
typedef struct { PFN_TpTimerCb cb; PVOID ctx; HANDLE hTimer; } W2kTpTimer;
typedef struct { PFN_TpWaitCb cb; PVOID ctx; HANDLE hWait; } W2kTpWait;

static DWORD WINAPI tp_work_trampoline(LPVOID p) {
    W2kTpWork *w = (W2kTpWork *)p;
    if (w && w->cb) w->cb(NULL, w->ctx, w);
    if (w) InterlockedDecrement(&w->pending);
    return 0;
}

static void CALLBACK tp_timer_trampoline(PVOID p, BOOLEAN fired) {
    (void)fired;
    W2kTpTimer *t = (W2kTpTimer *)p;
    if (t && t->cb) t->cb(NULL, t->ctx, t);
}

static void CALLBACK tp_wait_trampoline(PVOID p, BOOLEAN timedOut) {
    W2kTpWait *w = (W2kTpWait *)p;
    if (w && w->cb) w->cb(NULL, w->ctx, w, timedOut ? WAIT_TIMEOUT : WAIT_OBJECT_0);
}

PVOID WINAPI W2K_CreateThreadpool(PVOID reserved) { (void)reserved; return (PVOID)1; }
void  WINAPI W2K_CloseThreadpool(PVOID ptpp) { (void)ptpp; }
void  WINAPI W2K_SetThreadpoolThreadMaximum(PVOID ptpp, DWORD cthrdMost) { (void)ptpp; (void)cthrdMost; }
BOOL  WINAPI W2K_SetThreadpoolThreadMinimum(PVOID ptpp, DWORD cthrdMic) { (void)ptpp; (void)cthrdMic; return TRUE; }
BOOL  WINAPI W2K_CallbackMayRunLong(PVOID pci) { (void)pci; return TRUE; }
void  WINAPI W2K_FreeLibraryWhenCallbackReturns(PVOID pci, HMODULE mod) { (void)pci; (void)mod; }

PVOID WINAPI W2K_CreateThreadpoolWork(PFN_TpWorkCb pfnwk, PVOID pv, PVOID pcbe) {
    (void)pcbe;
    W2kTpWork *w = (W2kTpWork *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(W2kTpWork));
    if (w) { w->cb = pfnwk; w->ctx = pv; }
    return w;
}
void WINAPI W2K_SubmitThreadpoolWork(PVOID pwk) {
    W2kTpWork *w = (W2kTpWork *)pwk;
    if (!w) return;
    InterlockedIncrement(&w->pending);
    if (!QueueUserWorkItem(tp_work_trampoline, w, WT_EXECUTEDEFAULT)) {
        InterlockedDecrement(&w->pending);
    }
}
void WINAPI W2K_WaitForThreadpoolWorkCallbacks(PVOID pwk, BOOL fCancelPendingCallbacks) {
    (void)fCancelPendingCallbacks;
    W2kTpWork *w = (W2kTpWork *)pwk;
    if (!w) return;
    while (w->pending > 0) Sleep(1);
}
void WINAPI W2K_CloseThreadpoolWork(PVOID pwk) {
    if (pwk) HeapFree(GetProcessHeap(), 0, pwk);
}

PVOID WINAPI W2K_CreateThreadpoolTimer(PFN_TpTimerCb pfnti, PVOID pv, PVOID pcbe) {
    (void)pcbe;
    W2kTpTimer *t = (W2kTpTimer *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(W2kTpTimer));
    if (t) { t->cb = pfnti; t->ctx = pv; }
    return t;
}
void WINAPI W2K_SetThreadpoolTimer(PVOID pti, PFILETIME pftDueTime, DWORD msPeriod, DWORD msWindowLength) {
    (void)msWindowLength;
    W2kTpTimer *t = (W2kTpTimer *)pti;
    if (!t) return;
    if (t->hTimer) { DeleteTimerQueueTimer(NULL, t->hTimer, NULL); t->hTimer = NULL; }
    if (!pftDueTime) return;
    LARGE_INTEGER li;
    li.LowPart = pftDueTime->dwLowDateTime;
    li.HighPart = (LONG)pftDueTime->dwHighDateTime;
    DWORD dueMs = 0;
    if (li.QuadPart < 0) {
        ULONGLONG v = (ULONGLONG)(-li.QuadPart);
        dueMs = (DWORD)((v >> 13) - (v >> 16) - (v >> 17));
    }
    CreateTimerQueueTimer(&t->hTimer, NULL, tp_timer_trampoline, t, dueMs, msPeriod, WT_EXECUTEDEFAULT);
}
void WINAPI W2K_WaitForThreadpoolTimerCallbacks(PVOID pti, BOOL fCancelPendingCallbacks) {
    (void)fCancelPendingCallbacks;
    W2kTpTimer *t = (W2kTpTimer *)pti;
    if (t && t->hTimer) { DeleteTimerQueueTimer(NULL, t->hTimer, INVALID_HANDLE_VALUE); t->hTimer = NULL; }
}
void WINAPI W2K_CloseThreadpoolTimer(PVOID pti) {
    W2kTpTimer *t = (W2kTpTimer *)pti;
    if (!t) return;
    if (t->hTimer) DeleteTimerQueueTimer(NULL, t->hTimer, NULL);
    HeapFree(GetProcessHeap(), 0, t);
}

PVOID WINAPI W2K_CreateThreadpoolWait(PFN_TpWaitCb pfnwa, PVOID pv, PVOID pcbe) {
    (void)pcbe;
    W2kTpWait *w = (W2kTpWait *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(W2kTpWait));
    if (w) { w->cb = pfnwa; w->ctx = pv; }
    return w;
}
void WINAPI W2K_SetThreadpoolWait(PVOID pwa, HANDLE h, PFILETIME pftTimeout) {
    W2kTpWait *w = (W2kTpWait *)pwa;
    if (!w) return;
    if (w->hWait) { UnregisterWait(w->hWait); w->hWait = NULL; }
    if (!h) return;
    DWORD ms = INFINITE;
    if (pftTimeout) {
        LARGE_INTEGER li;
        li.LowPart = pftTimeout->dwLowDateTime;
        li.HighPart = (LONG)pftTimeout->dwHighDateTime;
        if (li.QuadPart < 0) {
            ULONGLONG v = (ULONGLONG)(-li.QuadPart);
            ms = (DWORD)((v >> 13) - (v >> 16) - (v >> 17));
        } else if (li.QuadPart == 0) {
            ms = 0;
        }
    }
    RegisterWaitForSingleObject(&w->hWait, h, tp_wait_trampoline, w, ms, WT_EXECUTEONLYONCE);
}
void WINAPI W2K_CloseThreadpoolWait(PVOID pwa) {
    W2kTpWait *w = (W2kTpWait *)pwa;
    if (!w) return;
    if (w->hWait) UnregisterWait(w->hWait);
    HeapFree(GetProcessHeap(), 0, w);
}

// ---- PEB OS version spoof (Win7 SP1 for Steam, XP SP3 for WeChat/QQ) ----
static int is_steam_process(void) {
    char path[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, path, MAX_PATH);
    if (n == 0) return 0;
    const char *base = path;
    for (DWORD i = 0; i < n; i++) {
        if (path[i] == '\\' || path[i] == '/') base = path + i + 1;
    }
    // Check if basename starts with "steam" or "gameoverlay" (case-insensitive)
    char lo[16];
    int k = 0;
    while (base[k] && k < 15) {
        char c = base[k];
        if (c >= 'A' && c <= 'Z') c += 32;
        lo[k++] = c;
    }
    lo[k] = 0;
    if (lo[0]=='s' && lo[1]=='t' && lo[2]=='e' && lo[3]=='a' && lo[4]=='m') return 1;
    if (lo[0]=='g' && lo[1]=='a' && lo[2]=='m' && lo[3]=='e' && lo[4]=='o') return 1;
    return 0;
}

static int cmp_cond(DWORD actual, DWORD req, BYTE op) {
    switch (op) {
        case VER_EQUAL:         return actual == req;
        case VER_GREATER:       return actual >  req;
        case VER_GREATER_EQUAL: return actual >= req;
        case VER_LESS:          return actual <  req;
        case VER_LESS_EQUAL:    return actual <= req;
        default:                return 1;
    }
}

static BOOL verify_ver_common(DWORD reqMaj, DWORD reqMin, DWORD reqBld, WORD reqSpMaj, WORD reqSpMin, BYTE reqProd, DWORD dwTypeMask, DWORDLONG dwlCondMask) {
    DWORD actMaj = 5, actMin = 1, actBld = 2600;
    WORD  actSpMaj = 3, actSpMin = 0;
    BYTE  actProd = VER_NT_WORKSTATION;
    if (is_steam_process()) {
        actMaj = 6; actMin = 1; actBld = 7601; actSpMaj = 1; actSpMin = 0;
    }

    // Combined major/minor/sp check when VER_GREATER_EQUAL / VER_GREATER / VER_LESS_EQUAL / VER_LESS
    if (dwTypeMask & VER_MAJORVERSION) {
        BYTE op = (BYTE)((dwlCondMask >> (1 * 3)) & 7); // VER_MAJORVERSION bit=1
        if (op == VER_GREATER_EQUAL || op == VER_GREATER) {
            if (actMaj > reqMaj) goto check_other;
            if (actMaj < reqMaj) { SetLastError(ERROR_OLD_WIN_VERSION); return FALSE; }
            // actMaj == reqMaj: fall through to minor/sp checks
        } else if (op == VER_LESS_EQUAL || op == VER_LESS) {
            if (actMaj < reqMaj) goto check_other;
            if (actMaj > reqMaj) { SetLastError(ERROR_OLD_WIN_VERSION); return FALSE; }
        } else if (!cmp_cond(actMaj, reqMaj, op)) {
            SetLastError(ERROR_OLD_WIN_VERSION); return FALSE;
        }
    }
    if (dwTypeMask & VER_MINORVERSION) {
        BYTE op = (BYTE)((dwlCondMask >> (0 * 3)) & 7); // VER_MINORVERSION bit=0
        if (op == VER_GREATER_EQUAL || op == VER_GREATER) {
            if (actMin > reqMin) goto check_other;
            if (actMin < reqMin) { SetLastError(ERROR_OLD_WIN_VERSION); return FALSE; }
        } else if (op == VER_LESS_EQUAL || op == VER_LESS) {
            if (actMin < reqMin) goto check_other;
            if (actMin > reqMin) { SetLastError(ERROR_OLD_WIN_VERSION); return FALSE; }
        } else if (!cmp_cond(actMin, reqMin, op)) {
            SetLastError(ERROR_OLD_WIN_VERSION); return FALSE;
        }
    }
    if (dwTypeMask & VER_SERVICEPACKMAJOR) {
        BYTE op = (BYTE)((dwlCondMask >> (5 * 3)) & 7); // VER_SERVICEPACKMAJOR bit=5
        if (!cmp_cond(actSpMaj, reqSpMaj, op)) { SetLastError(ERROR_OLD_WIN_VERSION); return FALSE; }
    }
    if (dwTypeMask & VER_SERVICEPACKMINOR) {
        BYTE op = (BYTE)((dwlCondMask >> (4 * 3)) & 7);
        if (!cmp_cond(actSpMin, reqSpMin, op)) { SetLastError(ERROR_OLD_WIN_VERSION); return FALSE; }
    }
check_other:
    if (dwTypeMask & VER_BUILDNUMBER) {
        BYTE op = (BYTE)((dwlCondMask >> (2 * 3)) & 7);
        if (!cmp_cond(actBld, reqBld, op)) { SetLastError(ERROR_OLD_WIN_VERSION); return FALSE; }
    }
    if (dwTypeMask & VER_PRODUCT_TYPE) {
        BYTE op = (BYTE)((dwlCondMask >> (7 * 3)) & 7);
        if (!cmp_cond(actProd, reqProd, op)) { SetLastError(ERROR_OLD_WIN_VERSION); return FALSE; }
    }
    return TRUE;
}

BOOL WINAPI W2K_VerifyVersionInfoW(LPOSVERSIONINFOEXW lpVer, DWORD dwTypeMask, DWORDLONG dwlCondMask) {
    if (!lpVer) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return verify_ver_common(lpVer->dwMajorVersion, lpVer->dwMinorVersion, lpVer->dwBuildNumber,
                             lpVer->wServicePackMajor, lpVer->wServicePackMinor, lpVer->wProductType,
                             dwTypeMask, dwlCondMask);
}

BOOL WINAPI W2K_VerifyVersionInfoA(LPOSVERSIONINFOEXA lpVer, DWORD dwTypeMask, DWORDLONG dwlCondMask) {
    if (!lpVer) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return verify_ver_common(lpVer->dwMajorVersion, lpVer->dwMinorVersion, lpVer->dwBuildNumber,
                             lpVer->wServicePackMajor, lpVer->wServicePackMinor, lpVer->wProductType,
                             dwTypeMask, dwlCondMask);
}

// ---- Named Pipe / Mutex / Event Vista+ compatibility ----
// Strip Vista+ PIPE_REJECT_REMOTE_CLIENTS (0x08) and fall back to NULL SA if
// caller passed a Vista+ Low-Integrity ACL that Win2000 rejects (1336/1338).
#ifndef PIPE_REJECT_REMOTE_CLIENTS
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008
#endif

HANDLE WINAPI W2K_CreateNamedPipeW(
    LPCWSTR lpName, DWORD dwOpenMode, DWORD dwPipeMode, DWORD nMaxInstances,
    DWORD nOutBufferSize, DWORD nInBufferSize, DWORD nDefaultTimeOut,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes)
{
    DWORD cleanMode = dwPipeMode & ~PIPE_REJECT_REMOTE_CLIENTS;
    HANDLE h = CreateNamedPipeW(lpName, dwOpenMode, cleanMode, nMaxInstances,
                                nOutBufferSize, nInBufferSize, nDefaultTimeOut, lpSecurityAttributes);
    if (h == INVALID_HANDLE_VALUE && lpSecurityAttributes != NULL && lpSecurityAttributes->lpSecurityDescriptor != NULL) {
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = NULL;
        sa.bInheritHandle = lpSecurityAttributes->bInheritHandle;
        h = CreateNamedPipeW(lpName, dwOpenMode, cleanMode, nMaxInstances,
                             nOutBufferSize, nInBufferSize, nDefaultTimeOut, &sa);
    }
    if (h == INVALID_HANDLE_VALUE && (dwOpenMode & 0x00080000)) {
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = NULL;
        sa.bInheritHandle = lpSecurityAttributes ? lpSecurityAttributes->bInheritHandle : FALSE;
        h = CreateNamedPipeW(lpName, dwOpenMode & ~0x00080000, cleanMode, nMaxInstances,
                             nOutBufferSize, nInBufferSize, nDefaultTimeOut, lpSecurityAttributes ? &sa : NULL);
    }
    return h;
}

HANDLE WINAPI W2K_CreateNamedPipeA(
    LPCSTR lpName, DWORD dwOpenMode, DWORD dwPipeMode, DWORD nMaxInstances,
    DWORD nOutBufferSize, DWORD nInBufferSize, DWORD nDefaultTimeOut,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes)
{
    DWORD cleanMode = dwPipeMode & ~PIPE_REJECT_REMOTE_CLIENTS;
    HANDLE h = CreateNamedPipeA(lpName, dwOpenMode, cleanMode, nMaxInstances,
                                nOutBufferSize, nInBufferSize, nDefaultTimeOut, lpSecurityAttributes);
    if (h == INVALID_HANDLE_VALUE && lpSecurityAttributes != NULL && lpSecurityAttributes->lpSecurityDescriptor != NULL) {
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = NULL;
        sa.bInheritHandle = lpSecurityAttributes->bInheritHandle;
        h = CreateNamedPipeA(lpName, dwOpenMode, cleanMode, nMaxInstances,
                             nOutBufferSize, nInBufferSize, nDefaultTimeOut, &sa);
    }
    if (h == INVALID_HANDLE_VALUE && (dwOpenMode & 0x00080000)) {
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = NULL;
        sa.bInheritHandle = lpSecurityAttributes ? lpSecurityAttributes->bInheritHandle : FALSE;
        h = CreateNamedPipeA(lpName, dwOpenMode & ~0x00080000, cleanMode, nMaxInstances,
                             nOutBufferSize, nInBufferSize, nDefaultTimeOut, lpSecurityAttributes ? &sa : NULL);
    }
    return h;
}

HANDLE WINAPI W2K_CreateMutexW(LPSECURITY_ATTRIBUTES lpMutexAttributes, BOOL bInitialOwner, LPCWSTR lpName) {
    HANDLE h = CreateMutexW(lpMutexAttributes, bInitialOwner, lpName);
    if (!h && lpMutexAttributes != NULL && lpMutexAttributes->lpSecurityDescriptor != NULL) {
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = NULL;
        sa.bInheritHandle = lpMutexAttributes->bInheritHandle;
        h = CreateMutexW(&sa, bInitialOwner, lpName);
    }
    return h;
}

HANDLE WINAPI W2K_CreateMutexA(LPSECURITY_ATTRIBUTES lpMutexAttributes, BOOL bInitialOwner, LPCSTR lpName) {
    HANDLE h = CreateMutexA(lpMutexAttributes, bInitialOwner, lpName);
    if (!h && lpMutexAttributes != NULL && lpMutexAttributes->lpSecurityDescriptor != NULL) {
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = NULL;
        sa.bInheritHandle = lpMutexAttributes->bInheritHandle;
        h = CreateMutexA(&sa, bInitialOwner, lpName);
    }
    return h;
}

HANDLE WINAPI W2K_CreateMutexExW(LPSECURITY_ATTRIBUTES lpMutexAttributes, LPCWSTR lpName, DWORD dwFlags, DWORD dwDesiredAccess) {
    (void)dwDesiredAccess;
    return W2K_CreateMutexW(lpMutexAttributes, (dwFlags & 1) ? TRUE : FALSE, lpName);
}

HANDLE WINAPI W2K_CreateEventW(LPSECURITY_ATTRIBUTES lpEventAttributes, BOOL bManualReset, BOOL bInitialState, LPCWSTR lpName) {
    HANDLE h = CreateEventW(lpEventAttributes, bManualReset, bInitialState, lpName);
    if (!h && lpEventAttributes != NULL && lpEventAttributes->lpSecurityDescriptor != NULL) {
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = NULL;
        sa.bInheritHandle = lpEventAttributes->bInheritHandle;
        h = CreateEventW(&sa, bManualReset, bInitialState, lpName);
    }
    return h;
}

HANDLE WINAPI W2K_CreateEventA(LPSECURITY_ATTRIBUTES lpEventAttributes, BOOL bManualReset, BOOL bInitialState, LPCSTR lpName) {
    HANDLE h = CreateEventA(lpEventAttributes, bManualReset, bInitialState, lpName);
    if (!h && lpEventAttributes != NULL && lpEventAttributes->lpSecurityDescriptor != NULL) {
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = NULL;
        sa.bInheritHandle = lpEventAttributes->bInheritHandle;
        h = CreateEventA(&sa, bManualReset, bInitialState, lpName);
    }
    return h;
}

HANDLE WINAPI W2K_CreateFileMappingW(
    HANDLE hFile, LPSECURITY_ATTRIBUTES lpAttributes, DWORD flProtect,
    DWORD dwMaximumSizeHigh, DWORD dwMaximumSizeLow, LPCWSTR lpName)
{
    HANDLE h = CreateFileMappingW(hFile, lpAttributes, flProtect, dwMaximumSizeHigh, dwMaximumSizeLow, lpName);
    if (!h && lpAttributes != NULL && lpAttributes->lpSecurityDescriptor != NULL) {
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = NULL;
        sa.bInheritHandle = lpAttributes->bInheritHandle;
        h = CreateFileMappingW(hFile, &sa, flProtect, dwMaximumSizeHigh, dwMaximumSizeLow, lpName);
    }
    return h;
}

HANDLE WINAPI W2K_CreateFileMappingA(
    HANDLE hFile, LPSECURITY_ATTRIBUTES lpAttributes, DWORD flProtect,
    DWORD dwMaximumSizeHigh, DWORD dwMaximumSizeLow, LPCSTR lpName)
{
    HANDLE h = CreateFileMappingA(hFile, lpAttributes, flProtect, dwMaximumSizeHigh, dwMaximumSizeLow, lpName);
    if (!h && lpAttributes != NULL && lpAttributes->lpSecurityDescriptor != NULL) {
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = NULL;
        sa.bInheritHandle = lpAttributes->bInheritHandle;
        h = CreateFileMappingA(hFile, &sa, flProtect, dwMaximumSizeHigh, dwMaximumSizeLow, lpName);
    }
    return h;
}

#ifndef EXTENDED_STARTUPINFO_PRESENT
#define EXTENDED_STARTUPINFO_PRESENT 0x00080000
#endif
#ifndef CREATE_PROTECTED_PROCESS
#define CREATE_PROTECTED_PROCESS 0x00040000
#endif

static void k32_copy_bytes(void *dst, const void *src, DWORD n) {
    volatile BYTE *d = (volatile BYTE *)dst;
    const BYTE *s = (const BYTE *)src;
    while (n--) *d++ = *s++;
}

static int w2k_wcsistr(LPCWSTR hay, LPCWSTR needle) {
    if (!hay || !needle || !*needle) return 0;
    for (LPCWSTR p = hay; *p; p++) {
        LPCWSTR a = p, b = needle;
        while (*a && *b) {
            WCHAR ca = *a, cb = *b;
            if (ca >= L'A' && ca <= L'Z') ca += 32;
            if (cb >= L'A' && cb <= L'Z') cb += 32;
            if (ca != cb) break;
            a++; b++;
        }
        if (!*b) return 1;
    }
    return 0;
}

static int w2k_stristr(LPCSTR hay, LPCSTR needle) {
    if (!hay || !needle || !*needle) return 0;
    for (LPCSTR p = hay; *p; p++) {
        LPCSTR a = p, b = needle;
        while (*a && *b) {
            char ca = *a, cb = *b;
            if (ca >= 'A' && ca <= 'Z') ca += 32;
            if (cb >= 'A' && cb <= 'Z') cb += 32;
            if (ca != cb) break;
            a++; b++;
        }
        if (!*b) return 1;
    }
    return 0;
}

BOOL WINAPI W2K_CreateProcessW(
    LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation)
{
    DWORD cleanFlags = dwCreationFlags & ~(EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS);
    STARTUPINFOW si;
    LPSTARTUPINFOW useSi = lpStartupInfo;
    if (lpStartupInfo && lpStartupInfo->cb > sizeof(STARTUPINFOW)) {
        k32_copy_bytes(&si, lpStartupInfo, sizeof(STARTUPINFOW));
        si.cb = sizeof(STARTUPINFOW);
        useSi = &si;
    }
    LPWSTR useCmd = lpCommandLine;
    LPWSTR allocCmd = NULL;
    if (lpCommandLine && w2k_wcsistr(lpCommandLine, L"steamwebhelper") &&
        !w2k_wcsistr(lpCommandLine, L"--type=") && !w2k_wcsistr(lpCommandLine, L"TSFImeSupport")) {
        static const WCHAR extra[] = L" --disable-features=TSFImeSupport --renderer-process-limit=2 --disable-site-isolation-trials --process-per-site";
        int len = lstrlenW(lpCommandLine), elen = lstrlenW(extra);
        allocCmd = (LPWSTR)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)(len + elen + 1) * sizeof(WCHAR));
        if (allocCmd) {
            k32_copy_bytes(allocCmd, lpCommandLine, (SIZE_T)len * sizeof(WCHAR));
            k32_copy_bytes(allocCmd + len, extra, (SIZE_T)(elen + 1) * sizeof(WCHAR));
            useCmd = allocCmd;
        }
    }
    BOOL ok = CreateProcessW(lpApplicationName, useCmd, lpProcessAttributes, lpThreadAttributes,
                             bInheritHandles, cleanFlags, lpEnvironment, lpCurrentDirectory, useSi, lpProcessInformation);
    if (!ok && (lpProcessAttributes || lpThreadAttributes)) {
        ok = CreateProcessW(lpApplicationName, useCmd, NULL, NULL,
                            bInheritHandles, cleanFlags, lpEnvironment, lpCurrentDirectory, useSi, lpProcessInformation);
    }
    if (allocCmd) HeapFree(GetProcessHeap(), 0, allocCmd);
    return ok;
}

BOOL WINAPI W2K_CreateProcessA(
    LPCSTR lpApplicationName, LPSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCSTR lpCurrentDirectory, LPSTARTUPINFOA lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation)
{
    DWORD cleanFlags = dwCreationFlags & ~(EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS);
    STARTUPINFOA si;
    LPSTARTUPINFOA useSi = lpStartupInfo;
    if (lpStartupInfo && lpStartupInfo->cb > sizeof(STARTUPINFOA)) {
        k32_copy_bytes(&si, lpStartupInfo, sizeof(STARTUPINFOA));
        si.cb = sizeof(STARTUPINFOA);
        useSi = &si;
    }
    LPSTR useCmd = lpCommandLine;
    LPSTR allocCmd = NULL;
    if (lpCommandLine && w2k_stristr(lpCommandLine, "steamwebhelper") &&
        !w2k_stristr(lpCommandLine, "--type=") && !w2k_stristr(lpCommandLine, "TSFImeSupport")) {
        static const char extra[] = " --disable-features=TSFImeSupport --renderer-process-limit=2 --disable-site-isolation-trials --process-per-site";
        int len = lstrlenA(lpCommandLine), elen = lstrlenA(extra);
        allocCmd = (LPSTR)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)(len + elen + 1));
        if (allocCmd) {
            k32_copy_bytes(allocCmd, lpCommandLine, (SIZE_T)len);
            k32_copy_bytes(allocCmd + len, extra, (SIZE_T)(elen + 1));
            useCmd = allocCmd;
        }
    }
    BOOL ok = CreateProcessA(lpApplicationName, useCmd, lpProcessAttributes, lpThreadAttributes,
                             bInheritHandles, cleanFlags, lpEnvironment, lpCurrentDirectory, useSi, lpProcessInformation);
    if (!ok && (lpProcessAttributes || lpThreadAttributes)) {
        ok = CreateProcessA(lpApplicationName, useCmd, NULL, NULL,
                            bInheritHandles, cleanFlags, lpEnvironment, lpCurrentDirectory, useSi, lpProcessInformation);
    }
    if (allocCmd) HeapFree(GetProcessHeap(), 0, allocCmd);
    return ok;
}

BOOL WINAPI W2K_SetInformationJobObject(HANDLE hJob, JOBOBJECTINFOCLASS JobObjectInfoClass, LPVOID lpJobObjectInfo, DWORD cbJobObjectInfoLength) {
    if ((JobObjectInfoClass == JobObjectBasicLimitInformation || JobObjectInfoClass == JobObjectExtendedLimitInformation)
        && lpJobObjectInfo && cbJobObjectInfoLength >= 20 && cbJobObjectInfoLength <= 256) {
        BYTE tmp[256];
        k32_copy_bytes(tmp, lpJobObjectInfo, cbJobObjectInfoLength);
        // Strip XP+ JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000) and SILENT_BREAKAWAY_OK (0x1000)
        // LimitFlags is at offset 16 (after 2 x LARGE_INTEGER)
        DWORD *limitFlags = (DWORD *)(tmp + 16);
        *limitFlags &= ~(0x00002000 | 0x00001000);
        if (SetInformationJobObject(hJob, JobObjectInfoClass, tmp, cbJobObjectInfoLength)) return TRUE;
        return TRUE;
    }
    if (SetInformationJobObject(hJob, JobObjectInfoClass, lpJobObjectInfo, cbJobObjectInfoLength)) return TRUE;
    return TRUE;
}

static void spoof_peb_xpsp3(void) {
    BYTE *peb = NULL;
    __asm { mov eax, fs:[0x30]
            mov peb, eax }
    if (peb) {
        DWORD *maj = (DWORD *)(peb + 0xA4);
        DWORD *min = (DWORD *)(peb + 0xA8);
        WORD  *bld = (WORD  *)(peb + 0xAC);
        WORD  *csd = (WORD  *)(peb + 0xAE);
        if (*maj == 5 && *min == 0) {
            if (is_steam_process()) {
                *maj = 6; *min = 1; *bld = 7601; *csd = 0x0100; // Windows 7 SP1
            } else {
                *min = 1; *bld = 2600; *csd = 0x0300;           // Windows XP SP3
            }
        }
    }
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_self_hmod = hInst;
        DisableThreadLibraryCalls(hInst);
        ensure_init();
        spoof_peb_xpsp3();
        fix_win2k_user32_esi();
    }
    return TRUE;
}
