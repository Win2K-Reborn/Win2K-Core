#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// Zero-CRT Windows 2000 psapi shim (w2kps.dll)
// Implements GetPerformanceInfo & GetProcessImageFileNameW

typedef struct {
    DWORD cb;
    SIZE_T CommitTotal;
    SIZE_T CommitLimit;
    SIZE_T CommitPeak;
    SIZE_T PhysicalTotal;
    SIZE_T PhysicalAvailable;
    SIZE_T SystemCache;
    SIZE_T KernelTotal;
    SIZE_T KernelPaged;
    SIZE_T KernelNonpaged;
    SIZE_T PageSize;
    DWORD HandleCount;
    DWORD ProcessCount;
    DWORD ThreadCount;
} W2K_PERF_INFO;

#pragma function(memset)
void * __cdecl memset(void *p, int v, size_t n) {
    volatile BYTE *b = (volatile BYTE *)p;
    while (n--) *b++ = (BYTE)v;
    return p;
}

BOOL WINAPI W2K_GetPerformanceInfo(W2K_PERF_INFO *pPerformanceInformation, DWORD cb) {
    if (!pPerformanceInformation || cb < sizeof(W2K_PERF_INFO)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    memset(pPerformanceInformation, 0, cb);
    pPerformanceInformation->cb = cb;
    pPerformanceInformation->PageSize = 4096;
    MEMORYSTATUSEX ms;
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        pPerformanceInformation->PhysicalTotal = (SIZE_T)(ms.ullTotalPhys >> 12);
        pPerformanceInformation->PhysicalAvailable = (SIZE_T)(ms.ullAvailPhys >> 12);
        pPerformanceInformation->CommitLimit = (SIZE_T)(ms.ullTotalPageFile >> 12);
        pPerformanceInformation->CommitTotal = (SIZE_T)((ms.ullTotalPageFile - ms.ullAvailPageFile) >> 12);
    }
    return TRUE;
}

typedef DWORD (WINAPI *PFN_GetModuleFileNameExW)(HANDLE, HMODULE, LPWSTR, DWORD);

DWORD WINAPI W2K_GetProcessImageFileNameW(HANDLE hProcess, LPWSTR lpImageFileName, DWORD nSize) {
    if (!lpImageFileName || nSize == 0) return 0;
    HMODULE hPs = LoadLibraryA("psapi.dll");
    if (hPs) {
        PFN_GetModuleFileNameExW fn = (PFN_GetModuleFileNameExW)GetProcAddress(hPs, "GetModuleFileNameExW");
        if (fn) {
            DWORD r = fn(hProcess, NULL, lpImageFileName, nSize);
            if (r > 0) return r;
        }
    }
    return 0;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hInst);
    return TRUE;
}
