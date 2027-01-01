#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// Zero-CRT Windows 2000 native KeyedEvent implementation for YY-Thunks
// Exports NtOpenKeyedEvent, NtWaitForKeyedEvent, NtReleaseKeyedEvent
// and forwards remaining ntdll helpers to ntdll.dll

#pragma comment(linker, "/export:LdrLoadDll=ntdll.LdrLoadDll")
#pragma comment(linker, "/export:RtlDetermineDosPathNameType_U=ntdll.RtlDetermineDosPathNameType_U")
#pragma comment(linker, "/export:RtlNtStatusToDosError=ntdll.RtlNtStatusToDosError")

__declspec(dllexport) VOID WINAPI RtlCaptureContext(PCONTEXT ContextRecord) {
    if (!ContextRecord) return;
    volatile BYTE *p = (volatile BYTE *)ContextRecord;
    for (DWORD i = 0; i < sizeof(CONTEXT); i++) p[i] = 0;
    ContextRecord->ContextFlags = CONTEXT_FULL;
}

typedef LONG NTSTATUS;
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_TIMEOUT
#define STATUS_TIMEOUT ((NTSTATUS)0x00000102L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif

#define MAX_SLOTS 256

typedef struct {
    PVOID key;
    HANDLE hWaitEvent;
    HANDLE hRelEvent;
    int state; // 0=free, 1=waiter_waiting, 2=releaser_waiting
} KeySlot;

static CRITICAL_SECTION g_cs;
static KeySlot g_slots[MAX_SLOTS];
static LONG g_inited = 0;

static void ensure_init(void) {
    if (InterlockedCompareExchange(&g_inited, 1, 0) == 0) {
        InitializeCriticalSection(&g_cs);
        for (int i = 0; i < MAX_SLOTS; i++) {
            g_slots[i].key = NULL;
            g_slots[i].hWaitEvent = NULL;
            g_slots[i].hRelEvent = NULL;
            g_slots[i].state = 0;
        }
        InterlockedExchange(&g_inited, 2);
    } else {
        while (g_inited != 2) Sleep(0);
    }
}

static DWORD div10000_u64(ULONGLONG v) {
    // Convert 100ns units to ms (v / 10000) without CRT __aulldiv
    // v >> 13 is v / 8192 (very close for timeout purposes), refine:
    if (v == 0) return 0;
    ULONGLONG q = v >> 14; // v / 16384
    if (q > 0x7FFFFFFFULL) return INFINITE;
    DWORD approx = (DWORD)((v >> 13) - (v >> 16) - (v >> 17)); // ~ v / 10000
    return approx ? approx : 1;
}

static DWORD timeout_to_ms(PLARGE_INTEGER Timeout) {
    if (!Timeout) return INFINITE;
    LONGLONG q = Timeout->QuadPart;
    if (q == 0) return 0;
    if (q < 0) {
        return div10000_u64((ULONGLONG)(-q));
    }
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    LARGE_INTEGER now;
    now.LowPart = ft.dwLowDateTime;
    now.HighPart = (LONG)ft.dwHighDateTime;
    if (q <= now.QuadPart) return 0;
    return div10000_u64((ULONGLONG)(q - now.QuadPart));
}

__declspec(dllexport) NTSTATUS WINAPI NtOpenKeyedEvent(
    PHANDLE KeyedEventHandle,
    ACCESS_MASK DesiredAccess,
    PVOID ObjectAttributes)
{
    (void)DesiredAccess;
    (void)ObjectAttributes;
    ensure_init();
    if (!KeyedEventHandle) return STATUS_INVALID_PARAMETER;
    *KeyedEventHandle = (HANDLE)0x57324B45; // "W2KE" sentinel handle
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS WINAPI NtWaitForKeyedEvent(
    HANDLE KeyedEventHandle,
    PVOID KeyValue,
    BOOLEAN Alertable,
    PLARGE_INTEGER Timeout)
{
    (void)KeyedEventHandle;
    ensure_init();
    DWORD ms = timeout_to_ms(Timeout);

    EnterCriticalSection(&g_cs);
    // Check if a releaser is already waiting for this key
    for (int i = 0; i < MAX_SLOTS; i++) {
        if (g_slots[i].state == 2 && g_slots[i].key == KeyValue) {
            HANDLE hRel = g_slots[i].hRelEvent;
            g_slots[i].state = 0;
            g_slots[i].key = NULL;
            SetEvent(hRel);
            LeaveCriticalSection(&g_cs);
            return STATUS_SUCCESS;
        }
    }
    // Otherwise allocate a waiter slot
    int idx = -1;
    for (int i = 0; i < MAX_SLOTS; i++) {
        if (g_slots[i].state == 0) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        LeaveCriticalSection(&g_cs);
        Sleep(1);
        return STATUS_TIMEOUT;
    }
    if (!g_slots[idx].hWaitEvent) {
        g_slots[idx].hWaitEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
    } else {
        ResetEvent(g_slots[idx].hWaitEvent);
    }
    g_slots[idx].key = KeyValue;
    g_slots[idx].state = 1;
    HANDLE hEv = g_slots[idx].hWaitEvent;
    LeaveCriticalSection(&g_cs);

    DWORD r = WaitForSingleObjectEx(hEv, ms, Alertable ? TRUE : FALSE);
    if (r == WAIT_OBJECT_0) {
        return STATUS_SUCCESS;
    }

    // Timed out or alerted: clean up slot if still ours
    EnterCriticalSection(&g_cs);
    if (g_slots[idx].state == 1 && g_slots[idx].key == KeyValue) {
        g_slots[idx].state = 0;
        g_slots[idx].key = NULL;
        LeaveCriticalSection(&g_cs);
        return STATUS_TIMEOUT;
    }
    LeaveCriticalSection(&g_cs);
    // Race: a releaser signaled us right as we timed out
    WaitForSingleObject(hEv, 100);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS WINAPI NtReleaseKeyedEvent(
    HANDLE KeyedEventHandle,
    PVOID KeyValue,
    BOOLEAN Alertable,
    PLARGE_INTEGER Timeout)
{
    (void)KeyedEventHandle;
    ensure_init();
    DWORD ms = timeout_to_ms(Timeout);

    EnterCriticalSection(&g_cs);
    // Check if a waiter is already waiting for this key
    for (int i = 0; i < MAX_SLOTS; i++) {
        if (g_slots[i].state == 1 && g_slots[i].key == KeyValue) {
            HANDLE hWait = g_slots[i].hWaitEvent;
            g_slots[i].state = 0;
            g_slots[i].key = NULL;
            SetEvent(hWait);
            LeaveCriticalSection(&g_cs);
            return STATUS_SUCCESS;
        }
    }
    // Otherwise allocate a releaser slot and wait for a waiter
    int idx = -1;
    for (int i = 0; i < MAX_SLOTS; i++) {
        if (g_slots[i].state == 0) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        LeaveCriticalSection(&g_cs);
        Sleep(1);
        return STATUS_TIMEOUT;
    }
    if (!g_slots[idx].hRelEvent) {
        g_slots[idx].hRelEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
    } else {
        ResetEvent(g_slots[idx].hRelEvent);
    }
    g_slots[idx].key = KeyValue;
    g_slots[idx].state = 2;
    HANDLE hEv = g_slots[idx].hRelEvent;
    LeaveCriticalSection(&g_cs);

    DWORD r = WaitForSingleObjectEx(hEv, ms, Alertable ? TRUE : FALSE);
    if (r == WAIT_OBJECT_0) {
        return STATUS_SUCCESS;
    }

    EnterCriticalSection(&g_cs);
    if (g_slots[idx].state == 2 && g_slots[idx].key == KeyValue) {
        g_slots[idx].state = 0;
        g_slots[idx].key = NULL;
        LeaveCriticalSection(&g_cs);
        return STATUS_TIMEOUT;
    }
    LeaveCriticalSection(&g_cs);
    WaitForSingleObject(hEv, 100);
    return STATUS_SUCCESS;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        ensure_init();
    }
    return TRUE;
}
