#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// Zero-CRT Windows 2000 wtsapi32 shim (w2kwts.dll)
// Implements WTSRegisterSessionNotification / WTSUnRegisterSessionNotification (XP+)

BOOL WINAPI W2K_WTSRegisterSessionNotification(HWND hWnd, DWORD dwFlags) {
    (void)hWnd; (void)dwFlags;
    return TRUE;
}

BOOL WINAPI W2K_WTSUnRegisterSessionNotification(HWND hWnd) {
    (void)hWnd;
    return TRUE;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hInst);
    return TRUE;
}
