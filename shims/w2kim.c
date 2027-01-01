#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// Zero-CRT Windows 2000 imm32 shim (w2kim.dll)
// Implements ImmDisableTextFrameService (XP+)

BOOL WINAPI W2K_ImmDisableTextFrameService(DWORD idThread) {
    (void)idThread;
    return TRUE;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hInst);
    return TRUE;
}
