#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// Zero-CRT Windows 2000 ole32 shim (w2ko3.dll)
// Implements CoRegisterInitializeSpy / CoRevokeInitializeSpy (XP+)

HRESULT WINAPI W2K_CoRegisterInitializeSpy(PVOID pSpy, ULARGE_INTEGER *puliCookie) {
    (void)pSpy;
    if (puliCookie) puliCookie->QuadPart = 1;
    return S_OK;
}

HRESULT WINAPI W2K_CoRevokeInitializeSpy(ULARGE_INTEGER uliCookie) {
    (void)uliCookie;
    return S_OK;
}

HRESULT WINAPI W2K_CoGetApartmentType(int *pAptType, int *pAptQualifier) {
    if (pAptType) *pAptType = 0; // APTTYPE_STA
    if (pAptQualifier) *pAptQualifier = 0;
    return S_OK;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hInst);
    return TRUE;
}
