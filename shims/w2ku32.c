#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// Zero-CRT Windows 2000 user32 shim (w2ku32.dll)
// Implements PrintWindow

BOOL WINAPI W2K_PrintWindow(HWND hwnd, HDC hdcBlt, UINT nFlags) {
    if (!IsWindow(hwnd) || !hdcBlt) return FALSE;
    LPARAM prf = PRF_CLIENT | PRF_CHILDREN | PRF_ERASEBKGND;
    if (!(nFlags & 1 /*PW_CLIENTONLY*/)) prf |= PRF_NONCLIENT;
    SendMessageW(hwnd, WM_PRINT, (WPARAM)hdcBlt, prf);
    return TRUE;
}

BOOL WINAPI W2K_RegisterRawInputDevices(LPCVOID pRawInputDevices, UINT uiNumDevices, UINT cbSize) {
    (void)pRawInputDevices; (void)uiNumDevices; (void)cbSize;
    return TRUE;
}

UINT WINAPI W2K_GetRawInputDeviceList(PVOID pRawInputDeviceList, PUINT puiNumDevices, UINT cbSize) {
    (void)pRawInputDeviceList; (void)cbSize;
    if (puiNumDevices) *puiNumDevices = 0;
    return 0;
}

UINT WINAPI W2K_GetRawInputDeviceInfoA(HANDLE hDevice, UINT uiCommand, LPVOID pData, PUINT pcbSize) {
    (void)hDevice; (void)uiCommand; (void)pData;
    if (pcbSize) *pcbSize = 0;
    return (UINT)-1;
}

UINT WINAPI W2K_GetRawInputData(HANDLE hRawInput, UINT uiCommand, LPVOID pData, PUINT pcbSize, UINT cbSizeHeader) {
    (void)hRawInput; (void)uiCommand; (void)pData; (void)cbSizeHeader;
    if (pcbSize) *pcbSize = 0;
    return (UINT)-1;
}

UINT WINAPI W2K_GetRawInputDeviceInfoW(HANDLE hDevice, UINT uiCommand, LPVOID pData, PUINT pcbSize) {
    (void)hDevice; (void)uiCommand; (void)pData;
    if (pcbSize) *pcbSize = 0;
    return (UINT)-1;
}

LRESULT WINAPI W2K_DefRawInputProc(PVOID *paRawInput, INT nInput, UINT cbSizeHeader) {
    (void)paRawInput; (void)nInput; (void)cbSizeHeader;
    return 0;
}

BOOL WINAPI W2K_SetProcessDPIAware(void) {
    return TRUE;
}

BOOL WINAPI W2K_GetLayeredWindowAttributes(HWND hwnd, COLORREF *pcrKey, BYTE *pbAlpha, DWORD *pdwFlags) {
    (void)hwnd;
    if (pcrKey) *pcrKey = 0;
    if (pbAlpha) *pbAlpha = 255;
    if (pdwFlags) *pdwFlags = 0;
    return FALSE;
}

BOOL WINAPI W2K_RegisterTouchWindow(HWND hwnd, ULONG ulFlags) {
    (void)hwnd; (void)ulFlags;
    return FALSE;
}

BOOL WINAPI W2K_CloseTouchInputHandle(HANDLE hTouchInput) {
    (void)hTouchInput;
    return TRUE;
}

HANDLE WINAPI W2K_RegisterPowerSettingNotification(HANDLE hRecipient, LPCVOID PowerSettingGuid, DWORD Flags) {
    (void)hRecipient; (void)PowerSettingGuid; (void)Flags;
    return (HANDLE)1;
}

BOOL WINAPI W2K_UnregisterPowerSettingNotification(HANDLE Handle) {
    (void)Handle;
    return TRUE;
}

LONG WINAPI W2K_GetDisplayConfigBufferSizes(UINT32 flags, UINT32 *numPathArrayElements, UINT32 *numModeInfoArrayElements) {
    (void)flags;
    if (numPathArrayElements) *numPathArrayElements = 0;
    if (numModeInfoArrayElements) *numModeInfoArrayElements = 0;
    return ERROR_NOT_SUPPORTED;
}

LONG WINAPI W2K_QueryDisplayConfig(UINT32 flags, UINT32 *numPathArrayElements, PVOID pathArray, UINT32 *numModeInfoArrayElements, PVOID modeInfoArray, PVOID currentTopologyId) {
    (void)flags; (void)numPathArrayElements; (void)pathArray; (void)numModeInfoArrayElements; (void)modeInfoArray; (void)currentTopologyId;
    return ERROR_NOT_SUPPORTED;
}

LONG WINAPI W2K_DisplayConfigGetDeviceInfo(PVOID requestPacket) {
    (void)requestPacket;
    return ERROR_NOT_SUPPORTED;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hInst);
    return TRUE;
}
