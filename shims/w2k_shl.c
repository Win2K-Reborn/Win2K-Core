#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>

// Zero-CRT Windows 2000 shell32 shim (w2k_shl.dll)

typedef HRESULT (WINAPI *PFN_SHGetFolderPathW)(HWND, int, HANDLE, DWORD, LPWSTR);
typedef LPVOID (WINAPI *PFN_CoTaskMemAlloc)(SIZE_T);

static int guid_eq(const GUID *a, const GUID *b) {
    const DWORD *pa = (const DWORD *)a;
    const DWORD *pb = (const DWORD *)b;
    return pa[0] == pb[0] && pa[1] == pb[1] && pa[2] == pb[2] && pa[3] == pb[3];
}

// Common KnownFolder GUIDs
static const GUID KF_RoamingAppData = {0x3EB685DB, 0x65F9, 0x4CF6, {0xA0,0x3A,0xE3,0xEF,0x65,0x72,0x9F,0x3D}};
static const GUID KF_LocalAppData   = {0xF1B32785, 0x6FBA, 0x4FCF, {0x9D,0x55,0x7B,0x8E,0x7F,0x15,0x70,0x91}};
static const GUID KF_Desktop        = {0xB4BFCC3A, 0xDB2C, 0x424C, {0xB0,0x29,0x7F,0xE9,0x9A,0x87,0xC6,0x41}};
static const GUID KF_Documents      = {0xFDD39AD0, 0x238F, 0x46AF, {0xAD,0xB4,0x6C,0x85,0x48,0x03,0x69,0xC7}};
static const GUID KF_Profile        = {0x5E6C858F, 0x0E22, 0x4760, {0x9A,0xFE,0xEA,0x33,0x17,0xB6,0x71,0x73}};
static const GUID KF_ProgramData    = {0x62AB5D82, 0xFDC1, 0x4DC3, {0xA9,0xDD,0x07,0x0D,0x1D,0x49,0x5D,0x97}};
static const GUID KF_ProgramFiles   = {0x905E63B6, 0xC1BF, 0x494E, {0xB2,0x9C,0x65,0xB7,0x32,0xD3,0xD2,0x1A}};
static const GUID KF_ProgramFilesX86= {0x7C5A40EF, 0xA0FB, 0x4BFC, {0x87,0x4A,0xC0,0xF2,0xE0,0xB9,0xFA,0x8E}};
static const GUID KF_Downloads      = {0x374DE290, 0x123F, 0x4565, {0x91,0x64,0x39,0xC4,0x92,0x5E,0x46,0x7B}};
static const GUID KF_PublicDesktop  = {0xC4AA340D, 0xF20F, 0x4863, {0xAF,0xEF,0xF8,0x7E,0xF2,0xE6,0xBA,0x25}};
static const GUID KF_StartMenu      = {0x625B53C3, 0xAB48, 0x4EC1, {0xBA,0x1F,0xA1,0xEF,0x41,0x46,0xFC,0x19}};
static const GUID KF_Programs       = {0xA77F5D77, 0x2E2B, 0x44C3, {0xA6,0xA2,0xAB,0xA6,0x01,0x05,0x4A,0x51}};
static const GUID KF_Fonts          = {0xFD228CB7, 0xAE11, 0x4AE3, {0x86,0x4C,0x16,0xF3,0x91,0x0A,0xB8,0xFE}};
static const GUID KF_System         = {0x1AC14E77, 0x02E7, 0x4E5D, {0xB7,0x44,0x2E,0xB1,0xAE,0x51,0x98,0xB7}};
static const GUID KF_Windows        = {0xF38BF404, 0x1D43, 0x42F2, {0x93,0x05,0x67,0xDE,0x0B,0x28,0xFC,0x23}};

HRESULT WINAPI W2K_SHGetKnownFolderPath(const GUID *rfid, DWORD dwFlags, HANDLE hToken, PWSTR *ppszPath) {
    (void)dwFlags;
    if (!rfid || !ppszPath) return E_INVALIDARG;
    *ppszPath = NULL;

    int csidl = CSIDL_LOCAL_APPDATA;
    if (guid_eq(rfid, &KF_RoamingAppData))       csidl = CSIDL_APPDATA;
    else if (guid_eq(rfid, &KF_LocalAppData))    csidl = CSIDL_LOCAL_APPDATA;
    else if (guid_eq(rfid, &KF_Desktop))         csidl = CSIDL_DESKTOPDIRECTORY;
    else if (guid_eq(rfid, &KF_Documents))       csidl = CSIDL_PERSONAL;
    else if (guid_eq(rfid, &KF_Profile))         csidl = CSIDL_PROFILE;
    else if (guid_eq(rfid, &KF_ProgramData))     csidl = CSIDL_COMMON_APPDATA;
    else if (guid_eq(rfid, &KF_ProgramFiles))    csidl = CSIDL_PROGRAM_FILES;
    else if (guid_eq(rfid, &KF_ProgramFilesX86)) csidl = CSIDL_PROGRAM_FILES;
    else if (guid_eq(rfid, &KF_Downloads))       csidl = CSIDL_PERSONAL;
    else if (guid_eq(rfid, &KF_PublicDesktop))   csidl = CSIDL_COMMON_DESKTOPDIRECTORY;
    else if (guid_eq(rfid, &KF_StartMenu))       csidl = CSIDL_STARTMENU;
    else if (guid_eq(rfid, &KF_Programs))        csidl = CSIDL_PROGRAMS;
    else if (guid_eq(rfid, &KF_Fonts))           csidl = CSIDL_FONTS;
    else if (guid_eq(rfid, &KF_System))          csidl = CSIDL_SYSTEM;
    else if (guid_eq(rfid, &KF_Windows))         csidl = CSIDL_WINDOWS;

    HMODULE hSh = GetModuleHandleA("shell32.dll");
    if (!hSh) hSh = LoadLibraryA("shell32.dll");
    PFN_SHGetFolderPathW pSHGFP = hSh ? (PFN_SHGetFolderPathW)GetProcAddress(hSh, "SHGetFolderPathW") : NULL;
    if (!pSHGFP) return E_FAIL;

    WCHAR buf[MAX_PATH];
    buf[0] = 0;
    HRESULT hr = pSHGFP(NULL, csidl | 0x8000 /*CSIDL_FLAG_CREATE*/, hToken, 0, buf);
    if (FAILED(hr)) hr = pSHGFP(NULL, csidl, hToken, 0, buf);
    if (FAILED(hr)) return hr;

    HMODULE hOle = GetModuleHandleA("ole32.dll");
    if (!hOle) hOle = LoadLibraryA("ole32.dll");
    PFN_CoTaskMemAlloc pAlloc = hOle ? (PFN_CoTaskMemAlloc)GetProcAddress(hOle, "CoTaskMemAlloc") : NULL;
    if (!pAlloc) return E_OUTOFMEMORY;

    int len = lstrlenW(buf) + 1;
    PWSTR out = (PWSTR)pAlloc((SIZE_T)len * sizeof(WCHAR));
    if (!out) return E_OUTOFMEMORY;
    for (int i = 0; i < len; i++) out[i] = buf[i];
    *ppszPath = out;
    return S_OK;
}

HRESULT WINAPI W2K_SHCreateShellItem(LPCVOID pidlParent, PVOID psfParent, LPCVOID pidl, PVOID *ppsi) {
    (void)pidlParent; (void)psfParent; (void)pidl;
    if (ppsi) *ppsi = NULL;
    return E_NOTIMPL;
}

HRESULT WINAPI W2K_SHCreateItemFromParsingName(PCWSTR pszPath, PVOID pbc, REFIID riid, void **ppv) {
    (void)pszPath; (void)pbc; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOTIMPL;
}

HRESULT WINAPI W2K_SHGetPropertyStoreForWindow(HWND hwnd, REFIID riid, void **ppv) {
    (void)hwnd; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOTIMPL;
}

HRESULT WINAPI W2K_SHGetStockIconInfo(int siid, UINT uFlags, PVOID psii) {
    (void)siid; (void)uFlags; (void)psii;
    return E_NOTIMPL;
}

HRESULT WINAPI W2K_SHOpenFolderAndSelectItems(LPCVOID pidlFolder, UINT cidl, LPCVOID apidl, DWORD dwFlags) {
    (void)pidlFolder; (void)cidl; (void)apidl; (void)dwFlags;
    return E_NOTIMPL;
}

HRESULT WINAPI W2K_SHOpenWithDialog(HWND hwndParent, LPCVOID poainfo) {
    (void)hwndParent; (void)poainfo;
    return E_NOTIMPL;
}

HRESULT WINAPI W2K_SHQueryUserNotificationState(int *pquns) {
    if (pquns) *pquns = 5; // QUNS_ACCEPTS_NOTIFICATIONS
    return S_OK;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hInst);
    return TRUE;
}
