#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>

// Zero-CRT Windows 2000 advapi32 shim (w2k_adv.dll)
// Implements SystemFunction036 (RtlGenRandom)

BOOLEAN WINAPI W2K_SystemFunction036(PVOID RandomBuffer, ULONG RandomBufferLength) {
    if (!RandomBuffer) return FALSE;
    HCRYPTPROV hProv = 0;
    if (CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
        BOOL ok = CryptGenRandom(hProv, RandomBufferLength, (BYTE *)RandomBuffer);
        CryptReleaseContext(hProv, 0);
        if (ok) return TRUE;
    }
    // Fallback PRNG seeded with GetTickCount
    DWORD seed = GetTickCount() ^ GetCurrentProcessId() ^ GetCurrentThreadId();
    BYTE *p = (BYTE *)RandomBuffer;
    for (ULONG i = 0; i < RandomBufferLength; i++) {
        seed = seed * 1103515245 + 12345;
        p[i] = (BYTE)(seed >> 16);
    }
    return TRUE;
}

LONG WINAPI W2K_RegGetValueW(HKEY hkey, LPCWSTR lpSubKey, LPCWSTR lpValue, DWORD dwFlags, LPDWORD pdwType, PVOID pvData, LPDWORD pcbData) {
    (void)dwFlags;
    HKEY hTarget = hkey;
    BOOL opened = FALSE;
    if (lpSubKey && lpSubKey[0]) {
        LONG r = RegOpenKeyExW(hkey, lpSubKey, 0, KEY_QUERY_VALUE, &hTarget);
        if (r != ERROR_SUCCESS) return r;
        opened = TRUE;
    }
    LONG r = RegQueryValueExW(hTarget, lpValue, NULL, pdwType, (LPBYTE)pvData, pcbData);
    if (opened) RegCloseKey(hTarget);
    return r;
}

ULONG WINAPI W2K_EventRegister(LPCVOID ProviderId, LPVOID EnableCallback, PVOID CallbackContext, ULONGLONG *RegHandle) {
    (void)ProviderId; (void)EnableCallback; (void)CallbackContext;
    if (RegHandle) *RegHandle = 1;
    return ERROR_SUCCESS;
}

ULONG WINAPI W2K_EventUnregister(ULONGLONG RegHandle) {
    (void)RegHandle;
    return ERROR_SUCCESS;
}

ULONG WINAPI W2K_EventWrite(ULONGLONG RegHandle, LPCVOID EventDescriptor, ULONG UserDataCount, LPVOID UserData) {
    (void)RegHandle; (void)EventDescriptor; (void)UserDataCount; (void)UserData;
    return ERROR_SUCCESS;
}

ULONG WINAPI W2K_EventWriteTransfer(ULONGLONG RegHandle, LPCVOID EventDescriptor, LPCGUID ActivityId, LPCGUID RelatedActivityId, ULONG UserDataCount, LPVOID UserData) {
    (void)RegHandle; (void)EventDescriptor; (void)ActivityId; (void)RelatedActivityId; (void)UserDataCount; (void)UserData;
    return ERROR_SUCCESS;
}

ULONG WINAPI W2K_EventSetInformation(ULONGLONG RegHandle, ULONG InformationClass, PVOID EventInformation, ULONG InformationLength) {
    (void)RegHandle; (void)InformationClass; (void)EventInformation; (void)InformationLength;
    return ERROR_SUCCESS;
}

ULONG WINAPI W2K_StopTraceA(ULONGLONG TraceHandle, LPCSTR InstanceName, PVOID Properties) {
    (void)TraceHandle; (void)InstanceName; (void)Properties;
    return ERROR_SUCCESS;
}

ULONG __cdecl W2K_TraceMessage(ULONGLONG LoggerHandle, ULONG MessageFlags, LPCVOID MessageGuid, USHORT MessageNumber, ...) {
    (void)LoggerHandle; (void)MessageFlags; (void)MessageGuid; (void)MessageNumber;
    return ERROR_SUCCESS;
}

LONG WINAPI W2K_RegDisableReflectionKey(HKEY hBase) {
    (void)hBase;
    return ERROR_SUCCESS;
}

typedef BOOL (WINAPI *PFN_CSSDTSDW)(LPCWSTR, DWORD, PSECURITY_DESCRIPTOR *, PULONG);
typedef BOOL (WINAPI *PFN_CSSDTSDA)(LPCSTR, DWORD, PSECURITY_DESCRIPTOR *, PULONG);

// Strip Vista+ Mandatory Label SACL clauses like "S:(ML;;NW;;;S-1-16-0)" or "S:(ML;;NW;;;LW)"
// which Windows 2000 advapi32 does not understand.
BOOL WINAPI W2K_ConvertStringSecurityDescriptorToSecurityDescriptorW(
    LPCWSTR StringSecurityDescriptor,
    DWORD StringSDRevision,
    PSECURITY_DESCRIPTOR *SecurityDescriptor,
    PULONG SecurityDescriptorSize)
{
    HMODULE hAdv = GetModuleHandleA("advapi32.dll");
    if (!hAdv) hAdv = LoadLibraryA("advapi32.dll");
    PFN_CSSDTSDW pOrig = hAdv ? (PFN_CSSDTSDW)GetProcAddress(hAdv, "ConvertStringSecurityDescriptorToSecurityDescriptorW") : NULL;
    if (!pOrig) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }

    if (!StringSecurityDescriptor) {
        return pOrig(StringSecurityDescriptor, StringSDRevision, SecurityDescriptor, SecurityDescriptorSize);
    }

    // Fast path: try original first; only strip if it fails or contains S:(
    WCHAR buf[1024];
    int out = 0;
    const WCHAR *p = StringSecurityDescriptor;
    BOOL stripped = FALSE;
    while (*p && out < 1020) {
        if ((p[0] == L'S' || p[0] == L's') && p[1] == L':' && p[2] == L'(' &&
            (p[3] == L'M' || p[3] == L'm') && (p[4] == L'L' || p[4] == L'l') && p[5] == L';') {
            // Skip entire S:(ML;...) clause (including any chained parentheses)
            p += 2;
            while (*p == L'(') {
                while (*p && *p != L')') p++;
                if (*p == L')') p++;
            }
            stripped = TRUE;
            continue;
        }
        buf[out++] = *p++;
    }
    buf[out] = 0;

    if (stripped) {
        if (out == 0) {
            // Input was ONLY a Mandatory Label SACL (e.g. Chromium "S:(ML;;NW;;;LW)").
            // Do NOT fabricate a DACL-only SD or callers calling GetSecurityDescriptorSacl
            // will dereference a NULL pSacl. Fail cleanly instead.
            SetLastError(ERROR_INVALID_SID);
            return FALSE;
        }
        if (pOrig(buf, StringSDRevision, SecurityDescriptor, SecurityDescriptorSize)) {
            return TRUE;
        }
        // Win2000 also lacks XP+ SDDL SIDs like "AN" (Anonymous); fall back to Everyone DACL
        return pOrig(L"D:(A;;GA;;;WD)", StringSDRevision, SecurityDescriptor, SecurityDescriptorSize);
    }
    if (pOrig(StringSecurityDescriptor, StringSDRevision, SecurityDescriptor, SecurityDescriptorSize)) {
        return TRUE;
    }
    return pOrig(L"D:(A;;GA;;;WD)", StringSDRevision, SecurityDescriptor, SecurityDescriptorSize);
}

BOOL WINAPI W2K_ConvertStringSecurityDescriptorToSecurityDescriptorA(
    LPCSTR StringSecurityDescriptor,
    DWORD StringSDRevision,
    PSECURITY_DESCRIPTOR *SecurityDescriptor,
    PULONG SecurityDescriptorSize)
{
    HMODULE hAdv = GetModuleHandleA("advapi32.dll");
    if (!hAdv) hAdv = LoadLibraryA("advapi32.dll");
    PFN_CSSDTSDA pOrig = hAdv ? (PFN_CSSDTSDA)GetProcAddress(hAdv, "ConvertStringSecurityDescriptorToSecurityDescriptorA") : NULL;
    if (!pOrig) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }

    if (!StringSecurityDescriptor) {
        return pOrig(StringSecurityDescriptor, StringSDRevision, SecurityDescriptor, SecurityDescriptorSize);
    }

    char buf[1024];
    int out = 0;
    const char *p = StringSecurityDescriptor;
    BOOL stripped = FALSE;
    while (*p && out < 1020) {
        if ((p[0] == 'S' || p[0] == 's') && p[1] == ':' && p[2] == '(' &&
            (p[3] == 'M' || p[3] == 'm') && (p[4] == 'L' || p[4] == 'l') && p[5] == ';') {
            p += 2;
            while (*p == '(') {
                while (*p && *p != ')') p++;
                if (*p == ')') p++;
            }
            stripped = TRUE;
            continue;
        }
        buf[out++] = *p++;
    }
    buf[out] = 0;

    if (stripped) {
        if (out == 0) {
            SetLastError(ERROR_INVALID_SID);
            return FALSE;
        }
        if (pOrig(buf, StringSDRevision, SecurityDescriptor, SecurityDescriptorSize)) {
            return TRUE;
        }
        return pOrig("D:(A;;GA;;;WD)", StringSDRevision, SecurityDescriptor, SecurityDescriptorSize);
    }
    if (pOrig(StringSecurityDescriptor, StringSDRevision, SecurityDescriptor, SecurityDescriptorSize)) {
        return TRUE;
    }
    return pOrig("D:(A;;GA;;;WD)", StringSDRevision, SecurityDescriptor, SecurityDescriptorSize);
}

#ifndef LABEL_SECURITY_INFORMATION
#define LABEL_SECURITY_INFORMATION 0x00000010L
#endif

BOOL WINAPI W2K_GetKernelObjectSecurity(
    HANDLE Handle,
    SECURITY_INFORMATION RequestedInformation,
    PSECURITY_DESCRIPTOR pSecurityDescriptor,
    DWORD nLength,
    LPDWORD lpnLengthNeeded)
{
    // Windows 2000 has no Mandatory Integrity Labels (Vista+).
    // If caller asks for LABEL_SECURITY_INFORMATION (0x10), fail cleanly so Chromium's
    // sandbox doesn't receive a SACL-less SD and dereference NULL pSacl->AceCount.
    if (RequestedInformation & LABEL_SECURITY_INFORMATION) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return GetKernelObjectSecurity(Handle, RequestedInformation, pSecurityDescriptor, nLength, lpnLengthNeeded);
}

#ifndef EXTENDED_STARTUPINFO_PRESENT
#define EXTENDED_STARTUPINFO_PRESENT 0x00080000
#endif
#ifndef CREATE_PROTECTED_PROCESS
#define CREATE_PROTECTED_PROCESS 0x00040000
#endif

static void copy_bytes(void *dst, const void *src, DWORD n) {
    volatile BYTE *d = (volatile BYTE *)dst;
    const BYTE *s = (const BYTE *)src;
    while (n--) *d++ = *s++;
}

BOOL WINAPI W2K_CreateProcessAsUserW(
    HANDLE hToken, LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation)
{
    DWORD cleanFlags = dwCreationFlags & ~(EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS);
    STARTUPINFOW si;
    LPSTARTUPINFOW useSi = lpStartupInfo;
    if (lpStartupInfo && lpStartupInfo->cb > sizeof(STARTUPINFOW)) {
        copy_bytes(&si, lpStartupInfo, sizeof(STARTUPINFOW));
        si.cb = sizeof(STARTUPINFOW);
        useSi = &si;
    }
    if (CreateProcessAsUserW(hToken, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                             bInheritHandles, cleanFlags, lpEnvironment, lpCurrentDirectory, useSi, lpProcessInformation)) {
        return TRUE;
    }
    // Fallback to CreateProcessW when restricted sandbox token / privilege is unsupported on Win2000
    return CreateProcessW(lpApplicationName, lpCommandLine, NULL, NULL,
                          bInheritHandles, cleanFlags, lpEnvironment, lpCurrentDirectory, useSi, lpProcessInformation);
}

BOOL WINAPI W2K_CreateProcessAsUserA(
    HANDLE hToken, LPCSTR lpApplicationName, LPSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCSTR lpCurrentDirectory, LPSTARTUPINFOA lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation)
{
    DWORD cleanFlags = dwCreationFlags & ~(EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS);
    STARTUPINFOA si;
    LPSTARTUPINFOA useSi = lpStartupInfo;
    if (lpStartupInfo && lpStartupInfo->cb > sizeof(STARTUPINFOA)) {
        copy_bytes(&si, lpStartupInfo, sizeof(STARTUPINFOA));
        si.cb = sizeof(STARTUPINFOA);
        useSi = &si;
    }
    if (CreateProcessAsUserA(hToken, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                             bInheritHandles, cleanFlags, lpEnvironment, lpCurrentDirectory, useSi, lpProcessInformation)) {
        return TRUE;
    }
    return CreateProcessA(lpApplicationName, lpCommandLine, NULL, NULL,
                          bInheritHandles, cleanFlags, lpEnvironment, lpCurrentDirectory, useSi, lpProcessInformation);
}

BOOL WINAPI W2K_SetTokenInformation(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass, LPVOID TokenInformation, DWORD TokenInformationLength) {
    // Vista+ token classes (TokenIntegrityLevel=25, TokenUIAccess=26, TokenMandatoryPolicy=27, etc.)
    if ((int)TokenInformationClass >= 24) return TRUE;
    return SetTokenInformation(TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength);
}

BOOL WINAPI W2K_CreateRestrictedToken(
    HANDLE ExistingTokenHandle, DWORD Flags,
    DWORD DisableSidCount, PSID_AND_ATTRIBUTES SidsToDisable,
    DWORD DeletePrivilegeCount, PLUID_AND_ATTRIBUTES PrivilegesToDelete,
    DWORD RestrictedSidCount, PSID_AND_ATTRIBUTES SidsToRestrict,
    PHANDLE NewTokenHandle)
{
    // Strip Vista+ LUA_TOKEN (0x4) and WRITE_RESTRICTED (0x8)
    DWORD cleanFlags = Flags & ~0x0C;
    if (CreateRestrictedToken(ExistingTokenHandle, cleanFlags, DisableSidCount, SidsToDisable,
                              DeletePrivilegeCount, PrivilegesToDelete, RestrictedSidCount, SidsToRestrict, NewTokenHandle)) {
        return TRUE;
    }
    return DuplicateTokenEx(ExistingTokenHandle, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, NewTokenHandle);
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hInst);
    return TRUE;
}
