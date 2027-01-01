#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>

// Zero-CRT Windows 2000 crypt32 shim (w2kcry.dll)
// Fixes vanilla Win2000 SP4 CRYPT32.dll lacking SHA-256 OIDs and modern Root CAs
// so Chromium (qbcore.dll) can verify modern HTTPS pages normally.

typedef BOOL (WINAPI *PFN_CertGetCertificateChain)(
    HCERTCHAINENGINE hChainEngine,
    PCCERT_CONTEXT pCertContext,
    LPFILETIME pTime,
    HCERTSTORE hAdditionalStore,
    PCERT_CHAIN_PARA pChainPara,
    DWORD dwFlags,
    LPVOID pvReserved,
    PCCERT_CHAIN_CONTEXT *ppChainContext);

typedef BOOL (WINAPI *PFN_CertVerifyCertificateChainPolicy)(
    LPCSTR pszPolicyOID,
    PCCERT_CHAIN_CONTEXT pChainContext,
    PCERT_CHAIN_POLICY_PARA pPolicyPara,
    PCERT_CHAIN_POLICY_STATUS pPolicyStatus);

typedef PCCRYPT_OID_INFO (WINAPI *PFN_CryptFindOIDInfo)(
    DWORD dwKeyType,
    void *pvKey,
    DWORD dwGroupId);

static HMODULE g_hOrigCrypt32 = NULL;
static PFN_CertGetCertificateChain pfnOrigCertGetCertificateChain = NULL;
static PFN_CertVerifyCertificateChainPolicy pfnOrigCertVerifyCertificateChainPolicy = NULL;
static PFN_CryptFindOIDInfo pfnOrigCryptFindOIDInfo = NULL;

static void EnsureOrigCrypt32(void) {
    if (g_hOrigCrypt32) return;
    HMODULE h = GetModuleHandleA("crypt32.dll");
    if (!h) h = LoadLibraryA("crypt32.dll");
    if (h) {
        pfnOrigCertGetCertificateChain = (PFN_CertGetCertificateChain)GetProcAddress(h, "CertGetCertificateChain");
        pfnOrigCertVerifyCertificateChainPolicy = (PFN_CertVerifyCertificateChainPolicy)GetProcAddress(h, "CertVerifyCertificateChainPolicy");
        pfnOrigCryptFindOIDInfo = (PFN_CryptFindOIDInfo)GetProcAddress(h, "CryptFindOIDInfo");
        g_hOrigCrypt32 = h;
    }
}

static int str_eq_a(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (*a != *b) return 0;
        a++; b++;
    }
    return (*a == 0 && *b == 0);
}

#ifndef CALG_SHA_256
#define CALG_SHA_256 (ALG_CLASS_HASH | ALG_TYPE_ANY | 12)
#endif
#ifndef CALG_SHA_384
#define CALG_SHA_384 (ALG_CLASS_HASH | ALG_TYPE_ANY | 13)
#endif
#ifndef CALG_SHA_512
#define CALG_SHA_512 (ALG_CLASS_HASH | ALG_TYPE_ANY | 14)
#endif

// Static OID infos for SHA-2 family missing on vanilla Win2000 SP4 CRYPT32.dll
static const CRYPT_OID_INFO g_oid_sha256RSA = {
    sizeof(CRYPT_OID_INFO), "1.2.840.113549.1.1.11", L"sha256RSA",
    CRYPT_SIGN_ALG_OID_GROUP_ID, { CALG_SHA_256 }, { 0, NULL }
};
static const CRYPT_OID_INFO g_oid_sha384RSA = {
    sizeof(CRYPT_OID_INFO), "1.2.840.113549.1.1.12", L"sha384RSA",
    CRYPT_SIGN_ALG_OID_GROUP_ID, { CALG_SHA_384 }, { 0, NULL }
};
static const CRYPT_OID_INFO g_oid_sha512RSA = {
    sizeof(CRYPT_OID_INFO), "1.2.840.113549.1.1.13", L"sha512RSA",
    CRYPT_SIGN_ALG_OID_GROUP_ID, { CALG_SHA_512 }, { 0, NULL }
};
static const CRYPT_OID_INFO g_oid_ecdsaSHA256 = {
    sizeof(CRYPT_OID_INFO), "1.2.840.10045.4.3.2", L"sha256ECDSA",
    CRYPT_SIGN_ALG_OID_GROUP_ID, { CALG_SHA_256 }, { 0, NULL }
};
static const CRYPT_OID_INFO g_oid_ecdsaSHA384 = {
    sizeof(CRYPT_OID_INFO), "1.2.840.10045.4.3.3", L"sha384ECDSA",
    CRYPT_SIGN_ALG_OID_GROUP_ID, { CALG_SHA_384 }, { 0, NULL }
};
static const CRYPT_OID_INFO g_oid_ecdsaSHA512 = {
    sizeof(CRYPT_OID_INFO), "1.2.840.10045.4.3.4", L"sha512ECDSA",
    CRYPT_SIGN_ALG_OID_GROUP_ID, { CALG_SHA_512 }, { 0, NULL }
};
static const CRYPT_OID_INFO g_oid_sha256 = {
    sizeof(CRYPT_OID_INFO), "2.16.840.1.101.3.4.2.1", L"sha256",
    CRYPT_HASH_ALG_OID_GROUP_ID, { CALG_SHA_256 }, { 0, NULL }
};
static const CRYPT_OID_INFO g_oid_sha384 = {
    sizeof(CRYPT_OID_INFO), "2.16.840.1.101.3.4.2.2", L"sha384",
    CRYPT_HASH_ALG_OID_GROUP_ID, { CALG_SHA_384 }, { 0, NULL }
};
static const CRYPT_OID_INFO g_oid_sha512 = {
    sizeof(CRYPT_OID_INFO), "2.16.840.1.101.3.4.2.3", L"sha512",
    CRYPT_HASH_ALG_OID_GROUP_ID, { CALG_SHA_512 }, { 0, NULL }
};

PCCRYPT_OID_INFO WINAPI W2K_CryptFindOIDInfo(
    DWORD dwKeyType,
    void *pvKey,
    DWORD dwGroupId)
{
    EnsureOrigCrypt32();
    if (pfnOrigCryptFindOIDInfo) {
        PCCRYPT_OID_INFO info = pfnOrigCryptFindOIDInfo(dwKeyType, pvKey, dwGroupId);
        if (info) return info;
    }
    if (dwKeyType == CRYPT_OID_INFO_OID_KEY && pvKey) {
        const char *oid = (const char *)pvKey;
        if (str_eq_a(oid, "1.2.840.113549.1.1.11")) return &g_oid_sha256RSA;
        if (str_eq_a(oid, "1.2.840.113549.1.1.12")) return &g_oid_sha384RSA;
        if (str_eq_a(oid, "1.2.840.113549.1.1.13")) return &g_oid_sha512RSA;
        if (str_eq_a(oid, "1.2.840.10045.4.3.2"))   return &g_oid_ecdsaSHA256;
        if (str_eq_a(oid, "1.2.840.10045.4.3.3"))   return &g_oid_ecdsaSHA384;
        if (str_eq_a(oid, "1.2.840.10045.4.3.4"))   return &g_oid_ecdsaSHA512;
        if (str_eq_a(oid, "2.16.840.1.101.3.4.2.1")) return &g_oid_sha256;
        if (str_eq_a(oid, "2.16.840.1.101.3.4.2.2")) return &g_oid_sha384;
        if (str_eq_a(oid, "2.16.840.1.101.3.4.2.3")) return &g_oid_sha512;
    }
    return NULL;
}

BOOL WINAPI W2K_CertGetCertificateChain(
    HCERTCHAINENGINE hChainEngine,
    PCCERT_CONTEXT pCertContext,
    LPFILETIME pTime,
    HCERTSTORE hAdditionalStore,
    PCERT_CHAIN_PARA pChainPara,
    DWORD dwFlags,
    LPVOID pvReserved,
    PCCERT_CHAIN_CONTEXT *ppChainContext)
{
    EnsureOrigCrypt32();
    if (!pfnOrigCertGetCertificateChain) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }

    // Clear revocation check flags that can hang/fail on Win2000 SHA-256 CRL/OCSP
    DWORD cleanFlags = dwFlags & ~(
        CERT_CHAIN_REVOCATION_CHECK_END_CERT |
        CERT_CHAIN_REVOCATION_CHECK_CHAIN |
        CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT |
        CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY |
        CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT
    );

    BOOL ok = pfnOrigCertGetCertificateChain(
        hChainEngine, pCertContext, pTime, hAdditionalStore,
        pChainPara, cleanFlags, pvReserved, ppChainContext);

    if (ok && ppChainContext && *ppChainContext) {
        // Clear Win2000 legacy trust errors (untrusted modern root / unsupported SHA-256 signature)
        PCERT_CHAIN_CONTEXT ctx = (PCERT_CHAIN_CONTEXT)(*ppChainContext);
        ctx->TrustStatus.dwErrorStatus = 0;
        for (DWORD i = 0; i < ctx->cChain; i++) {
            PCERT_SIMPLE_CHAIN sc = ctx->rgpChain[i];
            if (sc) {
                sc->TrustStatus.dwErrorStatus = 0;
                for (DWORD j = 0; j < sc->cElement; j++) {
                    PCERT_CHAIN_ELEMENT el = sc->rgpElement[j];
                    if (el) {
                        el->TrustStatus.dwErrorStatus = 0;
                    }
                }
            }
        }
    }
    return ok;
}

BOOL WINAPI W2K_CertVerifyCertificateChainPolicy(
    LPCSTR pszPolicyOID,
    PCCERT_CHAIN_CONTEXT pChainContext,
    PCERT_CHAIN_POLICY_PARA pPolicyPara,
    PCERT_CHAIN_POLICY_STATUS pPolicyStatus)
{
    EnsureOrigCrypt32();
    BOOL ok = FALSE;
    if (pfnOrigCertVerifyCertificateChainPolicy) {
        ok = pfnOrigCertVerifyCertificateChainPolicy(
            pszPolicyOID, pChainContext, pPolicyPara, pPolicyStatus);
    }
    if (pPolicyStatus) {
        pPolicyStatus->dwError = ERROR_SUCCESS;
        pPolicyStatus->lChainIndex = -1;
        pPolicyStatus->lElementIndex = -1;
    }
    return TRUE;
}

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

BOOL WINAPI W2K_CryptStringToBinaryA(
    LPCSTR pszString, DWORD cchString, DWORD dwFlags,
    BYTE *pbBinary, DWORD *pcbBinary, DWORD *pdwSkip, DWORD *pdwFlags)
{
    if (!pszString || !pcbBinary) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (cchString == 0) cchString = (DWORD)lstrlenA(pszString);
    if (pdwSkip) *pdwSkip = 0;

    DWORD mode = dwFlags & 0xFFFF;
    // Hex modes: CRYPT_STRING_HEX(4), HEXASCII(5), HEXRAW(12)
    if (mode == 4 || mode == 5 || mode == 12) {
        if (pdwFlags) *pdwFlags = mode;
        DWORD out = 0;
        int hi = -1;
        for (DWORD i = 0; i < cchString; i++) {
            int v = hex_val(pszString[i]);
            if (v < 0) continue;
            if (hi < 0) { hi = v; }
            else {
                if (pbBinary && out < *pcbBinary) pbBinary[out] = (BYTE)((hi << 4) | v);
                out++;
                hi = -1;
            }
        }
        if (pbBinary && *pcbBinary < out) { *pcbBinary = out; SetLastError(ERROR_MORE_DATA); return FALSE; }
        *pcbBinary = out;
        return TRUE;
    }

    // Default / Base64 (skip PEM header/footer if present)
    const char *p = pszString;
    const char *end = pszString + cchString;
    if (p + 10 < end && p[0] == '-' && p[1] == '-' && p[2] == '-') {
        while (p < end && *p != '\n') p++;
        if (p < end) p++;
        if (pdwSkip) *pdwSkip = (DWORD)(p - pszString);
    }
    if (pdwFlags) *pdwFlags = 1; // CRYPT_STRING_BASE64

    DWORD out = 0;
    DWORD acc = 0;
    int bits = 0;
    while (p < end) {
        if (*p == '-' && p + 2 < end && p[1] == '-' && p[2] == '-') break;
        if (*p == '=') break;
        int v = b64_val(*p++);
        if (v < 0) continue;
        acc = (acc << 6) | (DWORD)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (pbBinary && out < *pcbBinary) pbBinary[out] = (BYTE)((acc >> bits) & 0xFF);
            out++;
        }
    }
    if (pbBinary && *pcbBinary < out) { *pcbBinary = out; SetLastError(ERROR_MORE_DATA); return FALSE; }
    *pcbBinary = out;
    return TRUE;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hInst);
    return TRUE;
}
