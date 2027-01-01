#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <iphlpapi.h>

// Zero-CRT Windows 2000 iphlpapi shim (w2k_iph.dll)
// Implements real IPv4 GetAdaptersAddresses (using Win2000 GetAdaptersInfo + GetNetworkParams)
// and CancelIPChangeNotify so Chromium NetworkChangeNotifier & DnsConfigService work cleanly.

typedef DWORD (WINAPI *PFN_GetAdaptersInfo)(PIP_ADAPTER_INFO, PULONG);
typedef DWORD (WINAPI *PFN_GetNetworkParams)(PFIXED_INFO, PULONG);

#pragma function(memset)
void * __cdecl memset(void *dst, int val, size_t n) {
    volatile BYTE *b = (volatile BYTE *)dst;
    while (n--) *b++ = (BYTE)val;
    return dst;
}

static void z_zero(void *p, size_t n) {
    volatile BYTE *b = (volatile BYTE *)p;
    while (n--) *b++ = 0;
}

static void z_copy(void *dst, const void *src, size_t n) {
    BYTE *d = (BYTE *)dst;
    const BYTE *s = (const BYTE *)src;
    while (n--) *d++ = *s++;
}

static size_t z_strlen(const char *s) {
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static DWORD parse_ipv4(const char *s) {
    if (!s || !*s) return 0;
    DWORD parts[4] = {0, 0, 0, 0};
    int idx = 0;
    while (*s && idx < 4) {
        if (*s >= '0' && *s <= '9') {
            parts[idx] = parts[idx] * 10 + (DWORD)(*s - '0');
            if (parts[idx] > 255) return 0;
        } else if (*s == '.') {
            idx++;
        } else {
            return 0;
        }
        s++;
    }
    if (idx != 3) return 0;
    return (parts[0]) | (parts[1] << 8) | (parts[2] << 16) | (parts[3] << 24);
}

static size_t align8(size_t n) {
    return (n + 7) & ~((size_t)7);
}

ULONG WINAPI W2K_GetAdaptersAddresses(
    ULONG Family,
    ULONG Flags,
    PVOID Reserved,
    PIP_ADAPTER_ADDRESSES AdapterAddresses,
    PULONG SizePointer)
{
    (void)Flags; (void)Reserved;
    if (!SizePointer) return ERROR_INVALID_PARAMETER;
    if (Family == AF_INET6) {
        *SizePointer = 0;
        return ERROR_NO_DATA;
    }

    HMODULE hIph = GetModuleHandleA("iphlpapi.dll");
    if (!hIph) hIph = LoadLibraryA("iphlpapi.dll");
    if (!hIph) {
        *SizePointer = 0;
        return ERROR_NO_DATA;
    }

    PFN_GetAdaptersInfo pGetAdaptersInfo = (PFN_GetAdaptersInfo)GetProcAddress(hIph, "GetAdaptersInfo");
    PFN_GetNetworkParams pGetNetworkParams = (PFN_GetNetworkParams)GetProcAddress(hIph, "GetNetworkParams");
    if (!pGetAdaptersInfo) {
        *SizePointer = 0;
        return ERROR_NO_DATA;
    }

    HANDLE hHeap = GetProcessHeap();

    ULONG aiLen = 0;
    DWORD r = pGetAdaptersInfo(NULL, &aiLen);
    if (r != ERROR_BUFFER_OVERFLOW || aiLen == 0) {
        *SizePointer = 0;
        return ERROR_NO_DATA;
    }
    PIP_ADAPTER_INFO pAiBuf = (PIP_ADAPTER_INFO)HeapAlloc(hHeap, HEAP_ZERO_MEMORY, aiLen);
    if (!pAiBuf) return ERROR_NOT_ENOUGH_MEMORY;
    if (pGetAdaptersInfo(pAiBuf, &aiLen) != ERROR_SUCCESS) {
        HeapFree(hHeap, 0, pAiBuf);
        *SizePointer = 0;
        return ERROR_NO_DATA;
    }

    // Also fetch system DNS servers via GetNetworkParams
    PFIXED_INFO pFixed = NULL;
    ULONG fiLen = 0;
    if (pGetNetworkParams && pGetNetworkParams(NULL, &fiLen) == ERROR_BUFFER_OVERFLOW && fiLen > 0) {
        pFixed = (PFIXED_INFO)HeapAlloc(hHeap, HEAP_ZERO_MEMORY, fiLen);
        if (pFixed && pGetNetworkParams(pFixed, &fiLen) != ERROR_SUCCESS) {
            HeapFree(hHeap, 0, pFixed);
            pFixed = NULL;
        }
    }

    // Count DNS servers
    DWORD dnsIps[8];
    int dnsCount = 0;
    if (pFixed) {
        PIP_ADDR_STRING d = &pFixed->DnsServerList;
        while (d && dnsCount < 8) {
            DWORD ip = parse_ipv4(d->IpAddress.String);
            if (ip != 0) dnsIps[dnsCount++] = ip;
            d = d->Next;
        }
    }

    // Pass 1: calculate required buffer size
    size_t needed = 0;
    int adapterCount = 0;
    for (PIP_ADAPTER_INFO a = pAiBuf; a != NULL; a = a->Next) {
        adapterCount++;
        needed += align8(sizeof(IP_ADAPTER_ADDRESSES));
        needed += align8(z_strlen(a->AdapterName) + 1);
        needed += align8((z_strlen(a->Description) + 1) * sizeof(WCHAR));
        needed += align8(32 * sizeof(WCHAR)); // FriendlyName
        needed += align8(16 * sizeof(WCHAR)); // DnsSuffix
        for (PIP_ADDR_STRING ip = &a->IpAddressList; ip != NULL; ip = ip->Next) {
            if (parse_ipv4(ip->IpAddress.String) != 0) {
                needed += align8(sizeof(IP_ADAPTER_UNICAST_ADDRESS));
                needed += align8(sizeof(struct sockaddr_in));
            }
        }
        for (int i = 0; i < dnsCount; i++) {
            needed += align8(sizeof(IP_ADAPTER_DNS_SERVER_ADDRESS));
            needed += align8(sizeof(struct sockaddr_in));
        }
    }

    if (adapterCount == 0) {
        if (pFixed) HeapFree(hHeap, 0, pFixed);
        HeapFree(hHeap, 0, pAiBuf);
        *SizePointer = 0;
        return ERROR_NO_DATA;
    }

    if (!AdapterAddresses || *SizePointer < (ULONG)needed) {
        *SizePointer = (ULONG)needed;
        if (pFixed) HeapFree(hHeap, 0, pFixed);
        HeapFree(hHeap, 0, pAiBuf);
        return ERROR_BUFFER_OVERFLOW;
    }

    // Pass 2: fill buffer
    BYTE *cur = (BYTE *)AdapterAddresses;
    z_zero(cur, needed);

    PIP_ADAPTER_ADDRESSES prevAdapter = NULL;
    int idx = 0;
    for (PIP_ADAPTER_INFO a = pAiBuf; a != NULL; a = a->Next, idx++) {
        PIP_ADAPTER_ADDRESSES aa = (PIP_ADAPTER_ADDRESSES)cur;
        cur += align8(sizeof(IP_ADAPTER_ADDRESSES));

        aa->Length = sizeof(IP_ADAPTER_ADDRESSES);
        aa->IfIndex = a->Index;
        aa->IfType = a->Type ? a->Type : IF_TYPE_ETHERNET_CSMACD;
        aa->OperStatus = IfOperStatusUp;
        aa->Mtu = 1500;
        aa->Ipv4Enabled = 1;
        aa->PhysicalAddressLength = (a->AddressLength <= MAX_ADAPTER_ADDRESS_LENGTH) ? a->AddressLength : 0;
        if (aa->PhysicalAddressLength > 0) {
            z_copy(aa->PhysicalAddress, a->Address, aa->PhysicalAddressLength);
        }

        // AdapterName (ANSI)
        size_t nameLen = z_strlen(a->AdapterName) + 1;
        aa->AdapterName = (PCHAR)cur;
        z_copy(cur, a->AdapterName, nameLen);
        cur += align8(nameLen);

        // Description (UTF-16)
        size_t descLen = z_strlen(a->Description);
        aa->Description = (PWCHAR)cur;
        for (size_t k = 0; k <= descLen; k++) {
            aa->Description[k] = (WCHAR)(unsigned char)a->Description[k];
        }
        cur += align8((descLen + 1) * sizeof(WCHAR));

        // FriendlyName (UTF-16): "Local Area Connection"
        aa->FriendlyName = (PWCHAR)cur;
        const WCHAR *fn = L"Ethernet";
        for (int k = 0; fn[k]; k++) aa->FriendlyName[k] = fn[k];
        aa->FriendlyName[8] = (WCHAR)(L'0' + (idx % 10));
        aa->FriendlyName[9] = 0;
        cur += align8(32 * sizeof(WCHAR));

        // DnsSuffix (empty)
        aa->DnsSuffix = (PWCHAR)cur;
        aa->DnsSuffix[0] = 0;
        cur += align8(16 * sizeof(WCHAR));

        // Unicast IPv4 addresses
        PIP_ADAPTER_UNICAST_ADDRESS prevUni = NULL;
        for (PIP_ADDR_STRING ip = &a->IpAddressList; ip != NULL; ip = ip->Next) {
            DWORD ipv4 = parse_ipv4(ip->IpAddress.String);
            if (ipv4 == 0) continue;

            PIP_ADAPTER_UNICAST_ADDRESS ua = (PIP_ADAPTER_UNICAST_ADDRESS)cur;
            cur += align8(sizeof(IP_ADAPTER_UNICAST_ADDRESS));
            struct sockaddr_in *sin = (struct sockaddr_in *)cur;
            cur += align8(sizeof(struct sockaddr_in));

            sin->sin_family = AF_INET;
            sin->sin_addr.s_addr = ipv4;

            ua->Length = sizeof(IP_ADAPTER_UNICAST_ADDRESS);
            ua->Address.lpSockaddr = (LPSOCKADDR)sin;
            ua->Address.iSockaddrLength = sizeof(struct sockaddr_in);
            ua->PrefixOrigin = IpPrefixOriginManual;
            ua->SuffixOrigin = IpSuffixOriginManual;
            ua->DadState = IpDadStatePreferred;
            ua->ValidLifetime = 0xFFFFFFFF;
            ua->PreferredLifetime = 0xFFFFFFFF;
            ua->LeaseLifetime = 0xFFFFFFFF;

            if (!prevUni) aa->FirstUnicastAddress = ua;
            else prevUni->Next = ua;
            prevUni = ua;
        }

        // DNS server addresses
        PIP_ADAPTER_DNS_SERVER_ADDRESS prevDns = NULL;
        for (int i = 0; i < dnsCount; i++) {
            PIP_ADAPTER_DNS_SERVER_ADDRESS da = (PIP_ADAPTER_DNS_SERVER_ADDRESS)cur;
            cur += align8(sizeof(IP_ADAPTER_DNS_SERVER_ADDRESS));
            struct sockaddr_in *sin = (struct sockaddr_in *)cur;
            cur += align8(sizeof(struct sockaddr_in));

            sin->sin_family = AF_INET;
            sin->sin_addr.s_addr = dnsIps[i];

            da->Length = sizeof(IP_ADAPTER_DNS_SERVER_ADDRESS);
            da->Address.lpSockaddr = (LPSOCKADDR)sin;
            da->Address.iSockaddrLength = sizeof(struct sockaddr_in);

            if (!prevDns) aa->FirstDnsServerAddress = da;
            else prevDns->Next = da;
            prevDns = da;
        }

        if (prevAdapter) prevAdapter->Next = aa;
        prevAdapter = aa;
    }

    *SizePointer = (ULONG)needed;
    if (pFixed) HeapFree(hHeap, 0, pFixed);
    HeapFree(hHeap, 0, pAiBuf);
    return ERROR_SUCCESS;
}

BOOL WINAPI W2K_CancelIPChangeNotify(LPOVERLAPPED notifyOverlapped) {
    (void)notifyOverlapped;
    return TRUE;
}

#include <tlhelp32.h>

typedef struct {
    DWORD dwState;
    DWORD dwLocalAddr;
    DWORD dwLocalPort;
    DWORD dwRemoteAddr;
    DWORD dwRemotePort;
} W2K_MIB_TCPROW;

typedef struct {
    DWORD dwNumEntries;
    W2K_MIB_TCPROW table[1];
} W2K_MIB_TCPTABLE;

typedef struct {
    DWORD dwState;
    DWORD dwLocalAddr;
    DWORD dwLocalPort;
    DWORD dwRemoteAddr;
    DWORD dwRemotePort;
    DWORD dwOwningPid;
} W2K_MIB_TCPROW_OWNER_PID;

typedef struct {
    DWORD dwNumEntries;
    W2K_MIB_TCPROW_OWNER_PID table[1];
} W2K_MIB_TCPTABLE_OWNER_PID;

typedef DWORD (WINAPI *PFN_GetTcpTable)(W2K_MIB_TCPTABLE *, PDWORD, BOOL);

static DWORD find_steamwebhelper_pid(void) {
    DWORD myPid = GetCurrentProcessId();
    DWORD fallbackPid = myPid;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return myPid;
    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            if (lstrcmpiA(pe.szExeFile, "steamwebhelper.exe") == 0) {
                if (pe.th32ParentProcessID == myPid) {
                    CloseHandle(snap);
                    return pe.th32ProcessID;
                }
                fallbackPid = pe.th32ProcessID;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return fallbackPid;
}

DWORD WINAPI W2K_GetExtendedTcpTable(PVOID pTcpTable, PDWORD pdwSize, BOOL bOrder, ULONG ulAf, DWORD TableClass, ULONG Reserved) {
    (void)Reserved;
    if (!pdwSize) return ERROR_INVALID_PARAMETER;
    if (ulAf != 2 /*AF_INET*/) {
        if (!pTcpTable || *pdwSize < 4) { *pdwSize = 4; return ERROR_INSUFFICIENT_BUFFER; }
        *(DWORD *)pTcpTable = 0;
        *pdwSize = 4;
        return NO_ERROR;
    }

    HMODULE hIph = GetModuleHandleA("iphlpapi.dll");
    if (!hIph) hIph = LoadLibraryA("iphlpapi.dll");
    PFN_GetTcpTable pGetTcp = hIph ? (PFN_GetTcpTable)GetProcAddress(hIph, "GetTcpTable") : NULL;
    if (!pGetTcp) return ERROR_NOT_SUPPORTED;

    DWORD rawSz = 0;
    DWORD r = pGetTcp(NULL, &rawSz, bOrder);
    if (r != ERROR_INSUFFICIENT_BUFFER || rawSz < 4) {
        if (r == NO_ERROR) {
            if (!pTcpTable || *pdwSize < 4) { *pdwSize = 4; return ERROR_INSUFFICIENT_BUFFER; }
            *(DWORD *)pTcpTable = 0;
            return NO_ERROR;
        }
        return r;
    }
    W2K_MIB_TCPTABLE *raw = (W2K_MIB_TCPTABLE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, rawSz + 64);
    if (!raw) return ERROR_NOT_ENOUGH_MEMORY;
    r = pGetTcp(raw, &rawSz, bOrder);
    if (r != NO_ERROR) {
        HeapFree(GetProcessHeap(), 0, raw);
        return r;
    }

    // Count matching rows (TableClass 3=LISTENER, 4=CONNECTIONS, 5=ALL; 0/1/2=BASIC)
    BOOL wantOwnerPid = (TableClass >= 3);
    DWORD rowSz = wantOwnerPid ? sizeof(W2K_MIB_TCPROW_OWNER_PID) : sizeof(W2K_MIB_TCPROW);
    DWORD count = 0;
    for (DWORD i = 0; i < raw->dwNumEntries; i++) {
        DWORD st = raw->table[i].dwState;
        if ((TableClass == 0 || TableClass == 3) && st != 2 /*LISTEN*/) continue;
        if ((TableClass == 1 || TableClass == 4) && st == 2 /*LISTEN*/) continue;
        count++;
    }

    DWORD needed = 4 + count * rowSz;
    if (!pTcpTable || *pdwSize < needed) {
        *pdwSize = needed;
        HeapFree(GetProcessHeap(), 0, raw);
        return ERROR_INSUFFICIENT_BUFFER;
    }

    DWORD helperPid = wantOwnerPid ? find_steamwebhelper_pid() : 0;
    DWORD myPid = GetCurrentProcessId();
    *(DWORD *)pTcpTable = count;
    BYTE *outPtr = (BYTE *)pTcpTable + 4;
    for (DWORD i = 0; i < raw->dwNumEntries; i++) {
        DWORD st = raw->table[i].dwState;
        if ((TableClass == 0 || TableClass == 3) && st != 2) continue;
        if ((TableClass == 1 || TableClass == 4) && st == 2) continue;
        if (wantOwnerPid) {
            W2K_MIB_TCPROW_OWNER_PID *dst = (W2K_MIB_TCPROW_OWNER_PID *)outPtr;
            dst->dwState      = raw->table[i].dwState;
            dst->dwLocalAddr  = raw->table[i].dwLocalAddr;
            dst->dwLocalPort  = raw->table[i].dwLocalPort;
            dst->dwRemoteAddr = raw->table[i].dwRemoteAddr;
            dst->dwRemotePort = raw->table[i].dwRemotePort;
            dst->dwOwningPid  = (st == 2) ? myPid : helperPid;
        } else {
            W2K_MIB_TCPROW *dst = (W2K_MIB_TCPROW *)outPtr;
            *dst = raw->table[i];
        }
        outPtr += rowSz;
    }
    *pdwSize = needed;
    HeapFree(GetProcessHeap(), 0, raw);
    return NO_ERROR;
}

DWORD WINAPI W2K_GetIfTable2(PVOID *Table) {
    if (Table) *Table = NULL;
    return ERROR_NOT_SUPPORTED;
}

void WINAPI W2K_FreeMibTable(PVOID Memory) {
    if (Memory) HeapFree(GetProcessHeap(), 0, Memory);
}

DWORD WINAPI W2K_ConvertInterfaceGuidToLuid(LPCVOID InterfaceGuid, PVOID InterfaceLuid) {
    (void)InterfaceGuid; (void)InterfaceLuid;
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI W2K_GetIfEntry2(PVOID Row) {
    (void)Row;
    return ERROR_NOT_SUPPORTED;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hInst);
    return TRUE;
}
