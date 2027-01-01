#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>

// Zero-CRT Windows 2000 complete Winsock2 shim (w2kws2.dll)
// Implements: GetAddrInfoW/FreeAddrInfoW/GetNameInfoW, getaddrinfo/freeaddrinfo/getnameinfo,
// inet_pton/inet_ntop, async ConnectEx + IOCP + SO_UPDATE_CONNECT_CONTEXT

#pragma function(memset)
void * __cdecl memset(void *p, int v, size_t n) {
    volatile BYTE *b = (volatile BYTE *)p;
    while (n--) *b++ = (BYTE)v;
    return p;
}

#ifndef SIO_GET_EXTENSION_FUNCTION_POINTER
#define SIO_GET_EXTENSION_FUNCTION_POINTER 0xC8000006
#endif
#ifndef SO_UPDATE_CONNECT_CONTEXT
#define SO_UPDATE_CONNECT_CONTEXT 0x7010
#endif

static const GUID kWsaidConnectEx =
    { 0x25a207b9, 0xddf3, 0x4660, { 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e } };

#define MAX_SOCK_MAP 512
typedef struct {
    SOCKET s;
    HANDLE iocp;
    ULONG_PTR key;
} SockIocp;

static CRITICAL_SECTION g_cs;
static SockIocp g_map[MAX_SOCK_MAP];
static LONG g_inited = 0;
static HANDLE g_last_iocp = NULL;
static int g_iat_hooked = 0;

static void ensure_init(void) {
    if (InterlockedCompareExchange(&g_inited, 1, 0) == 0) {
        InitializeCriticalSection(&g_cs);
        memset(g_map, 0, sizeof(g_map));
        InterlockedExchange(&g_inited, 2);
    } else {
        while (g_inited != 2) Sleep(0);
    }
}

static HANDLE WINAPI W2K_CreateIoCompletionPort(HANDLE FileHandle, HANDLE ExistingCompletionPort, ULONG_PTR CompletionKey, DWORD NumberOfConcurrentThreads) {
    HANDLE h = CreateIoCompletionPort(FileHandle, ExistingCompletionPort, CompletionKey, NumberOfConcurrentThreads);
    if (h) {
        ensure_init();
        EnterCriticalSection(&g_cs);
        if (FileHandle == INVALID_HANDLE_VALUE) {
            g_last_iocp = h;
        } else {
            int free_idx = -1;
            for (int i = 0; i < MAX_SOCK_MAP; i++) {
                if (g_map[i].s == (SOCKET)FileHandle) { free_idx = i; break; }
                if (free_idx < 0 && g_map[i].s == 0) free_idx = i;
            }
            if (free_idx >= 0) {
                g_map[free_idx].s = (SOCKET)FileHandle;
                g_map[free_idx].iocp = ExistingCompletionPort ? ExistingCompletionPort : h;
                g_map[free_idx].key = CompletionKey;
            }
        }
        LeaveCriticalSection(&g_cs);
    }
    return h;
}

static void hook_libuv_iocp(void) {
    if (g_iat_hooked) return;
    HMODULE hMod = GetModuleHandleA("libuv.dll");
    if (!hMod) return;
    BYTE *base = (BYTE *)hMod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(base + dos->e_lfanew);
    DWORD imp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!imp_rva) return;

    FARPROC orig_cicp = GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateIoCompletionPort");
    if (!orig_cicp) return;

    IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR *)(base + imp_rva);
    while (imp->Name) {
        const char *dll = (const char *)(base + imp->Name);
        if (lstrcmpiA(dll, "kernel32.dll") == 0 || lstrcmpiA(dll, "w2k_k32.dll") == 0) {
            DWORD *ft = (DWORD *)(base + imp->FirstThunk);
            while (*ft) {
                if (*ft == (DWORD)orig_cicp) {
                    DWORD oldp = 0;
                    if (VirtualProtect(ft, 4, PAGE_EXECUTE_READWRITE, &oldp)) {
                        *ft = (DWORD)W2K_CreateIoCompletionPort;
                        VirtualProtect(ft, 4, oldp, &oldp);
                        g_iat_hooked = 1;
                    }
                    return;
                }
                ft++;
            }
        }
        imp++;
    }
}

typedef BOOL (WINAPI *PFN_W2K_LookupSockIocp)(HANDLE, HANDLE *, ULONG_PTR *);
typedef void (WINAPI *PFN_W2K_ForgetSockIocp)(HANDLE);

static BOOL lookup_sock_iocp(SOCKET s, HANDLE *out_iocp, ULONG_PTR *out_key) {
    HMODULE hK32 = GetModuleHandleA("w2k_k32.dll");
    if (hK32) {
        PFN_W2K_LookupSockIocp pfn = (PFN_W2K_LookupSockIocp)GetProcAddress(hK32, "W2K_LookupSockIocp");
        if (pfn && pfn((HANDLE)s, out_iocp, out_key)) return TRUE;
    }
    ensure_init();
    EnterCriticalSection(&g_cs);
    for (int i = 0; i < MAX_SOCK_MAP; i++) {
        if (g_map[i].s == s) {
            *out_iocp = g_map[i].iocp;
            *out_key = g_map[i].key;
            LeaveCriticalSection(&g_cs);
            return TRUE;
        }
    }
    HANDLE fallback = g_last_iocp;
    LeaveCriticalSection(&g_cs);
    if (fallback) { *out_iocp = fallback; *out_key = 0; return TRUE; }
    return FALSE;
}

int WINAPI W2K_closesocket(SOCKET s) {
    ensure_init();
    EnterCriticalSection(&g_cs);
    for (int i = 0; i < MAX_SOCK_MAP; i++) {
        if (g_map[i].s == s) { g_map[i].s = 0; g_map[i].iocp = NULL; g_map[i].key = 0; break; }
    }
    LeaveCriticalSection(&g_cs);
    return closesocket(s);
}

int WINAPI W2K_setsockopt(SOCKET s, int level, int optname, const char *optval, int optlen) {
    if (level == SOL_SOCKET && (optname == SO_UPDATE_CONNECT_CONTEXT || optname == 0x700B)) return 0;
    if (level == 41 && optname == 27) return 0; // IPV6_V6ONLY
    return setsockopt(s, level, optname, optval, optlen);
}

#ifndef WSA_FLAG_NO_HANDLE_INHERIT
#define WSA_FLAG_NO_HANDLE_INHERIT 0x80
#endif

SOCKET WINAPI W2K_WSASocketA(int af, int type, int protocol, LPWSAPROTOCOL_INFOA lpProtocolInfo, GROUP g, DWORD dwFlags) {
    DWORD clean = dwFlags & ~WSA_FLAG_NO_HANDLE_INHERIT;
    SOCKET s = WSASocketA(af, type, protocol, lpProtocolInfo, g, clean);
    if (s != INVALID_SOCKET && (dwFlags & WSA_FLAG_NO_HANDLE_INHERIT)) {
        SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
    }
    return s;
}

SOCKET WINAPI W2K_WSASocketW(int af, int type, int protocol, LPWSAPROTOCOL_INFOW lpProtocolInfo, GROUP g, DWORD dwFlags) {
    DWORD clean = dwFlags & ~WSA_FLAG_NO_HANDLE_INHERIT;
    SOCKET s = WSASocketW(af, type, protocol, lpProtocolInfo, g, clean);
    if (s != INVALID_SOCKET && (dwFlags & WSA_FLAG_NO_HANDLE_INHERIT)) {
        SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
    }
    return s;
}

typedef struct {
    SOCKET s;
    struct sockaddr_storage addr;
    int namelen;
    PVOID sendBuf;
    DWORD sendLen;
    LPOVERLAPPED ov;
    HANDLE iocp;
    ULONG_PTR key;
} ConnectJob;

static DWORD WINAPI connect_worker(LPVOID param) {
    ConnectJob *job = (ConnectJob *)param;
    u_long blocking = 0;
    ioctlsocket(job->s, FIONBIO, &blocking);
    int rc = connect(job->s, (const struct sockaddr *)&job->addr, job->namelen);
    int wsa_err = (rc == 0) ? 0 : WSAGetLastError();
    u_long nonblock = 1;
    ioctlsocket(job->s, FIONBIO, &nonblock);

    DWORD bytes = 0;
    if (rc == 0 && job->sendBuf && job->sendLen > 0) {
        int sent = send(job->s, (const char *)job->sendBuf, (int)job->sendLen, 0);
        if (sent > 0) bytes = (DWORD)sent;
    }
    if (job->ov) {
        if (rc == 0) job->ov->Internal = 0;
        else if (wsa_err == WSAECONNREFUSED) job->ov->Internal = 0xC0000236UL;
        else if (wsa_err == WSAETIMEDOUT) job->ov->Internal = 0xC00000B5UL;
        else if (wsa_err == WSAENETUNREACH) job->ov->Internal = 0xC000023CUL;
        else job->ov->Internal = 0xC0000001UL;
        job->ov->InternalHigh = bytes;
    }
    if (job->iocp) PostQueuedCompletionStatus(job->iocp, bytes, job->key, job->ov);
    else if (job->ov && job->ov->hEvent) SetEvent((HANDLE)((ULONG_PTR)job->ov->hEvent & ~1));
    HeapFree(GetProcessHeap(), 0, job);
    return 0;
}

static BOOL WINAPI W2K_ConnectEx(SOCKET s, const struct sockaddr *name, int namelen, PVOID lpSendBuffer, DWORD dwSendDataLength, LPDWORD lpdwBytesSent, LPOVERLAPPED lpOverlapped) {
    hook_libuv_iocp();
    if (!name || namelen <= 0 || namelen > (int)sizeof(struct sockaddr_storage) || !lpOverlapped) {
        WSASetLastError(WSAEINVAL);
        return FALSE;
    }
    if (lpdwBytesSent) *lpdwBytesSent = 0;
    ConnectJob *job = (ConnectJob *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ConnectJob));
    if (!job) { WSASetLastError(WSA_NOT_ENOUGH_MEMORY); return FALSE; }
    job->s = s;
    for (int i = 0; i < namelen; i++) ((BYTE *)&job->addr)[i] = ((const BYTE *)name)[i];
    job->namelen = namelen;
    job->sendBuf = lpSendBuffer;
    job->sendLen = dwSendDataLength;
    job->ov = lpOverlapped;
    lookup_sock_iocp(s, &job->iocp, &job->key);
    lpOverlapped->Internal = 0x00000103UL;
    lpOverlapped->InternalHigh = 0;
    HANDLE hThread = CreateThread(NULL, 65536, connect_worker, job, 0, NULL);
    if (!hThread) { HeapFree(GetProcessHeap(), 0, job); WSASetLastError(WSA_NOT_ENOUGH_MEMORY); return FALSE; }
    CloseHandle(hThread);
    WSASetLastError(WSA_IO_PENDING);
    return FALSE;
}

static const GUID kWsaidDisconnectEx = {
    0x7fda2e11, 0x8630, 0x436f, { 0xa0, 0x31, 0xf5, 0x36, 0xa6, 0xee, 0xc1, 0x57 }
};

static BOOL WINAPI W2K_DisconnectEx(SOCKET s, LPOVERLAPPED lpOverlapped, DWORD dwFlags, DWORD dwReserved) {
    (void)dwFlags; (void)dwReserved;
    shutdown(s, SD_BOTH);
    if (lpOverlapped) {
        lpOverlapped->Internal = 0;
        lpOverlapped->InternalHigh = 0;
        HANDLE iocp = NULL;
        ULONG_PTR key = 0;
        lookup_sock_iocp(s, &iocp, &key);
        if (iocp) {
            PostQueuedCompletionStatus(iocp, 0, key, lpOverlapped);
            WSASetLastError(WSA_IO_PENDING);
            return FALSE;
        }
        if (lpOverlapped->hEvent) {
            SetEvent((HANDLE)((ULONG_PTR)lpOverlapped->hEvent & ~1));
        }
    }
    return TRUE;
}

int WINAPI W2K_WSAIoctl(SOCKET s, DWORD dwIoControlCode, LPVOID lpvInBuffer, DWORD cbInBuffer, LPVOID lpvOutBuffer, DWORD cbOutBuffer, LPDWORD lpcbBytesReturned, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    hook_libuv_iocp();
    if (dwIoControlCode == SIO_GET_EXTENSION_FUNCTION_POINTER &&
        lpvInBuffer && cbInBuffer == sizeof(GUID) &&
        lpvOutBuffer && cbOutBuffer >= sizeof(PVOID))
    {
        const DWORD *g1 = (const DWORD *)lpvInBuffer;
        const DWORD *g2 = (const DWORD *)&kWsaidConnectEx;
        if (g1[0] == g2[0] && g1[1] == g2[1] && g1[2] == g2[2] && g1[3] == g2[3]) {
            *(PVOID *)lpvOutBuffer = (PVOID)W2K_ConnectEx;
            if (lpcbBytesReturned) *lpcbBytesReturned = sizeof(PVOID);
            return 0;
        }
        const DWORD *g3 = (const DWORD *)&kWsaidDisconnectEx;
        if (g1[0] == g3[0] && g1[1] == g3[1] && g1[2] == g3[2] && g1[3] == g3[3]) {
            *(PVOID *)lpvOutBuffer = (PVOID)W2K_DisconnectEx;
            if (lpcbBytesReturned) *lpcbBytesReturned = sizeof(PVOID);
            return 0;
        }
    }
    return WSAIoctl(s, dwIoControlCode, lpvInBuffer, cbInBuffer, lpvOutBuffer, cbOutBuffer, lpcbBytesReturned, lpOverlapped, lpCompletionRoutine);
}

// ---- Shared IPv4 DNS resolver ----
static int parse_port_a(const char *s) {
    if (!s || !*s) return 0;
    int v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    if (v > 0) return v;
    if (lstrcmpiA(s, "http") == 0) return 80;
    if (lstrcmpiA(s, "https") == 0) return 443;
    return 0;
}

static int resolve_ipv4_list(const char *host, int passive, DWORD *ips, int max_ips) {
    if (!host || !host[0]) {
        ips[0] = passive ? htonl(INADDR_ANY) : htonl(INADDR_LOOPBACK);
        return 1;
    }
    unsigned long addr = inet_addr(host);
    if (addr != INADDR_NONE) { ips[0] = addr; return 1; }
    struct hostent *he = gethostbyname(host);
    if (!he || !he->h_addr_list || !he->h_addr_list[0]) return 0;
    int cnt = 0;
    for (int i = 0; he->h_addr_list[i] && cnt < max_ips; i++) ips[cnt++] = *(DWORD *)he->h_addr_list[i];
    return cnt;
}

INT WINAPI W2K_getaddrinfo(PCSTR pNodeName, PCSTR pServiceName, const ADDRINFOA *pHints, PADDRINFOA *ppResult) {
    if (!ppResult) return WSAEINVAL;
    *ppResult = NULL;
    if (pHints && pHints->ai_family == AF_INET6) return WSAHOST_NOT_FOUND;
    int port = parse_port_a(pServiceName);
    int socktype = (pHints && pHints->ai_socktype) ? pHints->ai_socktype : SOCK_STREAM;
    int protocol = (pHints && pHints->ai_protocol) ? pHints->ai_protocol : (socktype == SOCK_DGRAM ? IPPROTO_UDP : IPPROTO_TCP);
    DWORD ips[16];
    int cnt = resolve_ipv4_list(pNodeName, (pHints && (pHints->ai_flags & AI_PASSIVE)), ips, 16);
    if (cnt <= 0) return WSAHOST_NOT_FOUND;

    HANDLE hHeap = GetProcessHeap();
    PADDRINFOA head = NULL, tail = NULL;
    for (int i = 0; i < cnt; i++) {
        PADDRINFOA ai = (PADDRINFOA)HeapAlloc(hHeap, HEAP_ZERO_MEMORY, sizeof(ADDRINFOA) + sizeof(struct sockaddr_in));
        if (!ai) break;
        struct sockaddr_in *sin = (struct sockaddr_in *)(ai + 1);
        sin->sin_family = AF_INET;
        sin->sin_port = htons((u_short)port);
        sin->sin_addr.s_addr = ips[i];
        ai->ai_family = AF_INET; ai->ai_socktype = socktype; ai->ai_protocol = protocol;
        ai->ai_addrlen = sizeof(struct sockaddr_in); ai->ai_addr = (struct sockaddr *)sin;
        if (!head) head = tail = ai; else { tail->ai_next = ai; tail = ai; }
    }
    if (!head) return WSA_NOT_ENOUGH_MEMORY;
    *ppResult = head;
    return 0;
}

VOID WINAPI W2K_freeaddrinfo(PADDRINFOA pAddrInfo) {
    HANDLE hHeap = GetProcessHeap();
    while (pAddrInfo) {
        PADDRINFOA next = pAddrInfo->ai_next;
        HeapFree(hHeap, 0, pAddrInfo);
        pAddrInfo = next;
    }
}

INT WINAPI W2K_getnameinfo(const SOCKADDR *pSockaddr, socklen_t SockaddrLength, PCHAR pNodeBuffer, DWORD NodeBufferSize, PCHAR pServiceBuffer, DWORD ServiceBufferSize, INT Flags) {
    (void)SockaddrLength; (void)Flags;
    if (!pSockaddr || pSockaddr->sa_family != AF_INET) return WSAEAFNOSUPPORT;
    const struct sockaddr_in *sin = (const struct sockaddr_in *)pSockaddr;
    if (pNodeBuffer && NodeBufferSize > 0) {
        const BYTE *b = (const BYTE *)&sin->sin_addr.s_addr;
        char ip[32];
        wsprintfA(ip, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        lstrcpynA(pNodeBuffer, ip, (int)NodeBufferSize);
    }
    if (pServiceBuffer && ServiceBufferSize > 0) {
        char port[16];
        wsprintfA(port, "%u", (unsigned)ntohs(sin->sin_port));
        lstrcpynA(pServiceBuffer, port, (int)ServiceBufferSize);
    }
    return 0;
}

INT WINAPI W2K_GetAddrInfoW(PCWSTR pNodeName, PCWSTR pServiceName, const ADDRINFOW *pHints, PADDRINFOW *ppResult) {
    hook_libuv_iocp();
    if (!ppResult) return WSAEINVAL;
    *ppResult = NULL;
    if (pHints && pHints->ai_family == AF_INET6) return WSAHOST_NOT_FOUND;
    char host_a[256], svc_a[64];
    host_a[0] = 0; svc_a[0] = 0;
    if (pNodeName) WideCharToMultiByte(CP_ACP, 0, pNodeName, -1, host_a, sizeof(host_a), NULL, NULL);
    if (pServiceName) WideCharToMultiByte(CP_ACP, 0, pServiceName, -1, svc_a, sizeof(svc_a), NULL, NULL);
    int port = parse_port_a(svc_a);
    int socktype = (pHints && pHints->ai_socktype) ? pHints->ai_socktype : SOCK_STREAM;
    int protocol = (pHints && pHints->ai_protocol) ? pHints->ai_protocol : (socktype == SOCK_DGRAM ? IPPROTO_UDP : IPPROTO_TCP);
    DWORD ips[16];
    int cnt = resolve_ipv4_list(host_a, (pHints && (pHints->ai_flags & AI_PASSIVE)), ips, 16);
    if (cnt <= 0) return WSAHOST_NOT_FOUND;

    HANDLE hHeap = GetProcessHeap();
    PADDRINFOW head = NULL, tail = NULL;
    for (int i = 0; i < cnt; i++) {
        PADDRINFOW ai = (PADDRINFOW)HeapAlloc(hHeap, HEAP_ZERO_MEMORY, sizeof(ADDRINFOW) + sizeof(struct sockaddr_in));
        if (!ai) break;
        struct sockaddr_in *sin = (struct sockaddr_in *)(ai + 1);
        sin->sin_family = AF_INET;
        sin->sin_port = htons((u_short)port);
        sin->sin_addr.s_addr = ips[i];
        ai->ai_family = AF_INET; ai->ai_socktype = socktype; ai->ai_protocol = protocol;
        ai->ai_addrlen = sizeof(struct sockaddr_in); ai->ai_addr = (struct sockaddr *)sin;
        if (!head) head = tail = ai; else { tail->ai_next = ai; tail = ai; }
    }
    if (!head) return WSA_NOT_ENOUGH_MEMORY;
    *ppResult = head;
    return 0;
}

VOID WINAPI W2K_FreeAddrInfoW(PADDRINFOW pAddrInfo) {
    HANDLE hHeap = GetProcessHeap();
    while (pAddrInfo) {
        PADDRINFOW next = pAddrInfo->ai_next;
        HeapFree(hHeap, 0, pAddrInfo);
        pAddrInfo = next;
    }
}

INT WINAPI W2K_GetNameInfoW(const SOCKADDR *pSockaddr, socklen_t SockaddrLength, PWCHAR pNodeBuffer, DWORD NodeBufferSize, PWCHAR pServiceBuffer, DWORD ServiceBufferSize, INT Flags) {
    char node_a[64], svc_a[32];
    int rc = W2K_getnameinfo(pSockaddr, SockaddrLength, pNodeBuffer ? node_a : NULL, sizeof(node_a), pServiceBuffer ? svc_a : NULL, sizeof(svc_a), Flags);
    if (rc == 0) {
        if (pNodeBuffer && NodeBufferSize > 0) MultiByteToWideChar(CP_ACP, 0, node_a, -1, pNodeBuffer, (int)NodeBufferSize);
        if (pServiceBuffer && ServiceBufferSize > 0) MultiByteToWideChar(CP_ACP, 0, svc_a, -1, pServiceBuffer, (int)ServiceBufferSize);
    }
    return rc;
}

INT WINAPI W2K_inet_pton(INT Family, PCSTR pszAddrString, PVOID pAddrBuf) {
    if (Family != AF_INET || !pszAddrString || !pAddrBuf) return -1;
    unsigned long a = inet_addr(pszAddrString);
    if (a == INADDR_NONE && lstrcmpA(pszAddrString, "255.255.255.255") != 0) return 0;
    *(unsigned long *)pAddrBuf = a;
    return 1;
}

PCSTR WINAPI W2K_inet_ntop(INT Family, const VOID *pAddr, PSTR pStringBuf, size_t StringBufSize) {
    if (Family != AF_INET || !pAddr || !pStringBuf || StringBufSize < 16) return NULL;
    const BYTE *b = (const BYTE *)pAddr;
    wsprintfA(pStringBuf, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    return pStringBuf;
}

static void spoof_peb_xpsp3(void) {
    BYTE *peb = NULL;
    __asm { mov eax, fs:[0x30]
            mov peb, eax }
    if (peb) {
        DWORD *maj = (DWORD *)(peb + 0xA4);
        DWORD *min = (DWORD *)(peb + 0xA8);
        WORD  *bld = (WORD  *)(peb + 0xAC);
        WORD  *csd = (WORD  *)(peb + 0xAE);
        if (*maj == 5 && *min == 0) { *min = 1; *bld = 2600; *csd = 0x0300; }
    }
}

int WINAPI W2K_WSASendMsg(SOCKET s, LPWSAMSG lpMsg, DWORD dwFlags, LPDWORD lpNumberOfBytesSent, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (!lpMsg) { WSASetLastError(WSAEINVAL); return SOCKET_ERROR; }
    return WSASendTo(s, lpMsg->lpBuffers, lpMsg->dwBufferCount, lpNumberOfBytesSent, dwFlags,
        lpMsg->name, lpMsg->namelen, lpOverlapped, lpCompletionRoutine);
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInst);
        ensure_init();
        spoof_peb_xpsp3();
    }
    return TRUE;
}
