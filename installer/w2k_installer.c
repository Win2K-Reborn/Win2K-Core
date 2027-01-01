#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <shellapi.h>
#include <commctrl.h>
#include <shlobj.h>
#include <objbase.h>

// Zero-CRT Windows 2000 native 32-bit GUI Self-Extracting ZIP Installer
// Compiles with MSVC /NODEFAULTLIB /GS- /arch:IA32, OS=5.0 Sub=5.0

#pragma function(memset)
void * __cdecl memset(void *p, int v, size_t n) {
    volatile BYTE *b = (volatile BYTE *)p;
    while (n--) *b++ = (BYTE)v;
    return p;
}

#pragma function(memcpy)
void * __cdecl memcpy(void *d, const void *s, size_t n) {
    volatile BYTE *dst = (volatile BYTE *)d;
    const BYTE *src = (const BYTE *)s;
    while (n--) *dst++ = *src++;
    return d;
}

// ---------------- Patchable Config Block ----------------
typedef struct {
    char magic[16];          // "W2KINST_CFG_V2\0\0"
    WCHAR app_name[64];
    WCHAR default_dir[128];
    WCHAR launch_rel[64];
    WCHAR shortcut_name[48];
    WCHAR reg_key[48];
    DWORD theme;             // 0 = WeChat Green, 1 = QQ Blue
} InstallerConfig;

static volatile InstallerConfig g_cfg = {
    "W2KINST_CFG_V2",
    L"Win2000 Software",
    L"C:\\Program Files\\App",
    L"App.exe",
    L"App",
    L"App_Win2000",
    0
};

// ---------------- Minimal RFC 1951 Inflate (tinf) ----------------
typedef struct {
    WORD table[16];
    WORD trans[288];
} TinfTree;

typedef struct {
    const BYTE *src;
    DWORD src_len;
    DWORD src_pos;
    DWORD tag;
    int bitcount;
    BYTE *dst;
    DWORD dst_len;
    DWORD dst_cap;
    TinfTree ltree;
    TinfTree dtree;
} TinfData;

static const BYTE kLenBits[30] = {
    0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0,6
};
static const WORD kLenBase[30] = {
    3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258,0
};
static const BYTE kDistBits[30] = {
    0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
};
static const WORD kDistBase[30] = {
    1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
};
static const BYTE kClcIdx[19] = {
    16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
};

static TinfTree g_sltree, g_sdtree;

static void tinf_build_fixed(void) {
    int i;
    for (i = 0; i < 7; i++) g_sltree.table[i] = 0;
    g_sltree.table[7] = 24;
    g_sltree.table[8] = 152;
    g_sltree.table[9] = 112;
    for (i = 10; i < 16; i++) g_sltree.table[i] = 0;
    for (i = 0; i < 24; i++) g_sltree.trans[i] = (WORD)(256 + i);
    for (i = 0; i < 144; i++) g_sltree.trans[24 + i] = (WORD)i;
    for (i = 0; i < 8; i++) g_sltree.trans[168 + i] = (WORD)(280 + i);
    for (i = 0; i < 112; i++) g_sltree.trans[176 + i] = (WORD)(144 + i);

    for (i = 0; i < 5; i++) g_sdtree.table[i] = 0;
    g_sdtree.table[5] = 32;
    for (i = 6; i < 16; i++) g_sdtree.table[i] = 0;
    for (i = 0; i < 32; i++) g_sdtree.trans[i] = (WORD)i;
}

static void tinf_build_tree(TinfTree *t, const BYTE *lengths, unsigned int num) {
    WORD offs[16];
    unsigned int i, sum;
    for (i = 0; i < 16; i++) t->table[i] = 0;
    for (i = 0; i < num; i++) t->table[lengths[i]]++;
    t->table[0] = 0;
    for (sum = 0, i = 0; i < 16; i++) {
        offs[i] = (WORD)sum;
        sum += t->table[i];
    }
    for (i = 0; i < num; i++) {
        if (lengths[i]) t->trans[offs[lengths[i]]++] = (WORD)i;
    }
}

static int tinf_getbit(TinfData *d) {
    unsigned int bit;
    if (!d->bitcount--) {
        if (d->src_pos >= d->src_len) return 0;
        d->tag = d->src[d->src_pos++];
        d->bitcount = 7;
    }
    bit = d->tag & 1;
    d->tag >>= 1;
    return (int)bit;
}

static unsigned int tinf_read_bits(TinfData *d, int num, unsigned int base) {
    unsigned int val = 0;
    if (num) {
        unsigned int limit = 1u << num;
        unsigned int mask;
        for (mask = 1; mask < limit; mask <<= 1) {
            if (tinf_getbit(d)) val += mask;
        }
    }
    return val + base;
}

static int tinf_decode_symbol(TinfData *d, const TinfTree *t) {
    int sum = 0, cur = 0, len = 0;
    do {
        cur = 2 * cur + tinf_getbit(d);
        len++;
        sum += t->table[len];
        cur -= t->table[len];
    } while (cur >= 0 && len < 15);
    return t->trans[sum + cur];
}

static int tinf_decode_trees(TinfData *d, TinfTree *lt, TinfTree *dt) {
    BYTE lengths[288 + 32];
    TinfTree code_tree;
    unsigned int hlit = tinf_read_bits(d, 5, 257);
    unsigned int hdist = tinf_read_bits(d, 5, 1);
    unsigned int hclen = tinf_read_bits(d, 4, 4);
    unsigned int i, num;
    if (hlit > 286 || hdist > 30) return -1;
    for (i = 0; i < 19; i++) lengths[i] = 0;
    for (i = 0; i < hclen; i++) lengths[kClcIdx[i]] = (BYTE)tinf_read_bits(d, 3, 0);
    tinf_build_tree(&code_tree, lengths, 19);
    for (num = 0; num < hlit + hdist; ) {
        int sym = tinf_decode_symbol(d, &code_tree);
        switch (sym) {
        case 16: {
            BYTE prev = lengths[num - 1];
            unsigned int rep = tinf_read_bits(d, 2, 3);
            while (rep-- && num < hlit + hdist) lengths[num++] = prev;
            break;
        }
        case 17: {
            unsigned int rep = tinf_read_bits(d, 3, 3);
            while (rep-- && num < hlit + hdist) lengths[num++] = 0;
            break;
        }
        case 18: {
            unsigned int rep = tinf_read_bits(d, 7, 11);
            while (rep-- && num < hlit + hdist) lengths[num++] = 0;
            break;
        }
        default:
            lengths[num++] = (BYTE)sym;
            break;
        }
    }
    tinf_build_tree(lt, lengths, hlit);
    tinf_build_tree(dt, lengths + hlit, hdist);
    return 0;
}

static int tinf_inflate_block(TinfData *d, const TinfTree *lt, const TinfTree *dt) {
    for (;;) {
        int sym = tinf_decode_symbol(d, lt);
        if (sym == 256) return 0;
        if (sym < 256) {
            if (d->dst_len >= d->dst_cap) return -1;
            d->dst[d->dst_len++] = (BYTE)sym;
        } else {
            int length, dist, offs;
            sym -= 257;
            if (sym >= 29) return -1;
            length = (int)tinf_read_bits(d, kLenBits[sym], kLenBase[sym]);
            dist = tinf_decode_symbol(d, dt);
            if (dist >= 30) return -1;
            offs = (int)tinf_read_bits(d, kDistBits[dist], kDistBase[dist]);
            if ((DWORD)offs > d->dst_len || d->dst_len + (DWORD)length > d->dst_cap) return -1;
            for (int i = 0; i < length; i++) {
                d->dst[d->dst_len] = d->dst[d->dst_len - offs];
                d->dst_len++;
            }
        }
    }
}

static int tinf_uncompress(BYTE *dst, DWORD dst_cap, const BYTE *src, DWORD src_len) {
    TinfData d;
    d.src = src; d.src_len = src_len; d.src_pos = 0;
    d.tag = 0; d.bitcount = 0;
    d.dst = dst; d.dst_len = 0; d.dst_cap = dst_cap;
    int bfinal;
    do {
        bfinal = tinf_getbit(&d);
        unsigned int btype = tinf_read_bits(&d, 2, 0);
        if (btype == 0) {
            d.bitcount = 0;
            if (d.src_pos + 4 > d.src_len) return -1;
            WORD len = (WORD)(d.src[d.src_pos] | (d.src[d.src_pos + 1] << 8));
            d.src_pos += 4;
            if (d.src_pos + len > d.src_len || d.dst_len + len > d.dst_cap) return -1;
            memcpy(d.dst + d.dst_len, d.src + d.src_pos, len);
            d.src_pos += len;
            d.dst_len += len;
        } else if (btype == 1) {
            if (tinf_inflate_block(&d, &g_sltree, &g_sdtree) != 0) return -1;
        } else if (btype == 2) {
            if (tinf_decode_trees(&d, &d.ltree, &d.dtree) != 0) return -1;
            if (tinf_inflate_block(&d, &d.ltree, &d.dtree) != 0) return -1;
        } else {
            return -1;
        }
    } while (!bfinal);
    return (d.dst_len == dst_cap) ? 0 : -1;
}

// ---------------- Helpers ----------------
static void ensure_parent_dirs(const WCHAR *fullpath) {
    WCHAR tmp[MAX_PATH];
    lstrcpynW(tmp, fullpath, MAX_PATH);
    for (WCHAR *p = tmp + 3; *p; p++) {
        if (*p == L'\\' || *p == L'/') {
            WCHAR c = *p;
            *p = 0;
            CreateDirectoryW(tmp, NULL);
            *p = c;
        }
    }
}

static void create_shortcut(const WCHAR *lnk_path, const WCHAR *target_path, const WCHAR *work_dir, const WCHAR *desc) {
    IShellLinkW *psl = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&psl))) {
        psl->lpVtbl->SetPath(psl, target_path);
        psl->lpVtbl->SetWorkingDirectory(psl, work_dir);
        psl->lpVtbl->SetDescription(psl, desc);
        IPersistFile *ppf = NULL;
        if (SUCCEEDED(psl->lpVtbl->QueryInterface(psl, &IID_IPersistFile, (void **)&ppf))) {
            ensure_parent_dirs(lnk_path);
            ppf->lpVtbl->Save(ppf, lnk_path, TRUE);
            ppf->lpVtbl->Release(ppf);
        }
        psl->lpVtbl->Release(psl);
    }
}

// ---------------- GUI & Installer State ----------------
#define IDI_APPICON  1
#define IDC_PATH     101
#define IDC_BROWSE   102
#define IDC_DESK     103
#define IDC_START    104
#define IDC_MORE     105
#define IDC_PROGRESS 106
#define IDC_STATUS   107
#define IDC_INSTALL  108
#define IDC_PATHLBL  109
#define WM_APP_PROG  (WM_APP + 1)
#define WM_APP_DONE  (WM_APP + 2)

#define WIN_W        460
#define WIN_H_COLL   340
#define WIN_H_EXP    430

static HWND g_hwnd = NULL;
static HWND g_hPath, g_hBrowse, g_hDesk, g_hStart, g_hMore, g_hStatus, g_hInstall, g_hPathLbl;
static BOOL g_installing = FALSE;
static BOOL g_done = FALSE;
static BOOL g_expanded = FALSE;
static int  g_prog_cur = 0, g_prog_max = 100;
static WCHAR g_install_dir[MAX_PATH];
static WCHAR g_target_exe[MAX_PATH];
static WCHAR g_work_dir[MAX_PATH];
static BOOL g_mk_desk = TRUE, g_mk_start = TRUE;
static HICON g_hBigIcon = NULL;
static HFONT g_hFont = NULL, g_hFontBold = NULL, g_hTitleFont = NULL, g_hSubFont = NULL;
static HBRUSH g_hWhiteBrush = NULL, g_hPanelBrush = NULL;

static int extract_self_zip(const WCHAR *dest_dir, BOOL silent) {
    WCHAR self_path[MAX_PATH];
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    HANDLE hFile = CreateFileW(self_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return -1;
    DWORD fsize = GetFileSize(hFile, NULL);
    HANDLE hMap = CreateFileMappingW(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!hMap) { CloseHandle(hFile); return -2; }
    const BYTE *base = (const BYTE *)MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
    if (!base) { CloseHandle(hMap); CloseHandle(hFile); return -3; }

    // Find ZIP End of Central Directory (PK\x05\x06) near end of file
    DWORD eocd = 0;
    DWORD search_start = (fsize > 65560) ? (fsize - 65560) : 0;
    for (DWORD i = fsize - 22; i >= search_start; i--) {
        if (base[i] == 0x50 && base[i+1] == 0x4B && base[i+2] == 0x05 && base[i+3] == 0x06) {
            eocd = i;
            break;
        }
        if (i == 0) break;
    }
    if (!eocd) { UnmapViewOfFile(base); CloseHandle(hMap); CloseHandle(hFile); return -4; }

    WORD total_entries = *(const WORD *)(base + eocd + 10);
    DWORD cd_size = *(const DWORD *)(base + eocd + 12);
    DWORD cd_off_in_zip = *(const DWORD *)(base + eocd + 16);
    DWORD zip_base = eocd - cd_size - cd_off_in_zip;
    DWORD cd_pos = zip_base + cd_off_in_zip;

    if (!silent) {
        g_prog_max = total_entries > 0 ? total_entries : 1;
        g_prog_cur = 0;
        PostMessageW(g_hwnd, WM_APP_PROG, 0, g_prog_max);
    }

    CreateDirectoryW(dest_dir, NULL);
    ensure_parent_dirs(dest_dir);

    int err = 0;
    HANDLE hHeap = GetProcessHeap();
    for (WORD idx = 0; idx < total_entries; idx++) {
        if (cd_pos + 46 > fsize || *(const DWORD *)(base + cd_pos) != 0x02014B50) { err = -5; break; }
        WORD method = *(const WORD *)(base + cd_pos + 10);
        DWORD comp_sz = *(const DWORD *)(base + cd_pos + 20);
        DWORD uncomp_sz = *(const DWORD *)(base + cd_pos + 24);
        WORD name_len = *(const WORD *)(base + cd_pos + 28);
        WORD extra_len = *(const WORD *)(base + cd_pos + 30);
        WORD comm_len = *(const WORD *)(base + cd_pos + 32);
        DWORD lfh_off = zip_base + *(const DWORD *)(base + cd_pos + 42);

        char name_utf8[512];
        DWORD cp = (name_len < 511) ? name_len : 511;
        memcpy(name_utf8, base + cd_pos + 46, cp);
        name_utf8[cp] = 0;
        for (DWORD k = 0; k < cp; k++) if (name_utf8[k] == '/') name_utf8[k] = '\\';

        WCHAR rel_w[MAX_PATH];
        MultiByteToWideChar(CP_UTF8, 0, name_utf8, -1, rel_w, MAX_PATH);

        WCHAR full_w[MAX_PATH];
        lstrcpynW(full_w, dest_dir, MAX_PATH);
        int dl = lstrlenW(full_w);
        if (dl > 0 && full_w[dl - 1] != L'\\') lstrcatW(full_w, L"\\");
        lstrcatW(full_w, rel_w);

        if (!silent && g_hStatus && (idx % 4 == 0 || idx + 1 == total_entries)) {
            WCHAR st[320];
            int pct = (int)(((DWORD)(idx + 1) * 100) / (total_entries ? total_entries : 1));
            wsprintfW(st, L"\x6B63\x5728\x5B89\x88C5 %d%%  (%u/%u)  %s", pct, (unsigned)(idx + 1), (unsigned)total_entries, rel_w);
            SetWindowTextW(g_hStatus, st);
            g_prog_cur = idx + 1;
            PostMessageW(g_hwnd, WM_APP_PROG, g_prog_cur, g_prog_max);
        }

        if (cp > 0 && name_utf8[cp - 1] == '\\') {
            ensure_parent_dirs(full_w);
            CreateDirectoryW(full_w, NULL);
        } else {
            ensure_parent_dirs(full_w);
            WORD lfh_nlen = *(const WORD *)(base + lfh_off + 26);
            WORD lfh_elen = *(const WORD *)(base + lfh_off + 28);
            const BYTE *data_ptr = base + lfh_off + 30 + lfh_nlen + lfh_elen;

            HANDLE hOut = CreateFileW(full_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hOut == INVALID_HANDLE_VALUE) { err = -6; break; }
            DWORD written = 0;
            if (uncomp_sz > 0) {
                if (method == 0) {
                    WriteFile(hOut, data_ptr, uncomp_sz, &written, NULL);
                } else if (method == 8) {
                    BYTE *out_buf = (BYTE *)HeapAlloc(hHeap, 0, uncomp_sz);
                    if (!out_buf) { CloseHandle(hOut); err = -7; break; }
                    if (tinf_uncompress(out_buf, uncomp_sz, data_ptr, comp_sz) != 0) {
                        HeapFree(hHeap, 0, out_buf);
                        CloseHandle(hOut);
                        err = -8;
                        break;
                    }
                    WriteFile(hOut, out_buf, uncomp_sz, &written, NULL);
                    HeapFree(hHeap, 0, out_buf);
                } else {
                    CloseHandle(hOut); err = -9; break;
                }
            }
            CloseHandle(hOut);
        }
        cd_pos += 46 + name_len + extra_len + comm_len;
    }

    UnmapViewOfFile(base);
    CloseHandle(hMap);
    CloseHandle(hFile);
    return err;
}

static DWORD WINAPI install_thread(LPVOID param) {
    (void)param;
    CoInitialize(NULL);
    int rc = extract_self_zip(g_install_dir, FALSE);
    if (rc == 0) {
        wsprintfW(g_target_exe, L"%s\\%s", g_install_dir, (const WCHAR *)g_cfg.launch_rel);
        lstrcpynW(g_work_dir, g_target_exe, MAX_PATH);
        for (int i = lstrlenW(g_work_dir) - 1; i >= 0; i--) {
            if (g_work_dir[i] == L'\\') { g_work_dir[i] = 0; break; }
        }

        if (g_mk_desk) {
            WCHAR desk[MAX_PATH], lnk[MAX_PATH];
            if (SHGetSpecialFolderPathW(NULL, desk, CSIDL_DESKTOPDIRECTORY, FALSE)) {
                wsprintfW(lnk, L"%s\\%s.lnk", desk, (const WCHAR *)g_cfg.shortcut_name);
                create_shortcut(lnk, g_target_exe, g_work_dir, (const WCHAR *)g_cfg.app_name);
            }
        }
        if (g_mk_start) {
            WCHAR sm[MAX_PATH], lnk[MAX_PATH];
            if (SHGetSpecialFolderPathW(NULL, sm, CSIDL_PROGRAMS, FALSE)) {
                wsprintfW(lnk, L"%s\\%s\\%s.lnk", sm, (const WCHAR *)g_cfg.shortcut_name, (const WCHAR *)g_cfg.shortcut_name);
                create_shortcut(lnk, g_target_exe, g_work_dir, (const WCHAR *)g_cfg.app_name);
            }
        }

        WCHAR uninst_bat[MAX_PATH];
        wsprintfW(uninst_bat, L"%s\\Uninstall.bat", g_install_dir);
        HANDLE hb = CreateFileW(uninst_bat, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hb != INVALID_HANDLE_VALUE) {
            char bat[512];
            DWORD w = 0;
            lstrcpyA(bat, "@echo off\r\necho Uninstalling...\r\nrmdir /s /q \"%~dp0\"\r\n");
            WriteFile(hb, bat, (DWORD)lstrlenA(bat), &w, NULL);
            CloseHandle(hb);
        }
        HKEY hKey = NULL;
        WCHAR reg_path[256];
        wsprintfW(reg_path, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\%s", (const WCHAR *)g_cfg.reg_key);
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, reg_path, 0, NULL, 0, KEY_WRITE, NULL, &hKey, NULL) == ERROR_SUCCESS) {
            const WCHAR *an = (const WCHAR *)g_cfg.app_name;
            RegSetValueExW(hKey, L"DisplayName", 0, REG_SZ, (const BYTE *)an, (lstrlenW(an) + 1) * 2);
            RegSetValueExW(hKey, L"InstallLocation", 0, REG_SZ, (const BYTE *)g_install_dir, (lstrlenW(g_install_dir) + 1) * 2);
            RegSetValueExW(hKey, L"UninstallString", 0, REG_SZ, (const BYTE *)uninst_bat, (lstrlenW(uninst_bat) + 1) * 2);
            RegSetValueExW(hKey, L"DisplayIcon", 0, REG_SZ, (const BYTE *)g_target_exe, (lstrlenW(g_target_exe) + 1) * 2);
            RegCloseKey(hKey);
        }
    }
    g_installing = FALSE;
    PostMessageW(g_hwnd, WM_APP_DONE, (WPARAM)rc, 0);
    CoUninitialize();
    return 0;
}

static COLORREF theme_primary(void) {
    return (g_cfg.theme == 1) ? RGB(18, 183, 245) : RGB(7, 193, 96);
}

static COLORREF theme_dark(void) {
    return (g_cfg.theme == 1) ? RGB(0, 150, 224) : RGB(6, 173, 86);
}

static void toggle_options(HWND hWnd, BOOL expand) {
    g_expanded = expand;
    int sw = expand ? SW_SHOW : SW_HIDE;
    ShowWindow(g_hPathLbl, sw);
    ShowWindow(g_hPath, sw);
    ShowWindow(g_hBrowse, sw);
    ShowWindow(g_hStart, sw);
    SetWindowTextW(g_hMore,
        (g_cfg.theme == 1)
            ? (expand ? L"\x6536\x8D77\x9009\x9879 \x25B4" : L"\x81EA\x5B9A\x4E49\x9009\x9879 \x25BE")
            : (expand ? L"\x6536\x8D77\x9009\x9879 \x25B4" : L"\x66F4\x591A\x9009\x9879 \x25BE"));
    RECT r;
    GetWindowRect(hWnd, &r);
    SetWindowPos(hWnd, NULL, r.left, r.top, WIN_W, expand ? WIN_H_EXP : WIN_H_COLL, SWP_NOZORDER);
    InvalidateRect(hWnd, NULL, TRUE);
}

static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        HINSTANCE hInst = GetModuleHandleW(NULL);
        g_hBigIcon = (HICON)LoadImageW(hInst, MAKEINTRESOURCEW(IDI_APPICON), IMAGE_ICON, 64, 64, LR_DEFAULTCOLOR);
        if (!g_hBigIcon) g_hBigIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APPICON));
        g_hWhiteBrush = CreateSolidBrush(RGB(255, 255, 255));
        g_hPanelBrush = CreateSolidBrush(RGB(246, 247, 249));
        g_hFont      = CreateFontW(-12, 0, 0, 0, FW_NORMAL, 0, 0, 0, GB2312_CHARSET, 0, 0, 0, 0, L"\x5B8B\x4F53");
        g_hFontBold  = CreateFontW(-15, 0, 0, 0, FW_BOLD,   0, 0, 0, GB2312_CHARSET, 0, 0, 0, 0, L"\x5B8B\x4F53");
        g_hTitleFont = CreateFontW(-20, 0, 0, 0, FW_BOLD,   0, 0, 0, GB2312_CHARSET, 0, 0, 0, 0, L"\x5B8B\x4F53");
        g_hSubFont   = CreateFontW(-12, 0, 0, 0, FW_NORMAL, 0, 0, 0, GB2312_CHARSET, 0, 0, 0, 0, L"\x5B8B\x4F53");

        const WCHAR *btnText = (g_cfg.theme == 1) ? L"\x7ACB\x5373\x5B89\x88C5" : L"\x5B89\x88C5\x5FAE\x4FE1";
        g_hInstall = CreateWindowW(L"BUTTON", btnText,
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
            135, 195, 184, 42, hWnd, (HMENU)IDC_INSTALL, hInst, NULL);

        g_hStatus = CreateWindowW(L"STATIC", L"",
            WS_CHILD | SS_CENTER | SS_PATHELLIPSIS,
            30, 232, 394, 20, hWnd, (HMENU)IDC_STATUS, hInst, NULL);
        SendMessageW(g_hStatus, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        g_hDesk = CreateWindowW(L"BUTTON", L"\x521B\x5EFA\x684C\x9762\x5FEB\x6377\x65B9\x5F0F",
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            24, 274, 160, 20, hWnd, (HMENU)IDC_DESK, hInst, NULL);
        SendMessageW(g_hDesk, WM_SETFONT, (WPARAM)g_hFont, TRUE);
        SendMessageW(g_hDesk, BM_SETCHECK, BST_CHECKED, 0);

        const WCHAR *moreText = (g_cfg.theme == 1) ? L"\x81EA\x5B9A\x4E49\x9009\x9879 \x25BE" : L"\x66F4\x591A\x9009\x9879 \x25BE";
        g_hMore = CreateWindowW(L"BUTTON", moreText,
            WS_CHILD | WS_VISIBLE | BS_FLAT,
            336, 271, 96, 24, hWnd, (HMENU)IDC_MORE, hInst, NULL);
        SendMessageW(g_hMore, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        // Expandable custom options panel (y = 315..395)
        g_hPathLbl = CreateWindowW(L"STATIC", L"\x5B89\x88C5\x5230\xFF1A",
            WS_CHILD, 24, 326, 62, 18, hWnd, (HMENU)IDC_PATHLBL, hInst, NULL);
        SendMessageW(g_hPathLbl, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        g_hPath = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", (const WCHAR *)g_cfg.default_dir,
            WS_CHILD | ES_AUTOHSCROLL, 86, 323, 270, 22, hWnd, (HMENU)IDC_PATH, hInst, NULL);
        SendMessageW(g_hPath, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        g_hBrowse = CreateWindowW(L"BUTTON", L"\x6D4F\x89C8...",
            WS_CHILD, 362, 322, 68, 24, hWnd, (HMENU)IDC_BROWSE, hInst, NULL);
        SendMessageW(g_hBrowse, WM_SETFONT, (WPARAM)g_hFont, TRUE);

        g_hStart = CreateWindowW(L"BUTTON", L"\x6DFB\x52A0\x5230\x5F00\x59CB\x83DC\x5355",
            WS_CHILD | BS_AUTOCHECKBOX, 24, 358, 160, 20, hWnd, (HMENU)IDC_START, hInst, NULL);
        SendMessageW(g_hStart, WM_SETFONT, (WPARAM)g_hFont, TRUE);
        SendMessageW(g_hStart, BM_SETCHECK, BST_CHECKED, 0);
        break;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hWnd, &ps);
        RECT rc;
        GetClientRect(hWnd, &rc);
        FillRect(hdc, &rc, g_hWhiteBrush);

        if (g_cfg.theme == 1) {
            // QQ classic blue vertical gradient header (y = 0..162)
            for (int y = 0; y < 162; y++) {
                int r = 18  + (0   - 18)  * y / 162;
                int g = 183 + (136 - 183) * y / 162;
                int b = 245 + (238 - 245) * y / 162;
                HBRUSH br = CreateSolidBrush(RGB(r, g, b));
                RECT lr = { 0, y, rc.right, y + 1 };
                FillRect(hdc, &lr, br);
                DeleteObject(br);
            }
            if (g_hBigIcon) DrawIconEx(hdc, (rc.right - 64) / 2, 24, g_hBigIcon, 64, 64, 0, NULL, DI_NORMAL);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, RGB(255, 255, 255));
            SelectObject(hdc, g_hTitleFont);
            RECT tr = { 20, 98, rc.right - 20, 126 };
            DrawTextW(hdc, (const WCHAR *)g_cfg.app_name, -1, &tr, DT_CENTER | DT_SINGLELINE);
            SetTextColor(hdc, RGB(220, 244, 255));
            SelectObject(hdc, g_hSubFont);
            RECT sr = { 20, 128, rc.right - 20, 148 };
            DrawTextW(hdc, L"Windows 2000 SP4 \x539F\x751F\x514D\x914D\x7F6E\x7248", -1, &sr, DT_CENTER | DT_SINGLELINE);
        } else {
            // WeChat clean white header with green top accent bar
            HBRUSH gbr = CreateSolidBrush(RGB(7, 193, 96));
            RECT bar = { 0, 0, rc.right, 4 };
            FillRect(hdc, &bar, gbr);
            DeleteObject(gbr);

            if (g_hBigIcon) DrawIconEx(hdc, (rc.right - 64) / 2, 34, g_hBigIcon, 64, 64, 0, NULL, DI_NORMAL);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, RGB(30, 30, 30));
            SelectObject(hdc, g_hTitleFont);
            RECT tr = { 20, 110, rc.right - 20, 138 };
            DrawTextW(hdc, (const WCHAR *)g_cfg.app_name, -1, &tr, DT_CENTER | DT_SINGLELINE);
            SetTextColor(hdc, RGB(130, 130, 130));
            SelectObject(hdc, g_hSubFont);
            RECT sr = { 20, 142, rc.right - 20, 162 };
            DrawTextW(hdc, L"Windows 2000 SP4 \x539F\x751F\x514D\x914D\x7F6E\x7248", -1, &sr, DT_CENTER | DT_SINGLELINE);
        }

        // Custom progress bar when installing
        if (g_installing) {
            RECT pbg = { 48, 206, rc.right - 48, 218 };
            HBRUSH bgb = CreateSolidBrush(RGB(232, 235, 238));
            FillRect(hdc, &pbg, bgb);
            DeleteObject(bgb);

            int pw = pbg.right - pbg.left;
            int fillw = (g_prog_max > 0) ? (int)(((DWORD)pw * (DWORD)g_prog_cur) / (DWORD)g_prog_max) : 0;
            if (fillw > pw) fillw = pw;
            RECT pfg = { pbg.left, pbg.top, pbg.left + fillw, pbg.bottom };
            HBRUSH fgb = CreateSolidBrush(theme_primary());
            FillRect(hdc, &pfg, fgb);
            DeleteObject(fgb);
        }

        // Expanded options panel background
        if (g_expanded) {
            RECT pr = { 0, 308, rc.right, rc.bottom };
            FillRect(hdc, &pr, g_hPanelBrush);
            HBRUSH sep = CreateSolidBrush(RGB(228, 230, 234));
            RECT sr2 = { 0, 308, rc.right, 309 };
            FillRect(hdc, &sr2, sep);
            DeleteObject(sep);
        }
        EndPaint(hWnd, &ps);
        return 0;
    }
    case WM_DRAWITEM: {
        LPDRAWITEMSTRUCT dis = (LPDRAWITEMSTRUCT)lp;
        if (dis->CtlID == IDC_INSTALL) {
            COLORREF bg = (dis->itemState & ODS_SELECTED) ? theme_dark() : theme_primary();
            HBRUSH br = CreateSolidBrush(bg);
            FillRect(dis->hDC, &dis->rcItem, br);
            DeleteObject(br);
            SetBkMode(dis->hDC, TRANSPARENT);
            SetTextColor(dis->hDC, RGB(255, 255, 255));
            SelectObject(dis->hDC, g_hFontBold);
            WCHAR txt[64];
            GetWindowTextW(dis->hwndItem, txt, 64);
            DrawTextW(dis->hDC, txt, -1, &dis->rcItem, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            return TRUE;
        }
        break;
    }
    case WM_CTLCOLORSTATIC: {
        HDC hdc = (HDC)wp;
        HWND hCtl = (HWND)lp;
        SetBkMode(hdc, TRANSPARENT);
        if (hCtl == g_hStatus) {
            SetTextColor(hdc, RGB(100, 100, 100));
            return (LRESULT)g_hWhiteBrush;
        }
        if (hCtl == g_hPathLbl || hCtl == g_hStart) {
            SetTextColor(hdc, RGB(60, 60, 60));
            return (LRESULT)g_hPanelBrush;
        }
        SetTextColor(hdc, RGB(80, 80, 80));
        return (LRESULT)g_hWhiteBrush;
    }
    case WM_APP_PROG: {
        RECT r = { 48, 204, WIN_W - 48, 222 };
        InvalidateRect(hWnd, &r, FALSE);
        return 0;
    }
    case WM_APP_DONE: {
        int rc = (int)wp;
        if (rc == 0) {
            g_done = TRUE;
            SetWindowTextW(g_hStatus, L"\x5B89\x88C5\x5B8C\x6210\xFF01");
            SetWindowTextW(g_hInstall, (g_cfg.theme == 1) ? L"\x7ACB\x5373\x4F53\x9A8C" : L"\x5F00\x59CB\x4F7F\x7528");
            ShowWindow(g_hInstall, SW_SHOW);
            ShowWindow(g_hStatus, SW_SHOW);
            InvalidateRect(hWnd, NULL, TRUE);
        } else {
            WCHAR emsg[128];
            wsprintfW(emsg, L"\x5B89\x88C5\x5931\x8D25\xFF0C\x9519\x8BEF\x7801: %d", rc);
            SetWindowTextW(g_hStatus, emsg);
            ShowWindow(g_hInstall, SW_SHOW);
            ShowWindow(g_hDesk, SW_SHOW);
            ShowWindow(g_hMore, SW_SHOW);
            InvalidateRect(hWnd, NULL, TRUE);
        }
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == IDC_MORE && !g_installing) {
            toggle_options(hWnd, !g_expanded);
        } else if (LOWORD(wp) == IDC_BROWSE) {
            BROWSEINFOW bi;
            memset(&bi, 0, sizeof(bi));
            bi.hwndOwner = hWnd;
            bi.lpszTitle = L"\x9009\x62E9\x5B89\x88C5\x76EE\x5F55";
            bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
            LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
            if (pidl) {
                WCHAR chosen[MAX_PATH];
                if (SHGetPathFromIDListW(pidl, chosen)) {
                    SetWindowTextW(g_hPath, chosen);
                }
                CoTaskMemFree(pidl);
            }
        } else if (LOWORD(wp) == IDC_INSTALL && !g_installing) {
            if (g_done) {
                ShellExecuteW(NULL, L"open", g_target_exe, NULL, g_work_dir, SW_SHOWNORMAL);
                DestroyWindow(hWnd);
                return 0;
            }
            GetWindowTextW(g_hPath, g_install_dir, MAX_PATH);
            if (g_install_dir[0] == 0) break;
            g_mk_desk = (SendMessageW(g_hDesk, BM_GETCHECK, 0, 0) == BST_CHECKED);
            g_mk_start = (SendMessageW(g_hStart, BM_GETCHECK, 0, 0) == BST_CHECKED);
            if (g_expanded) toggle_options(hWnd, FALSE);
            g_installing = TRUE;
            ShowWindow(g_hInstall, SW_HIDE);
            ShowWindow(g_hDesk, SW_HIDE);
            ShowWindow(g_hMore, SW_HIDE);
            SetWindowTextW(g_hStatus, L"\x6B63\x5728\x51C6\x5907\x5B89\x88C5...");
            ShowWindow(g_hStatus, SW_SHOW);
            InvalidateRect(hWnd, NULL, TRUE);
            HANDLE ht = CreateThread(NULL, 0, install_thread, NULL, 0, NULL);
            if (ht) CloseHandle(ht);
        }
        break;
    case WM_CLOSE:
        if (!g_installing) DestroyWindow(hWnd);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wp, lp);
}

void WinMainCRTStartup(void) {
    tinf_build_fixed();

    // Silent CLI extract for automated SHA-256 verification: /D=<path>
    const WCHAR *cmd = GetCommandLineW();
    const WCHAR *p = cmd;
    while (*p) {
        if ((p[0] == L'/' || p[0] == L'-') && (p[1] == L'D' || p[1] == L'd') && p[2] == L'=') {
            lstrcpynW(g_install_dir, p + 3, MAX_PATH);
            int rc = extract_self_zip(g_install_dir, TRUE);
            ExitProcess((UINT)(rc == 0 ? 0 : (100 - rc)));
        }
        p++;
    }

    InitCommonControls();
    HINSTANCE hInst = GetModuleHandleW(NULL);
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APPICON));
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH);
    wc.lpszClassName = L"W2KRebornSetup";
    RegisterClassW(&wc);

    WCHAR title[128];
    wsprintfW(title, L"%s \x5B89\x88C5\x5411\x5BFC", (const WCHAR *)g_cfg.app_name);
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    g_hwnd = CreateWindowExW(0, L"W2KRebornSetup", title,
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        (sw - WIN_W) / 2, (sh - WIN_H_COLL) / 2, WIN_W, WIN_H_COLL, NULL, NULL, hInst, NULL);
    ShowWindow(g_hwnd, SW_SHOW);
    UpdateWindow(g_hwnd);

    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    ExitProcess(0);
}
