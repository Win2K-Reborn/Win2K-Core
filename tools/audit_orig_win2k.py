import os, struct, sys
sys.path.append(r'G:\2000Reborn\tools')
import diff_pe
from collections import defaultdict

def get_exports_full(path):
    with open(path, 'rb') as f:
        data = f.read()
    if len(data) < 0x40 or data[:2] != b'MZ':
        return set(), set()
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe:pe+4] != b'PE\x00\x00':
        return set(), set()
    opt = pe + 24
    nsec = struct.unpack_from('<H', data, pe + 6)[0]
    optsz = struct.unpack_from('<H', data, pe + 20)[0]
    exp_rva = struct.unpack_from('<I', data, opt + 96)[0]
    if exp_rva == 0:
        return set(), set()
    secs = []
    for i in range(nsec):
        s = opt + optsz + i * 40
        vsz, va, rsz, raw = struct.unpack_from('<IIII', data, s + 8)
        secs.append((va, max(vsz, rsz), raw))
    def r2o(r):
        for va, sp, raw in secs:
            if va <= r < va + sp:
                return raw + (r - va)
        return -1
    eo = r2o(exp_rva)
    if eo < 0:
        return set(), set()
    ord_base, num_funcs, num_names = struct.unpack_from('<III', data, eo + 16)
    funcs_rva, names_rva, ords_rva = struct.unpack_from('<III', data, eo + 28)
    fo = r2o(funcs_rva)
    no = r2o(names_rva)
    names = set()
    ords = set()
    if fo >= 0:
        for i in range(num_funcs):
            if fo + i*4 + 4 <= len(data):
                fn_rva = struct.unpack_from('<I', data, fo + i*4)[0]
                if fn_rva != 0:
                    ords.add(f"Ordinal#{ord_base + i}")
    if no >= 0:
        for i in range(num_names):
            if no + i*4 + 4 <= len(data):
                nr = struct.unpack_from('<I', data, no + i*4)[0]
                o = r2o(nr)
                if o >= 0:
                    end = data.find(b'\x00', o)
                    names.add(data[o:end].decode('ascii', errors='replace'))
    return names, ords

# 1. Load all exports from original Win2000 SP4 system32
sys32_dir = r"G:\2000Reborn\win2k_orig_sys32"
sys_exports = {}
for dp, _, fns in os.walk(sys32_dir):
    for fn in fns:
        if fn.lower().endswith('.dll'):
            names, ords = get_exports_full(os.path.join(dp, fn))
            sys_exports[fn.lower()] = names | ords

print(f"Loaded {len(sys_exports)} original Windows 2000 SP4 system32 DLLs")
print("  kernel32.dll exports:", len(sys_exports.get('kernel32.dll', set())))
print("  ntdll.dll exports:", len(sys_exports.get('ntdll.dll', set())))
print("  ws2_32.dll exports:", len(sys_exports.get('ws2_32.dll', set())))

def audit_app(title, app_root, core_files):
    print(f"\n================ {title} ================")
    local_dlls = {}
    for dp, _, fns in os.walk(app_root):
        for fn in fns:
            if fn.lower().endswith('.dll'):
                local_dlls[fn.lower()] = os.path.join(dp, fn)

    missing_dlls = defaultdict(set)
    missing_funcs = defaultdict(lambda: defaultdict(set))

    for rel in core_files:
        p = os.path.join(app_root, rel)
        if not os.path.isfile(p):
            continue
        pe = diff_pe.parse_pe(p)
        if not pe:
            continue
        for dll, funcs in pe['imports'].items():
            if dll in local_dlls:
                continue
            if dll not in sys_exports:
                missing_dlls[dll].add(rel)
            else:
                avail = sys_exports[dll]
                for fn in funcs:
                    if fn not in avail:
                        missing_funcs[dll][fn].add(rel)

    print(f"Missing SYSTEM DLLs ({len(missing_dlls)}):")
    for dll, srcs in sorted(missing_dlls.items()):
        print(f"  [NO DLL] {dll}  <- {sorted(srcs)[:5]}")

    total_missing_apis = sum(len(v) for v in missing_funcs.values())
    print(f"\nMissing APIs in existing Win2000 DLLs (total {total_missing_apis}):")
    for dll in sorted(missing_funcs.keys()):
        print(f"  {dll} ({len(missing_funcs[dll])} missing):")
        for fn, srcs in sorted(missing_funcs[dll].items()):
            print(f"    - {fn}  (used by {len(srcs)} files, e.g. {sorted(srcs)[0]})")

wx_core = [
    "WeChat.exe", "WeChatWin.dll", "VoipEngine.dll", "libFFmpeg.dll",
    "WeChatResource.dll", "wcprobe.dll", "dbghelp.dll", "msvcp140.dll",
    "vcruntime140.dll", "ucrtbase.dll", "msvcr120.dll", "msvcp120.dll"
]
audit_app("WeChat 3.2.1.156 Core (with 156 WeChat.exe)", r"G:\2000Reborn\Release\WeChat_3.2.1.156_Win2000", wx_core)

# Also check 3.2.1.121 WeChat.exe alone
audit_app("WeChat 3.2.1.121 non-sandbox WeChat.exe only", r"G:\2000Reborn\extract\3.2.1.121", ["WeChat.exe"])

qq_core = [
    r"Bin\QQ.exe", r"Bin\FirstLoad.dll", r"Bin\ucrtbase.dll", r"Bin\MSVCP140.dll",
    r"Bin\VCRUNTIME140.dll", r"Bin\CONCRT140.dll", r"Bin\MSVCR100.dll", r"Bin\MSVCP100.dll",
    r"Bin\libtcmalloc.dll", r"Bin\libuv.dll", r"Bin\HummerEngine.dll", r"Bin\Common.dll",
    r"Bin\KernelUtil.dll", r"Bin\GF.dll", r"Bin\AFBase.dll", r"Bin\AFUtil.dll",
    r"Bin\AppUtil.dll", r"Bin\AppMisc.dll", r"Bin\AFCtrl.dll", r"Bin\AppFramework.dll",
    r"Bin\MainFrame.dll", r"Bin\ChatFrameApp.dll", r"Bin\IM.dll", r"Bin\GroupApp.dll",
    r"Bin\LoginUI.dll", r"Bin\LoginLogic.dll", r"Bin\PreloginLogic.dll",
    r"Bin\SSOPlatform.dll", r"Bin\SSOCommon.dll", r"Bin\SSOHelpSdk.dll", r"Bin\TSSafeEdit.dll",
    r"Bin\LongCnn.dll", r"Bin\msf.dll", r"Bin\arkHTTPClient.dll", r"Bin\arkSocket.dll",
    r"Bin\xPlatform.dll", r"Bin\xplatform_dl.dll", r"Bin\libssl-1_1.dll", r"Bin\libcrypto-1_1.dll",
    r"Bin\CustomFace.dll", r"Bin\ContactMgr.dll", r"Bin\MsgMgr.dll", r"Bin\xGraphic32.dll",
    r"Bin\xImage.dll", r"Bin\UtilGif.dll", r"Bin\avif_convert.dll", r"Bin\AsyncTask.dll",
    r"Bin\arkGraphic.dll", r"Bin\arkImage.dll", r"Bin\arkFS.dll", r"Bin\arkIPC.dll",
    r"Bin\RenderService.dll", r"Bin\SkinMgr.dll", r"Bin\TaskTray.dll", r"Bin\ConfigCenter.dll",
    r"Bin\sqlite.dll", r"Bin\zlib.dll", r"Bin\libpng.dll", r"Bin\libjpegturbo.dll",
    r"Bin\abseil_dll.dll", r"Bin\spdlog.dll", r"Bin\xpng_dll.dll", r"Bin\RequestHost.dll",
    r"Bin\w2knt.dll", r"Bin\w2kk32.dll", r"Bin\w2kws2.dll"
]
audit_app("QQ 9.7.25 Core (66 core binaries)", r"G:\2000Reborn\Release\QQ_9.7.25_Win2000", qq_core)
