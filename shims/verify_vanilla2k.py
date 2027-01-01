import os, struct
from collections import defaultdict

ORIG_SYS32 = r"G:\2000Reborn\win2k_orig_sys32"

def parse_pe(data):
    if len(data) < 0x100 or data[:2] != b'MZ':
        return None
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe:pe+4] != b'PE\0\0':
        return None
    if struct.unpack_from('<H', data, pe + 4)[0] != 0x014C:
        return None
    nsec = struct.unpack_from('<H', data, pe + 6)[0]
    optsz = struct.unpack_from('<H', data, pe + 20)[0]
    opt = pe + 24
    if struct.unpack_from('<H', data, opt)[0] != 0x010B:
        return None
    secs = []
    for i in range(nsec):
        s = opt + optsz + i * 40
        vsz, va, rsz, raw = struct.unpack_from('<IIII', data, s + 8)
        secs.append((va, max(vsz, rsz), raw))
    return pe, opt, secs

def r2o(secs, rva):
    for va, sp, raw in secs:
        if va <= rva < va + sp:
            return raw + (rva - va)
    return -1

def get_exports(path):
    data = open(path, 'rb').read()
    info = parse_pe(data)
    if not info:
        return set(), set()
    pe, opt, secs = info
    exp_rva, exp_sz = struct.unpack_from('<II', data, opt + 96)
    if exp_rva == 0:
        return set(), set()
    eo = r2o(secs, exp_rva)
    if eo < 0:
        return set(), set()
    ord_base, num_funcs, num_names = struct.unpack_from('<III', data, eo + 16)
    funcs_rva, names_rva, ords_rva = struct.unpack_from('<III', data, eo + 28)
    fo, no = r2o(secs, funcs_rva), r2o(secs, names_rva)
    names, ords = set(), set()
    for i in range(num_funcs):
        if struct.unpack_from('<I', data, fo + i * 4)[0] != 0:
            ords.add(ord_base + i)
    for i in range(num_names):
        nr = struct.unpack_from('<I', data, no + i * 4)[0]
        o = r2o(secs, nr)
        if o >= 0:
            end = data.find(b'\x00', o)
            names.add(data[o:end].decode('ascii', errors='replace').lower())
    return names, ords

def get_imports(path):
    data = open(path, 'rb').read()
    info = parse_pe(data)
    if not info:
        return {}
    pe, opt, secs = info
    imp_rva, imp_sz = struct.unpack_from('<II', data, opt + 104)
    if imp_rva == 0:
        return {}
    io = r2o(secs, imp_rva)
    if io < 0:
        return {}
    res = defaultdict(list)
    idx = 0
    while True:
        off = io + idx * 20
        if off + 20 > len(data):
            break
        ilt, ts, fwd, name_rva, iat = struct.unpack_from('<IIIII', data, off)
        if name_rva == 0:
            break
        no = r2o(secs, name_rva)
        if no >= 0:
            end = data.find(b'\x00', no)
            dll = data[no:end].decode('ascii', errors='replace').lower()
            trva = ilt if ilt != 0 else iat
            to = r2o(secs, trva)
            if to >= 0:
                t = to
                while t + 4 <= len(data):
                    val = struct.unpack_from('<I', data, t)[0]
                    if val == 0:
                        break
                    if val & 0x80000000:
                        res[dll].append(('ord', val & 0xFFFF))
                    else:
                        ho = r2o(secs, val)
                        if ho >= 0:
                            hend = data.find(b'\x00', ho + 2)
                            fn = data[ho+2:hend].decode('ascii', errors='replace')
                            res[dll].append(('name', fn))
                    t += 4
        idx += 1
    return res

# Load vanilla Win2000 SP4 system32 exports
SYS_EXPORTS = {}
for fn in os.listdir(ORIG_SYS32):
    if fn.lower().endswith(('.dll', '.drv', '.ocx', '.cpl')):
        SYS_EXPORTS[fn.lower()] = get_exports(os.path.join(ORIG_SYS32, fn))

def verify_dir(label, bin_dir, files_to_check):
    print(f"\n=== VERIFYING {label} ===")
    local_exports = {}
    for fn in os.listdir(bin_dir):
        if fn.lower().endswith(('.dll', '.exe')):
            local_exports[fn.lower()] = get_exports(os.path.join(bin_dir, fn))

    missing_dlls = defaultdict(list)
    missing_funcs = defaultdict(set)
    for fn in files_to_check:
        full = os.path.join(bin_dir, fn)
        if not os.path.exists(full):
            continue
        imps = get_imports(full)
        for dll, syms in imps.items():
            if dll in local_exports:
                names, ords = local_exports[dll]
            elif dll in SYS_EXPORTS:
                names, ords = SYS_EXPORTS[dll]
            else:
                missing_dlls[dll].append(fn)
                continue
            for kind, val in syms:
                if kind == 'name':
                    if val.lower() not in names:
                        missing_funcs[dll].add((val, fn))
                else:
                    if val not in ords:
                        missing_funcs[dll].add((f"#{val}", fn))

    if not missing_dlls and not missing_funcs:
        print("  [PASS] 0 missing DLLs, 0 missing imported functions!")
    else:
        if missing_dlls:
            print("  [MISSING DLLs]:")
            for d, callers in sorted(missing_dlls.items()):
                print(f"    {d} (needed by {len(callers)} files: {callers[:5]})")
        if missing_funcs:
            print("  [MISSING FUNCTIONS]:")
            for d, items in sorted(missing_funcs.items()):
                by_fn = defaultdict(list)
                for func, caller in items:
                    by_fn[func].append(caller)
                print(f"    {d}: {len(by_fn)} missing functions")
                for func, callers in sorted(by_fn.items()):
                    print(f"      - {func} (e.g. {callers[:3]})")

# 1. Verify shim DLLs themselves
shim_dir = r"G:\2000Reborn\tools\shim\out"
verify_dir("7 Shim DLLs (self-check)", shim_dir, [f for f in os.listdir(shim_dir) if f.endswith('.dll')])

# 2. Verify ALL WeChat binaries
wc_dir = r"G:\2000Reborn\Release_Vanilla2K\WeChat_3.2.1.156_Vanilla2K"
wc_all = [f for f in os.listdir(wc_dir) if f.lower().endswith(('.exe', '.dll'))]
verify_dir("WeChat 3.2.1.156 ALL binaries", wc_dir, wc_all)

# 3. Verify ALL QQ Bin\ binaries
qq_bin = r"G:\2000Reborn\Release_Vanilla2K\QQ_9.7.25_Vanilla2K\Bin"
qq_all = [f for f in os.listdir(qq_bin) if f.lower().endswith(('.exe', '.dll'))]
verify_dir("QQ 9.7.25 ALL Bin\\ binaries", qq_bin, qq_all)
