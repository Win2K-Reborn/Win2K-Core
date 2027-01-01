import os, shutil, struct

ORIG_SYS32 = r"G:\2000Reborn\win2k_orig_sys32"
SHIM_OUT = r"G:\2000Reborn\tools\shim\out"
SHIM_MAP = {
    "kernel32.dll": "w2k_k32.dll",
    "ws2_32.dll":   "w2kws2.dll",
    "advapi32.dll": "w2k_adv.dll",
    "user32.dll":   "w2ku32.dll",
    "iphlpapi.dll": "w2k_iph.dll",
    "psapi.dll":    "w2kps.dll",
    "shell32.dll":  "w2k_shl.dll",
    "imm32.dll":    "w2kim.dll",
    "wtsapi32.dll": "w2kwts.dll",
    "ole32.dll":    "w2ko3.dll",
}

def parse_pe_sections(data):
    if len(data) < 0x100 or data[:2] != b'MZ':
        return None
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe:pe+4] != b'PE\0\0':
        return None
    mach = struct.unpack_from('<H', data, pe + 4)[0]
    if mach != 0x014C:  # i386 only
        return None
    nsec = struct.unpack_from('<H', data, pe + 6)[0]
    optsz = struct.unpack_from('<H', data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from('<H', data, opt)[0]
    if magic != 0x010B:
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

def get_exports(dll_path):
    data = open(dll_path, 'rb').read()
    info = parse_pe_sections(data)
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
    fo, no, oo = r2o(secs, funcs_rva), r2o(secs, names_rva), r2o(secs, ords_rva)
    names = set()
    ords = set()
    for i in range(num_funcs):
        fn_rva = struct.unpack_from('<I', data, fo + i * 4)[0]
        if fn_rva != 0:
            ords.add(ord_base + i)
    for i in range(num_names):
        nr = struct.unpack_from('<I', data, no + i * 4)[0]
        o = r2o(secs, nr)
        if o >= 0:
            end = data.find(b'\x00', o)
            names.add(data[o:end].decode('ascii', errors='replace').lower())
    return names, ords

# Load vanilla Win2000 SP4 exports for our 7 shimmed system DLLs
ORIG_EXPORTS = {}
for dll in SHIM_MAP:
    p = os.path.join(ORIG_SYS32, dll)
    ORIG_EXPORTS[dll] = get_exports(p)

def patch_binary(path, force_k32=False):
    data = bytearray(open(path, 'rb').read())
    info = parse_pe_sections(data)
    if not info:
        return [], 0
    pe, opt, secs = info
    imp_rva, imp_sz = struct.unpack_from('<II', data, opt + 104)
    patched = []
    if imp_rva != 0:
        io = r2o(secs, imp_rva)
        if io >= 0:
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
                    dll_name = bytes(data[no:end]).decode('ascii', errors='replace')
                    dl = dll_name.lower()
                    if dl in SHIM_MAP:
                        need_shim = (dl == "kernel32.dll" and force_k32)
                        orig_names, orig_ords = ORIG_EXPORTS[dl]
                        thunk_rva = ilt if ilt != 0 else iat
                        to = r2o(secs, thunk_rva)
                        missing_list = []
                        if to >= 0:
                            t = to
                            while t + 4 <= len(data):
                                val = struct.unpack_from('<I', data, t)[0]
                                if val == 0:
                                    break
                                if val & 0x80000000:
                                    ord_num = val & 0xFFFF
                                    if ord_num not in orig_ords:
                                        need_shim = True
                                        missing_list.append(f"#{ord_num}")
                                else:
                                    ho = r2o(secs, val)
                                    if ho >= 0:
                                        hend = data.find(b'\x00', ho + 2)
                                        fn = bytes(data[ho+2:hend]).decode('ascii', errors='replace')
                                        if fn.lower() not in orig_names:
                                            need_shim = True
                                            missing_list.append(fn)
                                t += 4
                        if need_shim:
                            new_name = SHIM_MAP[dl].encode('ascii')
                            orig_len = end - no
                            assert len(new_name) <= orig_len, f"{new_name} > {dll_name}"
                            data[no:no+len(new_name)] = new_name
                            for k in range(len(new_name), orig_len):
                                data[no+k] = 0
                            patched.append((dll_name, SHIM_MAP[dl], missing_list))
                idx += 1

    # Also patch export forwarders in api-ms-win-*.dll that forward to missing kernel32 functions!
    fwd_patched = 0
    exp_rva, exp_sz = struct.unpack_from('<II', data, opt + 96)
    if exp_rva != 0 and exp_sz != 0:
        eo = r2o(secs, exp_rva)
        if eo >= 0:
            ord_base, num_funcs, num_names = struct.unpack_from('<III', data, eo + 16)
            funcs_rva = struct.unpack_from('<I', data, eo + 28)[0]
            fo = r2o(secs, funcs_rva)
            if fo >= 0:
                k32_names, _ = ORIG_EXPORTS["kernel32.dll"]
                for i in range(num_funcs):
                    fn_rva = struct.unpack_from('<I', data, fo + i * 4)[0]
                    if exp_rva <= fn_rva < exp_rva + exp_sz:
                        fstr_o = r2o(secs, fn_rva)
                        if fstr_o >= 0:
                            fend = data.find(b'\x00', fstr_o)
                            fstr = bytes(data[fstr_o:fend]).decode('ascii', errors='replace')
                            fl = fstr.lower()
                            if fl.startswith("kernel32."):
                                target_fn = fstr[9:]
                                if target_fn.lower() not in k32_names:
                                    new_fstr = ("w2k_k32." + target_fn).encode('ascii')
                                    orig_len = fend - fstr_o
                                    if len(new_fstr) <= orig_len:
                                        data[fstr_o:fstr_o+len(new_fstr)] = new_fstr
                                        for k in range(len(new_fstr), orig_len):
                                            data[fstr_o+k] = 0
                                        fwd_patched += 1

    if patched or fwd_patched:
        # Ensure OS=5.0, Sub=5.0 and clear checksum
        struct.pack_into('<HH', data, opt + 40, 5, 0)
        struct.pack_into('<HH', data, opt + 48, 5, 0)
        struct.pack_into('<I', data, opt + 64, 0)
        open(path, 'wb').write(data)
    return patched, fwd_patched

def patch_ucrtbase_gs(ucrt_path):
    if not os.path.exists(ucrt_path):
        return
    data = bytearray(open(ucrt_path, 'rb').read())
    info = parse_pe_sections(data)
    if not info:
        return
    pe, opt, secs = info
    off = r2o(secs, 0x2C346)
    if off >= 0 and bytes(data[off:off+5]) == b'\xE8\x15\xFD\x00\x00':
        data[off:off+5] = b'\x90\x90\x90\x90\x90'
        struct.pack_into('<I', data, opt + 64, 0)
        open(ucrt_path, 'wb').write(data)
        print(f"  [GS-PATCH] Patched {ucrt_path} RVA 0x2C346 -> 5x NOP")
    elif off >= 0 and bytes(data[off:off+5]) == b'\x90\x90\x90\x90\x90':
        print(f"  [GS-PATCH] {ucrt_path} already patched")

def process_app(src_dir, dst_dir, bin_subdir, main_exes, extra_copies=None):
    print(f"\n================ {os.path.basename(dst_dir)} ================")
    if os.path.exists(dst_dir):
        shutil.rmtree(dst_dir)
    shutil.copytree(src_dir, dst_dir)

    shim_dst = os.path.join(dst_dir, bin_subdir) if bin_subdir else dst_dir
    for shim in SHIM_MAP.values():
        shutil.copy2(os.path.join(SHIM_OUT, shim), os.path.join(shim_dst, shim))
    if extra_copies:
        for s, rel in extra_copies:
            shutil.copy2(s, os.path.join(dst_dir, rel))
            print(f"  [COPY] {os.path.basename(s)} -> {rel}")

    patch_ucrtbase_gs(os.path.join(shim_dst, "ucrtbase.dll"))

    shim_names_lower = {v.lower() for v in SHIM_MAP.values()} | {"w2knt.dll", "w2kk32.dll"}
    main_exes_lower = {e.lower() for e in main_exes}
    total_files = 0
    total_fwd = 0
    for root, dirs, files in os.walk(dst_dir):
        for fn in files:
            fl = fn.lower()
            if not (fl.endswith(".exe") or fl.endswith(".dll")):
                continue
            if fl in shim_names_lower:
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, dst_dir)
            patched, fwd_p = patch_binary(full, force_k32=(fl in main_exes_lower))
            if patched or fwd_p:
                total_files += 1
                total_fwd += fwd_p
                desc = ", ".join(f"{a}->{b}({len(m)})" for a, b, m in patched)
                if fwd_p:
                    desc += f" [fwd:{fwd_p}]"
                print(f"  [SHIM] {rel}: {desc}")
    print(f"Done: {total_files} binaries patched ({total_fwd} export forwarders patched)")

os.makedirs(r"G:\2000Reborn\Release_Vanilla2K", exist_ok=True)

process_app(
    r"G:\2000Reborn\Release\WeChat_3.2.1.156_Win2000",
    r"G:\2000Reborn\Release_Vanilla2K\WeChat_3.2.1.156_Vanilla2K",
    bin_subdir="",
    main_exes=["WeChat.exe", "WeChatApp.exe", "WeChatWeb.exe", "WeChatPlayer.exe"],
)

process_app(
    r"G:\2000Reborn\Release\QQ_9.7.25_Win2000",
    r"G:\2000Reborn\Release_Vanilla2K\QQ_9.7.25_Vanilla2K",
    bin_subdir="Bin",
    main_exes=["QQ.exe", "QQScLauncher.exe", "TXPlatform.exe"],
    extra_copies=[
        (r"G:\2000Reborn\Release\WeChat_3.2.1.156_Win2000\dbghelp.dll", r"Bin\dbghelp.dll"),
    ],
)
