import os
import struct
import sys
import hashlib
from collections import defaultdict

def read_u16(b, off): return struct.unpack_from('<H', b, off)[0]
def read_u32(b, off): return struct.unpack_from('<I', b, off)[0]
def read_u64(b, off): return struct.unpack_from('<Q', b, off)[0]

def read_cstr(b, off):
    if off < 0 or off >= len(b):
        return ""
    end = b.find(b'\x00', off)
    if end == -1:
        end = len(b)
    return b[off:end].decode('ascii', errors='replace')

def parse_pe(path):
    with open(path, 'rb') as f:
        data = f.read()
    if len(data) < 0x40 or data[:2] != b'MZ':
        return None
    pe_off = read_u32(data, 0x3C)
    if pe_off + 24 > len(data) or data[pe_off:pe_off+4] != b'PE\x00\x00':
        return None

    machine = read_u16(data, pe_off + 4)
    num_sec = read_u16(data, pe_off + 6)
    opt_size = read_u16(data, pe_off + 20)
    opt_off = pe_off + 24
    magic = read_u16(data, opt_off)
    is_pe64 = (magic == 0x20B)

    os_maj = read_u16(data, opt_off + 40)
    os_min = read_u16(data, opt_off + 42)
    sub_maj = read_u16(data, opt_off + 48)
    sub_min = read_u16(data, opt_off + 50)
    dll_char = read_u16(data, opt_off + 70)

    if is_pe64:
        dd_off = opt_off + 112
        num_dd = read_u32(data, opt_off + 108)
    else:
        dd_off = opt_off + 96
        num_dd = read_u32(data, opt_off + 92)

    data_dirs = []
    for i in range(min(num_dd, 16)):
        rva = read_u32(data, dd_off + i * 8)
        sz = read_u32(data, dd_off + i * 8 + 4)
        data_dirs.append((rva, sz))

    sec_off = opt_off + opt_size
    sections = []
    for i in range(num_sec):
        s = sec_off + i * 40
        vsz = read_u32(data, s + 8)
        va = read_u32(data, s + 12)
        rsz = read_u32(data, s + 16)
        raw = read_u32(data, s + 20)
        sections.append((va, max(vsz, rsz), raw, rsz))

    def rva_to_off(rva):
        if rva == 0:
            return -1
        for va, span, raw, rsz in sections:
            if va <= rva < va + span:
                off = raw + (rva - va)
                if off < len(data):
                    return off
        return -1

    def parse_imports(dir_idx, is_delay=False):
        res = defaultdict(set)
        if dir_idx >= len(data_dirs):
            return res
        rva, sz = data_dirs[dir_idx]
        if rva == 0:
            return res
        off = rva_to_off(rva)
        if off < 0:
            return res

        if not is_delay:
            while off + 20 <= len(data):
                orig_first_thunk = read_u32(data, off)
                name_rva = read_u32(data, off + 12)
                first_thunk = read_u32(data, off + 16)
                if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
                    break
                name_off = rva_to_off(name_rva)
                dll_name = read_cstr(data, name_off).lower()
                thunk_rva = orig_first_thunk if orig_first_thunk != 0 else first_thunk
                t_off = rva_to_off(thunk_rva)
                if t_off >= 0:
                    step = 8 if is_pe64 else 4
                    ord_flag = (1 << 63) if is_pe64 else (1 << 31)
                    while t_off + step <= len(data):
                        val = read_u64(data, t_off) if is_pe64 else read_u32(data, t_off)
                        if val == 0:
                            break
                        if val & ord_flag:
                            res[dll_name].add(f"Ordinal#{val & 0xFFFF}")
                        else:
                            hn_off = rva_to_off(val & 0x7FFFFFFF)
                            if hn_off >= 0 and hn_off + 2 < len(data):
                                fn = read_cstr(data, hn_off + 2)
                                res[dll_name].add(fn)
                        t_off += step
                off += 20
        else:
            image_base = read_u64(data, opt_off + 24) if is_pe64 else read_u32(data, opt_off + 28)
            while off + 32 <= len(data):
                attrs = read_u32(data, off)
                name_ptr = read_u32(data, off + 4)
                int_ptr = read_u32(data, off + 16)
                if name_ptr == 0 and int_ptr == 0:
                    break
                is_rva = (attrs & 1) != 0
                name_rva = name_ptr if is_rva else (name_ptr - image_base)
                int_rva = int_ptr if is_rva else (int_ptr - image_base)
                name_off = rva_to_off(name_rva)
                dll_name = read_cstr(data, name_off).lower()
                t_off = rva_to_off(int_rva)
                if t_off >= 0:
                    step = 8 if is_pe64 else 4
                    ord_flag = (1 << 63) if is_pe64 else (1 << 31)
                    while t_off + step <= len(data):
                        val = read_u64(data, t_off) if is_pe64 else read_u32(data, t_off)
                        if val == 0:
                            break
                        if val & ord_flag:
                            res[dll_name].add(f"Ordinal#{val & 0xFFFF}")
                        else:
                            fn_rva = (val & 0x7FFFFFFF) if is_rva else (val - image_base)
                            hn_off = rva_to_off(fn_rva)
                            if hn_off >= 0 and hn_off + 2 < len(data):
                                fn = read_cstr(data, hn_off + 2)
                                res[dll_name].add(fn)
                        t_off += step
                off += 32
        return res

    return {
        'machine': hex(machine),
        'pe64': is_pe64,
        'os_ver': f"{os_maj}.{os_min}",
        'sub_ver': f"{sub_maj}.{sub_min}",
        'dll_char': hex(dll_char),
        'imports': parse_imports(1, False),
        'delay_imports': parse_imports(13, True),
        'size': len(data),
        'sha256': hashlib.sha256(data).hexdigest()[:16],
    }

def scan_dir(root):
    files = {}
    for dp, _, fns in os.walk(root):
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root)
            files[rel.lower()] = (rel, full)
    return files

def main():
    d1 = r"G:\2000Reborn\extract\3.2.1.121"
    d2 = r"G:\2000Reborn\extract\3.2.1.156"
    f1 = scan_dir(d1)
    f2 = scan_dir(d2)

    only1 = sorted(set(f1.keys()) - set(f2.keys()))
    only2 = sorted(set(f2.keys()) - set(f1.keys()))
    both = sorted(set(f1.keys()) & set(f2.keys()))

    print(f"=== FILES ONLY IN 3.2.1.121 ({len(only1)}) ===")
    for k in only1:
        print("  -", f1[k][0])

    print(f"\n=== FILES ONLY IN 3.2.1.156 ({len(only2)}) ===")
    for k in only2:
        print("  +", f2[k][0])

    print("\n=== PE DIFFERENCES ===")
    all_new_imports = defaultdict(set)
    all_new_delay = defaultdict(set)

    # Check newly added PEs in 156
    for k in only2:
        p2 = parse_pe(f2[k][1])
        if p2:
            print(f"[NEW PE] {f2[k][0]} | os={p2['os_ver']} sub={p2['sub_ver']} pe64={p2['pe64']}")
            for dll, fns in sorted(p2['imports'].items()):
                for fn in fns:
                    all_new_imports[dll].add((fn, f2[k][0]))
            for dll, fns in sorted(p2['delay_imports'].items()):
                for fn in fns:
                    all_new_delay[dll].add((fn, f2[k][0]))

    for k in both:
        rel, path1 = f1[k]
        _, path2 = f2[k]
        p1 = parse_pe(path1)
        p2 = parse_pe(path2)
        if not p1 and not p2:
            continue
        if p1 and p2:
            if p1['sha256'] == p2['sha256']:
                continue
            ver_diff = (p1['os_ver'] != p2['os_ver'] or p1['sub_ver'] != p2['sub_ver'] or p1['dll_char'] != p2['dll_char'])
            new_imp = []
            for dll, fns in p2['imports'].items():
                old_fns = p1['imports'].get(dll, set())
                diff = fns - old_fns
                for fn in sorted(diff):
                    new_imp.append((dll, fn))
                    all_new_imports[dll].add((fn, rel))
            new_del = []
            for dll, fns in p2['delay_imports'].items():
                old_fns = p1['delay_imports'].get(dll, set())
                diff = fns - old_fns
                for fn in sorted(diff):
                    new_del.append((dll, fn))
                    all_new_delay[dll].add((fn, rel))

            if ver_diff or new_imp or new_del:
                print(f"[CHANGED PE] {rel} | size: {p1['size']} -> {p2['size']} | os: {p1['os_ver']}->{p2['os_ver']} | sub: {p1['sub_ver']}->{p2['sub_ver']}")
                for dll, fn in new_imp:
                    print(f"    +IMP  {dll}!{fn}")
                for dll, fn in new_del:
                    print(f"    +DIMP {dll}!{fn}")
            else:
                print(f"[CHANGED PE - NO NEW IMPORTS] {rel} | size: {p1['size']} -> {p2['size']} | os={p2['os_ver']} sub={p2['sub_ver']}")

    print("\n=== SUMMARY OF ALL NEW STATIC IMPORTS IN 3.2.1.156 ===")
    for dll in sorted(all_new_imports.keys()):
        items = sorted(all_new_imports[dll])
        print(f"  {dll}:")
        for fn, src in items:
            print(f"    - {fn}  (from {src})")

    print("\n=== SUMMARY OF ALL NEW DELAY IMPORTS IN 3.2.1.156 ===")
    for dll in sorted(all_new_delay.keys()):
        items = sorted(all_new_delay[dll])
        print(f"  {dll}:")
        for fn, src in items:
            print(f"    - {fn}  (from {src})")

if __name__ == '__main__':
    main()
