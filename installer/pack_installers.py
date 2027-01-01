import os, struct, zipfile, shutil, hashlib, subprocess

STUB = r"G:\2000Reborn\tools\w2k_setup_stub.exe"
MAGIC = b"W2KINST_CFG_V1\x00\x00"

def encode_wstr(s, count):
    b = s.encode('utf-16le')
    max_bytes = (count - 1) * 2
    b = b[:max_bytes]
    return b + b'\x00' * (count * 2 - len(b))

def build_installer(src_dir, out_exe, app_name, default_dir, launch_rel, shortcut_name, reg_key):
    print(f"=== Packing {out_exe} ===")
    stub_data = bytearray(open(STUB, 'rb').read())
    off = stub_data.find(MAGIC)
    assert off != -1, "Config magic not found in stub!"

    # Patch InstallerConfig struct:
    # char magic[16], WCHAR app_name[64], default_dir[128], launch_rel[64], shortcut_name[48], reg_key[48]
    cfg = (
        MAGIC
        + encode_wstr(app_name, 64)
        + encode_wstr(default_dir, 128)
        + encode_wstr(launch_rel, 64)
        + encode_wstr(shortcut_name, 48)
        + encode_wstr(reg_key, 48)
    )
    stub_data[off:off+len(cfg)] = cfg

    # Write stub to output EXE, then append ZIP directly
    tmp_zip = out_exe + ".tmp.zip"
    file_count = 0
    with zipfile.ZipFile(tmp_zip, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for dp, dirs, fns in os.walk(src_dir):
            for fn in fns:
                full = os.path.join(dp, fn)
                rel = os.path.relpath(full, src_dir).replace('\\', '/')
                zf.write(full, rel)
                file_count += 1

    with open(out_exe, 'wb') as out:
        out.write(stub_data)
        with open(tmp_zip, 'rb') as z:
            shutil.copyfileobj(z, out, 1024 * 1024)
    os.remove(tmp_zip)
    sz_mb = os.path.getsize(out_exe) / (1024 * 1024)
    print(f"  [OK] Packed {file_count} files -> {out_exe} ({sz_mb:.1f} MiB)")

def verify_installer(exe_path, orig_dir, test_dir):
    if os.path.exists(test_dir):
        shutil.rmtree(test_dir)
    env = dict(os.environ)
    env["__COMPAT_LAYER"] = "RunAsInvoker"
    rc = subprocess.call([exe_path, f"/D={test_dir}"], env=env)
    assert rc == 0, f"Silent extract failed with code {rc}"
    checked = 0
    for dp, _, fns in os.walk(orig_dir):
        for fn in fns:
            p1 = os.path.join(dp, fn)
            rel = os.path.relpath(p1, orig_dir)
            p2 = os.path.join(test_dir, rel)
            assert os.path.isfile(p2), f"Missing extracted file: {rel}"
            assert os.path.getsize(p1) == os.path.getsize(p2), f"Size mismatch: {rel}"
            h1 = hashlib.sha256(open(p1, 'rb').read()).digest()
            h2 = hashlib.sha256(open(p2, 'rb').read()).digest()
            assert h1 == h2, f"SHA256 mismatch: {rel}"
            checked += 1
    shutil.rmtree(test_dir)
    print(f"  [VERIFIED] 100% bit-exact SHA256 match across all {checked} files!")

def main():
    build_installer(
        src_dir=r"G:\2000Reborn\Release\WeChat_3.2.1.156_Win2000",
        out_exe=r"G:\2000Reborn\Release\WeChat_3.2.1.156_Win2000_Setup.exe",
        app_name="微信 3.2.1.156 (Windows 2000 专版)",
        default_dir=r"C:\Program Files\Tencent\WeChat",
        launch_rel=r"WeChat.exe",
        shortcut_name="微信",
        reg_key="WeChat_321156_Win2000"
    )
    verify_installer(
        r"G:\2000Reborn\Release\WeChat_3.2.1.156_Win2000_Setup.exe",
        r"G:\2000Reborn\Release\WeChat_3.2.1.156_Win2000",
        r"G:\2000Reborn\tools\_verify_wx"
    )

    build_installer(
        src_dir=r"G:\2000Reborn\Release\QQ_9.7.25_Win2000",
        out_exe=r"G:\2000Reborn\Release\QQ_9.7.25_Win2000_Setup.exe",
        app_name="腾讯QQ 9.7.25 怀旧版 (Windows 2000 专版)",
        default_dir=r"C:\Program Files\Tencent\QQ",
        launch_rel=r"Bin\QQ.exe",
        shortcut_name="腾讯QQ",
        reg_key="QQ_9725_Win2000"
    )
    verify_installer(
        r"G:\2000Reborn\Release\QQ_9.7.25_Win2000_Setup.exe",
        r"G:\2000Reborn\Release\QQ_9.7.25_Win2000",
        r"G:\2000Reborn\tools\_verify_qq"
    )

if __name__ == '__main__':
    main()
