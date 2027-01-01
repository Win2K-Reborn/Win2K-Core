# Win2K-Core

[中文](README.md) | **English**

Core **Zero-CRT user-mode Win32 API compatibility layer**, native Win2000 GUI installer stub, and debugging/profiling toolkit powering the [**Win2K-Reborn**](https://github.com/Win2K-Reborn) project.

Designed for **pure, unmodified Windows 2000 SP4 (5.00.2195)** — zero kernel modifications, zero `C:\WINNT\system32` changes.

## 📁 Contents

- `shims/` — 13 pure-C Zero-CRT (`/NODEFAULTLIB`, PE `OS=5.0`) Win32 API shim DLLs (`w2k_k32`, `w2k_adv`, `w2ku32`, `w2kws2`, `w2k_iph`, `w2k_shl`, `w2kinet`, `w2kcry`, `w2kps`, `w2kim`, `w2kwts`, `w2ko3`, `w2knt`), automatic `.def` forwarder generator (`gen_defs.py`), PE import-table re-targeter (`apply_shims.py`), and Win2000 SP4 static export verifier (`verify_vanilla2k.py`).
- `installer/` — Native Zero-CRT Win32 GDI installer/uninstaller stub (`w2k_installer.c`) + 7-Zip SFX packager (`pack_installers.py`).
- `tools/` — Pure Win2000 native diagnostic tools: single/multi-process crash tracers (`w2k_trace.c`, `w2k_trace_all.c`), per-thread CPU profiler (`w2k_cpu.c`), and deadlock/Crashpad exception dumper (`w2k_hang.c`).

## 🛠️ Build

Requires Visual Studio Build Tools (x86 / 32-bit `cl`, `lib`, `link`) and Python 3.8+:

```bat
cd shims
build_all_shims.bat
```

## 📄 License

MIT License. See [LICENSE](LICENSE).
