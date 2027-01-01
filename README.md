# Win2K-Core

**中文** | [English](README_EN.md)

[**Win2K-Reborn**](https://github.com/Win2K-Reborn) 项目的核心组件：零 CRT 用户态 Win32 API 兼容层、原生 Win2000 图形安装程序以及诊断调试工具集。

专为**原版未修改的 Windows 2000 SP4（5.00.2195）**打造——零内核修改、不触碰任何 `C:\WINNT\system32` 系统文件。

## 📁 目录结构

- `shims/` — 13 套纯 C 编写、零 CRT（`/NODEFAULTLIB`，PE 头 `OS=5.0`）的 Win32 API 兼容层（`w2k_k32`、`w2k_adv`、`w2ku32`、`w2kws2`、`w2k_iph`、`w2k_shl`、`w2kinet`、`w2kcry`、`w2kps`、`w2kim`、`w2kwts`、`w2ko3`、`w2knt`），以及 `.def` 导出转发自动生成器（`gen_defs.py`）、PE 导入表重定向工具（`apply_shims.py`）和原版 Win2000 SP4 静态导出校验器（`verify_vanilla2k.py`）。
- `installer/` — 原生零 CRT Win32 GDI 安装/卸载程序（`w2k_installer.c`）与 7-Zip SFX 打包脚本（`pack_installers.py`）。
- `tools/` — 纯 Win2000 原生调试与性能分析工具：单/多进程崩溃追踪器（`w2k_trace.c`、`w2k_trace_all.c`）、线程级 CPU 采样器（`w2k_cpu.c`）以及死锁/Crashpad 异常转储器（`w2k_hang.c`）。

## 🛠️ 编译方法

需要 Visual Studio Build Tools（32 位 x86 `cl` / `lib` / `link`）与 Python 3.8+：

```bat
cd shims
build_all_shims.bat
```

## 📄 开源协议

基于 [MIT License](LICENSE) 开源。
