import os, subprocess, struct, sys

OUT = r"G:\2000Reborn\tools\shim\out_w7"
SRC = r"G:\2000Reborn\tools\shim\src_w7"
SYS32 = r"G:\2000Reborn\win2k_orig_sys32"
os.makedirs(OUT, exist_ok=True)
os.makedirs(SRC, exist_ok=True)

# 1. bcrypt.dll (real BCryptGenRandom via CryptGenRandom)
BCRYPT_C = r'''
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>

typedef LONG NTSTATUS;
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)

NTSTATUS WINAPI S_BCryptOpenAlgorithmProvider(PVOID *phAlgorithm, LPCWSTR pszAlgId, LPCWSTR pszImplementation, ULONG dwFlags) {
    (void)pszAlgId; (void)pszImplementation; (void)dwFlags;
    if (phAlgorithm) *phAlgorithm = (PVOID)0x42435259;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI S_BCryptCloseAlgorithmProvider(PVOID hAlgorithm, ULONG dwFlags) {
    (void)hAlgorithm; (void)dwFlags;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI S_BCryptGenRandom(PVOID hAlgorithm, PUCHAR pbBuffer, ULONG cbBuffer, ULONG dwFlags) {
    (void)hAlgorithm; (void)dwFlags;
    if (!pbBuffer) return (NTSTATUS)0xC000000DL;
    HCRYPTPROV hProv = 0;
    if (CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
        BOOL ok = CryptGenRandom(hProv, cbBuffer, pbBuffer);
        CryptReleaseContext(hProv, 0);
        if (ok) return STATUS_SUCCESS;
    }
    DWORD seed = GetTickCount() ^ GetCurrentProcessId() ^ GetCurrentThreadId();
    for (ULONG i = 0; i < cbBuffer; i++) {
        seed = seed * 1103515245 + 12345;
        pbBuffer[i] = (UCHAR)(seed >> 16);
    }
    return STATUS_SUCCESS;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hInst);
    return TRUE;
}
'''

# 2. Pure Win7 stub DLLs: (dll_name, [(func_name, num_args, ret_expr)])
# Note: Exact stdcall argument counts are critical for x86 stack balance!
STUB_DLLS = {
    "credui": [
        ("CredUIPromptForCredentialsW", 10, "ERROR_CANCELLED"),
        ("CredUIPromptForWindowsCredentialsW", 9, "ERROR_CANCELLED"),
    ],
    "d3d11": [
        ("D3D11CreateDevice", 10, "E_NOTIMPL"),
    ],
    "dwmapi": [
        ("DwmDefWindowProc", 5, "0"),
        ("DwmExtendFrameIntoClientArea", 2, "E_NOTIMPL"),
        ("DwmGetCompositionTimingInfo", 2, "E_NOTIMPL"),
        ("DwmGetWindowAttribute", 4, "E_NOTIMPL"),
        ("DwmIsCompositionEnabled", 1, "(a0 ? (*(BOOL*)a0 = 0, 0) : 0)"),
        ("DwmSetWindowAttribute", 4, "E_NOTIMPL"),
    ],
    "dwrite": [
        ("DWriteCreateFactory", 3, "(a2 ? (*(void**)a2 = 0, E_NOTIMPL) : E_NOTIMPL)"),
    ],
    "dxgi": [
        ("CreateDXGIFactory1", 2, "(a1 ? (*(void**)a1 = 0, E_NOTIMPL) : E_NOTIMPL)"),
    ],
    "dxva2": [
        ("DXVA2CreateDirect3DDeviceManager9", 2, "E_NOTIMPL"),
        ("DXVA2CreateVideoService", 3, "E_NOTIMPL"),
    ],
    "ncrypt": [
        ("NCryptFreeObject", 1, "0"),
        ("NCryptGetProperty", 6, "0x80090029L"),
        ("NCryptSignHash", 8, "0x80090029L"),
    ],
    "propsys": [
        ("InitPropVariantFromCLSID", 2, "E_NOTIMPL"),
        ("PSGetPropertyKeyFromName", 2, "E_NOTIMPL"),
    ],
    "uiautomationcore": [
        ("UiaGetReservedMixedAttributeValue", 1, "E_NOTIMPL"),
        ("UiaGetReservedNotSupportedValue", 1, "E_NOTIMPL"),
        ("UiaHostProviderFromHwnd", 2, "E_NOTIMPL"),
        ("UiaRaiseAutomationEvent", 2, "E_NOTIMPL"),
        ("UiaRaiseAutomationPropertyChangedEvent", 5, "E_NOTIMPL"),
        ("UiaRaiseStructureChangedEvent", 4, "E_NOTIMPL"),
        ("UiaReturnRawElementProvider", 4, "0"),
    ],
    "uxtheme": [
        ("CloseThemeData", 1, "0"),
        ("DrawThemeBackground", 6, "E_NOTIMPL"),
        ("DrawThemeBackgroundEx", 6, "E_NOTIMPL", 47),
        ("GetThemeBackgroundContentRect", 6, "E_NOTIMPL"),
        ("GetThemePartSize", 7, "E_NOTIMPL"),
        ("OpenThemeData", 2, "0"),
    ],
    "wevtapi": [
        ("EvtClose", 1, "1"),
        ("EvtCreateRenderContext", 3, "0"),
        ("EvtNext", 6, "0"),
        ("EvtQuery", 4, "0"),
        ("EvtRender", 7, "0"),
    ],
}

def gen_stub_c(name, funcs):
    lines = [
        "#define WIN32_LEAN_AND_MEAN",
        "#include <windows.h>",
        ""
    ]
    def_lines = [f"LIBRARY {name}", "EXPORTS"]
    for item in funcs:
        fn, nargs, ret = item[0], item[1], item[2]
        ord_suffix = f" @{item[3]}" if len(item) > 3 else ""
        params = ", ".join([f"DWORD_PTR a{i}" for i in range(nargs)]) if nargs > 0 else "void"
        voids = " ".join([f"(void)a{i};" for i in range(nargs)])
        lines.append(f"DWORD_PTR WINAPI S_{fn}({params}) {{ {voids} return (DWORD_PTR)({ret}); }}")
        def_lines.append(f"    {fn}=S_{fn}@{nargs*4}{ord_suffix}")
    lines.append("")
    lines.append("BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {")
    lines.append("    (void)hInst; (void)reserved;")
    lines.append("    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hInst);")
    lines.append("    return TRUE;")
    lines.append("}")
    return "\n".join(lines), "\n".join(def_lines) + "\n"

# 3. Also build w2ksetup.dll (setupapi.dll + SetupDiGetDevicePropertyW),
#    w2kd3d9.dll (d3d9.dll + Direct3DCreate9Ex), w2kesent.dll (esent.dll + 7 Jet*W)
sys.path.insert(0, r"G:\2000Reborn\tools\shim")
from gen_defs import extract_exports_for_def

def build_forwarding_shim(orig_dll, shim_name, funcs):
    c_code, _ = gen_stub_c(shim_name, funcs)
    c_path = os.path.join(SRC, f"{shim_name}.c")
    def_path = os.path.join(SRC, f"{shim_name}.def")
    open(c_path, "w").write(c_code)

    orig_path = os.path.join(SYS32, orig_dll)
    base_mod = os.path.splitext(orig_dll)[0]
    custom_names = {f[0].lower(): f for f in funcs}
    def_lines = [f"LIBRARY {shim_name}", "EXPORTS"]
    used = set()
    if os.path.exists(orig_path):
        for name, ordinal in extract_exports_for_def(orig_path):
            if name:
                nl = name.lower()
                if nl in custom_names:
                    fn, nargs, _ = custom_names[nl]
                    def_lines.append(f"    {fn}=S_{fn}@{nargs*4} @{ordinal}")
                    used.add(nl)
                elif all(c.isalnum() or c in "_@?$" for c in name):
                    def_lines.append(f"    {name}={base_mod}.{name} @{ordinal}")
            else:
                def_lines.append(f"    ord_{ordinal}={base_mod}.#{ordinal} @{ordinal} NONAME")
    for fn, nargs, _ in funcs:
        if fn.lower() not in used:
            def_lines.append(f"    {fn}=S_{fn}@{nargs*4}")
    open(def_path, "w").write("\n".join(def_lines) + "\n")

# Write bcrypt.c & bcrypt.def
open(os.path.join(SRC, "bcrypt.c"), "w").write(BCRYPT_C)
open(os.path.join(SRC, "bcrypt.def"), "w").write(
    "LIBRARY bcrypt\nEXPORTS\n"
    "    BCryptOpenAlgorithmProvider=S_BCryptOpenAlgorithmProvider@16\n"
    "    BCryptCloseAlgorithmProvider=S_BCryptCloseAlgorithmProvider@8\n"
    "    BCryptGenRandom=S_BCryptGenRandom@16\n"
)

for name, funcs in STUB_DLLS.items():
    c_code, def_code = gen_stub_c(name, funcs)
    open(os.path.join(SRC, f"{name}.c"), "w").write(c_code)
    open(os.path.join(SRC, f"{name}.def"), "w").write(def_code)

build_forwarding_shim("setupapi.dll", "w2ksetup", [
    ("SetupDiGetDevicePropertyW", 7, "0"),
])
build_forwarding_shim("d3d9.dll", "w2d9", [
    ("Direct3DCreate9Ex", 2, "(a1 ? (*(void**)a1 = 0, E_NOTIMPL) : E_NOTIMPL)"),
])
build_forwarding_shim("esent.dll", "w2es", [
    ("JetAttachDatabase2W", 4, "-1"),
    ("JetBeginSessionW", 4, "-1"),
    ("JetCreateInstanceW", 2, "-1"),
    ("JetGetTableColumnInfoW", 5, "-1"),
    ("JetOpenDatabaseW", 5, "-1"),
    ("JetOpenTableW", 7, "-1"),
    ("JetSetSystemParameterW", 5, "-1"),
])

# Build batch script to compile all of them in one MSVC session
all_names = ["bcrypt"] + list(STUB_DLLS.keys()) + ["w2ksetup", "w2d9", "w2es"]
bat_lines = [
    "@echo off",
    r'call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars32.bat" >nul',
]
for n in all_names:
    libs = "kernel32.lib advapi32.lib" if n == "bcrypt" else "kernel32.lib"
    bat_lines.append(f'cl /nologo /c /O1 /GS- /arch:IA32 /Fo"{OUT}\\{n}.obj" "{SRC}\\{n}.c" || exit /b 1')
    bat_lines.append(f'lib /nologo /MACHINE:X86 /DEF:"{SRC}\\{n}.def" /OUT:"{OUT}\\{n}.lib" || exit /b 1')
    bat_lines.append(f'link /nologo /DLL /OUT:"{OUT}\\{n}.dll" "{OUT}\\{n}.obj" "{OUT}\\{n}.exp" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO {libs} || exit /b 1')
    bat_lines.append(f'py "G:\\2000Reborn\\tools\\patch_pe50.py" "{OUT}\\{n}.dll" || exit /b 1')

bat_path = os.path.join(SRC, "build_w7.bat")
open(bat_path, "w").write("\r\n".join(bat_lines) + "\r\n")
print(f"Generated {len(all_names)} Win7 stub DLLs, running build...")
rc = subprocess.call(["cmd", "/c", bat_path])
sys.exit(rc)
