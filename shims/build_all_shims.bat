@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars32.bat" >nul
set OUT=G:\2000Reborn\tools\shim\out
set S=G:\2000Reborn\tools\shim
if not exist "%OUT%" mkdir "%OUT%"

echo === Step 1: Compiling all 7 .c files to .obj ===
for %%N in (w2k_k32 w2kws2 w2k_adv w2ku32 w2k_iph w2kps w2k_shl w2kim w2kwts w2ko3 w2kinet w2kcry) do (
    cl /nologo /c /O1 /GS- /arch:IA32 /Fo"%OUT%\%%N.obj" "%S%\%%N.c"
    if errorlevel 1 exit /b 1
)

echo === Step 2: Generating .def files with decorated symbols ===
py "%S%\gen_defs.py"
if errorlevel 1 exit /b 1

echo === Step 3: Building .exp and linking all 7 DLLs ===
lib /nologo /MACHINE:X86 /DEF:"%S%\w2k_k32.def" /OUT:"%OUT%\w2k_k32.lib"
if errorlevel 1 exit /b 1
link /nologo /DLL /OUT:"%OUT%\w2k_k32.dll" "%OUT%\w2k_k32.obj" "%OUT%\w2k_k32.exp" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib
if errorlevel 1 exit /b 1

lib /nologo /MACHINE:X86 /DEF:"%S%\w2kws2.def" /OUT:"%OUT%\w2kws2.lib"
if errorlevel 1 exit /b 1
link /nologo /DLL /OUT:"%OUT%\w2kws2.dll" "%OUT%\w2kws2.obj" "%OUT%\w2kws2.exp" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib user32.lib ws2_32.lib
if errorlevel 1 exit /b 1

lib /nologo /MACHINE:X86 /DEF:"%S%\w2k_adv.def" /OUT:"%OUT%\w2k_adv.lib"
if errorlevel 1 exit /b 1
link /nologo /DLL /OUT:"%OUT%\w2k_adv.dll" "%OUT%\w2k_adv.obj" "%OUT%\w2k_adv.exp" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib advapi32.lib
if errorlevel 1 exit /b 1

lib /nologo /MACHINE:X86 /DEF:"%S%\w2ku32.def" /OUT:"%OUT%\w2ku32.lib"
if errorlevel 1 exit /b 1
link /nologo /DLL /OUT:"%OUT%\w2ku32.dll" "%OUT%\w2ku32.obj" "%OUT%\w2ku32.exp" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib user32.lib
if errorlevel 1 exit /b 1

lib /nologo /MACHINE:X86 /DEF:"%S%\w2k_iph.def" /OUT:"%OUT%\w2k_iph.lib"
if errorlevel 1 exit /b 1
link /nologo /DLL /OUT:"%OUT%\w2k_iph.dll" "%OUT%\w2k_iph.obj" "%OUT%\w2k_iph.exp" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib
if errorlevel 1 exit /b 1

lib /nologo /MACHINE:X86 /DEF:"%S%\w2kps.def" /OUT:"%OUT%\w2kps.lib"
if errorlevel 1 exit /b 1
link /nologo /DLL /OUT:"%OUT%\w2kps.dll" "%OUT%\w2kps.obj" "%OUT%\w2kps.exp" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib
if errorlevel 1 exit /b 1

lib /nologo /MACHINE:X86 /DEF:"%S%\w2k_shl.def" /OUT:"%OUT%\w2k_shl.lib"
if errorlevel 1 exit /b 1
link /nologo /DLL /OUT:"%OUT%\w2k_shl.dll" "%OUT%\w2k_shl.obj" "%OUT%\w2k_shl.exp" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib
if errorlevel 1 exit /b 1

lib /nologo /MACHINE:X86 /DEF:"%S%\w2kim.def" /OUT:"%OUT%\w2kim.lib"
if errorlevel 1 exit /b 1
link /nologo /DLL /OUT:"%OUT%\w2kim.dll" "%OUT%\w2kim.obj" "%OUT%\w2kim.exp" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib
if errorlevel 1 exit /b 1

lib /nologo /MACHINE:X86 /DEF:"%S%\w2kwts.def" /OUT:"%OUT%\w2kwts.lib"
if errorlevel 1 exit /b 1
link /nologo /DLL /OUT:"%OUT%\w2kwts.dll" "%OUT%\w2kwts.obj" "%OUT%\w2kwts.exp" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib
if errorlevel 1 exit /b 1

lib /nologo /MACHINE:X86 /DEF:"%S%\w2ko3.def" /OUT:"%OUT%\w2ko3.lib"
if errorlevel 1 exit /b 1
link /nologo /DLL /OUT:"%OUT%\w2ko3.dll" "%OUT%\w2ko3.obj" "%OUT%\w2ko3.exp" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib
if errorlevel 1 exit /b 1

lib /nologo /MACHINE:X86 /DEF:"%S%\w2kinet.def" /OUT:"%OUT%\w2kinet.lib"
if errorlevel 1 exit /b 1
link /nologo /DLL /OUT:"%OUT%\w2kinet.dll" "%OUT%\w2kinet.obj" "%OUT%\w2kinet.exp" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib user32.lib ws2_32.lib wininet.lib
if errorlevel 1 exit /b 1

lib /nologo /MACHINE:X86 /DEF:"%S%\w2kcry.def" /OUT:"%OUT%\w2kcry.lib"
if errorlevel 1 exit /b 1
link /nologo /DLL /OUT:"%OUT%\w2kcry.dll" "%OUT%\w2kcry.obj" "%OUT%\w2kcry.exp" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib
if errorlevel 1 exit /b 1

del /q "%OUT%\test_fwd.*" "%OUT%\t.*" "%OUT%\t_fwd.*" 2>nul

echo === Step 4: Patching PE headers to Windows 2000 (5.0) ===
for %%F in ("%OUT%\*.dll") do py "G:\2000Reborn\tools\patch_pe50.py" "%%F"
echo === ALL 7 SHIM DLLS BUILT SUCCESSFULLY! ===
