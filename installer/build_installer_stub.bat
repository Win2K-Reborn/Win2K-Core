@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars32.bat" >nul
cl /nologo /utf-8 /O2 /GS- /arch:IA32 /Fo"G:\2000Reborn\tools\w2k_installer.obj" /Fe"G:\2000Reborn\tools\w2k_setup_stub.exe" "G:\2000Reborn\tools\w2k_installer.c" /link /NODEFAULTLIB /ENTRY:WinMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib user32.lib gdi32.lib shell32.lib ole32.lib advapi32.lib comctl32.lib uuid.lib
if errorlevel 1 exit /b 1
py "G:\2000Reborn\tools\patch_pe50.py" "G:\2000Reborn\tools\w2k_setup_stub.exe"
