@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars32.bat"
cl /nologo /O1 /GS- /arch:IA32 /Fo"G:\2000Reborn\tools\w2k_trace.obj" /Fe"G:\2000Reborn\w2k_trace.exe" "G:\2000Reborn\tools\w2k_trace.c" /link /NODEFAULTLIB /ENTRY:mainCRTStartup /SUBSYSTEM:CONSOLE /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib user32.lib
if errorlevel 1 exit /b 1
py "G:\2000Reborn\tools\patch_pe50.py" "G:\2000Reborn\w2k_trace.exe"
