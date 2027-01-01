@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars32.bat" >nul
cl /nologo /O1 /GS- /arch:IA32 /LD /Fo"G:\2000Reborn\tools\w2knt.obj" /Fe"G:\2000Reborn\QQ_Bin_CRT_Fix\w2knt.dll" "G:\2000Reborn\tools\w2knt.c" /link /DEF:"G:\2000Reborn\tools\w2knt.def" /NODEFAULTLIB /ENTRY:DllMainCRTStartup /SUBSYSTEM:WINDOWS /DYNAMICBASE:NO /NXCOMPAT:NO kernel32.lib
if errorlevel 1 exit /b 1
py "G:\2000Reborn\tools\patch_pe50.py" "G:\2000Reborn\QQ_Bin_CRT_Fix\w2knt.dll"
