@echo off
cd /d "%~dp0"

echo Building Win32ArmRunner test...

cl.exe /nologo /c /O1 /GS- /Zl /arch:IA32 /FoTestWindow.obj TestWindow.c

if errorlevel 1 exit /b 1

link.exe /nologo /SUBSYSTEM:WINDOWS /NODEFAULTLIB /MACHINE:X86 /ENTRY:_WinMainCRTStartup@0 /OUT:test_x86.exe TestWindow.obj kernel32.lib user32.lib gdi32.lib

if errorlevel 1 exit /b 1

if not exist test_x86.exe exit /b 1

echo SUCCESS: test_x86.exe created!
dir test_x86.exe

exit /b 0