Win32ArmRunner TestWindow - IA32-only build
===========================================

This is the same minimal 32-bit x86 Win32 GUI smoke test, but the build script
adds /arch:IA32. Microsoft documents /arch:IA32 as disabling enhanced
instruction-set code generation and selecting x87 for floating-point work.
It is intended to avoid compiler-generated SSE/SSE2 instructions such as
XORPS (0F 57) while testing the baseline virtual window path.

Build:
1. Open the Visual Studio 2017 x86 Native Tools Command Prompt.
2. Run BUILD-TEST-X86.cmd.
3. Copy test_x86.exe to the Surface RT.
4. In Win32ArmRunner select and run test_x86.exe.

The executable is x86 PE32, not ARM32. This sample is a smoke test, not a
full-compatibility test. The emulator itself has not been modified by this
patch. For general x86 applications and games, the interpreter still needs
an implemented SSE/SSE2 subset (and, later, x87/MMX/DirectDraw as needed).
