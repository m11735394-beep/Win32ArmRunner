#pragma once
#include <cstdint>
#include <string>
#include <functional>

class X86Machine;
class VirtualGdi;

enum class HleApiId : uint32_t
{
    Unknown = 0,
    CreateWindowExA,
    MessageBoxA,
    GetMessageA,
    PeekMessageA,
    TranslateMessage,
    DispatchMessageA,
    DefWindowProcA,
    RegisterClassA,
    ShowWindow,
    UpdateWindow,
    BitBlt,
    TextOutA,
    GetDC,
    ReleaseDC,
    BeginPaint,
    EndPaint,
    ExitProcess,
    VirtualAlloc,
    VirtualFree,
    GetTickCount,
    Sleep,
    PostQuitMessage,
    DestroyWindow
};

struct HleContext
{
    X86Machine* machine = nullptr;
    VirtualGdi* gdi = nullptr;
    std::function<void(const std::string& caption, const std::string& text)> showMessageBox;
    std::function<void(uint32_t exitCode)> onExit;
};

class HleDispatcher
{
public:
    static uint32_t Invoke(HleApiId id, HleContext& ctx, uint32_t* args);
};
