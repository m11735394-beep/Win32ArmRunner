#include "HleDispatcher.h"
#include "X86Machine.h"
#include "VirtualGdi.h"
#include <chrono>
#include <thread>

uint32_t HleDispatcher::Invoke(HleApiId id, HleContext& ctx, uint32_t* args)
{
    switch (id)
    {
    case HleApiId::MessageBoxA:
    {
        std::string text = ctx.machine->Memory().ReadCString(args[1]);
        std::string caption = ctx.machine->Memory().ReadCString(args[2]);
        if (ctx.showMessageBox) ctx.showMessageBox(caption, text);
        return 1; // IDOK
    }
    case HleApiId::CreateWindowExA:
    {
        // Мінімальна заглушка: повертаємо фіктивний HWND
        return 0x1001 + (ctx.machine->NextWindowHandle());
    }
    case HleApiId::RegisterClassA:
    case HleApiId::ShowWindow:
    case HleApiId::UpdateWindow:
    case HleApiId::TranslateMessage:
    case HleApiId::DispatchMessageA:
    case HleApiId::DestroyWindow:
        return 1;
    case HleApiId::GetDC:
    case HleApiId::BeginPaint:
        return 0x2001; // фіктивний HDC
    case HleApiId::ReleaseDC:
    case HleApiId::EndPaint:
        return 1;
    case HleApiId::GetMessageA:
    case HleApiId::PeekMessageA:
        return 0; // WM_QUIT — завершує цикл повідомлень
    case HleApiId::DefWindowProcA:
        return 0;
    case HleApiId::TextOutA:
    {
        int x = (int)args[1];
        int y = (int)args[2];
        std::string text = ctx.machine->Memory().ReadCString(args[3]);
        if (ctx.gdi) ctx.gdi->TextOut(x, y, text, 0xFFFFFFFF);
        return 1;
    }
    case HleApiId::BitBlt:
        return 1;
    case HleApiId::GetTickCount:
        return (uint32_t)std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    case HleApiId::Sleep:
        std::this_thread::sleep_for(std::chrono::milliseconds(args[0] < 100 ? args[0] : 100));
        return 0;
    case HleApiId::ExitProcess:
        if (ctx.onExit) ctx.onExit(args[0]);
        return 0;
    case HleApiId::PostQuitMessage:
        return 0;
    case HleApiId::VirtualAlloc:
        return ctx.machine->Memory().HeapAlloc(args[1]);
    case HleApiId::VirtualFree:
        return 1;
    default:
        return 0;
    }
}
