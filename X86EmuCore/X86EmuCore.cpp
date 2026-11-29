#include "X86EmuCore.h"
#include "PeImage.h"
#include "X86Memory.h"
#include "X86Machine.h"
#include "HleDispatcher.h"
#include "VirtualGdi.h"
#include <fstream>
#include <thread>
#include <atomic>
#include <ppltasks.h>
#include <cctype>

using namespace X86EmuCore;
using namespace Platform;
using namespace Windows::Foundation;
using namespace concurrency;

// ---------- PepHelper ----------
ImportReport^ PepHelper::Inspect(const Array<byte>^ bytes)
{
    auto info = ParsePe(bytes->Data, bytes->Length);
    auto r = ref new ImportReport();
    r->Title = ref new String(std::wstring(info.Title.begin(), info.Title.end()).c_str());
    r->IsPe32X86 = info.IsValid && info.IsPe32 && info.IsX86;
    r->ImportCount = (int)info.Imports.size();
    return r;
}

// ---------- Session Impl ----------
class X86EmuSession::Impl
{
public:
    X86EmuSession^ Owner = nullptr;
    PeInfo Pe;
    std::unique_ptr<X86Memory> Memory;
    std::unique_ptr<X86Machine> Machine;
    std::unique_ptr<VirtualGdi> Gdi;
    std::unique_ptr<HleContext> HleCtx;

    std::atomic<bool> Running{ false };
    uint32_t InstructionsPerTick = 500000;
    uint32_t ExitCode = 0;

    static constexpr int kScreenW = 640;
    static constexpr int kScreenH = 480;
    static constexpr uint32_t kImageBase = 0x00400000;
    static constexpr uint32_t kHeapBase  = 0x01000000;
    static constexpr uint32_t kStackBase = 0x60000000;
    static constexpr uint32_t kStackSize = 0x00100000;
    static constexpr uint32_t kThunkBase = 0x70000000;
};

// ---------- Constructor / destructor ----------
X86EmuSession::X86EmuSession(String^ pePath, uint32 memLimitMb, uint32 instrPerTick)
{
    impl_ = new Impl();
    impl_->Owner = this;
    impl_->InstructionsPerTick = instrPerTick;

    // 1. Читаємо файл
    std::ifstream f(pePath->Data(), std::ios::binary);
    std::vector<uint8_t> raw((std::istreambuf_iterator<char>(f)), {});
    if (raw.empty()) throw ref new InvalidArgumentException("Empty file");

    impl_->Pe = ParsePe(raw.data(), raw.size());
    if (!impl_->Pe.IsValid || !impl_->Pe.IsPe32 || !impl_->Pe.IsX86)
        throw ref new InvalidArgumentException("Not a PE32 x86");

    // 2. Пам'ять + regions
    impl_->Memory.reset(new X86Memory());
    uint32_t heapBytes = memLimitMb * 1024u * 1024u;
    impl_->Memory->ConfigureHeap(Impl::kHeapBase, heapBytes);
    impl_->Memory->LoadImage(Impl::kImageBase, impl_->Pe.Image);
    impl_->Memory->MapRegion(Impl::kHeapBase,  memLimitMb * 1024 * 1024, true, true);
    impl_->Memory->MapRegion(Impl::kStackBase - Impl::kStackSize, Impl::kStackSize, true, true);
    impl_->Memory->MapRegion(Impl::kThunkBase, 0x1000, true, false);

    // 3. Import resolver: призначаємо thunk-и й записуємо їх у IAT
    std::vector<X86Thunk> thunks;
    for (size_t i = 0; i < impl_->Pe.Imports.size(); ++i)
    {
        const auto& imp = impl_->Pe.Imports[i];
        X86Thunk t;
        t.DllName = imp.DllName;
        t.FuncName = imp.FuncName;
        t.Api = HleApiId::Unknown;
        t.ArgBytes = 0;
        t.IsStdcall = true;

        // Маппінг: dll+func → HleApiId + argBytes
        auto up = [](std::string s) { for (auto& c : s) c = (char)toupper((unsigned char)c); return s; };
        std::string dll = up(imp.DllName), fn = up(imp.FuncName);

        auto assign = [&](HleApiId id, uint32_t argc) { t.Api = id; t.ArgBytes = argc * 4; };
        if      (fn == "MESSAGEBOXA")             assign(HleApiId::MessageBoxA, 4);
        else if (fn == "CREATEWINDOWEXA")         assign(HleApiId::CreateWindowExA, 12);
        else if (fn == "GETMESSAGEA")             assign(HleApiId::GetMessageA, 4);
        else if (fn == "PEEKMESSAGEA")            assign(HleApiId::PeekMessageA, 5);
        else if (fn == "TRANSLATEMESSAGE")        assign(HleApiId::TranslateMessage, 1);
        else if (fn == "DISPATCHMESSAGEA")        assign(HleApiId::DispatchMessageA, 1);
        else if (fn == "DEFWINDOWPROCA")          assign(HleApiId::DefWindowProcA, 4);
        else if (fn == "REGISTERCLASSA")          assign(HleApiId::RegisterClassA, 1);
        else if (fn == "SHOWWINDOW")              assign(HleApiId::ShowWindow, 2);
        else if (fn == "UPDATEWINDOW")            assign(HleApiId::UpdateWindow, 1);
        else if (fn == "DESTROYWINDOW")           assign(HleApiId::DestroyWindow, 1);
        else if (fn == "GETDC")                   assign(HleApiId::GetDC, 1);
        else if (fn == "RELEASEDC")               assign(HleApiId::ReleaseDC, 2);
        else if (fn == "BEGINPAINT")              assign(HleApiId::BeginPaint, 2);
        else if (fn == "ENDPAINT")                assign(HleApiId::EndPaint, 2);
        else if (fn == "TEXTOUTA")                assign(HleApiId::TextOutA, 5);
        else if (fn == "BITBLT")                  assign(HleApiId::BitBlt, 9);
        else if (fn == "EXITPROCESS")             assign(HleApiId::ExitProcess, 1);
        else if (fn == "VIRTUALALLOC")            assign(HleApiId::VirtualAlloc, 4);
        else if (fn == "VIRTUALFREE")             assign(HleApiId::VirtualFree, 3);
        else if (fn == "GETTICKCOUNT")            assign(HleApiId::GetTickCount, 0);
        else if (fn == "SLEEP")                   assign(HleApiId::Sleep, 1);
        else if (fn == "POSTQUITMESSAGE")         assign(HleApiId::PostQuitMessage, 1);

        thunks.push_back(t);

        // Пишемо thunk-адресу в IAT
        uint32_t thunkAddr = Impl::kThunkBase + (uint32_t)i * 4;
        impl_->Memory->Write32(Impl::kImageBase + imp.IatRva - impl_->Pe.ImageBase, thunkAddr);
    }

    // 4. GDI
    impl_->Gdi.reset(new VirtualGdi(Impl::kScreenW, Impl::kScreenH));
    impl_->Gdi->Clear(0xFF000000);

    // 5. HLE context
    impl_->HleCtx.reset(new HleContext());
    impl_->HleCtx->gdi = impl_->Gdi.get();
    Impl* implPtr = impl_;
    impl_->HleCtx->showMessageBox = [implPtr](const std::string& cap, const std::string& txt) {
        auto args = ref new MessageBoxEventArgs();
        args->Caption = ref new String(std::wstring(cap.begin(), cap.end()).c_str());
        args->Text    = ref new String(std::wstring(txt.begin(), txt.end()).c_str());
        implPtr->Owner->MessageBoxRequested(implPtr->Owner, args);
    };
    impl_->HleCtx->onExit = [implPtr](uint32_t code) {
        implPtr->ExitCode = code;
        implPtr->Running = false;
    };

    // 6. Початкові регістри
    X86Registers regs;
    regs.EIP = Impl::kImageBase + impl_->Pe.EntryPointRva;
    regs.ESP = Impl::kStackBase - 0x100;
    regs.EBP = regs.ESP;
    // Аргументи: закінчуємо стек 0-м argc/argv (для WinMain це не потрібно)

    // 7. Machine
    impl_->Machine.reset(new X86Machine(
        impl_->Memory.get(), regs, std::move(thunks), *impl_->HleCtx));
}

X86EmuSession::~X86EmuSession() { delete impl_; }

int X86EmuSession::ScreenWidth::get()  { return Impl::kScreenW; }
int X86EmuSession::ScreenHeight::get() { return Impl::kScreenH; }
bool X86EmuSession::IsRunning::get()   { return impl_->Running.load(); }

IAsyncAction^ X86EmuSession::StartAsync()
{
    return create_async([this]() {
        impl_->Running = true;
        Impl* impl = impl_;

        while (impl->Running)
        {
            for (uint32_t i = 0; i < impl->InstructionsPerTick && impl->Running; ++i)
            {
                if (!impl->Machine->Step())
                {
                    impl->Running = false;
                    auto err = impl->Machine->LastError();
                    if (!err.empty())
                    {
                        auto e = ref new ErrorEventArgs();
                        e->Message = ref new String(std::wstring(err.begin(), err.end()).c_str());
                        impl->Owner->ErrorRaised(impl->Owner, e);
                    }
                    break;
                }
            }

            // Publish frame
            if (impl->Gdi)
            {
                const auto& px = impl->Gdi->Pixels();
                auto arr = ref new Array<byte>((unsigned int)px.size());
                memcpy(arr->Data, px.data(), px.size());
                auto fe = ref new FrameEventArgs();
                fe->PixelData = arr;
                fe->Width = impl->Gdi->Width();
                fe->Height = impl->Gdi->Height();
                impl->Owner->FrameReady(impl->Owner, fe);
            }

            std::this_thread::sleep_for(std::chrono::milliseconds(16));
        }

        auto se = ref new SessionEndedEventArgs();
        se->ExitCode = impl->ExitCode;
        impl->Owner->SessionEnded(impl->Owner, se);
    });
}

void X86EmuSession::Stop() { impl_->Running = false; }

void X86EmuSession::KeyDown(uint32 key, bool isDown)
{
    // Спрощено: події клавіатури поки лише логуються.
    // Для повноцінної підтримки треба реалізувати WM_KEYDOWN/WM_KEYUP
    // через чергу повідомлень емулятора.
}

void X86EmuSession::MouseEvent(int x, int y, uint32 button, uint32 eventType)
{
    // Аналогічно — має йти в чергу повідомлень x86 програми.
}
