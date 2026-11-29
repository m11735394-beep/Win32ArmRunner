#pragma once
#include <collection.h>

namespace X86EmuCore
{
    public ref class ImportReport sealed
    {
    public:
        property Platform::String^ Title;
        property bool IsPe32X86;
        property int ImportCount;
    };

    public ref class PepHelper sealed
    {
    public:
        static ImportReport^ Inspect(const Platform::Array<byte>^ bytes);
    };

    public ref class FrameEventArgs sealed
    {
    public:
        property Platform::Array<byte>^ PixelData;
        property int Width;
        property int Height;
    };

    public ref class MessageBoxEventArgs sealed
    {
    public:
        property Platform::String^ Caption;
        property Platform::String^ Text;
    };

    public ref class SessionEndedEventArgs sealed
    {
    public:
        property uint32 ExitCode;
    };

    public ref class ErrorEventArgs sealed
    {
    public:
        property Platform::String^ Message;
    };

    public ref class X86EmuSession sealed
    {
    public:
        X86EmuSession(Platform::String^ pePath, uint32 memoryLimitMb, uint32 instructionsPerTick);
private: ~X86EmuSession(); public:

        property int ScreenWidth  { int get(); }
        property int ScreenHeight { int get(); }
        property bool IsRunning   { bool get(); }

        event Windows::Foundation::EventHandler<FrameEventArgs^>^ FrameReady;
        event Windows::Foundation::EventHandler<MessageBoxEventArgs^>^ MessageBoxRequested;
        event Windows::Foundation::EventHandler<SessionEndedEventArgs^>^ SessionEnded;
        event Windows::Foundation::EventHandler<ErrorEventArgs^>^ ErrorRaised;

        Windows::Foundation::IAsyncAction^ StartAsync();
        void Stop();

        void KeyDown(uint32 key, bool isDown);
        void MouseEvent(int x, int y, uint32 button, uint32 eventType);

    private:
        class Impl;
        Impl* impl_;
    };
}
