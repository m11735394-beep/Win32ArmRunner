using System.Globalization;
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Win32ArmRunner.Core
{
    public sealed class FrameEventArgs : EventArgs
    {
        public byte[] PixelData { get; private set; }
        public int Width { get; private set; }
        public int Height { get; private set; }

        public FrameEventArgs(byte[] pixels, int width, int height)
        {
            PixelData = pixels;
            Width = width;
            Height = height;
        }
    }

    public sealed class MessageBoxEventArgs : EventArgs
    {
        public string Caption { get; private set; }
        public string Text { get; private set; }

        public MessageBoxEventArgs(string caption, string text)
        {
            Caption = caption ?? string.Empty;
            Text = text ?? string.Empty;
        }
    }

    public sealed class SessionEndedEventArgs : EventArgs
    {
        public uint ExitCode { get; private set; }
        public string StopReason { get; private set; }

        public SessionEndedEventArgs(uint exitCode, string stopReason)
        {
            ExitCode = exitCode;
            StopReason = stopReason ?? string.Empty;
        }
    }

    public sealed class ErrorEventArgs : EventArgs
    {
        public string Message { get; private set; }
        public ErrorEventArgs(string message) { Message = message ?? string.Empty; }
    }

    /// <summary>
    /// Pure managed x86 interpreter session. It does not create a Win32 process,
    /// load guest DLLs, generate executable memory, or call PAGE_EXECUTE_READWRITE.
    /// Diagnostic output is buffered and never dispatched to the UI per instruction.
    /// </summary>
    public sealed class X86EmuSession
    {
        private const uint StackBase = 0x60000000u;
        private const uint StackSize = 0x00100000u;
        private const uint ThunkBase = 0x70000000u;
        private const uint ThunkRegionSize = 0x00010000u;
        private const int ScreenW = 640;
        private const int ScreenH = 480;
        private const long MaxExeBytes = 128L * 1024L * 1024L;
        private const int MaxLogLines = 1500;

        private readonly X86Memory _memory;
        private readonly VirtualGdi _gdi;
        private readonly X86Machine _machine;
        private readonly uint _instructionsPerSecond;
        private readonly object _stateLock = new object();
        private readonly object _logLock = new object();
        private readonly Queue<string> _logLines = new Queue<string>();
        private volatile bool _running;
        private Task _runTask;
        private uint _exitCode;
        private string _stopReason = "Session has not started.";
        private int _diagnosticVersion;

        public event EventHandler<FrameEventArgs> FrameReady;
        public event EventHandler<MessageBoxEventArgs> MessageBoxRequested;
        public event EventHandler<SessionEndedEventArgs> SessionEnded;
        public event EventHandler<ErrorEventArgs> ErrorRaised;

        public int ScreenWidth { get { return ScreenW; } }
        public int ScreenHeight { get { return ScreenH; } }
        public bool IsRunning { get { return _running; } }
        public int DiagnosticVersion { get { return Interlocked.CompareExchange(ref _diagnosticVersion, 0, 0); } }
        public int TraceVersion { get { return _machine.TraceVersion; } }

        public X86EmuSession(string pePath, uint memoryLimitMb, uint instructionsPerSecond,
            CompatibilityProfile compatibilityProfile, bool safeUnknownApiMode)
        {
            if (string.IsNullOrEmpty(pePath)) throw new ArgumentException("EXE path was not specified.", "pePath");
            if (memoryLimitMb < 16 || memoryLimitMb > 256)
                throw new ArgumentOutOfRangeException("memoryLimitMb", "Memory limit must be between 16 and 256 MB.");
            if (instructionsPerSecond < 1000) instructionsPerSecond = 1000;

            var fileInfo = new FileInfo(pePath);
            if (!fileInfo.Exists) throw new FileNotFoundException("EXE was not found in local storage.", pePath);
            if (fileInfo.Length <= 0 || fileInfo.Length > MaxExeBytes)
                throw new InvalidDataException("EXE size must be between 1 byte and 128 MB.");

            byte[] fileBytes = File.ReadAllBytes(pePath);
            PeImage pe = PeImage.Load(fileBytes);
            _instructionsPerSecond = instructionsPerSecond;

            _memory = new X86Memory();
            ulong imageStart = pe.ImageBase;
            ulong imageEnd = imageStart + pe.SizeOfImage;
            ulong heapBase64 = (imageEnd + 0xFFFFUL) & ~0xFFFFUL;
            ulong heapBytes64 = (ulong)memoryLimitMb * 1024UL * 1024UL;
            ulong heapEnd64 = heapBase64 + heapBytes64;
            ulong stackStart = (ulong)StackBase - StackSize;

            if (imageStart == 0 || imageEnd > stackStart || heapBase64 > uint.MaxValue || heapEnd64 > stackStart)
                throw new InvalidDataException("PE image and heap do not fit in the x86 virtual address space.");
            if (pe.EntryPointRva >= pe.SizeOfImage)
                throw new InvalidDataException("EntryPointRva is outside the PE image.");

            if (!_memory.LoadImage(pe.ImageBase, pe.ImageBytes))
                throw new InvalidOperationException("Failed to map PE image into virtual memory.");

            uint heapBase = (uint)heapBase64;
            uint heapBytes = (uint)heapBytes64;
            if (!_memory.MapRegion(heapBase, heapBytes, true, true) ||
                !_memory.MapRegion(StackBase - StackSize, StackSize, true, true) ||
                !_memory.MapRegion(ThunkBase, ThunkRegionSize, true, false))
                throw new InvalidOperationException("Failed to create virtual memory regions.");
            _memory.ConfigureHeap(heapBase, heapBytes);

            if (!_memory.InitializeGuestTebPeb(StackBase, StackBase - StackSize, pe.ImageBase))
                throw new InvalidOperationException("Failed to initialize guest TEB/PEB structures.");

            var thunks = new List<X86Thunk>();
            if (pe.Imports.Count > (int)(ThunkRegionSize / 4u))
                throw new InvalidDataException("Too many imported functions for the HLE thunk table.");

            for (int i = 0; i < pe.Imports.Count; i++)
            {
                PeImport import = pe.Imports[i];
                int argumentCount;
                HleApiId api = HleDispatcher.Resolve(import.DllName, import.FuncName, out argumentCount);
                LogMessage("[IMPORT] " + (import.DllName ?? string.Empty) + "!" + (import.FuncName ?? string.Empty) +
                " -> " + api.ToString() + " argc=" + argumentCount.ToString(CultureInfo.InvariantCulture));
                CompatibilityApiRule fallbackRule = null;
                bool hasFallback = api == HleApiId.Unknown && safeUnknownApiMode &&
                    compatibilityProfile != null &&
                    compatibilityProfile.TryGet(import.DllName, import.FuncName, out fallbackRule) &&
                    fallbackRule != null && fallbackRule.Safe;
                if (hasFallback) argumentCount = fallbackRule.ArgumentCount;
                thunks.Add(new X86Thunk
                {
                    Api = api,
                    DllName = import.DllName,
                    FuncName = import.FuncName,
                    ArgumentBytes = (uint)(argumentCount * 4),
                    IsStdcall = hasFallback ? fallbackRule.IsStdcall : true,
                    HasCompatibilityFallback = hasFallback,
                    CompatibilityReturnValue = hasFallback ? fallbackRule.ReturnValue : 0u
                });

                ulong iatAddress64 = imageStart + import.IatRva;
                if (iatAddress64 > uint.MaxValue || iatAddress64 + 4 > imageEnd)
                    throw new InvalidDataException("IAT entry is outside the PE image.");
                uint thunkAddress = ThunkBase + (uint)i * 4u;
                if (!_memory.Write32((uint)iatAddress64, thunkAddress))
                    throw new InvalidOperationException("Failed to write HLE thunk into the IAT.");
            }

            _gdi = new VirtualGdi(ScreenW, ScreenH);
            _gdi.Clear(0xFF000000u);

            var registers = new X86Registers
            {
                EIP = checked(pe.ImageBase + pe.EntryPointRva),
                ESP = StackBase - 0x100u,
                EBP = StackBase - 0x100u,
                EFLAGS = 0x2u
            };

            _machine = new X86Machine(_memory, registers, thunks, _gdi,
                delegate(string caption, string text)
                {
                    var handler = MessageBoxRequested;
                    if (handler != null) handler(this, new MessageBoxEventArgs(caption, text));
                },
                delegate(uint code)
                {
                    _exitCode = code;
                    _stopReason = "ExitProcess(" + code + ")";
                    _running = false;
                },
                LogMessage,
                compatibilityProfile,
                safeUnknownApiMode);
            _machine.MainImageBase = pe.ImageBase;
            _machine.GuestModuleName = "C:\\Program Files\\Win32ArmRunner\\" + Path.GetFileName(pePath);

            LogMessage("[SESSION] PE32 x86 loaded; ImageBase=0x" + pe.ImageBase.ToString("X8") +
                "; EntryPoint=0x" + (pe.ImageBase + pe.EntryPointRva).ToString("X8") +
                "; Imports=" + pe.Imports.Count);
            LogMessage("[PROFILE] Guest TEB=0x" + X86Memory.GuestTebAddress.ToString("X8") +
                "; PEB=0x" + X86Memory.GuestPebAddress.ToString("X8") +
                "; FS segment base initialized");
            LogMessage("[CONFIG] Memory=" + memoryLimitMb + " MB; instruction rate=" + instructionsPerSecond + "/s");
            LogMessage("[CONFIG] Safe unknown API mode=" + (safeUnknownApiMode ? "ON" : "OFF") +
                "; profile rules=" + (compatibilityProfile == null ? 0 : compatibilityProfile.Count));

            // Release the temporary file and mapped-image buffers before guest execution.
            pe.ReleaseImageBuffer();
            fileBytes = null;
        }

        public Task StartAsync()
        {
            lock (_stateLock)
            {
                if (_runTask != null) return _runTask;
                _running = true;
                _stopReason = "Program stopped.";
                LogMessage("[SESSION] Execution started");
                _runTask = Task.Run((Action)RunLoop);
                return _runTask;
            }
        }

        public void Stop()
        {
            if (_running) _stopReason = "Session stopped by user or window close.";
            _running = false;
            _machine.Stop();
        }

        public void ClearDiagnosticLog()
        {
            lock (_logLock) _logLines.Clear();
            LogMessage("[LOG] Log cleared.");
        }

        public string GetDiagnosticText(bool includeCpuTrace)
        {
            List<string> lines;
            lock (_logLock) lines = new List<string>(_logLines);

            var builder = new StringBuilder(lines.Count * 72 + 2200);
            for (int i = 0; i < lines.Count; i++) builder.AppendLine(lines[i]);

            if (includeCpuTrace || !_running)
            {
                builder.AppendLine("--- CPU TRACE: last 50 instructions ---");
                string trace = _machine.GetTraceText();
                if (trace.Length == 0) builder.AppendLine("(no instructions executed yet)");
                else builder.Append(trace);
            }
            return builder.ToString();
        }

        private void LogMessage(string message)
        {
            if (string.IsNullOrEmpty(message)) return;
            lock (_logLock)
            {
                _logLines.Enqueue(message);
                while (_logLines.Count > MaxLogLines) _logLines.Dequeue();
            }
            Interlocked.Increment(ref _diagnosticVersion);
        }

        public void KeyDown(uint virtualKey, bool isDown)
        {
            _machine.HandleKeyEvent(virtualKey, isDown);
        }

        public void MouseEvent(int x, int y, uint button, uint eventType)
        {
            _machine.HandleMouseEvent(x, y, button, eventType);
            RaiseFrame();
        }

        private void RunLoop()
        {
            ulong executedInstructions = 0;
            try
            {
                // Slider is expressed in KIPS. Convert instructions/second to a 60-Hz batch.
                uint instructionsPerTick = Math.Max(1u, _instructionsPerSecond / 60u);
                int lastFrameTick = Environment.TickCount;

                while (_running)
                {
                    for (uint i = 0; i < instructionsPerTick && _running; i++)
                    {
                        if (!_machine.Step())
                        {
                            _running = false;
                            if (!string.IsNullOrEmpty(_machine.LastError))
                            {
                                _stopReason = _machine.LastError;
                                LogMessage("[STOP] " + _machine.LastError);
                                RaiseError(_machine.LastError);
                            }
                            break;
                        }
                        executedInstructions++;
                    }

                    _machine.Windows.PumpTimers(_machine);

                    int now = Environment.TickCount;
                    if (unchecked(now - lastFrameTick) >= 66)
                    {
                        lastFrameTick = now;
                        RaiseFrame();
                    }

                    if (_running) System.Threading.Tasks.Task.Delay(16).Wait();
                }
            }
            catch (Exception ex)
            {
                _running = false;
                _stopReason = ex.GetType().Name + ": " + ex.Message;
                LogMessage("[EXCEPTION] " + _stopReason);
                RaiseError(_stopReason);
            }
            finally
            {
                if (string.IsNullOrEmpty(_stopReason)) _stopReason = "Session completed.";
                LogMessage("[SESSION] Instructions executed=" + executedInstructions);
                LogMessage("[STOP] " + _stopReason + "; ExitCode=" + _exitCode);
                var ended = SessionEnded;
                if (ended != null) ended(this, new SessionEndedEventArgs(_exitCode, _stopReason));
            }
        }

        private int _skippedFrames;

        private void RaiseFrame()
        {
            var handler = FrameReady;
            if (handler == null) return;
            // RenderLocked() clears the surface and queues WM_PAINT; don't publish the half-drawn
            // (empty) surface until the guest has repainted. Give up after ~5 frames so a guest
            // that never pumps messages still shows something.
            if (_machine.Windows.HasPendingPaint() && _skippedFrames < 5) { _skippedFrames++; return; }
            _skippedFrames = 0;
            byte[] snapshot = _gdi.CopyPixels();
            handler(this, new FrameEventArgs(snapshot, ScreenW, ScreenH));
        }

        private void RaiseError(string message)
        {
            var handler = ErrorRaised;
            if (handler != null) handler(this, new ErrorEventArgs(message));
        }
    }
}
