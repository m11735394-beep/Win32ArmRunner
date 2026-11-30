using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;

namespace Win32ArmRunner.Core
{
    /// <summary>
    /// Small deterministic USER32 model. Handles, class names, messages and callbacks
    /// are virtual guest objects; no native Win32 HWND or message queue is created.
    /// </summary>
    public sealed class VirtualWindowManager
    {
        public const uint WS_VISIBLE = 0x10000000u;
        public const uint WM_NULL = 0x0000;
        public const uint WM_CREATE = 0x0001;
        public const uint WM_DESTROY = 0x0002;
        public const uint WM_SIZE = 0x0005;
        public const uint WM_SETFOCUS = 0x0007;
        public const uint WM_KILLFOCUS = 0x0008;
        public const uint WM_PAINT = 0x000F;
        public const uint WM_CLOSE = 0x0010;
        public const uint WM_QUIT = 0x0012;
        public const uint WM_COMMAND = 0x0111;
        public const uint WM_TIMER = 0x0113;
        public const uint WM_KEYDOWN = 0x0100;
        public const uint WM_KEYUP = 0x0101;
        public const uint WM_CHAR = 0x0102;
        public const uint WM_MOUSEMOVE = 0x0200;
        public const uint WM_LBUTTONDOWN = 0x0201;
        public const uint WM_LBUTTONUP = 0x0202;
        public const uint BN_CLICKED = 0;
        public const int CW_USEDEFAULT = unchecked((int)0x80000000);

        private sealed class WindowClass
        {
            public string Name;
            public uint Procedure;
            public uint Background;
        }

        private sealed class VirtualWindow
        {
            public uint Handle;
            public string ClassName;
            public string Text;
            public uint Style;
            public int X, Y, Width, Height;
            public uint Parent;
            public uint ControlId;
            public uint Procedure;
            public uint ExStyle;
            public uint UserData;
            public bool Visible;
            public bool Enabled;
            public bool IsDestroyed;
        }

        private sealed class VirtualMessage
        {
            public uint Hwnd, Message, WParam, LParam;
            public uint Time;
            public int X, Y;
        }

        private sealed class VirtualTimer
        {
            public uint Id, Hwnd, Interval, Procedure;
            public int DueTick;
        }

        private readonly object _sync = new object();
        private readonly Dictionary<string, WindowClass> _classes = new Dictionary<string, WindowClass>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<uint, VirtualWindow> _windows = new Dictionary<uint, VirtualWindow>();
        private readonly Queue<VirtualMessage> _messages = new Queue<VirtualMessage>();
        private readonly Dictionary<uint, VirtualTimer> _timers = new Dictionary<uint, VirtualTimer>();
        private readonly VirtualGdi _gdi;
        private uint _focus;
        private uint _pressed;
        private uint _paintHwnd;
        private uint _nextTimer = 1;

        public VirtualWindowManager(VirtualGdi gdi)
        {
            _gdi = gdi;
            _classes["BUTTON"] = new WindowClass { Name = "BUTTON", Procedure = 0, Background = 0xFFE0E0E0u };
            _classes["STATIC"] = new WindowClass { Name = "STATIC", Procedure = 0, Background = 0xFFF0F0F0u };
            _classes["EDIT"] = new WindowClass { Name = "EDIT", Procedure = 0, Background = 0xFFFFFFFFu };
        }

        public ushort RegisterClass(X86Machine machine, uint address, bool unicode)
        {
            if (address == 0) { machine.SetGuestLastError(87); return 0; }
            uint procedure, background, classNamePointer;
            if (!machine.Memory.Read32(address + 4u, out procedure) ||
                !machine.Memory.Read32(address + 28u, out background) ||
                !machine.Memory.Read32(address + 36u, out classNamePointer))
            { machine.SetGuestLastError(87); return 0; }
            string className = ReadString(machine, classNamePointer, unicode, 256);
            if (string.IsNullOrEmpty(className)) { machine.SetGuestLastError(87); return 0; }
            lock (_sync)
            {
                if (_classes.ContainsKey(className)) { machine.SetGuestLastError(1410); return 0; }
                _classes[className] = new WindowClass { Name = className, Procedure = procedure, Background = NormalizeColor(background) };
            }
            machine.SetGuestLastError(0);
            machine.LogDiagnostic("[USER32] RegisterClass " + className + " WndProc=0x" + procedure.ToString("X8", CultureInfo.InvariantCulture));
            return 1;
        }

        public ushort RegisterClassEx(X86Machine machine, uint address, bool unicode)
        {
            if (address == 0) { machine.SetGuestLastError(87); return 0; }
            uint cbSize, procedure, background, classNamePointer;
            if (!machine.Memory.Read32(address, out cbSize) || cbSize < 48u ||
                !machine.Memory.Read32(address + 8u, out procedure) ||
                !machine.Memory.Read32(address + 32u, out background) ||
                !machine.Memory.Read32(address + 40u, out classNamePointer))
            { machine.SetGuestLastError(87); return 0; }
            string className = ReadString(machine, classNamePointer, unicode, 256);
            if (string.IsNullOrEmpty(className)) { machine.SetGuestLastError(87); return 0; }
            lock (_sync)
            {
                if (_classes.ContainsKey(className)) { machine.SetGuestLastError(1410); return 0; }
                _classes[className] = new WindowClass { Name = className, Procedure = procedure, Background = NormalizeColor(background) };
            }
            machine.SetGuestLastError(0);
            machine.LogDiagnostic("[USER32] RegisterClassEx " + className + " WndProc=0x" + procedure.ToString("X8", CultureInfo.InvariantCulture));
            return 1;
        }

        public uint CreateWindow(X86Machine machine, uint[] args, bool unicode)
        {
            string className = ReadString(machine, Arg(args, 1), unicode, 256);
            string title = ReadString(machine, Arg(args, 2), unicode, 1024);
            uint style = Arg(args, 3);
            int x = unchecked((int)Arg(args, 4));
            int y = unchecked((int)Arg(args, 5));
            int width = unchecked((int)Arg(args, 6));
            int height = unchecked((int)Arg(args, 7));
            uint parent = Arg(args, 8);
            uint controlId = Arg(args, 9);
            if (string.IsNullOrEmpty(className)) { machine.SetGuestLastError(87); return 0; }

            WindowClass registered;
            lock (_sync)
            {
                if (!_classes.TryGetValue(className, out registered))
                {
                    string upper = className.ToUpperInvariant();
                    if (upper == "BUTTON" || upper == "STATIC" || upper == "EDIT")
                        registered = _classes[upper];
                    else
                    {
                        machine.SetGuestLastError(1411);
                        machine.LogDiagnostic("[USER32] CreateWindowEx: class not registered: " + className);
                        return 0;
                    }
                }

                if (x == CW_USEDEFAULT || x == 0) x = parent == 0 ? 36 : 8;
                if (y == CW_USEDEFAULT || y == 0) y = parent == 0 ? 42 : 8;
                if (width <= 0 || width == CW_USEDEFAULT) width = parent == 0 ? Math.Min(520, _gdi.Width - 72) : 100;
                if (height <= 0 || height == CW_USEDEFAULT) height = parent == 0 ? Math.Min(340, _gdi.Height - 84) : 28;
                if (parent != 0)
                {
                    VirtualWindow parentWindow;
                    if (_windows.TryGetValue(parent, out parentWindow)) { x += parentWindow.X; y += parentWindow.Y + 28; }
                    else { machine.SetGuestLastError(1400); return 0; }
                }

                uint handle = machine.NextWindowHandle();
                var window = new VirtualWindow
                {
                    Handle = handle, ClassName = registered.Name, Text = title ?? string.Empty,
                    Style = style, X = x, Y = y, Width = Math.Max(1, Math.Min(width, _gdi.Width)),
                    Height = Math.Max(1, Math.Min(height, _gdi.Height)), Parent = parent,
                    ControlId = controlId, Procedure = registered.Procedure,
                    Visible = (style & WS_VISIBLE) != 0, Enabled = true
                };
                _windows[handle] = window;
                if (parent == 0 && _focus == 0) _focus = handle;
                EnqueueLocked(new VirtualMessage { Hwnd = handle, Message = WM_CREATE });
                RenderLocked();
                machine.SetGuestLastError(0);
                machine.LogDiagnostic("[USER32] CreateWindowEx " + className + " hwnd=0x" + handle.ToString("X8", CultureInfo.InvariantCulture));
                return handle;
            }
        }

        public uint ShowWindow(uint hwnd, uint command)
        {
            lock (_sync)
            {
                VirtualWindow window;
                if (!_windows.TryGetValue(hwnd, out window) || window.IsDestroyed) return 0;
                bool wasVisible = window.Visible;
                window.Visible = command != 0;
                EnqueueLocked(new VirtualMessage { Hwnd = hwnd, Message = 0x0018, WParam = window.Visible ? 1u : 0u });
                RenderLocked();
                return wasVisible ? 1u : 0u;
            }
        }

        public bool UpdateWindow(uint hwnd)
        {
            lock (_sync)
            {
                VirtualWindow window;
                if (!_windows.TryGetValue(hwnd, out window) || window.IsDestroyed) return false;
                EnqueueLocked(new VirtualMessage { Hwnd = hwnd, Message = WM_PAINT });
                RenderLocked();
                return true;
            }
        }

        public bool DestroyWindow(uint hwnd)
        {
            lock (_sync)
            {
                VirtualWindow window;
                if (!_windows.TryGetValue(hwnd, out window) || window.IsDestroyed) return false;
                window.IsDestroyed = true;
                window.Visible = false;
                EnqueueLocked(new VirtualMessage { Hwnd = hwnd, Message = WM_DESTROY });
                if (_focus == hwnd) _focus = FindTopWindowLocked()?.Handle ?? 0u;
                RenderLocked();
                return true;
            }
        }

        public int GetMessage(X86Machine machine, uint messageAddress, uint hwndFilter, uint minMessage, uint maxMessage, bool peek, bool remove)
        {
            VirtualMessage message = null;
            lock (_sync)
            {
                message = FindMessageLocked(hwndFilter, minMessage, maxMessage, remove);
            }
            if (message == null && !peek)
            {
                // UWP input is delivered asynchronously. Yield briefly and emit WM_NULL
                // instead of terminating a normal Win32 GetMessage loop.
                System.Threading.Tasks.Task.Delay(16).Wait();
                lock (_sync) message = FindMessageLocked(hwndFilter, minMessage, maxMessage, true);
                if (message == null) message = new VirtualMessage { Hwnd = 0, Message = WM_NULL, Time = GetTick() };
            }
            if (message == null) return 0;
            if (!WriteMessage(machine, messageAddress, message))
            {
                machine.SetGuestLastError(87);
                return -1;
            }
            return message.Message == WM_QUIT ? 0 : 1;
        }

        public bool TranslateMessage(X86Machine machine, uint messageAddress)
        {
            uint hwnd, message, wParam, lParam;
            if (!machine.Memory.Read32(messageAddress, out hwnd) ||
                !machine.Memory.Read32(messageAddress + 4u, out message) ||
                !machine.Memory.Read32(messageAddress + 8u, out wParam) ||
                !machine.Memory.Read32(messageAddress + 12u, out lParam)) return false;
            if (message != WM_KEYDOWN) return false;
            uint character = 0;
            if (wParam >= 0x41u && wParam <= 0x5Au) character = wParam;
            else if (wParam >= 0x30u && wParam <= 0x39u) character = wParam;
            else if (wParam == 0x20u) character = 0x20u;
            else if (wParam == 0x0Du) character = 0x0Du;
            else if (wParam == 0x08u) character = 0x08u;
            if (character == 0) return false;
            lock (_sync)
                EnqueueLocked(new VirtualMessage { Hwnd = hwnd, Message = WM_CHAR, WParam = character, LParam = lParam, Time = GetTick() });
            return true;
        }

        public bool PostMessage(uint hwnd, uint message, uint wParam, uint lParam)
        {
            lock (_sync)
            {
                if (message == WM_QUIT)
                {
                    EnqueueLocked(new VirtualMessage { Hwnd = 0, Message = WM_QUIT, WParam = wParam, LParam = lParam, Time = GetTick() });
                    return true;
                }
                if (hwnd != 0 && !IsWindowLocked(hwnd)) return false;
                EnqueueLocked(new VirtualMessage { Hwnd = hwnd, Message = message, WParam = wParam, LParam = lParam, Time = GetTick() });
                return true;
            }
        }

        public uint SendMessage(X86Machine machine, uint hwnd, uint message, uint wParam, uint lParam)
        {
            uint procedure = 0;
            lock (_sync)
            {
                VirtualWindow window;
                if (!_windows.TryGetValue(hwnd, out window) || window.IsDestroyed)
                {
                    machine.SetGuestLastError(1400);
                    return 0;
                }
                procedure = window.Procedure;
            }
            if (procedure != 0 && machine.ScheduleGuestCallback(procedure, new uint[] { hwnd, message, wParam, lParam }, true))
                return 0;
            return DefaultWindowProc(machine, hwnd, message, wParam, lParam);
        }

        public uint GetParent(uint hwnd)
        {
            lock (_sync)
            {
                VirtualWindow window;
                return _windows.TryGetValue(hwnd, out window) && !window.IsDestroyed ? window.Parent : 0;
            }
        }

        public uint SetParent(uint hwnd, uint parent)
        {
            lock (_sync)
            {
                VirtualWindow window;
                if (!_windows.TryGetValue(hwnd, out window) || window.IsDestroyed) return 0;
                if (parent != 0 && !IsWindowLocked(parent)) return 0;
                uint old = window.Parent;
                window.Parent = parent;
                RenderLocked();
                return old;
            }
        }

        public uint GetWindowLong(uint hwnd, int index)
        {
            lock (_sync)
            {
                VirtualWindow window;
                if (!_windows.TryGetValue(hwnd, out window) || window.IsDestroyed) return 0;
                switch (index)
                {
                    case -4: return window.Procedure;      // GWL_WNDPROC
                    case -12: return window.ControlId;     // GWL_ID
                    case -16: return window.Style;         // GWL_STYLE
                    case -20: return window.ExStyle;       // GWL_EXSTYLE
                    case -21: return window.UserData;      // GWL_USERDATA
                    default: return 0;
                }
            }
        }

        public uint SetWindowLong(X86Machine machine, uint hwnd, int index, uint value)
        {
            lock (_sync)
            {
                VirtualWindow window;
                if (!_windows.TryGetValue(hwnd, out window) || window.IsDestroyed)
                { machine.SetGuestLastError(1400); return 0; }
                uint previous = 0;
                switch (index)
                {
                    case -4: previous = window.Procedure; window.Procedure = value; break;
                    case -12: previous = window.ControlId; window.ControlId = value; break;
                    case -16: previous = window.Style; window.Style = value; break;
                    case -20: previous = window.ExStyle; window.ExStyle = value; break;
                    case -21: previous = window.UserData; window.UserData = value; break;
                    default: machine.SetGuestLastError(87); return 0;
                }
                machine.SetGuestLastError(0);
                RenderLocked();
                return previous;
            }
        }

        public uint GetSystemMetric(uint index)
        {
            switch (index)
            {
                case 0: return (uint)_gdi.Width;  // SM_CXSCREEN
                case 1: return (uint)_gdi.Height; // SM_CYSCREEN
                case 4: return 26;                // SM_CYCAPTION
                case 5: return 1;                 // SM_CXBORDER
                case 6: return 1;                 // SM_CYBORDER
                case 15: return 18;               // SM_CYMENU
                case 16: return 1;                // SM_CXFULLSCREEN
                case 17: return 1;                // SM_CYFULLSCREEN
                default: return 0;
            }
        }

        public uint DispatchMessage(X86Machine machine, uint messageAddress)
        {
            uint hwnd, msg, wParam, lParam;
            if (!machine.Memory.Read32(messageAddress, out hwnd) ||
                !machine.Memory.Read32(messageAddress + 4u, out msg) ||
                !machine.Memory.Read32(messageAddress + 8u, out wParam) ||
                !machine.Memory.Read32(messageAddress + 12u, out lParam))
            { machine.SetGuestLastError(87); return 0; }
            uint procedure = 0;
            lock (_sync)
            {
                VirtualWindow window;
                if (_windows.TryGetValue(hwnd, out window) && !window.IsDestroyed)
                {
                    procedure = window.Procedure;
                    if (window.Parent != 0 && procedure == 0)
                    {
                        VirtualWindow parent;
                        if (_windows.TryGetValue(window.Parent, out parent)) procedure = parent.Procedure;
                    }
                }
            }
            if (procedure != 0)
                machine.ScheduleGuestCallback(procedure, new uint[] { hwnd, msg, wParam, lParam });
            return 0;
        }

        public uint DefaultWindowProc(X86Machine machine, uint hwnd, uint message, uint wParam, uint lParam)
        {
            if (message == WM_CLOSE) DestroyWindow(hwnd);
            if (message == WM_DESTROY && GetParent(hwnd) == 0) PostQuitMessage((int)wParam);
            return 0;
        }

        public void PostQuitMessage(int exitCode)
        {
            lock (_sync) EnqueueLocked(new VirtualMessage { Hwnd = 0, Message = WM_QUIT, WParam = unchecked((uint)exitCode) });
        }

        public uint GetDlgItem(uint parent, uint id)
        {
            lock (_sync)
            {
                foreach (VirtualWindow w in _windows.Values)
                    if (!w.IsDestroyed && w.Parent == parent && w.ControlId == id) return w.Handle;
            }
            return 0;
        }

        public bool SetWindowText(X86Machine machine, uint hwnd, string text)
        {
            lock (_sync)
            {
                VirtualWindow w;
                if (!_windows.TryGetValue(hwnd, out w) || w.IsDestroyed) return false;
                w.Text = text ?? string.Empty;
                RenderLocked();
                return true;
            }
        }

        public string GetWindowText(uint hwnd)
        {
            lock (_sync)
            {
                VirtualWindow w;
                return _windows.TryGetValue(hwnd, out w) && !w.IsDestroyed ? w.Text : string.Empty;
            }
        }

        public bool IsWindow(uint hwnd)
        {
            lock (_sync)
            {
                VirtualWindow w;
                return _windows.TryGetValue(hwnd, out w) && !w.IsDestroyed;
            }
        }

        public bool SetWindowEnabled(uint hwnd, bool enabled)
        {
            lock (_sync)
            {
                VirtualWindow w;
                if (!_windows.TryGetValue(hwnd, out w) || w.IsDestroyed) return false;
                w.Enabled = enabled;
                RenderLocked();
                return true;
            }
        }

        public uint SetFocus(uint hwnd)
        {
            lock (_sync)
            {
                uint old = _focus;
                if (hwnd == 0 || IsWindowLocked(hwnd)) _focus = hwnd;
                RenderLocked();
                return old;
            }
        }

        public uint SetTimer(uint hwnd, uint id, uint interval, uint procedure)
        {
            if (interval < 10) interval = 10;
            lock (_sync)
            {
                if (id == 0) id = _nextTimer++;
                _timers[id] = new VirtualTimer { Id = id, Hwnd = hwnd, Interval = interval, Procedure = procedure, DueTick = Environment.TickCount + (int)interval };
                return id;
            }
        }

        public bool KillTimer(uint hwnd, uint id)
        {
            lock (_sync)
            {
                VirtualTimer timer;
                if (!_timers.TryGetValue(id, out timer) || timer.Hwnd != hwnd) return false;
                return _timers.Remove(id);
            }
        }

        public void PumpTimers(X86Machine machine)
        {
            int now = Environment.TickCount;
            lock (_sync)
            {
                foreach (VirtualTimer timer in _timers.Values)
                {
                    if (unchecked(now - timer.DueTick) >= 0)
                    {
                        timer.DueTick = now + (int)timer.Interval;
                        bool callbackQueued = timer.Procedure != 0 && machine != null &&
                            machine.ScheduleGuestCallback(timer.Procedure, new uint[] { timer.Hwnd, WM_TIMER, timer.Id, now == 0 ? 1u : (uint)now });
                        if (!callbackQueued)
                            EnqueueLocked(new VirtualMessage { Hwnd = timer.Hwnd, Message = WM_TIMER, WParam = timer.Id, LParam = 0, Time = GetTick() });
                    }
                }
            }
        }

        public void OnMouseEvent(X86Machine machine, int x, int y, uint button, uint eventType)
        {
            lock (_sync)
            {
                VirtualWindow target = HitTestLocked(x, y);
                if (target == null) return;
                uint msg = eventType == 0 ? WM_LBUTTONDOWN : eventType == 1 ? WM_LBUTTONUP : WM_MOUSEMOVE;
                if (eventType == 0) { _pressed = target.Handle; SetFocus(target.Handle); }
                EnqueueLocked(new VirtualMessage { Hwnd = target.Handle, Message = msg, WParam = button, LParam = PackPoint(x - target.X, y - target.Y), X = x, Y = y, Time = GetTick() });
                if (eventType == 1 && _pressed == target.Handle)
                {
                    if (string.Equals(target.ClassName, "BUTTON", StringComparison.OrdinalIgnoreCase) && target.Parent != 0)
                    {
                        uint command = (target.ControlId & 0xFFFFu) | (BN_CLICKED << 16);
                        EnqueueLocked(new VirtualMessage { Hwnd = target.Parent, Message = WM_COMMAND, WParam = command, LParam = target.Handle, Time = GetTick() });
                    }
                    _pressed = 0;
                }
                RenderLocked();
            }
        }

        public void OnKeyEvent(X86Machine machine, uint key, bool isDown)
        {
            lock (_sync)
            {
                uint target = _focus != 0 ? _focus : (FindTopWindowLocked()?.Handle ?? 0u);
                if (target == 0) return;
                EnqueueLocked(new VirtualMessage { Hwnd = target, Message = isDown ? WM_KEYDOWN : WM_KEYUP, WParam = key, Time = GetTick() });
                if (isDown)
                {
                    VirtualWindow edit;
                    if (_windows.TryGetValue(target, out edit) && !edit.IsDestroyed &&
                        string.Equals(edit.ClassName, "EDIT", StringComparison.OrdinalIgnoreCase))
                    {
                        if (key == 0x08u && edit.Text.Length > 0) edit.Text = edit.Text.Substring(0, edit.Text.Length - 1);
                        else if ((key >= 0x20u && key <= 0x7Eu) || key == 0x0Du)
                            edit.Text += key == 0x0Du ? " " : ((char)key).ToString();
                        RenderLocked();
                    }
                }
            }
        }

        public bool GetClientRect(uint hwnd, X86Machine machine, uint rectAddress)
        {
            lock (_sync)
            {
                VirtualWindow w;
                if (!_windows.TryGetValue(hwnd, out w) || w.IsDestroyed) return false;
                    int clientHeight = Math.Max(1, w.Height - (w.Parent == 0 ? 28 : 0));
                return machine.Memory.Write32(rectAddress, 0) && machine.Memory.Write32(rectAddress + 4u, 0) &&
                    machine.Memory.Write32(rectAddress + 8u, (uint)w.Width) && machine.Memory.Write32(rectAddress + 12u, (uint)clientHeight);
            }
        }

        public void Render()
        {
            lock (_sync) RenderLocked();
        }

        private void RenderLocked()
        {
            _gdi.Clear(0xFF1B232D);
            foreach (VirtualWindow w in _windows.Values)
            {
                if (w.Parent != 0 || !w.Visible || w.IsDestroyed) continue;
                DrawWindowLocked(w, 0, 0);
            }
            foreach (VirtualWindow w in _windows.Values)
            {
                if (w.Parent == 0 || !w.Visible || w.IsDestroyed) continue;
                VirtualWindow parent;
                if (_windows.TryGetValue(w.Parent, out parent) && parent.Visible && !parent.IsDestroyed)
                    DrawControlLocked(w);
            }
            // Clear() above wipes everything the guest drew with TextOut/FillRect/etc.
            // Ask every visible top-level window to repaint itself (one pending WM_PAINT each).
            foreach (VirtualWindow w in _windows.Values)
            {
                if (w.Parent != 0 || !w.Visible || w.IsDestroyed) continue;
                if (!HasPendingPaintLocked(w.Handle))
                    EnqueueLocked(new VirtualMessage { Hwnd = w.Handle, Message = WM_PAINT });
            }
        }

        /// <summary>True while a repaint requested by RenderLocked has not yet been picked up by the guest.</summary>
        public bool HasPendingPaint()
        {
            lock (_sync)
            {
                foreach (VirtualMessage m in _messages)
                    if (m.Message == WM_PAINT) return true;
                return false;
            }
        }

        private bool HasPendingPaintLocked(uint hwnd)
        {
            foreach (VirtualMessage m in _messages)
                if (m.Message == WM_PAINT && m.Hwnd == hwnd) return true;
            return false;
        }

        /// <summary>Selects the window whose client area guest GDI coordinates are relative to (0 = whole surface).</summary>
        public void SetPaintTarget(uint hwnd)
        {
            lock (_sync) _paintHwnd = hwnd;
        }

        /// <summary>Adds the current paint target's client-area origin to guest GDI coordinates.</summary>
        public void ClientToSurface(ref int x, ref int y)
        {
            lock (_sync)
            {
                VirtualWindow w;
                if (_paintHwnd == 0 || !_windows.TryGetValue(_paintHwnd, out w) || w.IsDestroyed) return;
                // Child X/Y are already stored in surface coordinates (see CreateWindow);
                // top-level windows additionally skip the 28px title bar (see GetClientRect).
                x += w.X;
                y += w.Y + (w.Parent == 0 ? 28 : 0);
            }
        }

        private void DrawWindowLocked(VirtualWindow w, int parentX, int parentY)
        {
            int x = w.X + parentX, y = w.Y + parentY;
            _gdi.FillRect(x, y, w.Width, w.Height, 0xFFF3F4F6u);
            _gdi.Rectangle(x, y, w.Width, w.Height, 0xFF75869Au);
            _gdi.FillRect(x + 1, y + 1, w.Width - 2, 26, 0xFF173B5Cu);
            _gdi.TextOut(x + 8, y + 9, w.Text, 0xFFFFFFFFu);
            _gdi.FillRect(x + 1, y + 27, w.Width - 2, w.Height - 28, 0xFFF5F6F8u);
        }

        private void DrawControlLocked(VirtualWindow w)
        {
            int x = w.X, y = w.Y;
            string kind = w.ClassName.ToUpperInvariant();
            if (kind == "BUTTON")
            {
                _gdi.FillRect(x, y, w.Width, w.Height, 0xFFE4EAF1u);
                _gdi.Rectangle(x, y, w.Width, w.Height, 0xFF7B8794u);
                _gdi.TextOut(x + 7, y + Math.Max(4, (w.Height - 7) / 2), w.Text, 0xFF17212Bu);
            }
            else if (kind == "EDIT")
            {
                _gdi.FillRect(x, y, w.Width, w.Height, 0xFFFFFFFFu);
                _gdi.Rectangle(x, y, w.Width, w.Height, 0xFF8795A5u);
                _gdi.TextOut(x + 5, y + Math.Max(4, (w.Height - 7) / 2), w.Text, 0xFF17212Bu);
            }
            else
            {
                _gdi.TextOut(x, y + 5, w.Text, 0xFF202A35u);
            }
        }

        private VirtualWindow HitTestLocked(int x, int y)
        {
            VirtualWindow best = null;
            foreach (VirtualWindow w in _windows.Values)
            {
                if (!w.Visible || w.IsDestroyed || !w.Enabled) continue;
                if (x >= w.X && y >= w.Y && x < w.X + w.Width && y < w.Y + w.Height) best = w;
            }
            return best;
        }

        private VirtualWindow FindTopWindowLocked()
        {
            foreach (VirtualWindow w in _windows.Values)
                if (w.Parent == 0 && w.Visible && !w.IsDestroyed) return w;
            return null;
        }

        private bool IsWindowLocked(uint hwnd)
        {
            VirtualWindow w;
            return _windows.TryGetValue(hwnd, out w) && !w.IsDestroyed;
        }

        private VirtualMessage FindMessageLocked(uint hwnd, uint min, uint max, bool remove)
        {
            if (_messages.Count == 0) return null;
            int n = _messages.Count;
            VirtualMessage match = null;
            var keep = new Queue<VirtualMessage>();
            for (int i = 0; i < n; i++)
            {
                VirtualMessage m = _messages.Dequeue();
                bool hwndOk = hwnd == 0 || hwnd == m.Hwnd;
                bool rangeOk = (min == 0 && max == 0) || (m.Message >= min && m.Message <= max);
                if (match == null && hwndOk && rangeOk && (m.Message != WM_QUIT || hwnd == 0))
                {
                    match = m;
                    if (!remove) keep.Enqueue(m);
                }
                else keep.Enqueue(m);
            }
            while (keep.Count > 0) _messages.Enqueue(keep.Dequeue());
            return match;
        }

        private void EnqueueLocked(VirtualMessage message)
        {
            if (message.Time == 0) message.Time = GetTick();
            if (_messages.Count >= 512) _messages.Dequeue();
            _messages.Enqueue(message);
        }

        private static bool WriteMessage(X86Machine machine, uint address, VirtualMessage m)
        {
            if (address == 0 || address > uint.MaxValue - 27u) return false;
            return machine.Memory.Write32(address, m.Hwnd) &&
                machine.Memory.Write32(address + 4u, m.Message) &&
                machine.Memory.Write32(address + 8u, m.WParam) &&
                machine.Memory.Write32(address + 12u, m.LParam) &&
                machine.Memory.Write32(address + 16u, m.Time) &&
                machine.Memory.Write32(address + 20u, unchecked((uint)m.X)) &&
                machine.Memory.Write32(address + 24u, unchecked((uint)m.Y));
        }

        private static uint GetTick() { return unchecked((uint)Environment.TickCount); }
        private static uint PackPoint(int x, int y) { return (uint)((ushort)x | ((uint)(ushort)y << 16)); }
        private static uint NormalizeColor(uint color)
        {
            // A WNDCLASS hbrBackground may be a COLOR_* stock brush; use a neutral window background.
            if (color <= 16u) return 0xFFF3F4F6u;
            return color;
        }

        private static uint Arg(uint[] args, int index) { return args != null && index >= 0 && index < args.Length ? args[index] : 0; }

        private static string ReadString(X86Machine machine, uint address, bool unicode, int maxChars)
        {
            if (address == 0) return string.Empty;
            if (!unicode) return machine.Memory.ReadCString(address, maxChars);
            var bytes = new byte[maxChars * 2];
            int count = 0;
            for (int i = 0; i < maxChars; i++)
            {
                byte lo, hi;
                uint p = address + (uint)(i * 2);
                if (p < address || !machine.Memory.Read8(p, out lo) || !machine.Memory.Read8(p + 1u, out hi)) break;
                if (lo == 0 && hi == 0) break;
                bytes[count++] = lo; bytes[count++] = hi;
            }
            return System.Text.Encoding.Unicode.GetString(bytes, 0, count);
        }
    }
}
