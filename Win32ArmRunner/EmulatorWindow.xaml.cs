using System;
using System.IO;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.System;
using Windows.UI.Core;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Media.Imaging;
using Windows.UI.Xaml.Navigation;
using X86EmuCore;

namespace Win32ArmRunner
{
    public sealed partial class EmulatorWindow : Page
    {
        private X86EmuSession _session;
        private WriteableBitmap _bitmap;
        private int _screenWidth, _screenHeight;
        private double _lastPointerX = -1, _lastPointerY = -1;

        public EmulatorWindow() { this.InitializeComponent(); }

        protected override async void OnNavigatedTo(NavigationEventArgs e)
        {
            base.OnNavigatedTo(e);
            var p = (LaunchParameters)e.Parameter;

            try
            {
                _session = new X86EmuSession(p.FilePath, p.MemoryLimitMb, p.InstructionsPerTick);

                _screenWidth = _session.ScreenWidth;
                _screenHeight = _session.ScreenHeight;
                _bitmap = new WriteableBitmap(_screenWidth, _screenHeight);
                Screen.Source = _bitmap;

                _session.FrameReady += OnFrameReady;
                _session.MessageBoxRequested += OnMessageBox;
                _session.SessionEnded += OnSessionEnded;
                _session.ErrorRaised += OnErrorRaised;

                // Ввід
                Window.Current.CoreWindow.KeyDown += OnKeyDown;
                Window.Current.CoreWindow.KeyUp += OnKeyUp;
                Window.Current.CoreWindow.Closed += OnCoreWindowClosed;
                Screen.PointerPressed += OnPointerPressed;
                Screen.PointerReleased += OnPointerReleased;
                Screen.PointerMoved += OnPointerMoved;

                await _session.StartAsync();
            }
            catch (Exception ex)
            {
                StatusText.Text = "Помилка: " + ex.Message;
            }
        }

        protected override void OnNavigatedFrom(NavigationEventArgs e)
        {
            UnhookInput();
            _session?.Stop();
            base.OnNavigatedFrom(e);
        }

        private void OnCoreWindowClosed(CoreWindow sender, CoreWindowEventArgs args)
        {
            _session?.Stop();
        }

        private void UnhookInput()
        {
            var coreWindow = Window.Current.CoreWindow;
            coreWindow.KeyDown -= OnKeyDown;
            coreWindow.KeyUp -= OnKeyUp;
            coreWindow.Closed -= OnCoreWindowClosed;

            if (Screen != null)
            {
                Screen.PointerPressed -= OnPointerPressed;
                Screen.PointerReleased -= OnPointerReleased;
                Screen.PointerMoved -= OnPointerMoved;
            }
        }

        private async void OnFrameReady(object sender, FrameEventArgs args)
        {
            await Dispatcher.RunAsync(CoreDispatcherPriority.Normal, () =>
            {
                if (_bitmap == null) return;
                using (var stream = _bitmap.PixelBuffer.AsStream())
                {
                    stream.Position = 0;
                    stream.Write(args.PixelData, 0, args.PixelData.Length);
                }
                _bitmap.Invalidate();
            });
        }

        private async void OnMessageBox(object sender, MessageBoxEventArgs args)
        {
            await Dispatcher.RunAsync(CoreDispatcherPriority.Normal, async () =>
            {
                var dlg = new ContentDialog
                {
                    Title = string.IsNullOrEmpty(args.Caption) ? "x86" : args.Caption,
                    Content = args.Text,
                    PrimaryButtonText = "OK"
                };
                await dlg.ShowAsync();
            });
        }

        private async void OnSessionEnded(object sender, SessionEndedEventArgs args)
        {
            await Dispatcher.RunAsync(CoreDispatcherPriority.Normal, () =>
            {
                StatusText.Text = $"Програма завершилась. Exit code: {args.ExitCode}";
            });
        }

        private async void OnErrorRaised(object sender, ErrorEventArgs args)
        {
            await Dispatcher.RunAsync(CoreDispatcherPriority.Normal, () =>
            {
                StatusText.Text = "Помилка: " + args.Message;
            });
        }

        private void OnKeyDown(CoreWindow sender, KeyEventArgs args)
            => _session?.KeyDown((uint)args.VirtualKey, true);

        private void OnKeyUp(CoreWindow sender, KeyEventArgs args)
            => _session?.KeyDown((uint)args.VirtualKey, false);

        private Windows.Foundation.Point ToVirtual(double px, double py)
        {
            if (_bitmap == null) return new Windows.Foundation.Point(0, 0);
            return new Windows.Foundation.Point((int)(px / Screen.ActualWidth * _screenWidth),
                    (int)(py / Screen.ActualHeight * _screenHeight));
        }

        private void OnPointerPressed(object sender, Windows.UI.Xaml.Input.PointerRoutedEventArgs e)
        {
            var pt = e.GetCurrentPoint(Screen);
            var v = ToVirtual(pt.Position.X, pt.Position.Y); int x = (int)v.X, y = (int)v.Y;
            _lastPointerX = pt.Position.X; _lastPointerY = pt.Position.Y;
            _session?.MouseEvent(x, y, 0, 0); // button 0 = left, event 0 = down
        }

        private void OnPointerReleased(object sender, Windows.UI.Xaml.Input.PointerRoutedEventArgs e)
        {
            var pt = e.GetCurrentPoint(Screen);
            var v = ToVirtual(pt.Position.X, pt.Position.Y); int x = (int)v.X, y = (int)v.Y;
            _session?.MouseEvent(x, y, 0, 1); // event 1 = up
        }

        private void OnPointerMoved(object sender, Windows.UI.Xaml.Input.PointerRoutedEventArgs e)
        {
            var pt = e.GetCurrentPoint(Screen);
            var v = ToVirtual(pt.Position.X, pt.Position.Y); int x = (int)v.X, y = (int)v.Y;
            _session?.MouseEvent(x, y, 0, 2); // event 2 = move
        }
    }
}
