using System;
using System.IO;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.ApplicationModel.DataTransfer;
using Windows.UI.Core;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Media.Imaging;
using Windows.UI.Xaml.Navigation;
using Win32ArmRunner.Core;

namespace Win32ArmRunner
{
    public sealed partial class EmulatorWindow : Page
    {
        private X86EmuSession _session;
        private LaunchParameters _launchParameters;
        private WriteableBitmap _bitmap;
        private DispatcherTimer _logTimer;
        private int _screenWidth, _screenHeight;
        private int _lastLogVersion = -1;
        private int _lastTraceVersion = -1;
        private bool _lastRunningState;

        public EmulatorWindow() { this.InitializeComponent(); }

        protected override async void OnNavigatedTo(NavigationEventArgs e)
        {
            base.OnNavigatedTo(e);
            var p = e.Parameter as LaunchParameters;
            if (p == null)
            {
                StatusText.Text = "Помилка: параметри запуску відсутні.";
                return;
            }
            _launchParameters = p;

            try
            {
                _session = new X86EmuSession(p.FilePath, p.MemoryLimitMb, p.InstructionsPerSecond,
                    p.CompatibilityProfile, p.SafeUnknownApiMode);

                _screenWidth = _session.ScreenWidth;
                _screenHeight = _session.ScreenHeight;
                _bitmap = new WriteableBitmap(_screenWidth, _screenHeight);
                Screen.Source = _bitmap;

                _session.FrameReady += OnFrameReady;
                _session.MessageBoxRequested += OnMessageBox;
                _session.SessionEnded += OnSessionEnded;
                _session.ErrorRaised += OnErrorRaised;

                Window.Current.CoreWindow.KeyDown += OnKeyDown;
                Window.Current.CoreWindow.KeyUp += OnKeyUp;
                Window.Current.CoreWindow.Closed += OnCoreWindowClosed;
                Screen.PointerPressed += OnPointerPressed;
                Screen.PointerReleased += OnPointerReleased;
                Screen.PointerMoved += OnPointerMoved;

                _logTimer = new DispatcherTimer();
                _logTimer.Interval = TimeSpan.FromMilliseconds(75);
                _logTimer.Tick += OnLogTimerTick;
                _logTimer.Start();

                StatusText.Text = "Емулятор запущено";
                RefreshDiagnosticLog(true);
                await _session.StartAsync();
            }
            catch (Exception ex)
            {
                StatusText.Text = "Помилка: " + ex.Message;
                RefreshDiagnosticLog(true);
            }
        }

        protected override void OnNavigatedFrom(NavigationEventArgs e)
        {
            StopLogTimer();
            UnhookInput();
            if (_session != null)
            {
                _session.Stop();
                _session.FrameReady -= OnFrameReady;
                _session.MessageBoxRequested -= OnMessageBox;
                _session.SessionEnded -= OnSessionEnded;
                _session.ErrorRaised -= OnErrorRaised;
            }
            base.OnNavigatedFrom(e);
        }

        private void OnCoreWindowClosed(CoreWindow sender, CoreWindowEventArgs args)
        {
            StopLogTimer();
            _session?.Stop();
        }

        private void StopLogTimer()
        {
            if (_logTimer == null) return;
            _logTimer.Stop();
            _logTimer.Tick -= OnLogTimerTick;
            _logTimer = null;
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
                if (_bitmap == null || args.PixelData == null ||
                    args.Width != _screenWidth || args.Height != _screenHeight ||
                    args.PixelData.Length != _screenWidth * _screenHeight * 4) return;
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
                StatusText.Text = "Програму завершено. Exit code: " + args.ExitCode +
                    " | " + args.StopReason;
                RefreshDiagnosticLog(true);
            });
        }

        private async void OnErrorRaised(object sender, ErrorEventArgs args)
        {
            await Dispatcher.RunAsync(CoreDispatcherPriority.Normal, () =>
            {
                StatusText.Text = "Помилка: " + args.Message;
                RefreshDiagnosticLog(true);
            });
        }

        private void OnLogTimerTick(object sender, object e)
        {
            RefreshDiagnosticLog(false);
        }

        private void OnLogOptionsChanged(object sender, RoutedEventArgs e)
        {
            _lastTraceVersion = -1;
            RefreshDiagnosticLog(true);
        }

        private void RefreshDiagnosticLog(bool force)
        {
            if (_session == null) return;

            bool traceEnabled = CpuTraceToggle.IsChecked.HasValue && CpuTraceToggle.IsChecked.Value;
            bool isRunning = _session.IsRunning;
            int logVersion = _session.DiagnosticVersion;
            int traceVersion = (traceEnabled || !isRunning) ? _session.TraceVersion : 0;

            if (!force && logVersion == _lastLogVersion && traceVersion == _lastTraceVersion &&
                isRunning == _lastRunningState) return;

            LogText.Text = _session.GetDiagnosticText(traceEnabled);
            _lastLogVersion = logVersion;
            _lastTraceVersion = traceVersion;
            _lastRunningState = isRunning;
            LogScroll.ChangeView(null, LogScroll.ScrollableHeight, null);
        }

        private void OnCopyLog(object sender, RoutedEventArgs e)
        {
            RefreshDiagnosticLog(true);
            var data = new DataPackage();
            data.SetText(LogText.Text ?? string.Empty);
            Clipboard.SetContent(data);
            StatusText.Text = "Журнал скопійовано в буфер обміну.";
        }

        private async void OnUploadLog(object sender, RoutedEventArgs e)
        {
            if (_session == null || _launchParameters == null)
            {
                StatusText.Text = "Немає журналу активної сесії.";
                return;
            }
            if (string.IsNullOrWhiteSpace(_launchParameters.GitHubRepository) ||
                string.IsNullOrWhiteSpace(_launchParameters.GitHubToken))
            {
                StatusText.Text = "Вкажіть GitHub OWNER/REPO та token у лаунчері.";
                return;
            }

            try
            {
                StatusText.Text = "Надсилання журналу до GitHub...";
                string log = _session.GetDiagnosticText(true);
                string fileName = "Win32ArmRunner-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + ".log";
                string url = await GitHubReportService.UploadLogAsync(
                    _launchParameters.GitHubRepository,
                    _launchParameters.GitHubToken,
                    fileName,
                    log);
                StatusText.Text = "Журнал надіслано: " + url;
            }
            catch (Exception ex)
            {
                StatusText.Text = "Помилка GitHub upload: " + ex.Message;
            }
        }

        private void OnKeyDown(CoreWindow sender, KeyEventArgs args)
            => _session?.KeyDown((uint)args.VirtualKey, true);

        private void OnKeyUp(CoreWindow sender, KeyEventArgs args)
            => _session?.KeyDown((uint)args.VirtualKey, false);

        private void ToVirtual(double px, double py, out int x, out int y)
        {
            x = 0;
            y = 0;
            if (_bitmap == null || Screen.ActualWidth <= 0 || Screen.ActualHeight <= 0) return;
            x = (int)(px / Screen.ActualWidth * _screenWidth);
            y = (int)(py / Screen.ActualHeight * _screenHeight);
            if (x < 0) x = 0;
            if (y < 0) y = 0;
            if (x >= _screenWidth) x = _screenWidth - 1;
            if (y >= _screenHeight) y = _screenHeight - 1;
        }

        private void OnPointerPressed(object sender, Windows.UI.Xaml.Input.PointerRoutedEventArgs e)
        {
            var pt = e.GetCurrentPoint(Screen);
            int x, y;
            ToVirtual(pt.Position.X, pt.Position.Y, out x, out y);
            _session?.MouseEvent(x, y, 0, 0);
        }

        private void OnPointerReleased(object sender, Windows.UI.Xaml.Input.PointerRoutedEventArgs e)
        {
            var pt = e.GetCurrentPoint(Screen);
            int x, y;
            ToVirtual(pt.Position.X, pt.Position.Y, out x, out y);
            _session?.MouseEvent(x, y, 0, 1);
        }

        private void OnPointerMoved(object sender, Windows.UI.Xaml.Input.PointerRoutedEventArgs e)
        {
            var pt = e.GetCurrentPoint(Screen);
            int x, y;
            ToVirtual(pt.Position.X, pt.Position.Y, out x, out y);
            _session?.MouseEvent(x, y, 0, 2);
        }
    }
}
