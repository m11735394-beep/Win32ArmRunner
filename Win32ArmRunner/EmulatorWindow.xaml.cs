using System;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.ApplicationModel.DataTransfer;
using Windows.UI.Core;
using Windows.UI.ViewManagement;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Media.Animation;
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
        private bool _overlayVisible;
        private bool _logVisible;

        public EmulatorWindow()
        {
            InitializeComponent();
            try
            {
                ApplicationView.GetForCurrentView().TryEnterFullScreenMode();
            }
            catch
            {
            }
        }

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
            CpuTraceToggle.IsChecked = p.CpuTraceEnabled;
            ProfileText.Text = "x86 32-bit → ARMv7 Tegra 3  •  " +
                               (string.IsNullOrWhiteSpace(p.PerformanceProfile) ? "retro" : p.PerformanceProfile) +
                               "  •  target " + p.TargetFps + " FPS";

            try
            {
                _session = new X86EmuSession(
                    p.FilePath,
                    p.MemoryLimitMb,
                    p.InstructionsPerSecond,
                    p.CompatibilityProfile,
                    p.SafeUnknownApiMode);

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

                _logTimer = new DispatcherTimer();
                _logTimer.Interval = TimeSpan.FromMilliseconds(75);
                _logTimer.Tick += OnLogTimerTick;
                _logTimer.Start();

                StatusText.Text = "Емулятор запущено";
                SetCpuState(true);
                RefreshDiagnosticLog(true);
                await _session.StartAsync();
            }
            catch (Exception ex)
            {
                StatusText.Text = "Помилка: " + ex.Message;
                SetCpuState(false);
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
                SetCpuState(false);
                RefreshDiagnosticLog(true);
            });
        }

        private async void OnErrorRaised(object sender, ErrorEventArgs args)
        {
            await Dispatcher.RunAsync(CoreDispatcherPriority.Normal, () =>
            {
                StatusText.Text = "Помилка: " + args.Message;
                SetCpuState(false);
                RefreshDiagnosticLog(true);
            });
        }

        private void SetCpuState(bool running)
        {
            CpuStatusText.Text = running ? "RUNNING" : "IDLE";
            CpuStatusDot.Fill = new Windows.UI.Xaml.Media.SolidColorBrush(
                running ? Windows.UI.Colors.LimeGreen : Windows.UI.Colors.DodgerBlue);
        }

        private void OnLogTimerTick(object sender, object e)
        {
            RefreshDiagnosticLog(false);
            SetCpuState(_session != null && _session.IsRunning);
        }

        private void OnLogOptionsChanged(object sender, RoutedEventArgs e)
        {
            _lastTraceVersion = -1;
            RefreshDiagnosticLog(true);
        }

        private void RefreshDiagnosticLog(bool force)
        {
            if (_session == null) return;

            bool traceEnabled = CpuTraceToggle.IsChecked.HasValue &&
                                CpuTraceToggle.IsChecked.Value;
            bool isRunning = _session.IsRunning;
            int logVersion = _session.DiagnosticVersion;
            int traceVersion = (traceEnabled || !isRunning) ? _session.TraceVersion : 0;

            if (!force && logVersion == _lastLogVersion &&
                traceVersion == _lastTraceVersion &&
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
                string fileName = "Win32ArmRunner-" +
                                  DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + ".log";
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

        private void OnOverlayToggle(object sender, RoutedEventArgs e)
        {
            _overlayVisible = !_overlayVisible;
            GameOverlay.Visibility = _overlayVisible ? Visibility.Visible : Visibility.Collapsed;
            if (_overlayVisible)
            {
                var transform = new CompositeTransform { TranslateX = 330 };
                GameOverlay.RenderTransform = transform;
                var storyboard = new Storyboard();
                var slide = new DoubleAnimation
                {
                    From = 330,
                    To = 0,
                    Duration = TimeSpan.FromMilliseconds(220)
                };
                Storyboard.SetTarget(slide, GameOverlay);
                Storyboard.SetTargetProperty(slide,
                    "(UIElement.RenderTransform).(CompositeTransform.TranslateX)");
                storyboard.Children.Add(slide);
                storyboard.Begin();
            }
        }

        private void OnLogToggle(object sender, RoutedEventArgs e)
        {
            _logVisible = !_logVisible;
            LogPanel.Visibility = _logVisible ? Visibility.Visible : Visibility.Collapsed;
            if (_logVisible) RefreshDiagnosticLog(true);
        }

        private void OnOverlayLog(object sender, RoutedEventArgs e)
        {
            _logVisible = true;
            LogPanel.Visibility = Visibility.Visible;
            RefreshDiagnosticLog(true);
        }

        private void OnRestart(object sender, RoutedEventArgs e)
        {
            if (_launchParameters == null) return;
            _session?.Stop();
            StatusText.Text = "Перезапуск...";
            SetCpuState(true);
            try
            {
                _session = new X86EmuSession(
                    _launchParameters.FilePath,
                    _launchParameters.MemoryLimitMb,
                    _launchParameters.InstructionsPerSecond,
                    _launchParameters.CompatibilityProfile,
                    _launchParameters.SafeUnknownApiMode);

                _screenWidth = _session.ScreenWidth;
                _screenHeight = _session.ScreenHeight;
                _bitmap = new WriteableBitmap(_screenWidth, _screenHeight);
                Screen.Source = _bitmap;

                _session.FrameReady += OnFrameReady;
                _session.MessageBoxRequested += OnMessageBox;
                _session.SessionEnded += OnSessionEnded;
                _session.ErrorRaised += OnErrorRaised;
                RefreshDiagnosticLog(true);
                var ignored = _session.StartAsync();
            }
            catch (Exception ex)
            {
                StatusText.Text = "Помилка перезапуску: " + ex.Message;
                SetCpuState(false);
            }
        }

        private void SendVirtualKey(uint key)
        {
            _session?.KeyDown(key, true);
            _session?.KeyDown(key, false);
        }

        private void OnVirtualButton(object sender, RoutedEventArgs e)
        {
            var button = sender as Button;
            string tag = button == null ? string.Empty : button.Tag as string;

            switch (tag)
            {
                case "Enter":
                    SendVirtualKey(13);
                    break;
                case "Space":
                    SendVirtualKey(32);
                    break;
                case "Escape":
                    SendVirtualKey(27);
                    break;
                case "Up":
                    SendVirtualKey(38);
                    break;
                case "Down":
                    SendVirtualKey(40);
                    break;
                case "Left":
                    SendVirtualKey(37);
                    break;
                case "Right":
                    SendVirtualKey(39);
                    break;
                case "RightClick":
                    SendVirtualMouseRightClick();
                    break;
            }
        }

        private void SendVirtualMouseRightClick()
        {
            if (_session == null) return;
            int x = _screenWidth / 2;
            int y = _screenHeight / 2;
            _session.MouseEvent(x, y, 0, 0);
            _session.MouseEvent(x, y, 1, 1);
        }

        private void OnKeyDown(CoreWindow sender, KeyEventArgs args)
        {
            _session?.KeyDown((uint)args.VirtualKey, true);
        }

        private void OnKeyUp(CoreWindow sender, KeyEventArgs args)
        {
            _session?.KeyDown((uint)args.VirtualKey, false);
        }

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
