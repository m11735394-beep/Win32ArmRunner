using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.ApplicationModel.Core;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.UI.Core;
using Windows.UI.ViewManagement;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Media;
using Windows.UI.Xaml.Media.Animation;
using Win32ArmRunner.Core;

namespace Win32ArmRunner
{
    public sealed partial class MainPage : Page
    {
        public ObservableCollection<ProgramItem> Programs { get; private set; }
        private List<ProgramCatalogEntry> _catalogEntries = new List<ProgramCatalogEntry>();
        private const ulong MaxExeFileSizeBytes = 128UL * 1024UL * 1024UL;
        private string _performanceProfile = "retro";

        public MainPage()
        {
            InitializeComponent();
            Programs = new ObservableCollection<ProgramItem>();
            ProgramList.ItemsSource = Programs;
            ApplyPerformanceProfile("retro");
            Loaded += OnPageLoaded;
        }

        private void OnPageLoaded(object sender, RoutedEventArgs e)
        {
            var transform = new CompositeTransform { TranslateY = 18 };
            EntranceCard.RenderTransform = transform;
            EntranceCard.Visibility = Visibility.Visible;

            var storyboard = new Storyboard();
            var opacity = new DoubleAnimation { From = 0, To = 1, Duration = TimeSpan.FromMilliseconds(280) };
            var y = new DoubleAnimation { From = 18, To = 0, Duration = TimeSpan.FromMilliseconds(360) };
            Storyboard.SetTarget(opacity, EntranceCard);
            Storyboard.SetTargetProperty(opacity, "Opacity");
            Storyboard.SetTarget(y, EntranceCard);
            Storyboard.SetTargetProperty(y, "(UIElement.RenderTransform).(CompositeTransform.TranslateY)");
            storyboard.Children.Add(opacity);
            storyboard.Children.Add(y);
            storyboard.Begin();
        }

        private void OnLibraryTab(object sender, RoutedEventArgs e)
        {
            LibraryPanel.Visibility = Visibility.Visible;
            SettingsPanel.Visibility = Visibility.Collapsed;
        }

        private void OnSettingsTab(object sender, RoutedEventArgs e)
        {
            LibraryPanel.Visibility = Visibility.Collapsed;
            SettingsPanel.Visibility = Visibility.Visible;
        }

        private void OnPerformanceProfile(object sender, RoutedEventArgs e)
        {
            var button = sender as Button;
            string profile = button == null ? "retro" : button.Tag as string;
            ApplyPerformanceProfile(profile);
        }

        private void ApplyPerformanceProfile(string profile)
        {
            _performanceProfile = string.IsNullOrWhiteSpace(profile) ? "retro" : profile;

            if (_performanceProfile == "office")
            {
                MemoryLimit.Value = 32;
                SpeedLimit.Value = 300;
                ProfileStatusText.Text = "Профіль: Офіс / Утиліти • економія";
            }
            else if (_performanceProfile == "debug")
            {
                MemoryLimit.Value = 64;
                SpeedLimit.Value = 500;
                SafeUnknownApiToggle.IsChecked = true;
                ProfileStatusText.Text = "Профіль: Налагодження • повний лог";
            }
            else
            {
                MemoryLimit.Value = 64;
                SpeedLimit.Value = 5000;
                SafeUnknownApiToggle.IsChecked = false;
                ProfileStatusText.Text = "Профіль: Ретро-ігри 2D • 60 FPS target";
            }
        }

        private void OnProgramSelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            ProgramItem selected = ProgramList.SelectedItem as ProgramItem;
            if (selected != null)
            {
                PeInfoText.Text = selected.Info;
            }
            LibraryCountText.Text = Programs.Count.ToString() + (Programs.Count == 1 ? " програма" : " програм");
        }

        private async void OnPickExe(object sender, RoutedEventArgs e)
        {
            try
            {
                var picker = new FileOpenPicker();
                picker.SuggestedStartLocation = PickerLocationId.Downloads;
                picker.FileTypeFilter.Add(".exe");
                StorageFile file = await picker.PickSingleFileAsync();
                if (file == null) return;

                PeInfoText.Text = "Перевірка розміру файлу...";
                var properties = await file.GetBasicPropertiesAsync();
                if (properties.Size == 0 || properties.Size > MaxExeFileSizeBytes)
                    throw new InvalidOperationException("EXE має бути розміром від 1 байта до 128 МБ.");

                StorageFile local = await file.CopyAsync(ApplicationData.Current.LocalFolder,
                    file.Name, NameCollisionOption.GenerateUniqueName);
                var buffer = await FileIO.ReadBufferAsync(local);
                if (buffer.Length == 0 || buffer.Length > MaxExeFileSizeBytes)
                    throw new InvalidOperationException("Розмір файлу після копіювання некоректний.");

                AddProgram(local.Path, file.Name, buffer.ToArray());
                OnLibraryTab(null, null);
            }
            catch (Exception ex)
            {
                PeInfoText.Text = "Помилка вибору EXE: " + ex.GetType().Name + ": " + ex.Message;
            }
        }

        private async void OnLoadCatalog(object sender, RoutedEventArgs e)
        {
            try
            {
                OnlineStatusText.Text = "Завантаження каталогу...";
                _catalogEntries = await ProgramCatalogService.LoadAsync(CatalogUrlBox.Text.Trim());
                CatalogComboBox.ItemsSource = _catalogEntries;
                if (_catalogEntries.Count > 0) CatalogComboBox.SelectedIndex = 0;
                OnlineStatusText.Text = "Каталог: " + _catalogEntries.Count + " записів.";
            }
            catch (Exception ex)
            {
                _catalogEntries.Clear();
                CatalogComboBox.ItemsSource = null;
                OnlineStatusText.Text = "Помилка каталогу: " + ex.Message;
            }
        }

        private async void OnDownloadCatalogEntry(object sender, RoutedEventArgs e)
        {
            ProgramCatalogEntry entry = CatalogComboBox.SelectedItem as ProgramCatalogEntry;
            if (entry == null)
            {
                OnlineStatusText.Text = "Спочатку виберіть запис каталогу.";
                return;
            }

            try
            {
                OnlineStatusText.Text = "Завантаження та перевірка SHA-256...";
                StorageFile file = await ProgramCatalogService.DownloadVerifiedAsync(
                    entry, ApplicationData.Current.LocalFolder);
                var buffer = await FileIO.ReadBufferAsync(file);
                AddProgram(file.Path, entry.Name, buffer.ToArray());
                OnlineStatusText.Text = "Перевірений файл додано: " + file.Name;
                OnLibraryTab(null, null);
            }
            catch (Exception ex)
            {
                OnlineStatusText.Text = "Помилка завантаження: " + ex.Message;
            }
        }

        private void AddProgram(string path, string displayName, byte[] bytes)
        {
            ImportReport report = PeImage.Inspect(bytes);
            var item = new ProgramItem
            {
                FilePath = path,
                Title = string.IsNullOrEmpty(report.Title) ? displayName : report.Title + " — " + displayName,
                Architecture = report.IsPe32X86
                    ? "PE32 x86 | Imports: " + report.ImportCount
                    : "Не PE32 x86 — запуск заблоковано",
                IsUsable = report.IsPe32X86,
                Info =
                    "Файл: " + displayName + " (" + (bytes.Length / 1024) + " КБ)\n" +
                    "Валідний PE32 x86: " + report.IsValid + "\n" +
                    "Повідомлення: " + report.Message + "\n" +
                    "EntryPoint: 0x" + report.EntryPointRva.ToString("X8") +
                    " | ImageBase: 0x" + report.ImageBase.ToString("X8") + "\n" +
                    "Імпортів: " + report.ImportCount + " | Розмір образу: " + report.SizeOfImage + " байт"
            };
            Programs.Add(item);
            ProgramList.SelectedItem = item;
            PeInfoText.Text = item.Info;
            LibraryCountText.Text = Programs.Count.ToString() + (Programs.Count == 1 ? " програма" : " програм");
        }

        private async void OnLaunchFromCard(object sender, RoutedEventArgs e)
        {
            var button = sender as Button;
            var item = button == null ? null : button.DataContext as ProgramItem;
            if (item != null)
                await LaunchProgramAsync(item);
        }

        private async void OnLaunch(object sender, RoutedEventArgs e)
        {
            ProgramItem item = ProgramList.SelectedItem as ProgramItem;
            if (item != null)
                await LaunchProgramAsync(item);
        }

        private async System.Threading.Tasks.Task LaunchProgramAsync(ProgramItem item)
        {
            if (item == null || !item.IsUsable) return;

            try
            {
                bool safeUnknown = SafeUnknownApiToggle.IsChecked.HasValue &&
                                   SafeUnknownApiToggle.IsChecked.Value;
                CompatibilityProfile profile = new CompatibilityProfile
                {
                    ProgramName = System.IO.Path.GetFileName(item.FilePath)
                };

                if (safeUnknown && !string.IsNullOrWhiteSpace(CompatUrlBox.Text))
                {
                    try
                    {
                        OnlineStatusText.Text = "Завантаження compat.json...";
                        profile = await CompatibilityDatabase.LoadAsync(
                            CompatUrlBox.Text.Trim(), System.IO.Path.GetFileName(item.FilePath));
                        OnlineStatusText.Text = "Правил сумісності: " + profile.Count;
                    }
                    catch (Exception ex)
                    {
                        OnlineStatusText.Text = "Compat database недоступна: " + ex.Message +
                            ". Невідомі API залишаться блокувальними.";
                        profile = new CompatibilityProfile
                        {
                            ProgramName = System.IO.Path.GetFileName(item.FilePath)
                        };
                    }
                }

                var launchArgs = new LaunchParameters
                {
                    FilePath = item.FilePath,
                    MemoryLimitMb = (uint)MemoryLimit.Value,
                    InstructionsPerSecond = (uint)(SpeedLimit.Value * 1000),
                    SafeUnknownApiMode = safeUnknown,
                    CompatibilityProfile = profile,
                    GitHubRepository = GitHubRepositoryBox.Text.Trim(),
                    GitHubToken = GitHubTokenBox.Password,
                    PerformanceProfile = _performanceProfile,
                    TargetFps = _performanceProfile == "retro" ? 60 : 30,
                    CpuTraceEnabled = _performanceProfile == "debug"
                };

                CoreApplicationView newView = CoreApplication.CreateNewView();
                int newViewId = 0;
                await newView.Dispatcher.RunAsync(CoreDispatcherPriority.Normal, () =>
                {
                    var frame = new Frame();
                    frame.Navigate(typeof(EmulatorWindow), launchArgs);
                    Window.Current.Content = frame;
                    Window.Current.Activate();
                    newViewId = ApplicationView.GetForCurrentView().Id;
                });
                await ApplicationViewSwitcher.TryShowAsStandaloneAsync(newViewId);
            }
            catch (Exception ex)
            {
                PeInfoText.Text = "Помилка запуску: " + ex.GetType().Name + ": " + ex.Message;
            }
        }
    }

    public class ProgramItem
    {
        public string FilePath { get; set; }
        public string Title { get; set; }
        public string Architecture { get; set; }
        public bool IsUsable { get; set; }
        public string Info { get; set; }
    }

    public class LaunchParameters
    {
        public string FilePath { get; set; }
        public uint MemoryLimitMb { get; set; }
        public uint InstructionsPerSecond { get; set; }
        public bool SafeUnknownApiMode { get; set; }
        public CompatibilityProfile CompatibilityProfile { get; set; }
        public string GitHubRepository { get; set; }
        public string GitHubToken { get; set; }
        public string PerformanceProfile { get; set; }
        public int TargetFps { get; set; }
        public bool CpuTraceEnabled { get; set; }
    }
}
