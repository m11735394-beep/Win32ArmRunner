using System.Runtime.InteropServices.WindowsRuntime;
using System;
using System.Collections.ObjectModel;
using Windows.ApplicationModel.Core;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.UI.Core;
using Windows.UI.ViewManagement;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using X86EmuCore;

namespace Win32ArmRunner
{
    public sealed partial class MainPage : Page
    {
        public ObservableCollection<ProgramItem> Programs { get; } = new ObservableCollection<ProgramItem>();

        public MainPage()
        {
            this.InitializeComponent();
            ProgramList.ItemsSource = Programs;
            ProgramList.SelectionChanged += (s, e) =>
                LaunchButton.IsEnabled = ProgramList.SelectedItem != null;
        }

        private async void OnPickExe(object sender, RoutedEventArgs e)
        {
            var picker = new FileOpenPicker();
            picker.FileTypeFilter.Add(".exe");
            var file = await picker.PickSingleFileAsync();
            if (file == null) return;

            var local = await file.CopyAsync(ApplicationData.Current.LocalFolder,
                file.Name, NameCollisionOption.ReplaceExisting);
            var buffer = await FileIO.ReadBufferAsync(local);
            byte[] bytes = buffer.ToArray();

            var report = PepHelper.Inspect(bytes);
            Programs.Add(new ProgramItem
            {
                FilePath = local.Path,
                Title = report.Title,
                Architecture = report.IsPe32X86
                    ? $"PE32 x86 | Imports: {report.ImportCount}"
                    : "Не PE32 x86 — запуск заблоковано",
                IsUsable = report.IsPe32X86
            });
        }

        private async void OnLaunch(object sender, RoutedEventArgs e)
        {
            if (!(ProgramList.SelectedItem is ProgramItem item) || !item.IsUsable) return;

            var launchArgs = new LaunchParameters
            {
                FilePath = item.FilePath,
                MemoryLimitMb = (uint)MemoryLimit.Value,
                InstructionsPerTick = (uint)(SpeedLimit.Value * 1000)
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
    }

    public class ProgramItem
    {
        public string FilePath { get; set; }
        public string Title { get; set; }
        public string Architecture { get; set; }
        public bool IsUsable { get; set; }
    }

    public class LaunchParameters
    {
        public string FilePath { get; set; }
        public uint MemoryLimitMb { get; set; }
        public uint InstructionsPerTick { get; set; }
    }
}
