using System.Windows;
using System.Windows.Threading;

namespace DeniaWeb;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnUnhandled;
    }

    private void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        MessageBox.Show("Đã xảy ra lỗi không mong muốn:\n\n" + e.Exception.Message,
            "DeniaWeb", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }
}
