using System.Collections.Specialized;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using DeniaWeb.Models;
using DeniaWeb.ViewModels;

namespace DeniaWeb;

public partial class MainWindow : Window
{
    private LoadTestViewModel? _loadVm;

    public MainWindow()
    {
        InitializeComponent();
        Loaded += OnLoaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (DataContext is MainViewModel vm)
        {
            _loadVm = vm.LoadTest;
            _loadVm.SamplesUpdated += RedrawChart;
            _loadVm.LogAppended += AutoScrollLoadLog;

            // Auto-scroll cho log scan
            vm.Logs.CollectionChanged += (_, e2) =>
            {
                if (e2.Action == NotifyCollectionChangedAction.Add)
                    Dispatcher.BeginInvoke(new Action(AutoScrollScanLog), System.Windows.Threading.DispatcherPriority.Background);
            };
        }
    }

    private void AutoScrollLoadLog()
    {
        if (LoadLogList?.Items.Count > 0)
            LoadLogList.ScrollIntoView(LoadLogList.Items[LoadLogList.Items.Count - 1]);
    }

    private void AutoScrollScanLog()
    {
        if (ScanLogList?.Items.Count > 0)
            ScanLogList.ScrollIntoView(ScanLogList.Items[ScanLogList.Items.Count - 1]);
    }

    private void RedrawChart()
    {
        if (_loadVm is null || ChartCanvas is null) return;
        var samples = _loadVm.Samples.ToList();
        ChartCanvas.Children.Clear();
        if (samples.Count < 2) return;

        double w = ChartCanvas.ActualWidth;
        double h = ChartCanvas.ActualHeight;
        if (w <= 0 || h <= 0) return;

        double maxRps = Math.Max(1, samples.Max(s => s.Rps));
        double maxLat = Math.Max(1, samples.Max(s => s.LatencyP95));
        int n = samples.Count;

        // Lưới ngang
        for (int g = 1; g < 4; g++)
        {
            double y = h * g / 4.0;
            ChartCanvas.Children.Add(new Line
            {
                X1 = 0, X2 = w, Y1 = y, Y2 = y,
                Stroke = new SolidColorBrush(Color.FromRgb(0x33, 0x41, 0x55)),
                StrokeThickness = 0.5
            });
        }

        var rpsLine = BuildPolyline(samples, n, w, h, maxRps, s => s.Rps, Color.FromRgb(0x3B, 0x82, 0xF6));
        var latLine = BuildPolyline(samples, n, w, h, maxLat, s => s.LatencyP95, Color.FromRgb(0xF5, 0x9E, 0x0B));
        ChartCanvas.Children.Add(rpsLine);
        ChartCanvas.Children.Add(latLine);
    }

    private static Polyline BuildPolyline(List<LoadTestSample> samples, int n, double w, double h,
        double max, Func<LoadTestSample, double> sel, Color color)
    {
        var pl = new Polyline { Stroke = new SolidColorBrush(color), StrokeThickness = 2 };
        for (int i = 0; i < n; i++)
        {
            double x = (double)i / (n - 1) * w;
            double y = h - sel(samples[i]) / max * (h - 10) - 5;
            pl.Points.Add(new Point(x, y));
        }
        return pl;
    }
}
