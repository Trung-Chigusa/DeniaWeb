using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using DeniaWeb.Models;
using DeniaWeb.Services;
using DeniaWeb.Services.Reporting;
using Microsoft.Win32;

namespace DeniaWeb.ViewModels;

public sealed partial class MainViewModel : ObservableObject
{
    private readonly HttpClientProvider _http;
    private readonly ScanOrchestrator _orchestrator;
    private readonly PersistenceService _persistence;
    private CancellationTokenSource? _scanCts;

    public LoadTestViewModel LoadTest { get; }

    public MainViewModel()
    {
        _http = new HttpClientProvider();
        _orchestrator = new ScanOrchestrator(_http);
        _persistence = new PersistenceService();
        Profile = _persistence.LoadProfile();
        LoadTest = new LoadTestViewModel(_http);
        RefreshHistory();
        CpuInfo = $"{Environment.ProcessorCount} luồng logic khả dụng";
    }

    // ----- Điều hướng -----
    [ObservableProperty] private int selectedSection; // 0..6

    [RelayCommand]
    private void Navigate(string index)
    {
        if (int.TryParse(index, out var i)) SelectedSection = i;
    }

    // ----- Cấu hình -----
    [ObservableProperty] private ScanProfile profile;
    [ObservableProperty] private string targetUrl = "https://";
    public string CpuInfo { get; }

    public string[] Wordlists { get; } = { "light", "advanced" };

    // ----- Trạng thái quét -----
    [ObservableProperty] private bool isScanning;
    [ObservableProperty] private double progress;
    [ObservableProperty] private string statusText = "Sẵn sàng. Nhập URL và bấm Bắt đầu quét.";

    public ObservableCollection<Finding> Findings { get; } = new();
    public ObservableCollection<LogLine> Logs { get; } = new();
    public ObservableCollection<SecurityHeaderResult> HeaderResults { get; } = new();
    public ObservableCollection<string> Subdomains { get; } = new();
    public ObservableCollection<Finding> PriorityFindings { get; } = new();
    public ObservableCollection<ScanHistoryEntry> History { get; } = new();

    [ObservableProperty] private ScanResult? currentResult;

    // Dashboard counters
    [ObservableProperty] private int criticalCount;
    [ObservableProperty] private int highCount;
    [ObservableProperty] private int mediumCount;
    [ObservableProperty] private int lowCount;
    [ObservableProperty] private int infoCount;
    [ObservableProperty] private int securityScore = 100;
    [ObservableProperty] private string grade = "—";

    [RelayCommand(CanExecute = nameof(CanStartScan))]
    private async Task StartScanAsync()
    {
        if (!ScanTarget.TryParse(TargetUrl, out var target, out var error))
        {
            StatusText = error;
            MessageBox.Show(error, "URL không hợp lệ", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        Findings.Clear(); Logs.Clear(); HeaderResults.Clear();
        Subdomains.Clear(); PriorityFindings.Clear();
        CriticalCount = HighCount = MediumCount = LowCount = InfoCount = 0;
        SecurityScore = 100; Grade = "—"; Progress = 0;
        IsScanning = true;
        StartScanCommand.NotifyCanExecuteChanged();
        SelectedSection = 1; // chuyển sang tab Quét
        StatusText = $"Đang quét {target!.Host}...";

        _scanCts = new CancellationTokenSource();
        _persistence.SaveProfile(Profile);

        try
        {
            var result = await Task.Run(() => _orchestrator.RunAsync(
                target, Profile,
                onLog: (m, sev) => Dispatch(() =>
                {
                    Logs.Add(new LogLine(DateTime.Now, m, sev));
                    if (Logs.Count > 2000) Logs.RemoveAt(0);
                }),
                onFinding: f => Dispatch(() =>
                {
                    Findings.Add(f);
                    UpdateCounters(f);
                }),
                onProgress: p => Dispatch(() => Progress = p),
                token: _scanCts.Token), _scanCts.Token);

            CurrentResult = result;
            Dispatch(() =>
            {
                HeaderResults.Clear();
                foreach (var h in result.Headers) HeaderResults.Add(h);
                Subdomains.Clear();
                foreach (var s in result.Subdomains) Subdomains.Add(s);
                PriorityFindings.Clear();
                foreach (var f in ScoreCalculator.PriorityList(result)) PriorityFindings.Add(f);
                SecurityScore = result.SecurityScore;
                Grade = result.Grade;
            });

            _persistence.SaveHistory(result);
            RefreshHistory();
            StatusText = $"Hoàn tất. Điểm {result.SecurityScore}/100 (hạng {result.Grade}). {result.Findings.Count} phát hiện.";
            SelectedSection = 0; // về dashboard
        }
        catch (OperationCanceledException)
        {
            StatusText = "Đã DỪNG KHẨN CẤP toàn bộ quá trình quét.";
        }
        catch (Exception ex)
        {
            StatusText = "Lỗi khi quét: " + ex.Message;
            MessageBox.Show(ex.ToString(), "Lỗi", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            IsScanning = false;
            StartScanCommand.NotifyCanExecuteChanged();
        }
    }

    private bool CanStartScan() => !IsScanning;

    /// <summary>Nút DỪNG KHẨN CẤP: dừng cả quét và load test ngay lập tức.</summary>
    [RelayCommand]
    private void EmergencyStop()
    {
        _scanCts?.Cancel();
        LoadTest.Stop();
        StatusText = "⏹ ĐÃ KÍCH HOẠT DỪNG KHẨN CẤP.";
    }

    private void UpdateCounters(Finding f)
    {
        switch (f.Severity)
        {
            case Severity.Critical: CriticalCount++; break;
            case Severity.High: HighCount++; break;
            case Severity.Medium: MediumCount++; break;
            case Severity.Low: LowCount++; break;
            default: InfoCount++; break;
        }
    }

    // ----- Báo cáo -----
    [RelayCommand]
    private void ExportHtml() => Export("html");

    [RelayCommand]
    private void ExportJson() => Export("json");

    [RelayCommand]
    private void ExportPdf() => Export("pdf");

    private async void Export(string kind)
    {
        if (CurrentResult is null)
        {
            MessageBox.Show("Chưa có kết quả quét để xuất báo cáo.", "Thông báo", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var dlg = new SaveFileDialog
        {
            FileName = $"DeniaWeb_{CurrentResult.Host}_{DateTime.Now:yyyyMMdd_HHmm}.{kind}",
            Filter = kind switch
            {
                "html" => "HTML (*.html)|*.html",
                "json" => "JSON (*.json)|*.json",
                _ => "PDF (*.pdf)|*.pdf"
            }
        };
        if (dlg.ShowDialog() != true) return;

        try
        {
            switch (kind)
            {
                case "html": await HtmlReportGenerator.SaveAsync(CurrentResult, dlg.FileName); break;
                case "json": await JsonReportGenerator.SaveAsync(CurrentResult, dlg.FileName); break;
                case "pdf": await Task.Run(() => PdfReportGenerator.Save(CurrentResult, dlg.FileName)); break;
            }
            StatusText = $"Đã xuất báo cáo: {dlg.FileName}";
            if (MessageBox.Show("Đã xuất báo cáo. Mở file ngay?", "Hoàn tất",
                MessageBoxButton.YesNo, MessageBoxImage.Information) == MessageBoxResult.Yes)
                Process.Start(new ProcessStartInfo(dlg.FileName) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show("Không xuất được báo cáo: " + ex.Message, "Lỗi", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    // ----- Cấu hình -----
    [RelayCommand]
    private void SaveProfile()
    {
        _persistence.SaveProfile(Profile);
        StatusText = "Đã lưu cấu hình.";
    }

    [RelayCommand]
    private void ResetProfile()
    {
        Profile = new ScanProfile();
        StatusText = "Đã đặt lại cấu hình mặc định.";
    }

    [RelayCommand]
    private void OpenDataFolder()
        => Process.Start(new ProcessStartInfo(_persistence.BaseDir) { UseShellExecute = true });

    // ----- Lịch sử -----
    [RelayCommand]
    private void RefreshHistory()
    {
        History.Clear();
        foreach (var e in _persistence.ListHistory()) History.Add(e);
    }

    [RelayCommand]
    private void LoadHistory(ScanHistoryEntry? entry)
    {
        if (entry is null) return;
        var r = _persistence.LoadHistory(entry.FilePath);
        if (r is null) { StatusText = "Không đọc được file lịch sử."; return; }

        CurrentResult = r;
        Findings.Clear(); HeaderResults.Clear(); Subdomains.Clear(); PriorityFindings.Clear();
        CriticalCount = HighCount = MediumCount = LowCount = InfoCount = 0;
        foreach (var f in r.Findings) { Findings.Add(f); UpdateCounters(f); }
        foreach (var h in r.Headers) HeaderResults.Add(h);
        foreach (var s in r.Subdomains) Subdomains.Add(s);
        foreach (var f in ScoreCalculator.PriorityList(r)) PriorityFindings.Add(f);
        SecurityScore = r.SecurityScore; Grade = r.Grade;
        TargetUrl = r.TargetUrl;
        StatusText = $"Đã tải lịch sử: {entry.Host} ({entry.When:dd/MM/yyyy HH:mm}).";
        SelectedSection = 0;
    }

    private static void Dispatch(Action a)
    {
        var app = Application.Current;
        if (app?.Dispatcher.CheckAccess() ?? true) a();
        else app.Dispatcher.Invoke(a);
    }
}
