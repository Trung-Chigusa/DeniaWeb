using System.Collections.ObjectModel;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using DeniaWeb.Models;
using DeniaWeb.Services;
using DeniaWeb.Services.LoadTesting;

namespace DeniaWeb.ViewModels;

public sealed partial class LoadTestViewModel : ObservableObject
{
    private readonly HttpClientProvider _http;
    private CancellationTokenSource? _cts;

    public LoadTestViewModel(HttpClientProvider http)
    {
        _http = http;
    }

    [ObservableProperty] private string url = "";
    [ObservableProperty] private string method = "GET";
    [ObservableProperty] private int targetRps = 50;
    [ObservableProperty] private int concurrency = 20;
    [ObservableProperty] private int durationSeconds = 30;
    [ObservableProperty] private int rampUpSeconds = 5;
    [ObservableProperty] private int timeoutSeconds = 10;
    [ObservableProperty] private string headers = "";
    [ObservableProperty] private string body = "";
    [ObservableProperty] private string contentType = "application/json";
    [ObservableProperty] private bool autoStopEnabled = true;
    [ObservableProperty] private double maxAvgLatencyMs = 5000;
    [ObservableProperty] private double max5xxRatePercent = 30;

    [ObservableProperty] private bool isRunning;
    [ObservableProperty] private string statusText = "Sẵn sàng.";

    // Số liệu realtime
    [ObservableProperty] private double currentRps;
    [ObservableProperty] private double p50;
    [ObservableProperty] private double p95;
    [ObservableProperty] private double p99;
    [ObservableProperty] private long total2xx;
    [ObservableProperty] private long total3xx;
    [ObservableProperty] private long total4xx;
    [ObservableProperty] private long total5xx;
    [ObservableProperty] private long timeouts;
    [ObservableProperty] private double throughputMbps;
    [ObservableProperty] private long totalRequests;

    public ObservableCollection<LoadTestSample> Samples { get; } = new();
    public ObservableCollection<string> LoadLogs { get; } = new();
    public LoadTestResult? LastResult { get; private set; }

    public string[] Methods { get; } = { "GET", "POST", "PUT", "DELETE", "HEAD", "PATCH" };

    public event Action? SamplesUpdated;
    public event Action? LogAppended;

    [RelayCommand]
    private void ApplyPreset(string preset)
    {
        var cfg = LoadTestConfig.Preset(preset, Url);
        TargetRps = cfg.TargetRps;
        Concurrency = cfg.Concurrency;
        DurationSeconds = cfg.DurationSeconds;
        RampUpSeconds = cfg.RampUpSeconds;
        StatusText = preset switch
        {
            "light" => "Áp dụng preset Nhẹ (50 RPS).",
            "medium" => "Áp dụng preset Vừa (200 RPS).",
            "heavy" => "Áp dụng preset Nặng (1000 RPS).",
            _ => "Tự nhập cấu hình."
        };
    }

    [RelayCommand(CanExecute = nameof(CanStart))]
    private async Task StartAsync()
    {
        if (string.IsNullOrWhiteSpace(Url) || !Uri.TryCreate(Url, UriKind.Absolute, out _))
        {
            StatusText = "URL không hợp lệ.";
            return;
        }

        Samples.Clear();
        LoadLogs.Clear();
        ResetMetrics();
        IsRunning = true;
        StartCommand.NotifyCanExecuteChanged();
        StatusText = "Đang chạy load test...";

        var cfg = new LoadTestConfig
        {
            Url = Url, Method = Method, TargetRps = TargetRps, Concurrency = Concurrency,
            DurationSeconds = DurationSeconds, RampUpSeconds = RampUpSeconds, TimeoutSeconds = TimeoutSeconds,
            Headers = Headers, Body = Body, ContentType = ContentType,
            AutoStopEnabled = AutoStopEnabled, MaxAvgLatencyMs = MaxAvgLatencyMs, Max5xxRatePercent = Max5xxRatePercent
        };

        _cts = new CancellationTokenSource();
        var engine = new LoadTestEngine(_http);
        try
        {
            LastResult = await engine.RunAsync(cfg,
                onSample: s => Dispatch(() =>
                {
                    Samples.Add(s);
                    CurrentRps = s.Rps; P50 = s.LatencyP50; P95 = s.LatencyP95; P99 = s.LatencyP99;
                    Total2xx = s.Count2xx; Total3xx = s.Count3xx; Total4xx = s.Count4xx; Total5xx = s.Count5xx;
                    Timeouts = s.Timeouts; ThroughputMbps = s.ThroughputMbps;
                    TotalRequests = s.Count2xx + s.Count3xx + s.Count4xx + s.Count5xx + s.Timeouts;
                    SamplesUpdated?.Invoke();
                }),
                onLog: m => Dispatch(() =>
                {
                    LoadLogs.Add($"[{DateTime.Now:HH:mm:ss}] {m}");
                    if (LoadLogs.Count > 500) LoadLogs.RemoveAt(0);
                    LogAppended?.Invoke();
                }),
                externalToken: _cts.Token);

            StatusText = LastResult.AutoStopped
                ? $"Đã tự dừng: {LastResult.AutoStopReason}"
                : $"Hoàn tất. {LastResult.TotalRequests} request, RPS TB {LastResult.AvgRps:F0}, p95 {LastResult.P95Ms:F0}ms.";
        }
        catch (OperationCanceledException)
        {
            StatusText = "Đã dừng load test.";
        }
        catch (Exception ex)
        {
            StatusText = "Lỗi: " + ex.Message;
        }
        finally
        {
            IsRunning = false;
            StartCommand.NotifyCanExecuteChanged();
        }
    }

    private bool CanStart() => !IsRunning;

    public void Stop() => _cts?.Cancel();

    private void ResetMetrics()
    {
        CurrentRps = P50 = P95 = P99 = ThroughputMbps = 0;
        Total2xx = Total3xx = Total4xx = Total5xx = Timeouts = TotalRequests = 0;
    }

    private static void Dispatch(Action a)
    {
        var app = Application.Current;
        if (app?.Dispatcher.CheckAccess() ?? true) a();
        else app.Dispatcher.Invoke(a);
    }
}
