namespace DeniaWeb.Models;

/// <summary>Một điểm dữ liệu theo thời gian của load test (mỗi ~1 giây).</summary>
public sealed class LoadTestSample
{
    public double ElapsedSeconds { get; set; }
    public double Rps { get; set; }
    public double LatencyP50 { get; set; }
    public double LatencyP95 { get; set; }
    public double LatencyP99 { get; set; }
    public long Count2xx { get; set; }
    public long Count3xx { get; set; }
    public long Count4xx { get; set; }
    public long Count5xx { get; set; }
    public long Timeouts { get; set; }
    public double ThroughputMbps { get; set; }
    public int ActiveWorkers { get; set; }
}

/// <summary>Kết quả tổng hợp của một phiên load test.</summary>
public sealed class LoadTestResult
{
    public string Url { get; set; } = "";
    public string Method { get; set; } = "GET";
    public DateTime StartedAt { get; set; } = DateTime.Now;
    public double DurationSeconds { get; set; }

    public long TotalRequests { get; set; }
    public long Total2xx { get; set; }
    public long Total3xx { get; set; }
    public long Total4xx { get; set; }
    public long Total5xx { get; set; }
    public long TotalTimeouts { get; set; }
    public long TotalErrors { get; set; }
    public long Rate429 { get; set; }

    public double AvgRps { get; set; }
    public double PeakRps { get; set; }
    public double AvgLatencyMs { get; set; }
    public double P50Ms { get; set; }
    public double P95Ms { get; set; }
    public double P99Ms { get; set; }
    public double MaxLatencyMs { get; set; }
    public double TotalMbTransferred { get; set; }

    public bool AutoStopped { get; set; }
    public string AutoStopReason { get; set; } = "";

    public List<LoadTestSample> Samples { get; } = new();
}
