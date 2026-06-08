namespace DeniaWeb.Models;

/// <summary>Cấu hình cho một phiên load test HTTP/HTTPS có kiểm soát.</summary>
public sealed class LoadTestConfig
{
    public string Url { get; set; } = "";
    public string Method { get; set; } = "GET";

    /// <summary>Mục tiêu request mỗi giây (0 = không giới hạn theo RPS, chỉ theo concurrency).</summary>
    public int TargetRps { get; set; } = 50;

    /// <summary>Số kết nối/worker song song.</summary>
    public int Concurrency { get; set; } = 20;

    public int DurationSeconds { get; set; } = 30;

    /// <summary>Thời gian tăng tải dần (giây).</summary>
    public int RampUpSeconds { get; set; } = 5;

    public int TimeoutSeconds { get; set; } = 10;

    public string Headers { get; set; } = "";
    public string Body { get; set; } = "";
    public string ContentType { get; set; } = "application/json";

    // Ngưỡng tự dừng an toàn
    public bool AutoStopEnabled { get; set; } = true;
    public double MaxAvgLatencyMs { get; set; } = 5000;
    public double Max5xxRatePercent { get; set; } = 30;
    public double MaxTimeoutRatePercent { get; set; } = 30;

    public static LoadTestConfig Preset(string name, string url) => name switch
    {
        "light" => new LoadTestConfig { Url = url, TargetRps = 50, Concurrency = 10, DurationSeconds = 30, RampUpSeconds = 3 },
        "medium" => new LoadTestConfig { Url = url, TargetRps = 200, Concurrency = 50, DurationSeconds = 60, RampUpSeconds = 10 },
        "heavy" => new LoadTestConfig { Url = url, TargetRps = 1000, Concurrency = 200, DurationSeconds = 60, RampUpSeconds = 15 },
        _ => new LoadTestConfig { Url = url }
    };
}
