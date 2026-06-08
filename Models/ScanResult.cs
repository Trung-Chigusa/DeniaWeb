namespace DeniaWeb.Models;

/// <summary>Toàn bộ kết quả của một phiên quét.</summary>
public sealed class ScanResult
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public string TargetUrl { get; set; } = "";
    public string Host { get; set; } = "";
    public DateTime StartedAt { get; set; } = DateTime.Now;
    public DateTime? FinishedAt { get; set; }
    public double DurationSeconds =>
        FinishedAt is null ? 0 : (FinishedAt.Value - StartedAt).TotalSeconds;

    public List<Finding> Findings { get; set; } = new();
    public List<SecurityHeaderResult> Headers { get; set; } = new();
    public List<string> Subdomains { get; set; } = new();

    /// <summary>Điểm bảo mật tổng quan 0-100.</summary>
    public int SecurityScore { get; set; } = 100;
    public string Grade { get; set; } = "A";

    public int CountBy(Severity s) => Findings.Count(f => f.Severity == s);

    public int CriticalCount => CountBy(Severity.Critical);
    public int HighCount => CountBy(Severity.High);
    public int MediumCount => CountBy(Severity.Medium);
    public int LowCount => CountBy(Severity.Low);
    public int InfoCount => CountBy(Severity.Info);
}
