namespace DeniaWeb.Models;

/// <summary>Hồ sơ cấu hình quét (lưu/đọc từ JSON).</summary>
public sealed class ScanProfile
{
    public string Name { get; set; } = "Mặc định";

    public bool CheckHeaders { get; set; } = true;
    public bool CheckTls { get; set; } = true;
    public bool CheckCookies { get; set; } = true;
    public bool CheckCors { get; set; } = true;
    public bool CheckForms { get; set; } = true;
    public bool CheckXss { get; set; } = true;
    public bool CheckSqli { get; set; } = true;
    public bool CheckDirectoryExposure { get; set; } = true;
    public bool CheckHttpMethods { get; set; } = true;
    public bool CheckRateLimit { get; set; } = true;
    public bool DiscoverSubdomains { get; set; } = true;
    public bool TestLoginLockout { get; set; } = true;

    /// <summary>Bộ từ điển directory: "light" hoặc "advanced".</summary>
    public string Wordlist { get; set; } = "light";

    /// <summary>Số luồng tối đa cho các tác vụ HTTP song song.</summary>
    public int MaxConcurrency { get; set; } = 32;

    public int RequestTimeoutSeconds { get; set; } = 15;
    public int MaxRetries { get; set; } = 2;

    /// <summary>Số lần thử đăng nhập tối đa khi kiểm tra lockout/rate-limit (kiểm soát).</summary>
    public int LoginAttemptBudget { get; set; } = 15;

    public string UserAgent { get; set; } =
        "DeniaWeb/1.0 (Trinh kiem tra bao mat duoc cap phep)";
}
