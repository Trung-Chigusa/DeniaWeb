namespace DeniaWeb.Models;

/// <summary>Một phát hiện bảo mật (lỗ hổng / cấu hình yếu / khuyến nghị).</summary>
public sealed class Finding
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];

    /// <summary>Tên module phát hiện (vd: "HTTP Headers", "TLS").</summary>
    public string Module { get; set; } = "";

    /// <summary>Tên lỗi ngắn gọn.</summary>
    public string Title { get; set; } = "";

    public Severity Severity { get; set; } = Severity.Info;

    /// <summary>URL / endpoint bị ảnh hưởng.</summary>
    public string AffectedUrl { get; set; } = "";

    /// <summary>Bằng chứng cụ thể (header thiếu, đoạn HTML, mã lỗi...).</summary>
    public string Evidence { get; set; } = "";

    /// <summary>Vì sao điều này nguy hiểm.</summary>
    public string Why { get; set; } = "";

    /// <summary>Cách sửa cụ thể.</summary>
    public string Remediation { get; set; } = "";

    /// <summary>Ví dụ cấu hình Nginx/Apache/ASP.NET (nếu có).</summary>
    public string? ConfigExample { get; set; }

    /// <summary>Mã OWASP Top 10 (vd: "A05:2021 - Security Misconfiguration").</summary>
    public string? OwaspMapping { get; set; }

    public DateTime DetectedAt { get; set; } = DateTime.Now;
}
