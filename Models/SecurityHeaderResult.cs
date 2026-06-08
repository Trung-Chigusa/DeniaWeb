namespace DeniaWeb.Models;

/// <summary>Kết quả đánh giá một HTTP security header.</summary>
public sealed class SecurityHeaderResult
{
    public string Name { get; set; } = "";
    public bool Present { get; set; }
    public string? Value { get; set; }

    /// <summary>Trạng thái: OK / Yếu / Thiếu.</summary>
    public string Status { get; set; } = "";
    public Severity Severity { get; set; } = Severity.Info;
    public string Note { get; set; } = "";
}
