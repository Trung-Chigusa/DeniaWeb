namespace DeniaWeb.Models;

/// <summary>Mức độ nghiêm trọng của một phát hiện bảo mật.</summary>
public enum Severity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public static class SeverityExtensions
{
    public static string ToVietnamese(this Severity s) => s switch
    {
        Severity.Info => "Thông tin",
        Severity.Low => "Thấp",
        Severity.Medium => "Trung bình",
        Severity.High => "Cao",
        Severity.Critical => "Nghiêm trọng",
        _ => s.ToString()
    };

    /// <summary>Mã màu (hex) dùng cho UI và báo cáo.</summary>
    public static string ToColor(this Severity s) => s switch
    {
        Severity.Info => "#3B82F6",
        Severity.Low => "#10B981",
        Severity.Medium => "#F59E0B",
        Severity.High => "#EF4444",
        Severity.Critical => "#B91C1C",
        _ => "#6B7280"
    };

    /// <summary>Điểm trừ khi tính điểm bảo mật tổng quan.</summary>
    public static int Penalty(this Severity s) => s switch
    {
        Severity.Info => 0,
        Severity.Low => 3,
        Severity.Medium => 8,
        Severity.High => 18,
        Severity.Critical => 30,
        _ => 0
    };
}
