using DeniaWeb.Models;

namespace DeniaWeb.Services.Reporting;

/// <summary>Tính điểm bảo mật tổng quan (0-100) và danh sách ưu tiên sửa.</summary>
public static class ScoreCalculator
{
    public static void Apply(ScanResult result)
    {
        int score = 100;
        foreach (var f in result.Findings)
            score -= f.Severity.Penalty();
        score = Math.Clamp(score, 0, 100);

        result.SecurityScore = score;
        result.Grade = score switch
        {
            >= 90 => "A",
            >= 80 => "B",
            >= 65 => "C",
            >= 50 => "D",
            _ => "F"
        };

        // Sắp xếp findings theo mức độ giảm dần để hiển thị ưu tiên.
        result.Findings.Sort((a, b) => b.Severity.CompareTo(a.Severity));
    }

    /// <summary>Danh sách ưu tiên sửa lỗi (chỉ lấy lỗi có thể hành động, bỏ Info).</summary>
    public static List<Finding> PriorityList(ScanResult result) =>
        result.Findings
            .Where(f => f.Severity >= Severity.Low)
            .OrderByDescending(f => f.Severity)
            .ToList();
}
