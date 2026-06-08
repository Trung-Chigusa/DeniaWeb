using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using DeniaWeb.Models;

namespace DeniaWeb.Services.Reporting;

/// <summary>Xuất báo cáo JSON.</summary>
public static class JsonReportGenerator
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() }
    };

    public static async Task SaveAsync(ScanResult result, string path)
    {
        var dto = new
        {
            ungDung = "DeniaWeb",
            phienBan = "1.0",
            mucTieu = result.TargetUrl,
            host = result.Host,
            batDau = result.StartedAt,
            ketThuc = result.FinishedAt,
            thoiGianGiay = result.DurationSeconds,
            diemBaoMat = result.SecurityScore,
            hang = result.Grade,
            thongKe = new
            {
                nghiemTrong = result.CriticalCount,
                cao = result.HighCount,
                trungBinh = result.MediumCount,
                thap = result.LowCount,
                thongTin = result.InfoCount
            },
            subdomain = result.Subdomains,
            header = result.Headers,
            phatHien = result.Findings.Select(f => new
            {
                f.Id,
                module = f.Module,
                tenLoi = f.Title,
                mucDo = f.Severity.ToVietnamese(),
                mucDoEnum = f.Severity.ToString(),
                urlAnhHuong = f.AffectedUrl,
                bangChung = f.Evidence,
                viSaoNguyHiem = f.Why,
                cachSua = f.Remediation,
                viDuCauHinh = f.ConfigExample,
                owasp = f.OwaspMapping
            })
        };

        await File.WriteAllTextAsync(path, JsonSerializer.Serialize(dto, Options));
    }
}
