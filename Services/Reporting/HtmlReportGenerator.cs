using System.IO;
using System.Net;
using System.Text;
using DeniaWeb.Models;

namespace DeniaWeb.Services.Reporting;

/// <summary>Xuất báo cáo HTML (tiếng Việt) với giao diện rõ ràng.</summary>
public static class HtmlReportGenerator
{
    public static async Task SaveAsync(ScanResult r, string path)
    {
        await File.WriteAllTextAsync(path, Build(r), Encoding.UTF8);
    }

    public static string Build(ScanResult r)
    {
        var sb = new StringBuilder();
        var priority = ScoreCalculator.PriorityList(r);

        sb.Append($@"<!DOCTYPE html>
<html lang=""vi""><head><meta charset=""utf-8"">
<meta name=""viewport"" content=""width=device-width, initial-scale=1"">
<title>Báo cáo bảo mật - {E(r.Host)}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; margin:0; background:#0f172a; color:#e2e8f0; }}
  .wrap {{ max-width: 1100px; margin: 0 auto; padding: 32px 20px; }}
  header {{ display:flex; align-items:center; gap:16px; border-bottom:2px solid #1e293b; padding-bottom:20px; }}
  h1 {{ font-size: 26px; margin:0; }}
  .sub {{ color:#94a3b8; font-size:14px; }}
  .cards {{ display:flex; gap:16px; flex-wrap:wrap; margin:24px 0; }}
  .card {{ background:#1e293b; border-radius:14px; padding:18px 22px; flex:1; min-width:150px; }}
  .score {{ font-size:46px; font-weight:700; }}
  .grade {{ font-size:20px; }}
  .pill {{ display:inline-block; padding:3px 10px; border-radius:999px; font-size:12px; font-weight:700; color:#fff; }}
  table {{ width:100%; border-collapse:collapse; margin-top:10px; }}
  th,td {{ text-align:left; padding:10px 12px; border-bottom:1px solid #1e293b; vertical-align:top; font-size:14px; }}
  th {{ color:#94a3b8; font-weight:600; }}
  .finding {{ background:#1e293b; border-radius:12px; padding:18px; margin-bottom:16px; border-left:6px solid #475569; }}
  .finding h3 {{ margin:0 0 8px; font-size:17px; }}
  .meta {{ color:#94a3b8; font-size:13px; margin-bottom:10px; }}
  .label {{ color:#94a3b8; font-weight:600; }}
  pre {{ background:#0b1220; padding:12px; border-radius:8px; overflow:auto; font-size:12.5px; white-space:pre-wrap; word-break:break-word; }}
  h2 {{ margin-top:36px; border-bottom:1px solid #1e293b; padding-bottom:8px; }}
  .muted {{ color:#64748b; }}
</style></head><body><div class=""wrap"">");

        sb.Append($@"<header>
  <div>
    <h1>DeniaWeb — Báo cáo kiểm tra bảo mật</h1>
    <div class=""sub"">Mục tiêu: <b>{E(r.TargetUrl)}</b> · Host: {E(r.Host)} · {r.StartedAt:dd/MM/yyyy HH:mm} · Thời lượng: {r.DurationSeconds:F1}s</div>
  </div>
</header>");

        var scoreColor = r.SecurityScore >= 80 ? "#10B981" : r.SecurityScore >= 50 ? "#F59E0B" : "#EF4444";
        sb.Append($@"<div class=""cards"">
  <div class=""card""><div class=""label"">Điểm bảo mật</div><div class=""score"" style=""color:{scoreColor}"">{r.SecurityScore}<span style=""font-size:18px;color:#64748b"">/100</span></div><div class=""grade"">Xếp hạng: <b>{r.Grade}</b></div></div>
  <div class=""card""><div class=""label"">Nghiêm trọng</div><div class=""score"" style=""color:#B91C1C"">{r.CriticalCount}</div></div>
  <div class=""card""><div class=""label"">Cao</div><div class=""score"" style=""color:#EF4444"">{r.HighCount}</div></div>
  <div class=""card""><div class=""label"">Trung bình</div><div class=""score"" style=""color:#F59E0B"">{r.MediumCount}</div></div>
  <div class=""card""><div class=""label"">Thấp</div><div class=""score"" style=""color:#10B981"">{r.LowCount}</div></div>
</div>");

        // Ưu tiên sửa
        sb.Append(@"<h2>Danh sách ưu tiên sửa lỗi</h2>");
        if (priority.Count == 0)
            sb.Append(@"<p class=""muted"">Không có lỗi cần ưu tiên. Tốt!</p>");
        else
        {
            sb.Append(@"<table><tr><th>#</th><th>Mức độ</th><th>Lỗi</th><th>Module</th><th>OWASP</th></tr>");
            int i = 1;
            foreach (var f in priority)
                sb.Append($@"<tr><td>{i++}</td><td><span class=""pill"" style=""background:{f.Severity.ToColor()}"">{f.Severity.ToVietnamese()}</span></td><td>{E(f.Title)}</td><td>{E(f.Module)}</td><td>{E(f.OwaspMapping ?? "")}</td></tr>");
            sb.Append("</table>");
        }

        // Header table
        if (r.Headers.Count > 0)
        {
            sb.Append(@"<h2>HTTP Security Headers</h2><table><tr><th>Header</th><th>Trạng thái</th><th>Giá trị</th></tr>");
            foreach (var h in r.Headers)
                sb.Append($@"<tr><td>{E(h.Name)}</td><td><span class=""pill"" style=""background:{h.Severity.ToColor()}"">{E(h.Status)}</span></td><td><code>{E(h.Value ?? "(không có)")}</code></td></tr>");
            sb.Append("</table>");
        }

        // Subdomains
        if (r.Subdomains.Count > 0)
        {
            sb.Append($@"<h2>Subdomain phát hiện ({r.Subdomains.Count})</h2><pre>{E(string.Join("\n", r.Subdomains))}</pre>");
        }

        // Chi tiết findings
        sb.Append(@"<h2>Chi tiết phát hiện</h2>");
        foreach (var f in r.Findings)
        {
            sb.Append($@"<div class=""finding"" style=""border-left-color:{f.Severity.ToColor()}"">
  <h3>{E(f.Title)}</h3>
  <div class=""meta""><span class=""pill"" style=""background:{f.Severity.ToColor()}"">{f.Severity.ToVietnamese()}</span> · {E(f.Module)} · {E(f.AffectedUrl)}</div>
  <p><span class=""label"">Vì sao nguy hiểm:</span> {E(f.Why)}</p>
  <p><span class=""label"">Bằng chứng:</span></p><pre>{E(f.Evidence)}</pre>
  <p><span class=""label"">Cách sửa:</span> {E(f.Remediation)}</p>");
            if (!string.IsNullOrWhiteSpace(f.ConfigExample))
                sb.Append($@"<p class=""label"">Ví dụ cấu hình:</p><pre>{E(f.ConfigExample)}</pre>");
            if (!string.IsNullOrWhiteSpace(f.OwaspMapping))
                sb.Append($@"<p><span class=""label"">OWASP:</span> {E(f.OwaspMapping)}</p>");
            sb.Append("</div>");
        }

        sb.Append($@"<p class=""muted"" style=""margin-top:40px"">Tạo bởi DeniaWeb · Công cụ kiểm tra bảo mật được cấp phép · {DateTime.Now:dd/MM/yyyy HH:mm}</p>");
        sb.Append("</div></body></html>");
        return sb.ToString();
    }

    private static string E(string s) => WebUtility.HtmlEncode(s ?? "");
}
