using System.Net.Http;
using DeniaWeb.Models;

namespace DeniaWeb.Services.Scanners;

/// <summary>
/// Module 6: Phát hiện dấu hiệu XSS phản xạ một cách AN TOÀN.
/// Chỉ kiểm tra xem payload có bị phản hồi nguyên văn (chưa mã hoá) hay không.
/// Không đánh cắp cookie, không thực thi mã.
/// </summary>
public sealed class XssScanner : ISecurityScanner
{
    public string ModuleName => "XSS phản xạ";
    public bool IsEnabled(ScanProfile p) => p.CheckXss;

    private static readonly string[] Params =
        { "q", "search", "keyword", "name", "s", "query", "term", "kw" };

    public async Task RunAsync(ScanContext ctx)
    {
        var marker = "dwx" + Guid.NewGuid().ToString("N")[..6];
        // Payload mang ký tự đặc biệt để kiểm tra mã hoá đầu ra; không nhằm thực thi.
        var probe = $"{marker}<\"'>";

        var sem = new SemaphoreSlim(ctx.Profile.MaxConcurrency);
        var tasks = Params.Select(async p =>
        {
            await sem.WaitAsync(ctx.Token);
            try { await ProbeParam(ctx, p, probe, marker); }
            finally { sem.Release(); }
        });
        await Task.WhenAll(tasks);
    }

    private async Task ProbeParam(ScanContext ctx, string param, string probe, string marker)
    {
        try
        {
            var ub = new UriBuilder(ctx.Target.BaseUri);
            var qpart = $"{param}={Uri.EscapeDataString(probe)}";
            ub.Query = string.IsNullOrEmpty(ub.Query) ? qpart : ub.Query.TrimStart('?') + "&" + qpart;
            var uri = ub.Uri;

            if (!ctx.Target.InScope(uri)) return;

            using var resp = await ctx.Http.GetAsync(uri, ctx.Token);
            var ct = resp.Content.Headers.ContentType?.MediaType ?? "";
            if (!ct.Contains("html") && ct != "") return;
            var body = await resp.Content.ReadAsStringAsync(ctx.Token);

            if (!body.Contains(marker, StringComparison.Ordinal)) return; // không phản xạ

            // Phản xạ NGUYÊN VĂN các ký tự đặc biệt -> nghi vấn XSS
            bool unencoded = body.Contains(probe, StringComparison.Ordinal);

            if (unencoded)
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = $"Nghi vấn XSS phản xạ tại tham số '{param}'",
                    Severity = Severity.High,
                    AffectedUrl = uri.ToString(),
                    Evidence = $"Gửi {param}={probe}\nPhản hồi chứa nguyên văn (chưa mã hoá HTML) chuỗi: {probe}",
                    Why = "Dữ liệu người dùng được phản hồi vào HTML mà không mã hoá. Kẻ tấn công có thể chèn mã thực thi trong trình duyệt nạn nhân (XSS).",
                    Remediation = "Mã hoá đầu ra theo ngữ cảnh (HTML/attribute/JS). Dùng template tự động escape; thêm CSP làm lớp phòng thủ.",
                    ConfigExample = "ASP.NET Core: Razor tự escape @Model.Value. Tránh Html.Raw với dữ liệu người dùng.\nThêm CSP: default-src 'self';",
                    OwaspMapping = "A03:2021 - Injection (XSS)"
                });
            }
            else
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = $"Tham số '{param}' phản xạ giá trị (đã mã hoá)",
                    Severity = Severity.Info,
                    AffectedUrl = uri.ToString(),
                    Evidence = $"Giá trị được phản hồi nhưng các ký tự đặc biệt đã được mã hoá — không thấy dấu hiệu XSS.",
                    Why = "Mang tính tham khảo: dữ liệu được phản chiếu nhưng đã escape đúng.",
                    Remediation = "Tiếp tục đảm bảo mã hoá đầu ra ở mọi điểm phản chiếu.",
                    OwaspMapping = "A03:2021 - Injection (XSS)"
                });
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            ctx.Log($"XSS probe '{param}' lỗi: {ex.Message}", Severity.Info);
        }
    }
}
