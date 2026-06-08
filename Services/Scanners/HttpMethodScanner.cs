using System.Net.Http;
using DeniaWeb.Models;

namespace DeniaWeb.Services.Scanners;

/// <summary>Module 9: Kiểm tra các phương thức HTTP nguy hiểm.</summary>
public sealed class HttpMethodScanner : ISecurityScanner
{
    public string ModuleName => "HTTP Methods";
    public bool IsEnabled(ScanProfile p) => p.CheckHttpMethods;

    public async Task RunAsync(ScanContext ctx)
    {
        // Lấy danh sách method qua OPTIONS (Allow header)
        string allow = "";
        try
        {
            using var opt = new HttpRequestMessage(HttpMethod.Options, ctx.Target.BaseUri);
            using var resp = await ctx.HttpNoRedirect.SendAsync(opt, ctx.Token);
            if (resp.Content.Headers.Allow.Count > 0)
                allow = string.Join(", ", resp.Content.Headers.Allow);
            else if (resp.Headers.TryGetValues("Allow", out var v))
                allow = string.Join(", ", v);
            ctx.Log($"OPTIONS Allow: {(allow == "" ? "(không khai báo)" : allow)}", Severity.Info);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { ctx.Log($"OPTIONS lỗi: {ex.Message}", Severity.Info); }

        await ProbeMethod(ctx, "TRACE", Severity.High,
            "TRACE bật có thể bị lợi dụng cho Cross-Site Tracing (XST) để đọc thông tin nhạy cảm trong header.",
            "Tắt phương thức TRACE trên web server.",
            "Apache:\n  TraceEnable off\n\nNginx: TRACE mặc định không hỗ trợ; chặn ở reverse proxy nếu cần.");

        await ProbeMethod(ctx, "PUT", Severity.High,
            "PUT mở bất thường có thể cho phép tải/ghi đè file lên máy chủ.",
            "Tắt PUT trừ khi API thực sự cần; nếu cần, bắt buộc xác thực & phân quyền chặt.",
            null);

        await ProbeMethod(ctx, "DELETE", Severity.High,
            "DELETE mở bất thường có thể cho phép xoá tài nguyên trái phép.",
            "Tắt DELETE trừ khi API cần; bắt buộc xác thực & phân quyền.",
            null);
    }

    private async Task ProbeMethod(ScanContext ctx, string method, Severity sev, string why, string fix, string? cfg)
    {
        try
        {
            using var req = new HttpRequestMessage(new HttpMethod(method), ctx.Target.BaseUri);
            using var resp = await ctx.HttpNoRedirect.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ctx.Token);
            int code = (int)resp.StatusCode;

            bool enabled = method == "TRACE"
                ? code == 200
                : code is 200 or 201 or 204; // PUT/DELETE thành công bất thường

            if (enabled)
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = $"Phương thức {method} đang bật / phản hồi bất thường",
                    Severity = sev,
                    AffectedUrl = ctx.Target.BaseUri.ToString(),
                    Evidence = $"{method} {ctx.Target.BaseUri} -> {code} {resp.StatusCode}",
                    Why = why,
                    Remediation = fix,
                    ConfigExample = cfg,
                    OwaspMapping = "A05:2021 - Security Misconfiguration"
                });
            }
            else
            {
                ctx.Log($"{method} -> {code} (không bật).", Severity.Info);
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { ctx.Log($"{method} lỗi: {ex.Message}", Severity.Info); }
    }
}
