using System.Net.Http;
using DeniaWeb.Models;

namespace DeniaWeb.Services.Scanners;

/// <summary>Module 1: Kiểm tra các HTTP security header.</summary>
public sealed class SecurityHeadersScanner : ISecurityScanner
{
    public string ModuleName => "HTTP Security Headers";
    public bool IsEnabled(ScanProfile p) => p.CheckHeaders;

    public async Task RunAsync(ScanContext ctx)
    {
        await ctx.EnsurePrimaryAsync();
        if (ctx.PrimaryResponse is null) return;

        var headers = CollectHeaders(ctx.PrimaryResponse);
        bool isHttps = ctx.Target.Scheme == "https";
        var results = new List<SecurityHeaderResult>();

        results.Add(EvalHsts(headers, isHttps, ctx));
        results.Add(EvalCsp(headers, ctx));
        results.Add(EvalXFrame(headers, ctx));
        results.Add(EvalXContentType(headers, ctx));
        results.Add(EvalReferrer(headers, ctx));
        results.Add(EvalPermissions(headers, ctx));
        results.Add(EvalCacheControl(headers, ctx));

        // Header lộ thông tin
        EvalInfoLeak(headers, ctx);

        ctx.HeaderResults.AddRange(results);
        ctx.Log($"Đã kiểm tra {results.Count} security header.", Severity.Info);
    }

    private static Dictionary<string, string> CollectHeaders(HttpResponseMessage resp)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in resp.Headers)
            dict[h.Key] = string.Join(", ", h.Value);
        foreach (var h in resp.Content.Headers)
            dict[h.Key] = string.Join(", ", h.Value);
        return dict;
    }

    private SecurityHeaderResult EvalHsts(Dictionary<string, string> h, bool isHttps, ScanContext ctx)
    {
        const string name = "Strict-Transport-Security";
        if (!h.TryGetValue(name, out var v))
        {
            if (isHttps)
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "Thiếu header HSTS (Strict-Transport-Security)",
                    Severity = Severity.Medium,
                    AffectedUrl = ctx.Target.BaseUri.ToString(),
                    Evidence = "Phản hồi HTTPS không có header Strict-Transport-Security.",
                    Why = "Không có HSTS, trình duyệt vẫn có thể bị ép về HTTP và bị tấn công SSL stripping / man-in-the-middle.",
                    Remediation = "Bật HSTS với max-age tối thiểu 6 tháng, kèm includeSubDomains nếu phù hợp.",
                    ConfigExample = "Nginx:\n  add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n\nASP.NET Core:\n  app.UseHsts();",
                    OwaspMapping = "A05:2021 - Security Misconfiguration"
                });
            return new SecurityHeaderResult { Name = name, Present = false, Status = isHttps ? "Thiếu" : "Không áp dụng (HTTP)", Severity = isHttps ? Severity.Medium : Severity.Info };
        }

        var maxAge = ParseMaxAge(v);
        if (maxAge < 15768000)
        {
            ctx.Report(new Finding
            {
                Module = ModuleName,
                Title = "HSTS max-age quá ngắn",
                Severity = Severity.Low,
                AffectedUrl = ctx.Target.BaseUri.ToString(),
                Evidence = $"Strict-Transport-Security: {v}",
                Why = "max-age ngắn làm giảm hiệu quả bảo vệ chống SSL stripping.",
                Remediation = "Tăng max-age lên tối thiểu 15768000 (6 tháng), khuyến nghị 31536000 (1 năm).",
                OwaspMapping = "A05:2021 - Security Misconfiguration"
            });
            return new SecurityHeaderResult { Name = name, Present = true, Value = v, Status = "Yếu", Severity = Severity.Low, Note = "max-age quá ngắn" };
        }
        return new SecurityHeaderResult { Name = name, Present = true, Value = v, Status = "OK", Severity = Severity.Info };
    }

    private SecurityHeaderResult EvalCsp(Dictionary<string, string> h, ScanContext ctx)
    {
        const string name = "Content-Security-Policy";
        if (!h.TryGetValue(name, out var v))
        {
            ctx.Report(new Finding
            {
                Module = ModuleName,
                Title = "Thiếu Content-Security-Policy (CSP)",
                Severity = Severity.Medium,
                AffectedUrl = ctx.Target.BaseUri.ToString(),
                Evidence = "Không có header Content-Security-Policy.",
                Why = "Thiếu CSP làm tăng rủi ro XSS và injection: trình duyệt không có chính sách giới hạn nguồn script/style.",
                Remediation = "Khai báo CSP chặt: chỉ cho phép nguồn tin cậy, tránh 'unsafe-inline'.",
                ConfigExample = "Nginx:\n  add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'self'\" always;",
                OwaspMapping = "A05:2021 - Security Misconfiguration"
            });
            return new SecurityHeaderResult { Name = name, Present = false, Status = "Thiếu", Severity = Severity.Medium };
        }

        var lower = v.ToLowerInvariant();
        if (lower.Contains("unsafe-inline") || lower.Contains("unsafe-eval") || lower.Contains("default-src *") || lower.Contains("script-src *"))
        {
            ctx.Report(new Finding
            {
                Module = ModuleName,
                Title = "CSP yếu (cho phép unsafe-inline / wildcard)",
                Severity = Severity.Medium,
                AffectedUrl = ctx.Target.BaseUri.ToString(),
                Evidence = $"Content-Security-Policy: {v}",
                Why = "'unsafe-inline'/'unsafe-eval' hoặc wildcard '*' làm vô hiệu phần lớn khả năng chống XSS của CSP.",
                Remediation = "Loại bỏ unsafe-inline/unsafe-eval, dùng nonce hoặc hash cho script nội tuyến; thay '*' bằng danh sách nguồn cụ thể.",
                OwaspMapping = "A05:2021 - Security Misconfiguration"
            });
            return new SecurityHeaderResult { Name = name, Present = true, Value = v, Status = "Yếu", Severity = Severity.Medium, Note = "Có unsafe-inline/wildcard" };
        }
        return new SecurityHeaderResult { Name = name, Present = true, Value = v, Status = "OK", Severity = Severity.Info };
    }

    private SecurityHeaderResult EvalXFrame(Dictionary<string, string> h, ScanContext ctx)
    {
        const string name = "X-Frame-Options";
        bool hasFrameAncestors = h.TryGetValue("Content-Security-Policy", out var csp) &&
                                 csp.ToLowerInvariant().Contains("frame-ancestors");
        if (!h.ContainsKey(name) && !hasFrameAncestors)
        {
            ctx.Report(new Finding
            {
                Module = ModuleName,
                Title = "Thiếu chống clickjacking (X-Frame-Options / frame-ancestors)",
                Severity = Severity.Medium,
                AffectedUrl = ctx.Target.BaseUri.ToString(),
                Evidence = "Không có X-Frame-Options và CSP cũng không có frame-ancestors.",
                Why = "Trang có thể bị nhúng vào iframe của site khác để tấn công clickjacking.",
                Remediation = "Thêm X-Frame-Options: DENY hoặc SAMEORIGIN; tốt hơn dùng CSP frame-ancestors.",
                ConfigExample = "Nginx:\n  add_header X-Frame-Options \"SAMEORIGIN\" always;",
                OwaspMapping = "A05:2021 - Security Misconfiguration"
            });
            return new SecurityHeaderResult { Name = name, Present = false, Status = "Thiếu", Severity = Severity.Medium };
        }
        h.TryGetValue(name, out var v);
        return new SecurityHeaderResult { Name = name, Present = h.ContainsKey(name), Value = v, Status = "OK", Severity = Severity.Info, Note = hasFrameAncestors ? "Có frame-ancestors trong CSP" : "" };
    }

    private SecurityHeaderResult EvalXContentType(Dictionary<string, string> h, ScanContext ctx)
    {
        const string name = "X-Content-Type-Options";
        if (!h.TryGetValue(name, out var v) || !v.ToLowerInvariant().Contains("nosniff"))
        {
            ctx.Report(new Finding
            {
                Module = ModuleName,
                Title = "Thiếu X-Content-Type-Options: nosniff",
                Severity = Severity.Low,
                AffectedUrl = ctx.Target.BaseUri.ToString(),
                Evidence = v is null ? "Không có header." : $"X-Content-Type-Options: {v}",
                Why = "Không có nosniff, trình duyệt có thể suy đoán MIME type và thực thi nội dung sai cách (MIME sniffing).",
                Remediation = "Thêm header X-Content-Type-Options: nosniff.",
                ConfigExample = "Nginx:\n  add_header X-Content-Type-Options \"nosniff\" always;",
                OwaspMapping = "A05:2021 - Security Misconfiguration"
            });
            return new SecurityHeaderResult { Name = name, Present = v is not null, Value = v, Status = "Thiếu/Yếu", Severity = Severity.Low };
        }
        return new SecurityHeaderResult { Name = name, Present = true, Value = v, Status = "OK", Severity = Severity.Info };
    }

    private SecurityHeaderResult EvalReferrer(Dictionary<string, string> h, ScanContext ctx)
    {
        const string name = "Referrer-Policy";
        if (!h.TryGetValue(name, out var v))
        {
            ctx.Report(new Finding
            {
                Module = ModuleName,
                Title = "Thiếu Referrer-Policy",
                Severity = Severity.Low,
                AffectedUrl = ctx.Target.BaseUri.ToString(),
                Evidence = "Không có header Referrer-Policy.",
                Why = "Có thể rò rỉ URL nhạy cảm (chứa token/ID) sang site bên thứ ba qua header Referer.",
                Remediation = "Thêm Referrer-Policy: strict-origin-when-cross-origin (hoặc no-referrer).",
                ConfigExample = "Nginx:\n  add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
                OwaspMapping = "A05:2021 - Security Misconfiguration"
            });
            return new SecurityHeaderResult { Name = name, Present = false, Status = "Thiếu", Severity = Severity.Low };
        }
        return new SecurityHeaderResult { Name = name, Present = true, Value = v, Status = "OK", Severity = Severity.Info };
    }

    private SecurityHeaderResult EvalPermissions(Dictionary<string, string> h, ScanContext ctx)
    {
        const string name = "Permissions-Policy";
        if (!h.TryGetValue(name, out var v))
        {
            ctx.Report(new Finding
            {
                Module = ModuleName,
                Title = "Thiếu Permissions-Policy",
                Severity = Severity.Low,
                AffectedUrl = ctx.Target.BaseUri.ToString(),
                Evidence = "Không có header Permissions-Policy.",
                Why = "Không giới hạn các API nhạy cảm của trình duyệt (camera, micro, geolocation...) cho trang và iframe nhúng.",
                Remediation = "Khai báo Permissions-Policy tắt các tính năng không dùng.",
                ConfigExample = "Nginx:\n  add_header Permissions-Policy \"geolocation=(), camera=(), microphone=()\" always;",
                OwaspMapping = "A05:2021 - Security Misconfiguration"
            });
            return new SecurityHeaderResult { Name = name, Present = false, Status = "Thiếu", Severity = Severity.Low };
        }
        return new SecurityHeaderResult { Name = name, Present = true, Value = v, Status = "OK", Severity = Severity.Info };
    }

    private SecurityHeaderResult EvalCacheControl(Dictionary<string, string> h, ScanContext ctx)
    {
        const string name = "Cache-Control";
        h.TryGetValue(name, out var v);
        // Heuristic: nếu trang chính có vẻ là trang đăng nhập/nhạy cảm mà thiếu no-store -> cảnh báo.
        var html = ctx.PrimaryHtml.ToLowerInvariant();
        bool looksSensitive = html.Contains("type=\"password\"") || html.Contains("login") || html.Contains("đăng nhập");
        bool noStore = v is not null && v.ToLowerInvariant().Contains("no-store");
        if (looksSensitive && !noStore)
        {
            ctx.Report(new Finding
            {
                Module = ModuleName,
                Title = "Trang nhạy cảm thiếu Cache-Control: no-store",
                Severity = Severity.Low,
                AffectedUrl = ctx.Target.BaseUri.ToString(),
                Evidence = v is null ? "Không có Cache-Control." : $"Cache-Control: {v}",
                Why = "Trang đăng nhập/nhạy cảm có thể bị cache lại trên trình duyệt hoặc proxy, lộ dữ liệu.",
                Remediation = "Với trang nhạy cảm, đặt Cache-Control: no-store, no-cache, must-revalidate.",
                ConfigExample = "ASP.NET Core:\n  Response.Headers[\"Cache-Control\"] = \"no-store, no-cache, must-revalidate\";",
                OwaspMapping = "A05:2021 - Security Misconfiguration"
            });
            return new SecurityHeaderResult { Name = name, Present = v is not null, Value = v, Status = "Yếu (trang nhạy cảm)", Severity = Severity.Low };
        }
        return new SecurityHeaderResult { Name = name, Present = v is not null, Value = v, Status = v is null ? "Không bắt buộc" : "OK", Severity = Severity.Info };
    }

    private void EvalInfoLeak(Dictionary<string, string> h, ScanContext ctx)
    {
        foreach (var leak in new[] { "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version" })
        {
            if (h.TryGetValue(leak, out var v) && !string.IsNullOrWhiteSpace(v))
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = $"Lộ thông tin phiên bản qua header '{leak}'",
                    Severity = Severity.Low,
                    AffectedUrl = ctx.Target.BaseUri.ToString(),
                    Evidence = $"{leak}: {v}",
                    Why = "Lộ tên/phiên bản phần mềm giúp kẻ tấn công tra cứu lỗ hổng đã biết tương ứng.",
                    Remediation = $"Ẩn hoặc rút gọn header '{leak}'.",
                    ConfigExample = "Nginx:\n  server_tokens off;\n\nASP.NET Core (Kestrel):\n  options.AddServerHeader = false;",
                    OwaspMapping = "A05:2021 - Security Misconfiguration"
                });
            }
        }
    }

    private static long ParseMaxAge(string v)
    {
        foreach (var part in v.Split(';'))
        {
            var t = part.Trim();
            if (t.StartsWith("max-age", StringComparison.OrdinalIgnoreCase))
            {
                var eq = t.IndexOf('=');
                if (eq > 0 && long.TryParse(t[(eq + 1)..].Trim(), out var n)) return n;
            }
        }
        return 0;
    }
}
