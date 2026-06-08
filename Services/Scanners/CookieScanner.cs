using DeniaWeb.Models;

namespace DeniaWeb.Services.Scanners;

/// <summary>Module 3: Kiểm tra thuộc tính bảo mật của cookie.</summary>
public sealed class CookieScanner : ISecurityScanner
{
    public string ModuleName => "Cookie / Session";
    public bool IsEnabled(ScanProfile p) => p.CheckCookies;

    public async Task RunAsync(ScanContext ctx)
    {
        await ctx.EnsurePrimaryAsync();
        if (ctx.PrimaryResponse is null) return;

        if (!ctx.PrimaryResponse.Headers.TryGetValues("Set-Cookie", out var cookies))
        {
            ctx.Log("Trang chính không đặt cookie nào.", Severity.Info);
            return;
        }

        bool isHttps = ctx.Target.Scheme == "https";
        foreach (var raw in cookies)
        {
            var name = raw.Split('=')[0].Trim();
            var lower = raw.ToLowerInvariant();
            bool secure = lower.Contains("secure");
            bool httpOnly = lower.Contains("httponly");
            bool sameSite = lower.Contains("samesite");
            bool isSession = name.ToLowerInvariant().Contains("sess") ||
                             name.ToLowerInvariant().Contains("auth") ||
                             name.ToLowerInvariant().Contains("token") ||
                             name.ToLowerInvariant().Contains("jsessionid") ||
                             name.ToLowerInvariant().Contains(".aspnet");

            var problems = new List<string>();
            if (isHttps && !secure) problems.Add("thiếu Secure");
            if (!httpOnly) problems.Add("thiếu HttpOnly");
            if (!sameSite) problems.Add("thiếu SameSite");

            if (problems.Count == 0)
            {
                ctx.Log($"Cookie '{name}' có đủ Secure/HttpOnly/SameSite.", Severity.Info);
                continue;
            }

            var sev = isSession
                ? (problems.Count >= 2 ? Severity.High : Severity.Medium)
                : Severity.Low;

            ctx.Report(new Finding
            {
                Module = ModuleName,
                Title = $"Cookie '{name}' cấu hình lỏng ({string.Join(", ", problems)})",
                Severity = sev,
                AffectedUrl = ctx.Target.BaseUri.ToString(),
                Evidence = $"Set-Cookie: {Truncate(raw, 200)}",
                Why = BuildWhy(problems, isSession),
                Remediation = $"Đặt cookie '{name}' với các thuộc tính: " +
                              (isHttps ? "Secure; " : "") + "HttpOnly; SameSite=Lax (hoặc Strict cho cookie nhạy cảm).",
                ConfigExample = "ASP.NET Core:\n  options.Cookie.HttpOnly = true;\n  options.Cookie.SecurePolicy = CookieSecurePolicy.Always;\n  options.Cookie.SameSite = SameSiteMode.Lax;\n\nPHP:\n  session.cookie_secure = 1\n  session.cookie_httponly = 1\n  session.cookie_samesite = \"Lax\"",
                OwaspMapping = "A05:2021 - Security Misconfiguration / A07:2021 - Identification and Authentication Failures"
            });
        }
    }

    private static string BuildWhy(List<string> problems, bool isSession)
    {
        var parts = new List<string>();
        if (problems.Contains("thiếu Secure")) parts.Add("Không có Secure: cookie có thể bị gửi qua HTTP và bị nghe lén.");
        if (problems.Contains("thiếu HttpOnly")) parts.Add("Không có HttpOnly: JavaScript (XSS) có thể đọc cookie, dễ bị đánh cắp phiên.");
        if (problems.Contains("thiếu SameSite")) parts.Add("Không có SameSite: dễ bị tấn công CSRF qua request từ site khác.");
        if (isSession) parts.Add("Đây là cookie phiên/xác thực nên rủi ro cao hơn.");
        return string.Join(" ", parts);
    }

    private static string Truncate(string s, int n) => s.Length <= n ? s : s[..n] + "...";
}
