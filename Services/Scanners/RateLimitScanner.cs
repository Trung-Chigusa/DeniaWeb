using System.Net;
using System.Net.Http;
using DeniaWeb.Models;

namespace DeniaWeb.Services.Scanners;

/// <summary>
/// Module 10: Kiểm tra endpoint có rate limit hay không bằng cách
/// gửi một loạt request CÓ KIỂM SOÁT và quan sát 429 Too Many Requests.
/// </summary>
public sealed class RateLimitScanner : ISecurityScanner
{
    public string ModuleName => "Rate Limit";
    public bool IsEnabled(ScanProfile p) => p.CheckRateLimit;

    private const int Burst = 30; // số request thử (kiểm soát)

    public async Task RunAsync(ScanContext ctx)
    {
        // Ưu tiên endpoint login nếu phát hiện, nếu không thì dùng trang chính.
        var targets = new List<Uri> { ctx.Target.BaseUri };
        foreach (var lf in ctx.LoginForms)
            if (Uri.TryCreate(lf.Url, UriKind.Absolute, out var u) && ctx.Target.InScope(u))
                targets.Add(u);

        foreach (var uri in targets.Distinct())
        {
            ctx.Token.ThrowIfCancellationRequested();
            await ProbeEndpoint(ctx, uri);
        }
    }

    private async Task ProbeEndpoint(ScanContext ctx, Uri uri)
    {
        int got429 = 0, ok = 0;
        var codes = new Dictionary<int, int>();
        try
        {
            var tasks = Enumerable.Range(0, Burst).Select(async _ =>
            {
                try
                {
                    using var resp = await ctx.HttpNoRedirect.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ctx.Token);
                    return (int)resp.StatusCode;
                }
                catch { return -1; }
            });
            var results = await Task.WhenAll(tasks);

            foreach (var c in results)
            {
                codes[c] = codes.GetValueOrDefault(c) + 1;
                if (c == 429) got429++;
                else if (c is >= 200 and < 400) ok++;
            }

            var summary = string.Join(", ", codes.OrderBy(k => k.Key).Select(k => $"{(k.Key == -1 ? "lỗi" : k.Key.ToString())}×{k.Value}"));

            if (got429 > 0)
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "Endpoint CÓ rate limit (phát hiện 429)",
                    Severity = Severity.Info,
                    AffectedUrl = uri.ToString(),
                    Evidence = $"Gửi {Burst} request: {summary}. Có {got429} phản hồi 429 Too Many Requests.",
                    Why = "Tích cực: endpoint có giới hạn tần suất, giúp chống brute-force và lạm dụng.",
                    Remediation = "Tiếp tục duy trì rate limit; cân nhắc thêm CAPTCHA/khoá tài khoản cho endpoint đăng nhập.",
                    OwaspMapping = "A04:2021 - Insecure Design"
                });
            }
            else
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "Endpoint KHÔNG có rate limit rõ ràng",
                    Severity = uri.AbsolutePath.Contains("login", StringComparison.OrdinalIgnoreCase) ? Severity.Medium : Severity.Low,
                    AffectedUrl = uri.ToString(),
                    Evidence = $"Gửi {Burst} request gần như đồng thời: {summary}. Không thấy 429.",
                    Why = "Thiếu rate limit khiến endpoint dễ bị brute-force mật khẩu, dò dữ liệu hoặc lạm dụng tài nguyên.",
                    Remediation = "Áp rate limiting theo IP/tài khoản, đặc biệt cho login/search/API. Thêm khoá tạm thời sau nhiều lần thất bại.",
                    ConfigExample = "Nginx:\n  limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;\n  location /login { limit_req zone=login burst=10 nodelay; }\n\nASP.NET Core 8+:\n  builder.Services.AddRateLimiter(...);\n  app.UseRateLimiter();",
                    OwaspMapping = "A04:2021 - Insecure Design"
                });
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { ctx.Log($"Rate-limit probe lỗi: {ex.Message}", Severity.Info); }
    }
}
