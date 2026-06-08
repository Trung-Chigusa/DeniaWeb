using System.Net.Http;
using DeniaWeb.Models;

namespace DeniaWeb.Services.Scanners;

/// <summary>Module 4: Kiểm tra cấu hình CORS.</summary>
public sealed class CorsScanner : ISecurityScanner
{
    public string ModuleName => "CORS";
    public bool IsEnabled(ScanProfile p) => p.CheckCors;

    public async Task RunAsync(ScanContext ctx)
    {
        var evilOrigin = "https://denia-cors-probe.example";
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, ctx.Target.BaseUri);
            req.Headers.TryAddWithoutValidation("Origin", evilOrigin);
            using var resp = await ctx.Http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ctx.Token);

            string? acao = First(resp, "Access-Control-Allow-Origin");
            string? acac = First(resp, "Access-Control-Allow-Credentials");

            if (acao is null)
            {
                ctx.Log("Không phát hiện header CORS (Access-Control-Allow-Origin).", Severity.Info);
                return;
            }

            bool credentials = string.Equals(acac, "true", StringComparison.OrdinalIgnoreCase);

            if (acao == "*" && credentials)
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "CORS nguy hiểm: wildcard '*' kết hợp Allow-Credentials",
                    Severity = Severity.High,
                    AffectedUrl = ctx.Target.BaseUri.ToString(),
                    Evidence = $"Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true",
                    Why = "Cấu hình này cho phép bất kỳ site nào gửi request kèm cookie/credentials và đọc phản hồi — rò rỉ dữ liệu người dùng. (Trình duyệt thường chặn '*'+credentials, nhưng cấu hình sai cho thấy rủi ro nghiêm trọng.)",
                    Remediation = "Không dùng '*' khi bật credentials. Chỉ phản hồi đúng origin nằm trong danh sách trắng.",
                    ConfigExample = "ASP.NET Core:\n  policy.WithOrigins(\"https://app.example.com\")\n        .AllowCredentials();",
                    OwaspMapping = "A05:2021 - Security Misconfiguration"
                });
            }
            else if (acao == "*")
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "CORS quá rộng: Access-Control-Allow-Origin: *",
                    Severity = Severity.Medium,
                    AffectedUrl = ctx.Target.BaseUri.ToString(),
                    Evidence = "Access-Control-Allow-Origin: *",
                    Why = "Mọi origin đều có thể đọc phản hồi. Chấp nhận được cho API công khai, nhưng rủi ro nếu trả dữ liệu nhạy cảm.",
                    Remediation = "Giới hạn origin cụ thể nếu endpoint trả dữ liệu riêng tư.",
                    OwaspMapping = "A05:2021 - Security Misconfiguration"
                });
            }
            else if (string.Equals(acao, evilOrigin, StringComparison.OrdinalIgnoreCase))
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "CORS phản chiếu Origin (reflected origin)",
                    Severity = credentials ? Severity.High : Severity.Medium,
                    AffectedUrl = ctx.Target.BaseUri.ToString(),
                    Evidence = $"Gửi Origin: {evilOrigin}\nNhận lại Access-Control-Allow-Origin: {acao}" +
                               (credentials ? "\nAccess-Control-Allow-Credentials: true" : ""),
                    Why = "Server phản chiếu nguyên văn Origin gửi lên, nghĩa là chấp nhận MỌI origin. Kết hợp credentials sẽ cho phép site độc hại đọc dữ liệu người dùng đã đăng nhập.",
                    Remediation = "Không phản chiếu Origin tuỳ ý. Kiểm tra Origin với danh sách trắng trước khi set header.",
                    ConfigExample = "ASP.NET Core:\n  policy.WithOrigins(\"https://app.example.com\");\n  // KHÔNG dùng SetIsOriginAllowed(_ => true) khi có credentials.",
                    OwaspMapping = "A05:2021 - Security Misconfiguration"
                });
            }
            else
            {
                ctx.Log($"CORS giới hạn origin cụ thể: {acao}.", Severity.Info);
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            ctx.Log($"Không kiểm tra được CORS: {ex.Message}", Severity.Info);
        }
    }

    private static string? First(HttpResponseMessage resp, string name)
        => resp.Headers.TryGetValues(name, out var v) ? v.FirstOrDefault() : null;
}
