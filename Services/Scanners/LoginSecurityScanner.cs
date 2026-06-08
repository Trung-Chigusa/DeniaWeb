using System.Net;
using System.Net.Http;
using System.Text.RegularExpressions;
using DeniaWeb.Models;

namespace DeniaWeb.Services.Scanners;

/// <summary>
/// Module 5 (mở rộng): Kiểm tra phòng vệ của trang đăng nhập một cách CÓ KIỂM SOÁT.
/// Mục tiêu là xác minh có cơ chế chống brute-force (rate limit / khoá tài khoản) hay không,
/// bằng cách gửi một SỐ LƯỢNG GIỚI HẠN lần đăng nhập với thông tin SAI cố ý.
/// KHÔNG dùng từ điển mật khẩu thật, KHÔNG nhằm chiếm quyền truy cập.
/// </summary>
public sealed partial class LoginSecurityScanner : ISecurityScanner
{
    public string ModuleName => "Bảo vệ đăng nhập";
    public bool IsEnabled(ScanProfile p) => p.TestLoginLockout;

    public async Task RunAsync(ScanContext ctx)
    {
        if (ctx.LoginForms.Count == 0)
        {
            ctx.Log("Không phát hiện form đăng nhập để kiểm tra phòng vệ.", Severity.Info);
            return;
        }

        foreach (var form in ctx.LoginForms.DistinctBy(f => f.Url))
        {
            ctx.Token.ThrowIfCancellationRequested();
            await TestLockout(ctx, form);
        }
    }

    private async Task TestLockout(ScanContext ctx, LoginFormRef form)
    {
        var fields = ExtractInputNames(form.Html);
        var userField = fields.FirstOrDefault(f =>
            Regex.IsMatch(f, "user|email|login|account|tài|name", RegexOptions.IgnoreCase)) ?? "username";
        var passField = fields.FirstOrDefault(f =>
            Regex.IsMatch(f, "pass|pwd|mật", RegexOptions.IgnoreCase)) ?? "password";

        int budget = Math.Clamp(ctx.Profile.LoginAttemptBudget, 5, 25);
        int blocked = 0, accepted2xx = 0;
        var codes = new Dictionary<int, int>();
        bool sawLockoutMessage = false;

        if (!Uri.TryCreate(form.Url, UriKind.Absolute, out var actionUri) || !ctx.Target.InScope(actionUri))
            return;

        for (int i = 0; i < budget; i++)
        {
            ctx.Token.ThrowIfCancellationRequested();
            try
            {
                var content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    [userField] = "denia_probe_user",
                    [passField] = "WrongPassword_" + Guid.NewGuid().ToString("N")[..8]
                });
                using var resp = await ctx.HttpNoRedirect.PostAsync(actionUri, content, ctx.Token);
                int code = (int)resp.StatusCode;
                codes[code] = codes.GetValueOrDefault(code) + 1;

                if (code == 429) blocked++;
                if (code is >= 200 and < 300) accepted2xx++;

                var body = await resp.Content.ReadAsStringAsync(ctx.Token);
                if (Regex.IsMatch(body, "khóa|khoá|locked|too many|quá nhiều|thử lại sau|captcha|tạm khóa", RegexOptions.IgnoreCase))
                    sawLockoutMessage = true;
            }
            catch (OperationCanceledException) { throw; }
            catch { /* bỏ qua lỗi mạng từng request */ }
        }

        var summary = string.Join(", ", codes.OrderBy(k => k.Key).Select(k => $"{k.Key}×{k.Value}"));

        if (blocked > 0 || sawLockoutMessage)
        {
            ctx.Report(new Finding
            {
                Module = ModuleName,
                Title = "Trang đăng nhập CÓ cơ chế chống brute-force",
                Severity = Severity.Info,
                AffectedUrl = actionUri.ToString(),
                Evidence = $"Sau {budget} lần đăng nhập sai có kiểm soát: {summary}." +
                           (blocked > 0 ? $" Có {blocked} phản hồi 429." : "") +
                           (sawLockoutMessage ? " Phát hiện thông báo khoá/giới hạn." : ""),
                Why = "Tích cực: hệ thống giới hạn/khoá sau nhiều lần thất bại, chống dò mật khẩu.",
                Remediation = "Duy trì khoá tạm thời + rate limit; cân nhắc MFA cho tài khoản quản trị.",
                OwaspMapping = "A07:2021 - Identification and Authentication Failures"
            });
        }
        else
        {
            ctx.Report(new Finding
            {
                Module = ModuleName,
                Title = "Trang đăng nhập KHÔNG chống brute-force (thiếu khoá/giới hạn)",
                Severity = Severity.High,
                AffectedUrl = actionUri.ToString(),
                Evidence = $"Gửi {budget} lần đăng nhập sai liên tiếp nhưng không bị khoá/giới hạn (429). Mã trả về: {summary}.",
                Why = "Không có khoá tài khoản/rate limit khiến kẻ tấn công có thể thử mật khẩu không giới hạn (brute-force) cho đến khi đoán đúng.",
                Remediation = "Thêm: giới hạn số lần đăng nhập sai theo tài khoản & IP, khoá tạm thời tăng dần, CAPTCHA sau vài lần sai, và MFA.",
                ConfigExample = "ASP.NET Core Identity:\n  options.Lockout.MaxFailedAccessAttempts = 5;\n  options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);\n  options.Lockout.AllowedForNewUsers = true;",
                OwaspMapping = "A07:2021 - Identification and Authentication Failures"
            });
        }
    }

    private List<string> ExtractInputNames(string formHtml)
    {
        var names = new List<string>();
        foreach (Match m in InputNameRegex().Matches(formHtml))
            names.Add(m.Groups[1].Value);
        return names;
    }

    [GeneratedRegex("name\\s*=\\s*[\"']([^\"']+)[\"']", RegexOptions.IgnoreCase)]
    private static partial Regex InputNameRegex();
}
