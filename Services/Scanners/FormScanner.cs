using System.Text.RegularExpressions;
using DeniaWeb.Models;

namespace DeniaWeb.Services.Scanners;

/// <summary>Module 5: Phát hiện form và kiểm tra CSRF token, method, autocomplete.</summary>
public sealed partial class FormScanner : ISecurityScanner
{
    public string ModuleName => "Form & CSRF";
    public bool IsEnabled(ScanProfile p) => p.CheckForms;

    public sealed record FormInfo(string Html, string Method, string Action, string Kind);

    public async Task RunAsync(ScanContext ctx)
    {
        await ctx.EnsurePrimaryAsync();
        if (string.IsNullOrEmpty(ctx.PrimaryHtml))
        {
            ctx.Log("Không có HTML để phân tích form.", Severity.Info);
            return;
        }

        var forms = ExtractForms(ctx.PrimaryHtml);
        if (forms.Count == 0)
        {
            ctx.Log("Không tìm thấy form nào trên trang chính.", Severity.Info);
            return;
        }

        ctx.Log($"Phát hiện {forms.Count} form.", Severity.Info);

        foreach (var form in forms)
        {
            var kind = ClassifyForm(form.Html);
            bool isStateChanging = kind is "login" or "register" or "contact" or "khác (POST)";
            bool hasPassword = PasswordFieldRegex().IsMatch(form.Html);

            // CSRF token
            bool hasCsrf = CsrfRegex().IsMatch(form.Html);
            if (form.Method.Equals("POST", StringComparison.OrdinalIgnoreCase) && !hasCsrf && kind != "search")
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = $"Form {kind} (POST) có thể thiếu CSRF token",
                    Severity = kind is "login" or "register" ? Severity.Medium : Severity.Low,
                    AffectedUrl = ResolveAction(ctx, form.Action),
                    Evidence = $"Form method=POST, action='{form.Action}', không thấy trường token ẩn (csrf/_token/__RequestVerificationToken).",
                    Why = "Form thay đổi trạng thái mà không có CSRF token dễ bị tấn công giả mạo yêu cầu (CSRF).",
                    Remediation = "Thêm anti-CSRF token cho mọi form POST và xác thực ở server. (Lưu ý: token có thể được thêm bằng JS — hãy kiểm tra lại thủ công.)",
                    ConfigExample = "ASP.NET Core:\n  @Html.AntiForgeryToken()  // trong form\n  [ValidateAntiForgeryToken]  // trên action",
                    OwaspMapping = "A01:2021 - Broken Access Control"
                });
            }

            // Method hợp lý: form login/đổi mật khẩu không nên dùng GET
            if (hasPassword && form.Method.Equals("GET", StringComparison.OrdinalIgnoreCase))
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "Form chứa mật khẩu dùng method GET",
                    Severity = Severity.High,
                    AffectedUrl = ResolveAction(ctx, form.Action),
                    Evidence = $"Form method=GET có trường password.",
                    Why = "Method GET đưa mật khẩu lên URL — bị lưu trong lịch sử trình duyệt, log server, header Referer.",
                    Remediation = "Đổi form đăng nhập/đổi mật khẩu sang method POST.",
                    OwaspMapping = "A04:2021 - Insecure Design"
                });
            }

            // autocomplete trên field password
            if (hasPassword && !Regex.IsMatch(form.Html, "autocomplete\\s*=\\s*[\"']?(off|new-password|current-password)", RegexOptions.IgnoreCase))
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "Trường mật khẩu không khai báo autocomplete phù hợp",
                    Severity = Severity.Info,
                    AffectedUrl = ResolveAction(ctx, form.Action),
                    Evidence = "Trường password không có autocomplete=new-password/current-password.",
                    Why = "Trên máy dùng chung, trình duyệt có thể lưu mật khẩu ngoài ý muốn (rủi ro thấp, mang tính khuyến nghị).",
                    Remediation = "Đặt autocomplete=\"current-password\" (đăng nhập) hoặc \"new-password\" (đăng ký) cho phù hợp.",
                    OwaspMapping = "A04:2021 - Insecure Design"
                });
            }

            // Lưu form login để module kiểm tra lockout dùng
            if (kind == "login")
                ctx.LoginForms.Add(new LoginFormRef(ResolveAction(ctx, form.Action), form.Html, form.Method));
        }
    }

    public List<FormInfo> ExtractForms(string html)
    {
        var list = new List<FormInfo>();
        foreach (Match m in FormRegex().Matches(html))
        {
            var inner = m.Value;
            var method = AttrRegex("method").Match(inner) is { Success: true } mm ? mm.Groups[1].Value : "GET";
            var action = AttrRegex("action").Match(inner) is { Success: true } am ? am.Groups[1].Value : "";
            list.Add(new FormInfo(inner, method, action, ""));
        }
        return list;
    }

    private static string ClassifyForm(string html)
    {
        var h = html.ToLowerInvariant();
        bool hasPwd = h.Contains("type=\"password\"") || h.Contains("type='password'") || h.Contains("type=password");
        if (hasPwd && (h.Contains("regist") || h.Contains("đăng ký") || h.Contains("signup") || h.Contains("confirm")))
            return "register";
        if (hasPwd) return "login";
        if (h.Contains("search") || h.Contains("tìm kiếm") || h.Contains("name=\"q\"") || h.Contains("name='q'"))
            return "search";
        if (h.Contains("contact") || h.Contains("liên hệ") || h.Contains("message") || h.Contains("email"))
            return "contact";
        return html.Contains("post", StringComparison.OrdinalIgnoreCase) ? "khác (POST)" : "khác";
    }

    private static string ResolveAction(ScanContext ctx, string action)
    {
        if (string.IsNullOrWhiteSpace(action)) return ctx.Target.BaseUri.ToString();
        return Uri.TryCreate(ctx.Target.BaseUri, action, out var abs) ? abs.ToString() : action;
    }

    [GeneratedRegex("<form\\b[\\s\\S]*?</form>", RegexOptions.IgnoreCase)]
    private static partial Regex FormRegex();

    [GeneratedRegex("type\\s*=\\s*[\"']?password", RegexOptions.IgnoreCase)]
    private static partial Regex PasswordFieldRegex();

    [GeneratedRegex("(csrf|_token|__RequestVerificationToken|authenticity_token|xsrf)", RegexOptions.IgnoreCase)]
    private static partial Regex CsrfRegex();

    private static Regex AttrRegex(string attr) =>
        new(attr + "\\s*=\\s*[\"']([^\"']*)[\"']", RegexOptions.IgnoreCase);
}
