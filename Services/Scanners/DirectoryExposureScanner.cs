using System.Net;
using System.Net.Http;
using DeniaWeb.Models;

namespace DeniaWeb.Services.Scanners;

/// <summary>Module 8: Kiểm tra lộ directory/file nhạy cảm theo wordlist.</summary>
public sealed class DirectoryExposureScanner : ISecurityScanner
{
    public string ModuleName => "Directory / File Exposure";
    public bool IsEnabled(ScanProfile p) => p.CheckDirectoryExposure;

    // (path, mức độ khi tồn tại, mô tả)
    private static readonly (string Path, Severity Sev, string Desc)[] Light =
    {
        ("/admin", Severity.Medium, "Trang quản trị"),
        ("/login", Severity.Info, "Trang đăng nhập"),
        ("/robots.txt", Severity.Info, "File robots.txt"),
        ("/sitemap.xml", Severity.Info, "Sitemap"),
        ("/.git/", Severity.Critical, "Lộ thư mục .git (mã nguồn)"),
        ("/.git/config", Severity.Critical, "Lộ cấu hình Git"),
        ("/.env", Severity.Critical, "Lộ file .env (bí mật/khoá)"),
        ("/backup.zip", Severity.High, "File backup"),
        ("/db.sql", Severity.Critical, "Lộ dump database"),
        ("/phpinfo.php", Severity.High, "Lộ phpinfo()"),
        ("/server-status", Severity.High, "Apache server-status"),
    };

    private static readonly (string Path, Severity Sev, string Desc)[] Advanced =
    {
        ("/.svn/entries", Severity.High, "Lộ SVN"),
        ("/.htaccess", Severity.Medium, "File .htaccess"),
        ("/.htpasswd", Severity.Critical, "Lộ .htpasswd"),
        ("/config.php", Severity.High, "File cấu hình PHP"),
        ("/config.php.bak", Severity.Critical, "Backup cấu hình"),
        ("/web.config", Severity.High, "File web.config"),
        ("/appsettings.json", Severity.High, "Lộ appsettings.json"),
        ("/wp-config.php", Severity.Critical, "WordPress config"),
        ("/wp-admin/", Severity.Info, "WordPress admin"),
        ("/wp-login.php", Severity.Info, "WordPress login"),
        ("/.DS_Store", Severity.Low, "Lộ .DS_Store"),
        ("/backup.tar.gz", Severity.High, "File backup"),
        ("/backup.sql", Severity.Critical, "Dump DB"),
        ("/dump.sql", Severity.Critical, "Dump DB"),
        ("/database.sql", Severity.Critical, "Dump DB"),
        ("/.aws/credentials", Severity.Critical, "Khoá AWS"),
        ("/id_rsa", Severity.Critical, "Khoá SSH private"),
        ("/phpmyadmin/", Severity.Medium, "phpMyAdmin"),
        ("/adminer.php", Severity.Medium, "Adminer"),
        ("/actuator", Severity.High, "Spring Actuator"),
        ("/actuator/env", Severity.Critical, "Spring Actuator env"),
        ("/swagger/index.html", Severity.Low, "Swagger UI"),
        ("/api/swagger.json", Severity.Low, "Swagger spec"),
        ("/.well-known/security.txt", Severity.Info, "security.txt"),
        ("/test.php", Severity.Low, "File test"),
        ("/info.php", Severity.High, "Lộ info.php"),
        ("/console", Severity.Medium, "Console"),
        ("/debug", Severity.Medium, "Debug endpoint"),
    };

    public async Task RunAsync(ScanContext ctx)
    {
        var list = ctx.Profile.Wordlist == "advanced"
            ? Light.Concat(Advanced).ToArray()
            : Light;

        ctx.Log($"Kiểm tra {list.Length} đường dẫn nhạy cảm (wordlist: {ctx.Profile.Wordlist}).", Severity.Info);

        var sem = new SemaphoreSlim(ctx.Profile.MaxConcurrency);
        var tasks = list.Select(async entry =>
        {
            await sem.WaitAsync(ctx.Token);
            try { await Probe(ctx, entry.Path, entry.Sev, entry.Desc); }
            finally { sem.Release(); }
        });
        await Task.WhenAll(tasks);
    }

    private async Task Probe(ScanContext ctx, string path, Severity sev, string desc)
    {
        try
        {
            var uri = new Uri(ctx.Target.BaseUri, path);
            if (!ctx.Target.InScope(uri)) return;

            using var req = new HttpRequestMessage(HttpMethod.Get, uri);
            using var resp = await ctx.HttpNoRedirect.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ctx.Token);
            int code = (int)resp.StatusCode;

            // Chỉ quan tâm khi tài nguyên tồn tại / truy cập được.
            if (code == 200 || code == 401 || code == 403)
            {
                // 200 với trang lỗi tuỳ biến có thể là false positive — ghi nhận kèm mã.
                var sevFinal = code == 200 ? sev :
                    (sev >= Severity.High ? Severity.Medium : Severity.Low);

                string status = code switch
                {
                    200 => "truy cập được (200 OK)",
                    401 => "tồn tại nhưng yêu cầu xác thực (401)",
                    403 => "tồn tại nhưng bị cấm (403)",
                    _ => code.ToString()
                };

                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = $"Phát hiện đường dẫn nhạy cảm: {path} — {desc}",
                    Severity = sevFinal,
                    AffectedUrl = uri.ToString(),
                    Evidence = $"GET {uri} -> {status}. Content-Length: {resp.Content.Headers.ContentLength?.ToString() ?? "?"}",
                    Why = code == 200
                        ? "File/thư mục nhạy cảm truy cập công khai có thể lộ mã nguồn, bí mật, cấu hình hoặc dữ liệu."
                        : "Đường dẫn tồn tại trên máy chủ (dù bị chặn) — lộ thông tin về cấu trúc/ứng dụng.",
                    Remediation = "Chặn truy cập công khai tới file/thư mục nội bộ; xoá file backup/dump; không deploy .git/.env lên web root.",
                    ConfigExample = "Nginx (chặn dotfiles):\n  location ~ /\\. { deny all; }\n  location ~* \\.(sql|bak|zip|env)$ { deny all; }",
                    OwaspMapping = "A05:2021 - Security Misconfiguration / A01:2021 - Broken Access Control"
                });
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception) { /* path không tồn tại / lỗi mạng -> bỏ qua */ }
    }
}
