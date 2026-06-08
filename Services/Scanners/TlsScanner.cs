using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using DeniaWeb.Models;

namespace DeniaWeb.Services.Scanners;

/// <summary>Module 2: Kiểm tra TLS/HTTPS, chứng chỉ, redirect, mixed content.</summary>
public sealed partial class TlsScanner : ISecurityScanner
{
    public string ModuleName => "TLS / HTTPS";
    public bool IsEnabled(ScanProfile p) => p.CheckTls;

    public async Task RunAsync(ScanContext ctx)
    {
        await CheckRedirectAsync(ctx);

        if (ctx.Target.Scheme == "https")
            await CheckCertificateAsync(ctx, ctx.Target.Host, 443);
        else
            await CheckCertificateAsync(ctx, ctx.Target.Host, 443, probeOnly: true);

        await CheckMixedContentAsync(ctx);
    }

    private async Task CheckRedirectAsync(ScanContext ctx)
    {
        // Thử HTTP và xem có chuyển hướng sang HTTPS không.
        var httpUri = new UriBuilder(ctx.Target.BaseUri) { Scheme = "http", Port = -1 }.Uri;
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, httpUri);
            using var resp = await ctx.HttpNoRedirect.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ctx.Token);
            var loc = resp.Headers.Location?.ToString() ?? "";
            bool redirectsToHttps = ((int)resp.StatusCode is >= 300 and < 400) && loc.StartsWith("https", StringComparison.OrdinalIgnoreCase);

            if (!redirectsToHttps)
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "HTTP không tự chuyển hướng sang HTTPS",
                    Severity = Severity.Medium,
                    AffectedUrl = httpUri.ToString(),
                    Evidence = $"GET {httpUri} -> {(int)resp.StatusCode} {resp.StatusCode}" + (loc != "" ? $", Location: {loc}" : ""),
                    Why = "Người dùng truy cập bằng HTTP sẽ giao tiếp không mã hoá, dễ bị nghe lén / sửa đổi dữ liệu.",
                    Remediation = "Bắt buộc chuyển hướng 301 toàn bộ HTTP sang HTTPS.",
                    ConfigExample = "Nginx:\n  server {\n    listen 80;\n    server_name example.com;\n    return 301 https://$host$request_uri;\n  }",
                    OwaspMapping = "A02:2021 - Cryptographic Failures"
                });
            }
            else
            {
                ctx.Log("HTTP chuyển hướng sang HTTPS đúng.", Severity.Info);
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            ctx.Log($"Không kiểm tra được redirect HTTP->HTTPS: {ex.Message}", Severity.Info);
        }
    }

    private async Task CheckCertificateAsync(ScanContext ctx, string host, int port, bool probeOnly = false)
    {
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(host, port, ctx.Token);

            X509Certificate2? cert = null;
            SslProtocols negotiated = SslProtocols.None;

            using var ssl = new SslStream(tcp.GetStream(), false, (_, c, _, _) =>
            {
                if (c is not null) cert = new X509Certificate2(c);
                return true;
            });

            var opts = new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
            };
            await ssl.AuthenticateAsClientAsync(opts, ctx.Token);
            negotiated = ssl.SslProtocol;

            ctx.Log($"TLS đàm phán: {negotiated}, Cipher: {ssl.NegotiatedCipherSuite}", Severity.Info);

            if (negotiated is SslProtocols.Tls12 or SslProtocols.Tls13)
            {
                // tốt
            }

            if (cert is null)
            {
                ctx.Log("Không lấy được chứng chỉ TLS.", Severity.Medium);
                return;
            }

            // Hạn chứng chỉ
            var now = DateTime.Now;
            if (now > cert.NotAfter)
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "Chứng chỉ TLS đã hết hạn",
                    Severity = Severity.Critical,
                    AffectedUrl = $"https://{host}",
                    Evidence = $"NotAfter: {cert.NotAfter:yyyy-MM-dd}, Subject: {cert.Subject}",
                    Why = "Chứng chỉ hết hạn khiến trình duyệt cảnh báo và người dùng không thể tin tưởng kết nối.",
                    Remediation = "Gia hạn/thay mới chứng chỉ ngay; cân nhắc tự động gia hạn (ACME/Let's Encrypt).",
                    OwaspMapping = "A02:2021 - Cryptographic Failures"
                });
            }
            else if ((cert.NotAfter - now).TotalDays < 21)
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "Chứng chỉ TLS sắp hết hạn",
                    Severity = Severity.Medium,
                    AffectedUrl = $"https://{host}",
                    Evidence = $"Hết hạn lúc: {cert.NotAfter:yyyy-MM-dd} (còn {(int)(cert.NotAfter - now).TotalDays} ngày)",
                    Why = "Chứng chỉ sắp hết hạn dễ gây gián đoạn dịch vụ nếu quên gia hạn.",
                    Remediation = "Gia hạn sớm và bật cảnh báo/tự động gia hạn.",
                    OwaspMapping = "A02:2021 - Cryptographic Failures"
                });
            }
            else
            {
                ctx.Log($"Chứng chỉ còn hạn đến {cert.NotAfter:yyyy-MM-dd}.", Severity.Info);
            }

            // Khớp hostname
            if (!HostnameMatches(cert, host))
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "Hostname không khớp chứng chỉ",
                    Severity = Severity.High,
                    AffectedUrl = $"https://{host}",
                    Evidence = $"Host: {host}; Subject: {cert.Subject}; SAN: {GetSan(cert)}",
                    Why = "Hostname không khớp khiến chứng chỉ không bảo vệ đúng tên miền, có thể là cấu hình sai hoặc MITM.",
                    Remediation = "Cấp/gắn chứng chỉ có CN/SAN khớp đúng tên miền đang phục vụ.",
                    OwaspMapping = "A02:2021 - Cryptographic Failures"
                });
            }

            // Tự ký
            if (cert.Subject == cert.Issuer)
            {
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "Chứng chỉ tự ký (self-signed)",
                    Severity = Severity.High,
                    AffectedUrl = $"https://{host}",
                    Evidence = $"Issuer == Subject: {cert.Subject}",
                    Why = "Chứng chỉ tự ký không được CA tin cậy xác thực, trình duyệt sẽ cảnh báo.",
                    Remediation = "Dùng chứng chỉ từ CA tin cậy (vd Let's Encrypt).",
                    OwaspMapping = "A02:2021 - Cryptographic Failures"
                });
            }

            if (probeOnly)
                ctx.Log("Host có hỗ trợ HTTPS (mục tiêu nhập là HTTP).", Severity.Info);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            if (!probeOnly)
                ctx.Report(new Finding
                {
                    Module = ModuleName,
                    Title = "Không thiết lập được kết nối TLS an toàn",
                    Severity = Severity.Medium,
                    AffectedUrl = $"https://{host}:{port}",
                    Evidence = ex.Message,
                    Why = "Có thể do TLS bị tắt, dùng giao thức cũ không an toàn, hoặc cấu hình lỗi.",
                    Remediation = "Bật TLS 1.2/1.3, tắt SSLv3/TLS 1.0/1.1, kiểm tra cấu hình cipher.",
                    OwaspMapping = "A02:2021 - Cryptographic Failures"
                });
            else
                ctx.Log($"Host không phục vụ HTTPS trên cổng {port}.", Severity.Info);
        }
    }

    private async Task CheckMixedContentAsync(ScanContext ctx)
    {
        if (ctx.Target.Scheme != "https") return;
        await ctx.EnsurePrimaryAsync();
        if (string.IsNullOrEmpty(ctx.PrimaryHtml)) return;

        var matches = MixedContentRegex().Matches(ctx.PrimaryHtml);
        var hits = matches.Select(m => m.Value).Distinct().Take(10).ToList();
        if (hits.Count > 0)
        {
            ctx.Report(new Finding
            {
                Module = ModuleName,
                Title = "Mixed content (tài nguyên http:// trong trang https://)",
                Severity = Severity.Medium,
                AffectedUrl = ctx.Target.BaseUri.ToString(),
                Evidence = string.Join("\n", hits),
                Why = "Tài nguyên tải qua HTTP trong trang HTTPS có thể bị chặn hoặc bị chỉnh sửa, phá vỡ bảo mật trang.",
                Remediation = "Đổi tất cả tài nguyên sang https://; cân nhắc CSP upgrade-insecure-requests.",
                ConfigExample = "CSP:\n  Content-Security-Policy: upgrade-insecure-requests;",
                OwaspMapping = "A05:2021 - Security Misconfiguration"
            });
        }
    }

    private static bool HostnameMatches(X509Certificate2 cert, string host)
    {
        var names = new List<string>();
        var cn = Regex.Match(cert.Subject, @"CN=([^,]+)");
        if (cn.Success) names.Add(cn.Groups[1].Value.Trim());
        names.AddRange(GetSanList(cert));
        foreach (var n in names)
        {
            if (n.StartsWith("*."))
            {
                var suffix = n[1..];
                if (host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) &&
                    host.Count(c => c == '.') == n.Count(c => c == '.'))
                    return true;
            }
            else if (string.Equals(n, host, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static IEnumerable<string> GetSanList(X509Certificate2 cert)
    {
        foreach (var ext in cert.Extensions)
        {
            if (ext.Oid?.Value == "2.5.29.17")
            {
                var data = ext.Format(true);
                foreach (Match m in Regex.Matches(data, @"DNS Name=([^\s,]+)"))
                    yield return m.Groups[1].Value.Trim();
            }
        }
    }

    private static string GetSan(X509Certificate2 cert) => string.Join(", ", GetSanList(cert));

    [GeneratedRegex("(?:src|href)\\s*=\\s*[\"']http://[^\"']+[\"']", RegexOptions.IgnoreCase)]
    private static partial Regex MixedContentRegex();
}
