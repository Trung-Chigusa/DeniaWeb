using System.Net;
using System.Net.Http;
using DeniaWeb.Models;

namespace DeniaWeb.Services.Scanners;

/// <summary>
/// Dò subdomain trong phạm vi domain được nhập (chỉ resolve DNS + thử HTTP).
/// Không phải mục tiêu IP. Chỉ liệt kê subdomain thuộc đúng domain gốc.
/// </summary>
public sealed class SubdomainScanner : ISecurityScanner
{
    public string ModuleName => "Dò Subdomain";
    public bool IsEnabled(ScanProfile p) => p.DiscoverSubdomains;

    private static readonly string[] Common =
    {
        "www","mail","webmail","smtp","pop","imap","ftp","sftp","ns1","ns2","dns",
        "api","api2","dev","staging","stage","test","testing","uat","qa","demo",
        "admin","portal","dashboard","panel","cpanel","app","apps","mobile","m",
        "blog","news","shop","store","cdn","static","assets","img","images","media",
        "vpn","remote","gateway","gw","proxy","secure","login","auth","sso","id",
        "git","gitlab","jenkins","ci","jira","wiki","docs","support","help","status",
        "db","sql","mysql","backup","old","new","beta","internal","intranet","exam",
        "elearning","lms","sis","student","sinhvien","daotao","thuvien","library"
    };

    public async Task RunAsync(ScanContext ctx)
    {
        if (ctx.Target.IsIpAddress)
        {
            ctx.Log("Mục tiêu là địa chỉ IP — bỏ qua dò subdomain.", Severity.Info);
            return;
        }

        var domain = ctx.Target.RegistrableDomain;
        ctx.Log($"Dò subdomain cho domain: {domain}", Severity.Info);

        var sem = new SemaphoreSlim(Math.Min(ctx.Profile.MaxConcurrency, 50));
        var found = new System.Collections.Concurrent.ConcurrentBag<string>();

        var tasks = Common.Select(async sub =>
        {
            await sem.WaitAsync(ctx.Token);
            try
            {
                var host = $"{sub}.{domain}";
                IPAddress[] addrs;
                try { addrs = await Dns.GetHostAddressesAsync(host, ctx.Token); }
                catch { return; }
                if (addrs.Length == 0) return;

                found.Add(host);
                ctx.Log($"  ✓ {host} -> {addrs[0]}", Severity.Info);
            }
            catch (OperationCanceledException) { throw; }
            catch { }
            finally { sem.Release(); }
        });
        await Task.WhenAll(tasks);

        var list = found.Distinct().OrderBy(x => x).ToList();
        ctx.Subdomains.AddRange(list);

        if (list.Count > 0)
        {
            ctx.Report(new Finding
            {
                Module = ModuleName,
                Title = $"Phát hiện {list.Count} subdomain",
                Severity = Severity.Info,
                AffectedUrl = domain,
                Evidence = string.Join("\n", list),
                Why = "Mỗi subdomain là một bề mặt tấn công. Subdomain dev/staging/old thường ít được vá và dễ bị bỏ quên.",
                Remediation = "Rà soát từng subdomain, tắt các môi trường không dùng, đảm bảo subdomain cũ không trỏ tới dịch vụ bị bỏ rơi (chống subdomain takeover).",
                OwaspMapping = "A05:2021 - Security Misconfiguration"
            });
        }
        else
        {
            ctx.Log("Không tìm thấy subdomain phổ biến nào.", Severity.Info);
        }
    }
}
