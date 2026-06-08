using System.Net.Http;
using DeniaWeb.Models;
using DeniaWeb.Services.Reporting;
using DeniaWeb.Services.Scanners;

namespace DeniaWeb.Services;

/// <summary>Điều phối toàn bộ phiên quét, chạy các module song song trên nhiều luồng.</summary>
public sealed class ScanOrchestrator
{
    private readonly HttpClientProvider _http;

    public ScanOrchestrator(HttpClientProvider http) => _http = http;

    public async Task<ScanResult> RunAsync(
        ScanTarget target,
        ScanProfile profile,
        Action<string, Severity> onLog,
        Action<Finding> onFinding,
        Action<double> onProgress,
        CancellationToken token)
    {
        var result = new ScanResult
        {
            TargetUrl = target.BaseUri.ToString(),
            Host = target.Host,
            StartedAt = DateTime.Now
        };

        var findingsLock = new object();
        void Collect(Finding f)
        {
            lock (findingsLock) result.Findings.Add(f);
            onFinding(f);
        }

        using var client = _http.Create(profile, followRedirects: true);
        using var clientNoRedirect = _http.Create(profile, followRedirects: false);

        var ctx = new ScanContext(onLog, Collect)
        {
            Target = target,
            Profile = profile,
            Http = client,
            HttpNoRedirect = clientNoRedirect,
            Token = token
        };

        onLog($"Bắt đầu quét: {target.BaseUri} (host: {target.Host}, domain: {target.RegistrableDomain})", Severity.Info);
        onLog($"Cấu hình: {profile.MaxConcurrency} luồng song song, timeout {profile.RequestTimeoutSeconds}s.", Severity.Info);

        // Tải trang chính trước (dùng chung).
        await ctx.EnsurePrimaryAsync();
        if (ctx.PrimaryResponse is not null)
            onLog($"Trang chính: {(int)ctx.PrimaryResponse.StatusCode} {ctx.PrimaryResponse.StatusCode}", Severity.Info);

        // FormScanner phải chạy trước để các module login/rate-limit có dữ liệu form.
        var formScanner = new FormScanner();
        if (formScanner.IsEnabled(profile))
            await SafeRun(formScanner, ctx, onLog);

        // Các module độc lập chạy song song.
        var scanners = new List<ISecurityScanner>
        {
            new SecurityHeadersScanner(),
            new TlsScanner(),
            new CookieScanner(),
            new CorsScanner(),
            new XssScanner(),
            new SqlInjectionScanner(),
            new DirectoryExposureScanner(),
            new HttpMethodScanner(),
            new SubdomainScanner(),
            new RateLimitScanner(),
            new LoginSecurityScanner(),
        }.Where(s => s.IsEnabled(profile)).ToList();

        int total = scanners.Count + 1;
        int done = 1;
        onProgress((double)done / total);

        var progressLock = new object();
        await Parallel.ForEachAsync(scanners,
            new ParallelOptions { MaxDegreeOfParallelism = Environment.ProcessorCount, CancellationToken = token },
            async (scanner, ct) =>
            {
                await SafeRun(scanner, ctx, onLog);
                lock (progressLock)
                {
                    done++;
                    onProgress((double)done / total);
                }
            });

        // Tổng hợp kết quả phụ.
        result.Headers = ctx.HeaderResults;
        result.Subdomains = ctx.Subdomains;
        result.FinishedAt = DateTime.Now;

        ScoreCalculator.Apply(result);
        onProgress(1.0);
        onLog($"Hoàn tất. Điểm bảo mật: {result.SecurityScore}/100 (hạng {result.Grade}). Tổng {result.Findings.Count} phát hiện.", Severity.Info);
        return result;
    }

    private static async Task SafeRun(ISecurityScanner scanner, ScanContext ctx, Action<string, Severity> onLog)
    {
        try
        {
            onLog($"▶ Chạy module: {scanner.ModuleName}", Severity.Info);
            await scanner.RunAsync(ctx);
        }
        catch (OperationCanceledException)
        {
            onLog($"⏹ Đã dừng module: {scanner.ModuleName}", Severity.Info);
            throw;
        }
        catch (Exception ex)
        {
            onLog($"✖ Module {scanner.ModuleName} lỗi: {ex.Message}", Severity.Medium);
        }
    }
}
