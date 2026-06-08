using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Http;
using System.Text;
using DeniaWeb.Models;

namespace DeniaWeb.Services.LoadTesting;

/// <summary>
/// Engine load test HTTP/HTTPS có kiểm soát: RPS mục tiêu, concurrency, ramp-up,
/// duration, timeout, header/body tuỳ chỉnh, tự dừng an toàn, đo p50/p95/p99 realtime.
/// </summary>
public sealed class LoadTestEngine
{
    private readonly HttpClientProvider _http;
    public LoadTestEngine(HttpClientProvider http) => _http = http;

    // Counters tổng (Interlocked)
    private long _total, _c2xx, _c3xx, _c4xx, _c5xx, _timeouts, _errors, _c429;
    private long _bytes;

    // Cửa sổ đo trong 1 giây hiện tại
    private readonly ConcurrentQueue<double> _latencyWindow = new();
    private readonly ConcurrentBag<double> _allLatencies = new();

    public async Task<LoadTestResult> RunAsync(
        LoadTestConfig cfg,
        Action<LoadTestSample> onSample,
        Action<string> onLog,
        CancellationToken externalToken)
    {
        var result = new LoadTestResult
        {
            Url = cfg.Url,
            Method = cfg.Method,
            StartedAt = DateTime.Now
        };

        if (!Uri.TryCreate(cfg.Url, UriKind.Absolute, out var uri))
        {
            onLog("URL không hợp lệ.");
            return result;
        }

        using var autoStopCts = CancellationTokenSource.CreateLinkedTokenSource(externalToken);
        var token = autoStopCts.Token;

        var client = _http.CreateForLoadTest(cfg.TimeoutSeconds, "DeniaWeb-LoadTest/1.0");
        var headers = ParseHeaders(cfg.Headers);

        // Bộ phát nhịp RPS: nạp permit vào semaphore mỗi 100ms.
        var permits = new SemaphoreSlim(0, Math.Max(1, cfg.TargetRps * 2));
        bool useRps = cfg.TargetRps > 0;

        var swTotal = Stopwatch.StartNew();
        int durationMs = cfg.DurationSeconds * 1000;

        onLog($"Bắt đầu load test: {cfg.Method} {cfg.Url} | RPS mục tiêu={cfg.TargetRps} | concurrency={cfg.Concurrency} | {cfg.DurationSeconds}s | ramp-up={cfg.RampUpSeconds}s");

        // Task phát nhịp RPS với ramp-up tuyến tính.
        var pacer = useRps ? Task.Run(async () =>
        {
            while (!token.IsCancellationRequested && swTotal.ElapsedMilliseconds < durationMs)
            {
                double elapsedSec = swTotal.Elapsed.TotalSeconds;
                double rampFactor = cfg.RampUpSeconds <= 0 ? 1.0 : Math.Min(1.0, elapsedSec / cfg.RampUpSeconds);
                int perTick = Math.Max(1, (int)Math.Round(cfg.TargetRps * rampFactor / 10.0));
                int room = (cfg.TargetRps * 2) - permits.CurrentCount;
                int toRelease = Math.Min(perTick, Math.Max(0, room));
                if (toRelease > 0)
                {
                    try { permits.Release(toRelease); }
                    catch (SemaphoreFullException) { }
                }
                try { await Task.Delay(100, token); } catch { break; }
            }
        }, token) : Task.CompletedTask;

        // Workers
        int workerCount = Math.Max(1, cfg.Concurrency);
        var workers = new List<Task>();
        for (int w = 0; w < workerCount; w++)
        {
            int workerId = w;
            workers.Add(Task.Run(async () =>
            {
                // Ramp-up: worker thứ i chỉ bắt đầu sau (i/concurrency)*rampUp giây.
                if (cfg.RampUpSeconds > 0)
                {
                    int delayMs = (int)((double)workerId / workerCount * cfg.RampUpSeconds * 1000);
                    try { await Task.Delay(delayMs, token); } catch { return; }
                }

                while (!token.IsCancellationRequested && swTotal.ElapsedMilliseconds < durationMs)
                {
                    if (useRps)
                    {
                        try { await permits.WaitAsync(token); }
                        catch { break; }
                    }
                    await SendOne(client, uri, cfg, headers, token);
                }
            }, token));
        }

        // Vòng lặp lấy mẫu mỗi giây + kiểm tra ngưỡng tự dừng.
        var reporter = Task.Run(async () =>
        {
            long lastTotal = 0, lastBytes = 0;
            int second = 0;
            onLog("⏳ Đang khởi động workers...");
            bool firstHitLogged = false;
            while (!token.IsCancellationRequested && swTotal.ElapsedMilliseconds < durationMs)
            {
                try { await Task.Delay(1000, token); } catch { break; }
                second++;

                long totalNow = Interlocked.Read(ref _total);
                long delta = totalNow - lastTotal;
                long bytesNow = Interlocked.Read(ref _bytes);
                long bytesDelta = bytesNow - lastBytes;
                lastTotal = totalNow;
                lastBytes = bytesNow;

                if (!firstHitLogged && totalNow > 0)
                {
                    onLog($"✅ Đã có phản hồi đầu tiên từ {uri.Host} (sau {second}s).");
                    firstHitLogged = true;
                }

                var lats = new List<double>();
                while (_latencyWindow.TryDequeue(out var l)) lats.Add(l);
                lats.Sort();

                long c2 = Interlocked.Read(ref _c2xx);
                long c3 = Interlocked.Read(ref _c3xx);
                long c4 = Interlocked.Read(ref _c4xx);
                long c5 = Interlocked.Read(ref _c5xx);
                long to = Interlocked.Read(ref _timeouts);

                var sample = new LoadTestSample
                {
                    ElapsedSeconds = second,
                    Rps = delta,
                    LatencyP50 = Pct(lats, 50),
                    LatencyP95 = Pct(lats, 95),
                    LatencyP99 = Pct(lats, 99),
                    Count2xx = c2,
                    Count3xx = c3,
                    Count4xx = c4,
                    Count5xx = c5,
                    Timeouts = to,
                    ThroughputMbps = bytesNow * 8.0 / 1_000_000.0 / Math.Max(1, second),
                    ActiveWorkers = workerCount
                };
                result.Samples.Add(sample);
                onSample(sample);

                // Phát log MỖI GIÂY để UI thấy rõ tool đang chạy.
                double instMbps = bytesDelta * 8.0 / 1_000_000.0;
                onLog($"t={second,3}s | RPS={delta,5:N0} | p50={sample.LatencyP50,5:F0}ms p95={sample.LatencyP95,5:F0}ms p99={sample.LatencyP99,5:F0}ms" +
                      $" | 2xx={c2:N0} 3xx={c3:N0} 4xx={c4:N0} 5xx={c5:N0} timeout={to:N0}" +
                      $" | {instMbps:F2} Mbps");

                // Tự dừng an toàn
                if (cfg.AutoStopEnabled && delta > 0)
                {
                    double avgLat = lats.Count > 0 ? lats.Average() : 0;
                    double rate5xx = totalNow > 0 ? (double)sample.Count5xx / totalNow * 100 : 0;
                    double rateTo = totalNow > 0 ? (double)sample.Timeouts / totalNow * 100 : 0;

                    string? reason = null;
                    if (avgLat > cfg.MaxAvgLatencyMs) reason = $"Độ trễ trung bình {avgLat:F0}ms vượt ngưỡng {cfg.MaxAvgLatencyMs:F0}ms";
                    else if (rate5xx > cfg.Max5xxRatePercent) reason = $"Tỷ lệ lỗi 5xx {rate5xx:F1}% vượt ngưỡng {cfg.Max5xxRatePercent:F0}%";
                    else if (rateTo > cfg.MaxTimeoutRatePercent) reason = $"Tỷ lệ timeout {rateTo:F1}% vượt ngưỡng {cfg.MaxTimeoutRatePercent:F0}%";

                    if (reason is not null)
                    {
                        result.AutoStopped = true;
                        result.AutoStopReason = reason;
                        onLog($"⚠ TỰ DỪNG: {reason}");
                        autoStopCts.Cancel();
                        break;
                    }
                }
            }
        }, token);

        await reporter;
        autoStopCts.Cancel();
        try { await Task.WhenAll(workers); } catch { }
        if (useRps) { try { await pacer; } catch { } }
        swTotal.Stop();
        client.Dispose();

        Finalize(result, swTotal.Elapsed.TotalSeconds);
        onLog($"Kết thúc. Tổng {result.TotalRequests} request, RPS TB {result.AvgRps:F1}, p95 {result.P95Ms:F0}ms, lỗi {result.TotalErrors}.");
        return result;
    }

    private async Task SendOne(HttpClient client, Uri uri, LoadTestConfig cfg,
        IReadOnlyList<(string, string)> headers, CancellationToken token)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var req = new HttpRequestMessage(new HttpMethod(cfg.Method), uri);
            foreach (var (k, v) in headers) req.Headers.TryAddWithoutValidation(k, v);
            if (!string.IsNullOrEmpty(cfg.Body) && cfg.Method is "POST" or "PUT" or "PATCH")
                req.Content = new StringContent(cfg.Body, Encoding.UTF8, cfg.ContentType);

            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseContentRead, token);
            var bytes = await resp.Content.ReadAsByteArrayAsync(token);
            sw.Stop();

            Interlocked.Add(ref _bytes, bytes.LongLength);
            Interlocked.Increment(ref _total);
            RecordLatency(sw.Elapsed.TotalMilliseconds);

            int code = (int)resp.StatusCode;
            if (code == 429) Interlocked.Increment(ref _c429);
            if (code is >= 200 and < 300) Interlocked.Increment(ref _c2xx);
            else if (code is >= 300 and < 400) Interlocked.Increment(ref _c3xx);
            else if (code is >= 400 and < 500) Interlocked.Increment(ref _c4xx);
            else if (code >= 500) Interlocked.Increment(ref _c5xx);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            sw.Stop();
            Interlocked.Increment(ref _total);
            Interlocked.Increment(ref _timeouts);
            RecordLatency(sw.Elapsed.TotalMilliseconds);
        }
        catch (OperationCanceledException) { /* dừng */ }
        catch (Exception)
        {
            sw.Stop();
            Interlocked.Increment(ref _total);
            Interlocked.Increment(ref _errors);
        }
    }

    private void RecordLatency(double ms)
    {
        _latencyWindow.Enqueue(ms);
        _allLatencies.Add(ms);
    }

    private void Finalize(LoadTestResult r, double durationSec)
    {
        r.DurationSeconds = durationSec;
        r.TotalRequests = Interlocked.Read(ref _total);
        r.Total2xx = Interlocked.Read(ref _c2xx);
        r.Total3xx = Interlocked.Read(ref _c3xx);
        r.Total4xx = Interlocked.Read(ref _c4xx);
        r.Total5xx = Interlocked.Read(ref _c5xx);
        r.TotalTimeouts = Interlocked.Read(ref _timeouts);
        r.TotalErrors = Interlocked.Read(ref _errors);
        r.Rate429 = Interlocked.Read(ref _c429);
        r.AvgRps = durationSec > 0 ? r.TotalRequests / durationSec : 0;
        r.PeakRps = r.Samples.Count > 0 ? r.Samples.Max(s => s.Rps) : 0;
        r.TotalMbTransferred = Interlocked.Read(ref _bytes) / 1_000_000.0;

        var all = _allLatencies.ToList();
        all.Sort();
        if (all.Count > 0)
        {
            r.AvgLatencyMs = all.Average();
            r.P50Ms = Pct(all, 50);
            r.P95Ms = Pct(all, 95);
            r.P99Ms = Pct(all, 99);
            r.MaxLatencyMs = all[^1];
        }
    }

    private static double Pct(List<double> sorted, int p)
    {
        if (sorted.Count == 0) return 0;
        int idx = (int)Math.Ceiling(p / 100.0 * sorted.Count) - 1;
        idx = Math.Clamp(idx, 0, sorted.Count - 1);
        return sorted[idx];
    }

    private static List<(string, string)> ParseHeaders(string raw)
    {
        var list = new List<(string, string)>();
        if (string.IsNullOrWhiteSpace(raw)) return list;
        foreach (var line in raw.Split('\n'))
        {
            var t = line.Trim();
            var i = t.IndexOf(':');
            if (i > 0) list.Add((t[..i].Trim(), t[(i + 1)..].Trim()));
        }
        return list;
    }
}
