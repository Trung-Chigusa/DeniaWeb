using System.Net;
using System.Net.Http;
using DeniaWeb.Models;

namespace DeniaWeb.Services;

/// <summary>
/// Quản lý vòng đời HttpClient tập trung (tránh socket exhaustion),
/// cấu hình timeout/redirect/UA hợp lý cho từng mục đích.
/// </summary>
public sealed class HttpClientProvider : IDisposable
{
    private readonly SocketsHttpHandler _redirectHandler;
    private readonly SocketsHttpHandler _noRedirectHandler;

    public HttpClientProvider()
    {
        _redirectHandler = CreateHandler(allowRedirect: true);
        _noRedirectHandler = CreateHandler(allowRedirect: false);
    }

    private static SocketsHttpHandler CreateHandler(bool allowRedirect) => new()
    {
        AllowAutoRedirect = allowRedirect,
        MaxConnectionsPerServer = 1000,
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        AutomaticDecompression = DecompressionMethods.All,
        UseCookies = false, // tự đọc Set-Cookie để phân tích
        ConnectTimeout = TimeSpan.FromSeconds(15),
        // Bỏ qua lỗi chứng chỉ để vẫn quét được site cert lỗi (ta tự đánh giá cert riêng)
        SslOptions = new System.Net.Security.SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = (_, _, _, _) => true
        }
    };

    /// <summary>HttpClient theo dõi redirect (dùng để lấy nội dung trang cuối).</summary>
    public HttpClient Create(ScanProfile profile, bool followRedirects = true)
    {
        var client = new HttpClient(followRedirects ? _redirectHandler : _noRedirectHandler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromSeconds(profile.RequestTimeoutSeconds)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(profile.UserAgent);
        client.DefaultRequestHeaders.Accept.ParseAdd("text/html,application/xhtml+xml,*/*");
        return client;
    }

    /// <summary>HttpClient tối giản cho load test (timeout riêng).</summary>
    public HttpClient CreateForLoadTest(int timeoutSeconds, string userAgent)
    {
        var client = new HttpClient(_noRedirectHandler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromSeconds(timeoutSeconds)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(userAgent);
        return client;
    }

    public void Dispose()
    {
        _redirectHandler.Dispose();
        _noRedirectHandler.Dispose();
    }
}
