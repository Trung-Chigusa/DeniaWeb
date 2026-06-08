using System.Net.Http;
using DeniaWeb.Models;

namespace DeniaWeb.Services;

/// <summary>Ngữ cảnh dùng chung cho tất cả module quét trong một phiên.</summary>
public sealed class ScanContext
{
    public required ScanTarget Target { get; init; }
    public required ScanProfile Profile { get; init; }
    public required HttpClient Http { get; init; }
    public required HttpClient HttpNoRedirect { get; init; }
    public required CancellationToken Token { get; init; }

    private readonly Action<string, Severity> _log;
    private readonly Action<Finding> _onFinding;

    public ScanContext(Action<string, Severity> log, Action<Finding> onFinding)
    {
        _log = log;
        _onFinding = onFinding;
    }

    public void Log(string message, Severity sev = Severity.Info) => _log(message, sev);

    public void Report(Finding f) => _onFinding(f);

    /// <summary>Kết quả chi tiết từng security header (module 1) để hiển thị dạng bảng.</summary>
    public List<SecurityHeaderResult> HeaderResults { get; } = new();

    /// <summary>Các form đăng nhập phát hiện được (để module kiểm tra lockout dùng).</summary>
    public List<LoginFormRef> LoginForms { get; } = new();

    /// <summary>Subdomain phát hiện được trong phạm vi cho phép.</summary>
    public List<string> Subdomains { get; } = new();

    private readonly SemaphoreSlim _primaryLock = new(1, 1);
    private bool _primaryFetched;
    public HttpResponseMessage? PrimaryResponse { get; private set; }
    public string PrimaryHtml { get; private set; } = "";

    /// <summary>Tải trang chính một lần và cache lại để các module dùng chung.</summary>
    public async Task EnsurePrimaryAsync()
    {
        if (_primaryFetched) return;
        await _primaryLock.WaitAsync(Token);
        try
        {
            if (_primaryFetched) return;
            try
            {
                PrimaryResponse = await Http.GetAsync(Target.BaseUri, Token);
                var ct = PrimaryResponse.Content.Headers.ContentType?.MediaType ?? "";
                if (ct.Contains("html") || ct.Contains("text") || ct == "")
                    PrimaryHtml = await PrimaryResponse.Content.ReadAsStringAsync(Token);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                Log($"Không tải được trang chính: {ex.Message}", Severity.Medium);
            }
            _primaryFetched = true;
        }
        finally { _primaryLock.Release(); }
    }
}

/// <summary>Tham chiếu một form đăng nhập đã phát hiện.</summary>
public sealed record LoginFormRef(string Url, string Html, string Method);

/// <summary>Giao diện chung cho mỗi module quét.</summary>
public interface ISecurityScanner
{
    string ModuleName { get; }
    bool IsEnabled(ScanProfile profile);
    Task RunAsync(ScanContext ctx);
}
