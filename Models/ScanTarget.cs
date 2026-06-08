namespace DeniaWeb.Models;

/// <summary>Mục tiêu quét: chỉ phạm vi đúng host được nhập (và subdomain của nó).</summary>
public sealed class ScanTarget
{
    public string RawInput { get; set; } = "";

    /// <summary>URL gốc đã chuẩn hoá, vd https://example.com.</summary>
    public Uri BaseUri { get; set; } = null!;

    public string Host => BaseUri.Host;

    public string Scheme => BaseUri.Scheme;

    /// <summary>Domain gốc dùng để giới hạn dò subdomain (vd example.com).</summary>
    public string RegistrableDomain { get; set; } = "";

    public bool IsIpAddress { get; set; }

    /// <summary>Danh sách subdomain phát hiện được (trong phạm vi cho phép).</summary>
    public List<string> DiscoveredSubdomains { get; } = new();

    /// <summary>Kiểm tra một URL có nằm trong phạm vi được phép quét hay không.</summary>
    public bool InScope(Uri uri)
    {
        var h = uri.Host.ToLowerInvariant();
        var host = Host.ToLowerInvariant();
        if (h == host) return true;
        if (IsIpAddress) return h == host;
        if (string.IsNullOrEmpty(RegistrableDomain)) return false;
        var rd = RegistrableDomain.ToLowerInvariant();
        return h == rd || h.EndsWith("." + rd);
    }

    public static bool TryParse(string input, out ScanTarget? target, out string error)
    {
        target = null;
        error = "";
        input = (input ?? "").Trim();
        if (string.IsNullOrWhiteSpace(input))
        {
            error = "Bạn chưa nhập URL mục tiêu.";
            return false;
        }
        if (!input.Contains("://"))
            input = "http://" + input;

        if (!Uri.TryCreate(input, UriKind.Absolute, out var uri) ||
            (uri.Scheme != "http" && uri.Scheme != "https"))
        {
            error = "URL không hợp lệ. Ví dụ: https://example.com hoặc http://192.168.1.225";
            return false;
        }

        var isIp = System.Net.IPAddress.TryParse(uri.Host, out _);
        target = new ScanTarget
        {
            RawInput = input,
            BaseUri = uri,
            IsIpAddress = isIp,
            RegistrableDomain = isIp ? uri.Host : GetRegistrableDomain(uri.Host)
        };
        return true;
    }

    /// <summary>Lấy domain đăng ký gần đúng (2 nhãn cuối, có xử lý một số TLD 2 cấp phổ biến).</summary>
    private static string GetRegistrableDomain(string host)
    {
        host = host.ToLowerInvariant().TrimEnd('.');
        var parts = host.Split('.');
        if (parts.Length <= 2) return host;

        var twoLevelTlds = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "com.vn","net.vn","org.vn","edu.vn","gov.vn","co.uk","org.uk","ac.uk","com.au","co.jp"
        };
        var lastTwo = string.Join('.', parts[^2], parts[^1]);
        if (twoLevelTlds.Contains(lastTwo) && parts.Length >= 3)
            return string.Join('.', parts[^3], parts[^2], parts[^1]);
        return lastTwo;
    }
}
