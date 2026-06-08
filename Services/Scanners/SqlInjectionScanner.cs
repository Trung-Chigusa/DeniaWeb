using System.Net.Http;
using System.Text.RegularExpressions;
using DeniaWeb.Models;

namespace DeniaWeb.Services.Scanners;

/// <summary>
/// Module 7: Kiểm tra DẤU HIỆU SQL Injection ở mức an toàn.
/// Chỉ gửi payload nhẹ (dấu nháy đơn) và dò thông báo lỗi SQL phổ biến.
/// Không dump dữ liệu, không khai thác.
/// </summary>
public sealed class SqlInjectionScanner : ISecurityScanner
{
    public string ModuleName => "SQL Injection";
    public bool IsEnabled(ScanProfile p) => p.CheckSqli;

    private static readonly string[] Params =
        { "id", "q", "search", "keyword", "name", "user", "page", "category", "item", "product" };

    private static readonly (string Pattern, string Db)[] ErrorSignatures =
    {
        ("you have an error in your sql syntax", "MySQL"),
        ("warning: mysql", "MySQL"),
        ("mysql_fetch", "MySQL"),
        ("unclosed quotation mark after the character string", "SQL Server"),
        ("microsoft ole db provider for sql server", "SQL Server"),
        ("sqlserver", "SQL Server"),
        ("ora-0", "Oracle"),
        ("oracle error", "Oracle"),
        ("postgresql query failed", "PostgreSQL"),
        ("pg_query", "PostgreSQL"),
        ("syntax error at or near", "PostgreSQL"),
        ("sqlite3::", "SQLite"),
        ("sqlite_error", "SQLite"),
        ("near \"", "SQLite"),
    };

    public async Task RunAsync(ScanContext ctx)
    {
        var sem = new SemaphoreSlim(ctx.Profile.MaxConcurrency);
        var tasks = Params.Select(async p =>
        {
            await sem.WaitAsync(ctx.Token);
            try { await ProbeParam(ctx, p); }
            finally { sem.Release(); }
        });
        await Task.WhenAll(tasks);
    }

    private async Task ProbeParam(ScanContext ctx, string param)
    {
        try
        {
            var ub = new UriBuilder(ctx.Target.BaseUri);
            var qpart = $"{param}={Uri.EscapeDataString("dwsqli'")}";
            ub.Query = string.IsNullOrEmpty(ub.Query) ? qpart : ub.Query.TrimStart('?') + "&" + qpart;
            var uri = ub.Uri;
            if (!ctx.Target.InScope(uri)) return;

            using var resp = await ctx.Http.GetAsync(uri, ctx.Token);
            var body = (await resp.Content.ReadAsStringAsync(ctx.Token)).ToLowerInvariant();

            foreach (var (pattern, db) in ErrorSignatures)
            {
                if (body.Contains(pattern))
                {
                    var snippet = ExtractSnippet(body, pattern);
                    ctx.Report(new Finding
                    {
                        Module = ModuleName,
                        Title = $"Nghi vấn SQL Injection tại tham số '{param}' ({db})",
                        Severity = Severity.High,
                        AffectedUrl = uri.ToString(),
                        Evidence = $"Gửi {param}=dwsqli'\nPhản hồi xuất hiện thông báo lỗi SQL ({db}):\n...{snippet}...",
                        Why = "Thông báo lỗi SQL lộ ra khi chèn dấu nháy đơn cho thấy đầu vào được ghép trực tiếp vào câu truy vấn — có nguy cơ SQL Injection.",
                        Remediation = "Dùng parameterized query / prepared statement hoặc ORM. Không ghép chuỗi vào câu lệnh SQL. Tắt hiển thị lỗi chi tiết ra người dùng.",
                        ConfigExample = "ASP.NET (ADO.NET):\n  cmd.CommandText = \"SELECT * FROM Users WHERE Id=@id\";\n  cmd.Parameters.AddWithValue(\"@id\", id);\n\nEF Core: dùng LINQ hoặc FromSqlInterpolated.",
                        OwaspMapping = "A03:2021 - Injection (SQLi)"
                    });
                    return; // 1 phát hiện cho tham số là đủ
                }
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            ctx.Log($"SQLi probe '{param}' lỗi: {ex.Message}", Severity.Info);
        }
    }

    private static string ExtractSnippet(string body, string pattern)
    {
        var idx = body.IndexOf(pattern, StringComparison.Ordinal);
        var start = Math.Max(0, idx - 30);
        var len = Math.Min(120, body.Length - start);
        return Regex.Replace(body.Substring(start, len), "\\s+", " ").Trim();
    }
}
