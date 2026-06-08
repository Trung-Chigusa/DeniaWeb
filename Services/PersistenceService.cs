using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using DeniaWeb.Models;

namespace DeniaWeb.Services;

/// <summary>Lưu/đọc profile cấu hình và lịch sử quét dưới dạng JSON.</summary>
public sealed class PersistenceService
{
    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() }
    };

    public string BaseDir { get; }
    public string ProfilePath { get; }
    public string HistoryDir { get; }

    public PersistenceService()
    {
        BaseDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "DeniaWeb");
        Directory.CreateDirectory(BaseDir);
        ProfilePath = Path.Combine(BaseDir, "profile.json");
        HistoryDir = Path.Combine(BaseDir, "history");
        Directory.CreateDirectory(HistoryDir);
    }

    public ScanProfile LoadProfile()
    {
        try
        {
            if (File.Exists(ProfilePath))
                return JsonSerializer.Deserialize<ScanProfile>(File.ReadAllText(ProfilePath), Json) ?? new ScanProfile();
        }
        catch { }
        return new ScanProfile();
    }

    public void SaveProfile(ScanProfile p)
    {
        try { File.WriteAllText(ProfilePath, JsonSerializer.Serialize(p, Json)); }
        catch { }
    }

    public void SaveHistory(ScanResult r)
    {
        try
        {
            var name = $"{r.StartedAt:yyyyMMdd_HHmmss}_{Sanitize(r.Host)}.json";
            File.WriteAllText(Path.Combine(HistoryDir, name), JsonSerializer.Serialize(r, Json));
        }
        catch { }
    }

    public List<ScanHistoryEntry> ListHistory()
    {
        var list = new List<ScanHistoryEntry>();
        try
        {
            foreach (var file in Directory.GetFiles(HistoryDir, "*.json").OrderByDescending(f => f))
            {
                try
                {
                    var r = JsonSerializer.Deserialize<ScanResult>(File.ReadAllText(file), Json);
                    if (r is not null)
                        list.Add(new ScanHistoryEntry(file, r.Host, r.TargetUrl, r.StartedAt, r.SecurityScore, r.Grade, r.Findings.Count));
                }
                catch { }
            }
        }
        catch { }
        return list;
    }

    public ScanResult? LoadHistory(string path)
    {
        try { return JsonSerializer.Deserialize<ScanResult>(File.ReadAllText(path), Json); }
        catch { return null; }
    }

    private static string Sanitize(string s) =>
        string.Concat(s.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));
}

public sealed record ScanHistoryEntry(
    string FilePath, string Host, string Url, DateTime When, int Score, string Grade, int FindingCount);
