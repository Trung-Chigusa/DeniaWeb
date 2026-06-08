using DeniaWeb.Models;

namespace DeniaWeb.ViewModels;

public sealed record LogLine(DateTime Time, string Message, Severity Severity)
{
    public string Display => $"[{Time:HH:mm:ss}] {Message}";
}
