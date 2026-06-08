using DeniaWeb.Models;
using QuestPDF.Fluent;
using QuestPDF.Helpers;
using QuestPDF.Infrastructure;

namespace DeniaWeb.Services.Reporting;

/// <summary>Xuất báo cáo PDF (tiếng Việt) bằng QuestPDF.</summary>
public static class PdfReportGenerator
{
    private static bool _licenseSet;

    public static void Save(ScanResult r, string path)
    {
        if (!_licenseSet)
        {
            QuestPDF.Settings.License = LicenseType.Community;
            _licenseSet = true;
        }

        var priority = ScoreCalculator.PriorityList(r);

        Document.Create(doc =>
        {
            doc.Page(page =>
            {
                page.Size(PageSizes.A4);
                page.Margin(30);
                page.DefaultTextStyle(t => t.FontSize(10).FontFamily("Segoe UI", "Arial"));

                page.Header().Column(col =>
                {
                    col.Item().Text("DeniaWeb — Báo cáo kiểm tra bảo mật").FontSize(18).Bold().FontColor(Colors.Blue.Darken2);
                    col.Item().Text($"Mục tiêu: {r.TargetUrl}  ·  Host: {r.Host}").FontSize(9).FontColor(Colors.Grey.Darken1);
                    col.Item().Text($"Thời điểm: {r.StartedAt:dd/MM/yyyy HH:mm}  ·  Thời lượng: {r.DurationSeconds:F1}s").FontSize(9).FontColor(Colors.Grey.Darken1);
                    col.Item().PaddingTop(4).LineHorizontal(1).LineColor(Colors.Grey.Lighten1);
                });

                page.Content().PaddingVertical(10).Column(col =>
                {
                    col.Spacing(10);

                    col.Item().Row(row =>
                    {
                        row.Spacing(10);
                        ScoreBox(row, "Điểm bảo mật", $"{r.SecurityScore}/100", ScoreColor(r.SecurityScore));
                        ScoreBox(row, "Xếp hạng", r.Grade, ScoreColor(r.SecurityScore));
                        ScoreBox(row, "Nghiêm trọng", r.CriticalCount.ToString(), Colors.Red.Darken3);
                        ScoreBox(row, "Cao", r.HighCount.ToString(), Colors.Red.Medium);
                        ScoreBox(row, "Trung bình", r.MediumCount.ToString(), Colors.Orange.Medium);
                    });

                    col.Item().PaddingTop(6).Text("Danh sách ưu tiên sửa lỗi").FontSize(13).Bold();
                    if (priority.Count == 0)
                        col.Item().Text("Không có lỗi cần ưu tiên.").Italic().FontColor(Colors.Grey.Medium);
                    else
                        col.Item().Table(t =>
                        {
                            t.ColumnsDefinition(c => { c.ConstantColumn(22); c.ConstantColumn(75); c.RelativeColumn(3); c.RelativeColumn(2); });
                            t.Header(h =>
                            {
                                h.Cell().Background(Colors.Grey.Lighten3).Padding(3).Text("#").Bold().FontSize(9);
                                h.Cell().Background(Colors.Grey.Lighten3).Padding(3).Text("Mức độ").Bold().FontSize(9);
                                h.Cell().Background(Colors.Grey.Lighten3).Padding(3).Text("Lỗi").Bold().FontSize(9);
                                h.Cell().Background(Colors.Grey.Lighten3).Padding(3).Text("OWASP").Bold().FontSize(9);
                            });
                            int i = 1;
                            foreach (var f in priority)
                            {
                                t.Cell().Padding(3).Text((i++).ToString()).FontSize(9);
                                t.Cell().Padding(3).Text(f.Severity.ToVietnamese()).FontColor(f.Severity.ToColor()).Bold().FontSize(9);
                                t.Cell().Padding(3).Text(f.Title).FontSize(9);
                                t.Cell().Padding(3).Text(f.OwaspMapping ?? "").FontSize(9);
                            }
                        });

                    col.Item().PaddingTop(6).Text("Chi tiết phát hiện").FontSize(13).Bold();
                    foreach (var f in r.Findings)
                    {
                        col.Item().Border(1).BorderColor(Colors.Grey.Lighten2).Padding(8).Column(fc =>
                        {
                            fc.Spacing(3);
                            fc.Item().Row(row =>
                            {
                                row.RelativeItem().Text(f.Title).Bold().FontSize(11);
                                row.ConstantItem(90).AlignRight().Text(f.Severity.ToVietnamese())
                                   .FontColor(f.Severity.ToColor()).Bold();
                            });
                            fc.Item().Text($"{f.Module} · {f.AffectedUrl}").FontSize(8).FontColor(Colors.Grey.Darken1);
                            fc.Item().Text(t => { t.Span("Vì sao nguy hiểm: ").Bold(); t.Span(f.Why); });
                            if (!string.IsNullOrWhiteSpace(f.Evidence))
                                fc.Item().Background(Colors.Grey.Lighten4).Padding(5).Text(f.Evidence).FontSize(8).FontFamily("Consolas");
                            fc.Item().Text(t => { t.Span("Cách sửa: ").Bold(); t.Span(f.Remediation); });
                            if (!string.IsNullOrWhiteSpace(f.ConfigExample))
                                fc.Item().Background(Colors.Grey.Lighten4).Padding(5).Text(f.ConfigExample!).FontSize(8).FontFamily("Consolas");
                            if (!string.IsNullOrWhiteSpace(f.OwaspMapping))
                                fc.Item().Text(t => { t.Span("OWASP: ").Bold().FontSize(8); t.Span(f.OwaspMapping!).FontSize(8); });
                        });
                    }
                });

                page.Footer().AlignCenter().Text(t =>
                {
                    t.Span("DeniaWeb · Công cụ kiểm tra bảo mật được cấp phép · Trang ");
                    t.CurrentPageNumber();
                    t.Span(" / ");
                    t.TotalPages();
                });
            });
        }).GeneratePdf(path);
    }

    private static void ScoreBox(RowDescriptor row, string label, string value, string color)
    {
        row.RelativeItem().Background(Colors.Grey.Lighten4).Padding(8).Column(c =>
        {
            c.Item().Text(label).FontSize(8).FontColor(Colors.Grey.Darken1);
            c.Item().Text(value).FontSize(18).Bold().FontColor(color);
        });
    }

    private static string ScoreColor(int s) => s >= 80 ? "#10B981" : s >= 50 ? "#F59E0B" : "#EF4444";
}
