using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using DeniaWeb.Models;

namespace DeniaWeb.Converters;

/// <summary>Severity -> Brush (theo bảng màu).</summary>
public sealed class SeverityToBrushConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c)
    {
        var sev = value is Severity s ? s : Severity.Info;
        return (Brush)new BrushConverter().ConvertFromString(sev.ToColor())!;
    }
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => Binding.DoNothing;
}

/// <summary>Severity -> tên tiếng Việt.</summary>
public sealed class SeverityToTextConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c)
        => value is Severity s ? s.ToVietnamese() : "";
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => Binding.DoNothing;
}

/// <summary>bool -> Visibility (true = Visible).</summary>
public sealed class BoolToVisibilityConverter : IValueConverter
{
    public bool Invert { get; set; }
    public object Convert(object value, Type t, object p, CultureInfo c)
    {
        bool b = value is bool x && x;
        if (Invert) b = !b;
        return b ? Visibility.Visible : Visibility.Collapsed;
    }
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => Binding.DoNothing;
}

/// <summary>So sánh bằng (dùng cho nav selection -> bool).</summary>
public sealed class EqualityConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c)
        => value?.ToString() == p?.ToString();
    public object ConvertBack(object value, Type t, object p, CultureInfo c)
        => (value is bool b && b) ? p! : Binding.DoNothing;
}

/// <summary>index == parameter -> Visibility.Visible.</summary>
public sealed class IndexToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c)
    {
        if (value is int i && int.TryParse(p?.ToString(), out var target))
            return i == target ? Visibility.Visible : Visibility.Collapsed;
        return Visibility.Collapsed;
    }
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => Binding.DoNothing;
}

/// <summary>Chuỗi rỗng/null -> Collapsed, có nội dung -> Visible.</summary>
public sealed class StringToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c)
        => string.IsNullOrWhiteSpace(value as string) ? Visibility.Collapsed : Visibility.Visible;
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => Binding.DoNothing;
}

/// <summary>Điểm bảo mật -> màu.</summary>
public sealed class ScoreToBrushConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c)
    {
        int s = value is int i ? i : 0;
        var hex = s >= 80 ? "#10B981" : s >= 50 ? "#F59E0B" : "#EF4444";
        return (Brush)new BrushConverter().ConvertFromString(hex)!;
    }
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => Binding.DoNothing;
}
