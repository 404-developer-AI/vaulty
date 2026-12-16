using System.Globalization;

namespace Vaulty.Core.Text;

/// <summary>Sizes, percentages and counts written the same way everywhere: in the portal, in mail and in the vault's alarms.</summary>
public static class Units
{
    /// <summary>A size in binary units (KiB, MiB, GiB, TiB), with one decimal from MiB on.</summary>
    public static string Size(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1L << 20 => (bytes / 1024.0).ToString("0", CultureInfo.InvariantCulture) + " KiB",
        < 1L << 30 => (bytes / (double)(1L << 20)).ToString("0.0", CultureInfo.InvariantCulture) + " MiB",
        < 1L << 40 => (bytes / (double)(1L << 30)).ToString("0.0", CultureInfo.InvariantCulture) + " GiB",
        _ => (bytes / (double)(1L << 40)).ToString("0.0", CultureInfo.InvariantCulture) + " TiB",
    };

    /// <summary>A whole percentage of a fraction (0.5 is "50 %"); a little but not nothing is "under 1 %", never "0 %".</summary>
    public static string Percent(double fraction) =>
        fraction is > 0 and < 0.005 ? "under 1 %" : (fraction * 100).ToString("0", CultureInfo.InvariantCulture) + " %";

    /// <summary>A whole percentage already counted (12 is "12 %").</summary>
    public static string Percent(int percent) => percent.ToString(CultureInfo.InvariantCulture) + " %";

    /// <summary>A count with its noun in singular or plural: "1 object", "3 objects".</summary>
    public static string Count(long count, string singular, string? plural = null) =>
        $"{count.ToString(CultureInfo.InvariantCulture)} {(count == 1 ? singular : plural ?? singular + "s")}";
}
