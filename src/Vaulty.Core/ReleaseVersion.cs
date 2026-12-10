using System.Globalization;

namespace Vaulty.Core;

/// <summary>Release versions (<c>MAJOR.MINOR.PATCH</c> with an optional pre-release such as <c>-alpha.3</c>), compared by semantic versioning precedence.</summary>
public static class ReleaseVersion
{
    /// <summary>
    /// Negative when <paramref name="a"/> is older than <paramref name="b"/>, positive when newer, zero when equal or when
    /// either cannot be read (an unknown version is never reported as older). A pre-release is older than its release.
    /// </summary>
    public static int Compare(string? a, string? b)
    {
        if (Parse(a) is not { } x || Parse(b) is not { } y) return 0;
        for (var i = 0; i < 3; i++)
        {
            var core = x.Core[i].CompareTo(y.Core[i]);
            if (core != 0) return core;
        }
        if (x.Pre.Length == 0 || y.Pre.Length == 0) return y.Pre.Length.CompareTo(x.Pre.Length) switch { > 0 => 1, < 0 => -1, _ => 0 };
        for (var i = 0; i < Math.Min(x.Pre.Length, y.Pre.Length); i++)
        {
            var left = x.Pre[i];
            var right = y.Pre[i];
            var leftNumber = long.TryParse(left, NumberStyles.None, CultureInfo.InvariantCulture, out var l);
            var rightNumber = long.TryParse(right, NumberStyles.None, CultureInfo.InvariantCulture, out var r);
            var part = (leftNumber, rightNumber) switch
            {
                (true, true) => l.CompareTo(r),
                (true, false) => -1,
                (false, true) => 1,
                _ => string.CompareOrdinal(left, right),
            };
            if (part != 0) return Math.Sign(part);
        }
        return x.Pre.Length.CompareTo(y.Pre.Length);
    }

    private static (long[] Core, string[] Pre)? Parse(string? version)
    {
        if (string.IsNullOrWhiteSpace(version)) return null;
        var text = version.Trim().TrimStart('v').Split('+')[0];
        var dash = text.IndexOf('-', StringComparison.Ordinal);
        var core = (dash < 0 ? text : text[..dash]).Split('.');
        if (core.Length != 3) return null;
        var numbers = new long[3];
        for (var i = 0; i < 3; i++)
        {
            if (!long.TryParse(core[i], NumberStyles.None, CultureInfo.InvariantCulture, out numbers[i])) return null;
        }
        var pre = dash < 0 ? [] : text[(dash + 1)..].Split('.');
        return pre.Any(p => p.Length == 0) ? null : (numbers, pre);
    }
}
