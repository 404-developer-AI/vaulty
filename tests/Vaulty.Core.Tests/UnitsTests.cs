using Vaulty.Core.Text;

namespace Vaulty.Core.Tests;

public sealed class UnitsTests
{
    [Fact]
    public void Sizes_percentages_and_counts_are_written_one_way()
    {
        Assert.Equal("512 B", Units.Size(512));
        Assert.Equal("60.0 MiB", Units.Size(60L << 20));
        Assert.Equal("246.5 GiB", Units.Size((long)(246.5 * (1L << 30))));
        Assert.Equal("1.5 TiB", Units.Size(3L << 39));

        Assert.Equal("0 %", Units.Percent(0.0));
        Assert.Equal("under 1 %", Units.Percent(0.0003));
        Assert.Equal("85 %", Units.Percent(0.85));
        Assert.Equal("12 %", Units.Percent(12));

        Assert.Equal("1 object", Units.Count(1, "object"));
        Assert.Equal("0 objects", Units.Count(0, "object"));
        Assert.Equal("36 objects", Units.Count(36, "object"));
        Assert.Equal("2 ZFS snapshots", Units.Count(2, "ZFS snapshot"));
        Assert.Equal("3 children", Units.Count(3, "child", "children"));
    }
}
