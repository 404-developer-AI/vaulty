using Vaulty.Core;

namespace Vaulty.Core.Tests;

public class ProductInfoTests
{
    [Fact]
    public void Version_is_semantic_and_has_no_build_metadata()
    {
        Assert.Matches(@"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$", ProductInfo.Version);
    }
}

public class ReleaseVersionTests
{
    [Theory]
    [InlineData("0.2.0-alpha.3", "0.2.0-alpha.4", -1)]
    [InlineData("0.2.0-alpha.10", "0.2.0-alpha.9", 1)]
    [InlineData("0.2.0-alpha.4", "0.2.0", -1)]
    [InlineData("0.2.0", "0.2.0-alpha.4", 1)]
    [InlineData("0.1.9", "0.2.0-alpha.1", -1)]
    [InlineData("0.2.0-alpha.3", "0.2.0-beta.1", -1)]
    [InlineData("0.2.0-alpha", "0.2.0-alpha.1", -1)]
    [InlineData("1.0.0", "0.99.99", 1)]
    [InlineData("v0.2.0", "0.2.0+abc", 0)]
    [InlineData("0.2.0-alpha.3", "0.2.0-alpha.3", 0)]
    public void Versions_compare_by_semantic_versioning_precedence(string a, string b, int expected)
    {
        Assert.Equal(expected, Math.Sign(ReleaseVersion.Compare(a, b)));
        Assert.Equal(-expected, Math.Sign(ReleaseVersion.Compare(b, a)));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("unknown")]
    [InlineData("0.2")]
    [InlineData("0.2.0-")]
    public void A_version_that_cannot_be_read_is_never_older(string? version)
    {
        Assert.Equal(0, ReleaseVersion.Compare(version, "0.2.0"));
        Assert.Equal(0, ReleaseVersion.Compare("0.2.0", version));
    }
}
