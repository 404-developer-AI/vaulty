using Vaulty.Web.Browse;

namespace Vaulty.Integration.Tests.Web;

/// <summary>Sizes and names as every page writes them.</summary>
public sealed class ObjectLabelsTests
{
    [Fact]
    public void Sizes_are_binary_and_the_same_everywhere()
    {
        Assert.Equal("512 B", ObjectLabels.Size(512));
        Assert.Equal("2 KiB", ObjectLabels.Size(2048));
        Assert.Equal("60.0 MiB", ObjectLabels.Size(60L << 20));
        Assert.Equal("246.5 GiB", ObjectLabels.Size((long)(246.5 * (1L << 30))));
        Assert.Equal("1.5 TiB", ObjectLabels.Size(3L << 39));
    }

    [Fact]
    public void A_name_loses_its_address_only_where_the_address_is_shown_apart()
    {
        Assert.Equal("Bram Janssens", ObjectLabels.WithoutAddress("Bram Janssens (bram@example.com)", "bram@example.com"));
        Assert.Equal("Bram Janssens", ObjectLabels.WithoutAddress("Bram Janssens (BRAM@example.com)", "bram@example.com"));
        Assert.Equal("Bram Janssens (bram@example.com) – archive", ObjectLabels.WithoutAddress("Bram Janssens (bram@example.com) – archive", "bram@example.com"));
        Assert.Equal("Sales", ObjectLabels.WithoutAddress("Sales", null));
        Assert.Equal(" (bram@example.com)", ObjectLabels.WithoutAddress(" (bram@example.com)", "bram@example.com"));
    }
}
