using System.Buffers.Binary;
using System.Security.Cryptography;
using Vaulty.Repository.Format;

namespace Vaulty.Repository.Tests;

/// <summary>
/// Inputs found by the nightly fuzzing. A parser may reject damaged input only with RepositoryFormatException or
/// IntegrityException: verification and restore report those per object, anything else would stop them.
/// </summary>
public class FuzzRegressionTests
{
    private static void AssertRejectedAsDamaged(Action parse)
    {
        var ex = Record.Exception(parse);
        Assert.NotNull(ex);
        Assert.True(ex is RepositoryFormatException or IntegrityException, $"Unexpected {ex.GetType().Name}: {ex.Message}");
    }

    [Fact]
    public void A_chunk_with_an_unknown_data_key_version_is_an_integrity_failure()
    {
        // Found by the chunk target: the header names data key version 23465985.
        var input = Convert.FromBase64String(
            "VlYAAAAAAAAAAKqqF5naV5ieyr04ixVGAQAAWQJMAQMAAWYQAQABZmYAAAAqqplmZndmZkn5mXcAZjAwMDAwFwEXmdpXmBaZ/57Kvch0mer+/wAAAVZm");
        using var keys = TestKeys.Fixed();

        AssertRejectedAsDamaged(() => ChunkCodec.Decode(keys, input));
    }

    [Fact]
    public void A_blob_with_an_unknown_data_key_version_is_an_integrity_failure()
    {
        // Found by the blob target: a sealed blob whose header names a data key version the tenant does not have.
        using var keys = TestKeys.Fixed();
        var blob = SealedBlob.Seal(keys, BlobType.Manifest, BlobKeyScope.ProtectedObject, TestKeys.Object, "manifest"u8).Bytes;
        BinaryPrimitives.WriteInt32BigEndian(blob.AsSpan(7, 4), unchecked((int)0x9121_2D21));

        Assert.Throws<IntegrityException>(() => SealedBlob.Open(keys, BlobType.Manifest, blob));
    }

    [Theory]
    [InlineData(0xFFFF_FFFFu)]
    [InlineData(0x8000_0000u)]
    [InlineData(2u)]
    public void A_pack_whose_trailer_counts_more_records_than_fit_is_a_format_error(uint trailerCount)
    {
        // Found by the pack target: a record count above int.MaxValue became a negative list capacity.
        var body = new byte[PackFormat.HeaderSize + ChunkCodec.HeaderSize];
        PackFormat.WriteHeader(body, TestKeys.Tenant);
        var trailer = PackFormat.Trailer(0, SHA256.HashData(body));
        BinaryPrimitives.WriteUInt32BigEndian(trailer.AsSpan(4, 4), trailerCount);
        var pack = body.Concat(trailer).ToArray();

        Assert.Throws<RepositoryFormatException>(() => PackFormat.Parse(pack, TestKeys.Tenant, "00"));
    }
}
