using System.Text;
using SecureUpdate.Core;
using Xunit;

namespace SecureUpdate.Tests;

public class HashUtilTests
{
    [Fact]
    public void Sha256Hex_known_vector_empty_string()
    {
        // SHA-256 of empty input
        var hex = HashUtil.Sha256Hex(ReadOnlySpan<byte>.Empty);
        Assert.Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", hex);
    }

    [Fact]
    public void Sha256Hex_known_vector_abc()
    {
        var hex = HashUtil.Sha256Hex(Encoding.ASCII.GetBytes("abc"));
        Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hex);
    }

    [Fact]
    public async Task Sha256FileHexAsync_matches_in_memory_hash()
    {
        var tmp = Path.GetTempFileName();
        try
        {
            var data = Encoding.UTF8.GetBytes("Secure Update System");
            await File.WriteAllBytesAsync(tmp, data);
            var fileHash = await HashUtil.Sha256FileHexAsync(tmp);
            var memHash = HashUtil.Sha256Hex(data);
            Assert.Equal(memHash, fileHash);
        }
        finally
        {
            File.Delete(tmp);
        }
    }

    [Fact]
    public void ConstantTimeEqualsHex_matches_case_insensitive()
    {
        Assert.True(HashUtil.ConstantTimeEqualsHex("aabbcc", "AABBCC"));
        Assert.True(HashUtil.ConstantTimeEqualsHex("00ff", "00ff"));
        Assert.False(HashUtil.ConstantTimeEqualsHex("aabbcc", "aabbcd"));
        Assert.False(HashUtil.ConstantTimeEqualsHex("aa", "aabb"));
    }
}
