using SecureUpdate.Core;
using Xunit;

namespace SecureUpdate.Tests;

public class SemVerTests
{
    [Theory]
    [InlineData("1.0.0", "1.0.0", 0)]
    [InlineData("1.0.1", "1.0.0", 1)]
    [InlineData("1.0.0", "1.0.1", -1)]
    [InlineData("2.0.0", "1.99.99", 1)]
    [InlineData("1.10.0", "1.9.0", 1)]
    [InlineData("0.0.1", "0.0.0", 1)]
    public void Compare_returns_expected(string a, string b, int expectedSign)
    {
        var result = SemVer.Compare(a, b);
        Assert.Equal(expectedSign, Math.Sign(result));
    }

    [Theory]
    [InlineData("1.0")]
    [InlineData("1")]
    [InlineData("1.0.0.0")]
    [InlineData("1.0.x")]
    [InlineData("")]
    [InlineData("v1.0.0")]
    public void Parse_rejects_malformed(string bad)
    {
        Assert.ThrowsAny<Exception>(() => SemVer.Parse(bad));
    }

    [Fact]
    public void IsNewer_and_IsOlder_are_consistent()
    {
        Assert.True(SemVer.IsNewer("2.0.0", "1.0.0"));
        Assert.True(SemVer.IsOlder("1.0.0", "2.0.0"));
        Assert.False(SemVer.IsNewer("1.0.0", "1.0.0"));
        Assert.False(SemVer.IsOlder("1.0.0", "1.0.0"));
    }
}
