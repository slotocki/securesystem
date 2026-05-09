using System.Globalization;
using System.Security.Cryptography;

namespace SecureUpdate.Core;

/// <summary>
/// Streaming SHA-256 helpers. We never load entire update packages into memory.
/// </summary>
public static class HashUtil
{
    /// <summary>
    /// Computes SHA-256 over a file and returns it as lowercase hex.
    /// </summary>
    public static async Task<string> Sha256FileHexAsync(string path, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                                            bufferSize: 81920, useAsync: true);
        using var sha = SHA256.Create();
        var hash = await sha.ComputeHashAsync(fs, ct).ConfigureAwait(false);
        return ToHex(hash);
    }

    /// <summary>
    /// Computes SHA-256 over an in-memory buffer.
    /// </summary>
    public static string Sha256Hex(ReadOnlySpan<byte> data)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(data, hash);
        return ToHex(hash);
    }

    /// <summary>
    /// Constant-time comparison of two hex strings (case-insensitive).
    /// Avoids early exit on first mismatching byte.
    /// </summary>
    public static bool ConstantTimeEqualsHex(string a, string b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);
        if (a.Length != b.Length) return false;

        int diff = 0;
        for (int i = 0; i < a.Length; i++)
        {
            diff |= char.ToLowerInvariant(a[i]) ^ char.ToLowerInvariant(b[i]);
        }
        return diff == 0;
    }

    private static string ToHex(ReadOnlySpan<byte> bytes)
    {
        var sb = new System.Text.StringBuilder(bytes.Length * 2);
        foreach (var b in bytes)
        {
            sb.Append(b.ToString("x2", CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }
}
