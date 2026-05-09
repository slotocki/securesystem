using System.Globalization;

namespace SecureUpdate.Core;

/// <summary>
/// Minimal semantic-version comparator (MAJOR.MINOR.PATCH).
/// Pre-release/build metadata is ignored deliberately — the update system
/// rejects anything that does not parse as numeric MAJOR.MINOR.PATCH so that
/// version comparisons cannot be fooled by exotic strings.
/// </summary>
public static class SemVer
{
    /// <summary>
    /// Parses a string of the form "MAJOR.MINOR.PATCH" into a 3-tuple.
    /// Throws <see cref="FormatException"/> on malformed input.
    /// </summary>
    public static (int Major, int Minor, int Patch) Parse(string version)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(version);

        var parts = version.Split('.');
        if (parts.Length != 3)
        {
            throw new FormatException($"Version '{version}' is not in MAJOR.MINOR.PATCH form.");
        }

        if (!int.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var maj) ||
            !int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var min) ||
            !int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out var pat))
        {
            throw new FormatException($"Version '{version}' contains non-numeric component.");
        }

        if (maj < 0 || min < 0 || pat < 0)
        {
            throw new FormatException($"Version '{version}' must not contain negative components.");
        }

        return (maj, min, pat);
    }

    /// <summary>
    /// Returns &lt;0 if <paramref name="a"/> is older than <paramref name="b"/>,
    /// 0 if equal, &gt;0 if newer.
    /// </summary>
    public static int Compare(string a, string b)
    {
        var (am, ami, ap) = Parse(a);
        var (bm, bmi, bp) = Parse(b);

        if (am != bm) return am.CompareTo(bm);
        if (ami != bmi) return ami.CompareTo(bmi);
        return ap.CompareTo(bp);
    }

    /// <summary>True if <paramref name="candidate"/> is strictly newer than <paramref name="current"/>.</summary>
    public static bool IsNewer(string candidate, string current) => Compare(candidate, current) > 0;

    /// <summary>True if <paramref name="candidate"/> is strictly older than <paramref name="current"/>.</summary>
    public static bool IsOlder(string candidate, string current) => Compare(candidate, current) < 0;
}
