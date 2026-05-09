namespace SecureUpdate.Core;

/// <summary>
/// Result of policy-checking incoming update metadata.
/// </summary>
public enum UpdateDecision
{
    /// <summary>Metadata passes all policy checks; proceed with download.</summary>
    Accept,

    /// <summary>Metadata announces a version older than what is installed (rollback).</summary>
    RejectDowngrade,

    /// <summary>Metadata sequence number is &lt;= last accepted (rollback/freeze of metadata file).</summary>
    RejectMetadataRollback,

    /// <summary>Metadata <c>expiresAt</c> is in the past relative to system time (freeze).</summary>
    RejectExpired,

    /// <summary>Metadata <c>releasedAt</c> is far in the future — refuse (clock-skew / forgery).</summary>
    RejectFutureDated,

    /// <summary>Installed version is below <c>minSupportedVersion</c>; cannot upgrade directly.</summary>
    RejectMinVersion,

    /// <summary>Metadata announces a different application id.</summary>
    RejectAppMismatch,

    /// <summary>Metadata is already at the installed version.</summary>
    AlreadyUpToDate,
}

/// <summary>
/// Applies all non-cryptographic policy checks to metadata that has already
/// passed signature verification. Pure, fully unit-testable.
/// </summary>
public static class UpdateVerifier
{
    /// <summary>Allow up to one hour of forward clock skew on <c>releasedAt</c>.</summary>
    public static readonly TimeSpan MaxForwardSkew = TimeSpan.FromHours(1);

    /// <summary>
    /// </summary>
    /// <param name="meta">The freshly received, signature-verified metadata.</param>
    /// <param name="local">Local persisted state.</param>
    /// <param name="expectedAppId">Hard-coded expected app id baked into the client.</param>
    /// <param name="now">Current time (injectable for tests).</param>
    public static UpdateDecision Check(
        UpdateMetadata meta,
        LocalVersionState local,
        string expectedAppId,
        DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(meta);
        ArgumentNullException.ThrowIfNull(local);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedAppId);

        if (!string.Equals(meta.AppId, expectedAppId, StringComparison.Ordinal))
        {
            return UpdateDecision.RejectAppMismatch;
        }

        if (meta.MetadataVersion <= local.LastAcceptedMetadataVersion)
        {
            return UpdateDecision.RejectMetadataRollback;
        }

        if (meta.ExpiresAt <= now)
        {
            return UpdateDecision.RejectExpired;
        }

        if (meta.ReleasedAt > now + MaxForwardSkew)
        {
            return UpdateDecision.RejectFutureDated;
        }

        var cmp = SemVer.Compare(meta.CurrentVersion, local.InstalledVersion);
        if (cmp == 0) return UpdateDecision.AlreadyUpToDate;
        if (cmp < 0) return UpdateDecision.RejectDowngrade;

        // Installed version must be >= minSupportedVersion to upgrade directly.
        if (SemVer.Compare(local.InstalledVersion, meta.MinSupportedVersion) < 0)
        {
            return UpdateDecision.RejectMinVersion;
        }

        return UpdateDecision.Accept;
    }
}
