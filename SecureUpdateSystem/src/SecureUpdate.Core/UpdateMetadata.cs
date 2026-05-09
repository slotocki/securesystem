using System.Text.Json.Serialization;

namespace SecureUpdate.Core;

/// <summary>
/// Represents signed update metadata as published by the update server.
/// The <c>signature</c> field is left out — the detached signature is distributed
/// in a separate <c>updates.json.sig</c> file (see workflow with YubiKey/GPG).
/// </summary>
public sealed class UpdateMetadata
{
    /// <summary>Application identifier, e.g. "com.example.secureupdate".</summary>
    [JsonPropertyName("appId")]
    public string AppId { get; set; } = string.Empty;

    /// <summary>The version of the build being announced.</summary>
    [JsonPropertyName("currentVersion")]
    public string CurrentVersion { get; set; } = string.Empty;

    /// <summary>Lowest client version that may upgrade directly to this build.</summary>
    [JsonPropertyName("minSupportedVersion")]
    public string MinSupportedVersion { get; set; } = string.Empty;

    /// <summary>
    /// Monotonically increasing metadata sequence number — used to defend against
    /// rollback / freeze attacks on the metadata file itself.
    /// </summary>
    [JsonPropertyName("metadataVersion")]
    public long MetadataVersion { get; set; }

    /// <summary>UTC timestamp when this metadata was published.</summary>
    [JsonPropertyName("releasedAt")]
    public DateTimeOffset ReleasedAt { get; set; }

    /// <summary>UTC timestamp after which the client must refuse to install this update.</summary>
    [JsonPropertyName("expiresAt")]
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>HTTPS URL of the update package.</summary>
    [JsonPropertyName("updateUrl")]
    public string UpdateUrl { get; set; } = string.Empty;

    /// <summary>Size of the update package in bytes.</summary>
    [JsonPropertyName("packageSize")]
    public long PackageSize { get; set; }

    /// <summary>Hex-encoded SHA-256 hash of the update package contents.</summary>
    [JsonPropertyName("packageHash")]
    public string PackageHash { get; set; } = string.Empty;

    /// <summary>Source-control commit (audit/forensic info — not used for verification).</summary>
    [JsonPropertyName("sourceCommit")]
    public string SourceCommit { get; set; } = string.Empty;

    /// <summary>
    /// Free-form release notes / human-readable description.
    /// </summary>
    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;
}
