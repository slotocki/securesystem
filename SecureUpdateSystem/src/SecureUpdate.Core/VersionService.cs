using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecureUpdate.Core;

/// <summary>
/// Local state persisted by the client between runs. Stored as <c>version.json</c>.
/// Used to enforce monotonic <c>metadataVersion</c> and to refuse downgrades.
/// </summary>
public sealed class LocalVersionState
{
    [JsonPropertyName("installedVersion")]
    public string InstalledVersion { get; set; } = "0.0.0";

    [JsonPropertyName("lastAcceptedMetadataVersion")]
    public long LastAcceptedMetadataVersion { get; set; }

    [JsonPropertyName("clientExeSha256")]
    public string? ClientExeSha256 { get; set; }

    [JsonPropertyName("history")]
    public List<UpdateHistoryEntry> History { get; set; } = new();
}

/// <summary>
/// Single record in the update history.
/// </summary>
public sealed class UpdateHistoryEntry
{
    [JsonPropertyName("at")]
    public DateTimeOffset At { get; set; }

    [JsonPropertyName("fromVersion")]
    public string FromVersion { get; set; } = string.Empty;

    [JsonPropertyName("toVersion")]
    public string ToVersion { get; set; } = string.Empty;

    [JsonPropertyName("metadataVersion")]
    public long MetadataVersion { get; set; }

    [JsonPropertyName("packageHash")]
    public string PackageHash { get; set; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; set; } = string.Empty;
}

/// <summary>
/// Reads / writes <see cref="LocalVersionState"/> to disk with atomic replace.
/// </summary>
public sealed class VersionService
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly string _path;

    public VersionService(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        _path = path;
    }

    /// <summary>Load existing state or return a fresh default if none exists.</summary>
    public LocalVersionState Load()
    {
        if (!File.Exists(_path)) return new LocalVersionState();
        try
        {
            var json = File.ReadAllText(_path);
            return JsonSerializer.Deserialize<LocalVersionState>(json, JsonOpts) ?? new LocalVersionState();
        }
        catch (JsonException)
        {
            // Corrupt file: fail closed by treating as fresh state.
            // Caller may decide to back up the corrupt file separately.
            return new LocalVersionState();
        }
    }

    /// <summary>Persist <paramref name="state"/> atomically (write tmp + replace).</summary>
    public void Save(LocalVersionState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var tmp = _path + ".tmp";
        var json = JsonSerializer.Serialize(state, JsonOpts);
        File.WriteAllText(tmp, json);
        if (File.Exists(_path)) File.Replace(tmp, _path, null);
        else File.Move(tmp, _path);
    }
}
