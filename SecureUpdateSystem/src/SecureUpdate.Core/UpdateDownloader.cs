using System.Net.Http;

namespace SecureUpdate.Core;

/// <summary>
/// Async helpers for fetching metadata + signature + update package over HTTPS.
/// All paths returned are local files inside a working directory — never streamed
/// straight into the running app.
/// </summary>
public sealed class UpdateDownloader
{
    private readonly HttpClient _http;

    public UpdateDownloader(HttpClient http)
    {
        ArgumentNullException.ThrowIfNull(http);
        _http = http;
    }

    /// <summary>Download a remote URL into the given local file.</summary>
    public async Task DownloadToFileAsync(Uri url, string destinationPath, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);

        using var resp = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();

        var dir = Path.GetDirectoryName(destinationPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        await using var src = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var dst = new FileStream(destinationPath, FileMode.Create, FileAccess.Write,
                                              FileShare.None, 81920, useAsync: true);
        await src.CopyToAsync(dst, ct).ConfigureAwait(false);
    }
}
