using System;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows;
using SecureUpdate.Core;

namespace UpdateClient;

public partial class MainWindow : Window
{
    // Configuration baked into the client. In a real product these come from
    // a config file or compile-time constants — they are part of the trust root.
    private const string ExpectedAppId = "com.example.secureupdate";
    private const string ServerBaseUrl = "https://localhost:5001";
    private const string MetadataPath  = "/updates/latest";
    private const string SignaturePath = "/updates/latest.sig";

    private readonly string _workDir;
    private readonly VersionService _versionService;
    private readonly HttpClient _http;

    public MainWindow()
    {
        InitializeComponent();

        _workDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                "SecureUpdateClient");
        Directory.CreateDirectory(_workDir);

        _versionService = new VersionService(Path.Combine(_workDir, "version.json"));
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("SecureUpdateClient/1.0");

        RefreshHeader();
        Log("Client started.");
        Log($"Work dir: {_workDir}");
    }

    private void RefreshHeader()
    {
        var s = _versionService.Load();
        InstalledVersionText.Text = s.InstalledVersion;
        MetadataVersionText.Text = s.LastAcceptedMetadataVersion.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    private void Log(string line)
    {
        var ts = DateTimeOffset.Now.ToString("HH:mm:ss");
        LogBox.AppendText($"[{ts}] {line}{Environment.NewLine}");
        LogScroll.ScrollToEnd();
    }

    private void SetStatus(string msg) => StatusBarText.Text = msg;

    private void ClearLogButton_Click(object sender, RoutedEventArgs e) => LogBox.Clear();

    private async void CheckButton_Click(object sender, RoutedEventArgs e)
    {
        CheckButton.IsEnabled = false;
        try
        {
            await CheckForUpdatesAsync().ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            Log($"FATAL: {ex.Message}");
            SetStatus("Error.");
        }
        finally
        {
            CheckButton.IsEnabled = true;
            RefreshHeader();
        }
    }

    private async Task CheckForUpdatesAsync()
    {
        SetStatus("Checking for updates...");

        // 0. Self-integrity check (best-effort warning).
        SelfIntegrityCheck();

        // 1. Download metadata + signature into work dir.
        var metadataLocal = Path.Combine(_workDir, "updates.json");
        var signatureLocal = Path.Combine(_workDir, "updates.json.sig");

        Log($"Fetching {ServerBaseUrl}{MetadataPath} ...");
        var downloader = new UpdateDownloader(_http);
        await downloader.DownloadToFileAsync(new Uri(ServerBaseUrl + MetadataPath), metadataLocal).ConfigureAwait(true);
        Log($"Fetching {ServerBaseUrl}{SignaturePath} ...");
        await downloader.DownloadToFileAsync(new Uri(ServerBaseUrl + SignaturePath), signatureLocal).ConfigureAwait(true);

        // 2. Verify signature. We try GPG first (the YubiKey workflow); if gpg
        //    is not on PATH, we fall back to a software RSA public key shipped
        //    with the client at trusted-pubkey.pem.
        if (!VerifySignature(metadataLocal, signatureLocal))
        {
            Log("ABORT: signature verification failed.");
            SetStatus("Update rejected: bad signature.");
            return;
        }
        Log("Signature OK.");

        // 3. Parse metadata.
        var json = await File.ReadAllTextAsync(metadataLocal).ConfigureAwait(true);
        var meta = JsonSerializer.Deserialize<UpdateMetadata>(json);
        if (meta is null)
        {
            Log("ABORT: malformed metadata JSON.");
            SetStatus("Update rejected: invalid metadata.");
            return;
        }
        Log($"Server announces version {meta.CurrentVersion} (metadataVersion {meta.MetadataVersion}).");

        // 4. Apply policy checks (downgrade, freeze, expiry, app id, min version).
        var local = _versionService.Load();
        var decision = UpdateVerifier.Check(meta, local, ExpectedAppId, DateTimeOffset.UtcNow);
        Log($"Policy decision: {decision}");
        switch (decision)
        {
            case UpdateDecision.Accept:
                break;
            case UpdateDecision.AlreadyUpToDate:
                SetStatus("Already up to date.");
                return;
            default:
                SetStatus($"Update rejected: {decision}");
                return;
        }

        // 5. Download package.
        var pkgLocal = Path.Combine(_workDir, $"package-{meta.CurrentVersion}.bin");
        Log($"Downloading package: {meta.UpdateUrl}");
        await downloader.DownloadToFileAsync(new Uri(meta.UpdateUrl), pkgLocal).ConfigureAwait(true);
        var actualSize = new FileInfo(pkgLocal).Length;
        if (actualSize != meta.PackageSize)
        {
            Log($"ABORT: size mismatch (got {actualSize}, expected {meta.PackageSize}).");
            SetStatus("Update rejected: size mismatch.");
            return;
        }

        // 6. Hash check.
        Log("Hashing downloaded package...");
        var actualHash = await HashUtil.Sha256FileHexAsync(pkgLocal).ConfigureAwait(true);
        if (!HashUtil.ConstantTimeEqualsHex(actualHash, meta.PackageHash))
        {
            Log("ABORT: package hash mismatch — possible tampering or corrupted download.");
            File.Delete(pkgLocal);
            SetStatus("Update rejected: hash mismatch.");
            return;
        }
        Log("Hash OK.");

        // 7. Stage update — minimum requirement: package is now in the work dir.
        //    A real installer would launch a privileged helper here. We just
        //    record the new state.
        local.History.Add(new UpdateHistoryEntry
        {
            At = DateTimeOffset.UtcNow,
            FromVersion = local.InstalledVersion,
            ToVersion = meta.CurrentVersion,
            MetadataVersion = meta.MetadataVersion,
            PackageHash = meta.PackageHash,
            Status = "staged",
        });
        local.InstalledVersion = meta.CurrentVersion;
        local.LastAcceptedMetadataVersion = meta.MetadataVersion;
        _versionService.Save(local);

        Log($"Update {meta.CurrentVersion} staged at: {pkgLocal}");
        SetStatus($"Update staged: {meta.CurrentVersion}.");
        MessageBox.Show(this,
            $"Update {meta.CurrentVersion} downloaded and verified.\n\nPackage:\n{pkgLocal}",
            "Secure Update", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    /// <summary>
    /// Tries the GPG verifier first (matches YubiKey workflow). If gpg is not
    /// available, falls back to a software RSA verifier using a public key
    /// shipped alongside the client at trusted-pubkey.pem.
    /// </summary>
    private bool VerifySignature(string metadataPath, string signaturePath)
    {
        var gpg = Environment.GetEnvironmentVariable("SECUREUPDATE_GPG_PATH")
                  ?? @"C:\Program Files (x86)\GnuPG\bin\gpg.exe";
        var trustedFpr = Environment.GetEnvironmentVariable("SECUREUPDATE_TRUSTED_FPR");

        if (File.Exists(gpg))
        {
            Log($"Verifying signature via gpg ({gpg})...");
            try
            {
                var verifier = new GpgMetadataVerifier(gpg, trustedFpr);
                if (verifier.Verify(metadataPath, signaturePath)) return true;
                Log("gpg verification failed — falling through to software verifier.");
            }
            catch (Exception ex)
            {
                Log($"gpg verifier error: {ex.Message}");
            }
        }
        else
        {
            Log("gpg not found — falling back to software verifier.");
        }

        var pubKeyPath = Path.Combine(AppContext.BaseDirectory, "trusted-pubkey.pem");
        if (!File.Exists(pubKeyPath))
        {
            Log($"Software verifier disabled: {pubKeyPath} not found.");
            return false;
        }
        try
        {
            using var verifier = new SoftwareMetadataVerifier(pubKeyPath);
            return verifier.Verify(metadataPath, signaturePath);
        }
        catch (Exception ex)
        {
            Log($"software verifier error: {ex.Message}");
            return false;
        }
    }

    private void SelfIntegrityCheck()
    {
        try
        {
            var exe = Process.GetCurrentProcess().MainModule?.FileName
                      ?? Assembly.GetEntryAssembly()?.Location;
            if (string.IsNullOrEmpty(exe) || !File.Exists(exe)) return;

            var current = HashUtil.Sha256FileHexAsync(exe).GetAwaiter().GetResult();
            var s = _versionService.Load();
            if (string.IsNullOrEmpty(s.ClientExeSha256))
            {
                s.ClientExeSha256 = current;
                _versionService.Save(s);
                Log($"Self-integrity baseline recorded: {current[..16]}...");
                return;
            }
            if (!HashUtil.ConstantTimeEqualsHex(current, s.ClientExeSha256))
            {
                Log("WARNING: client executable hash differs from recorded baseline — possible tampering.");
            }
        }
        catch (Exception ex)
        {
            Log($"Self-integrity check skipped: {ex.Message}");
        }
    }
}
