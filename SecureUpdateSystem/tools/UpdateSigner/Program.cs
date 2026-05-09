using System.Globalization;
using System.Text.Json;
using SecureUpdate.Core;

namespace UpdateSigner;

/// <summary>
/// Command-line tool used by the release engineer:
///
///   UpdateSigner --package app-1.0.1.zip
///                --version 1.0.1
///                --min-supported 1.0.0
///                --metadata-version 3
///                --update-url https://example.com/releases/app-1.0.1.zip
///                --app-id com.example.secureupdate
///                --output-dir ./out
///                --backend yubikey
///                --gpg-path "C:\Program Files (x86)\GnuPG\bin\gpg.exe"
///                --gpg-user "ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234"
///
/// Two backends are supported:
///   --backend software   (RSA key in PEM file, --private-key path/to/private.pem)
///   --backend yubikey    (gpg + OpenPGP key on YubiKey)
/// </summary>
internal static class Program
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    public static async Task<int> Main(string[] args)
    {
        try
        {
            var cli = ArgParser.Parse(args);
            if (cli.ShowHelp)
            {
                PrintHelp();
                return 0;
            }

            return await RunAsync(cli).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or FileNotFoundException)
        {
            Console.Error.WriteLine($"ERROR: {ex.Message}");
            return 2;
        }
    }

    private static async Task<int> RunAsync(SignerArgs cli)
    {
        if (!File.Exists(cli.PackagePath))
        {
            throw new FileNotFoundException("Package file not found.", cli.PackagePath);
        }

        Directory.CreateDirectory(cli.OutputDir);

        Console.WriteLine($"[*] Hashing {cli.PackagePath} ...");
        var hash = await HashUtil.Sha256FileHexAsync(cli.PackagePath).ConfigureAwait(false);
        var size = new FileInfo(cli.PackagePath).Length;
        Console.WriteLine($"    SHA-256: {hash}");
        Console.WriteLine($"    Size:    {size} bytes");

        var meta = new UpdateMetadata
        {
            AppId = cli.AppId,
            CurrentVersion = cli.Version,
            MinSupportedVersion = cli.MinSupported,
            MetadataVersion = cli.MetadataVersion,
            ReleasedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(cli.ExpiryDays),
            UpdateUrl = cli.UpdateUrl,
            PackageSize = size,
            PackageHash = hash,
            SourceCommit = cli.SourceCommit ?? string.Empty,
            Description = cli.Description ?? string.Empty,
        };

        // Sanity-check: metadata version must parse cleanly as semver too.
        _ = SemVer.Parse(meta.CurrentVersion);
        _ = SemVer.Parse(meta.MinSupportedVersion);
        if (SemVer.Compare(meta.MinSupportedVersion, meta.CurrentVersion) > 0)
        {
            throw new InvalidOperationException("minSupportedVersion must be <= currentVersion.");
        }

        var metadataPath = Path.Combine(cli.OutputDir, "updates.json");
        var signaturePath = metadataPath + ".sig";

        var json = JsonSerializer.Serialize(meta, JsonOpts);
        await File.WriteAllTextAsync(metadataPath, json).ConfigureAwait(false);
        Console.WriteLine($"[*] Wrote metadata: {metadataPath}");

        IMetadataSigner signer = cli.Backend switch
        {
            "yubikey" => new YubiKeyMetadataSigner(
                cli.GpgPath ?? throw new ArgumentException("--gpg-path is required for yubikey backend"),
                cli.GpgUser ?? throw new ArgumentException("--gpg-user is required for yubikey backend")),

            "software" => new SoftwareMetadataSigner(
                cli.PrivateKeyPath ?? throw new ArgumentException("--private-key is required for software backend")),

            _ => throw new ArgumentException($"Unknown backend: {cli.Backend}"),
        };

        Console.WriteLine($"[*] Signing with backend: {cli.Backend}");
        try
        {
            signer.SignFile(metadataPath, signaturePath);
        }
        finally
        {
            (signer as IDisposable)?.Dispose();
        }

        Console.WriteLine($"[+] Signature written: {signaturePath}");
        Console.WriteLine();
        Console.WriteLine("Distribute BOTH files to the update server:");
        Console.WriteLine($"  - {Path.GetFileName(metadataPath)}");
        Console.WriteLine($"  - {Path.GetFileName(signaturePath)}");
        return 0;
    }

    private static void PrintHelp()
    {
        Console.WriteLine("UpdateSigner — sign update metadata.");
        Console.WriteLine();
        Console.WriteLine("Required:");
        Console.WriteLine("  --package <path>           Path to update package (zip / msi / exe).");
        Console.WriteLine("  --version <semver>         Version of this build (e.g. 1.0.1).");
        Console.WriteLine("  --min-supported <semver>   Lowest client version that may upgrade directly.");
        Console.WriteLine("  --metadata-version <n>     Monotonic metadata sequence number.");
        Console.WriteLine("  --update-url <url>         HTTPS URL where the package will be hosted.");
        Console.WriteLine("  --app-id <id>              Application id (e.g. com.example.secureupdate).");
        Console.WriteLine("  --output-dir <dir>         Where to write updates.json + updates.json.sig.");
        Console.WriteLine("  --backend <software|yubikey>");
        Console.WriteLine();
        Console.WriteLine("Software backend:");
        Console.WriteLine("  --private-key <pem-path>   PEM-encoded RSA private key.");
        Console.WriteLine();
        Console.WriteLine("YubiKey backend:");
        Console.WriteLine("  --gpg-path <path>          Path to gpg.exe (e.g. C:\\Program Files (x86)\\GnuPG\\bin\\gpg.exe).");
        Console.WriteLine("  --gpg-user <fpr|uid>       Fingerprint or UID of OpenPGP key on YubiKey.");
        Console.WriteLine();
        Console.WriteLine("Optional:");
        Console.WriteLine("  --expiry-days <n>          Days from now until expiresAt (default 30).");
        Console.WriteLine("  --description <text>       Release notes.");
        Console.WriteLine("  --source-commit <sha>      Git commit (audit trail).");
    }
}

internal sealed class SignerArgs
{
    public string PackagePath { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string MinSupported { get; set; } = string.Empty;
    public long MetadataVersion { get; set; }
    public string UpdateUrl { get; set; } = string.Empty;
    public string AppId { get; set; } = string.Empty;
    public string OutputDir { get; set; } = string.Empty;
    public string Backend { get; set; } = "software";
    public string? PrivateKeyPath { get; set; }
    public string? GpgPath { get; set; }
    public string? GpgUser { get; set; }
    public int ExpiryDays { get; set; } = 30;
    public string? Description { get; set; }
    public string? SourceCommit { get; set; }
    public bool ShowHelp { get; set; }
}

internal static class ArgParser
{
    public static SignerArgs Parse(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        var a = new SignerArgs();
        if (args.Length == 0 || args.Contains("--help") || args.Contains("-h"))
        {
            a.ShowHelp = true;
            return a;
        }

        for (int i = 0; i < args.Length; i++)
        {
            string key = args[i];
            string Next() => (i + 1 < args.Length) ? args[++i] : throw new ArgumentException($"Missing value for {key}");
            switch (key)
            {
                case "--package":          a.PackagePath = Next(); break;
                case "--version":          a.Version = Next(); break;
                case "--min-supported":    a.MinSupported = Next(); break;
                case "--metadata-version": a.MetadataVersion = long.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--update-url":       a.UpdateUrl = Next(); break;
                case "--app-id":           a.AppId = Next(); break;
                case "--output-dir":       a.OutputDir = Next(); break;
                case "--backend":          a.Backend = Next().ToLowerInvariant(); break;
                case "--private-key":      a.PrivateKeyPath = Next(); break;
                case "--gpg-path":         a.GpgPath = Next(); break;
                case "--gpg-user":         a.GpgUser = Next(); break;
                case "--expiry-days":      a.ExpiryDays = int.Parse(Next(), CultureInfo.InvariantCulture); break;
                case "--description":      a.Description = Next(); break;
                case "--source-commit":    a.SourceCommit = Next(); break;
                default:
                    throw new ArgumentException($"Unknown argument: {key}");
            }
        }

        // Required arg validation.
        ArgumentException.ThrowIfNullOrWhiteSpace(a.PackagePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(a.Version);
        ArgumentException.ThrowIfNullOrWhiteSpace(a.MinSupported);
        ArgumentException.ThrowIfNullOrWhiteSpace(a.UpdateUrl);
        ArgumentException.ThrowIfNullOrWhiteSpace(a.AppId);
        ArgumentException.ThrowIfNullOrWhiteSpace(a.OutputDir);
        if (a.MetadataVersion <= 0) throw new ArgumentException("--metadata-version must be > 0");

        return a;
    }
}
