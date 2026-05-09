using System.Diagnostics;

namespace SecureUpdate.Core;

/// <summary>
/// Signs metadata files by invoking <c>gpg</c> (Gpg4win on Windows) and asking
/// it to use the OpenPGP signing key that lives on a connected YubiKey 5.
///
/// Workflow:
///   1. The YubiKey is plugged in and recognised by GnuPG (gpg --card-status).
///   2. UpdateSigner calls <see cref="SignFile"/>.
///   3. gpg routes the signing operation to the smartcard; the user enters the PIN.
///   4. A detached binary signature is written to <c>signaturePath</c>.
///
/// The private key never leaves the YubiKey hardware.
/// </summary>
public sealed class YubiKeyMetadataSigner : IMetadataSigner
{
    private readonly string _gpgPath;
    private readonly string _gpgUser;

    /// <summary>
    /// </summary>
    /// <param name="gpgPath">Path to the gpg executable, e.g. <c>C:\Program Files (x86)\GnuPG\bin\gpg.exe</c>.</param>
    /// <param name="gpgUser">UID or full fingerprint of the OpenPGP signing key on the YubiKey.</param>
    public YubiKeyMetadataSigner(string gpgPath, string gpgUser)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(gpgPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(gpgUser);
        _gpgPath = gpgPath;
        _gpgUser = gpgUser;
    }

    /// <inheritdoc />
    public void SignFile(string metadataPath, string signaturePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(metadataPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(signaturePath);

        if (!File.Exists(metadataPath))
        {
            throw new FileNotFoundException("Metadata file not found.", metadataPath);
        }

        // Delete any previous signature so gpg never silently fails the --yes overwrite.
        if (File.Exists(signaturePath))
        {
            File.Delete(signaturePath);
        }

        var psi = new ProcessStartInfo
        {
            FileName = _gpgPath,
            UseShellExecute = false,
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            CreateNoWindow = true,
        };
        // Argument list (avoids quoting bugs on Windows paths with spaces).
        psi.ArgumentList.Add("--batch");
        psi.ArgumentList.Add("--yes");
        psi.ArgumentList.Add("--local-user");
        psi.ArgumentList.Add(_gpgUser);
        psi.ArgumentList.Add("--detach-sign");
        psi.ArgumentList.Add("--output");
        psi.ArgumentList.Add(signaturePath);
        psi.ArgumentList.Add(metadataPath);

        using var proc = Process.Start(psi)
            ?? throw new InvalidOperationException("Failed to start gpg process.");
        proc.WaitForExit();

        if (proc.ExitCode != 0)
        {
            var err = proc.StandardError.ReadToEnd();
            throw new InvalidOperationException($"GPG sign failed (exit {proc.ExitCode}): {err}");
        }

        if (!File.Exists(signaturePath))
        {
            throw new InvalidOperationException("GPG reported success but no signature file was written.");
        }
    }
}

/// <summary>
/// Verifier that calls <c>gpg --verify</c> against the detached signature.
/// Only signatures from a trusted public key (already imported into the local
/// gpg keyring) will succeed; everything else returns <c>false</c>.
/// </summary>
public sealed class GpgMetadataVerifier : IMetadataVerifier
{
    private readonly string _gpgPath;
    private readonly string? _trustedFingerprint;

    /// <param name="gpgPath">Path to the gpg executable.</param>
    /// <param name="trustedFingerprint">
    /// Optional 40-char fingerprint of the trusted release-signing key. If supplied,
    /// the verifier will additionally parse gpg status output and refuse signatures
    /// from any other key (defence-in-depth against a compromised local keyring).
    /// </param>
    public GpgMetadataVerifier(string gpgPath, string? trustedFingerprint = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(gpgPath);
        _gpgPath = gpgPath;
        _trustedFingerprint = trustedFingerprint?.Replace(" ", "", StringComparison.Ordinal).ToUpperInvariant();
    }

    /// <inheritdoc />
    public bool Verify(string metadataPath, string signaturePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(metadataPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(signaturePath);
        if (!File.Exists(metadataPath) || !File.Exists(signaturePath)) return false;

        var psi = new ProcessStartInfo
        {
            FileName = _gpgPath,
            UseShellExecute = false,
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("--status-fd");
        psi.ArgumentList.Add("1");
        psi.ArgumentList.Add("--verify");
        psi.ArgumentList.Add(signaturePath);
        psi.ArgumentList.Add(metadataPath);

        using var proc = Process.Start(psi);
        if (proc is null) return false;

        var stdout = proc.StandardOutput.ReadToEnd();
        proc.WaitForExit();

        if (proc.ExitCode != 0) return false;

        // gpg --status-fd emits machine-readable lines starting "[GNUPG:] ".
        // We require a VALIDSIG line; if a fingerprint is pinned, we check it.
        if (!stdout.Contains("[GNUPG:] VALIDSIG", StringComparison.Ordinal))
        {
            return false;
        }

        if (_trustedFingerprint is null) return true;

        foreach (var rawLine in stdout.Split('\n'))
        {
            var line = rawLine.Trim();
            if (!line.StartsWith("[GNUPG:] VALIDSIG ", StringComparison.Ordinal)) continue;
            var parts = line.Split(' ');
            // [GNUPG:] VALIDSIG <fingerprint> <date> ...
            if (parts.Length >= 3 &&
                string.Equals(parts[2], _trustedFingerprint, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }
}
