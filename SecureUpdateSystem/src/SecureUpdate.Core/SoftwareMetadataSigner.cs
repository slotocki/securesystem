using System.Security.Cryptography;

namespace SecureUpdate.Core;

/// <summary>
/// Software-only signer that loads an RSA private key from a PEM file
/// and produces a raw RSA-SHA256 signature (PKCS#1 v1.5) over the metadata.
/// Used as a fallback when no YubiKey / hardware backend is available
/// (e.g. dev/test machines, CI fixtures).
/// </summary>
public sealed class SoftwareMetadataSigner : IMetadataSigner, IDisposable
{
    private readonly RSA _rsa;

    /// <summary>
    /// Construct a signer from a PEM-encoded private key file.
    /// </summary>
    public SoftwareMetadataSigner(string privateKeyPemPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(privateKeyPemPath);
        if (!File.Exists(privateKeyPemPath))
        {
            throw new FileNotFoundException("Private key file not found.", privateKeyPemPath);
        }

        var pem = File.ReadAllText(privateKeyPemPath);
        _rsa = RSA.Create();
        _rsa.ImportFromPem(pem);
    }

    /// <inheritdoc />
    public void SignFile(string metadataPath, string signaturePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(metadataPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(signaturePath);

        var data = File.ReadAllBytes(metadataPath);
        var sig = _rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        File.WriteAllBytes(signaturePath, sig);
    }

    /// <inheritdoc />
    public void Dispose() => _rsa.Dispose();
}

/// <summary>
/// Verifier counterpart to <see cref="SoftwareMetadataSigner"/>:
/// loads an RSA public key from PEM and verifies the detached signature.
/// </summary>
public sealed class SoftwareMetadataVerifier : IMetadataVerifier, IDisposable
{
    private readonly RSA _rsa;

    public SoftwareMetadataVerifier(string publicKeyPemPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(publicKeyPemPath);
        if (!File.Exists(publicKeyPemPath))
        {
            throw new FileNotFoundException("Public key file not found.", publicKeyPemPath);
        }

        var pem = File.ReadAllText(publicKeyPemPath);
        _rsa = RSA.Create();
        _rsa.ImportFromPem(pem);
    }

    /// <inheritdoc />
    public bool Verify(string metadataPath, string signaturePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(metadataPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(signaturePath);
        if (!File.Exists(metadataPath) || !File.Exists(signaturePath)) return false;

        try
        {
            var data = File.ReadAllBytes(metadataPath);
            var sig = File.ReadAllBytes(signaturePath);
            return _rsa.VerifyData(data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <inheritdoc />
    public void Dispose() => _rsa.Dispose();
}
