namespace SecureUpdate.Core;

/// <summary>
/// Backend that produces a detached signature for a metadata file.
/// Two implementations exist:
///   - <c>SoftwareMetadataSigner</c> — RSA/ECDSA key from a PEM file (fallback).
///   - <c>YubiKeyMetadataSigner</c>  — invokes <c>gpg</c> using an OpenPGP key on a YubiKey.
/// </summary>
public interface IMetadataSigner
{
    /// <summary>
    /// Sign the contents of <paramref name="metadataPath"/> and write the
    /// detached signature to <paramref name="signaturePath"/>.
    /// </summary>
    void SignFile(string metadataPath, string signaturePath);
}
