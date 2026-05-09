namespace SecureUpdate.Core;

/// <summary>
/// Backend that verifies a detached signature against the metadata file.
/// </summary>
public interface IMetadataVerifier
{
    /// <summary>
    /// Verify <paramref name="signaturePath"/> against <paramref name="metadataPath"/>.
    /// Returns <c>true</c> only on a fully valid signature from a trusted key.
    /// Implementations MUST NOT throw on a bad signature — they return <c>false</c>.
    /// They MAY throw on infrastructure errors (gpg missing, key file unreadable, etc.).
    /// </summary>
    bool Verify(string metadataPath, string signaturePath);
}
