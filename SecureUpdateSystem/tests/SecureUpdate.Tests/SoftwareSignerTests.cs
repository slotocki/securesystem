using System.Security.Cryptography;
using SecureUpdate.Core;
using Xunit;

namespace SecureUpdate.Tests;

public class SoftwareSignerTests
{
    [Fact]
    public void Sign_then_verify_round_trip_succeeds()
    {
        var dir = Directory.CreateTempSubdirectory("secupd_test_").FullName;
        try
        {
            using var rsa = RSA.Create(2048);
            var privPem = rsa.ExportRSAPrivateKeyPem();
            var pubPem  = rsa.ExportSubjectPublicKeyInfoPem();

            var privPath = Path.Combine(dir, "priv.pem");
            var pubPath  = Path.Combine(dir, "pub.pem");
            var metaPath = Path.Combine(dir, "updates.json");
            var sigPath  = Path.Combine(dir, "updates.json.sig");

            File.WriteAllText(privPath, privPem);
            File.WriteAllText(pubPath, pubPem);
            File.WriteAllText(metaPath, """{"appId":"com.example.test","currentVersion":"1.0.0"}""");

            using (var signer = new SoftwareMetadataSigner(privPath))
            {
                signer.SignFile(metaPath, sigPath);
            }

            using var verifier = new SoftwareMetadataVerifier(pubPath);
            Assert.True(verifier.Verify(metaPath, sigPath));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Verify_fails_on_tampered_metadata()
    {
        var dir = Directory.CreateTempSubdirectory("secupd_test_").FullName;
        try
        {
            using var rsa = RSA.Create(2048);
            var privPath = Path.Combine(dir, "priv.pem");
            var pubPath  = Path.Combine(dir, "pub.pem");
            var metaPath = Path.Combine(dir, "updates.json");
            var sigPath  = Path.Combine(dir, "updates.json.sig");

            File.WriteAllText(privPath, rsa.ExportRSAPrivateKeyPem());
            File.WriteAllText(pubPath, rsa.ExportSubjectPublicKeyInfoPem());
            File.WriteAllText(metaPath, """{"appId":"com.example.test","currentVersion":"1.0.0"}""");

            using (var signer = new SoftwareMetadataSigner(privPath))
            {
                signer.SignFile(metaPath, sigPath);
            }

            // Tamper with metadata.
            File.WriteAllText(metaPath, """{"appId":"com.attacker.evil","currentVersion":"99.0.0"}""");

            using var verifier = new SoftwareMetadataVerifier(pubPath);
            Assert.False(verifier.Verify(metaPath, sigPath));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Verify_fails_with_wrong_public_key()
    {
        var dir = Directory.CreateTempSubdirectory("secupd_test_").FullName;
        try
        {
            using var signKey = RSA.Create(2048);
            using var otherKey = RSA.Create(2048);

            var privPath = Path.Combine(dir, "priv.pem");
            var wrongPubPath = Path.Combine(dir, "wrong-pub.pem");
            var metaPath = Path.Combine(dir, "updates.json");
            var sigPath  = Path.Combine(dir, "updates.json.sig");

            File.WriteAllText(privPath, signKey.ExportRSAPrivateKeyPem());
            File.WriteAllText(wrongPubPath, otherKey.ExportSubjectPublicKeyInfoPem());
            File.WriteAllText(metaPath, "payload");

            using (var signer = new SoftwareMetadataSigner(privPath))
            {
                signer.SignFile(metaPath, sigPath);
            }

            using var verifier = new SoftwareMetadataVerifier(wrongPubPath);
            Assert.False(verifier.Verify(metaPath, sigPath));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
