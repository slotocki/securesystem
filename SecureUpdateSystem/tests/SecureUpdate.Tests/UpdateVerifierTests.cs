using SecureUpdate.Core;
using Xunit;

namespace SecureUpdate.Tests;

public class UpdateVerifierTests
{
    private const string AppId = "com.example.secureupdate";
    private static readonly DateTimeOffset Now = new(2026, 5, 9, 12, 0, 0, TimeSpan.Zero);

    private static UpdateMetadata GoodMeta() => new()
    {
        AppId = AppId,
        CurrentVersion = "1.0.1",
        MinSupportedVersion = "1.0.0",
        MetadataVersion = 5,
        ReleasedAt = Now.AddMinutes(-5),
        ExpiresAt = Now.AddDays(30),
        UpdateUrl = "https://example.com/releases/app-1.0.1.zip",
        PackageSize = 1234,
        PackageHash = new string('a', 64),
    };

    private static LocalVersionState GoodLocal() => new()
    {
        InstalledVersion = "1.0.0",
        LastAcceptedMetadataVersion = 4,
    };

    [Fact]
    public void Accepts_valid_upgrade()
    {
        var d = UpdateVerifier.Check(GoodMeta(), GoodLocal(), AppId, Now);
        Assert.Equal(UpdateDecision.Accept, d);
    }

    [Fact]
    public void Rejects_downgrade_in_version()
    {
        var meta = GoodMeta();
        meta.CurrentVersion = "0.9.0";
        // metadataVersion still > local so we don't trip the rollback check first
        var d = UpdateVerifier.Check(meta, GoodLocal(), AppId, Now);
        Assert.Equal(UpdateDecision.RejectDowngrade, d);
    }

    [Fact]
    public void Rejects_metadata_rollback_when_seq_lower_or_equal()
    {
        var meta = GoodMeta();
        meta.MetadataVersion = 4; // equal to local
        var d = UpdateVerifier.Check(meta, GoodLocal(), AppId, Now);
        Assert.Equal(UpdateDecision.RejectMetadataRollback, d);
    }

    [Fact]
    public void Rejects_expired_metadata()
    {
        var meta = GoodMeta();
        meta.ExpiresAt = Now.AddSeconds(-1);
        var d = UpdateVerifier.Check(meta, GoodLocal(), AppId, Now);
        Assert.Equal(UpdateDecision.RejectExpired, d);
    }

    [Fact]
    public void Rejects_future_dated_metadata_beyond_skew()
    {
        var meta = GoodMeta();
        meta.ReleasedAt = Now.AddHours(2); // > 1h forward skew
        var d = UpdateVerifier.Check(meta, GoodLocal(), AppId, Now);
        Assert.Equal(UpdateDecision.RejectFutureDated, d);
    }

    [Fact]
    public void Rejects_app_id_mismatch()
    {
        var meta = GoodMeta();
        meta.AppId = "com.attacker.evil";
        var d = UpdateVerifier.Check(meta, GoodLocal(), AppId, Now);
        Assert.Equal(UpdateDecision.RejectAppMismatch, d);
    }

    [Fact]
    public void Rejects_when_installed_below_min_supported()
    {
        var meta = GoodMeta();
        meta.MinSupportedVersion = "1.0.0";
        var local = GoodLocal();
        local.InstalledVersion = "0.5.0";
        var d = UpdateVerifier.Check(meta, local, AppId, Now);
        Assert.Equal(UpdateDecision.RejectMinVersion, d);
    }

    [Fact]
    public void Reports_already_up_to_date()
    {
        var meta = GoodMeta();
        var local = GoodLocal();
        local.InstalledVersion = meta.CurrentVersion; // 1.0.1 == 1.0.1
        var d = UpdateVerifier.Check(meta, local, AppId, Now);
        Assert.Equal(UpdateDecision.AlreadyUpToDate, d);
    }
}
