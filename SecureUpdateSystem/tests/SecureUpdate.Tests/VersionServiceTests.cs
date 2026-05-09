using SecureUpdate.Core;
using Xunit;

namespace SecureUpdate.Tests;

public class VersionServiceTests
{
    [Fact]
    public void Load_returns_default_when_file_missing()
    {
        var dir = Directory.CreateTempSubdirectory("secupd_vs_").FullName;
        try
        {
            var svc = new VersionService(Path.Combine(dir, "version.json"));
            var s = svc.Load();
            Assert.Equal("0.0.0", s.InstalledVersion);
            Assert.Equal(0, s.LastAcceptedMetadataVersion);
            Assert.Empty(s.History);
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void Save_then_Load_round_trips()
    {
        var dir = Directory.CreateTempSubdirectory("secupd_vs_").FullName;
        try
        {
            var path = Path.Combine(dir, "version.json");
            var svc = new VersionService(path);
            var s = new LocalVersionState
            {
                InstalledVersion = "1.2.3",
                LastAcceptedMetadataVersion = 42,
                ClientExeSha256 = "deadbeef",
            };
            s.History.Add(new UpdateHistoryEntry
            {
                At = DateTimeOffset.UtcNow,
                FromVersion = "1.2.2",
                ToVersion = "1.2.3",
                MetadataVersion = 42,
                PackageHash = "abc",
                Status = "staged",
            });
            svc.Save(s);

            var loaded = svc.Load();
            Assert.Equal("1.2.3", loaded.InstalledVersion);
            Assert.Equal(42, loaded.LastAcceptedMetadataVersion);
            Assert.Equal("deadbeef", loaded.ClientExeSha256);
            Assert.Single(loaded.History);
            Assert.Equal("staged", loaded.History[0].Status);
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void Load_returns_default_on_corrupt_file()
    {
        var dir = Directory.CreateTempSubdirectory("secupd_vs_").FullName;
        try
        {
            var path = Path.Combine(dir, "version.json");
            File.WriteAllText(path, "this is not json {{{");
            var svc = new VersionService(path);
            var s = svc.Load();
            Assert.Equal("0.0.0", s.InstalledVersion);
            Assert.Equal(0, s.LastAcceptedMetadataVersion);
        }
        finally { Directory.Delete(dir, recursive: true); }
    }
}
