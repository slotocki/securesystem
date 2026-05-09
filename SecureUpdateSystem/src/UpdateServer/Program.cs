using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SecureUpdate.Core;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRouting();
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(p =>
        p.AllowAnyHeader().AllowAnyMethod().AllowAnyOrigin());
});

var app = builder.Build();

// In production, terminate TLS at a reverse proxy (IIS / Nginx / YARP) OR run
// Kestrel with HTTPS directly:
//   builder.WebHost.ConfigureKestrel(o => o.ListenAnyIP(443,
//       lo => lo.UseHttps("path/to/cert.pfx", "<password>")));
// During development, the launchSettings.json maps to https://localhost:5001.
app.UseHttpsRedirection();
app.UseCors();

// Resolve a writable directory for releases:
//   1. ENV: SECUREUPDATE_RELEASES_DIR
//   2. wwwroot/releases under content root
var contentRoot = builder.Environment.ContentRootPath;
var releasesDir = Environment.GetEnvironmentVariable("SECUREUPDATE_RELEASES_DIR")
                  ?? Path.Combine(contentRoot, "wwwroot", "releases");
Directory.CreateDirectory(releasesDir);

app.Logger.LogInformation("Serving releases from: {Dir}", releasesDir);

// Static file serving for the binary update packages (and the .json + .json.sig files
// themselves). Custom content type provider registers .sig as application/pgp-signature.
var contentTypeProvider = new FileExtensionContentTypeProvider();
contentTypeProvider.Mappings[".sig"] = "application/pgp-signature";
contentTypeProvider.Mappings[".json"] = "application/json";

app.UseStaticFiles(new StaticFileOptions
{
    FileProvider = new PhysicalFileProvider(releasesDir),
    RequestPath = "/releases",
    ContentTypeProvider = contentTypeProvider,
    ServeUnknownFileTypes = false,
});

// GET /updates/latest -> returns the latest signed metadata document.
app.MapGet("/updates/latest", ([FromServices] ILoggerFactory lf) =>
{
    var logger = lf.CreateLogger("UpdatesEndpoint");
    var metadataPath = Path.Combine(releasesDir, "updates.json");
    if (!File.Exists(metadataPath))
    {
        logger.LogWarning("updates.json not found in {Dir}", releasesDir);
        return Results.NotFound(new { error = "no updates published" });
    }

    try
    {
        var json = File.ReadAllText(metadataPath);
        var meta = JsonSerializer.Deserialize<UpdateMetadata>(json);
        if (meta is null) return Results.Problem("Invalid metadata on server.");
        return Results.Json(meta);
    }
    catch (JsonException ex)
    {
        logger.LogError(ex, "Failed to parse updates.json");
        return Results.Problem("Invalid metadata on server.");
    }
});

// GET /updates/latest.sig -> raw detached signature bytes.
app.MapGet("/updates/latest.sig", () =>
{
    var sigPath = Path.Combine(releasesDir, "updates.json.sig");
    if (!File.Exists(sigPath)) return Results.NotFound();
    var bytes = File.ReadAllBytes(sigPath);
    return Results.File(bytes, "application/pgp-signature", "updates.json.sig");
});

// Health probe.
app.MapGet("/health", () => Results.Ok(new { status = "ok", time = DateTimeOffset.UtcNow }));

app.Run();

/// <summary>Marker class so test projects can reference Program.</summary>
public partial class Program { }
