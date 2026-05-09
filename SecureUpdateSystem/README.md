# Secure Software Update System for Desktop Applications

**Kościuszkon 2026 — Honeywell Theme #1**
.NET 8, Windows-only, with hardware-backed signing on a YubiKey 5 (OpenPGP + GnuPG).

This repository implements a small but production-shaped update system for a
Windows desktop application. It defends the update channel against tampering,
MITM, downgrade, rollback/freeze of metadata, and (partially) supply-chain
compromise of the signing key.

---

## Table of contents

1. [Solution layout](#1-solution-layout)
2. [Build and run](#2-build-and-run)
3. [Architecture](#3-architecture)
4. [Update metadata format](#4-update-metadata-format)
5. [YubiKey + OpenPGP signing workflow](#5-yubikey--openpgp-signing-workflow)
6. [Security analysis (SAST / SCA)](#6-security-analysis-sast--sca)
7. [Threat model](#7-threat-model)
8. [Tests](#8-tests)
9. [Limitations](#9-limitations)

---

## 1. Solution layout

```
SecureUpdateSystem/
├── SecureUpdateSystem.sln
├── Directory.Build.props          # global analyzer + SecurityCodeScan settings
├── src/
│   ├── SecureUpdate.Core/         # shared library (metadata, hashing, signers,
│   │                              #   verifiers, version policy)
│   ├── UpdateServer/              # ASP.NET Core minimal API hosting metadata
│   │                              #   + signature + release packages
│   └── UpdateClient/              # WPF (net8.0-windows) desktop client
├── tools/
│   └── UpdateSigner/              # console tool for signing metadata
│                                  #   (software RSA OR YubiKey via gpg)
├── tests/
│   └── SecureUpdate.Tests/        # xUnit tests for SemVer, hash,
│                                  #   policy checks, signer round-trip
└── docs/
```

Build target: **.NET 8** SDK, Windows. The WPF client targets `net8.0-windows`;
all other projects are platform-neutral `net8.0` so the test project also runs
on a CI agent.

---

## 2. Build and run

### 2.1. Prerequisites

- .NET 8 SDK
- Windows 10/11 (for the WPF client)
- For the YubiKey workflow: [Gpg4win](https://www.gpg4win.org/) and a YubiKey 5
  with the OpenPGP applet configured (signing subkey present).

### 2.2. Build

```powershell
cd SecureUpdateSystem
dotnet build SecureUpdateSystem.sln -c Release
```

### 2.3. Run tests

```powershell
dotnet test tests\SecureUpdate.Tests
```

### 2.4. Generate a software signing keypair (fallback only — not for prod)

```powershell
# Using OpenSSL (or any tool that produces PEM):
openssl genrsa -out keys\private.pem 4096
openssl rsa -in keys\private.pem -pubout -out keys\public.pem

# Copy public key next to UpdateClient.exe so the software verifier can load it:
copy keys\public.pem src\UpdateClient\bin\Release\net8.0-windows\trusted-pubkey.pem
```

### 2.5. Sign a release with the software backend

```powershell
dotnet run --project tools\UpdateSigner -- `
  --package src\UpdateServer\wwwroot\releases\app-1.0.1.zip `
  --version 1.0.1 `
  --min-supported 1.0.0 `
  --metadata-version 3 `
  --update-url https://localhost:5001/releases/app-1.0.1.zip `
  --app-id com.example.secureupdate `
  --output-dir src\UpdateServer\wwwroot\releases `
  --backend software `
  --private-key keys\private.pem `
  --description "Bugfix release" `
  --source-commit deadbeefcafe
```

This writes `updates.json` and `updates.json.sig` next to the package.

### 2.6. Sign a release with the YubiKey backend

See [section 5](#5-yubikey--openpgp-signing-workflow).

### 2.7. Run the server

```powershell
dotnet run --project src\UpdateServer
# Listens on https://localhost:5001
# - GET /updates/latest      -> JSON metadata
# - GET /updates/latest.sig  -> detached signature bytes
# - GET /releases/<file>     -> static release files
# - GET /health
```

For production: terminate TLS at IIS / Nginx / YARP, or configure Kestrel
directly with a real certificate (see commented snippet in
`src/UpdateServer/Program.cs`).

### 2.8. Run the client

```powershell
dotnet run --project src\UpdateClient
```

Click **Sprawdź aktualizacje**. The log pane shows every step:
self-integrity check → metadata fetch → signature verification → policy
checks → package download → hash check → stage.

---

## 3. Architecture

```
                 ┌─────────────────────────┐
                 │      UpdateSigner       │
                 │  (release engineer's    │
                 │      workstation)       │
                 └────────────┬────────────┘
                              │  produces
                              ▼
                 ┌─────────────────────────┐
        gpg ────►│  updates.json +         │
   ┌────────┐    │  updates.json.sig       │
   │YubiKey │    │  app-1.0.1.zip          │
   │  5     │    └────────────┬────────────┘
   └────────┘                 │ uploaded to
                              ▼
                 ┌─────────────────────────┐
                 │      UpdateServer       │
                 │  (ASP.NET Core, HTTPS)  │
                 └────────────┬────────────┘
                              │ HTTPS
                              ▼
                 ┌─────────────────────────┐
                 │      UpdateClient       │
                 │   (WPF on Windows)      │
                 │                         │
                 │  • verify gpg signature │
                 │  • policy checks        │
                 │  • SHA-256 of package   │
                 │  • stage update         │
                 └─────────────────────────┘
```

Key types in `SecureUpdate.Core`:

| Type | Responsibility |
|------|----------------|
| `UpdateMetadata` | DTO for the signed JSON document |
| `SemVer` | Strict MAJOR.MINOR.PATCH parsing + comparison |
| `HashUtil` | Streaming SHA-256, constant-time hex compare |
| `IMetadataSigner` / `IMetadataVerifier` | Backend-agnostic crypto contract |
| `SoftwareMetadataSigner` / `SoftwareMetadataVerifier` | RSA-SHA256 PKCS#1 v1.5 from PEM |
| `YubiKeyMetadataSigner` | Detached `gpg --detach-sign` using key on YubiKey |
| `GpgMetadataVerifier` | `gpg --verify` with optional pinned fingerprint |
| `UpdateVerifier` | Pure policy: downgrade / freeze / expiry / app-id checks |
| `VersionService` | Persisted `version.json` (atomic replace) |
| `UpdateDownloader` | Streaming HTTPS download |

---

## 4. Update metadata format

`updates.json` is the **only** file the server is required to sign. The package
itself is not signed directly — its SHA-256 is part of the signed metadata, so
tampering with the package fails the hash check and tampering with the metadata
fails the signature check.

```json
{
  "appId": "com.example.secureupdate",
  "currentVersion": "1.0.1",
  "minSupportedVersion": "1.0.0",
  "metadataVersion": 3,
  "releasedAt": "2026-05-09T12:00:00+00:00",
  "expiresAt":  "2026-06-08T12:00:00+00:00",
  "updateUrl":  "https://example.com/releases/app-1.0.1.zip",
  "packageSize": 12345678,
  "packageHash": "<lowercase hex SHA-256 of the package>",
  "sourceCommit": "deadbeefcafe1234",
  "description": "Bugfix release"
}
```

Distribution: **two files**, both served over HTTPS.

| File | Endpoint | Content-Type |
|------|----------|--------------|
| metadata | `/updates/latest` | `application/json` |
| detached signature | `/updates/latest.sig` | `application/pgp-signature` |

---

## 5. YubiKey + OpenPGP signing workflow

The release engineer's workstation has:

- A **YubiKey 5** with the OpenPGP applet configured per Yubico's guide
  *Using Your YubiKey with OpenPGP* — a signing-capable subkey is present.
- **Gpg4win** installed; `gpg.exe` on `PATH`.

### 5.1. One-time setup verification

```text
> gpg --card-status

Reader ...........: Yubico YubiKey OTP+FIDO+CCID 0
Application ID ...: D2760001240103040006XXXXXXXX0000
Application type .: OpenPGP
Version ..........: 3.4
Manufacturer .....: Yubico
Serial number ....: XXXXXXXX
Name of cardholder: Release Engineer
Signature key ....: ABCD 1234 ABCD 1234 ABCD  1234 ABCD 1234 ABCD 1234
      created ....: 2026-04-15 09:30:00
Encryption key....: [keygrip]
Authentication key: [keygrip]
General key info..: pub  rsa4096/0xABCD1234ABCD1234 2026-04-15 Release Engineer
sec>  rsa4096/0xABCD1234ABCD1234  created: 2026-04-15  expires: 2028-04-15
                                  card-no: 0006 XXXXXXXX
ssb>  rsa4096/...
```

The `>` after `sec>` / `ssb>` indicates the private material lives on the
smart card — exactly what we want.

### 5.2. Sign metadata with the YubiKey via `UpdateSigner`

```powershell
dotnet run --project tools\UpdateSigner -- `
  --package src\UpdateServer\wwwroot\releases\app-1.0.1.zip `
  --version 1.0.1 `
  --min-supported 1.0.0 `
  --metadata-version 3 `
  --update-url https://example.com/releases/app-1.0.1.zip `
  --app-id com.example.secureupdate `
  --output-dir src\UpdateServer\wwwroot\releases `
  --backend yubikey `
  --gpg-path "C:\Program Files (x86)\GnuPG\bin\gpg.exe" `
  --gpg-user ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234
```

Internally `YubiKeyMetadataSigner` runs:

```text
gpg --batch --yes \
    --local-user ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234 \
    --detach-sign \
    --output updates.json.sig \
    updates.json
```

GnuPG prompts for the YubiKey **user PIN** (via the pinentry dialog) on the
first signing operation; subsequent signatures during the same session are
silent until the card is removed or the agent forgets the PIN.

### 5.3. Manual one-liner (without our tool)

```powershell
gpg --local-user ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234 `
    --detach-sign updates.json
```

### 5.4. Client-side verification

The client calls `gpg --verify updates.json.sig updates.json` and parses the
machine-readable `--status-fd 1` output, requiring a `VALIDSIG` line. If
`SECUREUPDATE_TRUSTED_FPR` is set, the client *also* requires that fingerprint
to match the one in the `VALIDSIG` line — defense-in-depth against an attacker
who manages to import a rogue key into the local gpg keyring.

If `gpg.exe` is not present, the client falls back to `SoftwareMetadataVerifier`
using `trusted-pubkey.pem` shipped next to the executable.

---

## 6. Security analysis (SAST / SCA)

### 6.1. Tools enabled

`Directory.Build.props` applies these to **every** project:

- **Microsoft.CodeAnalysis.NetAnalyzers 8.0.0** — full Roslyn rule set,
  `AnalysisMode=AllEnabledByDefault`, `EnforceCodeStyleInBuild=true`.
- **SecurityCodeScan.VS2019 5.6.7** — taint analysis for SQLi, XSS, weak
  crypto, hardcoded secrets, path traversal, SSRF, XXE, weak randomness.

### 6.2. Running locally

```powershell
# Full build with analyzer warnings as errors for security rules:
dotnet build SecureUpdateSystem.sln -warnaserror:CA5350,CA5351,CA5359,CA5360,CA5361,CA5362,CA5363,CA5364,CA5350,CA5351,SCS0001,SCS0005,SCS0008,SCS0009,SCS0011

# Generate a structured analyzer report (verbose):
dotnet build SecureUpdateSystem.sln /p:ErrorLog=sast-report.sarif

# Inspect with any SARIF viewer (e.g. https://microsoft.github.io/sarif-web-component/)
```

### 6.3. SCA — vulnerable transitive packages

```powershell
# Direct dependencies:
dotnet list SecureUpdateSystem.sln package --vulnerable

# Including transitive (recommended in CI):
dotnet list SecureUpdateSystem.sln package --vulnerable --include-transitive

# Outdated packages:
dotnet list SecureUpdateSystem.sln package --outdated
```

A trivial CI step (e.g. GitHub Actions):

```yaml
- name: SCA — check for vulnerable packages
  run: dotnet list SecureUpdateSystem.sln package --vulnerable --include-transitive
```

### 6.4. Example finding & fix

During development, an early version of `HashUtil` compared the expected and
actual hex hashes with `string.Equals`. SecurityCodeScan + manual review
flagged this as a candidate for timing side-channels. We fixed it by adding
`HashUtil.ConstantTimeEqualsHex`, which XORs each char and OR-accumulates the
diff so the loop runs in constant time regardless of where the first mismatch
occurs. The client now uses it for the `packageHash` comparison.

A second finding from `Microsoft.CodeAnalysis.NetAnalyzers` was **CA5350**
(weak hash) on a stub MD5 helper used during prototyping — removed entirely;
the system uses SHA-256 only.

---

## 7. Threat model

### 7.1. Assets

- The integrity & authenticity of the update channel.
- The release-signing key (now: YubiKey-resident, non-extractable).
- End-user machines running `UpdateClient.exe`.

### 7.2. Threats and mitigations

| # | Threat | Mitigation |
|---|--------|-----------|
| T1 | **Tampering** with `updates.json` in transit or on a mirror | Detached GPG signature; client verifies and pins the trusted fingerprint. |
| T2 | **Tampering** with the package `.zip` | SHA-256 of the package is part of the signed metadata; mismatched hash aborts. |
| T3 | **MITM** during download | All endpoints over HTTPS; `UseHttpsRedirection` on the server; client uses `https://` URIs only. |
| T4 | **Downgrade** to an older vulnerable version | `UpdateVerifier` rejects `currentVersion < installedVersion` with `RejectDowngrade`. |
| T5 | **Metadata rollback / freeze** (replay an older but valid signed metadata) | Monotonic `metadataVersion`; client refuses anything `<=` last accepted. |
| T6 | **Indefinite freeze** (server stuck on stale signed metadata) | `expiresAt` is part of signed metadata; client refuses past-expiry metadata. Release pipeline re-signs periodically. |
| T7 | **Forged future-dated metadata** to influence client clock-skew logic | Client refuses `releasedAt` more than 1 h in the future. |
| T8 | **Cross-app confusion** (signed metadata from a sibling product served to this client) | `appId` in metadata must match the constant compiled into the client. |
| T9 | **Compromise of release-signing key** | YubiKey 5 hardware token; private key never extractable; physical PIN entry required per signing session. Rotation procedure: revoke key, ship a client update with a new pinned fingerprint. |
| T10 | **Tampering of the installed client binary** | Self-integrity check: client hashes its own `.exe` and compares to a baseline stored in `version.json`; warns on mismatch. |
| T11 | **Corrupt local state** (`version.json` rewritten) | Atomic file replace on save; corrupt file falls back to safe defaults rather than crashing — but loses rollback protection until next signed update. (See limitations.) |
| T12 | **Server compromise** without key compromise | Attacker can publish replays of older signed metadata, but `metadataVersion` + `expiresAt` make this short-lived. They cannot forge new metadata without the YubiKey. |

### 7.3. Trust root

The client trusts:

1. The hard-coded `ExpectedAppId`.
2. The trusted release-signing fingerprint, either via `SECUREUPDATE_TRUSTED_FPR`
   (gpg backend) or via `trusted-pubkey.pem` shipped next to the exe (software
   backend).

Compromising any of these requires already having code execution on the user
machine — at which point the update channel is no longer the weakest link.

---

## 8. Tests

`tests/SecureUpdate.Tests` covers the security-critical pure logic:

- `SemVerTests` — version parsing & comparison; rejects malformed input.
- `UpdateVerifierTests` — every policy decision branch (accept, downgrade,
  metadata-rollback, expired, future-dated, app-mismatch, min-version,
  already-up-to-date).
- `HashUtilTests` — known SHA-256 vectors, file-vs-memory consistency,
  constant-time hex compare.
- `SoftwareSignerTests` — sign/verify round-trip, tampered-metadata rejection,
  wrong-key rejection.
- `VersionServiceTests` — round-trip persistence, default on missing file,
  graceful handling of corrupt JSON.

```powershell
dotnet test tests\SecureUpdate.Tests --logger "console;verbosity=normal"
```

---

## 9. Limitations

- This is **not** a full TUF / Uptane implementation: there is one signing
  role (`targets`) only, no separate root / snapshot / timestamp roles, and no
  threshold signing.
- Client does not currently support certificate / fingerprint rotation
  automatically — a rotation requires a client update.
- The "apply update" step only stages the package on disk; an actual
  privileged installer is out of scope for the hackathon prototype.
- Self-integrity check protects against passive tampering only; a determined
  attacker with code execution can also rewrite `version.json` to update the
  baseline.
- The server has no authentication on its endpoints; this is intentional —
  the security guarantees come from the signed metadata, not from access
  control on the channel.
