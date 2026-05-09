# Update flow — sequence diagram

```
RELEASE ENGINEER WORKSTATION                       SERVER             CLIENT MACHINE
=============================                      ======             ==============

[release pipeline]
   │
   │ 1. build app-1.0.1.zip
   │
   │ 2. UpdateSigner --backend yubikey ...
   │       │
   │       │ SHA-256(zip)
   │       │
   │       │ build updates.json
   │       │
   │       │ gpg --detach-sign  (uses YubiKey)
   │       │                                       (PIN entry)
   │       ▼
   │   updates.json
   │   updates.json.sig
   │   app-1.0.1.zip
   │
   └──── upload ──────────────────────────►  /releases/...
                                              /updates/latest
                                              /updates/latest.sig
                                                                 ◄──── click "Check"
                                                                            │
                                          GET /updates/latest          ─────┤
                                          GET /updates/latest.sig      ─────┤
                                                                            │
                                                                  gpg --verify
                                                                  + fingerprint pin
                                                                            │
                                                                   policy checks:
                                                                    • appId
                                                                    • metadataVersion>last
                                                                    • now < expiresAt
                                                                    • releasedAt sane
                                                                    • currentVer > installed
                                                                    • installed >= minSupp
                                                                            │
                                          GET /releases/app-1.0.1.zip  ─────┤
                                                                            │
                                                                   SHA-256 vs packageHash
                                                                            │
                                                                   stage + persist state
                                                                            │
                                                                       ✓ done
```

## Why detached `.sig`?

- Lets the metadata stay valid JSON and trivially parsed without stripping a
  signature field. No canonical-JSON serialization headaches.
- Lets `gpg` do the heavy lifting on both ends — same toolchain on the signer
  and the verifier, fewer custom-crypto bugs.
- Decouples format evolution: we can add fields to `updates.json` without
  redesigning the signature envelope.
