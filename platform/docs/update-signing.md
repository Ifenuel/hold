# Signed update design

Unsigned builds are for testing only. The update design lets agents verify a manifest before downloading or installing anything, even before signing keys exist.

## Manifest and signature

An update is a JSON manifest plus a detached Ed25519 signature over the exact manifest bytes:

```json
{
  "version": "1.0.1",
  "url": "https://downloads.example.com/hold-agent-1.0.1-linux-amd64.tar.gz",
  "sha256": "<64 lowercase hex chars of installer or archive>",
  "published_at": "2026-12-15T12:00:00Z",
  "min_version": "1.0.0",
  "notes": "Short release notes"
}
```

Rules enforced by the Go verifier (`agents/desktop/internal/agent/update.go`):
- Signature must be a valid Ed25519 signature of the raw manifest bytes.
- Public key is 32 bytes, base64-encoded; private key is never shipped.
- `version` must be present and newer than the installed version.
- `url` must be HTTPS.
- `sha256` must be 64 hex characters; the downloaded artifact must match it before install.
- `published_at` must be RFC3339 if present.
- The update must not downgrade below `min_version`.

The Go agent can verify now:

```bash
hold-agent-linux-amd64 --verify-update manifest.json \
  --signature manifest.json.sig --update-pubkey "<base64 Ed25519 public key>"
```

The verifier is unit-tested: valid manifest passes; a tampered manifest fails; a plain HTTP URL fails.

## Key management

1. Generate an Ed25519 key pair offline. Keep the private key in an HSM, offline machine or encrypted release vault; never in the repo or agent build.
2. Embed only the public key in agent builds using a build-time environment variable or a future pinned constant (`HOLD_UPDATE_PUBKEY`). The current Go verifier takes it from `--update-pubkey` and has no key baked in.
3. Add a GitHub Actions secret slot for a future automated signing job; the workflow can stay unsigned until the secret exists.
4. Publish the manifest, detached signature and SHA-256 checksums together. Keep old public keys for rotation; sign the new key with the old key in a transition manifest.
5. OS-level signing (Windows Authenticode, macOS Developer ID/Installer, Android keystore, Apple code signing) is separate and still required to remove OS warnings. Empty secret slots are in `.github/workflows/*.yml`.

## Rollout flow (once keys exist)

1. Build artifact, compute SHA-256, write manifest.
2. Sign manifest with offline key; upload manifest, signature and artifact.
3. Agent fetches manifest over HTTPS, verifies signature and SHA-256, checks version/downgrade rules, downloads to a temp file, re-checks SHA-256, then hands off to the OS installer or installs atomically.
4. Android and iOS will use the same model: pinned Ed25519 public key in app, verify manifest and APK/ipa SHA-256 before install/update.

## Current state

- Go verifier: **tested**.
- Android/iOS verification wiring and key pinning: **not implemented yet**.
- Signed installers and signed update keys: **not configured** (unsigned builds only, testing only).
