# Hold Agent for desktop (Go)

Cross-platform Go agent for the Hold Platform. The test suite runs on Linux, Windows and macOS in GitHub Actions, and the Linux, Windows MSI and macOS PKG builds pass. Run it with no flags to open the Hold terminal dashboard.

## Build and test on Linux

```bash
cd agents/desktop
go test ./...
go build -trimpath -o dist/hold-agent-linux-amd64 ./cmd/hold-agent
sha256sum -c dist/SHA256SUMS
```

Verified here: 8 Go tests pass on Linux, Windows and macOS; the Linux amd64 build runs; a local end-to-end test enrolled the agent, fetched policy, hashed a file, uploaded a report and created an alert on a local platform server. The macOS package contains one universal binary for Intel and Apple Silicon.

## Use

```bash
# Open the terminal dashboard (status, scan, enroll, device details)
./dist/hold-agent-linux-amd64

# Or open it explicitly
./dist/hold-agent-linux-amd64 --ui

# Enroll (token is one-time, from the platform dashboard)
./dist/hold-agent-linux-amd64 --server https://hold.example.com \
  --config ~/.config/hold-agent/config.json \
  --enroll --enroll-token "hx_enroll_..." --device-name "Finance laptop"

# One scan + report
./dist/hold-agent-linux-amd64 --server https://hold.example.com --once \
  --scan-dirs "$HOME/Downloads,$HOME/Documents" --yara-rules /path/to/rules.yar

# Loop using policy interval
./dist/hold-agent-linux-amd64 --server https://hold.example.com --loop
```

`HOLD_ENROLLMENT_TOKEN` and `HOLD_SERVER_URL` environment variables are also accepted. Config is saved with `0600` permissions, plain JSON at rest (documented threat).

## What it checks on each platform

- Linux: OS/distribution from `/etc/os-release`, kernel release from `/proc/sys/kernel/osrelease`, package inventory with `dpkg-query` or `rpm`. Linux has no single OS patch date; the agent reports distro + kernel as `patch_level` with source `distro-version-and-kernel-release` instead of inventing a date.
- Windows: OS version from `ver`, package inventory from the Windows uninstall registry through PowerShell. Windows ACLs control config access, so the POSIX permission warning is not used.
- macOS: OS name, version and build from `sw_vers`, kernel from `uname -r`, installed applications from the Applications folders (fallback to `pkgutil`).
- Running as root → high finding; loose config permissions → medium finding.
- Files in scan directories: SHA-256 hash only by default.
- Optional local ClamAV (`clamscan`) and YARA (`yara` with rules file from policy `yara_rules_path` or `--yara-rules`). File bytes stay local. Missing engines are reported as `not_installed` / `no_rules`; no fake findings.
- `file_upload` defaults false. If an organisation turns it on, this build reports `file_upload: not_implemented` and keeps files local (documented gap).

## Local engines (not installed in my workspace)

```bash
sudo apt install clamav yara
sudo freshclam
```

Without engines, the scan still hashes files and reports engine status.

## Signed updates

```bash
./dist/hold-agent-linux-amd64 --verify-update manifest.json \
  --signature manifest.json.sig --update-pubkey "<base64 Ed25519 public key>"
```

See `platform/docs/update-signing.md`. No update key is shipped yet.

## Unsigned builds

Local and CI binaries are unsigned. Windows/macOS show warnings; MSI/PKG signing is a future step with empty secret slots in `.github/workflows/desktop-agent.yml`.
