# Hold endpoint agents

Endpoint agents for the self-hosted Hold Platform (`platform/README.md`).

**Unsigned builds are for testing only.** Unless signing secrets are added, local builds and GitHub Actions produce unsigned APKs, MSI, PKG, iOS app bundles and binaries. Windows, macOS, Android and iOS show security warnings for unsigned software, and iOS/Android refuse to install unsigned or unprovisioned packages on a real device. Do not deploy unsigned builds to staff devices.

## Agents

| Agent | Source | Status | Notes |
|---|---|---|---|
| Android (Kotlin) | `agents/android/` | **built + unit tests; on-device UI untested** | Built locally with Gradle 8.7 and Android SDK 34; 9 JVM unit tests pass; one signed APK (`HoldAgent-android-1.1.0.apk`) with optional SMS checks inside. Not run on a phone or emulator. |
| Desktop (Go) | `agents/desktop/` | **tested on Linux** | 8 Go tests pass; Linux binary built and hashed; end-to-end enroll + policy + scan + report tested against a local platform server. Windows/macOS runtime behavior is untested. |
| iOS (limited) | `agents/ios/` | **untested** | Swift source and XcodeGen spec written; Linux has no Xcode, so not compiled or run. Limited client: OS check, passcode check, MDM config presence, local link/message check, IdentityLookup message filter. No deep scan. |

## Android details

- One app: device posture, installed apps/permissions, risky combinations, patch level, developer mode and file SHA-256. The optional SMS inbox check lives in the same app and asks for SMS permission only when the user taps it. The manifest declares `RECEIVE_SMS` and `READ_SMS`; Google Play restricts SMS permissions for apps without a qualifying use case, so distribute this build by sideload or MDM.
- Findings: accessibility + overlay + SMS (critical), accessibility + overlay, accessibility + SMS, device admin, sideloaded apps, developer mode, unknown sources, Android < 10, patch older than 180/365 days or missing.
- Files: SHA-256 only. Android has no built-in ClamAV/YARA engine; file byte upload is not implemented; `file_upload` stays off by default.
- Tokens stored with Android Keystore AES-GCM; HTTPS required; cleartext disabled.

Built locally with Gradle 8.7, Android SDK 34 and JDK 17 (APKs and SHA-256 in `agents/android/dist/`). Build:

```bash
cd agents/android
gradle :app:testDebugUnitTest :app:assembleRelease
```

The APK appears under `app/build/outputs/apk/release/`. Signing needs `HOLD_ANDROID_KEYSTORE`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and `ANDROID_KEY_PASSWORD`.

## Go desktop details

See `agents/desktop/README.md`. Tested Linux binary and checksum:

- `agents/desktop/dist/hold-agent-linux-amd64`
- `agents/desktop/dist/SHA256SUMS`

Windows MSI and macOS PKG packaging are in `.github/workflows/desktop-agent.yml` and **untested locally**. Signing secret slots are empty comments in the workflow.

## iOS details

See `agents/ios/README.md`. Limited client; untested locally; workflow builds an unsigned app bundle with XcodeGen.

## Workflows and empty signing secret slots

- `.github/workflows/android-agent.yml` — unit tests + unsigned APK builds; secret slots: `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`.
- `.github/workflows/desktop-agent.yml` — Linux tests + binary, Windows MSI, macOS PKG; secret slots: `WINDOWS_CERT_BASE64`, `WINDOWS_CERT_PASSWORD`, `MACOS_INSTALLER_CERT_BASE64`, `MACOS_INSTALLER_CERT_PASSWORD`, `MACOS_KEYCHAIN_PASSWORD`.
- `.github/workflows/ios.yml` — XcodeGen unsigned iOS app build; secret slots: `IOS_CERT_BASE64`, `IOS_CERT_PASSWORD`, `IOS_PROVISION_PROFILE_BASE64`, `IOS_TEAM_ID`.
- Every workflow computes SHA-256 checksums for its artifacts and uploads them beside the artifacts.

## File checks policy

- Default on all agents: SHA-256 hashes only; file bytes do not leave the device.
- Desktop Go agent: optionally runs locally installed `clamscan` and `yara` when policy enables them. Missing engines are reported as `not_installed` / `no_rules`, never faked. Tests use mock shell scripts standing in for the engines; real ClamAV/YARA binaries are not installed in my workspace.
- Android has no ClamAV/YARA engine; hash-only. The signed 1.1.0 APK is in `agents/android/dist/`.
- iOS does no file scanning.
- File upload on organisation opt-in (`file_upload` policy) is a documented gap; not implemented.
