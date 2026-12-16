# Hold endpoint agents

Endpoint agents for the self-hosted Hold Platform (`platform/README.md`).

**Signing status:** the Android agent APK in `agents/android/dist/` is signed with the Hold release key. Windows MSI, macOS PKG and native iOS builds are unsigned until their signing secrets are added. Unsigned desktop and iOS builds are for testing only. Windows and macOS show warnings for unsigned installers, and iOS refuses to install unsigned or unprovisioned apps on a real phone. Do not deploy unsigned builds to staff devices. For iPhone today, use the Home Screen web app at `/ios` on `hold-woad.vercel.app`; it installs from Safari with no certificate.

## Agents

| Agent | Source | Status | Notes |
|---|---|---|---|
| Android (Kotlin) | `agents/android/` | **signed build + unit tests; on-device UI untested** | Built locally with Gradle 8.7 and Android SDK 34; 9 JVM unit tests pass; one signed APK (`HoldAgent-android-1.1.0.apk`) with optional SMS checks inside. Not run on a phone or emulator. |
| Desktop (Go) | `agents/desktop/` | **tested on Linux** | 8 Go tests pass; Linux binary built and hashed; end-to-end enroll + policy + scan + report tested against a local platform server. Windows/macOS runtime behavior is untested. |
| iPhone web app (PWA) | `/ios` in Hold web app | **live web app; installable on iPhone** | Check email from .eml upload or pasted text, check SMS/call transcript, open workspace. Add to Home Screen from Safari. No native build needed. Apple limits are listed on the page. |
| iOS native (limited) | `agents/ios/` | **untested** | Swift source and XcodeGen spec written; Linux has no Xcode, so not compiled or run. Limited client: OS check, passcode check, MDM config presence, local link/message check, IdentityLookup message filter. No deep scan. Needs a Mac and Apple signing to install. |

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

- `.github/workflows/android-agent.yml` — unit tests + APK build; signs when the Android secret slots are set: `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`. The local dist APK is already signed with the Hold key.
- `.github/workflows/desktop-agent.yml` — Linux tests + binary, Windows MSI, macOS PKG; secret slots: `WINDOWS_CERT_BASE64`, `WINDOWS_CERT_PASSWORD`, `MACOS_INSTALLER_CERT_BASE64`, `MACOS_INSTALLER_CERT_PASSWORD`, `MACOS_KEYCHAIN_PASSWORD`.
- `.github/workflows/ios.yml` — XcodeGen unsigned iOS app build; secret slots: `IOS_CERT_BASE64`, `IOS_CERT_PASSWORD`, `IOS_PROVISION_PROFILE_BASE64`, `IOS_TEAM_ID`.
- Every workflow computes SHA-256 checksums for its artifacts and uploads them beside the artifacts.

## File checks policy

- Default on all agents: SHA-256 hashes only; file bytes do not leave the device.
- Desktop Go agent: optionally runs locally installed `clamscan` and `yara` when policy enables them. Missing engines are reported as `not_installed` / `no_rules`, never faked. Tests use mock shell scripts standing in for the engines; real ClamAV/YARA binaries are not installed in my workspace.
- Android has no ClamAV/YARA engine; hash-only. The signed 1.1.0 APK is in `agents/android/dist/`.
- iOS does no file scanning.
- File upload on organisation opt-in (`file_upload` policy) is a documented gap; not implemented.
