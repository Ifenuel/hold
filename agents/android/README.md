# Hold Agent for Android (Kotlin)

Hold Agent for Android 1.1.0. **Status: built and unit-tested locally; on-device UI untested.** Gradle 8.7 + Android SDK 34 + JDK 17 build succeeded; 9 JVM unit tests pass; one signed APK, `HoldAgent-android-1.1.0.apk`, is in `agents/android/dist/` with SHA-256 checksums. Not run on a phone or emulator. Download from `/devices` as "Download here".

## Flavors

- One app: device posture, installed apps/permissions, risky combinations, patch level, developer mode, file hashing, and an optional SMS inbox check. SMS permission is requested only when the user taps "Check SMS inbox (optional)".

## Permissions

- `INTERNET`, `ACCESS_NETWORK_STATE`, `POST_NOTIFICATIONS` (all flavors)
- `RECEIVE_SMS`, `READ_SMS` (for the optional SMS inbox check)

Uses public `PackageManager`, `AppOpsManager`, `DevicePolicyManager` and Settings APIs; no hidden APIs.

## Build

```bash
cd agents/android
gradle :app:testDebugUnitTest :app:assembleRelease
```

The APK is under `app/build/outputs/apk/release/`. Set `HOLD_ANDROID_KEYSTORE`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and `ANDROID_KEY_PASSWORD` to sign it.

## Configuration

Enter `https://...` platform URL and one-time enrollment token in the app, or set Android Enterprise managed configurations `server_url` and `enrollment_token`. Device token and state use Android Keystore AES-GCM. Cleartext HTTP is disabled.

## Features and test status

- Risk rules (accessibility + overlay + SMS; accessibility + overlay; accessibility + SMS; device admin; sideloaded; developer mode; unknown sources; Android < 10; patch > 180 / > 365 days): **tested** with 5 passing JVM unit tests.
- SMS rules: optional inbox check in the same app; **tested** with 4 passing JVM unit tests. Incoming SMS shows a local notification; no message content is uploaded.
- File hashing: SHA-256 helper only; Android has no built-in ClamAV/YARA; no file byte upload.
- UI uses a light theme by default and a dark palette when the phone is in dark mode; status messages appear under the button that was tapped. Built and compiled; not visually tested on a phone or emulator.
- APK permission check with aapt: `standard` has INTERNET, ACCESS_NETWORK_STATE, POST_NOTIFICATIONS only; `sms` adds RECEIVE_SMS and READ_SMS.

## SMS and Google Play

Google Play limits SMS/Call Log permissions to specific use cases; Hold does not qualify for inbox reading. Ship `standard` on Play. Distribute `sms` only by sideload or MDM with user consent, or drop SMS from Play builds.
