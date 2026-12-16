# Hold Agent for iOS (limited client)

**Use Hold on iPhone today without a Mac:** open `https://hold-woad.vercel.app/ios` in Safari, tap Share, then Add to Home Screen. That web app checks email files, pasted email, SMS and call transcripts. It has its own icon and dark phone layout. It does not need Xcode or an Apple certificate.

The native Swift client below is a separate limited device-posture agent. It is not compiled or signed yet. Apple limits every iOS app: no SMS inbox read, no call audio, no installed-app scan, no deep file scan.

This native client is limited. Apple does not let third-party apps scan installed apps, the file system, or deep device state. This client does only:

- OS version baseline check (iOS 16.0 or newer is the Hold baseline).
- Passcode / Face ID / Touch ID check through LocalAuthentication.
- MDM posture check for managed app configuration (`com.apple.configuration.managed`). Absence of that key does not prove the device is unmanaged; Apple does not expose supervision to third-party apps.
- Local link and message check (paste a link or message; nothing is uploaded).
- Optional Messages Filter extension using IdentityLookup. The user must enable it in Settings > Messages > Unknown & Spam. It filters unknown-sender messages that match Hold rules. It does not read your inbox.
- Enrollment and posture report upload to a Hold Platform over HTTPS.

No deep scanning. No SMS inbox read. No file access.

## Status

- Source is written but **untested** in this workspace: Linux has no Xcode or macOS toolchain.
- The GitHub Actions workflow `.github/workflows/ios.yml` builds an unsigned iOS device app with XcodeGen on a macOS runner. Add signing secrets later when you have an Apple Developer account. Unsigned builds cannot install on a real iPhone and are for testing only.

## Build locally on a Mac

```bash
brew install xcodegen
cd agents/ios
xcodegen generate
open HoldAgent.xcodeproj
```

Set a development team in Xcode to sign for a real device. The project has no team or certificate committed.
