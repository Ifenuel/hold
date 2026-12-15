# Hold Phone Guard (Android)

I built this Android app so Hold can check SMS on an Android phone. It reads incoming SMS with the user's permission and sends a HOLD or CHECK notification when the words match a scam pattern. It can also check a pasted call transcript or a call transcript typed with Android speech recognition.

Download the signed APK from the Hold site: `/static/HoldPhoneGuard-1.0.apk`.

## What it does

- Checks incoming SMS on the phone with the same rules as Hold's `/message` checker.
- Sends a notification for HOLD and CHECK SMS. Normal OTP messages are not flagged.
- Scans the last 30 SMS in the inbox.
- Checks an SMS, a pasted call transcript or a spoken call transcript.
- Works offline. It does not send SMS, does not call anyone and does not upload messages to a server.

## Permissions

- **RECEIVE_SMS**: read incoming SMS.
- **READ_SMS**: scan the last 30 SMS in the inbox.
- **POST_NOTIFICATIONS**: show HOLD and CHECK alerts on Android 13 and newer.
- **RECORD_AUDIO**: used only by Android speech typing for the "Speak transcript" button.

## Limits

- iPhone cannot install an Android APK. iOS does not allow apps to read SMS or record calls.
- Android 10 and newer block third-party apps from recording live call audio. The app uses Android speech typing so the user can speak the call words or put the call on speaker. It does not access the call audio stream.
- Google Play restricts SMS permissions. This APK is for direct install and private use. A Play Store release needs a permissions declaration.
- The app is a scam-word checker. It is not a full antivirus engine, a live call recorder or a caller identity service.
- Android versions and phone makers can change SMS delivery. Test the app on the target phone after install.

## Install on Android

1. Download `HoldPhoneGuard-1.0.apk` on the Android phone.
2. Open the file and allow install from this source when Android asks.
3. Open **Hold Phone Guard** and tap **Enable SMS protection**.
4. Allow SMS and notifications. Tap **Scan last 30 SMS in inbox** to test it on old messages.

## Build from source

The app uses plain Java and the Android SDK without external libraries.

```bash
export JAVA_HOME=/path/to/jdk17
export ANDROID_SDK_ROOT=/path/to/android-sdk
cd android
./test.sh    # runs the 17 Java rule tests
./build.sh   # builds and signs dist/HoldPhoneGuard-1.0.apk
```

The APK is signed with a local key in `android/keys/`, which is ignored by Git. Keep that key to sign later updates with the same identity.

## Verified here

- 17 Java rule tests pass for normal OTP, bank alerts, scam OTP calls, spoken digit requests, card details, remote control apps, safe-account transfers, gift cards, crypto and prize fees.
- The APK is signed and verified with Android build-tools 34.0.0.
- The manifest has `RECEIVE_SMS`, `READ_SMS`, `POST_NOTIFICATIONS`, `RECORD_AUDIO`, the launcher activity and the `SMS_RECEIVED` receiver.
- No physical Android phone was attached in my cloud workspace, so the permission prompts and real SMS delivery were not tested on a phone.
