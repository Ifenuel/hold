# Hold Phone Guard (Android)

I built this Android app so Hold can check SMS, call words and web links on an Android phone. It reads incoming SMS with the user's permission and sends a HOLD or CHECK notification when the words match a scam pattern. Web Guard reads the browser address bar and shows a warning when a site looks risky.

Download the signed APK from the Hold site: `/static/HoldPhoneGuard-1.6.apk`.

## What it does

- Checks incoming SMS on the phone with the same rules as Hold's `/message` checker.
- Sends a notification for HOLD and CHECK SMS. Normal OTP messages are not flagged.
- Five tabs: Home, Activity, Scan, Reports and Settings.
- **Web Guard**: paste a web link to check it on the phone. Turn on browser warnings to let Hold read the address bar in Chrome, Firefox, Edge, Brave, Opera, Samsung Internet and other mobile browsers. When a site address looks risky (a bank or payment name on another site, a number address, a hidden site, a shortened link, or a site with other warning signs), a Hold warning card shows over the top of the browser with the reasons and a Leave this site button. Recent browser warnings show on the Web Guard page. Nothing is sent to a server.
- **Reports PDF**: build a PDF report on the phone and save it with Android's file picker. The report stays local unless you share it.
- **Check**: choose SMS or call transcript from a dropdown, paste the words, speak them, and check them.
- **Calls**: turn on Call watch so Hold sees when a call starts and sends a heads-up. Tap the heads-up and Hold switches to live listening on speaker and flags scam words as they are spoken. Upload a text transcript (.txt) or an audio recording. A text file is read and checked. An audio file plays out loud while Hold listens with the microphone and flags the words.
- **Scan**: scan the last 30 messages, the last 100 messages, the last 7 days or all inbox messages.
- **Settings**: protection status, permissions and limits.
- Works offline. It does not send SMS, does not call anyone and does not upload messages to a server.

## Permissions

- **RECEIVE_SMS**: read incoming SMS.
- **READ_SMS**: scan old SMS in the inbox.
- **POST_NOTIFICATIONS**: show HOLD and CHECK alerts on Android 13 and newer.
- **RECORD_AUDIO**: used by Android speech typing, live listening on speaker and listening to an uploaded recording.
- **READ_PHONE_STATE**: lets Call watch see when a call starts.
- **FOREGROUND_SERVICE**: keeps Call watch running while it is switched on.
- **Accessibility service**: lets Web Guard read the browser address bar for the warning card. It is off until the user turns on Hold Web Guard in Android Accessibility settings.

## Limits

- iPhone cannot install an Android APK. iOS does not allow apps to read SMS or record calls.
- Android 10 and newer block third-party apps from recording live call audio. Call watch can see that a call started. Hold listens through the microphone when the call is on speaker. Some phones mute other apps' microphone access during a call; on those phones live listening will not catch the call words.
- An audio file is played through the phone speaker and Hold listens with the microphone. Hold does not decode the audio file directly into text.
- Google Play restricts SMS permissions. This APK is for direct install and private use. A Play Store release needs a permissions declaration.
- The app is a scam-word checker and link checker. It is not a full antivirus engine, a live call recorder, a caller identity service or a full web filter.
- Web Guard does not block a page or scan the page content. It reads the address bar and shows a warning card. Browser makers change address bar names and accessibility details between versions, so test browser warnings on the target phone after install.
- Web Guard reads the address bar text only. It does not read or store passwords, form fields or page text.
- Android versions and phone makers can change SMS delivery. Test the app on the target phone after install.

## Install on Android

1. Download `HoldPhoneGuard-1.5.apk` on the Android phone.
2. Open the file and allow install from this source when Android asks.
3. Open **Hold Phone Guard** and allow SMS and notifications.
4. Open **Scan**, choose how many messages, and tap **Scan now** to test old messages.
5. Open **Calls** and turn on **Call watch** to get a heads-up when a call starts.
6. Open **Protection**, tap **Web Guard**, then tap **Turn on browser warnings**. Find **Hold Web Guard** in the Accessibility list and turn it on. Open your browser and load a test site to see the warning card.

## UI

The 1.5 app has five tabs: Home, Activity, Scan, Reports and Settings. Home shows your protection state, counts (Needs Review, High Risk, Clear), the SMS Guard, Call Guard, Email Guard and Web Guard cards, and recent activity. Protection has toggles and filters (All, Active, Setup). Scan shows a radar, the four scan steps and the flagged list; tap a card to see why Hold flagged it and to mark a normal message as safe. Protection has a Web Guard page with browser warning status, a link check box and recent browser warnings. Reports shows the last scan, the clues found and scans run. The **Download PDF report** button builds a clean PDF on the phone with the scan summary, clues, all-time counts and recent flagged messages, then opens Android's save picker so you choose where to keep the file. Settings holds permissions, notifications, privacy and about.

## Build from source

The app uses plain Java and the Android SDK without external libraries.

```bash
export JAVA_HOME=/path/to/jdk17
export ANDROID_SDK_ROOT=/path/to/android-sdk
cd android
./test.sh    # runs the Java rule and link tests
./build.sh   # builds and signs dist/HoldPhoneGuard-1.6.apk
```

The APK is signed with a local key in `android/keys/`, which is ignored by Git. Keep that key to sign later updates with the same identity.
