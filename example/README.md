# Security lab

Run from the example folder on the security/android-ios-hardening branch. This staging demo uses synthetic challenge data. It never submits a payment. Do not use customer data.

## Android 8.1 or later

```sh
flutter pub get
flutter run --flavor staging -t lib/manual.dart
```

Alternatively run the default staging app and tap the flask button in the top bar. The Actions artifact security-lab-android-debug contains the default staging APK. Extract the artifact, install on a test device and tap the flask. Sideloading does not demonstrate a licensed Play install.

## iOS 14 or later

On a Mac with Flutter and Xcode, create the example host once. The script copies only a fresh iOS template, sets Face ID usage text and preserves any existing ios directory.

```sh
bash tool/prepare_ios.sh
flutter run -t lib/manual.dart
```

Use -d with a device ID when multiple devices are available. The simulator artifact contains a zipped Runner.app. Unzip it and drag Runner.app onto a booted compatible simulator. It is not an iPhone IPA.

On a physical iPhone open ios/Runner.xcworkspace. Set your signing team, registered bundle ID and App Attest capability for the Runner target. Use a development entitlement on your test build. Enable a passcode and enroll Face ID or Touch ID. Launch with the Flutter command above.

## Checks

| Tap | Expected observation |
| --- | --- |
| Read risk signals | Advisory values appear. Debug and simulator indicators are expected in test builds. |
| Test secure storage | The first account reads matching data, the second reads nothing and deletion is confirmed. |
| Test background lock | Simulate login, go home and return. The panel must ask for login again. This button is deliberately simulated. |
| Protect this window | Android restricts screenshots. On iOS check the app switcher or begin screen recording and expect masking. End recording to restore the panel. Run this last if recording evidence. |
| Prepare Play Integrity | With a linked Cloud project and Play test install, expect provider ready. This is not a verdict. |
| Create identity or biometric proof | The lab generates a local proof and removes its disposable key. Try cancelling the biometric prompt too. |
| Request App Attest | Approve biometric enrollment on a signed physical phone. The local test binds the approval public key to Apple evidence. Limit repeats because key creation consumes quota. |
| Sign with biometrics | Approve or cancel. A successful attempt signs a synthetic NPR 100 payment and obtains an assertion. No transfer is submitted. Reset Apple lab records after an interrupted run if needed. |
| Check pinned connection | An approved host returns a successful HTTP status for GET /health. No banking token is sent. |
| Reject conflicting host | An origin policy rejection is expected before the network call. A timeout is not counted as a pass. |

## Optional live configuration

Append these flags to flutter run, substituting the bank staging values. Android Play testing uses LAB_PLAY_PROJECT. Neither platform requires a project number for local checks.

```sh
--dart-define=LAB_PLAY_PROJECT=123456789012 \
--dart-define=LAB_HOST=api.yourbank.com \
--dart-define=LAB_PIN_ACTIVE=sha256/ACTIVE_BASE64 \
--dart-define=LAB_PIN_BACKUP=sha256/BACKUP_BASE64
```

For iOS, configure the exact same active and backup leaf hashes under NSPinnedDomains in ios/Runner/Info.plist. See [integration instructions](../docs/INTEGRATION.md). Never put secrets in dart defines. Failure to obtain evidence can reflect device, provisioning, network or quota conditions. The lab does not validate production bank decisions.
