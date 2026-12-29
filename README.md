# `flutter_banking_security`

Android and iOS banking security. See the [cross-platform setup and rollout guide](docs/INTEGRATION.md) for AppleSecurity, ApplePinnedAdapter, EnrolledKeys, DeviceControls, BankingLock and the Node server adapters.

The original Android banking security plugin (`minSdk = 27`, Android 8.1+, native Kotlin, Dart null safety, Pigeon bridge, Dio) providing:

- **Server-verified device and action proofs**: shifts trust from local root/emulator booleans to server-verified cryptographic evidence binding Google Play Integrity Standard tokens and hardware-backed Android Keystore EC P-256 keys (`FBS_PROOF_V1`).
- **Native TLS SPKI pinning enforcement**: installs a dedicated Dio `HttpClientAdapter` backed directly by a native Android `OkHttpClient` with `CertificatePinner` so standard TLS chain/hostname validation and SHA-256 SPKI pins run on the actual connection carrying the request before the first protected header or body byte is sent.

> The `BankingSecurity` facade requires Android 8.1+. On iOS 14+ use the separate Apple APIs. Both require bank-side integration before deployment.

---

## Quick Start

### 1. Android Host Requirements

1. Set `minSdk = 27` (or higher) in `android/app/build.gradle.kts`.
2. Extend `FlutterFragmentActivity` in `MainActivity.kt` so AndroidX `BiometricPrompt` can present `CryptoObject` confirmation prompts:

```kotlin
package com.example.bank

import io.flutter.embedding.android.FlutterFragmentActivity

class MainActivity : FlutterFragmentActivity()
```

3. Disable cleartext traffic and restrict trust anchors to system CAs in `android/app/src/main/res/xml/network_security_config.xml` and reference it in `AndroidManifest.xml` (`android:usesCleartextTraffic="false"` and `android:networkSecurityConfig="@xml/network_security_config"`). Keep debug certificates and test fixtures strictly out of release builds.

### 2. Configure Separate Staging and Production Flavors

Keep staging and production policies strictly separated. In production (or any Flutter release build), `BankingSecurity` **fails closed** with `BankingSecurityErrorCode.invalidConfiguration` if:
- Any host policy is missing or lacks at least **two distinct** bank-controlled SHA-256 SPKI pins (active + backup).
- Any SPKI pin is malformed or matches known placeholder values.
- The Cloud project number is missing or a placeholder.
- Any host is loopback, an IP literal, or a reserved test domain (`.example`, `.test`, `.local`, `.invalid`).
- Any `debugTestTrustAnchorsPem` test CA is supplied.

```dart
import 'package:dio/dio.dart';
import 'package:flutter_banking_security/flutter_banking_security.dart';

final security = BankingSecurity(
  config: BankingSecurityConfig(
    environment: BankingSecurityEnvironment.production,
    playIntegrity: const PlayIntegrityConfig(
      // Public Google Cloud project number linked to Play Console only.
      cloudProjectNumber: int.fromEnvironment('PROD_PLAY_CLOUD_PROJECT'),
    ),
    pinning: PinningPolicy(
      hosts: <PinnedHostPolicy>[
        PinnedHostPolicy(
          host: const String.fromEnvironment('PROD_BANK_HOST'),
          port: 443,
          sha256Pins: const <String>[
            String.fromEnvironment('PROD_SPKI_PIN_ACTIVE'),
            String.fromEnvironment('PROD_SPKI_PIN_BACKUP'),
          ],
          allowSubdomains: false,
        ),
      ],
    ),
  ),
);

// Install on EVERY dedicated banking Dio client (auth, challenge, refresh,
// payments, recovery) before its first request. Keep third-party HTTP traffic
// on separate non-banking Dio instances.
final bankingDio = Dio(
  BaseOptions(
    baseUrl: 'https://${const String.fromEnvironment('PROD_BANK_HOST')}',
    connectTimeout: const Duration(seconds: 15),
    sendTimeout: const Duration(seconds: 15),
    receiveTimeout: const Duration(seconds: 30),
    followRedirects: false,
  ),
)..httpClientAdapter = security.createPinnedDioAdapter();
```

---

## Public Method Selection Table (`BankingSecurity`)

| Public method | When to call | Security purpose | Backend verification | Reusable? |
| --- | --- | --- | --- | --- |
| `createPinnedDioAdapter()` | Once per dedicated banking `Dio` instance before its first request (including challenge, refresh, and recovery clients). | Protects transport via native OkHttp TLS chain, hostname, origin allowlist, disabled redirects, and SPKI pin enforcement on the real socket. | No pin result to verify on server (each protected operation still sends its own proof). | Adapter reused until `close()`. |
| `preparePlayIntegrity()` | At app startup, on resume, or ahead of the first protected flow. Coalesces concurrent calls. | Warms the Play Integrity Standard token provider off the UI thread. | None. Grants zero access. | Provider cached in memory; refreshed once on `-19`. |
| `readDeviceRiskSignals()` | At startup, on resume, and before sensitive screens. | Collects proportionate tri-state (`detected`, `notDetected`, `unknown`) advisory signals without hardware IDs or `QUERY_ALL_PACKAGES`. | Advisory telemetry only. Never use to authorize access or skip server proofs. | Do not cache or reuse as trust. |
| `createDeviceRegistrationProof()` | During initial enrollment or bank-approved re-enrollment after backend issues challenge & attestation nonce. | Generates a fresh non-exportable EC P-256 key once, exports X.509 attestation chain, signs canonical registration message, and fetches fresh Play Integrity token. | **Required**: verify attestation chain, challenge, possession signature, and Play Integrity verdict before binding key. | Strictly single-use. |
| `createLoginProof()` | On login after backend issues a single-use login challenge for an enrolled device key. | Creates key-possession + Play Integrity proof bound to `authContextId` and challenge. | **Required**: atomically consume challenge, verify signature & Play verdict before opening session. | Strictly single-use. |
| `createSessionRefreshProof()` | Before renewing a protected session. Coalesces concurrent calls for the same session and identical signed inputs. | Binds renewal attempt to active session, enrolled key, and fresh Play Integrity token. | **Required**: verify session, key binding, signature, and Play verdict before issuing new credentials. | Coalesced in-flight for identical inputs only; never reused after completion. |
| `createTransactionProof()` | After customer explicitly reviews and confirms exact payee, destination, integer amount, currency, and fees. | Creates high-risk evidence (with optional `BiometricPrompt.CryptoObject`) bound to immutable transaction terms. | **Required**: recompute canonical hash from server-held terms, verify signature, Play verdict, separate customer approval, and idempotency before executing. | Strictly single-use. Fresh challenge required if any detail changes. |
| `createDeviceResetProof()` | Before replacing a registered device while the active enrolled key still exists on-device. | Proves possession of the existing active key for revocation/replacement. If key is lost, fails with `keyNotFound` so bank recovery runs instead. | **Required**: only the bank may revoke the old key and authorize fresh registration. | Strictly single-use. |
| `close()` | When the owning DI container or app disposes `BankingSecurity`. | Cancels active native calls, evicts OkHttp `ConnectionPool`, and releases cached Play Integrity provider. | None. Does **not** revoke the device key or bank session. | Idempotent disposal. |

---

## Operation Flows

### 1. Enrollment (`createDeviceRegistrationProof`)
1. App calls `POST /v1/devices/register/start` over the pinned Dio adapter.
2. Backend authenticates initial enrollment eligibility and returns a short-lived `operationId`, `challenge`, 16–64 byte `attestationChallengeBytes`, and `expiresAtUtc`.
3. App calls `security.createDeviceRegistrationProof(...)`. Native Kotlin generates a fresh EC P-256 key in Android Keystore (StrongBox on API 28+ when available, TEE fallback on API 27+), encodes canonical `FBS_PROOF_V1` bytes, fetches a fresh Play Integrity token bound to `requestHash`, and signs the canonical bytes. Active keys are never overwritten; partial failures roll back only the newly staged alias.
4. App submits `operationId`, `keyReference`, `certificateChainBase64`, `signatureBase64`, and `playIntegrityToken` to `POST /v1/devices/register/complete`.
5. Backend verifies everything before binding `keyReference` -> public key.

### 2. High-Risk Transaction (`createTransactionProof`)
1. App initiates payment preview; backend freezes immutable transaction terms (`sourceAccountRef`, `destinationAccountRef`, `payeeDisplayName`, `amountMinorUnits`, `currencyCode`, `feeMinorUnits`, `paymentReference`, `idempotencyKey`) and issues a single-use challenge.
2. Customer reviews the exact frozen terms on screen and confirms.
3. App calls `security.createTransactionProof(...)`. If the enrolled key is biometric-bound, AndroidX `BiometricPrompt` unlocks the `Signature` via `CryptoObject`.
4. App submits the proof over the pinned Dio adapter.
5. If a network timeout (`BankingSecurityErrorCode.requestTimeoutUnknownStatus`) occurs after submission, the app **must** query payment status using `idempotencyKey` before ever letting the customer retry.

### 3. Lost Key & Recovery (`createDeviceResetProof`)
- If the active enrolled key is still present on the device, use `createDeviceResetProof` so the bank can verify possession and authorize revocation.
- If the key is missing (`keyNotFound`) or permanently invalidated (`keyInvalidated`), **never** silently enroll a new key. Route the customer through the bank's independent out-of-band account recovery flow.

---

## Biometric Cryptography & Android 8.1 (API 27) Limitations

- Device possession (non-exportable Keystore key) and customer approval (biometric `CryptoObject` or bank-verified step-up) are intentionally separated. A local biometric boolean flag never authorizes a payment.
- On **API 30+**: biometric-bound keys use `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` with `BiometricPrompt.CryptoObject` and `setInvalidatedByBiometricEnrollment(true)`.
- On **API 27–29**: keys use `setUserAuthenticationValidityDurationSeconds(-1)`. StrongBox is unavailable on API 27 (TEE is used), and API 27 lacks API 30's `BIOMETRIC_STRONG` classifier and modern biometric prompt hardware guarantees. When strong biometric crypto is unavailable (`biometricUnavailable` or `hardwareUnsupported`), fall back only to the **bank's approved server-verified step-up method** (for example hardware OTP, bank-verified PIN/passkey, or out-of-band confirmation) — never to a local boolean prompt.

---

## Traffic Coverage & Uncovered Paths

`BankingSecurity.createPinnedDioAdapter()` protects **only** HTTP requests sent through `Dio` instances where this adapter is installed. It does **not** cover:

- Android `WebView` / `webview_flutter` (use Chrome Custom Tabs or separate WebView hardening; never pass raw banking session cookies or proofs into WebViews)
- Raw `WebSocket` / `dart:io` `HttpClient` / `package:http` calls
- Native Android background workers (`WorkManager`, `JobScheduler`) using their own HTTP clients
- Third-party analytics, crash-reporting, push, or KYC native SDKs (keep them strictly off banking credentials and proofs)

See [docs/MIGRATION_GUIDE.md](docs/MIGRATION_GUIDE.md) for inventorying and isolating these paths.

---

## Security Limitations & Residual Risks

Assume an attacker may control the app process on a rooted or instrumented device:
- **No client plugin can stop all runtime hooks, detect every sideload, or guarantee confidentiality of plaintext inside a compromised process.**
- Signatures add request integrity and replay resistance; they do **not** encrypt traffic or authenticate server responses (TLS + SPKI pinning protects the wire).
- Local risk signals (`readDeviceRiskSignals`) are advisory and can be bypassed by root-hiding modules (Zygisk/Shamiko) or stealth Frida builds. Installer package metadata (`com.android.vending`) can be spoofed with `adb install -i com.android.vending` and does not prove Google Play origin.
- A valid APK signature alone does not prevent runtime hooking of an unchanged APK.
- On Android 12 and earlier, `MEETS_STRONG_INTEGRITY` does not guarantee recent security patch levels, and Play licensing state can persist across reinstalls on older Android versions.
- Therefore, **server-side verification of Play Integrity verdicts, hardware key attestation, ECDSA signatures, atomic challenge consumption, and payment idempotency is mandatory** for every protected route.

---

## SPKI Pin Generation & Rotation Runbook

Android officially warns that mismanaged certificate pinning can cause severe app outages when certificates expire or rotate unexpectedly. Follow this operational runbook strictly:

### 1. Computing SHA-256 SPKI Pins (DER SubjectPublicKeyInfo, NOT full certificate)

```bash
openssl x509 -in server_leaf.pem -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | openssl enc -base64
# Prefix result with "sha256/" -> e.g. sha256/<43-chars>=
```

### 2. Required Pin Set Design
- Always embed **at least two distinct bank-controlled SPKI pins** per production host:
  1. **Active leaf/intermediate SPKI pin** currently deployed on the banking edge/load balancer.
  2. **Pre-generated, HSM-stored backup SPKI pin** (a distinct keypair controlled by the bank, ready for immediate failover, ideally signed by a second independent CA or backup key ceremony).
- Never pin a single leaf key with no backup, and never ship placeholder pins.

### 3. Staged Rotation Procedure
1. **T-90 days**: Verify backup keypair exists in HSM and its SPKI pin is already shipped in all supported app versions.
2. **T-60 days**: Generate the *next* backup keypair (`Pin_N+2`), add `Pin_N+2` to the app's `PinnedHostPolicy` alongside `Pin_N` (active) and `Pin_N+1` (current backup), and ship the app update via Google Play staged rollout.
3. **Old-client coverage check**: Monitor app telemetry until all non-deprecated client versions include `Pin_N+1`. Enforce minimum-app-version upgrade prompts for versions that lack `Pin_N+1` before cutting over the server.
4. **T-14 days (Staged Cutover)**: Deploy the certificate for `Pin_N+1` to staging first, run automated TLS pin checks and real-device smoke tests, then roll out progressively to production edge nodes.
5. **Post-cutover retirement**: After the old leaf (`Pin_N`) is no longer served anywhere, remove `Pin_N` in a subsequent app release while keeping `Pin_N+1` (active) and `Pin_N+2` (backup).
6. **Client connection pool hygiene**: Any runtime policy switch replaces the OkHttp client inside `PinnedHttpClientManager` and immediately calls `connectionPool.evictAll()` so stale HTTP/1.1 or HTTP/2 connections using obsolete pins are retired immediately.

### 4. Emergency Compromise / Outage Replacement
- **Key compromise**: Immediately swap server edge TLS certificate to the pre-shipped bank-controlled backup key (`Pin_N+1`), revoke `Pin_N`, and ship an expedited Play release removing `Pin_N` and adding a freshly generated `Pin_N+2`.
- **Fail-closed rule**: Never silently disable pinning on expiry, remote config fetch failure, TLS error, or pin mismatch.
- **Release ownership**: Bank Security Engineering owns backup key custody and pin generation; Mobile Release Engineering verifies pin tests in CI and staged Play rollouts; SRE/Edge Ops coordinates TLS cutover windows only after verifying minimum active app version coverage.

---

## Documentation Index

- [Backend Integration Contract & Canonical Test Vectors](docs/BACKEND_CONTRACT.md)
- [Migration Guide (from `IOHttpClientAdapter` / `http_security_pinning`)](docs/MIGRATION_GUIDE.md)
- [Implementation & Verification Report](docs/IMPLEMENTATION_REPORT.md)
# flutter-secure-sdk
