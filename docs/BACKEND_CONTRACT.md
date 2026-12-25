# Backend Integration Contract (`FBS_PROOF_V1`)

> **Review Notice**: `FBS_PROOF_V1` is a versioned reference banking proof protocol shipped because no existing bank wire protocol was supplied. **It requires formal security review and sign-off by the bank's backend and security architecture teams before production deployment.**
>
> **Release Safety Rule**: Never enable a test-only mock verifier (`LocalMockBankVerifier` or bypass flags) in any production or staging-mirror release backend.

---

## 1. Core Security Invariants

1. **Zero Client Trust**: A valid APK signature, a locally "clean" `DeviceRiskReport`, a client-supplied device ID, a custom `X-Root-Status` header, or an HTTP `200` response never establishes trust.
2. **No Weaker Legacy Paths**: Apply challenge + proof verification to **all** login, token issuance, session refresh, device registration, device reset, and high-risk payment routes — including legacy v1 endpoints. Never allow a client-supplied `platform`, `appVersion`, or risk header to select a weaker authentication path.
3. **Atomic Single-Use Challenges**: Every operation starts with a server-issued short-lived (60–180s), cryptographically random single-use challenge stored in server state and consumed **atomically** (e.g., `UPDATE challenges SET consumed_at = NOW() WHERE operation_id = ? AND consumed_at IS NULL AND expires_at > NOW()`).
4. **Server Recomputes Expected Hash**: The server MUST construct the canonical `FBS_PROOF_V1` bytes exclusively from its own trusted stored operation state (never trusting modified client-sent transaction parameters, action paths, or timestamps) and recompute `expectedRequestHash = Base64URL_NoPad(SHA-256(canonicalBytes))`.
5. **Payment Idempotency**: Every payment execution binds an `idempotencyKey`. Duplicate or retried submissions with the same `idempotencyKey` MUST execute at most once and return the settled status/receipt. Provide a read-only `GET /v1/payments/status?idempotencyKey=...` endpoint so the app can check status after ambiguous timeouts before any retry.
6. **Zero Secret Leakage**: Never log raw `playIntegrityToken`, `signatureBase64`, `challenge`, `certificateChainBase64`, credentials, or session tokens in server access logs, APM traces, or crash reports.

---

## 2. Canonical Binary Encoding (`FBS_PROOF_V1`)

Never sign JSON strings or map stringifications. Both `flutter_banking_security` (Kotlin & Dart) and the banking backend serialize exact UTF-8 length-prefixed binary frames:

1. **Magic header**: 13 ASCII bytes `FBS-PROOF-V1\n` (`46 42 53 2d 50 52 4f 4f 46 2d 56 31 0a`).
2. **Field count**: big-endian unsigned 32-bit integer (`uint32_be`).
3. **Ordered fields**: for each `(fieldName, nullableValue)` in exact specified order:
   - `uint32_be(len(utf8(fieldName))) || utf8(fieldName)`
   - Presence flag byte:
     - `0x00` if `nullableValue == null` (no value length or bytes follow)
     - `0x01` if present, followed by `uint32_be(len(utf8(value))) || utf8(value)`

### Numeric & String Rules
- Monetary amounts (`amount_minor_units`, `fee_minor_units`): base-10 integer string of exact minor units (no decimals, no leading zeros unless `"0"`, e.g. `"125000"` for `$1,250.00`).
- Currencies (`currency_code`): 3-letter uppercase ISO 4217 ASCII string (e.g. `"USD"`).
- Timestamps (`expires_at_epoch_ms`): base-10 UTC epoch milliseconds integer string.
- Booleans: lowercase `"true"` or `"false"`.
- Environments: lowercase `"staging"` or `"production"`.
- Binary nonces (`attestation_challenge_b64url`): unpadded Base64URL (RFC 4648 §5, no `=` padding).

### Cryptographic Binding
- **`requestHash`** passed to Google Play Integrity Standard `StandardIntegrityTokenRequest.setRequestHash`:
  `Base64URL_NoPad(SHA-256(canonicalBytes))` (always 43 ASCII characters).
- **`signatureBase64`**:
  `Base64_Std(ECDSA_P256_SHA256_ASN1_DER(privateKey, canonicalBytes))` (Java/Android `SHA256withECDSA` over NIST P-256 / `secp256r1`, standard Base64 with `=` padding).
- Never put passwords, PINs, OTPs, PANs, or customer PII in plaintext into the Play Integrity request (only the opaque 32-byte SHA-256 `requestHash` is sent to Google).

---

## 3. Exact Field Order & Cross-Language Golden Test Vectors

All five vectors below are verified identically by Python 3, Dart (`test/canonical_proof_encoder_test.dart`), and Android Kotlin (`CanonicalAndControllerTest.kt`).

Common test inputs:
- `environment`: `"staging"`
- `account_binding_id`: `"acct_bind_vector_001"`
- `key_reference`: `"key_v1_0123456789abcdef"`
- `expires_at_epoch_ms`: `1766650120000`
- `attestation_challenge_bytes`: 32 bytes `[0x01, 0x02, ..., 0x20]` -> `attestation_challenge_b64url` = `"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"`

### Vector 1 — Device Registration (`DEVICE_REGISTRATION`)
Field order: `protocol_version`, `operation_type`, `environment`, `operation_id`, `account_binding_id`, `key_reference`, `challenge`, `attestation_challenge_b64url`, `expires_at_epoch_ms`, `intended_action`, `require_biometric_for_key_use`, `replace_retired_key_reference` (`null` in vector).
- `operation_id`: `"op_reg_vector_001"`, `challenge`: `"chl_reg_vector_001"`, `intended_action`: `"POST /v1/devices/register/complete"`, `require_biometric_for_key_use`: `"true"`, `replace_retired_key_reference`: `null`
- Canonical byte length: **`544`**
- SHA-256 hex: `d5cffdbf3cd82299b829eeff6e573b632962dfd61dcdae83750de2b33bec2c0c`
- Expected `requestHash`: **`1c_9vzzYIpm4Ke7_blc7Yyli39Ydza6DdQ3iszvsLAw`**

### Vector 2 — Login (`LOGIN`)
Field order: `protocol_version`, `operation_type`, `environment`, `operation_id`, `account_binding_id`, `key_reference`, `challenge`, `expires_at_epoch_ms`, `intended_action`, `auth_context_id`.
- `operation_id`: `"op_login_vector_001"`, `challenge`: `"chl_login_vector_001"`, `intended_action`: `"POST /v1/auth/login/complete"`, `auth_context_id`: `"authctx_vector_001"`
- Canonical byte length: **`414`**
- SHA-256 hex: `9a5197eae0622ba9d771c7cbfe9c750b0b2f58854ff5e45a0811a9a1c5dcaa23`
- Expected `requestHash`: **`mlGX6uBiK6nXccfL_px1CwsvWIVP9eRaCBGpocXcqiM`**

### Vector 3 — Session Refresh (`SESSION_REFRESH`)
Field order: `protocol_version`, `operation_type`, `environment`, `operation_id`, `account_binding_id`, `session_id`, `key_reference`, `challenge`, `expires_at_epoch_ms`, `intended_action`.
- `operation_id`: `"op_refresh_vector_001"`, `session_id`: `"sess_vector_001"`, `challenge`: `"chl_refresh_vector_001"`, `intended_action`: `"POST /v1/auth/refresh/complete"`
- Canonical byte length: **`422`**
- SHA-256 hex: `7c229b8b59cb605d756969130b9a24b8fe791e9a8df2e0b98798aad9c1497744`
- Expected `requestHash`: **`fCKbi1nLYF11aWkTC5okuP55HpqN8uC5h5iq2cFJd0Q`**

### Vector 4 — Transaction (`TRANSACTION`)
Field order: `protocol_version`, `operation_type`, `environment`, `operation_id`, `account_binding_id`, `key_reference`, `challenge`, `expires_at_epoch_ms`, `intended_action`, `source_account_ref`, `destination_account_ref`, `payee_display_name`, `amount_minor_units`, `currency_code`, `fee_minor_units`, `payment_reference`, `idempotency_key`.
- `operation_id`: `"op_tx_vector_001"`, `challenge`: `"chl_vector_fixed_nonce_001"`, `intended_action`: `"POST /v1/payments/execute"`, `source_account_ref`: `"acct_src_001"`, `destination_account_ref`: `"acct_dst_002"`, `payee_display_name`: `"Acme Utilities Synthetic"`, `amount_minor_units`: `"125000"`, `currency_code`: `"USD"`, `fee_minor_units`: `"250"`, `payment_reference`: `"INV-2026-001"`, `idempotency_key`: `"idem_vector_001"`
- Canonical byte length: **`674`**
- SHA-256 hex: `213ef19f105891abac5e5278fc17845b6f3b38344d1c3c6ff0f41c7107e12861`
- Expected `requestHash`: **`IT7xnxBYkausXlJ4_BeEW287ODRNHDxv8PQccQfhKGE`**

### Vector 5 — Device Reset (`DEVICE_RESET`)
Field order: `protocol_version`, `operation_type`, `environment`, `operation_id`, `account_binding_id`, `key_reference`, `challenge`, `expires_at_epoch_ms`, `intended_action`, `reason_code`.
- `operation_id`: `"op_reset_vector_001"`, `challenge`: `"chl_reset_vector_001"`, `intended_action`: `"POST /v1/devices/reset/complete"`, `reason_code`: `"USER_INITIATED_REPLACEMENT"`
- Canonical byte length: **`428`**
- SHA-256 hex: `4c7e0652ea0a524d9983bb556c639e4bf98b402a3efad51d784e199aaed8cd89`
- Expected `requestHash`: **`TH4GUuoKUk2Zg7tVbGOeS_mLQCo--tUdeE4Zmq7YzYk`**

---

## 4. Synthetic Start & Complete Payloads

All examples below use strictly synthetic identifiers and endpoints.

### A. Device Registration
**Start** `POST /v1/devices/register/start` -> `200 OK`:
```json
{
  "operationId": "op_reg_9f31a2c0",
  "accountBindingId": "acct_bind_001928",
  "challenge": "chl_8a72f1d9c4b0e3a511223344",
  "attestationChallengeBase64Url": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
  "expiresAtUtc": "2026-12-25T10:02:00Z",
  "intendedAction": "POST /v1/devices/register/complete",
  "requireBiometricForKeyUse": true
}
```
**Complete** `POST /v1/devices/register/complete`:
```json
{
  "protocolVersion": "FBS_PROOF_V1",
  "operationId": "op_reg_9f31a2c0",
  "keyReference": "key_v1_4d8a19c7b201ef33",
  "certificateChainBase64": ["<LEAF_X509_DER_B64>", "<INTERMEDIATE_DER_B64>", "<ROOT_DER_B64>"],
  "signatureBase64": "<ASN1_DER_ECDSA_P256_SHA256_B64>",
  "playIntegrityToken": "<STANDARD_PLAY_INTEGRITY_TOKEN>",
  "advisoryRiskTelemetry": {
    "androidApiLevel": 34,
    "suBinaryAndRootArtifacts": "notDetected",
    "emulatorIndicators": "notDetected",
    "runtimeTamperingIndicators": "notDetected"
  }
}
```

### B. Login
**Start** `POST /v1/auth/login/start` -> `200 OK`:
```json
{
  "operationId": "op_login_7b12c401",
  "accountBindingId": "acct_bind_001928",
  "keyReference": "key_v1_4d8a19c7b201ef33",
  "authContextId": "authctx_33a90f22",
  "challenge": "chl_55d9e201ab43cc78",
  "expiresAtUtc": "2026-12-25T10:02:00Z",
  "intendedAction": "POST /v1/auth/login/complete"
}
```
**Complete** `POST /v1/auth/login/complete`:
```json
{
  "protocolVersion": "FBS_PROOF_V1",
  "operationId": "op_login_7b12c401",
  "keyReference": "key_v1_4d8a19c7b201ef33",
  "signatureBase64": "<ASN1_DER_ECDSA_P256_SHA256_B64>",
  "playIntegrityToken": "<STANDARD_PLAY_INTEGRITY_TOKEN>"
}
```

### C. Session Refresh
**Start** `POST /v1/auth/refresh/start` -> `200 OK`:
```json
{
  "operationId": "op_ref_1c88e02a",
  "accountBindingId": "acct_bind_001928",
  "sessionId": "sess_7712b90a",
  "keyReference": "key_v1_4d8a19c7b201ef33",
  "challenge": "chl_01f4c82d76e9a112",
  "expiresAtUtc": "2026-12-25T10:01:00Z",
  "intendedAction": "POST /v1/auth/refresh/complete"
}
```
**Complete** `POST /v1/auth/refresh/complete`:
```json
{
  "protocolVersion": "FBS_PROOF_V1",
  "operationId": "op_ref_1c88e02a",
  "sessionId": "sess_7712b90a",
  "keyReference": "key_v1_4d8a19c7b201ef33",
  "signatureBase64": "<ASN1_DER_ECDSA_P256_SHA256_B64>",
  "playIntegrityToken": "<STANDARD_PLAY_INTEGRITY_TOKEN>"
}
```

### D. Transaction Execution
**Start** `POST /v1/payments/prepare` -> `200 OK`:
```json
{
  "operationId": "op_tx_61a02c11",
  "accountBindingId": "acct_bind_001928",
  "keyReference": "key_v1_4d8a19c7b201ef33",
  "challenge": "chl_9911bcde432100ff",
  "expiresAtUtc": "2026-12-25T10:02:00Z",
  "intendedAction": "POST /v1/payments/execute",
  "transaction": {
    "sourceAccountRef": "acct_src_001",
    "destinationAccountRef": "acct_dst_002",
    "payeeDisplayName": "Acme Utilities Synthetic",
    "amountMinorUnits": 125000,
    "currencyCode": "USD",
    "feeMinorUnits": 250,
    "paymentReference": "INV-2026-001",
    "idempotencyKey": "idem_20261225_0001"
  }
}
```
**Complete** `POST /v1/payments/execute`:
```json
{
  "protocolVersion": "FBS_PROOF_V1",
  "operationId": "op_tx_61a02c11",
  "idempotencyKey": "idem_20261225_0001",
  "keyReference": "key_v1_4d8a19c7b201ef33",
  "signatureBase64": "<ASN1_DER_ECDSA_P256_SHA256_B64>",
  "playIntegrityToken": "<STANDARD_PLAY_INTEGRITY_TOKEN>"
}
```

### E. Device Reset
**Start** `POST /v1/devices/reset/start` -> `200 OK`:
```json
{
  "operationId": "op_reset_82d01944",
  "accountBindingId": "acct_bind_001928",
  "keyReference": "key_v1_4d8a19c7b201ef33",
  "challenge": "chl_7741ffaa882210bb",
  "expiresAtUtc": "2026-12-25T10:02:00Z",
  "intendedAction": "POST /v1/devices/reset/complete",
  "reasonCode": "USER_INITIATED_REPLACEMENT"
}
```
**Complete** `POST /v1/devices/reset/complete`:
```json
{
  "protocolVersion": "FBS_PROOF_V1",
  "operationId": "op_reset_82d01944",
  "keyReference": "key_v1_4d8a19c7b201ef33",
  "signatureBase64": "<ASN1_DER_ECDSA_P256_SHA256_B64>",
  "playIntegrityToken": "<STANDARD_PLAY_INTEGRITY_TOKEN>"
}
```

---

## 5. Mandatory Google Play Integrity Server Checks

Decode every `playIntegrityToken` exclusively on the backend via Google's `playintegrity.googleapis.com/v1/{packageName}:decodeIntegrityToken` API using server-held service-account credentials. Reject the request unless **all** checks below pass:

1. **`requestDetails.requestPackageName`** equals the exact production Android application ID.
2. **`requestDetails.requestHash`** equals the server-recomputed `expectedRequestHash` (exact constant-time comparison).
3. **`requestDetails.timestampMillis`** is fresh (within challenge TTL + bounded clock skew, e.g. `<= 120s`).
4. **`appIntegrity.appRecognitionVerdict`** equals `PLAY_RECOGNIZED` (reject `UNRECOGNIZED_VERSION` and `UNEVALUATED` in production).
5. **`appIntegrity.certificateSha256Digest`** matches the exact Play App Signing certificate SHA-256 digest(s) for production.
6. **`appIntegrity.versionCode`** is `>=` the bank's minimum allowed app version (enforcing pin rotation and security baselines).
7. **`accountDetails.appLicensingVerdict`** equals `LICENSED` (note: on older Android versions licensing can survive reinstall, so licensing is supplemental, never standalone).
8. **`deviceIntegrity.deviceRecognitionVerdict`** MUST contain **`MEETS_DEVICE_INTEGRITY`** for the Play-only banking policy.
   - `MEETS_BASIC_INTEGRITY` alone or `MEETS_VIRTUAL_INTEGRITY` alone is **insufficient** and MUST be rejected.
   - **Optional `MEETS_STRONG_INTEGRITY`**: consider requiring or stepping up for high-value transfers on Android 13+ (note: on Android 12 and earlier, `MEETS_STRONG_INTEGRITY` does **not** guarantee recent OS security patch levels).
9. **Optional `environmentDetails.appAccessRiskVerdict`**: evaluate `KNOWN_INSTALLED` / `UNKNOWN_CAPTURING` / `UNKNOWN_CONTROLLING` for overlay/screen-capture fraud step-up or blocking on high-risk transfers.
10. **Reject test overrides**: production MUST reject Play Integrity test responses and any missing mandatory evidence.

---

## 6. Mandatory Android Key Attestation Server Checks (Enrollment)

During `POST /v1/devices/register/complete`, verify `certificateChainBase64` using a maintained server-side verifier such as Google's official [`android/keyattestation`](https://github.com/android/keyattestation) library:

1. **Trusted Attestation Roots**: Validate the certificate chain up to Google's current Hardware Attestation Root certificates (maintain automated root certificate rotation tracking Google's attestation root announcements).
2. **Revocation Check**: Check every certificate serial number in the chain against Google's live Key Attestation Certificate Revocation Status List (`https://android.googleapis.com/attestation/status`). Reject revoked or suspended keys/batches.
3. **Challenge Match**: Verify the ASN.1 Key Attestation extension `attestationChallenge` equals the exact server-issued `attestationChallengeBytes` for this `operationId`.
4. **Application Identity**: Verify `attestationApplicationId` matches the exact production package name and Play App Signing certificate digest.
5. **Security Levels**: Verify `attestationSecurityLevel` and `keyMasterSecurityLevel` are `TRUSTED_ENVIRONMENT` (API 27+) or `STRONG_BOX` (API 28+). **Reject `SOFTWARE` keys** under a hardware-required policy.
6. **Key Properties**: Verify algorithm is EC P-256 (`secp256r1`), purpose includes `SIGN`, digest includes `SHA_256`, origin is `GENERATED` (never `IMPORTED`), and—when `requireBiometricForKeyUse == true`—verify `userAuthType` includes biometric auth and `authTimeout == 0` / per-use enforcement (plus `noAuthRequired` is absent).
7. **Verified Boot & Lock State**: Verify `rootOfTrust.deviceLocked == true` and `rootOfTrust.verifiedBootState == VERIFIED`.
8. **Patch-Level Policy**: Apply bank risk policy to `osPatchLevel` / `bootPatchLevel` / `vendorPatchLevel` (especially on API 27–32 where `MEETS_STRONG_INTEGRITY` does not guarantee recent patches).
9. **Possession Signature**: Extract the leaf certificate's EC P-256 public key and verify `signatureBase64` over the server-recomputed canonical `DEVICE_REGISTRATION` bytes before persisting `keyReference -> publicKey`.

---

## 7. Recovery, Revocation & Failure Rules

- **Key loss / reinstall / `KEY_INVALIDATED`**: Backend MUST NOT accept a silent key overwrite. Require out-of-band customer identity verification (e.g., bank KYC/video/branch/hardware-token step-up), explicitly revoke the old `keyReference` and all associated sessions, and then authorize a fresh `POST /v1/devices/register/start`.
- **Server error responses**: Return structured non-sensitive error codes (`CHALLENGE_EXPIRED`, `CHALLENGE_REPLAYED`, `SIGNATURE_INVALID`, `PLAY_INTEGRITY_REJECTED`, `ATTESTATION_REJECTED`, `KEY_REVOKED`, `CUSTOMER_APPROVAL_REQUIRED`, `IDEMPOTENT_REPLAY`) so the mobile client maps cleanly to `BankingSecurityErrorCode.serverDenied` without exposing internal verification internals.
