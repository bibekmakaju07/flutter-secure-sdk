# Integrating the Android and iOS branch

This is an integration branch. The old implementation report describes an earlier Android build. Run the release checks below for each bank and flavor. Keep the existing Android-only BankingSecurity API for Android hosts. Use AppleSecurity and ApplePinnedAdapter on iOS 14+. Both platforms expose DeviceControls and BankingLock.

## Android enrollment and session continuity

1. After authenticated customer verification, the bank issues a short-lived batch with independent identity and approval registration challenges. Set requireBiometricForKeyUse to false and true respectively. Both intended actions must match the paired completion endpoint, for example POST /v2/devices/pair. Require a biometric prompt for the second challenge.
2. Call EnrolledKeys.enroll with an approved HTTPS endpoint and a short-lived, enrollment-scoped bearer token. Use stage to persist each pending operation and reference in DeviceControls. The SDK sends the two proofs through its own pinned Dio instance. Never log Dio request options or raw credentials.
3. The server resolves both operation IDs under the authenticated account. Use server/authorize.mjs enrollPair with the adapters below. Reject partial batches, stale sessions and previously consumed challenges. Return HTTP 200 with the exact activation response only on committed success.
4. Keep identity and approval references in separate account-scoped records. After a restart or an ambiguous timeout, fetch authoritative status through pinned transport. Use EnrolledKeys.restore for confirmed active pairs. Refresh with the identity key and use approve with the approval key. Construct the prompt from the same immutable amount, currency, fee and recipient the customer reviewed.
5. For rotation, keep old references until the bank confirms replacement. Reconcile abandoned pending entries against the bank's expired or rejected batch status. Call deleteRevokedAndroidKey only for confirmed retired or abandoned references. Do not delete active device keys on ordinary logout. Clear local tokens and revoke the server session. If keys are unavailable, start supervised recovery.

## Trusted service integration

Node 22+ example module. In server/ run npm ci --ignore-scripts and npm test using Node 24. Tests use ephemeral keys and synthetic Google and Apple responses. No service credentials belong in the plugin.

- Issue unpredictable challenges. Persist account, environment, operation, purpose, expiry, key version and authoritative payment details. Construct canonical bytes on the server following BACKEND_CONTRACT.md. Never accept a client-provided role, digest, canonical payload or public key as the trust decision.
- Configure androidPolicy with packageName, versions (allowed version strings), certificates (Google verdict format), and optional strong. Supply playAccessToken via server credentials. The module calls Google's decode API. The example requires licensed, Play-recognized installs and device integrity. Evaluate whether a stronger verdict is appropriate for the supported fleet.
- Implement verifyAndroidChain(chain, nonce, role) with a maintained server verifier. Enforce the root, revocation, application, boot and hardware policies in BACKEND_CONTRACT.md, including per-use biometric authorization for approval and silent signing for identity. Return valid, hardware (TEE or StrongBox), role and verified Node publicKey. Implement canonicalRegistration(batch, role, reference) with the existing registration encoding using the bank's own role and replacement records.
- Implement activatePair as a database transaction. Lock the batch and account, recheck expiry and recovery authorization, consume both challenges, retire replacements, bind both verified keys to one customer and commit. Return true only on success.
- For authorize, load operation.id, account, environment, action, expiry in milliseconds, canonical Buffer and active key from the authenticated session. Resolve the role and platform from that key. Normalize client fields to operationId, keyReference, signatureBase64, playIntegrityToken or assertion. Apple biometric operations need both signature and assertion. Implement consume with a conditional single-use update, key and session revalidation, counter advancement for Apple, and idempotent action recording in one transaction. Reject any false result or exception. Apply the same checks to legacy routes.
- Run customer authorization, transaction limits and fraud policy before business effects. These functions do not expose HTTP routes, provision credentials or implement your database.

## iOS configuration

Set the deployment target to 14.0 or higher. Configure the App Attest entitlement for each signed target and set NSFaceIDUsageDescription. In the app's Info.plist, use exact hosts with two different bank-controlled leaf SPKI hashes. Replace every placeholder before building.

```xml
<key>NSAppTransportSecurity</key>
<dict>
  <key>NSPinnedDomains</key>
  <dict>
    <key>api.yourbank.com</key>
    <dict>
      <key>NSPinnedLeafIdentities</key>
      <array>
        <dict><key>SPKI-SHA256-BASE64</key><string>ACTIVE_BASE64</string></dict>
        <dict><key>SPKI-SHA256-BASE64</key><string>BACKUP_BASE64</string></dict>
      </array>
    </dict>
  </dict>
</dict>
```

Use Dio()..httpClientAdapter = ApplePinnedAdapter(policy). Supply the same hashes with the sha256/ prefix in Dart. The adapter rejects broad ATS exceptions and wildcard policies. URLSession uses one total timeout derived from receiveTimeout. The adapter buffers bounded request and response bodies and does not provide a cookie jar or preserve repeated response header lines. On uncertain outcomes, query status before resubmitting. Ship new pins before changing server keys.

1. Instantiate AppleSecurity with environment, opaque account reference and unique generation. Check DeviceControls.risk for App Attest and Secure Enclave availability. Route unavailable devices to bank-approved recovery. Do not grant access using local flags.
2. Generate the App Attest key and save its ID. Generate a separate approval public key with createApprovalKey. Include the exact X9.63 public key, account, generation, App Attest ID, environment and fresh challenge in the bank-defined canonical enrollment bytes. Pass bytes to attest, never a precomputed hash.
3. Verify Apple's attestation on the server, including certificate chain, nonce, expected app identity, environment and credential ID. Bind the approval key to the account only after proof of possession. App Attest does not certify the independent key's biometric policy.
4. Use assertion for normal challenges. Use approve for payments with the same canonical transaction bytes reconstructed by the server. Send the DER signature and assertion. The supplied applePolicy path validates the registered key, app ID hash, authenticator data and signature over the challenge digest using node-app-attest. An external verifyAppleAssertion adapter, if used instead, must return valid and counter. Store counters per App Attest key across accounts. Protect concurrent operations from counter races.
5. Re-enroll under bank control after reinstall, enrollment change or key loss. Delete a retired approval key only after confirmed revocation.

## Local controls and testing

Use an opaque account ID for DeviceControls. Call protect after the foreground window attaches and again after activity recreation. Android uses FLAG_SECURE, obscured-touch filtering and overlay restriction on API 31+. iOS covers the active window on capture and inactivity. It cannot prevent screenshots. Multi-window apps need per-scene integration. BankingLock starts locked and discards protected UI on background. Place it above all sensitive routes and supply an authenticated server authorization callback. Local locks do not revoke sessions.

Store only minimum necessary data. Records are limited to 64 KiB. Android files live outside backup and use Keystore AES-GCM. iOS Keychain records are device-only when unlocked and may survive reinstall. Reconcile install state before use. Do not persist passwords, OTPs or PINs. Treat local risk data as advisory. Do not block accessibility users based on service status.

Before rollout test certified API 27 and modern Android devices, signed physical iPhones, real staging attestations, wrong pins, backup rotation, invalidated biometrics, background transitions, interrupted enrollment, concurrent replay, key revocation and reinstall recovery. Release signing, device testing, monitoring and incident response belong to the bank deployment.

References: [Play verdicts](https://developer.android.com/google/play/integrity/verdicts), [key attestation](https://developer.android.com/privacy-and-security/security-key-attestation), [App Attest](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server), [ATS pinning](https://developer.apple.com/news/?id=g9ejcf8y).

## Phase 2 enrollment and payment contract

Call AppleSecurity.enroll with the bank-issued operationId, challenge, expiry, pinned policy, completion URI and short-lived bearer token. Store the pending App Attest ID in the stage callback alongside the generation. The SDK creates one App Attest key per new enrollment generation. Do not repeat enrollment on each launch. On timeout reconcile pending status before creating another key. The SDK cannot revoke an App Attest identifier at Apple.

On the server use enrollApple from server/apple.mjs. Supply a trusted applePolicy with environment, teamIdentifier and bundleIdentifier. Development evidence is disabled by default and may be opted into only in staging using allowDevelopment. Resolve op.id, account, environment, reference (the generation), challenge, expiry (epoch milliseconds) and action (POST followed by a space and the exact path) from an authenticated single-use enrollment record. Call activateApple(op, binding) in an atomic transaction after validation. Require a fresh active batch, unique key ID, account authorization and expiry. Persist the verified App Attest PEM, approval public key, counter, receipt and authorized roles. Return true only after commit. The approval signature proves possession. The bank cannot remotely verify the independent Secure Enclave access policy from App Attest alone.

Use AppleSecurity.transaction for a reviewed payment. Submit the returned JSON fields via ApplePinnedAdapter. Resolve the approval key and reconstruct FBS_PROOF_V1 transaction bytes at the bank, then pass them to authorize with applePolicy. Supply a Node KeyObject for the approval key and the stored PEM for attestKey. Atomically apply the monotonic counter check inside consume with the idempotent business action. The SDK sends original canonical bytes to the Apple APIs for hashing. The verifier hashes those same bytes exactly once for clientDataHash. A custom verifyAppleAssertion adapter instead receives the digest.

The widget lab uses synthetic operations only. Production acceptance requires real Apple development and production attestation evidence, device testing, provisioning and a deployed bank service. Synthetic signed tests do not establish those deployment properties.
