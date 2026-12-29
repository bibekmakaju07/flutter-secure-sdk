import 'dart:typed_data';

import 'package:meta/meta.dart';

/// Protocol identifiers for the default versioned proof format implemented by
/// `flutter_banking_security`.
///
/// This protocol (`FBS_PROOF_V1`) is a reference banking contract that must be
/// reviewed and approved by the bank's security architecture team before
/// production rollout.
abstract final class ProofProtocol {
  /// Version tag included in every canonical proof payload.
  static const String version = 'FBS_PROOF_V1';

  /// Signature algorithm and wire encoding (`SHA256withECDSA` over P-256,
  /// encoded as standard Base64 of the ASN.1 DER signature bytes).
  static const String signatureAlgorithm = 'ECDSA_P256_SHA256_DER';

  /// Digest encoding supplied to Play Integrity `setRequestHash`
  /// (`SHA-256(canonicalBytes)` encoded as unpadded Base64URL).
  static const String requestHashAlgorithm = 'SHA256_BASE64URL_NOPAD';
}

/// Logical operation bound into a canonical proof payload.
enum ProofOperationType {
  /// Initial enrollment or bank-approved re-enrollment of a device key.
  deviceRegistration('DEVICE_REGISTRATION'),

  /// Password or biometric login on an already-enrolled device.
  login('LOGIN'),

  /// Renewal of an existing protected banking session.
  sessionRefresh('SESSION_REFRESH'),

  /// High-risk payment, transfer, or beneficiary confirmation.
  transaction('TRANSACTION'),

  /// Authorized replacement/revocation of an enrolled device while the old key
  /// is still available.
  deviceReset('DEVICE_RESET');

  const ProofOperationType(this.wireValue);

  /// Canonical ASCII string serialized into `FBS_PROOF_V1` payloads.
  final String wireValue;
}

/// Advisory Android Keystore security level reported locally on the device.
///
/// Local security levels are untrusted hints. The banking backend must verify
/// the X.509 key attestation certificate extension before accepting a key.
enum KeySecurityLevelAdvisory {
  /// Dedicated tamper-resistant StrongBox hardware security module (API 28+).
  strongBox,

  /// Hardware-backed Trusted Execution Environment (TEE, API 27+).
  trustedExecutionEnvironment,

  /// Software-only keystore implementation; fails hardware-required policies.
  software,

  /// Local inspection could not determine the key security level.
  unknown,
}

/// Prompt strings displayed by AndroidX `BiometricPrompt` when an operation
/// unlocks a biometric authentication-bound signing key via `CryptoObject`.
@immutable
final class BiometricPromptConfig {
  /// Creates an immutable [BiometricPromptConfig].
  const BiometricPromptConfig({
    required this.title,
    required this.subtitle,
    required this.negativeButtonText,
  });

  /// Short primary prompt title shown in the Android biometric sheet.
  final String title;

  /// Contextual description (for example payee and amount) shown in the sheet.
  final String subtitle;

  /// Label for the cancellation button (for example `'Cancel'`).
  final String negativeButtonText;

  @override
  String toString() => 'BiometricPromptConfig(title: $title)';
}

/// Typed input for [BankingSecurity.createDeviceRegistrationProof].
@immutable
final class DeviceRegistrationRequest {
  /// Creates a [DeviceRegistrationRequest] from parameters issued by the
  /// banking backend's registration-start endpoint.
  DeviceRegistrationRequest({
    required this.operationId,
    required this.accountBindingId,
    required this.challenge,
    required Uint8List attestationChallengeBytes,
    required this.expiresAtUtc,
    required this.intendedAction,
    this.requireBiometricForKeyUse = false,
    this.replaceRetiredKeyReference,
    this.biometricPrompt,
  }) : attestationChallengeBytes = Uint8List.fromList(
         attestationChallengeBytes,
       );

  /// Unique single-use registration operation ID issued by the bank.
  final String operationId;

  /// Opaque server-issued account/user binding identifier (not raw PII).
  final String accountBindingId;

  /// Fresh random single-use challenge string bound into the signed message.
  final String challenge;

  /// Fresh server-issued random nonce (16–64 bytes) passed directly to Android
  /// Keystore `KeyGenParameterSpec.Builder.setAttestationChallenge`.
  final Uint8List attestationChallengeBytes;

  /// Server-enforced UTC expiration timestamp for this registration attempt.
  final DateTime expiresAtUtc;

  /// Exact intended backend route/action (e.g. `POST /v1/devices/register/complete`).
  final String intendedAction;

  /// Whether the generated EC P-256 key requires per-use strong biometric
  /// authentication via `BiometricPrompt.CryptoObject` on every signature.
  final bool requireBiometricForKeyUse;

  /// Optional reference of a previously retired key when performing a
  /// bank-approved re-enrollment or rotation. Never overwrites an active key.
  final String? replaceRetiredKeyReference;

  /// Prompt strings displayed to unlock the newly generated key for its
  /// initial possession signature when [requireBiometricForKeyUse] is `true`.
  final BiometricPromptConfig? biometricPrompt;

  @override
  String toString() =>
      'DeviceRegistrationRequest(operationId: $operationId, '
      'intendedAction: $intendedAction, '
      'requireBiometricForKeyUse: $requireBiometricForKeyUse, '
      'challenge: <redacted>)';
}

/// Immutable registration evidence returned by
/// [BankingSecurity.createDeviceRegistrationProof].
///
/// Raw proof fields are redacted in [toString] so they are never accidentally
/// leaked to logs, analytics, or crash reports.
@immutable
final class DeviceRegistrationProof {
  /// Creates a [DeviceRegistrationProof].
  DeviceRegistrationProof({
    required this.protocolVersion,
    required this.operationId,
    required this.keyReference,
    required List<String> certificateChainBase64,
    required this.signatureBase64,
    required this.playIntegrityToken,
    required this.requestHashBase64Url,
    required this.advisoryKeySecurityLevel,
    required this.biometricBoundKey,
    required this.issuedAtUtc,
  }) : certificateChainBase64 = List<String>.unmodifiable(
         certificateChainBase64,
       );

  /// Proof protocol version (`FBS_PROOF_V1`).
  final String protocolVersion;

  /// Server-issued registration operation ID bound into this proof.
  final String operationId;

  /// Opaque reference identifying the newly generated device key.
  final String keyReference;

  /// Leaf-first list of standard Base64 DER X.509 attestation certificates.
  final List<String> certificateChainBase64;

  /// Standard Base64 ASN.1 DER `SHA256withECDSA` possession signature over the
  /// canonical registration message.
  final String signatureBase64;

  /// Fresh Standard Play Integrity token bound to [requestHashBase64Url].
  final String playIntegrityToken;

  /// Unpadded Base64URL SHA-256 digest of the canonical registration message.
  final String requestHashBase64Url;

  /// Advisory local security level; backend must verify attestation chain.
  final KeySecurityLevelAdvisory advisoryKeySecurityLevel;

  /// Whether the generated key requires biometric CryptoObject authorization.
  final bool biometricBoundKey;

  /// UTC timestamp when the proof was assembled on the device.
  final DateTime issuedAtUtc;

  @override
  String toString() =>
      'DeviceRegistrationProof('
      'protocolVersion: $protocolVersion, '
      'operationId: $operationId, '
      'keyReference: $keyReference, '
      'certificateChainLength: ${certificateChainBase64.length}, '
      'signatureBase64: <redacted>, '
      'playIntegrityToken: <redacted>, '
      'advisoryKeySecurityLevel: ${advisoryKeySecurityLevel.name}, '
      'biometricBoundKey: $biometricBoundKey)';
}

/// Typed input for [BankingSecurity.createLoginProof].
@immutable
final class LoginProofRequest {
  /// Creates a [LoginProofRequest] from parameters issued by the bank's
  /// login-challenge endpoint.
  const LoginProofRequest({
    required this.operationId,
    required this.accountBindingId,
    required this.keyReference,
    required this.challenge,
    required this.expiresAtUtc,
    required this.intendedAction,
    required this.authContextId,
    this.biometricPrompt,
  });

  /// Unique single-use login operation ID issued by the bank.
  final String operationId;

  /// Opaque account binding identifier matching the enrolled device key.
  final String accountBindingId;

  /// Opaque key reference returned during device registration.
  final String keyReference;

  /// Fresh single-use server challenge string.
  final String challenge;

  /// Server-enforced UTC expiration timestamp for this login challenge.
  final DateTime expiresAtUtc;

  /// Exact intended backend route/action (e.g. `POST /v1/auth/login/complete`).
  final String intendedAction;

  /// Opaque pre-authentication attempt identifier issued by the bank.
  final String authContextId;

  /// Biometric prompt configuration required when [keyReference] is a
  /// biometric-bound signing key.
  final BiometricPromptConfig? biometricPrompt;

  @override
  String toString() =>
      'LoginProofRequest(operationId: $operationId, '
      'keyReference: $keyReference, intendedAction: $intendedAction, '
      'challenge: <redacted>)';
}

/// Immutable login evidence returned by [BankingSecurity.createLoginProof].
@immutable
final class LoginProof {
  /// Creates a [LoginProof].
  const LoginProof({
    required this.protocolVersion,
    required this.operationId,
    required this.keyReference,
    required this.signatureBase64,
    required this.playIntegrityToken,
    required this.requestHashBase64Url,
    required this.biometricCryptoVerifiedLocally,
    required this.issuedAtUtc,
  });

  /// Proof protocol version (`FBS_PROOF_V1`).
  final String protocolVersion;

  /// Server-issued login operation ID.
  final String operationId;

  /// Enrolled device key reference that signed this login proof.
  final String keyReference;

  /// Standard Base64 ASN.1 DER `SHA256withECDSA` signature.
  final String signatureBase64;

  /// Fresh Standard Play Integrity token bound to [requestHashBase64Url].
  final String playIntegrityToken;

  /// Unpadded Base64URL SHA-256 digest of the canonical login message.
  final String requestHashBase64Url;

  /// Advisory flag indicating a `BiometricPrompt.CryptoObject` unlocked the
  /// signing key; backend must verify that the enrolled key is attested as
  /// user-authentication-bound.
  final bool biometricCryptoVerifiedLocally;

  /// UTC timestamp when the proof was created.
  final DateTime issuedAtUtc;

  @override
  String toString() =>
      'LoginProof('
      'protocolVersion: $protocolVersion, '
      'operationId: $operationId, '
      'keyReference: $keyReference, '
      'signatureBase64: <redacted>, '
      'playIntegrityToken: <redacted>, '
      'biometricCryptoVerifiedLocally: $biometricCryptoVerifiedLocally)';
}

/// Typed input for [BankingSecurity.createSessionRefreshProof].
@immutable
final class SessionRefreshRequest {
  /// Creates a [SessionRefreshRequest] bound to a specific active [sessionId].
  const SessionRefreshRequest({
    required this.operationId,
    required this.accountBindingId,
    required this.sessionId,
    required this.keyReference,
    required this.challenge,
    required this.expiresAtUtc,
    required this.intendedAction,
  });

  /// Unique single-use refresh operation ID issued by the bank.
  final String operationId;

  /// Opaque account binding identifier matching the enrolled device key.
  final String accountBindingId;

  /// Opaque identifier of the active session being renewed. Concurrent refresh
  /// proof calls are coalesced only for identical proof inputs.
  final String sessionId;

  /// Enrolled device key reference bound to this session.
  final String keyReference;

  /// Fresh single-use server challenge string.
  final String challenge;

  /// Server-enforced UTC expiration timestamp for this refresh challenge.
  final DateTime expiresAtUtc;

  /// Exact intended backend route/action (e.g. `POST /v1/auth/refresh/complete`).
  final String intendedAction;

  @override
  String toString() =>
      'SessionRefreshRequest(operationId: $operationId, '
      'sessionId: $sessionId, keyReference: $keyReference, '
      'challenge: <redacted>)';
}

/// Immutable renewal evidence returned by
/// [BankingSecurity.createSessionRefreshProof].
@immutable
final class SessionRefreshProof {
  /// Creates a [SessionRefreshProof].
  const SessionRefreshProof({
    required this.protocolVersion,
    required this.operationId,
    required this.sessionId,
    required this.keyReference,
    required this.signatureBase64,
    required this.playIntegrityToken,
    required this.requestHashBase64Url,
    required this.issuedAtUtc,
  });

  /// Proof protocol version (`FBS_PROOF_V1`).
  final String protocolVersion;

  /// Server-issued refresh operation ID.
  final String operationId;

  /// Active session identifier bound into this proof.
  final String sessionId;

  /// Enrolled device key reference that signed this proof.
  final String keyReference;

  /// Standard Base64 ASN.1 DER `SHA256withECDSA` signature.
  final String signatureBase64;

  /// Fresh Standard Play Integrity token bound to [requestHashBase64Url].
  final String playIntegrityToken;

  /// Unpadded Base64URL SHA-256 digest of the canonical refresh message.
  final String requestHashBase64Url;

  /// UTC timestamp when the proof was created.
  final DateTime issuedAtUtc;

  @override
  String toString() =>
      'SessionRefreshProof('
      'protocolVersion: $protocolVersion, '
      'operationId: $operationId, '
      'sessionId: $sessionId, '
      'keyReference: $keyReference, '
      'signatureBase64: <redacted>, '
      'playIntegrityToken: <redacted>)';
}

/// Exact customer-reviewed payment, transfer, or beneficiary terms bound into
/// a transaction proof.
@immutable
final class TransactionDetails {
  /// Creates immutable [TransactionDetails] matching the exact confirmation
  /// screen reviewed by the customer.
  ///
  /// Monetary values MUST be supplied as integer minor units (for example
  /// `125000` for `$1,250.00 USD`) to avoid floating-point ambiguity.
  const TransactionDetails({
    required this.sourceAccountRef,
    required this.destinationAccountRef,
    required this.payeeDisplayName,
    required this.amountMinorUnits,
    required this.currencyCode,
    required this.feeMinorUnits,
    required this.idempotencyKey,
    this.paymentReference,
  });

  /// Source account identifier reviewed by the customer.
  final String sourceAccountRef;

  /// Destination account or beneficiary identifier reviewed by the customer.
  final String destinationAccountRef;

  /// Exact payee display name shown on the confirmation screen.
  final String payeeDisplayName;

  /// Strictly positive transfer amount in integer minor units (e.g. cents).
  final int amountMinorUnits;

  /// Three-letter uppercase ISO 4217 currency code (e.g. `USD`, `EUR`).
  final String currencyCode;

  /// Non-negative total material fees in integer minor units.
  final int feeMinorUnits;

  /// Optional customer-reviewed payment reference or memo.
  final String? paymentReference;

  /// Stable idempotency key used by the bank to guarantee at-most-once
  /// execution and safe status lookup after ambiguous network timeouts.
  final String idempotencyKey;

  @override
  String toString() =>
      'TransactionDetails('
      'currencyCode: $currencyCode, '
      'amountMinorUnits: $amountMinorUnits, '
      'feeMinorUnits: $feeMinorUnits, '
      'idempotencyKey: $idempotencyKey)';
}

/// Typed input for [BankingSecurity.createTransactionProof].
@immutable
final class TransactionProofRequest {
  /// Creates a [TransactionProofRequest] binding a single-use server challenge
  /// to the exact customer-reviewed [transaction].
  const TransactionProofRequest({
    required this.operationId,
    required this.accountBindingId,
    required this.keyReference,
    required this.challenge,
    required this.expiresAtUtc,
    required this.intendedAction,
    required this.transaction,
    this.biometricPrompt,
  });

  /// Unique single-use transaction operation ID issued by the bank.
  final String operationId;

  /// Opaque account binding identifier matching the enrolled key.
  final String accountBindingId;

  /// Enrolled device key reference used to sign the transaction proof.
  final String keyReference;

  /// Fresh single-use server challenge bound to this exact transaction.
  final String challenge;

  /// Server-enforced UTC expiration timestamp for this challenge.
  final DateTime expiresAtUtc;

  /// Exact intended backend route/action (e.g. `POST /v1/payments/execute`).
  final String intendedAction;

  /// Exact payment, transfer, or beneficiary terms confirmed by the customer.
  final TransactionDetails transaction;

  /// Biometric prompt configuration when policy requires customer biometric
  /// `CryptoObject` approval of the transaction signature.
  final BiometricPromptConfig? biometricPrompt;

  @override
  String toString() =>
      'TransactionProofRequest(operationId: $operationId, '
      'keyReference: $keyReference, intendedAction: $intendedAction, '
      'idempotencyKey: ${transaction.idempotencyKey}, challenge: <redacted>)';
}

/// Immutable transaction evidence returned by
/// [BankingSecurity.createTransactionProof].
@immutable
final class TransactionProof {
  /// Creates a [TransactionProof].
  const TransactionProof({
    required this.protocolVersion,
    required this.operationId,
    required this.idempotencyKey,
    required this.keyReference,
    required this.signatureBase64,
    required this.playIntegrityToken,
    required this.requestHashBase64Url,
    required this.usedBiometricCryptoObject,
    required this.issuedAtUtc,
  });

  /// Proof protocol version (`FBS_PROOF_V1`).
  final String protocolVersion;

  /// Server-issued transaction operation ID.
  final String operationId;

  /// Idempotency key bound into the signed transaction terms.
  final String idempotencyKey;

  /// Enrolled device key reference that signed this transaction proof.
  final String keyReference;

  /// Standard Base64 ASN.1 DER `SHA256withECDSA` signature.
  final String signatureBase64;

  /// Fresh Standard Play Integrity token bound to [requestHashBase64Url].
  final String playIntegrityToken;

  /// Unpadded Base64URL SHA-256 digest of the canonical transaction message.
  final String requestHashBase64Url;

  /// Advisory indicator that a `BiometricPrompt.CryptoObject` unlocked the
  /// signing key; backend must still verify separate customer approval policy.
  final bool usedBiometricCryptoObject;

  /// UTC timestamp when the proof was created.
  final DateTime issuedAtUtc;

  @override
  String toString() =>
      'TransactionProof('
      'protocolVersion: $protocolVersion, '
      'operationId: $operationId, '
      'idempotencyKey: $idempotencyKey, '
      'keyReference: $keyReference, '
      'signatureBase64: <redacted>, '
      'playIntegrityToken: <redacted>, '
      'usedBiometricCryptoObject: $usedBiometricCryptoObject)';
}

/// Typed input for [BankingSecurity.createDeviceResetProof].
@immutable
final class DeviceResetRequest {
  /// Creates a [DeviceResetRequest] for replacing an enrolled device while the
  /// currently active key [keyReference] is still accessible.
  const DeviceResetRequest({
    required this.operationId,
    required this.accountBindingId,
    required this.keyReference,
    required this.challenge,
    required this.expiresAtUtc,
    required this.intendedAction,
    required this.reasonCode,
    this.biometricPrompt,
  });

  /// Unique single-use device-reset operation ID issued by the bank.
  final String operationId;

  /// Opaque account binding identifier matching the active enrolled key.
  final String accountBindingId;

  /// Existing enrolled key reference proving possession before replacement.
  final String keyReference;

  /// Fresh single-use server challenge string.
  final String challenge;

  /// Server-enforced UTC expiration timestamp for this reset challenge.
  final DateTime expiresAtUtc;

  /// Exact intended backend route/action (e.g. `POST /v1/devices/reset/complete`).
  final String intendedAction;

  /// Non-sensitive reason code (e.g. `USER_INITIATED_REPLACEMENT` or
  /// `KEY_ROTATION`).
  final String reasonCode;

  /// Optional biometric prompt configuration when the existing key is
  /// biometric-bound.
  final BiometricPromptConfig? biometricPrompt;

  @override
  String toString() =>
      'DeviceResetRequest(operationId: $operationId, '
      'keyReference: $keyReference, reasonCode: $reasonCode, '
      'challenge: <redacted>)';
}

/// Immutable device-reset evidence returned by
/// [BankingSecurity.createDeviceResetProof].
@immutable
final class DeviceResetProof {
  /// Creates a [DeviceResetProof].
  const DeviceResetProof({
    required this.protocolVersion,
    required this.operationId,
    required this.keyReference,
    required this.signatureBase64,
    required this.playIntegrityToken,
    required this.requestHashBase64Url,
    required this.issuedAtUtc,
  });

  /// Proof protocol version (`FBS_PROOF_V1`).
  final String protocolVersion;

  /// Server-issued device-reset operation ID.
  final String operationId;

  /// Active device key reference that authorized this reset proof.
  final String keyReference;

  /// Standard Base64 ASN.1 DER `SHA256withECDSA` signature.
  final String signatureBase64;

  /// Fresh Standard Play Integrity token bound to [requestHashBase64Url].
  final String playIntegrityToken;

  /// Unpadded Base64URL SHA-256 digest of the canonical reset message.
  final String requestHashBase64Url;

  /// UTC timestamp when the proof was created.
  final DateTime issuedAtUtc;

  @override
  String toString() =>
      'DeviceResetProof('
      'protocolVersion: $protocolVersion, '
      'operationId: $operationId, '
      'keyReference: $keyReference, '
      'signatureBase64: <redacted>, '
      'playIntegrityToken: <redacted>)';
}
