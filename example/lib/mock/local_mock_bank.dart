import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show kReleaseMode;
import 'package:flutter_banking_security/flutter_banking_security.dart';
import 'package:pointycastle/export.dart' as pc;

/// Outcome returned by [LocalMockBankVerifier] for any banking operation.
final class MockBankDecision {
  /// Creates a [MockBankDecision].
  const MockBankDecision({
    required this.accepted,
    required this.code,
    required this.summary,
    this.sessionId,
    this.paymentStatus,
    this.paymentReceiptId,
  });

  /// Whether the synthetic mock bank accepted the cryptographically verified
  /// proof.
  final bool accepted;

  /// Machine-readable decision code (for example `OK`, `CHALLENGE_REPLAYED`,
  /// `SIGNATURE_INVALID`, `MISSING_PROOF`).
  final String code;

  /// Safe diagnostic explanation (free of raw tokens or private keys).
  final String summary;

  /// Newly opened or renewed synthetic session ID when applicable.
  final String? sessionId;

  /// Payment execution status (`EXECUTED`, `ALREADY_EXECUTED_IDEMPOTENT`).
  final String? paymentStatus;

  /// Synthetic payment receipt identifier.
  final String? paymentReceiptId;
}

final class _IssuedOperation {
  _IssuedOperation({
    required this.operationId,
    required this.operationType,
    required this.accountBindingId,
    required this.challenge,
    required this.expiresAtUtc,
    required this.intendedAction,
    this.attestationChallengeBytes,
    this.expectedKeyReference,
    this.authContextId,
    this.sessionId,
    this.transaction,
    this.reasonCode,
    this.requireBiometricForKeyUse = false,
  });

  final String operationId;
  final ProofOperationType operationType;
  final String accountBindingId;
  final String challenge;
  final DateTime expiresAtUtc;
  final String intendedAction;
  final Uint8List? attestationChallengeBytes;
  final String? expectedKeyReference;
  final String? authContextId;
  final String? sessionId;
  final TransactionDetails? transaction;
  final String? reasonCode;
  final bool requireBiometricForKeyUse;
  bool consumed = false;
}

final class _RegisteredDeviceRecord {
  _RegisteredDeviceRecord({
    required this.accountBindingId,
    required this.keyReference,
    required this.publicKey,
    required this.biometricBound,
  });

  final String accountBindingId;
  final String keyReference;
  final pc.ECPublicKey publicKey;
  final bool biometricBound;
  bool revoked = false;
}

/// Strictly non-release local mock bank verifier demonstrating the documented
/// backend contract (`docs/BACKEND_CONTRACT.md`).
///
/// SECURITY BOUNDARY:
/// - MUST NEVER be enabled in any release build or production environment.
/// - Performs real deterministic `FBS_PROOF_V1` canonical hash recomputation,
///   real ASN.1 DER ECDSA P-256 signature verification, atomic single-use
///   challenge consumption, and payment idempotency.
/// - Does NOT verify real Google Play Integrity signatures or Google hardware
///   root key-attestation certificates (those require server-side Google APIs
///   and `android/keyattestation`).
final class LocalMockBankVerifier {
  /// Creates a [LocalMockBankVerifier]. Throws [StateError] immediately if
  /// constructed in Flutter release mode or with a production environment.
  LocalMockBankVerifier({required this.environment, DateTime Function()? clock})
    : _clock = clock ?? (() => DateTime.now().toUtc()) {
    if (kReleaseMode || environment == BankingSecurityEnvironment.production) {
      throw StateError(
        'LocalMockBankVerifier is test/staging-only and MUST NEVER be enabled '
        'in release or production builds.',
      );
    }
  }

  /// Active non-production environment (`staging`).
  final BankingSecurityEnvironment environment;

  final DateTime Function() _clock;
  final Random _random = Random.secure();
  final Map<String, _IssuedOperation> _operations =
      <String, _IssuedOperation>{};
  final Map<String, _RegisteredDeviceRecord> _devices =
      <String, _RegisteredDeviceRecord>{};
  final Map<String, String> _activeSessionsToKeyRef = <String, String>{};
  final Map<String, MockBankDecision> _paymentsByIdempotencyKey =
      <String, MockBankDecision>{};
  int _executedPaymentCount = 0;

  /// Number of distinct payment executions committed (for idempotency checks).
  int get executedPaymentCount => _executedPaymentCount;

  /// Issues a short-lived single-use device registration challenge.
  DeviceRegistrationRequest startDeviceRegistration({
    required String accountBindingId,
    bool requireBiometricForKeyUse = false,
    String? replaceRetiredKeyReference,
    BiometricPromptConfig? biometricPrompt,
    Duration ttl = const Duration(minutes: 2),
  }) {
    final opId = _randomId('op_reg');
    final challenge = _randomId('chl');
    final attNonce = _randomBytes(32);
    final expires = _clock().add(ttl);
    const action = 'POST /v1/devices/register/complete';

    _operations[opId] = _IssuedOperation(
      operationId: opId,
      operationType: ProofOperationType.deviceRegistration,
      accountBindingId: accountBindingId,
      challenge: challenge,
      expiresAtUtc: expires,
      intendedAction: action,
      attestationChallengeBytes: attNonce,
      requireBiometricForKeyUse: requireBiometricForKeyUse,
    );

    return DeviceRegistrationRequest(
      operationId: opId,
      accountBindingId: accountBindingId,
      challenge: challenge,
      attestationChallengeBytes: attNonce,
      expiresAtUtc: expires,
      intendedAction: action,
      requireBiometricForKeyUse: requireBiometricForKeyUse,
      replaceRetiredKeyReference: replaceRetiredKeyReference,
      biometricPrompt: biometricPrompt,
    );
  }

  /// Verifies a registration proof and binds the device's public key.
  ///
  /// Supplying [attestedPublicKey] simulates extracting the verified leaf
  /// public key from the server-validated X.509 attestation chain.
  MockBankDecision completeDeviceRegistration({
    required DeviceRegistrationProof? proof,
    required pc.ECPublicKey? attestedPublicKey,
    required bool mockPlayVerdictDeviceIntegrity,
    required String expectedMockPlayRequestHash,
    String? replaceRetiredKeyReference,
    DeviceRiskReport? advisoryRiskReport,
  }) {
    if (proof == null || attestedPublicKey == null) {
      return const MockBankDecision(
        accepted: false,
        code: 'MISSING_PROOF',
        summary:
            'Denied: missing mandatory registration proof. A clean local risk '
            'report never authorizes enrollment.',
      );
    }

    final op = _consumeOperation(
      operationId: proof.operationId,
      expectedType: ProofOperationType.deviceRegistration,
    );
    if (op == null) {
      return const MockBankDecision(
        accepted: false,
        code: 'INVALID_OR_REPLAYED_CHALLENGE',
        summary:
            'Denied: challenge missing, expired, wrong type, or already consumed.',
      );
    }

    if (!mockPlayVerdictDeviceIntegrity) {
      return const MockBankDecision(
        accepted: false,
        code: 'PLAY_INTEGRITY_REJECTED',
        summary:
            'Denied: Play Integrity did not meet MEETS_DEVICE_INTEGRITY '
            '(basic or virtual integrity alone is insufficient).',
      );
    }

    final canonical = CanonicalProofEncoder.encodeDeviceRegistration(
      environment: environment,
      operationId: op.operationId,
      accountBindingId: op.accountBindingId,
      keyReference: proof.keyReference,
      challenge: op.challenge,
      attestationChallengeBytes: op.attestationChallengeBytes!,
      expiresAtEpochMs: op.expiresAtUtc.millisecondsSinceEpoch,
      intendedAction: op.intendedAction,
      requireBiometricForKeyUse: op.requireBiometricForKeyUse,
      replaceRetiredKeyReference: replaceRetiredKeyReference,
    );

    final expectedHash = CanonicalProofEncoder.computeRequestHash(canonical);
    if (expectedHash != expectedMockPlayRequestHash ||
        expectedHash != proof.requestHashBase64Url) {
      return const MockBankDecision(
        accepted: false,
        code: 'REQUEST_HASH_MISMATCH',
        summary:
            'Denied: recomputed canonical hash did not match Play Integrity requestHash.',
      );
    }

    if (!verifyEcdsaP256DerSignature(
      publicKey: attestedPublicKey,
      message: canonical,
      signatureBase64: proof.signatureBase64,
    )) {
      return const MockBankDecision(
        accepted: false,
        code: 'SIGNATURE_INVALID',
        summary:
            'Denied: ECDSA P-256 possession signature verification failed.',
      );
    }

    _devices[proof.keyReference] = _RegisteredDeviceRecord(
      accountBindingId: op.accountBindingId,
      keyReference: proof.keyReference,
      publicKey: attestedPublicKey,
      biometricBound: op.requireBiometricForKeyUse,
    );

    return MockBankDecision(
      accepted: true,
      code: 'OK',
      summary:
          'MOCK VERIFIER ONLY: Device key ${proof.keyReference} bound for '
          '${op.accountBindingId}. Advisory risk report was logged only.',
    );
  }

  /// Issues a short-lived single-use login challenge.
  LoginProofRequest startLogin({
    required String accountBindingId,
    required String keyReference,
    BiometricPromptConfig? biometricPrompt,
    Duration ttl = const Duration(minutes: 2),
  }) {
    final opId = _randomId('op_login');
    final challenge = _randomId('chl');
    final authCtx = _randomId('authctx');
    final expires = _clock().add(ttl);
    const action = 'POST /v1/auth/login/complete';

    _operations[opId] = _IssuedOperation(
      operationId: opId,
      operationType: ProofOperationType.login,
      accountBindingId: accountBindingId,
      challenge: challenge,
      expiresAtUtc: expires,
      intendedAction: action,
      expectedKeyReference: keyReference,
      authContextId: authCtx,
    );

    return LoginProofRequest(
      operationId: opId,
      accountBindingId: accountBindingId,
      keyReference: keyReference,
      challenge: challenge,
      expiresAtUtc: expires,
      intendedAction: action,
      authContextId: authCtx,
      biometricPrompt: biometricPrompt,
    );
  }

  /// Verifies a login proof and issues a synthetic session ID.
  MockBankDecision completeLogin({
    required LoginProof? proof,
    required bool mockPlayVerdictDeviceIntegrity,
    required String expectedMockPlayRequestHash,
  }) {
    if (proof == null) {
      return const MockBankDecision(
        accepted: false,
        code: 'MISSING_PROOF',
        summary: 'Denied: login requires a server-verified proof.',
      );
    }

    final op = _consumeOperation(
      operationId: proof.operationId,
      expectedType: ProofOperationType.login,
    );
    if (op == null) {
      return const MockBankDecision(
        accepted: false,
        code: 'INVALID_OR_REPLAYED_CHALLENGE',
        summary:
            'Denied: login challenge missing, expired, wrong type, or already consumed.',
      );
    }

    if (!mockPlayVerdictDeviceIntegrity) {
      return const MockBankDecision(
        accepted: false,
        code: 'PLAY_INTEGRITY_REJECTED',
        summary: 'Denied: Play Integrity failed MEETS_DEVICE_INTEGRITY.',
      );
    }

    final device = _devices[op.expectedKeyReference];
    if (device == null ||
        device.revoked ||
        device.keyReference != proof.keyReference ||
        device.accountBindingId != op.accountBindingId) {
      return const MockBankDecision(
        accepted: false,
        code: 'UNKNOWN_OR_REVOKED_KEY',
        summary: 'Denied: key reference is not active for this account.',
      );
    }

    final canonical = CanonicalProofEncoder.encodeLogin(
      environment: environment,
      operationId: op.operationId,
      accountBindingId: op.accountBindingId,
      keyReference: op.expectedKeyReference!,
      challenge: op.challenge,
      expiresAtEpochMs: op.expiresAtUtc.millisecondsSinceEpoch,
      intendedAction: op.intendedAction,
      authContextId: op.authContextId!,
    );

    final expectedHash = CanonicalProofEncoder.computeRequestHash(canonical);
    if (expectedHash != expectedMockPlayRequestHash ||
        expectedHash != proof.requestHashBase64Url) {
      return const MockBankDecision(
        accepted: false,
        code: 'REQUEST_HASH_MISMATCH',
        summary: 'Denied: login requestHash mismatch.',
      );
    }

    if (!verifyEcdsaP256DerSignature(
      publicKey: device.publicKey,
      message: canonical,
      signatureBase64: proof.signatureBase64,
    )) {
      return const MockBankDecision(
        accepted: false,
        code: 'SIGNATURE_INVALID',
        summary: 'Denied: login ECDSA P-256 signature invalid.',
      );
    }

    final sessionId = _randomId('sess');
    _activeSessionsToKeyRef[sessionId] = device.keyReference;
    return MockBankDecision(
      accepted: true,
      code: 'OK',
      sessionId: sessionId,
      summary: 'MOCK VERIFIER ONLY: Authenticated session $sessionId opened.',
    );
  }

  /// Issues a short-lived single-use session refresh challenge.
  SessionRefreshRequest startSessionRefresh({
    required String accountBindingId,
    required String sessionId,
    required String keyReference,
    Duration ttl = const Duration(minutes: 1),
  }) {
    final opId = _randomId('op_ref');
    final challenge = _randomId('chl');
    final expires = _clock().add(ttl);
    const action = 'POST /v1/auth/refresh/complete';

    _operations[opId] = _IssuedOperation(
      operationId: opId,
      operationType: ProofOperationType.sessionRefresh,
      accountBindingId: accountBindingId,
      challenge: challenge,
      expiresAtUtc: expires,
      intendedAction: action,
      expectedKeyReference: keyReference,
      sessionId: sessionId,
    );

    return SessionRefreshRequest(
      operationId: opId,
      accountBindingId: accountBindingId,
      sessionId: sessionId,
      keyReference: keyReference,
      challenge: challenge,
      expiresAtUtc: expires,
      intendedAction: action,
    );
  }

  /// Verifies a session refresh proof and rotates the session handle.
  MockBankDecision completeSessionRefresh({
    required SessionRefreshProof? proof,
    required bool mockPlayVerdictDeviceIntegrity,
    required String expectedMockPlayRequestHash,
  }) {
    if (proof == null) {
      return const MockBankDecision(
        accepted: false,
        code: 'MISSING_PROOF',
        summary: 'Denied: session refresh requires a server-verified proof.',
      );
    }

    final op = _consumeOperation(
      operationId: proof.operationId,
      expectedType: ProofOperationType.sessionRefresh,
    );
    if (op == null) {
      return const MockBankDecision(
        accepted: false,
        code: 'INVALID_OR_REPLAYED_CHALLENGE',
        summary:
            'Denied: refresh challenge missing, expired, wrong type, or already consumed.',
      );
    }

    if (!mockPlayVerdictDeviceIntegrity) {
      return const MockBankDecision(
        accepted: false,
        code: 'PLAY_INTEGRITY_REJECTED',
        summary: 'Denied: Play Integrity rejected session refresh.',
      );
    }

    final boundKeyRef = _activeSessionsToKeyRef[op.sessionId];
    final device = boundKeyRef == null ? null : _devices[boundKeyRef];
    if (boundKeyRef == null ||
        boundKeyRef != proof.keyReference ||
        op.sessionId != proof.sessionId ||
        device == null ||
        device.revoked) {
      return const MockBankDecision(
        accepted: false,
        code: 'SESSION_OR_KEY_MISMATCH',
        summary:
            'Denied: session is inactive or does not match registered key.',
      );
    }

    final canonical = CanonicalProofEncoder.encodeSessionRefresh(
      environment: environment,
      operationId: op.operationId,
      accountBindingId: op.accountBindingId,
      sessionId: op.sessionId!,
      keyReference: op.expectedKeyReference!,
      challenge: op.challenge,
      expiresAtEpochMs: op.expiresAtUtc.millisecondsSinceEpoch,
      intendedAction: op.intendedAction,
    );

    final expectedHash = CanonicalProofEncoder.computeRequestHash(canonical);
    if (expectedHash != expectedMockPlayRequestHash ||
        expectedHash != proof.requestHashBase64Url) {
      return const MockBankDecision(
        accepted: false,
        code: 'REQUEST_HASH_MISMATCH',
        summary: 'Denied: refresh requestHash mismatch.',
      );
    }

    if (!verifyEcdsaP256DerSignature(
      publicKey: device.publicKey,
      message: canonical,
      signatureBase64: proof.signatureBase64,
    )) {
      return const MockBankDecision(
        accepted: false,
        code: 'SIGNATURE_INVALID',
        summary: 'Denied: refresh ECDSA signature invalid.',
      );
    }

    return MockBankDecision(
      accepted: true,
      code: 'OK',
      sessionId: op.sessionId,
      summary:
          'MOCK VERIFIER ONLY: Renewed tokens for session ${op.sessionId}.',
    );
  }

  /// Issues a short-lived transaction challenge bound to immutable payment
  /// parameters reviewed by the customer.
  TransactionProofRequest startTransaction({
    required String accountBindingId,
    required String keyReference,
    required TransactionDetails transaction,
    BiometricPromptConfig? biometricPrompt,
    Duration ttl = const Duration(minutes: 2),
  }) {
    final opId = _randomId('op_tx');
    final challenge = _randomId('chl');
    final expires = _clock().add(ttl);
    const action = 'POST /v1/payments/execute';

    _operations[opId] = _IssuedOperation(
      operationId: opId,
      operationType: ProofOperationType.transaction,
      accountBindingId: accountBindingId,
      challenge: challenge,
      expiresAtUtc: expires,
      intendedAction: action,
      expectedKeyReference: keyReference,
      transaction: transaction,
    );

    return TransactionProofRequest(
      operationId: opId,
      accountBindingId: accountBindingId,
      keyReference: keyReference,
      challenge: challenge,
      expiresAtUtc: expires,
      intendedAction: action,
      transaction: transaction,
      biometricPrompt: biometricPrompt,
    );
  }

  /// Verifies a transaction proof against trusted server-stored transaction
  /// terms and enforces payment idempotency.
  MockBankDecision completeTransaction({
    required TransactionProof? proof,
    required bool mockPlayVerdictDeviceIntegrity,
    required String expectedMockPlayRequestHash,
    required bool separateCustomerApprovalVerified,
  }) {
    if (proof == null) {
      return const MockBankDecision(
        accepted: false,
        code: 'MISSING_PROOF',
        summary:
            'Denied: high-risk payment requires a verified transaction proof.',
      );
    }

    // Idempotent duplicate check: return prior committed receipt without
    // executing a second transfer.
    final prior = _paymentsByIdempotencyKey[proof.idempotencyKey];
    if (prior != null) {
      return MockBankDecision(
        accepted: true,
        code: 'OK_IDEMPOTENT_REPLAY',
        paymentStatus: 'ALREADY_EXECUTED_IDEMPOTENT',
        paymentReceiptId: prior.paymentReceiptId,
        summary:
            'Idempotency key ${proof.idempotencyKey} already settled '
            '(${prior.paymentReceiptId}); no duplicate transfer executed.',
      );
    }

    final op = _consumeOperation(
      operationId: proof.operationId,
      expectedType: ProofOperationType.transaction,
    );
    if (op == null) {
      return const MockBankDecision(
        accepted: false,
        code: 'INVALID_OR_REPLAYED_CHALLENGE',
        summary:
            'Denied: transaction challenge missing, expired, wrong type, or already consumed.',
      );
    }

    if (!separateCustomerApprovalVerified) {
      return const MockBankDecision(
        accepted: false,
        code: 'CUSTOMER_APPROVAL_REQUIRED',
        summary: 'Denied: separate customer approval policy not satisfied.',
      );
    }

    if (!mockPlayVerdictDeviceIntegrity) {
      return const MockBankDecision(
        accepted: false,
        code: 'PLAY_INTEGRITY_REJECTED',
        summary: 'Denied: Play Integrity failed MEETS_DEVICE_INTEGRITY.',
      );
    }

    final device = _devices[op.expectedKeyReference];
    if (device == null ||
        device.revoked ||
        device.keyReference != proof.keyReference) {
      return const MockBankDecision(
        accepted: false,
        code: 'UNKNOWN_OR_REVOKED_KEY',
        summary: 'Denied: enrolled device key not active.',
      );
    }

    // Server recomputes canonical bytes strictly from its own trusted stored
    // transaction record — never trusting modified client fields!
    final canonical = CanonicalProofEncoder.encodeTransaction(
      environment: environment,
      operationId: op.operationId,
      accountBindingId: op.accountBindingId,
      keyReference: op.expectedKeyReference!,
      challenge: op.challenge,
      expiresAtEpochMs: op.expiresAtUtc.millisecondsSinceEpoch,
      intendedAction: op.intendedAction,
      transaction: op.transaction!,
    );

    final expectedHash = CanonicalProofEncoder.computeRequestHash(canonical);
    if (expectedHash != expectedMockPlayRequestHash ||
        expectedHash != proof.requestHashBase64Url) {
      return const MockBankDecision(
        accepted: false,
        code: 'TRANSACTION_TERMS_MISMATCH',
        summary:
            'Denied: signed canonical transaction hash does not match trusted '
            'server-side payee, amount, fee, currency, or challenge.',
      );
    }

    if (!verifyEcdsaP256DerSignature(
      publicKey: device.publicKey,
      message: canonical,
      signatureBase64: proof.signatureBase64,
    )) {
      return const MockBankDecision(
        accepted: false,
        code: 'SIGNATURE_INVALID',
        summary:
            'Denied: transaction ECDSA P-256 signature verification failed.',
      );
    }

    _executedPaymentCount += 1;
    final receipt = _randomId('rcpt');
    final decision = MockBankDecision(
      accepted: true,
      code: 'OK',
      paymentStatus: 'EXECUTED',
      paymentReceiptId: receipt,
      summary: 'MOCK VERIFIER ONLY: Payment executed once (receipt $receipt).',
    );
    _paymentsByIdempotencyKey[op.transaction!.idempotencyKey] = decision;
    return decision;
  }

  /// Queries settled payment status by [idempotencyKey] (used after ambiguous
  /// submission timeouts before any retry).
  MockBankDecision? queryPaymentStatus(String idempotencyKey) =>
      _paymentsByIdempotencyKey[idempotencyKey];

  /// Issues a short-lived device reset challenge.
  DeviceResetRequest startDeviceReset({
    required String accountBindingId,
    required String keyReference,
    required String reasonCode,
    BiometricPromptConfig? biometricPrompt,
    Duration ttl = const Duration(minutes: 2),
  }) {
    final opId = _randomId('op_reset');
    final challenge = _randomId('chl');
    final expires = _clock().add(ttl);
    const action = 'POST /v1/devices/reset/complete';

    _operations[opId] = _IssuedOperation(
      operationId: opId,
      operationType: ProofOperationType.deviceReset,
      accountBindingId: accountBindingId,
      challenge: challenge,
      expiresAtUtc: expires,
      intendedAction: action,
      expectedKeyReference: keyReference,
      reasonCode: reasonCode,
    );

    return DeviceResetRequest(
      operationId: opId,
      accountBindingId: accountBindingId,
      keyReference: keyReference,
      challenge: challenge,
      expiresAtUtc: expires,
      intendedAction: action,
      reasonCode: reasonCode,
      biometricPrompt: biometricPrompt,
    );
  }

  /// Verifies a device reset proof and revokes the old key on the mock bank.
  MockBankDecision completeDeviceReset({
    required DeviceResetProof? proof,
    required bool mockPlayVerdictDeviceIntegrity,
    required String expectedMockPlayRequestHash,
  }) {
    if (proof == null) {
      return const MockBankDecision(
        accepted: false,
        code: 'MISSING_PROOF',
        summary:
            'Denied: device reset requires proof from active key or independent bank recovery.',
      );
    }

    final op = _consumeOperation(
      operationId: proof.operationId,
      expectedType: ProofOperationType.deviceReset,
    );
    if (op == null) {
      return const MockBankDecision(
        accepted: false,
        code: 'INVALID_OR_REPLAYED_CHALLENGE',
        summary:
            'Denied: reset challenge missing, expired, wrong type, or already consumed.',
      );
    }

    if (!mockPlayVerdictDeviceIntegrity) {
      return const MockBankDecision(
        accepted: false,
        code: 'PLAY_INTEGRITY_REJECTED',
        summary: 'Denied: Play Integrity failed MEETS_DEVICE_INTEGRITY.',
      );
    }

    final device = _devices[op.expectedKeyReference];
    if (device == null ||
        device.revoked ||
        device.keyReference != proof.keyReference) {
      return const MockBankDecision(
        accepted: false,
        code: 'UNKNOWN_OR_REVOKED_KEY',
        summary: 'Denied: existing key is unknown or already revoked.',
      );
    }

    final canonical = CanonicalProofEncoder.encodeDeviceReset(
      environment: environment,
      operationId: op.operationId,
      accountBindingId: op.accountBindingId,
      keyReference: op.expectedKeyReference!,
      challenge: op.challenge,
      expiresAtEpochMs: op.expiresAtUtc.millisecondsSinceEpoch,
      intendedAction: op.intendedAction,
      reasonCode: op.reasonCode!,
    );

    final expectedHash = CanonicalProofEncoder.computeRequestHash(canonical);
    if (expectedHash != expectedMockPlayRequestHash ||
        expectedHash != proof.requestHashBase64Url) {
      return const MockBankDecision(
        accepted: false,
        code: 'REQUEST_HASH_MISMATCH',
        summary: 'Denied: reset requestHash mismatch.',
      );
    }

    if (!verifyEcdsaP256DerSignature(
      publicKey: device.publicKey,
      message: canonical,
      signatureBase64: proof.signatureBase64,
    )) {
      return const MockBankDecision(
        accepted: false,
        code: 'SIGNATURE_INVALID',
        summary: 'Denied: device reset ECDSA P-256 signature invalid.',
      );
    }

    device.revoked = true;
    _activeSessionsToKeyRef.removeWhere((_, ref) => ref == device.keyReference);
    return MockBankDecision(
      accepted: true,
      code: 'OK',
      summary:
          'MOCK VERIFIER ONLY: Key ${device.keyReference} revoked; bank now '
          'authorizes a fresh registration attempt.',
    );
  }

  _IssuedOperation? _consumeOperation({
    required String operationId,
    required ProofOperationType expectedType,
  }) {
    final op = _operations[operationId];
    if (op == null || op.consumed || op.operationType != expectedType) {
      return null;
    }
    if (!op.expiresAtUtc.isAfter(_clock())) {
      op.consumed = true;
      return null;
    }
    op.consumed = true;
    return op;
  }

  String _randomId(String prefix) {
    final bytes = _randomBytes(8);
    final hex = bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    return '${prefix}_$hex';
  }

  Uint8List _randomBytes(int length) => Uint8List.fromList(
    List<int>.generate(length, (_) => _random.nextInt(256)),
  );

  /// Verifies a standard Base64 ASN.1 DER `SHA256withECDSA` signature over
  /// [message] using P-256 [publicKey].
  static bool verifyEcdsaP256DerSignature({
    required pc.ECPublicKey publicKey,
    required Uint8List message,
    required String signatureBase64,
  }) {
    try {
      final der = base64Decode(signatureBase64);
      final parsed = _parseAsn1DerSignature(der);
      if (parsed == null) return false;
      final (r, s) = parsed;
      final signer = pc.ECDSASigner(pc.SHA256Digest())
        ..init(false, pc.PublicKeyParameter<pc.ECPublicKey>(publicKey));
      return signer.verifySignature(message, pc.ECSignature(r, s));
    } catch (_) {
      return false;
    }
  }

  static (BigInt, BigInt)? _parseAsn1DerSignature(Uint8List der) {
    if (der.length < 8 || der[0] != 0x30) return null;
    var offset = 1;
    final seqLen = der[offset++];
    if (seqLen & 0x80 != 0) {
      // Short DER lengths only for 64-byte P-256 ECDSA signatures.
      return null;
    }
    if (offset + seqLen != der.length) return null;
    if (der[offset++] != 0x02) return null;
    final rLen = der[offset++];
    if (offset + rLen > der.length) return null;
    final r = _bytesToBigInt(der.sublist(offset, offset + rLen));
    offset += rLen;
    if (offset >= der.length || der[offset++] != 0x02) return null;
    final sLen = der[offset++];
    if (offset + sLen != der.length) return null;
    final s = _bytesToBigInt(der.sublist(offset, offset + sLen));
    return (r, s);
  }

  static BigInt _bytesToBigInt(Uint8List bytes) {
    var result = BigInt.zero;
    for (final byte in bytes) {
      result = (result << 8) | BigInt.from(byte);
    }
    return result;
  }
}
