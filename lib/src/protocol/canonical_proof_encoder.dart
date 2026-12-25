import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../models/banking_security_config.dart';
import '../models/proof_models.dart';

/// Deterministic length-prefixed UTF-8 binary encoder for `FBS_PROOF_V1`.
///
/// Both the Android native signer (`CanonicalProofEncoder.kt`) and server-side
/// verifiers MUST construct the exact same byte sequence before computing:
/// - `requestHash = Base64URL_NoPad(SHA-256(canonicalBytes))`
/// - `signature = Base64_Std(ECDSA_P256_SHA256_DER(privateKey, canonicalBytes))`
///
/// Encoding rules:
/// 1. Fixed ASCII magic header: `FBS-PROOF-V1\n` (13 bytes).
/// 2. Fixed field count as big-endian `uint32`.
/// 3. Ordered sequence of named fields, each encoded as:
///    - `uint32_be(nameUtf8.length)` + `nameUtf8`
///    - `uint8(0x00)` if value is `null`, or `uint8(0x01)` followed by
///      `uint32_be(valueUtf8.length)` + `valueUtf8`
///
/// Using explicit length prefixes prevents delimiter injection and avoids
/// ambiguous JSON or map stringification.
abstract final class CanonicalProofEncoder {
  static final Uint8List _magicHeader = Uint8List.fromList(
    utf8.encode('FBS-PROOF-V1\n'),
  );

  /// Encodes canonical bytes for a device registration proof.
  static Uint8List encodeDeviceRegistration({
    required BankingSecurityEnvironment environment,
    required String operationId,
    required String accountBindingId,
    required String keyReference,
    required String challenge,
    required Uint8List attestationChallengeBytes,
    required int expiresAtEpochMs,
    required String intendedAction,
    required bool requireBiometricForKeyUse,
    String? replaceRetiredKeyReference,
  }) {
    return encodeFields(<(String, String?)>[
      ('protocol_version', ProofProtocol.version),
      ('operation_type', ProofOperationType.deviceRegistration.wireValue),
      ('environment', environment.name),
      ('operation_id', operationId),
      ('account_binding_id', accountBindingId),
      ('key_reference', keyReference),
      ('challenge', challenge),
      (
        'attestation_challenge_b64url',
        base64UrlEncode(attestationChallengeBytes).replaceAll('=', ''),
      ),
      ('expires_at_epoch_ms', expiresAtEpochMs.toString()),
      ('intended_action', intendedAction),
      (
        'require_biometric_for_key_use',
        requireBiometricForKeyUse ? 'true' : 'false',
      ),
      ('replace_retired_key_reference', replaceRetiredKeyReference),
    ]);
  }

  /// Encodes canonical bytes for a login proof.
  static Uint8List encodeLogin({
    required BankingSecurityEnvironment environment,
    required String operationId,
    required String accountBindingId,
    required String keyReference,
    required String challenge,
    required int expiresAtEpochMs,
    required String intendedAction,
    required String authContextId,
  }) {
    return encodeFields(<(String, String?)>[
      ('protocol_version', ProofProtocol.version),
      ('operation_type', ProofOperationType.login.wireValue),
      ('environment', environment.name),
      ('operation_id', operationId),
      ('account_binding_id', accountBindingId),
      ('key_reference', keyReference),
      ('challenge', challenge),
      ('expires_at_epoch_ms', expiresAtEpochMs.toString()),
      ('intended_action', intendedAction),
      ('auth_context_id', authContextId),
    ]);
  }

  /// Encodes canonical bytes for a session refresh proof.
  static Uint8List encodeSessionRefresh({
    required BankingSecurityEnvironment environment,
    required String operationId,
    required String accountBindingId,
    required String sessionId,
    required String keyReference,
    required String challenge,
    required int expiresAtEpochMs,
    required String intendedAction,
  }) {
    return encodeFields(<(String, String?)>[
      ('protocol_version', ProofProtocol.version),
      ('operation_type', ProofOperationType.sessionRefresh.wireValue),
      ('environment', environment.name),
      ('operation_id', operationId),
      ('account_binding_id', accountBindingId),
      ('session_id', sessionId),
      ('key_reference', keyReference),
      ('challenge', challenge),
      ('expires_at_epoch_ms', expiresAtEpochMs.toString()),
      ('intended_action', intendedAction),
    ]);
  }

  /// Encodes canonical bytes for a transaction proof.
  static Uint8List encodeTransaction({
    required BankingSecurityEnvironment environment,
    required String operationId,
    required String accountBindingId,
    required String keyReference,
    required String challenge,
    required int expiresAtEpochMs,
    required String intendedAction,
    required TransactionDetails transaction,
  }) {
    return encodeFields(<(String, String?)>[
      ('protocol_version', ProofProtocol.version),
      ('operation_type', ProofOperationType.transaction.wireValue),
      ('environment', environment.name),
      ('operation_id', operationId),
      ('account_binding_id', accountBindingId),
      ('key_reference', keyReference),
      ('challenge', challenge),
      ('expires_at_epoch_ms', expiresAtEpochMs.toString()),
      ('intended_action', intendedAction),
      ('source_account_ref', transaction.sourceAccountRef),
      ('destination_account_ref', transaction.destinationAccountRef),
      ('payee_display_name', transaction.payeeDisplayName),
      ('amount_minor_units', transaction.amountMinorUnits.toString()),
      ('currency_code', transaction.currencyCode),
      ('fee_minor_units', transaction.feeMinorUnits.toString()),
      ('payment_reference', transaction.paymentReference),
      ('idempotency_key', transaction.idempotencyKey),
    ]);
  }

  /// Encodes canonical bytes for a device reset proof.
  static Uint8List encodeDeviceReset({
    required BankingSecurityEnvironment environment,
    required String operationId,
    required String accountBindingId,
    required String keyReference,
    required String challenge,
    required int expiresAtEpochMs,
    required String intendedAction,
    required String reasonCode,
  }) {
    return encodeFields(<(String, String?)>[
      ('protocol_version', ProofProtocol.version),
      ('operation_type', ProofOperationType.deviceReset.wireValue),
      ('environment', environment.name),
      ('operation_id', operationId),
      ('account_binding_id', accountBindingId),
      ('key_reference', keyReference),
      ('challenge', challenge),
      ('expires_at_epoch_ms', expiresAtEpochMs.toString()),
      ('intended_action', intendedAction),
      ('reason_code', reasonCode),
    ]);
  }

  /// Encodes an explicit ordered list of `(name, nullableValue)` pairs using
  /// length-prefixed UTF-8 binary framing.
  static Uint8List encodeFields(List<(String, String?)> fields) {
    final builder = BytesBuilder(copy: false);
    builder.add(_magicHeader);
    _writeUint32Be(builder, fields.length);

    for (final (name, value) in fields) {
      final nameBytes = utf8.encode(name);
      _writeUint32Be(builder, nameBytes.length);
      builder.add(nameBytes);
      if (value == null) {
        builder.addByte(0x00);
      } else {
        builder.addByte(0x01);
        final valueBytes = utf8.encode(value);
        _writeUint32Be(builder, valueBytes.length);
        builder.add(valueBytes);
      }
    }
    return builder.toBytes();
  }

  /// Computes the unpadded Base64URL SHA-256 `requestHash` passed to the
  /// Google Play Integrity Standard API from [canonicalBytes].
  static String computeRequestHash(Uint8List canonicalBytes) {
    final digest = sha256.convert(canonicalBytes);
    return base64UrlEncode(digest.bytes).replaceAll('=', '');
  }

  static void _writeUint32Be(BytesBuilder builder, int value) {
    builder.addByte((value >> 24) & 0xFF);
    builder.addByte((value >> 16) & 0xFF);
    builder.addByte((value >> 8) & 0xFF);
    builder.addByte(value & 0xFF);
  }
}
