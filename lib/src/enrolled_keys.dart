import 'package:dio/dio.dart';

import 'banking_security.dart';
import 'models/proof_models.dart';

/// Android identity and approval keys activated together by the bank.
final class EnrolledKeys {
  EnrolledKeys._(this._sdk, this.account, this.identity, this.approval);

  final BankingSecurity _sdk;

  /// Opaque account binding.
  final String account;

  /// Silent device key for session renewal.
  final String identity;

  /// Per-use biometric key for payments.
  final String approval;

  /// Generates two independent proofs. Persist pending references via [stage]
  /// before submission. On ambiguous failures query bank status before retry.
  static Future<EnrolledKeys> enroll({
    required BankingSecurity sdk,
    required DeviceRegistrationRequest device,
    required DeviceRegistrationRequest biometric,
    required Uri endpoint,
    required String bearerToken,
    required Future<void> Function(String operation, String reference) stage,
  }) async {
    if (device.requireBiometricForKeyUse ||
        !biometric.requireBiometricForKeyUse ||
        biometric.biometricPrompt == null ||
        device.accountBindingId != biometric.accountBindingId ||
        device.operationId == biometric.operationId ||
        device.challenge == biometric.challenge ||
        device.attestationChallengeBytes.join(',') ==
            biometric.attestationChallengeBytes.join(',') ||
        bearerToken.trim().isEmpty ||
        endpoint.scheme != 'https' || endpoint.hasQuery || endpoint.hasFragment ||
        endpoint.userInfo.isNotEmpty ||
        device.intendedAction != 'POST ${endpoint.path}' ||
        biometric.intendedAction != device.intendedAction) {
      throw ArgumentError('Invalid paired registration challenges');
    }
    final a = await sdk.createDeviceRegistrationProof(device);
    await stage(a.operationId, a.keyReference);
    final b = await sdk.createDeviceRegistrationProof(biometric);
    await stage(b.operationId, b.keyReference);
    if (a.biometricBoundKey || !b.biometricBoundKey ||
        a.keyReference == b.keyReference ||
        a.operationId != device.operationId ||
        b.operationId != biometric.operationId) {
      throw StateError('Inconsistent registration proofs');
    }
    Map<String, Object> wire(DeviceRegistrationProof p) => {
      'protocolVersion': p.protocolVersion,
      'operationId': p.operationId,
      'keyReference': p.keyReference,
      'certificateChainBase64': p.certificateChainBase64,
      'signatureBase64': p.signatureBase64,
      'playIntegrityToken': p.playIntegrityToken,
      'requestHashBase64Url': p.requestHashBase64Url,
    };
    final client = Dio()..httpClientAdapter = sdk.createPinnedDioAdapter();
    try {
      final response = await client.postUri<Map<String, dynamic>>(
        endpoint,
        data: {'identity': wire(a), 'approval': wire(b)},
        options: Options(
          followRedirects: false,
          headers: {'Authorization': 'Bearer $bearerToken'},
        ),
      );
      final data = response.data;
      if (response.statusCode != 200 || data == null ||
          data['active'] != true || data['accountBindingId'] != device.accountBindingId ||
          data['identityOperation'] != a.operationId ||
          data['approvalOperation'] != b.operationId ||
          data['identity'] != a.keyReference || data['approval'] != b.keyReference) {
        throw StateError('Bank did not confirm both keys');
      }
      return EnrolledKeys._(sdk, device.accountBindingId, a.keyReference, b.keyReference);
    } on DioException {
      throw StateError('Enrollment unconfirmed. Reconcile with bank.');
    } finally {
      client.close(force: true);
    }
  }

  /// Restore references from an authenticated bank status response after
  /// a restart or ambiguous submission. Server verification is mandatory.
  static EnrolledKeys restore(BankingSecurity sdk, String account,
      String identity, String approval) {
    final valid = RegExp(r'^key_v1_[0-9a-f]{32} key for background session proofs.
  Future<SessionRefreshProof> refresh(SessionRefreshRequest request) {
    if (request.accountBindingId != account || request.keyReference != identity) {
      throw ArgumentError('Wrong session binding');
    }
    return _sdk.createSessionRefreshProof(request);
  }

  /// Only use the biometric key for a foreground payment.
  Future<TransactionProof> approve(TransactionProofRequest request) async {
    if (request.accountBindingId != account || request.keyReference != approval ||
        request.biometricPrompt == null) {
      throw ArgumentError('Wrong approval binding');
    }
    final proof = await _sdk.createTransactionProof(request);
    if (!proof.usedBiometricCryptoObject || proof.keyReference != approval ||
        proof.operationId != request.operationId ||
        !request.expiresAtUtc.isAfter(DateTime.now())) {
      throw StateError('Invalid or expired approval');
    }
    return proof;
  }
}
);
    if (account.trim().isEmpty || !valid.hasMatch(identity) ||
        !valid.hasMatch(approval) || identity == approval) {
      throw ArgumentError('Invalid bank key binding');
    }
    return EnrolledKeys._(sdk, account, identity, approval);
  }

  /// Only use the identity key for background session proofs.
  Future<SessionRefreshProof> refresh(SessionRefreshRequest request) {
    if (request.accountBindingId != account || request.keyReference != identity) {
      throw ArgumentError('Wrong session binding');
    }
    return _sdk.createSessionRefreshProof(request);
  }

  /// Only use the biometric key for a foreground payment.
  Future<TransactionProof> approve(TransactionProofRequest request) async {
    if (request.accountBindingId != account || request.keyReference != approval ||
        request.biometricPrompt == null) {
      throw ArgumentError('Wrong approval binding');
    }
    final proof = await _sdk.createTransactionProof(request);
    if (!proof.usedBiometricCryptoObject || proof.keyReference != approval ||
        proof.operationId != request.operationId ||
        !request.expiresAtUtc.isAfter(DateTime.now())) {
      throw StateError('Invalid or expired approval');
    }
    return proof;
  }
}
