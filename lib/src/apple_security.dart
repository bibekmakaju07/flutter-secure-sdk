import 'dart:async';
import 'dart:convert';
import 'dart:typed_data' show BytesBuilder;
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:dio/dio.dart';
import 'package:flutter/services.dart';

import 'models/banking_security_config.dart';
import 'validation/config_validator.dart';
import 'protocol/canonical_proof_encoder.dart';
import 'models/proof_models.dart';

const _native = MethodChannel('banking/controls/v1');

/// iOS 14+ App Attest and biometric Secure Enclave operations.
final class AppleSecurity {
  /// Use a fresh, bank-issued generation reference for each rotation.
  AppleSecurity(BankingSecurityEnvironment environment, String account, String generation)
      : _environment = environment, _account = account, _generation = generation,
        _id = sha256.convert(utf8.encode(jsonEncode([environment.name, account, generation]))).toString() {
    if (account.trim().isEmpty || generation.trim().isEmpty) {
      throw ArgumentError('Missing account or generation');
    }
  }

  final String _id;
  final BankingSecurityEnvironment _environment;
  final String _account;
  final String _generation;

  /// Stage an enrollment before submission. Use a new generation for each
  /// attempt. After submission reconcile uncertain outcomes with the server.
  Future<Map<String, String>> prepareEnrollment({
    required String operationId,
    required String challenge,
    required DateTime expiry,
    required String intendedAction,
  }) async {
    void check() {
      if (!expiry.isAfter(DateTime.now())) throw StateError('Expired enrollment');
    }
    if (operationId.trim().isEmpty || challenge.trim().isEmpty ||
        !intendedAction.startsWith('POST /')) {
      throw ArgumentError('Incomplete enrollment challenge');
    }
    check();
    final publicKey = await createApprovalKey();
    try {
      if (publicKey.length != 65 || publicKey.first != 4) {
        throw StateError('Invalid approval public key');
      }
      final key = await createAttestKey();
      final point = base64Encode(publicKey);
      final payload = CanonicalProofEncoder.encodeFields([
        ('operation_type', 'apple_enrollment_v1'),
        ('environment', _environment.name),
        ('operation_id', operationId),
        ('account_binding_id', _account),
        ('key_reference', _generation),
        ('challenge', challenge),
        ('expires_at_epoch_ms', expiry.millisecondsSinceEpoch.toString()),
        ('intended_action', intendedAction),
        ('attest_key', key),
        ('approval_x963', point),
      ]);
      check();
      final signature = await _bytes('approve', _id, payload);
      check();
      final evidence = await attest(key, payload);
      check();
      if (signature.isEmpty || evidence.isEmpty) throw StateError('Missing evidence');
      return {
        'operationId': operationId, 'attestKeyId': key,
        'approvalPublicKey': point, 'signatureBase64': base64Encode(signature),
        'attestation': base64Encode(evidence),
      };
    } catch (_) {
      await deleteRevokedApprovalKey();
      rethrow;
    }
  }

  /// Submit only to an exact approved endpoint. [stage] durably records
  /// the App Attest identifier before any request can reach the bank.
  Future<String> enroll({
    required String operationId,
    required String challenge,
    required DateTime expiry,
    required Uri endpoint,
    required String bearerToken,
    required PinningPolicy policy,
    required Future<void> Function(String key) stage,
  }) async {
    if (endpoint.scheme != 'https' || endpoint.hasQuery || endpoint.hasFragment ||
        endpoint.userInfo.isNotEmpty || bearerToken.trim().isEmpty) {
      throw ArgumentError('Invalid enrollment endpoint or session');
    }
    final transport = ApplePinnedAdapter(policy);
    BankingSecurityValidator.validateRequestOrigin(
      uri: endpoint, policy: policy, headers: const {},
    );
    final proof = await prepareEnrollment(operationId: operationId,
        challenge: challenge, expiry: expiry, intendedAction: 'POST ${endpoint.path}');
    final id = proof['attestKeyId']!;
    await stage(id);
    if (!expiry.isAfter(DateTime.now())) throw StateError('Enrollment expired before submission');
    final client = Dio()..httpClientAdapter = transport;
    try {
      final response = await client.postUri<Map<String, dynamic>>(endpoint,
          data: proof, options: Options(followRedirects: false,
              headers: {'Authorization': 'Bearer $bearerToken'}));
      final data = response.data;
      if (response.statusCode != 200 || data == null || data['active'] != true ||
          data['operationId'] != operationId || data['keyReference'] != _generation ||
          data['attestKeyId'] != id) {
        throw StateError('Bank did not confirm enrollment');
      }
      return id;
    } on DioException {
      throw StateError('Enrollment unconfirmed. Reconcile with bank before retrying.');
    } finally {
      client.close(force: true);
    }
  }

  /// Sign the reviewed payment and request an assertion for identical bytes.
  Future<Map<String, String>> transaction(String attestKeyId, TransactionProofRequest request) async {
    if (request.accountBindingId != _account || request.keyReference != _generation) {
      throw ArgumentError('Wrong transaction binding');
    }
    BankingSecurityValidator.validateTransactionProofRequest(request, nowUtc: DateTime.now().toUtc());
    final bytes = CanonicalProofEncoder.encodeTransaction(
      environment: _environment, operationId: request.operationId,
      accountBindingId: _account, keyReference: _generation,
      challenge: request.challenge, expiresAtEpochMs: request.expiresAtUtc.millisecondsSinceEpoch,
      intendedAction: request.intendedAction, transaction: request.transaction,
    );
    final proof = await approve(attestKeyId, bytes, request.expiresAtUtc);
    return {
      'operationId': request.operationId, 'keyReference': _generation,
      'signatureBase64': base64Encode(proof.signature),
      'assertion': base64Encode(proof.assertion),
    };
  }

  /// Create only during enrollment. Persist the identifier for later assertions.
  Future<String> createAttestKey() async =>
      (await _native.invokeMethod<String>('attestKey'))!;

  /// Return the public X9.63 key for inclusion in the enrollment challenge.
  Future<Uint8List> createApprovalKey() => _bytes('createApproval', _id);

  /// Remove the old generation after bank-confirmed retirement.
  Future<void> deleteRevokedApprovalKey() =>
      _native.invokeMethod<void>('removeApproval', {'id': _id});

  /// Supply canonical enrollment bytes including the challenge and approval public key.
  Future<Uint8List> attest(String key, Uint8List enrollment) =>
      _bytes('attest', key, enrollment);

  /// Generate an assertion over fresh server-bound canonical bytes.
  Future<Uint8List> assertion(String key, Uint8List operation) =>
      _bytes('assert', key, operation);

  /// Return a DER signature and App Attest assertion over the same frozen bytes.
  Future<({Uint8List signature, Uint8List assertion})> approve(
    String key, Uint8List operation, DateTime expiry,
  ) async {
    final bytes = Uint8List.fromList(operation);
    void check() {
      if (!expiry.isAfter(DateTime.now())) throw StateError('Expired challenge');
    }
    check();
    final signature = await _bytes('approve', _id, bytes);
    check();
    final evidence = await assertion(key, bytes);
    check();
    return (signature: signature, assertion: evidence);
  }

  Future<Uint8List> _bytes(String method, String id, [Uint8List? bytes]) async =>
      (await _native.invokeMethod<Uint8List>(method, {'id': id, 'value': bytes}))!;
}

/// iOS-only URLSession adapter. Requires matching ATS leaf pins in Info.plist.
final class ApplePinnedAdapter implements HttpClientAdapter {
  /// Explicit hosts only. Every host requires active and backup pins.
  ApplePinnedAdapter(this._policy) {
    final names = <String>{};
    for (final host in _policy.hosts) {
      BankingSecurityValidator.validateHostPolicy(host, requireProductionRules: true);
      if (host.allowSubdomains || !names.add(host.host)) {
        throw ArgumentError('Use unique explicit hostnames');
      }
    }
    if (names.isEmpty || _policy.maxRequestBodyBytes <= 0 || _policy.maxResponseBodyBytes <= 0) {
      throw ArgumentError('Invalid network policy');
    }
  }
  final PinningPolicy _policy;
  final _active = <String>{};
  bool _closed = false;

  @override
  Future<ResponseBody> fetch(RequestOptions options, Stream<Uint8List>? requestStream,
      Future<void>? cancelFuture) async {
    final host = BankingSecurityValidator.validateRequestOrigin(
      uri: options.uri, policy: _policy, headers: options.headers,
    );
    final id = List.generate(4, (_) => Random.secure().nextInt(1 << 30)).join('-');
    var cancelled = false;
    unawaited(cancelFuture?.then((_) {
      cancelled = true;
      if (_active.contains(id)) unawaited(_cancel(id));
    }));
    void check() {
      if (_closed || cancelled) {
        throw DioException(requestOptions: options, type: DioExceptionType.cancel);
      }
    }
    check();
    final body = BytesBuilder();
    if (requestStream != null) {
      await for (final chunk in requestStream) {
        check();
        if (chunk.length > _policy.maxRequestBodyBytes - body.length) {
          throw DioException(requestOptions: options, message: 'Request too large');
        }
        body.add(chunk);
      }
    }
    check();
    _active.add(id);
    try {
      final result = await _native.invokeMapMethod<String, dynamic>('send', {
        'id': id, 'url': options.uri.toString(), 'method': options.method.toUpperCase(),
        'host': host.host, 'port': host.port, 'pins': host.sha256Pins,
        'timeout': options.receiveTimeout?.inMilliseconds ?? 30000,
        'max': _policy.maxResponseBodyBytes,
        'headers': options.headers.map((k, v) => MapEntry(k, v is List ? v.join(', ') : v.toString())),
        'body': requestStream == null ? null : body.takeBytes(),
      });
      check();
      if (result == null) throw StateError('Missing response');
      final headers = Map<String, String>.from(result['headers'] as Map);
      return ResponseBody.fromBytes(result['body'] as Uint8List, result['status'] as int,
          headers: headers.map((k, v) => MapEntry(k.toLowerCase(), [v])));
    } on PlatformException {
      check();
      throw DioException(requestOptions: options, message: 'Bank request unconfirmed');
    } finally {
      _active.remove(id);
    }
  }

  Future<void> _cancel(String id) async {
    try {
      await _native.invokeMethod<void>('cancel', {'id': id});
    } on PlatformException {
      // The request may already have completed. Never replay automatically.
    }
  }

  @override
  void close({bool force = false}) {
    _closed = true;
    for (final id in _active) {
      unawaited(_cancel(id));
    }
  }
}
