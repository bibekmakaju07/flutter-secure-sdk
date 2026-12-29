import 'dart:convert';

import 'package:flutter/foundation.dart' show kReleaseMode;

import '../errors/banking_security_exception.dart';
import '../models/banking_security_config.dart';
import '../models/proof_models.dart';

/// Fail-closed validation for plugin configuration, host allowlists, SPKI pins,
/// outbound URLs, and proof requests.
abstract final class BankingSecurityValidator {
  static final RegExp _hostnamePattern = RegExp(
    r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$',
  );

  static final RegExp _ipv4Pattern = RegExp(r'^(?:\d{1,3}\.){3}\d{1,3}$');

  static final RegExp _pinPattern = RegExp(r'^sha256/[A-Za-z0-9+/]{43}=$');
  static final RegExp _currencyPattern = RegExp(r'^[A-Z]{3}$');

  static const Set<int> _placeholderCloudProjectNumbers = <int>{
    0,
    1,
    123456,
    123456789,
    123456789012,
    111111111111,
    999999999999,
  };

  static const Set<String> _placeholderPinBodies = <String>{
    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
    'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
    '0000000000000000000000000000000000000000000=',
    '1111111111111111111111111111111111111111111=',
  };

  /// Validates the complete [BankingSecurityConfig], failing closed on any
  /// incomplete, malformed, or unsafe release configuration.
  static void validateConfig(
    BankingSecurityConfig config, {
    bool isReleaseBuild = kReleaseMode,
  }) {
    final isProd =
        config.environment == BankingSecurityEnvironment.production ||
        isReleaseBuild;

    if (config.playIntegrity.cloudProjectNumber <= 0) {
      _invalidConfig(
        'Play Integrity cloudProjectNumber must be a positive Google Cloud '
        'project number.',
      );
    }
    if (isProd &&
        _placeholderCloudProjectNumbers.contains(
          config.playIntegrity.cloudProjectNumber,
        )) {
      _invalidConfig(
        'Production or release builds cannot use a placeholder Play Integrity '
        'cloudProjectNumber.',
      );
    }
    if (config.playIntegrity.maxTransientRetries < 0 ||
        config.playIntegrity.maxTransientRetries > 3) {
      _invalidConfig('maxTransientRetries must be between 0 and 3.');
    }
    if (config.playIntegrity.initialRetryDelay.isNegative ||
        config.playIntegrity.maxRetryDelay <
            config.playIntegrity.initialRetryDelay) {
      _invalidConfig(
        'Play Integrity retry delays must be non-negative with '
        'maxRetryDelay >= initialRetryDelay.',
      );
    }

    if (isProd && config.debugTestTrustAnchorsPem.isNotEmpty) {
      _invalidConfig(
        'Test trust anchors are strictly prohibited in production or release '
        'builds.',
      );
    }
    for (final pem in config.debugTestTrustAnchorsPem) {
      if (!pem.contains('-----BEGIN CERTIFICATE-----') ||
          !pem.contains('-----END CERTIFICATE-----')) {
        _invalidConfig(
          'Each debugTestTrustAnchorsPem entry must contain a PEM-encoded '
          'X.509 certificate.',
        );
      }
    }

    if (config.pinning.maxRequestBodyBytes <= 0 ||
        config.pinning.maxResponseBodyBytes <= 0) {
      _invalidConfig('Bounded request and response body limits must be > 0.');
    }

    if (config.pinning.hosts.isEmpty) {
      _invalidConfig(
        'PinningPolicy.hosts must contain at least one approved banking host.',
      );
    }

    final seenOrigins = <String>{};
    for (final hostPolicy in config.pinning.hosts) {
      validateHostPolicy(hostPolicy, requireProductionRules: isProd);
      final originKey = hostPolicy.host;
      for (final parent in config.pinning.hosts) {
        if (parent.allowSubdomains &&
            originKey.endsWith('.${parent.host}') &&
            originKey.split('.').length == parent.host.split('.').length + 1) {
          _invalidConfig('Overlapping hostname pin policies.');
        }
      }
      if (!seenOrigins.add(originKey)) {
        _invalidConfig(
          'Only one pin policy is permitted per hostname $originKey.',
        );
      }
    }
  }

  /// Validates a single [PinnedHostPolicy].
  static void validateHostPolicy(
    PinnedHostPolicy policy, {
    required bool requireProductionRules,
  }) {
    final host = policy.host;
    if (host.isEmpty ||
        host != host.trim() ||
        host != host.toLowerCase() ||
        host.contains('://') ||
        host.contains('/') ||
        host.contains('@') ||
        host.contains(':') ||
        host.contains('*')) {
      _invalidConfig(
        'PinnedHostPolicy.host must be a canonical lowercase hostname without '
        'scheme, port, path, userinfo, or wildcards.',
      );
    }

    final isValidHostname = _hostnamePattern.hasMatch(host);
    final isValidIpv4 = _isValidIpv4(host);
    if (!isValidHostname && !isValidIpv4) {
      _invalidConfig('PinnedHostPolicy.host is not a valid hostname.');
    }

    if (policy.port < 1 || policy.port > 65535) {
      _invalidConfig('PinnedHostPolicy.port must be in range 1..65535.');
    }

    if (requireProductionRules) {
      if (host == 'localhost' ||
          isValidIpv4 ||
          host.endsWith('.local') ||
          host.endsWith('.example') ||
          host.endsWith('.test') ||
          host.endsWith('.invalid') ||
          !host.contains('.')) {
        _invalidConfig(
          'Production or release builds cannot pin loopback, IP literal, or '
          'reserved test domains ($host).',
        );
      }
    }

    if (policy.sha256Pins.isEmpty) {
      _invalidConfig(
        'PinnedHostPolicy for $host must define at least one SHA-256 SPKI pin.',
      );
    }

    final distinctPins = <String>{};
    for (final pin in policy.sha256Pins) {
      validateSpkiPin(pin, rejectPlaceholders: requireProductionRules);
      distinctPins.add(pin);
    }

    if (requireProductionRules && distinctPins.length < 2) {
      _invalidConfig(
        'Production or release host policy for $host requires at least two '
        'distinct bank-controlled SHA-256 SPKI pins (active plus backup).',
      );
    }
  }

  /// Validates a single `sha256/<StandardBase64>` SPKI pin string.
  static void validateSpkiPin(String pin, {required bool rejectPlaceholders}) {
    if (!_pinPattern.hasMatch(pin)) {
      _invalidConfig(
        'SPKI pin must match "sha256/<43-char-standard-base64>=" (32-byte '
        'SHA-256 digest of DER SubjectPublicKeyInfo).',
      );
    }
    final body = pin.substring('sha256/'.length);
    late final List<int> decoded;
    try {
      decoded = base64Decode(body);
    } on FormatException {
      _invalidConfig('SPKI pin body is not valid standard Base64.');
    }
    if (decoded.length != 32) {
      _invalidConfig('Decoded SPKI pin digest must be exactly 32 bytes.');
    }
    if (rejectPlaceholders) {
      final allSameByte = decoded.every((b) => b == decoded.first);
      if (allSameByte || _placeholderPinBodies.contains(body)) {
        _invalidConfig(
          'Placeholder SPKI pins are prohibited in production or release '
          'builds.',
        );
      }
    }
  }

  /// Validates an outbound request [uri] and optional explicit `Host` headers
  /// against [policy] before any socket connection is attempted.
  static PinnedHostPolicy validateRequestOrigin({
    required Uri uri,
    required PinningPolicy policy,
    required Map<String, dynamic> headers,
  }) {
    if (!uri.hasScheme || uri.scheme.toLowerCase() != 'https') {
      throw const BankingSecurityException(
        code: BankingSecurityErrorCode.unapprovedOrigin,
        message: 'Only HTTPS requests to approved banking origins are allowed.',
        recommendedAction: RecommendedNextAction.blockAction,
      );
    }
    if (uri.userInfo.isNotEmpty) {
      throw const BankingSecurityException(
        code: BankingSecurityErrorCode.unapprovedOrigin,
        message: 'URLs containing userinfo credentials are rejected.',
        recommendedAction: RecommendedNextAction.blockAction,
      );
    }
    if (uri.host.isEmpty) {
      throw const BankingSecurityException(
        code: BankingSecurityErrorCode.unapprovedOrigin,
        message: 'Request URL must include an explicit hostname.',
        recommendedAction: RecommendedNextAction.blockAction,
      );
    }

    final normalizedHost = uri.host.toLowerCase();
    final effectivePort = uri.hasPort ? uri.port : 443;

    // Reject conflicting Host headers before connecting.
    for (final entry in headers.entries) {
      if (entry.key.toLowerCase() == 'host') {
        final rawValues = entry.value is List
            ? entry.value as List
            : <dynamic>[entry.value];
        for (final raw in rawValues) {
          final value = raw.toString().trim().toLowerCase();
          final expectedHostOnly = normalizedHost;
          final expectedWithPort = '$normalizedHost:$effectivePort';
          final matches =
              (effectivePort == 443 && value == expectedHostOnly) ||
              value == expectedWithPort;
          if (!matches) {
            throw const BankingSecurityException(
              code: BankingSecurityErrorCode.unapprovedOrigin,
              message:
                  'Explicit Host header disagrees with request URI origin.',
              recommendedAction: RecommendedNextAction.blockAction,
            );
          }
        }
      }
    }

    for (final candidate in policy.hosts) {
      if (candidate.port != effectivePort) continue;
      if (candidate.host == normalizedHost) {
        return candidate;
      }
      if (candidate.allowSubdomains &&
          normalizedHost.endsWith('.${candidate.host}') &&
          normalizedHost.split('.').length == candidate.host.split('.').length + 1) {
        return candidate;
      }
    }

    throw BankingSecurityException(
      code: BankingSecurityErrorCode.unapprovedOrigin,
      message:
          'Origin https://$normalizedHost:$effectivePort is not in the '
          'configured banking host allowlist.',
      recommendedAction: RecommendedNextAction.blockAction,
    );
  }

  /// Validates common non-empty fields and challenge expiry for proof calls.
  static void validateCommonProofFields({
    required String operationId,
    required String accountBindingId,
    required String challenge,
    required DateTime expiresAtUtc,
    required String intendedAction,
    required DateTime nowUtc,
    String? keyReference,
  }) {
    _requireNonBlank(operationId, 'operationId');
    _requireNonBlank(accountBindingId, 'accountBindingId');
    _requireNonBlank(challenge, 'challenge');
    _requireNonBlank(intendedAction, 'intendedAction');
    if (keyReference != null) {
      _requireNonBlank(keyReference, 'keyReference');
    }
    if (!expiresAtUtc.toUtc().isAfter(nowUtc.toUtc())) {
      throw const BankingSecurityException(
        code: BankingSecurityErrorCode.challengeExpired,
        message: 'The server-issued challenge has already expired.',
        recommendedAction: RecommendedNextAction.requestFreshChallenge,
      );
    }
  }

  /// Validates a [DeviceRegistrationRequest] before invoking native code.
  static void validateDeviceRegistrationRequest(
    DeviceRegistrationRequest request, {
    required DateTime nowUtc,
  }) {
    validateCommonProofFields(
      operationId: request.operationId,
      accountBindingId: request.accountBindingId,
      challenge: request.challenge,
      expiresAtUtc: request.expiresAtUtc,
      intendedAction: request.intendedAction,
      nowUtc: nowUtc,
    );
    if (request.attestationChallengeBytes.length < 16 ||
        request.attestationChallengeBytes.length > 64) {
      _invalidConfig(
        'attestationChallengeBytes must be between 16 and 64 random bytes '
        'issued by the backend.',
      );
    }
    if (request.replaceRetiredKeyReference != null &&
        request.replaceRetiredKeyReference!.trim().isEmpty) {
      _invalidConfig('replaceRetiredKeyReference cannot be blank.');
    }
    if (request.requireBiometricForKeyUse) {
      if (request.biometricPrompt == null) {
        _invalidConfig(
          'biometricPrompt is required when requireBiometricForKeyUse is true.',
        );
      }
      validateBiometricPrompt(request.biometricPrompt!);
    } else if (request.biometricPrompt != null) {
      validateBiometricPrompt(request.biometricPrompt!);
    }
  }

  /// Validates a [TransactionProofRequest] before invoking native code.
  static void validateTransactionProofRequest(
    TransactionProofRequest request, {
    required DateTime nowUtc,
  }) {
    validateCommonProofFields(
      operationId: request.operationId,
      accountBindingId: request.accountBindingId,
      keyReference: request.keyReference,
      challenge: request.challenge,
      expiresAtUtc: request.expiresAtUtc,
      intendedAction: request.intendedAction,
      nowUtc: nowUtc,
    );
    final tx = request.transaction;
    _requireNonBlank(tx.sourceAccountRef, 'transaction.sourceAccountRef');
    _requireNonBlank(
      tx.destinationAccountRef,
      'transaction.destinationAccountRef',
    );
    _requireNonBlank(tx.payeeDisplayName, 'transaction.payeeDisplayName');
    _requireNonBlank(tx.idempotencyKey, 'transaction.idempotencyKey');
    if (tx.amountMinorUnits <= 0) {
      _invalidConfig('transaction.amountMinorUnits must be > 0.');
    }
    if (tx.feeMinorUnits < 0) {
      _invalidConfig('transaction.feeMinorUnits must be >= 0.');
    }
    if (!_currencyPattern.hasMatch(tx.currencyCode)) {
      _invalidConfig(
        'transaction.currencyCode must be a 3-letter uppercase ISO 4217 code.',
      );
    }
    if (request.biometricPrompt != null) {
      validateBiometricPrompt(request.biometricPrompt!);
    }
  }

  /// Validates [BiometricPromptConfig] strings.
  static void validateBiometricPrompt(BiometricPromptConfig prompt) {
    _requireNonBlank(prompt.title, 'biometricPrompt.title');
    _requireNonBlank(prompt.subtitle, 'biometricPrompt.subtitle');
    _requireNonBlank(
      prompt.negativeButtonText,
      'biometricPrompt.negativeButtonText',
    );
  }

  static void _requireNonBlank(String value, String fieldName) {
    if (value.trim().isEmpty) {
      _invalidConfig('$fieldName must not be empty.');
    }
  }

  static bool _isValidIpv4(String value) {
    if (!_ipv4Pattern.hasMatch(value)) return false;
    final parts = value.split('.');
    for (final part in parts) {
      final octet = int.tryParse(part);
      if (octet == null || octet < 0 || octet > 255) return false;
    }
    return true;
  }

  static Never _invalidConfig(String message) {
    throw BankingSecurityException(
      code: BankingSecurityErrorCode.invalidConfiguration,
      message: message,
      recommendedAction: RecommendedNextAction.fixConfiguration,
    );
  }
}
