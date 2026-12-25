import 'dart:async';

import 'package:flutter/foundation.dart'
    show TargetPlatform, defaultTargetPlatform, kIsWeb;
import 'package:flutter/services.dart';

import '../errors/banking_security_exception.dart';
import '../models/banking_security_config.dart';
import '../models/device_risk_report.dart';
import '../models/proof_models.dart';
import 'banking_security_api.g.dart';

/// Internal HTTP request payload passed from the pinned Dio adapter to the
/// native OkHttp client bridge.
final class NativePinnedHttpRequest {
  /// Creates an internal [NativePinnedHttpRequest].
  const NativePinnedHttpRequest({
    required this.clientHandle,
    required this.requestId,
    required this.method,
    required this.url,
    required this.headers,
    required this.connectTimeoutMs,
    required this.sendTimeoutMs,
    required this.receiveTimeoutMs,
    this.bodyBytes,
  });

  /// Owning native OkHttp client handle.
  final String clientHandle;

  /// Unique in-flight request identifier used for cancellation.
  final String requestId;

  /// Uppercase HTTP verb.
  final String method;

  /// Canonical HTTPS request URL.
  final String url;

  /// Flattened outbound HTTP headers.
  final List<MapEntry<String, String>> headers;

  /// Optional bounded request body bytes.
  final Uint8List? bodyBytes;

  /// Connect timeout in milliseconds.
  final int connectTimeoutMs;

  /// Write/send timeout in milliseconds.
  final int sendTimeoutMs;

  /// Read/receive timeout in milliseconds.
  final int receiveTimeoutMs;
}

/// Internal HTTP response payload returned from the native OkHttp client.
final class NativePinnedHttpResponse {
  /// Creates an internal [NativePinnedHttpResponse].
  const NativePinnedHttpResponse({
    required this.statusCode,
    required this.statusMessage,
    required this.headers,
    required this.bodyBytes,
    this.tlsProtocol,
    this.cipherSuite,
  });

  /// HTTP status code returned by the server.
  final int statusCode;

  /// HTTP reason phrase returned by the server.
  final String statusMessage;

  /// Preserved response headers (including repeated header names).
  final List<MapEntry<String, String>> headers;

  /// Bounded raw response body bytes.
  final Uint8List bodyBytes;

  /// Negotiated TLS protocol version, if available.
  final String? tlsProtocol;

  /// Negotiated TLS cipher suite, if available.
  final String? cipherSuite;
}

/// Internal abstraction hiding generated Pigeon DTOs from the public Dart API
/// and enabling deterministic unit tests without mocking platform channels.
abstract interface class BankingSecurityBridge {
  /// Returns whether the current runtime platform is Android.
  bool get isSupportedPlatform;

  /// Configures or replaces the native pinned OkHttp client for [clientHandle].
  Future<void> configurePinnedClient({
    required String clientHandle,
    required BankingSecurityConfig config,
  });

  /// Executes an HTTP request over the configured native pinned OkHttp client.
  Future<NativePinnedHttpResponse> executePinnedHttpRequest(
    NativePinnedHttpRequest request,
  );

  /// Cancels an in-flight native HTTP request identified by [requestId].
  Future<void> cancelHttpRequest(String requestId);

  /// Warms the Google Play Integrity Standard token provider for [clientHandle].
  Future<void> preparePlayIntegrity({
    required String clientHandle,
    required PlayIntegrityConfig config,
  });

  /// Collects structured advisory device risk signals from Android.
  Future<DeviceRiskReport> readDeviceRiskSignals();

  /// Generates a hardware-backed device key and registration proof natively.
  Future<DeviceRegistrationProof> createDeviceRegistrationProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required DeviceRegistrationRequest request,
  });

  /// Generates a login proof natively using an enrolled device key.
  Future<LoginProof> createLoginProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required LoginProofRequest request,
  });

  /// Generates a session-refresh proof natively using an enrolled device key.
  Future<SessionRefreshProof> createSessionRefreshProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required SessionRefreshRequest request,
  });

  /// Generates a transaction proof natively bound to exact payment terms.
  Future<TransactionProof> createTransactionProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required TransactionProofRequest request,
  });

  /// Generates a device-reset proof natively using an active enrolled key.
  Future<DeviceResetProof> createDeviceResetProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required DeviceResetRequest request,
  });

  /// Releases native OkHttp pools and in-memory Play Integrity state.
  Future<void> closeInstance(String clientHandle);
}

/// Default Android implementation backed by the generated Pigeon
/// [BankingSecurityHostApi].
final class PigeonBankingSecurityBridge implements BankingSecurityBridge {
  /// Creates a Pigeon-backed [PigeonBankingSecurityBridge].
  PigeonBankingSecurityBridge({
    BankingSecurityHostApi? hostApi,
    this._overrideIsAndroid,
  }) : _hostApi = hostApi ?? BankingSecurityHostApi();

  final BankingSecurityHostApi _hostApi;
  final bool? _overrideIsAndroid;

  @override
  bool get isSupportedPlatform {
    if (_overrideIsAndroid != null) {
      return _overrideIsAndroid;
    }
    return !kIsWeb && defaultTargetPlatform == TargetPlatform.android;
  }

  void _requireAndroid() {
    if (!isSupportedPlatform) {
      throw const BankingSecurityException(
        code: BankingSecurityErrorCode.unsupportedPlatform,
        message:
            'flutter_banking_security supports Android 8.1+ (API 27+) only. '
            'This platform is not supported.',
        recommendedAction: RecommendedNextAction.blockAction,
      );
    }
  }

  @override
  Future<void> configurePinnedClient({
    required String clientHandle,
    required BankingSecurityConfig config,
  }) async {
    _requireAndroid();
    return _guard(() {
      return _hostApi.configurePinnedClient(
        BridgePinningClientConfig(
          clientHandle: clientHandle,
          environment: _toBridgeEnv(config.environment),
          hosts: config.pinning.hosts
              .map(
                (h) => BridgePinnedHostPolicy(
                  host: h.host,
                  port: h.port,
                  sha256Pins: h.sha256Pins,
                  allowSubdomains: h.allowSubdomains,
                ),
              )
              .toList(growable: false),
          maxRequestBodyBytes: config.pinning.maxRequestBodyBytes,
          maxResponseBodyBytes: config.pinning.maxResponseBodyBytes,
          debugTestTrustAnchorsPem: config.debugTestTrustAnchorsPem,
        ),
      );
    });
  }

  @override
  Future<NativePinnedHttpResponse> executePinnedHttpRequest(
    NativePinnedHttpRequest request,
  ) async {
    _requireAndroid();
    return _guard(() async {
      final response = await _hostApi.executePinnedHttpRequest(
        BridgePinnedHttpRequest(
          clientHandle: request.clientHandle,
          requestId: request.requestId,
          method: request.method,
          url: request.url,
          headers: request.headers
              .map((e) => BridgeHttpHeader(name: e.key, value: e.value))
              .toList(growable: false),
          bodyBytes: request.bodyBytes,
          connectTimeoutMs: request.connectTimeoutMs,
          sendTimeoutMs: request.sendTimeoutMs,
          receiveTimeoutMs: request.receiveTimeoutMs,
        ),
      );
      return NativePinnedHttpResponse(
        statusCode: response.statusCode,
        statusMessage: response.statusMessage,
        headers: response.headers
            .map((h) => MapEntry<String, String>(h.name, h.value))
            .toList(growable: false),
        bodyBytes: response.bodyBytes,
        tlsProtocol: response.tlsProtocol,
        cipherSuite: response.cipherSuite,
      );
    });
  }

  @override
  Future<void> cancelHttpRequest(String requestId) async {
    if (!isSupportedPlatform) return;
    try {
      await _hostApi.cancelHttpRequest(requestId);
    } on PlatformException {
      // Best-effort cancellation on already-completed or detached calls.
    }
  }

  @override
  Future<void> preparePlayIntegrity({
    required String clientHandle,
    required PlayIntegrityConfig config,
  }) async {
    _requireAndroid();
    return _guard(() {
      return _hostApi.preparePlayIntegrity(
        _toBridgePlayIntegrity(clientHandle, config),
      );
    });
  }

  @override
  Future<DeviceRiskReport> readDeviceRiskSignals() async {
    _requireAndroid();
    return _guard(() async {
      final raw = await _hostApi.readDeviceRiskSignals();
      return DeviceRiskReport(
        collectedAtUtc: DateTime.fromMillisecondsSinceEpoch(
          raw.collectedAtEpochMs,
          isUtc: true,
        ),
        suBinaryAndRootArtifacts: _fromBridgeRiskState(
          raw.suBinaryAndRootArtifacts,
        ),
        readWriteSystemPartition: _fromBridgeRiskState(
          raw.readWriteSystemPartition,
        ),
        emulatorIndicators: _fromBridgeRiskState(raw.emulatorIndicators),
        debuggerAttached: _fromBridgeRiskState(raw.debuggerAttached),
        debuggableBuild: _fromBridgeRiskState(raw.debuggableBuild),
        runtimeTamperingIndicators: _fromBridgeRiskState(
          raw.runtimeTamperingIndicators,
        ),
        installerPackageName: raw.installerPackageName,
        installerLooksLikePlayStore: _fromBridgeRiskState(
          raw.installerLooksLikePlayStore,
        ),
        signingCertificateSha256: raw.signingCertificateSha256,
        androidApiLevel: raw.androidApiLevel,
        findings: raw.findings
            .map(
              (f) => RiskSignalFinding(
                id: f.id,
                state: _fromBridgeRiskState(f.state),
                detail: f.detail,
              ),
            )
            .toList(growable: false),
      );
    });
  }

  @override
  Future<DeviceRegistrationProof> createDeviceRegistrationProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required DeviceRegistrationRequest request,
  }) async {
    _requireAndroid();
    return _guard(() async {
      final raw = await _hostApi.createDeviceRegistrationProof(
        BridgeDeviceRegistrationRequest(
          clientHandle: clientHandle,
          environment: _toBridgeEnv(config.environment),
          playIntegrity: _toBridgePlayIntegrity(
            clientHandle,
            config.playIntegrity,
          ),
          keyProtectionPreference: _toBridgeKeyPref(
            config.keyProtectionPreference,
          ),
          operationId: request.operationId,
          accountBindingId: request.accountBindingId,
          challenge: request.challenge,
          attestationChallengeBytes: request.attestationChallengeBytes,
          expiresAtEpochMs: request.expiresAtUtc.toUtc().millisecondsSinceEpoch,
          intendedAction: request.intendedAction,
          requireBiometricForKeyUse: request.requireBiometricForKeyUse,
          replaceRetiredKeyReference: request.replaceRetiredKeyReference,
          biometricPrompt: _toBridgeBiometricPrompt(request.biometricPrompt),
        ),
      );
      return DeviceRegistrationProof(
        protocolVersion: raw.protocolVersion,
        operationId: raw.operationId,
        keyReference: raw.keyReference,
        certificateChainBase64: raw.certificateChainBase64,
        signatureBase64: raw.signatureBase64,
        playIntegrityToken: raw.playIntegrityToken,
        requestHashBase64Url: raw.requestHashBase64Url,
        advisoryKeySecurityLevel: _fromBridgeKeySecurityLevel(
          raw.advisoryKeySecurityLevel,
        ),
        biometricBoundKey: raw.biometricBoundKey,
        issuedAtUtc: DateTime.fromMillisecondsSinceEpoch(
          raw.issuedAtEpochMs,
          isUtc: true,
        ),
      );
    });
  }

  @override
  Future<LoginProof> createLoginProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required LoginProofRequest request,
  }) async {
    _requireAndroid();
    return _guard(() async {
      final raw = await _hostApi.createLoginProof(
        BridgeLoginProofRequest(
          clientHandle: clientHandle,
          environment: _toBridgeEnv(config.environment),
          playIntegrity: _toBridgePlayIntegrity(
            clientHandle,
            config.playIntegrity,
          ),
          operationId: request.operationId,
          accountBindingId: request.accountBindingId,
          keyReference: request.keyReference,
          challenge: request.challenge,
          expiresAtEpochMs: request.expiresAtUtc.toUtc().millisecondsSinceEpoch,
          intendedAction: request.intendedAction,
          authContextId: request.authContextId,
          biometricPrompt: _toBridgeBiometricPrompt(request.biometricPrompt),
        ),
      );
      return LoginProof(
        protocolVersion: raw.protocolVersion,
        operationId: raw.operationId,
        keyReference: raw.keyReference,
        signatureBase64: raw.signatureBase64,
        playIntegrityToken: raw.playIntegrityToken,
        requestHashBase64Url: raw.requestHashBase64Url,
        biometricCryptoVerifiedLocally: raw.biometricCryptoVerifiedLocally,
        issuedAtUtc: DateTime.fromMillisecondsSinceEpoch(
          raw.issuedAtEpochMs,
          isUtc: true,
        ),
      );
    });
  }

  @override
  Future<SessionRefreshProof> createSessionRefreshProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required SessionRefreshRequest request,
  }) async {
    _requireAndroid();
    return _guard(() async {
      final raw = await _hostApi.createSessionRefreshProof(
        BridgeSessionRefreshRequest(
          clientHandle: clientHandle,
          environment: _toBridgeEnv(config.environment),
          playIntegrity: _toBridgePlayIntegrity(
            clientHandle,
            config.playIntegrity,
          ),
          operationId: request.operationId,
          accountBindingId: request.accountBindingId,
          sessionId: request.sessionId,
          keyReference: request.keyReference,
          challenge: request.challenge,
          expiresAtEpochMs: request.expiresAtUtc.toUtc().millisecondsSinceEpoch,
          intendedAction: request.intendedAction,
        ),
      );
      return SessionRefreshProof(
        protocolVersion: raw.protocolVersion,
        operationId: raw.operationId,
        sessionId: raw.sessionId,
        keyReference: raw.keyReference,
        signatureBase64: raw.signatureBase64,
        playIntegrityToken: raw.playIntegrityToken,
        requestHashBase64Url: raw.requestHashBase64Url,
        issuedAtUtc: DateTime.fromMillisecondsSinceEpoch(
          raw.issuedAtEpochMs,
          isUtc: true,
        ),
      );
    });
  }

  @override
  Future<TransactionProof> createTransactionProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required TransactionProofRequest request,
  }) async {
    _requireAndroid();
    return _guard(() async {
      final raw = await _hostApi.createTransactionProof(
        BridgeTransactionProofRequest(
          clientHandle: clientHandle,
          environment: _toBridgeEnv(config.environment),
          playIntegrity: _toBridgePlayIntegrity(
            clientHandle,
            config.playIntegrity,
          ),
          operationId: request.operationId,
          accountBindingId: request.accountBindingId,
          keyReference: request.keyReference,
          challenge: request.challenge,
          expiresAtEpochMs: request.expiresAtUtc.toUtc().millisecondsSinceEpoch,
          intendedAction: request.intendedAction,
          sourceAccountRef: request.transaction.sourceAccountRef,
          destinationAccountRef: request.transaction.destinationAccountRef,
          payeeDisplayName: request.transaction.payeeDisplayName,
          amountMinorUnits: request.transaction.amountMinorUnits,
          currencyCode: request.transaction.currencyCode,
          feeMinorUnits: request.transaction.feeMinorUnits,
          paymentReference: request.transaction.paymentReference,
          idempotencyKey: request.transaction.idempotencyKey,
          biometricPrompt: _toBridgeBiometricPrompt(request.biometricPrompt),
        ),
      );
      return TransactionProof(
        protocolVersion: raw.protocolVersion,
        operationId: raw.operationId,
        idempotencyKey: raw.idempotencyKey,
        keyReference: raw.keyReference,
        signatureBase64: raw.signatureBase64,
        playIntegrityToken: raw.playIntegrityToken,
        requestHashBase64Url: raw.requestHashBase64Url,
        usedBiometricCryptoObject: raw.usedBiometricCryptoObject,
        issuedAtUtc: DateTime.fromMillisecondsSinceEpoch(
          raw.issuedAtEpochMs,
          isUtc: true,
        ),
      );
    });
  }

  @override
  Future<DeviceResetProof> createDeviceResetProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required DeviceResetRequest request,
  }) async {
    _requireAndroid();
    return _guard(() async {
      final raw = await _hostApi.createDeviceResetProof(
        BridgeDeviceResetRequest(
          clientHandle: clientHandle,
          environment: _toBridgeEnv(config.environment),
          playIntegrity: _toBridgePlayIntegrity(
            clientHandle,
            config.playIntegrity,
          ),
          operationId: request.operationId,
          accountBindingId: request.accountBindingId,
          keyReference: request.keyReference,
          challenge: request.challenge,
          expiresAtEpochMs: request.expiresAtUtc.toUtc().millisecondsSinceEpoch,
          intendedAction: request.intendedAction,
          reasonCode: request.reasonCode,
          biometricPrompt: _toBridgeBiometricPrompt(request.biometricPrompt),
        ),
      );
      return DeviceResetProof(
        protocolVersion: raw.protocolVersion,
        operationId: raw.operationId,
        keyReference: raw.keyReference,
        signatureBase64: raw.signatureBase64,
        playIntegrityToken: raw.playIntegrityToken,
        requestHashBase64Url: raw.requestHashBase64Url,
        issuedAtUtc: DateTime.fromMillisecondsSinceEpoch(
          raw.issuedAtEpochMs,
          isUtc: true,
        ),
      );
    });
  }

  @override
  Future<void> closeInstance(String clientHandle) async {
    if (!isSupportedPlatform) return;
    try {
      await _hostApi.closeInstance(clientHandle);
    } on PlatformException {
      // Disposal must remain idempotent even if the engine already detached.
    }
  }

  Future<T> _guard<T>(Future<T> Function() action) async {
    try {
      return await action();
    } on BankingSecurityException {
      rethrow;
    } on PlatformException catch (error) {
      throw mapPlatformException(error);
    } on MissingPluginException {
      throw const BankingSecurityException(
        code: BankingSecurityErrorCode.unsupportedPlatform,
        message:
            'Android native implementation of flutter_banking_security is not '
            'registered on this platform.',
        recommendedAction: RecommendedNextAction.blockAction,
      );
    }
  }

  /// Maps a Pigeon [PlatformException] into a typed [BankingSecurityException].
  static BankingSecurityException mapPlatformException(
    PlatformException error,
  ) {
    final detail = error.details is String ? error.details as String : null;
    final safeMessage =
        (error.message != null && error.message!.trim().isNotEmpty)
        ? error.message!
        : 'Native banking security operation failed.';

    return switch (error.code) {
      'UNSUPPORTED_PLATFORM' => BankingSecurityException(
        code: BankingSecurityErrorCode.unsupportedPlatform,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.blockAction,
        platformDetailCode: detail,
      ),
      'INVALID_CONFIGURATION' => BankingSecurityException(
        code: BankingSecurityErrorCode.invalidConfiguration,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.fixConfiguration,
        platformDetailCode: detail,
      ),
      'PLUGIN_CLOSED' => BankingSecurityException(
        code: BankingSecurityErrorCode.pluginClosed,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.blockAction,
        platformDetailCode: detail,
      ),
      'UNAPPROVED_ORIGIN' => BankingSecurityException(
        code: BankingSecurityErrorCode.unapprovedOrigin,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.blockAction,
        platformDetailCode: detail,
      ),
      'REDIRECT_BLOCKED' => BankingSecurityException(
        code: BankingSecurityErrorCode.redirectBlocked,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.blockAction,
        platformDetailCode: detail,
      ),
      'TLS_TRUST_FAILURE' => BankingSecurityException(
        code: BankingSecurityErrorCode.tlsTrustFailure,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.blockAction,
        platformDetailCode: detail,
      ),
      'PIN_MISMATCH' => BankingSecurityException(
        code: BankingSecurityErrorCode.pinMismatch,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.blockAction,
        platformDetailCode: detail,
      ),
      'NETWORK_UNAVAILABLE' => BankingSecurityException(
        code: BankingSecurityErrorCode.networkUnavailable,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.retryWithBackoff,
        isRetryable: true,
        platformDetailCode: detail,
      ),
      'REQUEST_TIMEOUT_UNKNOWN_STATUS' => BankingSecurityException(
        code: BankingSecurityErrorCode.requestTimeoutUnknownStatus,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.checkTransactionStatus,
        platformDetailCode: detail,
      ),
      'REQUEST_BODY_TOO_LARGE' => BankingSecurityException(
        code: BankingSecurityErrorCode.requestBodyTooLarge,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.blockAction,
        platformDetailCode: detail,
      ),
      'RESPONSE_BODY_TOO_LARGE' => BankingSecurityException(
        code: BankingSecurityErrorCode.responseBodyTooLarge,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.blockAction,
        platformDetailCode: detail,
      ),
      'PLAY_INTEGRITY_UNAVAILABLE' => BankingSecurityException(
        code: BankingSecurityErrorCode.playIntegrityUnavailable,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.promptUserUpdatePlayServices,
        platformDetailCode: detail,
      ),
      'PLAY_INTEGRITY_QUOTA_EXCEEDED' => BankingSecurityException(
        code: BankingSecurityErrorCode.playIntegrityQuotaExceeded,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.retryWithBackoff,
        isRetryable: true,
        platformDetailCode: detail,
      ),
      'PLAY_INTEGRITY_TRANSIENT_FAILURE' => BankingSecurityException(
        code: BankingSecurityErrorCode.playIntegrityTransientFailure,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.retryWithBackoff,
        isRetryable: true,
        platformDetailCode: detail,
      ),
      'CHALLENGE_EXPIRED' => BankingSecurityException(
        code: BankingSecurityErrorCode.challengeExpired,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.requestFreshChallenge,
        isRetryable: true,
        platformDetailCode: detail,
      ),
      'KEY_NOT_FOUND' => BankingSecurityException(
        code: BankingSecurityErrorCode.keyNotFound,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.startAccountRecovery,
        platformDetailCode: detail,
      ),
      'KEY_ALREADY_EXISTS' => BankingSecurityException(
        code: BankingSecurityErrorCode.keyAlreadyExists,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.blockAction,
        platformDetailCode: detail,
      ),
      'KEY_INVALIDATED' => BankingSecurityException(
        code: BankingSecurityErrorCode.keyInvalidated,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.reEnrollDevice,
        platformDetailCode: detail,
      ),
      'HARDWARE_UNSUPPORTED' => BankingSecurityException(
        code: BankingSecurityErrorCode.hardwareUnsupported,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.blockAction,
        platformDetailCode: detail,
      ),
      'BIOMETRIC_UNAVAILABLE' => BankingSecurityException(
        code: BankingSecurityErrorCode.biometricUnavailable,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.promptUserBiometricSetup,
        platformDetailCode: detail,
      ),
      'USER_CANCELLED' => BankingSecurityException(
        code: BankingSecurityErrorCode.userCancelled,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.blockAction,
        platformDetailCode: detail,
      ),
      'ACTIVITY_UNAVAILABLE' => BankingSecurityException(
        code: BankingSecurityErrorCode.activityUnavailable,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.retryWithBackoff,
        isRetryable: true,
        platformDetailCode: detail,
      ),
      'SERVER_DENIED' => BankingSecurityException(
        code: BankingSecurityErrorCode.serverDenied,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.blockAction,
        platformDetailCode: detail,
      ),
      _ => BankingSecurityException(
        code: BankingSecurityErrorCode.internalError,
        message: safeMessage,
        recommendedAction: RecommendedNextAction.contactSupport,
        platformDetailCode: detail ?? error.code,
      ),
    };
  }

  static BridgeEnvironment _toBridgeEnv(BankingSecurityEnvironment env) =>
      switch (env) {
        BankingSecurityEnvironment.staging => BridgeEnvironment.staging,
        BankingSecurityEnvironment.production => BridgeEnvironment.production,
      };

  static BridgeKeyProtectionPreference _toBridgeKeyPref(
    KeyProtectionPreference pref,
  ) => switch (pref) {
    KeyProtectionPreference.teeOrStrongBox =>
      BridgeKeyProtectionPreference.teeOrStrongBox,
    KeyProtectionPreference.teeRequired =>
      BridgeKeyProtectionPreference.teeRequired,
  };

  static BridgePlayIntegrityConfig _toBridgePlayIntegrity(
    String clientHandle,
    PlayIntegrityConfig config,
  ) => BridgePlayIntegrityConfig(
    clientHandle: clientHandle,
    cloudProjectNumber: config.cloudProjectNumber,
    maxTransientRetries: config.maxTransientRetries,
    initialRetryDelayMs: config.initialRetryDelay.inMilliseconds,
    maxRetryDelayMs: config.maxRetryDelay.inMilliseconds,
  );

  static BridgeBiometricPromptConfig? _toBridgeBiometricPrompt(
    BiometricPromptConfig? prompt,
  ) {
    if (prompt == null) return null;
    return BridgeBiometricPromptConfig(
      title: prompt.title,
      subtitle: prompt.subtitle,
      negativeButtonText: prompt.negativeButtonText,
    );
  }

  static RiskSignalState _fromBridgeRiskState(BridgeRiskSignalState state) =>
      switch (state) {
        BridgeRiskSignalState.detected => RiskSignalState.detected,
        BridgeRiskSignalState.notDetected => RiskSignalState.notDetected,
        BridgeRiskSignalState.unknown => RiskSignalState.unknown,
      };

  static KeySecurityLevelAdvisory _fromBridgeKeySecurityLevel(
    BridgeKeySecurityLevel level,
  ) => switch (level) {
    BridgeKeySecurityLevel.strongBox => KeySecurityLevelAdvisory.strongBox,
    BridgeKeySecurityLevel.trustedExecutionEnvironment =>
      KeySecurityLevelAdvisory.trustedExecutionEnvironment,
    BridgeKeySecurityLevel.software => KeySecurityLevelAdvisory.software,
    BridgeKeySecurityLevel.unknown => KeySecurityLevelAdvisory.unknown,
  };
}
