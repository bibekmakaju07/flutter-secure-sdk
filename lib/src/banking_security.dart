import 'dart:async';
import 'dart:math';

import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart' show kReleaseMode;
import 'package:meta/meta.dart';

import 'bridge/banking_security_bridge.dart';
import 'errors/banking_security_exception.dart';
import 'models/banking_security_config.dart';
import 'models/device_risk_report.dart';
import 'models/proof_models.dart';
import 'network/banking_pinned_dio_adapter.dart';
import 'validation/config_validator.dart';

/// High-level Android banking security plugin facade for transport pinning,
/// Play Integrity token preparation, advisory device risk reporting, and
/// hardware-backed operation proofs.
///
/// Create one long-lived [BankingSecurity] owner per flavor/application
/// lifecycle, install [createPinnedDioAdapter] on every dedicated banking [Dio]
/// instance before its first request, and call [close] when the owner is
/// disposed.
///
/// This plugin intentionally omits local authorization booleans (such as
/// `isDeviceSafe()` or `isPinned()`) and arbitrary signing APIs. High-risk
/// actions must always be authorized by the banking backend after verifying the
/// server-bound proofs produced by this class.
final class BankingSecurity {
  /// Creates a [BankingSecurity] instance validated fail-closed against
  /// [config].
  ///
  /// When to call: once during application startup or dependency-injection
  /// initialization before creating banking [Dio] clients or issuing protected
  /// operations.
  ///
  /// Security purpose: validates flavor-specific host allowlists, SPKI pins,
  /// Play Integrity project configuration, and release fail-closed invariants
  /// before any banking traffic or proof operation runs.
  ///
  /// Backend verification: no result to verify. Configuration is enforced
  /// locally and paired with backend verification on each protected request.
  ///
  /// Failure handling: throws [BankingSecurityException] with
  /// [BankingSecurityErrorCode.invalidConfiguration] if pins are missing,
  /// malformed, duplicated, or use test placeholders in production/release
  /// builds. Fix build configuration before shipping.
  ///
  /// Limits: valid configuration does not establish runtime process integrity;
  /// server-verified proofs remain mandatory for all protected banking actions.
  BankingSecurity({required BankingSecurityConfig config})
    : this._internal(
        config: config,
        bridge: PigeonBankingSecurityBridge(),
        clock: _utcNow,
        isReleaseBuild: kReleaseMode,
      );

  /// Internal constructor allowing deterministic unit tests to inject a
  /// test [BankingSecurityBridge], [clock], and release-mode flag without
  /// exposing Pigeon types in the public API.
  @visibleForTesting
  BankingSecurity.forTesting({
    required BankingSecurityConfig config,
    required BankingSecurityBridge bridge,
    DateTime Function()? clock,
    bool isReleaseBuild = false,
  }) : this._internal(
         config: config,
         bridge: bridge,
         clock: clock ?? _utcNow,
         isReleaseBuild: isReleaseBuild,
       );

  BankingSecurity._internal({
    required this.config,
    required this._bridge,
    required this._clock,
    required bool isReleaseBuild,
  }) : _clientHandle = _generateHandle() {
    BankingSecurityValidator.validateConfig(
      config,
      isReleaseBuild: isReleaseBuild,
    );
  }

  /// Immutable validated configuration owned by this [BankingSecurity]
  /// instance.
  final BankingSecurityConfig config;

  final BankingSecurityBridge _bridge;
  final DateTime Function() _clock;
  final String _clientHandle;

  bool _closed = false;
  Future<void>? _nativeClientConfigureFuture;
  Future<void>? _inFlightPrepareIntegrity;
  final _inFlightSessionRefreshes =
      <(String, String, String, String, String, int, String), Future<SessionRefreshProof>>{};
  final List<BankingPinnedDioAdapter> _createdAdapters =
      <BankingPinnedDioAdapter>[];

  /// Whether [close] has already been called on this instance.
  bool get isClosed => _closed;

  /// Creates a Dio adapter that enforces TLS trust, hostname verification, and
  /// SHA-256 SPKI public-key pins on the native Android OkHttp connection.
  ///
  /// When to call: during banking HTTP client initialization before the first
  /// request on every dedicated banking [Dio] instance, including challenge,
  /// login, refresh, payment, and device recovery clients. Install once per
  /// dedicated banking client; keep unrelated third-party traffic on separate
  /// clients.
  ///
  /// Security purpose: protects banking transport by enforcing exact HTTPS
  /// origin allowlists, standard TLS chain and hostname validation, disabled
  /// automatic redirects, and SPKI pins directly on the OkHttp connection
  /// carrying the actual request before the first protected header or body
  /// byte is transmitted.
  ///
  /// Backend verification: no local pin result to verify on the server.
  /// Protected operations sent through this adapter still require their own
  /// backend-verified proofs.
  ///
  /// Failure handling: throws [BankingSecurityException] (wrapped in
  /// [DioException.error] during `fetch`) with
  /// [BankingSecurityErrorCode.unapprovedOrigin],
  /// [BankingSecurityErrorCode.redirectBlocked],
  /// [BankingSecurityErrorCode.tlsTrustFailure],
  /// [BankingSecurityErrorCode.pinMismatch],
  /// [BankingSecurityErrorCode.requestTimeoutUnknownStatus],
  /// [BankingSecurityErrorCode.networkUnavailable],
  /// [BankingSecurityErrorCode.pluginClosed], or
  /// [BankingSecurityErrorCode.unsupportedPlatform]. On any TLS, origin,
  /// redirect, or pin failure, block the request immediately and never retry
  /// with a default HTTP client or relaxed trust policy. On a submission
  /// timeout, check transaction status before retrying.
  ///
  /// Limits: transport pinning protects against unauthorized TLS interception
  /// on the wire, but cannot stop an attacker who already hooks code inside a
  /// compromised app process, nor does it cover WebViews, WebSockets,
  /// background workers, or third-party SDKs that bypass Dio. The returned
  /// adapter may be reused for the lifetime of this [BankingSecurity] owner
  /// until [close] is called.
  HttpClientAdapter createPinnedDioAdapter() {
    _ensureOpen();
    _ensureSupportedPlatform();
    // Re-validate host allowlist fail-closed at adapter creation time.
    if (config.pinning.hosts.isEmpty) {
      throw const BankingSecurityException(
        code: BankingSecurityErrorCode.invalidConfiguration,
        message:
            'Cannot create a pinned Dio adapter without approved host '
            'pin policies.',
        recommendedAction: RecommendedNextAction.fixConfiguration,
      );
    }

    // Eagerly kick off native OkHttp configuration if not yet configured.
    unawaited(_ensureNativeClientConfigured().catchError((Object _) {}));

    final adapter = BankingPinnedDioAdapter.internal(
      clientHandle: _clientHandle,
      config: config,
      bridge: _bridge,
      ensureNativeConfigured: _ensureNativeClientConfigured,
      isOwnerClosed: () => _closed,
    );
    _createdAdapters.removeWhere((item) => item.isClosed);
    _createdAdapters.add(adapter);
    return adapter;
  }

  /// Warms and caches the Google Play Integrity Standard token provider in
  /// memory off the UI thread.
  ///
  /// When to call: asynchronously during app startup, on app resume after a
  /// long background period, or ahead of the first protected banking flow
  /// (enrollment, login, refresh, transfer, or device reset). Safe to call
  /// repeatedly; concurrent calls are coalesced into a single native warm-up.
  ///
  /// Security purpose: prepares the Play Integrity Standard service so later
  /// proof calls can request fresh, action-bound integrity tokens quickly.
  ///
  /// Backend verification: no result to verify. Preparing the provider sends
  /// nothing to the bank and grants no access or trust.
  ///
  /// Failure handling: throws [BankingSecurityException] with
  /// [BankingSecurityErrorCode.playIntegrityUnavailable] (guide user to update
  /// or enable Play Services/Play Store),
  /// [BankingSecurityErrorCode.playIntegrityQuotaExceeded] or
  /// [BankingSecurityErrorCode.playIntegrityTransientFailure] (retry with
  /// backoff), [BankingSecurityErrorCode.pluginClosed], or
  /// [BankingSecurityErrorCode.unsupportedPlatform]. Do not silently skip
  /// integrity verification on later banking operations.
  ///
  /// Limits: a prepared provider proves nothing about device or app integrity
  /// and never produces a reusable verdict. Each protected banking operation
  /// must still request a fresh Play Integrity token bound to its specific
  /// challenge hash.
  Future<void> preparePlayIntegrity() {
    _ensureOpen();
    _ensureSupportedPlatform();

    final existing = _inFlightPrepareIntegrity;
    if (existing != null) {
      return existing;
    }

    final future = _bridge
        .preparePlayIntegrity(
          clientHandle: _clientHandle,
          config: config.playIntegrity,
        )
        .whenComplete(() {
          _inFlightPrepareIntegrity = null;
        });

    _inFlightPrepareIntegrity = future;
    return future;
  }

  /// Reports local advisory signs of rooting, emulation, debugging, and
  /// runtime manipulation as structured tri-state signals.
  ///
  /// When to call: at application startup, on foreground resume, and before
  /// entering sensitive screens (registration, login, transfers, device
  /// management).
  ///
  /// Security purpose: reports advisory client-side risk signals using
  /// `detected`, `notDetected`, and `unknown` states without collecting
  /// permanent hardware IDs or broad installed-app inventories.
  ///
  /// Backend verification: advisory only. Send only approved, minimal risk
  /// indicators (such as [DeviceRiskReport.toAdvisoryTelemetryMap]) as
  /// untrusted fraud/risk telemetry if required by bank policy. The backend
  /// must still verify cryptographic proofs and Play Integrity verdicts
  /// independently.
  ///
  /// Failure handling: throws [BankingSecurityException] with
  /// [BankingSecurityErrorCode.pluginClosed] or
  /// [BankingSecurityErrorCode.unsupportedPlatform]. Individual inaccessible
  /// heuristics return [RiskSignalState.unknown] rather than failing the
  /// entire report. Never interpret a network error elsewhere as rooting.
  ///
  /// Limits: an empty or all-`notDetected` report cannot establish device or
  /// app integrity because root hiding and runtime hooks can spoof every local
  /// check, and installer metadata can be forged. Do not cache or reuse a
  /// report to authorize banking actions or skip server checks.
  Future<DeviceRiskReport> readDeviceRiskSignals() async {
    _ensureOpen();
    _ensureSupportedPlatform();
    return _bridge.readDeviceRiskSignals();
  }

  /// Generates a fresh Android Keystore EC P-256 key once and creates a
  /// one-time registration proof for initial enrollment or approved
  /// re-enrollment.
  ///
  /// When to call: during initial device enrollment or bank-approved
  /// re-enrollment only after the backend authorizes the registration attempt
  /// and returns a fresh single-use challenge and hardware attestation nonce.
  ///
  /// Security purpose: creates verifiable cryptographic evidence binding a
  /// newly generated non-exportable Android Keystore EC P-256 key, its
  /// hardware X.509 attestation certificate chain, a possession signature, and
  /// a fresh Play Integrity token to the server-issued registration operation.
  ///
  /// Backend verification: required. Send `operationId`, `keyReference`,
  /// `certificateChainBase64`, `signatureBase64`, and `playIntegrityToken` to
  /// the bank over the pinned Dio adapter. The bank must recompute the
  /// expected canonical hash, verify the X.509 attestation chain against
  /// current trusted Google roots, revocations, challenge, app identity,
  /// hardware security level, key properties, and locked verified boot, verify
  /// the possession signature, and verify the Play Integrity verdict via
  /// Google before binding the public key.
  ///
  /// Failure handling: throws [BankingSecurityException] with
  /// [BankingSecurityErrorCode.challengeExpired] (request a new challenge),
  /// [BankingSecurityErrorCode.keyAlreadyExists] (active key is never
  /// overwritten silently; do not retry blindly),
  /// [BankingSecurityErrorCode.hardwareUnsupported] (block under
  /// hardware-required policy),
  /// [BankingSecurityErrorCode.playIntegrityUnavailable],
  /// [BankingSecurityErrorCode.playIntegrityTransientFailure],
  /// [BankingSecurityErrorCode.invalidConfiguration],
  /// [BankingSecurityErrorCode.pluginClosed], or
  /// [BankingSecurityErrorCode.unsupportedPlatform]. If submission times out
  /// after calling the bank, query registration status before starting a new
  /// enrollment attempt.
  ///
  /// Limits: local key generation and advisory security-level flags do not
  /// prove hardware backing, verified boot, or genuine Play distribution;
  /// only backend verification can establish trust. This proof is strictly
  /// single-use and must never be reused.
  Future<DeviceRegistrationProof> createDeviceRegistrationProof(
    DeviceRegistrationRequest request,
  ) async {
    _ensureOpen();
    _ensureSupportedPlatform();
    BankingSecurityValidator.validateDeviceRegistrationRequest(
      request,
      nowUtc: _clock(),
    );
    return _bridge.createDeviceRegistrationProof(
      clientHandle: _clientHandle,
      config: config,
      request: request,
    );
  }

  /// Creates a one-time proof for password or biometric login on an already
  /// enrolled device.
  ///
  /// When to call: on the login screen after obtaining a fresh single-use
  /// login challenge and pre-authentication context from the bank for an
  /// enrolled device key.
  ///
  /// Security purpose: creates evidence proving current possession of the
  /// registered non-exportable device key and fresh Play Integrity status for
  /// this specific login attempt.
  ///
  /// Backend verification: required. Send `operationId`, `keyReference`,
  /// `signatureBase64`, and `playIntegrityToken` to the bank over the pinned
  /// Dio adapter. Wait for the server to atomically consume the challenge,
  /// verify the signature against the registered public key, and validate the
  /// Play Integrity verdict before opening a banking session.
  ///
  /// Failure handling: throws [BankingSecurityException] with
  /// [BankingSecurityErrorCode.challengeExpired] (request a fresh login
  /// challenge), [BankingSecurityErrorCode.keyNotFound] (start the bank's
  /// independent account/device recovery flow; never silently enroll a new
  /// key), [BankingSecurityErrorCode.keyInvalidated] (require bank-approved
  /// re-enrollment), [BankingSecurityErrorCode.biometricUnavailable],
  /// [BankingSecurityErrorCode.userCancelled],
  /// [BankingSecurityErrorCode.activityUnavailable],
  /// [BankingSecurityErrorCode.playIntegrityUnavailable], or
  /// [BankingSecurityErrorCode.playIntegrityTransientFailure].
  ///
  /// Limits: creating a login proof does not authenticate the customer or open
  /// a session, and a local biometric prompt unlock does not authorize access
  /// without backend verification. Single-use only; never reuse across retries.
  Future<LoginProof> createLoginProof(LoginProofRequest request) async {
    _ensureOpen();
    _ensureSupportedPlatform();
    BankingSecurityValidator.validateCommonProofFields(
      operationId: request.operationId,
      accountBindingId: request.accountBindingId,
      keyReference: request.keyReference,
      challenge: request.challenge,
      expiresAtUtc: request.expiresAtUtc,
      intendedAction: request.intendedAction,
      nowUtc: _clock(),
    );
    if (request.authContextId.trim().isEmpty) {
      throw const BankingSecurityException(
        code: BankingSecurityErrorCode.invalidConfiguration,
        message: 'authContextId must not be empty.',
        recommendedAction: RecommendedNextAction.fixConfiguration,
      );
    }
    if (request.biometricPrompt != null) {
      BankingSecurityValidator.validateBiometricPrompt(
        request.biometricPrompt!,
      );
    }

    return _bridge.createLoginProof(
      clientHandle: _clientHandle,
      config: config,
      request: request,
    );
  }

  /// Creates a one-time proof bound to renewal of an active protected banking
  /// session, coalescing concurrent calls for the same refresh operation only.
  ///
  /// When to call: in the banking session-refresh coordinator immediately
  /// before calling the bank's token-renewal endpoint after receiving a fresh
  /// refresh challenge. Concurrent calls with the same complete challenge and session
  /// share the in-flight renewal proof; different sessions execute
  /// independently.
  ///
  /// Security purpose: creates cryptographic and Play Integrity evidence bound
  /// to a specific session renewal attempt so stolen refresh tokens cannot be
  /// replayed from an unapproved or manipulated environment.
  ///
  /// Backend verification: required. Send `operationId`, `sessionId`,
  /// `keyReference`, `signatureBase64`, and `playIntegrityToken` to the bank
  /// over the pinned Dio adapter. The bank verifies the active session, bound
  /// key, signature, single-use challenge, and Play Integrity verdict before
  /// issuing rotated credentials.
  ///
  /// Failure handling: throws [BankingSecurityException] with
  /// [BankingSecurityErrorCode.challengeExpired] (fetch a fresh refresh
  /// challenge), [BankingSecurityErrorCode.keyNotFound] or
  /// [BankingSecurityErrorCode.keyInvalidated] (terminate the local session
  /// and require re-authentication or recovery),
  /// [BankingSecurityErrorCode.playIntegrityUnavailable], or
  /// [BankingSecurityErrorCode.playIntegrityTransientFailure]. Never bypass
  /// proof verification on legacy refresh routes.
  ///
  /// Limits: coalesced callers share only the currently in-flight renewal for
  /// that single session; once settled, the proof is never cached or reused
  /// for later renewals. Success here does not guarantee the server will renew
  /// a revoked session.
  Future<SessionRefreshProof> createSessionRefreshProof(
    SessionRefreshRequest request,
  ) {
    _ensureOpen();
    _ensureSupportedPlatform();
    BankingSecurityValidator.validateCommonProofFields(
      operationId: request.operationId,
      accountBindingId: request.accountBindingId,
      keyReference: request.keyReference,
      challenge: request.challenge,
      expiresAtUtc: request.expiresAtUtc,
      intendedAction: request.intendedAction,
      nowUtc: _clock(),
    );
    if (request.sessionId.trim().isEmpty) {
      throw const BankingSecurityException(
        code: BankingSecurityErrorCode.invalidConfiguration,
        message: 'sessionId must not be empty.',
        recommendedAction: RecommendedNextAction.fixConfiguration,
      );
    }

    final identity = (
      request.sessionId, request.operationId, request.accountBindingId,
      request.keyReference, request.challenge,
      request.expiresAtUtc.millisecondsSinceEpoch, request.intendedAction,
    );
    final existing = _inFlightSessionRefreshes[identity];
    if (existing != null) {
      return existing;
    }

    final future = _bridge
        .createSessionRefreshProof(
          clientHandle: _clientHandle,
          config: config,
          request: request,
        )
        .whenComplete(() {
          _inFlightSessionRefreshes.remove(identity);
        });

    _inFlightSessionRefreshes[identity] = future;
    return future;
  }

  /// Creates a one-time proof for the exact payment, transfer, or beneficiary
  /// action the customer reviewed.
  ///
  /// When to call: on the transaction confirmation step only after the bank
  /// issues a single-use challenge bound to immutable payment terms and the
  /// customer explicitly reviews and confirms the source account, payee,
  /// destination, integer amount, currency, and all material fees. If any
  /// detail changes, request a fresh server challenge and repeat confirmation.
  ///
  /// Security purpose: creates high-risk action evidence binding the enrolled
  /// device key signature, exact customer-reviewed transaction fields,
  /// optional `BiometricPrompt.CryptoObject` approval, and a fresh Play
  /// Integrity token to this single transaction.
  ///
  /// Backend verification: required. Send `operationId`, `idempotencyKey`,
  /// `keyReference`, `signatureBase64`, and `playIntegrityToken` to the bank
  /// over the pinned Dio adapter. Wait for the server to recompute the
  /// expected hash from trusted server-side transaction state, verify the
  /// signature and Play Integrity verdict, confirm separate customer approval
  /// policy, and enforce atomic challenge consumption plus payment idempotency
  /// before displaying success.
  ///
  /// Failure handling: throws [BankingSecurityException] with
  /// [BankingSecurityErrorCode.challengeExpired] (request a new challenge and
  /// re-confirm), [BankingSecurityErrorCode.userCancelled] (abort without
  /// submitting), [BankingSecurityErrorCode.biometricUnavailable] (use the
  /// bank's approved server-verified step-up alternative),
  /// [BankingSecurityErrorCode.activityUnavailable] (retry confirmation once
  /// the screen resumes), [BankingSecurityErrorCode.keyInvalidated] or
  /// [BankingSecurityErrorCode.keyNotFound] (block and route to re-enrollment
  /// or recovery), or Play Integrity errors. If a submission timeout occurs
  /// after sending to the bank, query the original payment status with
  /// `idempotencyKey` before ever initiating a retry.
  ///
  /// Limits: a valid device signature proves key possession for the encoded
  /// terms, not customer intent or plaintext confidentiality inside a
  /// compromised process. On Android 8.1 (API 27), hardware biometric crypto
  /// capabilities are limited compared to API 30+ StrongBox devices; use
  /// server-verified customer approval when biometric crypto is unavailable.
  /// Never reuse a transaction proof.
  Future<TransactionProof> createTransactionProof(
    TransactionProofRequest request,
  ) async {
    _ensureOpen();
    _ensureSupportedPlatform();
    BankingSecurityValidator.validateTransactionProofRequest(
      request,
      nowUtc: _clock(),
    );
    return _bridge.createTransactionProof(
      clientHandle: _clientHandle,
      config: config,
      request: request,
    );
  }

  /// Creates a one-time proof authorizing replacement or revocation of an
  /// enrolled device when the current device key is still accessible.
  ///
  /// When to call: in device-management or planned device-replacement flows
  /// after the bank issues a reset challenge and while the currently active
  /// enrolled key still exists on this device. If the key is lost or
  /// invalidated, do not silently enroll a replacement key; route the customer
  /// through the bank's independent out-of-band recovery process.
  ///
  /// Security purpose: creates verifiable evidence from the currently active
  /// enrolled device key and fresh Play Integrity state proving that the
  /// existing key holder initiated the reset attempt.
  ///
  /// Backend verification: required. Send `operationId`, `keyReference`,
  /// `signatureBase64`, and `playIntegrityToken` to the bank over the pinned
  /// Dio adapter. Only the bank may authorize revocation of the old key and
  /// permit a subsequent fresh registration attempt.
  ///
  /// Failure handling: throws [BankingSecurityException] with
  /// [BankingSecurityErrorCode.keyNotFound] or
  /// [BankingSecurityErrorCode.keyInvalidated] (stop reset proof and switch to
  /// the bank's independent recovery workflow),
  /// [BankingSecurityErrorCode.challengeExpired] (request a new reset
  /// challenge), [BankingSecurityErrorCode.userCancelled], or Play Integrity
  /// errors. Never silently generate a replacement key inside this call.
  ///
  /// Limits: creating a reset proof does not revoke the device key locally or
  /// on the bank; the bank remains sole authority over revocation and
  /// re-enrollment approval. Single-use only; never reuse.
  Future<DeviceResetProof> createDeviceResetProof(
    DeviceResetRequest request,
  ) async {
    _ensureOpen();
    _ensureSupportedPlatform();
    BankingSecurityValidator.validateCommonProofFields(
      operationId: request.operationId,
      accountBindingId: request.accountBindingId,
      keyReference: request.keyReference,
      challenge: request.challenge,
      expiresAtUtc: request.expiresAtUtc,
      intendedAction: request.intendedAction,
      nowUtc: _clock(),
    );
    if (request.reasonCode.trim().isEmpty) {
      throw const BankingSecurityException(
        code: BankingSecurityErrorCode.invalidConfiguration,
        message: 'reasonCode must not be empty.',
        recommendedAction: RecommendedNextAction.fixConfiguration,
      );
    }
    if (request.biometricPrompt != null) {
      BankingSecurityValidator.validateBiometricPrompt(
        request.biometricPrompt!,
      );
    }

    return _bridge.createDeviceResetProof(
      clientHandle: _clientHandle,
      config: config,
      request: request,
    );
  }

  /// Cancels pending native HTTP work, evicts the owned OkHttp connection
  /// pool, and releases in-memory plugin resources.
  ///
  /// When to call: when the application or DI container disposes this
  /// [BankingSecurity] owner (for example on flavor switch, full logout
  /// teardown, or test teardown). Safe to call multiple times (idempotent).
  ///
  /// Security purpose: retires pooled TLS connections (ensuring obsolete pins
  /// are never reused), cancels active requests, and clears the cached Play
  /// Integrity provider and coalescing state from memory.
  ///
  /// Backend verification: no result to verify. Nothing is sent to the bank.
  ///
  /// Failure handling: disposal is best-effort and suppresses channel errors
  /// if the Flutter engine has already detached. Subsequent calls to any
  /// method on this disposed instance fail closed with
  /// [BankingSecurityErrorCode.pluginClosed].
  ///
  /// Limits: closing the plugin releases local client resources only; it does
  /// NOT revoke the Android Keystore device key or invalidate any active
  /// server-side banking session. Call the bank's logout or revocation
  /// endpoints explicitly before closing.
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    _inFlightPrepareIntegrity = null;
    _inFlightSessionRefreshes.clear();
    for (final adapter in _createdAdapters) {
      adapter.close(force: true);
    }
    _createdAdapters.clear();
    await _bridge.closeInstance(_clientHandle);
  }

  Future<void> _ensureNativeClientConfigured() {
    final existing = _nativeClientConfigureFuture;
    if (existing != null) {
      return existing;
    }
    final future = _bridge
        .configurePinnedClient(clientHandle: _clientHandle, config: config)
        .catchError((Object error, StackTrace stackTrace) {
          // Allow a subsequent attempt if native config failed transiently, while
          // still failing closed for the caller.
          _nativeClientConfigureFuture = null;
          Error.throwWithStackTrace(error, stackTrace);
        });
    _nativeClientConfigureFuture = future;
    return future;
  }

  void _ensureOpen() {
    if (_closed) {
      throw const BankingSecurityException(
        code: BankingSecurityErrorCode.pluginClosed,
        message: 'This BankingSecurity instance has been closed.',
        recommendedAction: RecommendedNextAction.blockAction,
      );
    }
  }

  void _ensureSupportedPlatform() {
    if (!_bridge.isSupportedPlatform) {
      throw const BankingSecurityException(
        code: BankingSecurityErrorCode.unsupportedPlatform,
        message:
            'flutter_banking_security supports Android 8.1+ (API 27+) only. '
            'This platform is not supported.',
        recommendedAction: RecommendedNextAction.blockAction,
      );
    }
  }

  static DateTime _utcNow() => DateTime.now().toUtc();

  static String _generateHandle() {
    final random = Random.secure();
    final bytes = List<int>.generate(16, (_) => random.nextInt(256));
    final hex = bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    return 'fbs_$hex';
  }
}
