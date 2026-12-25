import 'package:meta/meta.dart';

/// Stable machine-readable error codes emitted by `BankingSecurity` and its
/// pinned Dio adapter.
///
/// Use these codes alongside [RecommendedNextAction] to branch recovery flows
/// without matching fragile prose messages.
enum BankingSecurityErrorCode {
  /// The host operating system or Android API level (below API 27) is not
  /// supported by this plugin.
  unsupportedPlatform,

  /// Plugin, host pinning, Play Integrity, or proof request configuration is
  /// missing, malformed, or uses disallowed test placeholders in production.
  invalidConfiguration,

  /// A method was called after [BankingSecurity.close] disposed this instance.
  pluginClosed,

  /// The request target violated the HTTPS origin allowlist, used cleartext
  /// HTTP, included userinfo, carried a conflicting `Host` header, or lacked
  /// a configured pin policy.
  unapprovedOrigin,

  /// The server returned an HTTP 3xx redirect on a protected banking call.
  /// Automatic redirects are disabled so proofs and credentials are never
  /// forwarded to another origin.
  redirectBlocked,

  /// Standard TLS certificate chain validation, certificate validity window
  /// checks, or hostname verification rejected the server connection.
  tlsTrustFailure,

  /// The server's TLS certificate chain did not contain any configured
  /// SHA-256 SubjectPublicKeyInfo (SPKI) pin for the approved host.
  pinMismatch,

  /// A transport, DNS, or socket connectivity error prevented reaching the
  /// server. A network error is never evidence of rooting or tampering.
  networkUnavailable,

  /// A protected request timed out after transmission may have started, so the
  /// backend outcome is unknown. Check the original operation or payment
  /// status before retrying.
  requestTimeoutUnknownStatus,

  /// The outbound request payload exceeded the configured bounded body limit
  /// before any bytes were transmitted.
  requestBodyTooLarge,

  /// The inbound server response exceeded the configured bounded body limit.
  responseBodyTooLarge,

  /// Google Play Services or the Google Play Store is missing, disabled,
  /// outdated, or unreachable on this device.
  playIntegrityUnavailable,

  /// The app or device exceeded Play Integrity API request quota limits.
  playIntegrityQuotaExceeded,

  /// Play Integrity returned transient client or Google service errors that
  /// persisted across bounded retries within the challenge lifetime.
  playIntegrityTransientFailure,

  /// The server-issued challenge expired before or during proof generation.
  challengeExpired,

  /// The referenced device signing key does not exist in Android Keystore
  /// (for example after reinstall, data clear, or wrong account binding).
  keyNotFound,

  /// An active device signing key already exists for the target key reference.
  /// Active keys are never overwritten silently.
  keyAlreadyExists,

  /// The referenced key was permanently invalidated by Android Keystore (for
  /// example after new biometric enrollment or lock-screen reset).
  keyInvalidated,

  /// The device cannot satisfy the required hardware-backed Keystore or
  /// cryptographic capability.
  hardwareUnsupported,

  /// Biometric authentication cannot run because no strong biometrics are
  /// enrolled or biometric hardware is unavailable.
  biometricUnavailable,

  /// The customer canceled the biometric prompt or the caller canceled the
  /// in-flight request via Dio `CancelToken`.
  userCancelled,

  /// No foreground `FragmentActivity` was attached, or the Android activity
  /// was recreated while a biometric prompt was pending.
  activityUnavailable,

  /// The banking backend rejected the submitted proof or denied authorization.
  serverDenied,

  /// A conservative fallback when the platform cannot reliably distinguish the
  /// underlying failure cause.
  internalError,
}

/// Recommended user and application recovery step for a
/// [BankingSecurityException].
enum RecommendedNextAction {
  /// Stop the current banking action immediately and do not downgrade checks.
  blockAction,

  /// Retry the operation after a short backoff if it has not been submitted.
  retryWithBackoff,

  /// Request a fresh server-issued challenge and repeat customer confirmation
  /// if needed.
  requestFreshChallenge,

  /// Query the bank for the status of the original payment or operation using
  /// its idempotency key before allowing any retry.
  checkTransactionStatus,

  /// Route the customer through the bank's independent out-of-band account
  /// and device recovery workflow.
  startAccountRecovery,

  /// Start an explicitly bank-authorized device re-enrollment workflow.
  reEnrollDevice,

  /// Instruct the customer to install, enable, or update Google Play Services
  /// and the Google Play Store from official sources.
  promptUserUpdatePlayServices,

  /// Guide the customer to enroll strong device biometrics or use the bank's
  /// approved server-verified step-up alternative.
  promptUserBiometricSetup,

  /// Fix the app's build-time or flavor security configuration before release.
  fixConfiguration,

  /// Advise the customer to contact bank support if the problem persists.
  contactSupport,
}

/// Typed security exception thrown by `BankingSecurity` and its pinned Dio
/// adapter.
///
/// All fields are safe to log and display to diagnostics without exposing
/// credentials, raw Play Integrity tokens, signatures, challenges, or customer
/// records.
@immutable
final class BankingSecurityException implements Exception {
  /// Creates a typed [BankingSecurityException] with a stable [code], a safe
  /// non-sensitive [message], and a [recommendedAction].
  const BankingSecurityException({
    required this.code,
    required this.message,
    required this.recommendedAction,
    this.isRetryable = false,
    this.platformDetailCode,
  });

  /// Stable error category identifying what failed.
  final BankingSecurityErrorCode code;

  /// Human-readable diagnostic summary free of secrets and raw proof data.
  final String message;

  /// Conservative recovery guidance for the host banking application.
  final RecommendedNextAction recommendedAction;

  /// Whether retrying the operation (after verifying idempotency if already
  /// sent) is expected to have a chance of succeeding.
  final bool isRetryable;

  /// Optional opaque platform error code (such as a numeric Play Integrity
  /// status code) safe for operational telemetry.
  final String? platformDetailCode;

  @override
  String toString() {
    final detail = platformDetailCode == null
        ? ''
        : ', platformDetailCode: $platformDetailCode';
    return 'BankingSecurityException('
        'code: ${code.name}, '
        'recommendedAction: ${recommendedAction.name}, '
        'isRetryable: $isRetryable'
        '$detail, '
        'message: $message)';
  }

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is BankingSecurityException &&
          runtimeType == other.runtimeType &&
          code == other.code &&
          message == other.message &&
          recommendedAction == other.recommendedAction &&
          isRetryable == other.isRetryable &&
          platformDetailCode == other.platformDetailCode;

  @override
  int get hashCode => Object.hash(
    code,
    message,
    recommendedAction,
    isRetryable,
    platformDetailCode,
  );
}
