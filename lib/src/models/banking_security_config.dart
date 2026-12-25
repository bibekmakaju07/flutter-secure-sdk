import 'package:meta/meta.dart';

/// Deployment environment controlling fail-closed validation and key alias
/// isolation.
enum BankingSecurityEnvironment {
  /// Non-production integration, QA, or local mock-server environment.
  staging,

  /// Customer-facing Play-distributed production banking environment.
  ///
  /// Production enforces strict fail-closed configuration checks: at least two
  /// distinct bank-controlled SPKI pins per host, no placeholder pins or
  /// placeholder Cloud project numbers, no loopback or `.test`/`.example`
  /// hosts, and no custom test trust anchors.
  production,
}

/// Hardware key protection preference when generating a new Android Keystore
/// EC P-256 signing key during device registration.
///
/// Local preferences are advisory requests to Android Keystore. The banking
/// backend must independently verify the X.509 key attestation certificate
/// chain to enforce actual hardware security levels.
enum KeyProtectionPreference {
  /// Attempts StrongBox hardware backing on Android 9+ (API 28+) and falls
  /// back to the Trusted Execution Environment (TEE) when StrongBox is
  /// unavailable.
  teeOrStrongBox,

  /// Requests Trusted Execution Environment (TEE) hardware backing across
  /// Android 8.1+ (API 27+).
  teeRequired,
}

/// TLS pinning policy for a single approved HTTPS banking origin.
@immutable
final class PinnedHostPolicy {
  /// Creates a pinning policy for an exact HTTPS [host] and [port].
  ///
  /// Supply [sha256Pins] as `sha256/<StandardBase64Of32ByteSpkiDigest>` values
  /// computed over the DER-encoded SubjectPublicKeyInfo (never the full leaf
  /// certificate). Exact host matching is enforced by default
  /// ([allowSubdomains] is `false`).
  PinnedHostPolicy({
    required this.host,
    required List<String> sha256Pins,
    this.port = 443,
    this.allowSubdomains = false,
  }) : sha256Pins = List<String>.unmodifiable(sha256Pins);

  /// Exact canonical lowercase hostname (for example `api.bank.example`).
  ///
  /// Schemes, paths, ports, userinfo, and wildcard characters are rejected.
  final String host;

  /// Approved HTTPS TCP port, defaulting to `443`.
  final int port;

  /// Approved SHA-256 SubjectPublicKeyInfo pins in `sha256/<Base64>` format.
  ///
  /// Production configurations require at least two distinct bank-controlled
  /// pins (active plus backup) per host.
  final List<String> sha256Pins;

  /// Whether direct subdomains of [host] inherit this pin policy.
  ///
  /// Defaults to `false` so only exact approved hosts are accepted.
  final bool allowSubdomains;

  @override
  String toString() =>
      'PinnedHostPolicy(host: $host, port: $port, pinCount: ${sha256Pins.length}, '
      'allowSubdomains: $allowSubdomains)';

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    if (other is! PinnedHostPolicy) return false;
    if (host != other.host ||
        port != other.port ||
        allowSubdomains != other.allowSubdomains ||
        sha256Pins.length != other.sha256Pins.length) {
      return false;
    }
    for (var i = 0; i < sha256Pins.length; i++) {
      if (sha256Pins[i] != other.sha256Pins[i]) return false;
    }
    return true;
  }

  @override
  int get hashCode =>
      Object.hash(host, port, allowSubdomains, Object.hashAll(sha256Pins));
}

/// Complete host allowlist and bounded transport settings for the native
/// OkHttp-backed pinned Dio adapter.
@immutable
final class PinningPolicy {
  /// Creates a [PinningPolicy] governing which HTTPS origins the pinned Dio
  /// adapter may contact and the maximum request/response body sizes allowed.
  ///
  /// Automatic HTTP redirects are always disabled on protected calls and
  /// cannot be enabled through configuration.
  PinningPolicy({
    required List<PinnedHostPolicy> hosts,
    this.maxRequestBodyBytes = 10 * 1024 * 1024,
    this.maxResponseBodyBytes = 10 * 1024 * 1024,
  }) : hosts = List<PinnedHostPolicy>.unmodifiable(hosts);

  /// Explicit per-flavor allowlist of approved banking hosts and SPKI pins.
  final List<PinnedHostPolicy> hosts;

  /// Maximum outbound request body size in bytes before failing locally.
  ///
  /// Defaults to 10 MiB to bound memory usage across the platform bridge.
  final int maxRequestBodyBytes;

  /// Maximum inbound response body size in bytes before aborting the download.
  ///
  /// Defaults to 10 MiB to protect app memory on untrusted or large responses.
  final int maxResponseBodyBytes;

  @override
  String toString() =>
      'PinningPolicy(hostCount: ${hosts.length}, '
      'maxRequestBodyBytes: $maxRequestBodyBytes, '
      'maxResponseBodyBytes: $maxResponseBodyBytes)';
}

/// Configuration for Google Play Integrity Standard API provider preparation
/// and bounded transient error retries.
@immutable
final class PlayIntegrityConfig {
  /// Creates a [PlayIntegrityConfig] using only the public Google Cloud
  /// [cloudProjectNumber] linked to the Play Console app.
  ///
  /// Never place Google service-account credentials, decryption keys, or
  /// verdict-signing secrets inside the mobile application.
  const PlayIntegrityConfig({
    required this.cloudProjectNumber,
    this.maxTransientRetries = 2,
    this.initialRetryDelay = const Duration(milliseconds: 250),
    this.maxRetryDelay = const Duration(seconds: 2),
  });

  /// Public Google Cloud project number linked to Play Integrity in Play
  /// Console.
  final int cloudProjectNumber;

  /// Maximum bounded retry attempts on transient Play Integrity errors
  /// (`0` through `3`), always bounded by the remaining challenge lifetime.
  final int maxTransientRetries;

  /// Base backoff duration before the first transient Play Integrity retry.
  final Duration initialRetryDelay;

  /// Maximum backoff duration between transient Play Integrity retries.
  final Duration maxRetryDelay;

  @override
  String toString() =>
      'PlayIntegrityConfig(cloudProjectNumber: $cloudProjectNumber, '
      'maxTransientRetries: $maxTransientRetries)';
}

/// Top-level immutable configuration passed to `BankingSecurity`.
@immutable
final class BankingSecurityConfig {
  /// Creates a [BankingSecurityConfig] for a single app flavor and environment.
  ///
  /// [debugTestTrustAnchorsPem] is accepted only in non-release
  /// [BankingSecurityEnvironment.staging] runs for controlled local TLS tests.
  /// Supplying it in [BankingSecurityEnvironment.production] or any Flutter
  /// release build fails closed with
  /// [BankingSecurityErrorCode.invalidConfiguration].
  BankingSecurityConfig({
    required this.environment,
    required this.playIntegrity,
    required this.pinning,
    this.keyProtectionPreference = KeyProtectionPreference.teeOrStrongBox,
    List<String> debugTestTrustAnchorsPem = const <String>[],
  }) : debugTestTrustAnchorsPem = List<String>.unmodifiable(
         debugTestTrustAnchorsPem,
       );

  /// Target environment (`staging` or `production`).
  final BankingSecurityEnvironment environment;

  /// Public Play Integrity Standard API settings.
  final PlayIntegrityConfig playIntegrity;

  /// Approved banking origins, SPKI pins, and bounded body limits.
  final PinningPolicy pinning;

  /// Advisory hardware protection preference when enrolling new device keys.
  final KeyProtectionPreference keyProtectionPreference;

  /// PEM-encoded test CA certificates used strictly in non-production staging
  /// and automated TLS tests. Never allowed in production or release builds.
  final List<String> debugTestTrustAnchorsPem;

  @override
  String toString() =>
      'BankingSecurityConfig(environment: ${environment.name}, '
      'playIntegrity: $playIntegrity, pinning: $pinning, '
      'keyProtectionPreference: ${keyProtectionPreference.name}, '
      'debugTestTrustAnchorCount: ${debugTestTrustAnchorsPem.length})';
}
