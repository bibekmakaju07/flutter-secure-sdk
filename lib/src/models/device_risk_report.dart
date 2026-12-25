import 'package:meta/meta.dart';

/// Tri-state outcome for an advisory local device risk signal.
enum RiskSignalState {
  /// One or more heuristics for this signal matched locally.
  detected,

  /// The check ran and did not observe the signal. On a compromised endpoint,
  /// hiding tools can still cause this state.
  notDetected,

  /// The check could not complete because of OS version limits, SELinux
  /// restrictions, or unavailable system state. Never treat `unknown` as safe.
  unknown,
}

/// Individual advisory finding included in a [DeviceRiskReport].
@immutable
final class RiskSignalFinding {
  /// Creates an immutable [RiskSignalFinding].
  const RiskSignalFinding({
    required this.id,
    required this.state,
    required this.detail,
  });

  /// Stable identifier for the heuristic check (for example `su_paths`).
  final String id;

  /// Observed tri-state result for this check.
  final RiskSignalState state;

  /// Safe, non-sensitive summary explaining what was observed or why the check
  /// returned `unknown`.
  final String detail;

  @override
  String toString() =>
      'RiskSignalFinding(id: $id, state: ${state.name}, detail: $detail)';
}

/// Structured, advisory report of local rooting, emulation, debugger,
/// installer, signing-identity, and runtime tampering signals.
///
/// This report intentionally omits any `isSafe` or `isRooted` boolean because
/// a locally computed flag inside an attacker-controlled process must never
/// authorize banking access or skip server-verified proofs.
@immutable
final class DeviceRiskReport {
  /// Creates an immutable [DeviceRiskReport].
  DeviceRiskReport({
    required this.collectedAtUtc,
    required this.suBinaryAndRootArtifacts,
    required this.readWriteSystemPartition,
    required this.emulatorIndicators,
    required this.debuggerAttached,
    required this.debuggableBuild,
    required this.runtimeTamperingIndicators,
    required this.installerLooksLikePlayStore,
    required this.androidApiLevel,
    required List<RiskSignalFinding> findings,
    this.installerPackageName,
    this.signingCertificateSha256,
  }) : findings = List<RiskSignalFinding>.unmodifiable(findings);

  /// UTC timestamp when the native collector captured these signals.
  final DateTime collectedAtUtc;

  /// Presence of `su` binaries, root manager artifacts, or `test-keys` tags.
  final RiskSignalState suBinaryAndRootArtifacts;

  /// Whether `/proc/mounts` shows system partitions mounted read-write.
  /// Returns [RiskSignalState.unknown] when SELinux blocks reading mounts.
  final RiskSignalState readWriteSystemPartition;

  /// Heuristic emulator indicators derived from `Build` properties and QEMU
  /// artifacts. May false-positive on virtualized desktop runtimes.
  final RiskSignalState emulatorIndicators;

  /// Whether a Java/JDWP debugger or non-zero native `TracerPid` was detected.
  final RiskSignalState debuggerAttached;

  /// Whether `ApplicationInfo.FLAG_DEBUGGABLE` is enabled on this build.
  final RiskSignalState debuggableBuild;

  /// Presence of known hooking frameworks (such as Frida or Xposed) in
  /// readable process memory maps or stack frames.
  final RiskSignalState runtimeTamperingIndicators;

  /// Advisory initiating/installing package name reported by Android
  /// `PackageManager`, if available. Can be spoofed and does not prove Google
  /// Play origin.
  final String? installerPackageName;

  /// Whether [installerPackageName] equals `com.android.vending`.
  ///
  /// Advisory only: installer metadata can be forged (for example with
  /// `adb install -i com.android.vending`) and never substitutes for
  /// server-verified Play Integrity verdicts.
  final RiskSignalState installerLooksLikePlayStore;

  /// Lowercase hex SHA-256 digest of the app's primary Android APK signing
  /// certificate, if readable. A valid APK signature alone does not rule out
  /// runtime manipulation.
  final String? signingCertificateSha256;

  /// Android `Build.VERSION.SDK_INT` reported by the device.
  final int androidApiLevel;

  /// Detailed list of individual check outcomes.
  final List<RiskSignalFinding> findings;

  /// Converts only approved minimal advisory risk indicators to a JSON-safe
  /// map suitable for backend risk telemetry.
  ///
  /// Never use these indicators on the server to bypass mandatory Play
  /// Integrity or hardware key signature verification.
  Map<String, Object?> toAdvisoryTelemetryMap() => <String, Object?>{
    'collectedAtUtc': collectedAtUtc.toUtc().toIso8601String(),
    'androidApiLevel': androidApiLevel,
    'suBinaryAndRootArtifacts': suBinaryAndRootArtifacts.name,
    'readWriteSystemPartition': readWriteSystemPartition.name,
    'emulatorIndicators': emulatorIndicators.name,
    'debuggerAttached': debuggerAttached.name,
    'debuggableBuild': debuggableBuild.name,
    'runtimeTamperingIndicators': runtimeTamperingIndicators.name,
    'installerLooksLikePlayStore': installerLooksLikePlayStore.name,
  };

  @override
  String toString() =>
      'DeviceRiskReport('
      'collectedAtUtc: ${collectedAtUtc.toUtc().toIso8601String()}, '
      'androidApiLevel: $androidApiLevel, '
      'suBinaryAndRootArtifacts: ${suBinaryAndRootArtifacts.name}, '
      'emulatorIndicators: ${emulatorIndicators.name}, '
      'debuggerAttached: ${debuggerAttached.name}, '
      'runtimeTamperingIndicators: ${runtimeTamperingIndicators.name})';
}
