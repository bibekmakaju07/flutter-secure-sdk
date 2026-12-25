import 'package:flutter/foundation.dart' show kReleaseMode;
import 'package:flutter_banking_security/flutter_banking_security.dart';

/// Build-time flavor configuration separating `staging` test fixtures from
/// `production` release settings.
///
/// In production (`--dart-define=BANKING_ENV=production` or any release build),
/// callers MUST inject real bank-controlled values via `--dart-define`:
/// - `PROD_BANK_HOST`
/// - `PROD_SPKI_PIN_ACTIVE`
/// - `PROD_SPKI_PIN_BACKUP`
/// - `PROD_PLAY_CLOUD_PROJECT`
///
/// Leaving any production setting empty or using placeholders causes
/// [BankingSecurity] to fail closed with
/// [BankingSecurityErrorCode.invalidConfiguration].
final class ExampleFlavorConfig {
  ExampleFlavorConfig._({
    required this.flavorLabel,
    required this.baseUrl,
    required this.securityConfig,
    required this.allowLocalMockBank,
  });

  /// Human-readable active flavor label.
  final String flavorLabel;

  /// Base HTTPS URL for the active banking flavor.
  final String baseUrl;

  /// Security configuration passed to [BankingSecurity].
  final BankingSecurityConfig securityConfig;

  /// Whether the strictly non-release local mock bank simulator may run.
  final bool allowLocalMockBank;

  /// Synthetic test-only SPKI pins used strictly in the local staging demo.
  /// These synthetic digests do not belong to any live banking domain.
  static const String _stagingSyntheticPrimaryPin =
      'sha256/47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';
  static const String _stagingSyntheticBackupPin =
      'sha256/n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=';

  /// Loads the active flavor configuration from compile-time `--dart-define`
  /// environment variables.
  static ExampleFlavorConfig load() {
    const envName = String.fromEnvironment(
      'BANKING_ENV',
      defaultValue: 'staging',
    );
    final isProduction = kReleaseMode || envName == 'production';

    if (isProduction) {
      const prodHost = String.fromEnvironment('PROD_BANK_HOST');
      const activePin = String.fromEnvironment('PROD_SPKI_PIN_ACTIVE');
      const backupPin = String.fromEnvironment('PROD_SPKI_PIN_BACKUP');
      const cloudProjectNumber = int.fromEnvironment('PROD_PLAY_CLOUD_PROJECT');

      return ExampleFlavorConfig._(
        flavorLabel: 'production',
        baseUrl: prodHost.isEmpty
            ? 'https://unconfigured.invalid'
            : 'https://$prodHost',
        allowLocalMockBank: false,
        securityConfig: BankingSecurityConfig(
          environment: BankingSecurityEnvironment.production,
          playIntegrity: const PlayIntegrityConfig(
            cloudProjectNumber: cloudProjectNumber,
          ),
          pinning: PinningPolicy(
            hosts: prodHost.isEmpty
                ? const <PinnedHostPolicy>[]
                : <PinnedHostPolicy>[
                    PinnedHostPolicy(
                      host: prodHost,
                      sha256Pins: <String>[
                        if (activePin.isNotEmpty) activePin,
                        if (backupPin.isNotEmpty) backupPin,
                      ],
                    ),
                  ],
          ),
        ),
      );
    }

    return ExampleFlavorConfig._(
      flavorLabel: 'staging (synthetic local fixtures)',
      baseUrl: 'https://staging-bank.example',
      allowLocalMockBank: true,
      securityConfig: BankingSecurityConfig(
        environment: BankingSecurityEnvironment.staging,
        playIntegrity: const PlayIntegrityConfig(
          // Synthetic staging project number for local demo only.
          cloudProjectNumber: 900100200300,
        ),
        pinning: PinningPolicy(
          hosts: <PinnedHostPolicy>[
            PinnedHostPolicy(
              host: 'staging-bank.example',
              sha256Pins: const <String>[
                _stagingSyntheticPrimaryPin,
                _stagingSyntheticBackupPin,
              ],
            ),
          ],
        ),
      ),
    );
  }
}
