import 'package:flutter_banking_security/flutter_banking_security.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets(
    'readDeviceRiskSignals returns structured advisory report on Android',
    (WidgetTester tester) async {
      final security = BankingSecurity(
        config: BankingSecurityConfig(
          environment: BankingSecurityEnvironment.staging,
          playIntegrity: const PlayIntegrityConfig(
            cloudProjectNumber: 900100200300,
          ),
          pinning: PinningPolicy(
            hosts: <PinnedHostPolicy>[
              PinnedHostPolicy(
                host: 'staging-bank.example',
                sha256Pins: const <String>[
                  'sha256/47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
                  'sha256/n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=',
                ],
              ),
            ],
          ),
        ),
      );

      try {
        final report = await security.readDeviceRiskSignals();
        expect(report.androidApiLevel, greaterThanOrEqualTo(27));
        expect(report.findings, isNotEmpty);
      } finally {
        await security.close();
      }
    },
  );
}
