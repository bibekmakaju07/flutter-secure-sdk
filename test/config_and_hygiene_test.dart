import 'dart:typed_data';

import 'package:flutter_banking_security/flutter_banking_security.dart';
import 'package:flutter_banking_security/src/bridge/banking_security_bridge.dart';
import 'package:flutter_test/flutter_test.dart';

const String _validPinA = 'sha256/47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';
const String _validPinB = 'sha256/n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=';
const String _placeholderPin =
    'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

final class _UnsupportedPlatformBridge implements BankingSecurityBridge {
  @override
  bool get isSupportedPlatform => false;

  @override
  Future<void> cancelHttpRequest(String requestId) async {}

  @override
  Future<void> closeInstance(String clientHandle) async {}

  @override
  Future<void> configurePinnedClient({
    required String clientHandle,
    required BankingSecurityConfig config,
  }) async => throw UnimplementedError();

  @override
  Future<DeviceRegistrationProof> createDeviceRegistrationProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required DeviceRegistrationRequest request,
  }) => throw UnimplementedError();

  @override
  Future<DeviceResetProof> createDeviceResetProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required DeviceResetRequest request,
  }) => throw UnimplementedError();

  @override
  Future<LoginProof> createLoginProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required LoginProofRequest request,
  }) => throw UnimplementedError();

  @override
  Future<SessionRefreshProof> createSessionRefreshProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required SessionRefreshRequest request,
  }) => throw UnimplementedError();

  @override
  Future<TransactionProof> createTransactionProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required TransactionProofRequest request,
  }) => throw UnimplementedError();

  @override
  Future<NativePinnedHttpResponse> executePinnedHttpRequest(
    NativePinnedHttpRequest request,
  ) => throw UnimplementedError();

  @override
  Future<void> preparePlayIntegrity({
    required String clientHandle,
    required PlayIntegrityConfig config,
  }) => throw UnimplementedError();

  @override
  Future<DeviceRiskReport> readDeviceRiskSignals() =>
      throw UnimplementedError();
}

void main() {
  group('Configuration fail-closed validation', () {
    test('rejects missing host policies', () {
      expect(
        () => BankingSecurity.forTesting(
          config: BankingSecurityConfig(
            environment: BankingSecurityEnvironment.staging,
            playIntegrity: const PlayIntegrityConfig(
              cloudProjectNumber: 900100200300,
            ),
            pinning: PinningPolicy(hosts: const <PinnedHostPolicy>[]),
          ),
          bridge: _UnsupportedPlatformBridge(),
        ),
        throwsA(
          isA<BankingSecurityException>().having(
            (e) => e.code,
            'code',
            BankingSecurityErrorCode.invalidConfiguration,
          ),
        ),
      );
    });

    test(
      'production fails closed on single pin, duplicate pins, placeholder pin, placeholder project, loopback host, or test CA',
      () {
        BankingSecurityConfig makeProd({
          int cloudProject = 987654321098,
          String host = 'api.synthetic-bank.org',
          List<String> pins = const <String>[_validPinA, _validPinB],
          List<String> testCas = const <String>[],
        }) {
          return BankingSecurityConfig(
            environment: BankingSecurityEnvironment.production,
            playIntegrity: PlayIntegrityConfig(
              cloudProjectNumber: cloudProject,
            ),
            pinning: PinningPolicy(
              hosts: <PinnedHostPolicy>[
                PinnedHostPolicy(host: host, sha256Pins: pins),
              ],
            ),
            debugTestTrustAnchorsPem: testCas,
          );
        }

        // Valid production config passes construction
        final ok = BankingSecurity.forTesting(
          config: makeProd(),
          bridge: _UnsupportedPlatformBridge(),
          isReleaseBuild: true,
        );
        expect(ok.isClosed, isFalse);

        // Single pin rejected
        expect(
          () => BankingSecurity.forTesting(
            config: makeProd(pins: const <String>[_validPinA]),
            bridge: _UnsupportedPlatformBridge(),
          ),
          throwsA(
            isA<BankingSecurityException>().having(
              (e) => e.code,
              'code',
              BankingSecurityErrorCode.invalidConfiguration,
            ),
          ),
        );

        // Duplicate identical pins rejected (backup must be distinct)
        expect(
          () => BankingSecurity.forTesting(
            config: makeProd(pins: const <String>[_validPinA, _validPinA]),
            bridge: _UnsupportedPlatformBridge(),
          ),
          throwsA(
            isA<BankingSecurityException>().having(
              (e) => e.code,
              'code',
              BankingSecurityErrorCode.invalidConfiguration,
            ),
          ),
        );

        // Placeholder pin rejected
        expect(
          () => BankingSecurity.forTesting(
            config: makeProd(pins: const <String>[_placeholderPin, _validPinB]),
            bridge: _UnsupportedPlatformBridge(),
          ),
          throwsA(
            isA<BankingSecurityException>().having(
              (e) => e.code,
              'code',
              BankingSecurityErrorCode.invalidConfiguration,
            ),
          ),
        );

        // Placeholder cloud project number rejected
        expect(
          () => BankingSecurity.forTesting(
            config: makeProd(cloudProject: 123456789012),
            bridge: _UnsupportedPlatformBridge(),
          ),
          throwsA(
            isA<BankingSecurityException>().having(
              (e) => e.code,
              'code',
              BankingSecurityErrorCode.invalidConfiguration,
            ),
          ),
        );

        // Reserved test/example domain rejected in production
        expect(
          () => BankingSecurity.forTesting(
            config: makeProd(host: 'api.bank.example'),
            bridge: _UnsupportedPlatformBridge(),
          ),
          throwsA(
            isA<BankingSecurityException>().having(
              (e) => e.code,
              'code',
              BankingSecurityErrorCode.invalidConfiguration,
            ),
          ),
        );

        // Debug test trust anchors rejected in production AND release mode
        const fakePem =
            '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----';
        expect(
          () => BankingSecurity.forTesting(
            config: makeProd(testCas: const <String>[fakePem]),
            bridge: _UnsupportedPlatformBridge(),
          ),
          throwsA(
            isA<BankingSecurityException>().having(
              (e) => e.code,
              'code',
              BankingSecurityErrorCode.invalidConfiguration,
            ),
          ),
        );
        expect(
          () => BankingSecurity.forTesting(
            config: BankingSecurityConfig(
              environment: BankingSecurityEnvironment.staging,
              playIntegrity: const PlayIntegrityConfig(
                cloudProjectNumber: 987654321098,
              ),
              pinning: PinningPolicy(
                hosts: <PinnedHostPolicy>[
                  PinnedHostPolicy(
                    host: 'api.synthetic-bank.org',
                    sha256Pins: const <String>[_validPinA, _validPinB],
                  ),
                ],
              ),
              debugTestTrustAnchorsPem: const <String>[fakePem],
            ),
            bridge: _UnsupportedPlatformBridge(),
            isReleaseBuild: true,
          ),
          throwsA(
            isA<BankingSecurityException>().having(
              (e) => e.code,
              'code',
              BankingSecurityErrorCode.invalidConfiguration,
            ),
          ),
        );
      },
    );
  });

  group('Unsupported platform errors', () {
    test(
      'returns explicit unsupportedPlatform error on non-Android platforms',
      () async {
        final security = BankingSecurity.forTesting(
          config: BankingSecurityConfig(
            environment: BankingSecurityEnvironment.staging,
            playIntegrity: const PlayIntegrityConfig(
              cloudProjectNumber: 900100200300,
            ),
            pinning: PinningPolicy(
              hosts: <PinnedHostPolicy>[
                PinnedHostPolicy(
                  host: 'staging-bank.example',
                  sha256Pins: const <String>[_validPinA],
                ),
              ],
            ),
          ),
          bridge: _UnsupportedPlatformBridge(),
        );

        expect(
          () => security.createPinnedDioAdapter(),
          throwsA(
            isA<BankingSecurityException>().having(
              (e) => e.code,
              'code',
              BankingSecurityErrorCode.unsupportedPlatform,
            ),
          ),
        );
        await expectLater(
          () => security.preparePlayIntegrity(),
          throwsA(
            isA<BankingSecurityException>().having(
              (e) => e.code,
              'code',
              BankingSecurityErrorCode.unsupportedPlatform,
            ),
          ),
        );
        await expectLater(
          () => security.readDeviceRiskSignals(),
          throwsA(
            isA<BankingSecurityException>().having(
              (e) => e.code,
              'code',
              BankingSecurityErrorCode.unsupportedPlatform,
            ),
          ),
        );
      },
    );
  });

  group('Zero-leak log and stringification redaction', () {
    test(
      'proof models and requests redact raw signatures, tokens, challenges, and cert chains',
      () {
        const secretChallenge = 'SECRET_CHALLENGE_XYZ_999';
        const secretToken = 'SECRET_PLAY_INTEGRITY_JWT_ABC_888';
        const secretSignature = 'SECRET_ECDSA_SIG_DEF_777';
        const secretCert = 'SECRET_X509_LEAF_CERT_666';

        final regReq = DeviceRegistrationRequest(
          operationId: 'op_1',
          accountBindingId: 'acct_1',
          challenge: secretChallenge,
          attestationChallengeBytes: Uint8List(32),
          expiresAtUtc: DateTime.utc(2027),
          intendedAction: 'POST /v1/devices/register/complete',
        );
        final regProof = DeviceRegistrationProof(
          protocolVersion: ProofProtocol.version,
          operationId: 'op_1',
          keyReference: 'key_1',
          certificateChainBase64: const <String>[secretCert],
          signatureBase64: secretSignature,
          playIntegrityToken: secretToken,
          requestHashBase64Url: 'hash123',
          advisoryKeySecurityLevel:
              KeySecurityLevelAdvisory.trustedExecutionEnvironment,
          biometricBoundKey: false,
          issuedAtUtc: DateTime.utc(2026),
        );
        final loginProof = LoginProof(
          protocolVersion: ProofProtocol.version,
          operationId: 'op_2',
          keyReference: 'key_1',
          signatureBase64: secretSignature,
          playIntegrityToken: secretToken,
          requestHashBase64Url: 'hash123',
          biometricCryptoVerifiedLocally: false,
          issuedAtUtc: DateTime.utc(2026),
        );
        final refreshProof = SessionRefreshProof(
          protocolVersion: ProofProtocol.version,
          operationId: 'op_3',
          sessionId: 'sess_1',
          keyReference: 'key_1',
          signatureBase64: secretSignature,
          playIntegrityToken: secretToken,
          requestHashBase64Url: 'hash123',
          issuedAtUtc: DateTime.utc(2026),
        );
        final txProof = TransactionProof(
          protocolVersion: ProofProtocol.version,
          operationId: 'op_4',
          idempotencyKey: 'idem_1',
          keyReference: 'key_1',
          signatureBase64: secretSignature,
          playIntegrityToken: secretToken,
          requestHashBase64Url: 'hash123',
          usedBiometricCryptoObject: true,
          issuedAtUtc: DateTime.utc(2026),
        );
        final resetProof = DeviceResetProof(
          protocolVersion: ProofProtocol.version,
          operationId: 'op_5',
          keyReference: 'key_1',
          signatureBase64: secretSignature,
          playIntegrityToken: secretToken,
          requestHashBase64Url: 'hash123',
          issuedAtUtc: DateTime.utc(2026),
        );

        final rendered = <String>[
          regReq.toString(),
          regProof.toString(),
          loginProof.toString(),
          refreshProof.toString(),
          txProof.toString(),
          resetProof.toString(),
        ].join('\n');

        expect(rendered, isNot(contains(secretChallenge)));
        expect(rendered, isNot(contains(secretToken)));
        expect(rendered, isNot(contains(secretSignature)));
        expect(rendered, isNot(contains(secretCert)));
        expect(rendered, contains('<redacted>'));
      },
    );
  });
}
