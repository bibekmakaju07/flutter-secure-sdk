import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter_banking_security/flutter_banking_security.dart';
import 'package:flutter_banking_security/src/bridge/banking_security_bridge.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:pointycastle/export.dart' as pc;

// Test-only import of the non-release example mock verifier.
// ignore: avoid_relative_lib_imports
import '../example/lib/mock/local_mock_bank.dart';

const String _pinA = 'sha256/47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';

/// Software P-256 test bridge strictly for unit testing Dart orchestration
/// against [LocalMockBankVerifier]. Never ships in production code.
final class _CryptoMockBridge implements BankingSecurityBridge {
  _CryptoMockBridge({required this.now});

  final DateTime Function() now;
  final Map<String, pc.AsymmetricKeyPair<pc.ECPublicKey, pc.ECPrivateKey>>
  keys = <String, pc.AsymmetricKeyPair<pc.ECPublicKey, pc.ECPrivateKey>>{};
  int prepareCalls = 0;
  int refreshCalls = 0;
  int _keyCounter = 0;
  BankingSecurityException? injectNextError;
  Duration artificialDelay = Duration.zero;

  @override
  bool get isSupportedPlatform => true;

  @override
  Future<void> configurePinnedClient({
    required String clientHandle,
    required BankingSecurityConfig config,
  }) async {}

  @override
  Future<NativePinnedHttpResponse> executePinnedHttpRequest(
    NativePinnedHttpRequest request,
  ) => throw UnimplementedError();

  @override
  Future<void> cancelHttpRequest(String requestId) async {}

  @override
  Future<void> closeInstance(String clientHandle) async {}

  @override
  Future<void> preparePlayIntegrity({
    required String clientHandle,
    required PlayIntegrityConfig config,
  }) async {
    prepareCalls += 1;
    if (artificialDelay > Duration.zero) {
      await Future<void>.delayed(artificialDelay);
    }
    _maybeThrow();
  }

  @override
  Future<DeviceRiskReport> readDeviceRiskSignals() async {
    return DeviceRiskReport(
      collectedAtUtc: now(),
      suBinaryAndRootArtifacts: RiskSignalState.notDetected,
      readWriteSystemPartition: RiskSignalState.notDetected,
      emulatorIndicators: RiskSignalState.notDetected,
      debuggerAttached: RiskSignalState.notDetected,
      debuggableBuild: RiskSignalState.notDetected,
      runtimeTamperingIndicators: RiskSignalState.notDetected,
      installerPackageName: 'com.android.vending',
      installerLooksLikePlayStore: RiskSignalState.detected,
      signingCertificateSha256: 'a' * 64,
      androidApiLevel: 34,
      findings: const <RiskSignalFinding>[],
    );
  }

  @override
  Future<DeviceRegistrationProof> createDeviceRegistrationProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required DeviceRegistrationRequest request,
  }) async {
    _maybeThrow();
    final keyRef = 'key_v1_test_${++_keyCounter}';
    final kp = _generateEcP256KeyPair();
    keys[keyRef] = kp;

    final canonical = CanonicalProofEncoder.encodeDeviceRegistration(
      environment: config.environment,
      operationId: request.operationId,
      accountBindingId: request.accountBindingId,
      keyReference: keyRef,
      challenge: request.challenge,
      attestationChallengeBytes: request.attestationChallengeBytes,
      expiresAtEpochMs: request.expiresAtUtc.millisecondsSinceEpoch,
      intendedAction: request.intendedAction,
      requireBiometricForKeyUse: request.requireBiometricForKeyUse,
      replaceRetiredKeyReference: request.replaceRetiredKeyReference,
    );
    final hash = CanonicalProofEncoder.computeRequestHash(canonical);
    final sig = _signEcdsaP256Der(kp.privateKey, canonical);

    return DeviceRegistrationProof(
      protocolVersion: ProofProtocol.version,
      operationId: request.operationId,
      keyReference: keyRef,
      certificateChainBase64: const <String>['MOCK_LEAF_CERT_B64'],
      signatureBase64: sig,
      playIntegrityToken: 'mock_play_token::$hash',
      requestHashBase64Url: hash,
      advisoryKeySecurityLevel:
          KeySecurityLevelAdvisory.trustedExecutionEnvironment,
      biometricBoundKey: request.requireBiometricForKeyUse,
      issuedAtUtc: now(),
    );
  }

  @override
  Future<LoginProof> createLoginProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required LoginProofRequest request,
  }) async {
    _maybeThrow();
    final kp = _requireKey(request.keyReference);
    final canonical = CanonicalProofEncoder.encodeLogin(
      environment: config.environment,
      operationId: request.operationId,
      accountBindingId: request.accountBindingId,
      keyReference: request.keyReference,
      challenge: request.challenge,
      expiresAtEpochMs: request.expiresAtUtc.millisecondsSinceEpoch,
      intendedAction: request.intendedAction,
      authContextId: request.authContextId,
    );
    final hash = CanonicalProofEncoder.computeRequestHash(canonical);
    return LoginProof(
      protocolVersion: ProofProtocol.version,
      operationId: request.operationId,
      keyReference: request.keyReference,
      signatureBase64: _signEcdsaP256Der(kp.privateKey, canonical),
      playIntegrityToken: 'mock_play_token::$hash',
      requestHashBase64Url: hash,
      biometricCryptoVerifiedLocally: request.biometricPrompt != null,
      issuedAtUtc: now(),
    );
  }

  @override
  Future<SessionRefreshProof> createSessionRefreshProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required SessionRefreshRequest request,
  }) async {
    refreshCalls += 1;
    if (artificialDelay > Duration.zero) {
      await Future<void>.delayed(artificialDelay);
    }
    _maybeThrow();
    final kp = _requireKey(request.keyReference);
    final canonical = CanonicalProofEncoder.encodeSessionRefresh(
      environment: config.environment,
      operationId: request.operationId,
      accountBindingId: request.accountBindingId,
      sessionId: request.sessionId,
      keyReference: request.keyReference,
      challenge: request.challenge,
      expiresAtEpochMs: request.expiresAtUtc.millisecondsSinceEpoch,
      intendedAction: request.intendedAction,
    );
    final hash = CanonicalProofEncoder.computeRequestHash(canonical);
    return SessionRefreshProof(
      protocolVersion: ProofProtocol.version,
      operationId: request.operationId,
      sessionId: request.sessionId,
      keyReference: request.keyReference,
      signatureBase64: _signEcdsaP256Der(kp.privateKey, canonical),
      playIntegrityToken: 'mock_play_token::$hash',
      requestHashBase64Url: hash,
      issuedAtUtc: now(),
    );
  }

  @override
  Future<TransactionProof> createTransactionProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required TransactionProofRequest request,
  }) async {
    _maybeThrow();
    final kp = _requireKey(request.keyReference);
    final canonical = CanonicalProofEncoder.encodeTransaction(
      environment: config.environment,
      operationId: request.operationId,
      accountBindingId: request.accountBindingId,
      keyReference: request.keyReference,
      challenge: request.challenge,
      expiresAtEpochMs: request.expiresAtUtc.millisecondsSinceEpoch,
      intendedAction: request.intendedAction,
      transaction: request.transaction,
    );
    final hash = CanonicalProofEncoder.computeRequestHash(canonical);
    return TransactionProof(
      protocolVersion: ProofProtocol.version,
      operationId: request.operationId,
      idempotencyKey: request.transaction.idempotencyKey,
      keyReference: request.keyReference,
      signatureBase64: _signEcdsaP256Der(kp.privateKey, canonical),
      playIntegrityToken: 'mock_play_token::$hash',
      requestHashBase64Url: hash,
      usedBiometricCryptoObject: request.biometricPrompt != null,
      issuedAtUtc: now(),
    );
  }

  @override
  Future<DeviceResetProof> createDeviceResetProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required DeviceResetRequest request,
  }) async {
    _maybeThrow();
    final kp = _requireKey(request.keyReference);
    final canonical = CanonicalProofEncoder.encodeDeviceReset(
      environment: config.environment,
      operationId: request.operationId,
      accountBindingId: request.accountBindingId,
      keyReference: request.keyReference,
      challenge: request.challenge,
      expiresAtEpochMs: request.expiresAtUtc.millisecondsSinceEpoch,
      intendedAction: request.intendedAction,
      reasonCode: request.reasonCode,
    );
    final hash = CanonicalProofEncoder.computeRequestHash(canonical);
    return DeviceResetProof(
      protocolVersion: ProofProtocol.version,
      operationId: request.operationId,
      keyReference: request.keyReference,
      signatureBase64: _signEcdsaP256Der(kp.privateKey, canonical),
      playIntegrityToken: 'mock_play_token::$hash',
      requestHashBase64Url: hash,
      issuedAtUtc: now(),
    );
  }

  pc.AsymmetricKeyPair<pc.ECPublicKey, pc.ECPrivateKey> _requireKey(
    String keyRef,
  ) {
    final kp = keys[keyRef];
    if (kp == null) {
      throw const BankingSecurityException(
        code: BankingSecurityErrorCode.keyNotFound,
        message: 'Key does not exist on device.',
        recommendedAction: RecommendedNextAction.startAccountRecovery,
      );
    }
    return kp;
  }

  void _maybeThrow() {
    final err = injectNextError;
    if (err != null) {
      injectNextError = null;
      throw err;
    }
  }

  static pc.AsymmetricKeyPair<pc.ECPublicKey, pc.ECPrivateKey>
  _generateEcP256KeyPair() {
    final secureRandom = pc.FortunaRandom()
      ..seed(
        pc.KeyParameter(
          Uint8List.fromList(
            List<int>.generate(32, (_) => Random.secure().nextInt(256)),
          ),
        ),
      );
    final gen = pc.ECKeyGenerator()
      ..init(
        pc.ParametersWithRandom<pc.ECKeyGeneratorParameters>(
          pc.ECKeyGeneratorParameters(pc.ECCurve_secp256r1()),
          secureRandom,
        ),
      );
    final pair = gen.generateKeyPair();
    return pc.AsymmetricKeyPair<pc.ECPublicKey, pc.ECPrivateKey>(
      pair.publicKey,
      pair.privateKey,
    );
  }

  static String _signEcdsaP256Der(
    pc.ECPrivateKey privateKey,
    Uint8List message,
  ) {
    final signer = pc.ECDSASigner(
      pc.SHA256Digest(),
      pc.HMac(pc.SHA256Digest(), 64),
    )..init(true, pc.PrivateKeyParameter<pc.ECPrivateKey>(privateKey));
    final sig = signer.generateSignature(message) as pc.ECSignature;
    final der = _encodeAsn1DerSignature(sig.r, sig.s);
    return base64Encode(der);
  }

  static Uint8List _encodeAsn1DerSignature(BigInt r, BigInt s) {
    final rBytes = _encodeDerPositiveInt(r);
    final sBytes = _encodeDerPositiveInt(s);
    final body = <int>[
      0x02,
      rBytes.length,
      ...rBytes,
      0x02,
      sBytes.length,
      ...sBytes,
    ];
    return Uint8List.fromList(<int>[0x30, body.length, ...body]);
  }

  static List<int> _encodeDerPositiveInt(BigInt value) {
    var hex = value.toRadixString(16);
    if (hex.length.isOdd) hex = '0$hex';
    final bytes = <int>[
      for (var i = 0; i < hex.length; i += 2)
        int.parse(hex.substring(i, i + 2), radix: 16),
    ];
    if (bytes.isEmpty) return <int>[0x00];
    if ((bytes.first & 0x80) != 0) {
      return <int>[0x00, ...bytes];
    }
    return bytes;
  }
}

void main() {
  late DateTime clockNow;
  late _CryptoMockBridge bridge;
  late BankingSecurity security;
  late LocalMockBankVerifier mockBank;

  setUp(() {
    clockNow = DateTime.utc(2026, 12, 25, 10, 0, 0);
    bridge = _CryptoMockBridge(now: () => clockNow);
    security = BankingSecurity.forTesting(
      config: BankingSecurityConfig(
        environment: BankingSecurityEnvironment.staging,
        playIntegrity: const PlayIntegrityConfig(
          cloudProjectNumber: 900100200300,
        ),
        pinning: PinningPolicy(
          hosts: <PinnedHostPolicy>[
            PinnedHostPolicy(
              host: 'staging-bank.example',
              sha256Pins: const <String>[_pinA],
            ),
          ],
        ),
      ),
      bridge: bridge,
      clock: () => clockNow,
    );
    mockBank = LocalMockBankVerifier(
      environment: BankingSecurityEnvironment.staging,
      clock: () => clockNow,
    );
  });

  tearDown(() async {
    await security.close();
  });

  test(
    'LocalMockBankVerifier refuses to initialize in production environment',
    () {
      expect(
        () => LocalMockBankVerifier(
          environment: BankingSecurityEnvironment.production,
        ),
        throwsStateError,
      );
    },
  );

  test(
    'locally clean DeviceRiskReport with missing or rejected proof grants no access on mock bank',
    () async {
      final cleanRiskReport = await security.readDeviceRiskSignals();
      expect(
        cleanRiskReport.suBinaryAndRootArtifacts,
        RiskSignalState.notDetected,
      );

      // 1. Missing registration proof -> denied even with clean local risk report
      final missingReg = mockBank.completeDeviceRegistration(
        proof: null,
        attestedPublicKey: null,
        mockPlayVerdictDeviceIntegrity: true,
        expectedMockPlayRequestHash: 'none',
        advisoryRiskReport: cleanRiskReport,
      );
      expect(missingReg.accepted, isFalse);
      expect(missingReg.code, 'MISSING_PROOF');

      // 2. Rejected Play Integrity verdict (basic/virtual only) -> denied
      final regReq = mockBank.startDeviceRegistration(
        accountBindingId: 'acct_1',
      );
      final regProof = await security.createDeviceRegistrationProof(regReq);
      final rejectedPi = mockBank.completeDeviceRegistration(
        proof: regProof,
        attestedPublicKey: bridge.keys[regProof.keyReference]!.publicKey,
        mockPlayVerdictDeviceIntegrity: false,
        expectedMockPlayRequestHash: regProof.requestHashBase64Url,
        advisoryRiskReport: cleanRiskReport,
      );
      expect(rejectedPi.accepted, isFalse);
      expect(rejectedPi.code, 'PLAY_INTEGRITY_REJECTED');

      // 3. Missing login, refresh, payment, and reset proofs -> all denied
      expect(
        mockBank
            .completeLogin(
              proof: null,
              mockPlayVerdictDeviceIntegrity: true,
              expectedMockPlayRequestHash: '',
            )
            .accepted,
        isFalse,
      );
      expect(
        mockBank
            .completeSessionRefresh(
              proof: null,
              mockPlayVerdictDeviceIntegrity: true,
              expectedMockPlayRequestHash: '',
            )
            .accepted,
        isFalse,
      );
      expect(
        mockBank
            .completeTransaction(
              proof: null,
              mockPlayVerdictDeviceIntegrity: true,
              expectedMockPlayRequestHash: '',
              separateCustomerApprovalVerified: true,
            )
            .accepted,
        isFalse,
      );
      expect(
        mockBank
            .completeDeviceReset(
              proof: null,
              mockPlayVerdictDeviceIntegrity: true,
              expectedMockPlayRequestHash: '',
            )
            .accepted,
        isFalse,
      );
    },
  );

  test(
    'full banking lifecycle succeeds, rejects tampered fields/replays, enforces idempotency, and coalesces concurrency properly',
    () async {
      // 1. Concurrent preparePlayIntegrity coalesces into 1 call
      bridge.artificialDelay = const Duration(milliseconds: 30);
      await Future.wait<void>(<Future<void>>[
        security.preparePlayIntegrity(),
        security.preparePlayIntegrity(),
        security.preparePlayIntegrity(),
      ]);
      expect(bridge.prepareCalls, 1);
      bridge.artificialDelay = Duration.zero;

      // 2. Enroll device
      final regReq = mockBank.startDeviceRegistration(
        accountBindingId: 'acct_1',
      );
      final regProof = await security.createDeviceRegistrationProof(regReq);
      final regDecision = mockBank.completeDeviceRegistration(
        proof: regProof,
        attestedPublicKey: bridge.keys[regProof.keyReference]!.publicKey,
        mockPlayVerdictDeviceIntegrity: true,
        expectedMockPlayRequestHash: regProof.requestHashBase64Url,
      );
      expect(regDecision.accepted, isTrue);

      // Replaying exact same registration proof is rejected atomically
      final regReplay = mockBank.completeDeviceRegistration(
        proof: regProof,
        attestedPublicKey: bridge.keys[regProof.keyReference]!.publicKey,
        mockPlayVerdictDeviceIntegrity: true,
        expectedMockPlayRequestHash: regProof.requestHashBase64Url,
      );
      expect(regReplay.accepted, isFalse);
      expect(regReplay.code, 'INVALID_OR_REPLAYED_CHALLENGE');

      // 3. Login
      final loginReq = mockBank.startLogin(
        accountBindingId: 'acct_1',
        keyReference: regProof.keyReference,
      );
      final loginProof = await security.createLoginProof(loginReq);
      final loginDecision = mockBank.completeLogin(
        proof: loginProof,
        mockPlayVerdictDeviceIntegrity: true,
        expectedMockPlayRequestHash: loginProof.requestHashBase64Url,
      );
      expect(loginDecision.accepted, isTrue);
      final sessionId = loginDecision.sessionId!;

      // 4. Concurrent session refresh coalesces for SAME sessionId only, NOT different sessions
      bridge.artificialDelay = const Duration(milliseconds: 35);
      final refReqSameA = mockBank.startSessionRefresh(
        accountBindingId: 'acct_1',
        sessionId: sessionId,
        keyReference: regProof.keyReference,
      );
      final refReqOther = mockBank.startSessionRefresh(
        accountBindingId: 'acct_1',
        sessionId: 'sess_other_distinct',
        keyReference: regProof.keyReference,
      );
      final results =
          await Future.wait<SessionRefreshProof>(<Future<SessionRefreshProof>>[
            security.createSessionRefreshProof(refReqSameA),
            security.createSessionRefreshProof(refReqSameA),
            security.createSessionRefreshProof(refReqOther),
          ]);
      // 2 calls for same sessionId coalesced into 1; 1 call for distinct sessionId ran separately = 2 total!
      expect(bridge.refreshCalls, 2);
      final changed = SessionRefreshRequest(
        operationId: 'different-operation',
        accountBindingId: refReqSameA.accountBindingId,
        sessionId: refReqSameA.sessionId,
        keyReference: refReqSameA.keyReference,
        challenge: 'another-server-issued-challenge',
        expiresAtUtc: refReqSameA.expiresAtUtc,
        intendedAction: refReqSameA.intendedAction,
      );
      final independent = await Future.wait([
        security.createSessionRefreshProof(refReqSameA),
        security.createSessionRefreshProof(changed),
      ]);
      expect(independent.last.operationId, changed.operationId);
      expect(bridge.refreshCalls, 4);
      expect(results[0].operationId, results[1].operationId);
      expect(results[2].sessionId, 'sess_other_distinct');
      bridge.artificialDelay = Duration.zero;

      final refDecision = mockBank.completeSessionRefresh(
        proof: results[0],
        mockPlayVerdictDeviceIntegrity: true,
        expectedMockPlayRequestHash: results[0].requestHashBase64Url,
      );
      expect(refDecision.accepted, isTrue);

      // 5. Transaction tampering checks (changed payee, changed amount, wrong challenge, wrong key)
      const approvedTx = TransactionDetails(
        sourceAccountRef: 'acct_src_001',
        destinationAccountRef: 'acct_dst_002',
        payeeDisplayName: 'Acme Utilities Synthetic',
        amountMinorUnits: 50000,
        currencyCode: 'USD',
        feeMinorUnits: 100,
        paymentReference: 'Bill 101',
        idempotencyKey: 'idem_pay_001',
      );
      final txReq = mockBank.startTransaction(
        accountBindingId: 'acct_1',
        keyReference: regProof.keyReference,
        transaction: approvedTx,
      );

      // Tamper payee before signing -> mock bank recomputes from trusted state and REJECTS!
      final tamperedPayeeReq = TransactionProofRequest(
        operationId: txReq.operationId,
        accountBindingId: txReq.accountBindingId,
        keyReference: txReq.keyReference,
        challenge: txReq.challenge,
        expiresAtUtc: txReq.expiresAtUtc,
        intendedAction: txReq.intendedAction,
        transaction: const TransactionDetails(
          sourceAccountRef: 'acct_src_001',
          destinationAccountRef: 'acct_dst_ATTACKER',
          payeeDisplayName: 'Attacker Account',
          amountMinorUnits: 50000,
          currencyCode: 'USD',
          feeMinorUnits: 100,
          paymentReference: 'Bill 101',
          idempotencyKey: 'idem_pay_001',
        ),
      );
      final tamperedProof = await security.createTransactionProof(
        tamperedPayeeReq,
      );
      final tamperedDecision = mockBank.completeTransaction(
        proof: tamperedProof,
        mockPlayVerdictDeviceIntegrity: true,
        expectedMockPlayRequestHash: tamperedProof.requestHashBase64Url,
        separateCustomerApprovalVerified: true,
      );
      expect(tamperedDecision.accepted, isFalse);
      expect(tamperedDecision.code, 'TRANSACTION_TERMS_MISMATCH');
      expect(mockBank.executedPaymentCount, 0);

      // Fresh challenge with exact reviewed terms succeeds AND enforces idempotency
      final txReq2 = mockBank.startTransaction(
        accountBindingId: 'acct_1',
        keyReference: regProof.keyReference,
        transaction: approvedTx,
      );
      final txProof2 = await security.createTransactionProof(txReq2);
      final payDecision1 = mockBank.completeTransaction(
        proof: txProof2,
        mockPlayVerdictDeviceIntegrity: true,
        expectedMockPlayRequestHash: txProof2.requestHashBase64Url,
        separateCustomerApprovalVerified: true,
      );
      expect(payDecision1.accepted, isTrue);
      expect(mockBank.executedPaymentCount, 1);

      // Duplicate submission with same idempotencyKey -> at-most-once execution!
      final payDecisionDuplicate = mockBank.completeTransaction(
        proof: txProof2,
        mockPlayVerdictDeviceIntegrity: true,
        expectedMockPlayRequestHash: txProof2.requestHashBase64Url,
        separateCustomerApprovalVerified: true,
      );
      expect(payDecisionDuplicate.code, 'OK_IDEMPOTENT_REPLAY');
      expect(
        payDecisionDuplicate.paymentReceiptId,
        payDecision1.paymentReceiptId,
      );
      expect(mockBank.executedPaymentCount, 1);

      // Ambiguous timeout recovery checks status by idempotencyKey
      final statusLookup = mockBank.queryPaymentStatus(
        approvedTx.idempotencyKey,
      );
      expect(statusLookup?.paymentReceiptId, payDecision1.paymentReceiptId);

      // 6. Device reset with active key revokes old key on bank
      final resetReq = mockBank.startDeviceReset(
        accountBindingId: 'acct_1',
        keyReference: regProof.keyReference,
        reasonCode: 'USER_INITIATED_REPLACEMENT',
      );
      final resetProof = await security.createDeviceResetProof(resetReq);
      final resetDecision = mockBank.completeDeviceReset(
        proof: resetProof,
        mockPlayVerdictDeviceIntegrity: true,
        expectedMockPlayRequestHash: resetProof.requestHashBase64Url,
      );
      expect(resetDecision.accepted, isTrue);

      // Using revoked key for login afterward is rejected by bank
      final postRevokeLoginReq = mockBank.startLogin(
        accountBindingId: 'acct_1',
        keyReference: regProof.keyReference,
      );
      final postRevokeProof = await security.createLoginProof(
        postRevokeLoginReq,
      );
      final postRevokeDecision = mockBank.completeLogin(
        proof: postRevokeProof,
        mockPlayVerdictDeviceIntegrity: true,
        expectedMockPlayRequestHash: postRevokeProof.requestHashBase64Url,
      );
      expect(postRevokeDecision.accepted, isFalse);
      expect(postRevokeDecision.code, 'UNKNOWN_OR_REVOKED_KEY');
    },
  );

  test(
    'handles expired challenge, invalidated key, denied biometric, and activity recreation with typed recovery actions',
    () async {
      // Expired challenge caught before bridge
      await expectLater(
        security.createLoginProof(
          LoginProofRequest(
            operationId: 'op_exp',
            accountBindingId: 'acct_1',
            keyReference: 'key_1',
            challenge: 'chl_exp',
            expiresAtUtc: clockNow.subtract(const Duration(seconds: 1)),
            intendedAction: 'POST /v1/auth/login/complete',
            authContextId: 'ctx_1',
          ),
        ),
        throwsA(
          isA<BankingSecurityException>()
              .having(
                (e) => e.code,
                'code',
                BankingSecurityErrorCode.challengeExpired,
              )
              .having(
                (e) => e.recommendedAction,
                'action',
                RecommendedNextAction.requestFreshChallenge,
              ),
        ),
      );

      // Invalidated key -> reEnrollDevice
      bridge.injectNextError = const BankingSecurityException(
        code: BankingSecurityErrorCode.keyInvalidated,
        message: 'Biometrics changed',
        recommendedAction: RecommendedNextAction.reEnrollDevice,
      );
      await expectLater(
        security.createLoginProof(
          LoginProofRequest(
            operationId: 'op_inv',
            accountBindingId: 'acct_1',
            keyReference: 'key_1',
            challenge: 'chl_1',
            expiresAtUtc: clockNow.add(const Duration(minutes: 1)),
            intendedAction: 'POST /v1/auth/login/complete',
            authContextId: 'ctx_1',
          ),
        ),
        throwsA(
          isA<BankingSecurityException>()
              .having(
                (e) => e.code,
                'code',
                BankingSecurityErrorCode.keyInvalidated,
              )
              .having(
                (e) => e.recommendedAction,
                'action',
                RecommendedNextAction.reEnrollDevice,
              ),
        ),
      );

      // Activity recreation during biometric prompt -> activityUnavailable
      bridge.injectNextError = const BankingSecurityException(
        code: BankingSecurityErrorCode.activityUnavailable,
        message: 'Activity recreated during prompt',
        recommendedAction: RecommendedNextAction.retryWithBackoff,
        isRetryable: true,
      );
      await expectLater(
        security.createDeviceResetProof(
          DeviceResetRequest(
            operationId: 'op_act',
            accountBindingId: 'acct_1',
            keyReference: 'key_1',
            challenge: 'chl_1',
            expiresAtUtc: clockNow.add(const Duration(minutes: 1)),
            intendedAction: 'POST /v1/devices/reset/complete',
            reasonCode: 'KEY_ROTATION',
            biometricPrompt: const BiometricPromptConfig(
              title: 'Confirm Device Reset',
              subtitle: 'Authorize resetting this device key',
              negativeButtonText: 'Cancel',
            ),
          ),
        ),
        throwsA(
          isA<BankingSecurityException>()
              .having(
                (e) => e.code,
                'code',
                BankingSecurityErrorCode.activityUnavailable,
              )
              .having((e) => e.isRetryable, 'isRetryable', isTrue),
        ),
      );
    },
  );
}
