import 'dart:typed_data';

import 'package:flutter_banking_security/flutter_banking_security.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('CanonicalProofEncoder (FBS_PROOF_V1)', () {
    test(
      'matches exact cross-language golden vectors across all five operations',
      () {
        final reg = CanonicalProofEncoder.encodeDeviceRegistration(
          environment: BankingSecurityEnvironment.staging,
          operationId: 'op_reg_vector_001',
          accountBindingId: 'acct_bind_vector_001',
          keyReference: 'key_v1_0123456789abcdef',
          challenge: 'chl_reg_vector_001',
          attestationChallengeBytes: Uint8List.fromList(
            List<int>.generate(32, (i) => i + 1),
          ),
          expiresAtEpochMs: 1766650120000,
          intendedAction: 'POST /v1/devices/register/complete',
          requireBiometricForKeyUse: true,
          replaceRetiredKeyReference: null,
        );
        expect(reg.length, 544);
        expect(
          CanonicalProofEncoder.computeRequestHash(reg),
          '1c_9vzzYIpm4Ke7_blc7Yyli39Ydza6DdQ3iszvsLAw',
        );

        final login = CanonicalProofEncoder.encodeLogin(
          environment: BankingSecurityEnvironment.staging,
          operationId: 'op_login_vector_001',
          accountBindingId: 'acct_bind_vector_001',
          keyReference: 'key_v1_0123456789abcdef',
          challenge: 'chl_login_vector_001',
          expiresAtEpochMs: 1766650120000,
          intendedAction: 'POST /v1/auth/login/complete',
          authContextId: 'authctx_vector_001',
        );
        expect(login.length, 414);
        expect(
          CanonicalProofEncoder.computeRequestHash(login),
          'mlGX6uBiK6nXccfL_px1CwsvWIVP9eRaCBGpocXcqiM',
        );

        final refresh = CanonicalProofEncoder.encodeSessionRefresh(
          environment: BankingSecurityEnvironment.staging,
          operationId: 'op_refresh_vector_001',
          accountBindingId: 'acct_bind_vector_001',
          sessionId: 'sess_vector_001',
          keyReference: 'key_v1_0123456789abcdef',
          challenge: 'chl_refresh_vector_001',
          expiresAtEpochMs: 1766650120000,
          intendedAction: 'POST /v1/auth/refresh/complete',
        );
        expect(refresh.length, 422);
        expect(
          CanonicalProofEncoder.computeRequestHash(refresh),
          'fCKbi1nLYF11aWkTC5okuP55HpqN8uC5h5iq2cFJd0Q',
        );

        final tx = CanonicalProofEncoder.encodeTransaction(
          environment: BankingSecurityEnvironment.staging,
          operationId: 'op_tx_vector_001',
          accountBindingId: 'acct_bind_vector_001',
          keyReference: 'key_v1_0123456789abcdef',
          challenge: 'chl_vector_fixed_nonce_001',
          expiresAtEpochMs: 1766650120000,
          intendedAction: 'POST /v1/payments/execute',
          transaction: const TransactionDetails(
            sourceAccountRef: 'acct_src_001',
            destinationAccountRef: 'acct_dst_002',
            payeeDisplayName: 'Acme Utilities Synthetic',
            amountMinorUnits: 125000,
            currencyCode: 'USD',
            feeMinorUnits: 250,
            paymentReference: 'INV-2026-001',
            idempotencyKey: 'idem_vector_001',
          ),
        );
        expect(tx.length, 674);
        expect(
          CanonicalProofEncoder.computeRequestHash(tx),
          'IT7xnxBYkausXlJ4_BeEW287ODRNHDxv8PQccQfhKGE',
        );

        final reset = CanonicalProofEncoder.encodeDeviceReset(
          environment: BankingSecurityEnvironment.staging,
          operationId: 'op_reset_vector_001',
          accountBindingId: 'acct_bind_vector_001',
          keyReference: 'key_v1_0123456789abcdef',
          challenge: 'chl_reset_vector_001',
          expiresAtEpochMs: 1766650120000,
          intendedAction: 'POST /v1/devices/reset/complete',
          reasonCode: 'USER_INITIATED_REPLACEMENT',
        );
        expect(reset.length, 428);
        expect(
          CanonicalProofEncoder.computeRequestHash(reset),
          'TH4GUuoKUk2Zg7tVbGOeS_mLQCo--tUdeE4Zmq7YzYk',
        );
      },
    );

    test(
      'distinguishes null vs empty string and prevents delimiter injection',
      () {
        final withNull = CanonicalProofEncoder.encodeFields(
          const <(String, String?)>[('a', null), ('b', 'x')],
        );
        final withEmpty = CanonicalProofEncoder.encodeFields(
          const <(String, String?)>[('a', ''), ('b', 'x')],
        );
        expect(
          CanonicalProofEncoder.computeRequestHash(withNull),
          isNot(CanonicalProofEncoder.computeRequestHash(withEmpty)),
        );

        final injected = CanonicalProofEncoder.encodeFields(
          const <(String, String?)>[('a', '1\nb=2')],
        );
        final separate = CanonicalProofEncoder.encodeFields(
          const <(String, String?)>[('a', '1'), ('b', '2')],
        );
        expect(
          CanonicalProofEncoder.computeRequestHash(injected),
          isNot(CanonicalProofEncoder.computeRequestHash(separate)),
        );
      },
    );
  });
}
