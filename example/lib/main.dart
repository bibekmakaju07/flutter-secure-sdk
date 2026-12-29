import 'dart:async';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter_banking_security/flutter_banking_security.dart';

import 'config/flavor_config.dart';
import 'manual.dart' show ManualChecks;
import 'package:flutter/foundation.dart' show kDebugMode;

void main() {
  runApp(const BankingSecurityExampleApp());
}

/// Example banking application demonstrating `flutter_banking_security`
/// initialization, dedicated pinned Dio configuration, Play Integrity warm-up,
/// advisory risk reporting, and proof workflows.
class BankingSecurityExampleApp extends StatelessWidget {
  /// Creates the example application widget.
  const BankingSecurityExampleApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Flutter Banking Security Demo',
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFF0B4F6C)),
        useMaterial3: true,
      ),
      home: const BankingSecurityDemoScreen(),
    );
  }
}

/// Interactive console demonstrating each [BankingSecurity] public method and
/// real-device verification steps.
class BankingSecurityDemoScreen extends StatefulWidget {
  /// Creates the demo screen.
  const BankingSecurityDemoScreen({super.key});

  @override
  State<BankingSecurityDemoScreen> createState() =>
      _BankingSecurityDemoScreenState();
}

class _BankingSecurityDemoScreenState extends State<BankingSecurityDemoScreen> {
  late final ExampleFlavorConfig _flavorConfig;
  BankingSecurity? _security;
  Dio? _bankingDio;
  String? _initError;

  DeviceRiskReport? _riskReport;
  String? _enrolledKeyRef;
  String? _activeSessionId;
  final List<String> _auditLog = <String>[];

  final TextEditingController _payeeController = TextEditingController(
    text: 'Acme Utilities Synthetic',
  );
  final TextEditingController _amountMinorController = TextEditingController(
    text: '12500',
  );

  @override
  void initState() {
    super.initState();
    _flavorConfig = ExampleFlavorConfig.load();
    _initializeSecurity();
  }

  void _initializeSecurity() {
    try {
      final security = BankingSecurity(config: _flavorConfig.securityConfig);
      final dio = Dio(
        BaseOptions(
          baseUrl: _flavorConfig.baseUrl,
          connectTimeout: const Duration(seconds: 10),
          sendTimeout: const Duration(seconds: 10),
          receiveTimeout: const Duration(seconds: 20),
          // Redirects are also disabled unconditionally inside the native OkHttp adapter.
          followRedirects: false,
        ),
      );
      try {
        dio.httpClientAdapter = security.createPinnedDioAdapter();
      } on BankingSecurityException {
        dio.close(force: true);
        unawaited(security.close());
        rethrow;
      }
      _security = security;
      _bankingDio = dio;
      _log(
        'Initialized BankingSecurity for ${_flavorConfig.flavorLabel} '
        '(dedicated pinned Dio installed).',
      );
    } on BankingSecurityException catch (e) {
      _initError =
          '${e.code.name}: ${e.message} (action: ${e.recommendedAction.name})';
      _log('Fail-closed initialization: $_initError');
    }
  }

  @override
  void dispose() {
    _payeeController.dispose();
    _amountMinorController.dispose();
    _bankingDio?.close(force: true);
    final sec = _security;
    if (sec != null && !sec.isClosed) {
      unawaited(sec.close());
    }
    super.dispose();
  }

  void _log(String entry) {
    if (!mounted) return;
    setState(() {
      final ts = DateTime.now().toUtc().toIso8601String().substring(11, 19);
      _auditLog.insert(0, '[$ts UTC] $entry');
    });
  }

  Future<void> _runSafely(
    String label,
    Future<void> Function(BankingSecurity security) action,
  ) async {
    final security = _security;
    if (security == null) {
      _log('$label skipped: plugin failed closed during initialization.');
      return;
    }
    try {
      await action(security);
    } on BankingSecurityException catch (e) {
      _log(
        '$label -> ${e.code.name} (next: ${e.recommendedAction.name}): '
        '${e.message}',
      );
    } on DioException catch (e) {
      final inner = e.error;
      if (inner is BankingSecurityException) {
        _log(
          '$label [Dio] -> ${inner.code.name} '
          '(next: ${inner.recommendedAction.name}): ${inner.message}',
        );
      } else {
        _log('$label [Dio] -> ${e.type.name}: ${e.message}');
      }
    }
  }

  Future<void> _onPreparePlayIntegrity() =>
      _runSafely('preparePlayIntegrity', (security) async {
        await security.preparePlayIntegrity();
        _log(
          'preparePlayIntegrity succeeded (provider warmed in memory; '
          'grants no banking access).',
        );
      });

  Future<void> _onReadRiskSignals() =>
      _runSafely('readDeviceRiskSignals', (security) async {
        final report = await security.readDeviceRiskSignals();
        setState(() => _riskReport = report);
        _log(
          'Advisory risk signals collected on API ${report.androidApiLevel}: '
          'root=${report.suBinaryAndRootArtifacts.name}, '
          'emulator=${report.emulatorIndicators.name}, '
          'debugger=${report.debuggerAttached.name}, '
          'tampering=${report.runtimeTamperingIndicators.name}. '
          'Advisory only — never authorizes access.',
        );
      });

  Future<void> _onTestUnapprovedOriginBlock() =>
      _runSafely('Pinned Dio unapproved-origin check', (_) async {
        final dio = _bankingDio;
        if (dio == null) return;
        await dio.get<String>('http://unapproved-host.invalid/v1/ping');
      });

  Future<void> _onRegisterDevice() => _runSafely(
    'createDeviceRegistrationProof',
    (security) async {
      final proof = await security.createDeviceRegistrationProof(
        DeviceRegistrationRequest(
          operationId: 'op_reg_demo_${DateTime.now().millisecondsSinceEpoch}',
          accountBindingId: 'acct_binding_synthetic_001',
          challenge: 'chl_reg_synthetic_nonce_01',
          attestationChallengeBytes: Uint8List.fromList(
            List<int>.generate(32, (i) => i + 1),
          ),
          expiresAtUtc: DateTime.now().toUtc().add(const Duration(minutes: 2)),
          intendedAction: 'POST /v1/devices/register/complete',
        ),
      );
      setState(() => _enrolledKeyRef = proof.keyReference);
      _log(
        'Registration proof created: $proof '
        '(submit to backend for attestation & Play Integrity verification).',
      );
    },
  );

  Future<void> _onLogin() => _runSafely('createLoginProof', (security) async {
    final keyRef = _enrolledKeyRef;
    if (keyRef == null) {
      _log('Enroll a device key first before running createLoginProof.');
      return;
    }
    final proof = await security.createLoginProof(
      LoginProofRequest(
        operationId: 'op_login_demo_${DateTime.now().millisecondsSinceEpoch}',
        accountBindingId: 'acct_binding_synthetic_001',
        keyReference: keyRef,
        challenge: 'chl_login_synthetic_nonce_01',
        expiresAtUtc: DateTime.now().toUtc().add(const Duration(minutes: 2)),
        intendedAction: 'POST /v1/auth/login/complete',
        authContextId: 'authctx_synthetic_01',
      ),
    );
    setState(() => _activeSessionId = 'sess_synthetic_demo_01');
    _log('Login proof created: $proof (await server session authorization).');
  });

  Future<void> _onRefreshSession() => _runSafely('createSessionRefreshProof', (
    security,
  ) async {
    final keyRef = _enrolledKeyRef;
    final sessionId = _activeSessionId;
    if (keyRef == null || sessionId == null) {
      _log('Complete enrollment and login before createSessionRefreshProof.');
      return;
    }
    final proof = await security.createSessionRefreshProof(
      SessionRefreshRequest(
        operationId: 'op_ref_demo_${DateTime.now().millisecondsSinceEpoch}',
        accountBindingId: 'acct_binding_synthetic_001',
        sessionId: sessionId,
        keyReference: keyRef,
        challenge: 'chl_ref_synthetic_nonce_01',
        expiresAtUtc: DateTime.now().toUtc().add(const Duration(minutes: 1)),
        intendedAction: 'POST /v1/auth/refresh/complete',
      ),
    );
    _log('Session refresh proof created: $proof.');
  });

  Future<void> _onCreateTransactionProof() => _runSafely(
    'createTransactionProof',
    (security) async {
      final keyRef = _enrolledKeyRef;
      if (keyRef == null) {
        _log('Enroll a device key first before createTransactionProof.');
        return;
      }
      final amountMinor =
          int.tryParse(_amountMinorController.text.trim()) ?? 12500;
      final proof = await security.createTransactionProof(
        TransactionProofRequest(
          operationId: 'op_tx_demo_${DateTime.now().millisecondsSinceEpoch}',
          accountBindingId: 'acct_binding_synthetic_001',
          keyReference: keyRef,
          challenge: 'chl_tx_synthetic_nonce_01',
          expiresAtUtc: DateTime.now().toUtc().add(const Duration(minutes: 2)),
          intendedAction: 'POST /v1/payments/execute',
          transaction: TransactionDetails(
            sourceAccountRef: 'acct_src_synthetic_001',
            destinationAccountRef: 'acct_dst_synthetic_002',
            payeeDisplayName: _payeeController.text.trim(),
            amountMinorUnits: amountMinor,
            currencyCode: 'USD',
            feeMinorUnits: 150,
            paymentReference: 'Synthetic invoice 2026-001',
            idempotencyKey: 'idem_${DateTime.now().millisecondsSinceEpoch}',
          ),
        ),
      );
      _log(
        'Transaction proof created: $proof '
        '(verify server-side before showing transfer success).',
      );
    },
  );

  Future<void> _onDeviceReset() => _runSafely('createDeviceResetProof', (
    security,
  ) async {
    final keyRef = _enrolledKeyRef;
    if (keyRef == null) {
      _log('No enrolled key found; use bank out-of-band account recovery.');
      return;
    }
    final proof = await security.createDeviceResetProof(
      DeviceResetRequest(
        operationId: 'op_reset_demo_${DateTime.now().millisecondsSinceEpoch}',
        accountBindingId: 'acct_binding_synthetic_001',
        keyReference: keyRef,
        challenge: 'chl_reset_synthetic_nonce_01',
        expiresAtUtc: DateTime.now().toUtc().add(const Duration(minutes: 2)),
        intendedAction: 'POST /v1/devices/reset/complete',
        reasonCode: 'USER_INITIATED_REPLACEMENT',
      ),
    );
    _log('Device reset proof created: $proof (only bank may revoke key).');
  });

  Future<void> _onClosePlugin() async {
    final security = _security;
    if (security == null) return;
    await security.close();
    _log(
      'BankingSecurity.close() completed (connection pools evicted; bank '
      'session and Keystore key remain untouched).',
    );
  }

  @override
  Widget build(BuildContext context) {
    return DefaultTabController(
      length: 2,
      child: Scaffold(
        appBar: AppBar(
          title: const Text('Banking Security SDK Demo'),
          actions: [
            if (kDebugMode && _flavorConfig.allowLocalMockBank)
              IconButton(
                tooltip: 'Security lab',
                icon: const Icon(Icons.science_outlined),
                onPressed: () => Navigator.of(context).push<void>(
                  MaterialPageRoute(builder: (_) => const ManualChecks()),
                ),
              ),
          ],
          bottom: const TabBar(
            tabs: <Widget>[
              Tab(text: 'Workflows'),
              Tab(text: 'Device Checklist'),
            ],
          ),
        ),
        body: TabBarView(
          children: <Widget>[_buildWorkflowTab(), _buildChecklistTab()],
        ),
      ),
    );
  }

  Widget _buildWorkflowTab() {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: <Widget>[
        Card(
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  'Flavor: ${_flavorConfig.flavorLabel}',
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                const SizedBox(height: 4),
                Text('Pinned Base URL: ${_flavorConfig.baseUrl}'),
                if (_initError != null) ...<Widget>[
                  const SizedBox(height: 8),
                  Text(
                    'Fail-Closed Config Error: $_initError',
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ],
                const SizedBox(height: 6),
                const Text(
                  'Notice: Local checks never authorize banking access. All '
                  'proofs require server-side verification.',
                  style: TextStyle(fontSize: 12),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            FilledButton.tonal(
              onPressed: _onPreparePlayIntegrity,
              child: const Text('1. Warm Play Integrity'),
            ),
            FilledButton.tonal(
              onPressed: _onReadRiskSignals,
              child: const Text('2. Read Advisory Risk'),
            ),
            FilledButton.tonal(
              onPressed: _onTestUnapprovedOriginBlock,
              child: const Text('3. Test Blocked Origin'),
            ),
            FilledButton(
              onPressed: _onRegisterDevice,
              child: const Text('4. Register Device Key'),
            ),
            FilledButton(
              onPressed: _onLogin,
              child: const Text('5. Login Proof'),
            ),
            FilledButton(
              onPressed: _onRefreshSession,
              child: const Text('6. Refresh Proof'),
            ),
            FilledButton(
              onPressed: _onCreateTransactionProof,
              child: const Text('7. Transaction Proof'),
            ),
            OutlinedButton(
              onPressed: _onDeviceReset,
              child: const Text('8. Device Reset Proof'),
            ),
            OutlinedButton(
              onPressed: _onClosePlugin,
              child: const Text('9. Close Plugin'),
            ),
          ],
        ),
        const SizedBox(height: 12),
        TextField(
          controller: _payeeController,
          decoration: const InputDecoration(
            labelText: 'Reviewed Payee (Synthetic)',
            border: OutlineInputBorder(),
          ),
        ),
        const SizedBox(height: 8),
        TextField(
          controller: _amountMinorController,
          keyboardType: TextInputType.number,
          decoration: const InputDecoration(
            labelText: 'Reviewed Amount (Minor Units, e.g. 12500 = USD 125.00)',
            border: OutlineInputBorder(),
          ),
        ),
        if (_riskReport != null) ...<Widget>[
          const SizedBox(height: 12),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    'Advisory Device Risk Report (Untrusted Telemetry)',
                    style: Theme.of(context).textTheme.titleSmall,
                  ),
                  const SizedBox(height: 6),
                  for (final finding in _riskReport!.findings)
                    Padding(
                      padding: const EdgeInsets.symmetric(vertical: 2),
                      child: Text(
                        '• ${finding.id}: ${finding.state.name.toUpperCase()} — '
                        '${finding.detail}',
                        style: const TextStyle(fontSize: 12),
                      ),
                    ),
                ],
              ),
            ),
          ),
        ],
        const SizedBox(height: 12),
        Text(
          'Redacted Event Log',
          style: Theme.of(context).textTheme.titleSmall,
        ),
        const SizedBox(height: 6),
        if (_auditLog.isEmpty)
          const Text('No events recorded yet.')
        else
          for (final entry in _auditLog)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 2),
              child: Text(
                entry,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 11),
              ),
            ),
      ],
    );
  }

  Widget _buildChecklistTab() {
    const items = <(String, String)>[
      (
        'Certified API 27 (Android 8.1) device on Play Internal Track',
        'Verify TEE hardware key attestation, Play Integrity Standard verdicts, '
            'and bank-approved fallback when biometric CryptoObject is unavailable.',
      ),
      (
        'Modern Android 13–15+ device on Play Internal Track',
        'Verify StrongBox/TEE attestation chain, BiometricPrompt.CryptoObject '
            'transaction signing, and key invalidation on new biometric enrollment.',
      ),
      (
        'PT-001 Bank Staging Retest (Root / Frida / Emulator)',
        'Confirm server rejects enrollment, login, refresh, reset, and payments '
            'when Play Integrity or attested hardware key proof fails, even if '
            'local risk booleans are hooked.',
      ),
      (
        'PT-002 Bank Staging Retest (MITM Proxy + Trusted User CA)',
        'Install proxy CA on test device; confirm OkHttp CertificatePinner '
            'aborts connection before any Authorization header or proof reaches '
            'the proxy, and zero fallback client retries.',
      ),
      (
        'Pin Rotation Drill (Active -> Backup SPKI)',
        'Switch staging server leaf key to backup SPKI pin and verify uninterrupted '
            'connections and immediate eviction of stale pools on config update.',
      ),
      (
        'Release Artifact Audit',
        'Verify release APK has cleartext disabled, no debug trust anchors, no '
            'mock verifier code enabled, and zero raw tokens/signatures in logcat.',
      ),
    ];

    return ListView.separated(
      padding: const EdgeInsets.all(16),
      itemCount: items.length,
      separatorBuilder: (_, _) => const SizedBox(height: 8),
      itemBuilder: (context, index) {
        final (title, description) = items[index];
        return Card(
          child: ListTile(
            leading: const Icon(Icons.verified_user_outlined),
            title: Text(title),
            subtitle: Text(description),
          ),
        );
      },
    );
  }
}
