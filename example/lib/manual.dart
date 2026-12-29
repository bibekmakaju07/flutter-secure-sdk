import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart' show kDebugMode, listEquals;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show PlatformException;
import 'package:flutter_banking_security/flutter_banking_security.dart';

import 'config/flavor_config.dart';

/// Standalone debug target. It never uses customer credentials.
void main() => runApp(const ManualApp());

/// Standalone host for manual smoke tests.
class ManualApp extends StatelessWidget {
  const ManualApp({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
    debugShowCheckedModeBanner: false,
    theme: ThemeData(colorSchemeSeed: const Color(0xff006957), useMaterial3: true),
    home: const ManualChecks(),
  );
}

/// Each action reports only a short result, never raw evidence.
class ManualChecks extends StatefulWidget {
  const ManualChecks({super.key});
  @override
  State<ManualChecks> createState() => _Checks();
}

class _Checks extends State<ManualChecks> {
  static const _env = BankingSecurityEnvironment.staging;
  static const _host = String.fromEnvironment('LAB_HOST');
  static const _project = int.fromEnvironment('LAB_PLAY_PROJECT');
  static const _active = String.fromEnvironment('LAB_PIN_ACTIVE');
  static const _backup = String.fromEnvironment('LAB_PIN_BACKUP');
  final _store = DeviceControls(_env, 'manual-a');
  final _other = DeviceControls(_env, 'manual-b');
  final _apple = AppleSecurity(_env, 'manual-a', 'demo-v1');
  final _results = <String, (IconData, String)>{};
  String? _running;
  BankingSecurity? _sdk;

  BankingSecurity get _android => _sdk ??= BankingSecurity(
    config: BankingSecurityConfig(
      environment: _env,
      playIntegrity: const PlayIntegrityConfig(
        cloudProjectNumber: _project > 0 ? _project : 900100200300,
      ),
      pinning: _pins,
    ),
  );

  PinningPolicy get _pins => _host.isEmpty || _active.isEmpty || _backup.isEmpty
      ? ExampleFlavorConfig.load().securityConfig.pinning
      : PinningPolicy(hosts: [
          PinnedHostPolicy(host: _host, sha256Pins: const [_active, _backup]),
        ]);

  Uint8List _random() {
    final random = Random.secure();
    return Uint8List.fromList(List.generate(32, (_) => random.nextInt(256)));
  }

  @override
  void dispose() {
    unawaited(_sdk?.close());
    super.dispose();
  }

  Future<void> _run(String title, Future<String> Function() action) async {
    if (_running != null) return;
    setState(() => _running = title);
    (IconData, String) result;
    try {
      final message = await action();
      result = (Icons.check_circle_outline, message);
    } on BankingSecurityException catch (e) {
      result = (Icons.error_outline, e.code.name);
    } on PlatformException catch (e) {
      result = (Icons.error_outline, 'Native result • ${e.code}. Check device support and setup.');
    } on DioException catch (e) {
      result = (Icons.error_outline, 'Request stopped • ${e.type.name}. Check host, pins and network.');
    } catch (_) {
      result = (Icons.error_outline, 'Check failed. Confirm setup and try again.');
    }
    if (mounted) {
      setState(() {
        _results[title] = result;
        _running = null;
      });
    }
  }

  Widget _item(String title, String hint, Future<String> Function() action, {bool ready = true}) {
    final response = _results[title];
    final busy = _running == title;
    return Card(
      elevation: 0,
      child: ListTile(
        contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
        title: Text(title),
        subtitle: Text(response?.$2 ?? hint),
        trailing: busy
            ? const SizedBox.square(dimension: 20, child: CircularProgressIndicator(strokeWidth: 2))
            : Icon(response?.$1 ?? (ready ? Icons.play_arrow_rounded : Icons.settings_outlined)),
        enabled: ready && _running == null,
        onTap: () => _run(title, action),
      ),
    );
  }

  Widget _section(String title) => Padding(
    padding: const EdgeInsets.fromLTRB(4, 22, 0, 6),
    child: Text(title, style: Theme.of(context).textTheme.titleMedium),
  );

  Future<String> _vault() async {
    final data = _random();
    const slot = 'roundtrip';
    try {
      await _store.write(slot, data);
      if (!listEquals(await _store.read(slot), data) || await _other.read(slot) != null) {
        throw StateError('Isolation');
      }
    } finally {
      await _store.delete(slot);
    }
    if (await _store.read(slot) != null) throw StateError('Deletion');
    return 'Matched 32 bytes. Second account isolated. Record deleted.';
  }

  Future<String> _signals() async {
    final values = await _store.risk();
    final details = values.entries.map((e) => '${e.key}  •  ${e.value}').toList();
    if (Platform.isAndroid) {
      final report = await _android.readDeviceRiskSignals();
      details.addAll(report.findings.map((e) => '${e.id}  •  ${e.state.name}'));
    }
    if (details.isEmpty) throw StateError('No data');
    return details.join('\n');
  }

  Future<String> _network(bool invalid) async {
    final client = Dio(BaseOptions(followRedirects: false, receiveTimeout: const Duration(seconds: 15)));
    try {
      client.httpClientAdapter = Platform.isIOS
          ? ApplePinnedAdapter(_pins)
          : _android.createPinnedDioAdapter();
      final response = await client.get<void>(
        'https://$_host/health',
        options: Options(headers: invalid ? {'Host': 'unapproved.invalid'} : null),
      );
      if (invalid) throw StateError('Unexpected response');
      return 'Pinned GET completed • HTTP ${response.statusCode}';
    } on DioException catch (e) {
      final cause = e.error;
      if (invalid && cause is BankingSecurityException &&
          cause.code == BankingSecurityErrorCode.unapprovedOrigin) {
        return 'Conflicting host rejected before transmission.';
      }
      rethrow;
    } on BankingSecurityException catch (e) {
      if (invalid && e.code == BankingSecurityErrorCode.unapprovedOrigin) {
        return 'Conflicting host rejected before transmission.';
      }
      rethrow;
    } finally {
      client.close(force: true);
    }
  }

  Future<String> _androidKey(bool biometric) async {
    const prompt = BiometricPromptConfig(
      title: 'Approve test signature', subtitle: 'Demo only • No money moves',
      negativeButtonText: 'Cancel',
    );
    final registration = await _android.createDeviceRegistrationProof(
      DeviceRegistrationRequest(
        operationId: base64UrlEncode(_random()), accountBindingId: 'manual-a',
        challenge: base64UrlEncode(_random()), attestationChallengeBytes: _random(),
        expiresAtUtc: DateTime.now().toUtc().add(const Duration(minutes: 2)),
        intendedAction: 'POST /lab/enroll', requireBiometricForKeyUse: biometric,
        biometricPrompt: biometric ? prompt : null,
      ),
    );
    try {
      if (registration.biometricBoundKey != biometric) throw StateError('Policy mismatch');
      return 'Local proof created • ${registration.advisoryKeySecurityLevel.name}. Test key deleted.';
    } finally {
      // This key was generated solely for this test and never submitted.
      await _store.deleteRevokedAndroidKey(registration.keyReference);
    }
  }

  Future<String> _attest() async {
    if ((await _store.read('attest-id')) != null) {
      return 'Demo attestation already stored. No new Apple key requested.';
    }
    final enrollment = await _apple.prepareEnrollment(
      operationId: base64UrlEncode(_random()),
      challenge: base64UrlEncode(_random()),
      expiry: DateTime.now().toUtc().add(const Duration(minutes: 2)),
      intendedAction: 'POST /lab/apple/enroll',
    );
    final key = enrollment['attestKeyId']!;
    await _store.write('attest-id', Uint8List.fromList(utf8.encode(key)));
    return 'Attestation received. No bank verification performed.';
  }

  Future<String> _appleApproval() async {
    final record = await _store.read('attest-id');
    if (record == null) throw StateError('Attest first');
    final proof = await _apple.transaction(utf8.decode(record), TransactionProofRequest(
      operationId: base64UrlEncode(_random()), accountBindingId: 'manual-a',
      keyReference: 'demo-v1', challenge: base64UrlEncode(_random()),
      expiresAtUtc: DateTime.now().toUtc().add(const Duration(minutes: 2)),
      intendedAction: 'POST /lab/payment',
      transaction: TransactionDetails(
        sourceAccountRef: 'demo-source', destinationAccountRef: 'demo-recipient',
        payeeDisplayName: 'Test recipient', amountMinorUnits: 10000,
        currencyCode: 'NPR', feeMinorUnits: 0,
        idempotencyKey: base64UrlEncode(_random()),
      ),
    ));
    if (proof['signatureBase64']!.isEmpty || proof['assertion']!.isEmpty) {
      throw StateError('Missing evidence');
    }
    return 'Signed NPR 100.00 test payment. No request sent.';
  }

  @override
  Widget build(BuildContext context) {
    if (!kDebugMode || const String.fromEnvironment('BANKING_ENV') == 'production') {
      return const Scaffold(body: Center(child: Text('Debug staging only')));
    }
    const configured = _host != '' && _active != '' && _backup != '';
    return Scaffold(
      appBar: AppBar(title: const Text('Security lab'), actions: [
        IconButton(tooltip: 'Clear results', icon: const Icon(Icons.refresh),
          onPressed: _running == null ? () => setState(_results.clear) : null),
      ]),
      body: SafeArea(child: ListView(
        padding: const EdgeInsets.fromLTRB(14, 8, 14, 32),
        children: [
          const Text('STAGING   /   MANUAL CHECKS', style: TextStyle(fontWeight: FontWeight.bold, letterSpacing: 1.4)),
          const SizedBox(height: 8),
          const Text('Tap a check to run it. Results describe local behavior only. No payments or bank authorizations.'),
          _section('On this device'),
          _item('Read risk signals', 'Reports advisory values. A completed scan does not mean the device is trusted.', _signals),
          _item('Test secure storage', 'Write, compare, check account isolation and delete.', _vault),
          _item('Protect this window', 'Try a screenshot on Android or start recording on iOS.', () async {
            await _store.protect();
            return Platform.isIOS
                ? 'Start recording or switch apps. Expect a black shield. Screenshots remain possible.'
                : 'Try a screenshot. Expect blocking or a blank image until window recreation.';
          }),
          _item('Test background lock', 'Open the test panel, unlock, then leave and return.', () async {
            await Navigator.of(context).push<void>(MaterialPageRoute(builder: (_) => const _LockDemo()));
            return 'Panel closed. Confirm it locked again after backgrounding.';
          }),
          if (Platform.isAndroid) ...[
            _section('Google Play'),
            if (_project <= 0) const Text('Set LAB_PLAY_PROJECT and use a linked Play test build to enable these checks.'),
            _item('Prepare Play Integrity', 'Check provider availability.', () async {
              await _android.preparePlayIntegrity();
              return 'Provider ready. No device verdict requested.';
            }, ready: _project > 0),
            _item('Create identity proof', 'Temporary silent key and fresh Play token.', () => _androidKey(false), ready: _project > 0),
            _item('Create biometric proof', 'Try both approval and cancellation.', () => _androidKey(true), ready: _project > 0),
          ] else if (Platform.isIOS) ...[
            _section('Physical iPhone'),
            _item('1. Request App Attest', 'Create a biometric key and attest a local challenge. Signed iPhone build required.', _attest),
            _item('2. Sign with biometrics', 'NPR 100.00 to Test recipient • No fee. Local demo only.', _appleApproval),
            _item('Reset Apple lab records', 'Remove only this demo’s key references. Re-enrollment consumes quota.', () async {
              await _apple.deleteRevokedApprovalKey();
              await _store.delete('attest-id');
              return 'Local demo records removed.';
            }),
          ],
          _section('Pinned transport'),
          if (!configured) const Text('Configure LAB_HOST, LAB_PIN_ACTIVE and LAB_PIN_BACKUP. iOS also requires matching ATS pins.'),
          _item('Check pinned connection', 'GET /health without credentials.', () => _network(false), ready: configured),
          _item('Reject conflicting host', 'Expect a local origin rejection.', () => _network(true), ready: configured),
        ],
      )),
    );
  }
}

class _LockDemo extends StatelessWidget {
  const _LockDemo();
  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Background lock')),
    body: BankingLock(
      authorize: () async => true, // Deliberate fake approval for this isolated demo.
      locked: (_, unlock) => Center(child: FilledButton(onPressed: unlock,
          child: const Text('Simulate successful login'))),
      child: const Center(child: Text('Unlocked demo • Background the app now')),
    ),
  );
}
