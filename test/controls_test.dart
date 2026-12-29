import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_banking_security/flutter_banking_security.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('banking/controls/v1');
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test('scope local records by environment and account', () async {
    final ids = <String>{};
    messenger.setMockMethodCallHandler(channel, (call) async {
      ids.add(call.arguments['id'] as String);
      return null;
    });
    for (final env in BankingSecurityEnvironment.values) {
      for (final account in ['one', 'two']) {
        await DeviceControls(env, account).read('refresh');
      }
    }
    expect(ids.length, 4);
  });

  test('expiry blocks Apple requests before dispatch', () async {
    final apple = AppleSecurity(BankingSecurityEnvironment.staging, 'user', 'version');
    await expectLater(apple.approve('key', Uint8List(1), DateTime.utc(2000)),
        throwsStateError);
  });

  test('approval and assertion receive identical bytes', () async {
    final bytes = Uint8List.fromList([1, 2]);
    final methods = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      methods.add(call.method);
      bytes[0] = 7;
      expect(call.arguments['value'], [1, 2]);
      return Uint8List.fromList([1]);
    });
    await AppleSecurity(BankingSecurityEnvironment.staging, 'user', 'version')
        .approve('attest', bytes, DateTime.utc(2100));
    expect(methods, ['approve', 'assert']);
  });

  testWidgets('ignore authentication completed after backgrounding', (tester) async {
    final auth = Completer<bool>();
    late VoidCallback unlock;
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpWidget(BankingLock(
      authorize: () => auth.future,
      locked: (_, action) {
        unlock = action;
        return const SizedBox.shrink();
      },
      child: const SizedBox(key: ValueKey('private')),
    ));
    unlock();
    for (final state in [AppLifecycleState.inactive, AppLifecycleState.hidden,
        AppLifecycleState.paused, AppLifecycleState.hidden,
        AppLifecycleState.inactive, AppLifecycleState.resumed]) {
      tester.binding.handleAppLifecycleStateChanged(state);
    }
    auth.complete(true);
    await tester.pump();
    expect(find.byKey(const ValueKey('private')), findsNothing);
    unlock();
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('private')), findsOneWidget);
  });

  test('Apple enrollment matches Node framing and signs the attested bytes', () async {
    final methods = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      methods.add(call.method);
      if (call.method == 'createApproval') return Uint8List.fromList(List.filled(65, 4));
      if (call.method == 'attestKey') return 'attest-key';
      expect(CanonicalProofEncoder.computeRequestHash(call.arguments['value'] as Uint8List),
          'KR8BJVNaw_qEN_DaD4iPk6QeltwBoSdtS8oWw76D5QQ');
      return Uint8List.fromList([1,2,3]);
    });
    final proof = await AppleSecurity(BankingSecurityEnvironment.staging, 'user', 'gen')
        .prepareEnrollment(operationId: 'one', challenge: 'nonce',
            expiry: DateTime.utc(2100), intendedAction: 'POST /pair');
    expect(methods, ['createApproval','attestKey','approve','attest']);
    expect(proof['attestation'], 'AQID');
  });

  test('cancelled enrollment cleans only the newly staged approval key', () async {
    final methods = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      methods.add(call.method);
      if (call.method == 'createApproval') return Uint8List.fromList(List.filled(65, 4));
      if (call.method == 'attestKey') return 'test';
      if (call.method == 'approve') throw PlatformException(code: 'cancelled');
      return null;
    });
    await expectLater(AppleSecurity(BankingSecurityEnvironment.staging, 'user', 'gen')
        .prepareEnrollment(operationId: 'one', challenge: 'nonce',
            expiry: DateTime.utc(2100), intendedAction: 'POST /pair'),
        throwsA(isA<PlatformException>()));
    expect(methods, ['createApproval','attestKey','approve','removeApproval']);
  });
}
