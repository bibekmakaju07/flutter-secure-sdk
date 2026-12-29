import 'package:flutter/services.dart';
import 'package:flutter_banking_security_example/manual.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('manual lab runs storage check and opens lock demo', (tester) async {
    const channel = MethodChannel('banking/controls/v1');
    final values = <String, Uint8List>{};
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      final id = call.arguments['id'] as String;
      if (call.method == 'write') values[id] = call.arguments['value'] as Uint8List;
      if (call.method == 'delete') values.remove(id);
      return values[id];
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    await tester.pumpWidget(const ManualApp());
    await tester.tap(find.text('Test secure storage'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Second account isolated'), findsOneWidget);
    expect(values, isEmpty);
    await tester.ensureVisible(find.text('Test background lock'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Test background lock'));
    await tester.pumpAndSettle();
    expect(find.text('Simulate successful login'), findsOneWidget);
    await tester.tap(find.text('Simulate successful login'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Unlocked demo'), findsOneWidget);
  });
}
