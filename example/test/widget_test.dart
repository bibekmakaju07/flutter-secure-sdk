import 'package:flutter_banking_security_example/main.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets(
    'BankingSecurityExampleApp renders workflow actions and checklist tab',
    (WidgetTester tester) async {
      await tester.pumpWidget(const BankingSecurityExampleApp());

      expect(find.text('Banking Security SDK Demo'), findsOneWidget);
      expect(find.text('1. Warm Play Integrity'), findsOneWidget);
      expect(find.text('2. Read Advisory Risk'), findsOneWidget);
      expect(find.text('Device Checklist'), findsOneWidget);

      await tester.tap(find.text('Device Checklist'));
      await tester.pumpAndSettle();

      expect(
        find.textContaining('Certified API 27 (Android 8.1)'),
        findsOneWidget,
      );
    },
  );
}
