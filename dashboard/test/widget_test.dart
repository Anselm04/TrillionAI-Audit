import 'package:flutter_test/flutter_test.dart';
import 'package:trillionai_audit_dashboard/main.dart';

void main() {
  testWidgets('dashboard clearly labels internal report limitations', (tester) async {
    await tester.pumpWidget(const AuditApp());
    expect(find.text('Internal evidence console'), findsOneWidget);
    expect(find.textContaining('not an independent certification'), findsOneWidget);
  });
}
