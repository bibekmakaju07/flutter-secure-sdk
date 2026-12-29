import 'package:flutter_banking_security/flutter_banking_security.dart';
import 'package:flutter_banking_security/src/validation/config_validator.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('Only direct subdomains inherit pins', () {
    final host = PinnedHostPolicy(
      host: 'bank.example',
      allowSubdomains: true,
      sha256Pins: const ['sha256/47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='],
    );
    final policy = PinningPolicy(hosts: [host]);
    PinnedHostPolicy check(String name) =>
        BankingSecurityValidator.validateRequestOrigin(
          uri: Uri.https(name, '/'),
          policy: policy,
          headers: const {},
        );
    expect(check('api.bank.example'), same(host));
    expect(() => check('inner.api.bank.example'),
        throwsA(isA<BankingSecurityException>()));
  });
}
