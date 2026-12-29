import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';

import 'models/banking_security_config.dart';

/// Per-account, per-environment local storage and native window controls.
final class DeviceControls {
  /// Use an opaque bank-issued account reference.
  DeviceControls(this.environment, this.account) {
    if (account.trim().isEmpty) throw ArgumentError('Empty binding');
  }

  /// Bank deployment.
  final BankingSecurityEnvironment environment;

  /// Account binding.
  final String account;

  static const _channel = MethodChannel('banking/controls/v1');

  String _id(String name) =>
      sha256.convert(utf8.encode(jsonEncode([environment.name, account, name]))).toString();

  /// Writes at most 64 KiB to device-only storage.
  Future<void> write(String name, Uint8List value) =>
      _channel.invokeMethod<void>('write', {'id': _id(name), 'value': value});

  /// Reads an entry, returning null only for a missing record.
  Future<Uint8List?> read(String name) =>
      _channel.invokeMethod<Uint8List>('read', {'id': _id(name)});

  /// Removes an entry during logout or deregistration.
  Future<void> delete(String name) =>
      _channel.invokeMethod<void>('delete', {'id': _id(name)});

  /// Delete an Android signing key only after confirmed bank revocation.
  Future<void> deleteRevokedAndroidKey(String reference) =>
      _channel.invokeMethod<void>('retire', {
        'id': reference, 'account': account, 'env': environment.name,
      });

  /// Enable protection on the attached window. Reapply on recreation.
  Future<void> protect() => _channel.invokeMethod<void>('protect');

  /// Additional platform-specific advisory values.
  Future<Map<String, dynamic>> risk() async =>
      await _channel.invokeMapMethod<String, dynamic>('risk') ?? {};
}
