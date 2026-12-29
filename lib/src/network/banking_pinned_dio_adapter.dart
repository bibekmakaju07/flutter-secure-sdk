import 'dart:async';
import 'dart:typed_data';

import 'package:dio/dio.dart';

import '../bridge/banking_security_bridge.dart';
import '../errors/banking_security_exception.dart';
import '../models/banking_security_config.dart';
import '../validation/config_validator.dart';

/// Dio [HttpClientAdapter] backed by the native Android OkHttp client and its
/// `CertificatePinner`.
///
/// Construct via [BankingSecurity.createPinnedDioAdapter]. Do not replace this
/// adapter with a permissive fallback client on failure.
final class BankingPinnedDioAdapter implements HttpClientAdapter {
  /// Internal constructor invoked by [BankingSecurity.createPinnedDioAdapter].
  BankingPinnedDioAdapter.internal({
    required this._clientHandle,
    required this._config,
    required this._bridge,
    required this._ensureNativeConfigured,
    required this._isOwnerClosed,
  });

  final String _clientHandle;
  final BankingSecurityConfig _config;
  final BankingSecurityBridge _bridge;
  final Future<void> Function() _ensureNativeConfigured;
  final bool Function() _isOwnerClosed;

  bool _closed = false;

  /// Whether this adapter has been retired.
  bool get isClosed => _closed && _inFlightRequestIds.isEmpty;
  int _requestCounter = 0;
  final Set<String> _inFlightRequestIds = <String>{};

  static const int _defaultConnectTimeoutMs = 15000;
  static const int _defaultSendTimeoutMs = 15000;
  static const int _defaultReceiveTimeoutMs = 30000;

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    if (_closed || _isOwnerClosed()) {
      throw _wrapDioException(
        options,
        const BankingSecurityException(
          code: BankingSecurityErrorCode.pluginClosed,
          message:
              'Cannot execute HTTP request because the pinned Dio adapter or '
              'BankingSecurity instance has been closed.',
          recommendedAction: RecommendedNextAction.blockAction,
        ),
        DioExceptionType.unknown,
      );
    }

    if (!_bridge.isSupportedPlatform) {
      throw _wrapDioException(
        options,
        const BankingSecurityException(
          code: BankingSecurityErrorCode.unsupportedPlatform,
          message:
              'Pinned banking HTTP transport is supported on Android 8.1+ '
              '(API 27+) only.',
          recommendedAction: RecommendedNextAction.blockAction,
        ),
        DioExceptionType.unknown,
      );
    }

    // Fail closed locally before touching the network stack or reading body.
    try {
      BankingSecurityValidator.validateRequestOrigin(
        uri: options.uri,
        policy: _config.pinning,
        headers: options.headers,
      );
    } on BankingSecurityException catch (error) {
      throw _wrapDioException(options, error, DioExceptionType.badCertificate);
    }

    final requestId = '$_clientHandle:${++_requestCounter}';
    var cancelled = false;

    if (cancelFuture != null) {
      unawaited(
        cancelFuture.then((_) {
          cancelled = true;
          if (_inFlightRequestIds.contains(requestId)) {
            unawaited(_bridge.cancelHttpRequest(requestId));
          }
        }),
      );
    }

    // Buffer bounded request bytes strictly up to maxRequestBodyBytes.
    Uint8List? bodyBytes;
    if (requestStream != null) {
      bodyBytes = await _collectBoundedStream(
        requestStream: requestStream,
        maxBytes: _config.pinning.maxRequestBodyBytes,
        options: options,
        isCancelled: () => cancelled,
      );
    }

    if (cancelled) {
      throw _wrapDioException(
        options,
        const BankingSecurityException(
          code: BankingSecurityErrorCode.userCancelled,
          message: 'Banking HTTP request was canceled before transmission.',
          recommendedAction: RecommendedNextAction.blockAction,
        ),
        DioExceptionType.cancel,
      );
    }

    try {
      await _ensureNativeConfigured();
    } on BankingSecurityException catch (error) {
      throw _wrapDioException(options, error, DioExceptionType.unknown);
    }

    final headers = _flattenHeaders(options.headers);
    final connectTimeoutMs = _resolveTimeoutMs(
      options.connectTimeout,
      _defaultConnectTimeoutMs,
    );
    final sendTimeoutMs = _resolveTimeoutMs(
      options.sendTimeout,
      _defaultSendTimeoutMs,
    );
    final receiveTimeoutMs = _resolveTimeoutMs(
      options.receiveTimeout,
      _defaultReceiveTimeoutMs,
    );

    _inFlightRequestIds.add(requestId);
    try {
      final response = await _bridge.executePinnedHttpRequest(
        NativePinnedHttpRequest(
          clientHandle: _clientHandle,
          requestId: requestId,
          method: options.method.toUpperCase(),
          url: options.uri.toString(),
          headers: headers,
          bodyBytes: bodyBytes,
          connectTimeoutMs: connectTimeoutMs,
          sendTimeoutMs: sendTimeoutMs,
          receiveTimeoutMs: receiveTimeoutMs,
        ),
      );

      // Defense in depth: native OkHttp already disables redirects and rejects
      // 3xx on protected calls, but enforce the invariant here as well.
      if (response.statusCode >= 300 && response.statusCode < 400) {
        throw const BankingSecurityException(
          code: BankingSecurityErrorCode.redirectBlocked,
          message:
              'HTTP redirect response (${300}..399) was blocked on a protected '
              'banking request.',
          recommendedAction: RecommendedNextAction.blockAction,
        );
      }

      final responseHeaders = <String, List<String>>{};
      for (final header in response.headers) {
        final key = header.key.toLowerCase();
        responseHeaders.putIfAbsent(key, () => <String>[]).add(header.value);
      }

      return ResponseBody.fromBytes(
        response.bodyBytes,
        response.statusCode,
        statusMessage: response.statusMessage,
        headers: responseHeaders,
        isRedirect: false,
      );
    } on BankingSecurityException catch (error) {
      throw _wrapDioException(options, error, _mapErrorToDioType(error.code));
    } finally {
      _inFlightRequestIds.remove(requestId);
    }
  }

  @override
  void close({bool force = false}) {
    _closed = true;
    if (force) {
      for (final requestId in List<String>.of(_inFlightRequestIds)) {
        unawaited(_bridge.cancelHttpRequest(requestId));
      }
      _inFlightRequestIds.clear();
    }
  }

  Future<Uint8List> _collectBoundedStream({
    required Stream<Uint8List> requestStream,
    required int maxBytes,
    required RequestOptions options,
    required bool Function() isCancelled,
  }) async {
    final builder = BytesBuilder(copy: false);
    var total = 0;
    await for (final chunk in requestStream) {
      if (isCancelled()) {
        throw _wrapDioException(
          options,
          const BankingSecurityException(
            code: BankingSecurityErrorCode.userCancelled,
            message: 'Banking HTTP request was canceled while reading body.',
            recommendedAction: RecommendedNextAction.blockAction,
          ),
          DioExceptionType.cancel,
        );
      }
      total += chunk.length;
      if (total > maxBytes) {
        throw _wrapDioException(
          options,
          BankingSecurityException(
            code: BankingSecurityErrorCode.requestBodyTooLarge,
            message:
                'Request body exceeded the configured bounded limit of '
                '$maxBytes bytes before transmission.',
            recommendedAction: RecommendedNextAction.blockAction,
          ),
          DioExceptionType.unknown,
        );
      }
      builder.add(chunk);
    }
    return builder.toBytes();
  }

  static List<MapEntry<String, String>> _flattenHeaders(
    Map<String, dynamic> headers,
  ) {
    final flattened = <MapEntry<String, String>>[];
    for (final entry in headers.entries) {
      final key = entry.key;
      final value = entry.value;
      if (value == null) continue;
      if (value is List) {
        for (final item in value) {
          if (item != null) {
            flattened.add(MapEntry<String, String>(key, item.toString()));
          }
        }
      } else {
        flattened.add(MapEntry<String, String>(key, value.toString()));
      }
    }
    return flattened;
  }

  static int _resolveTimeoutMs(Duration? duration, int fallbackMs) {
    if (duration == null || duration <= Duration.zero) {
      return fallbackMs;
    }
    return duration.inMilliseconds;
  }

  static DioExceptionType _mapErrorToDioType(BankingSecurityErrorCode code) =>
      switch (code) {
        BankingSecurityErrorCode.userCancelled => DioExceptionType.cancel,
        BankingSecurityErrorCode.tlsTrustFailure ||
        BankingSecurityErrorCode.pinMismatch ||
        BankingSecurityErrorCode.unapprovedOrigin ||
        BankingSecurityErrorCode.redirectBlocked =>
          DioExceptionType.badCertificate,
        BankingSecurityErrorCode.requestTimeoutUnknownStatus =>
          DioExceptionType.receiveTimeout,
        BankingSecurityErrorCode.networkUnavailable =>
          DioExceptionType.connectionError,
        _ => DioExceptionType.unknown,
      };

  static DioException _wrapDioException(
    RequestOptions options,
    BankingSecurityException securityError,
    DioExceptionType type,
  ) {
    return DioException(
      requestOptions: options,
      type: type,
      error: securityError,
      message: securityError.message,
    );
  }
}
