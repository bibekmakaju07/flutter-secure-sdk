import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:flutter_banking_security/flutter_banking_security.dart';
import 'package:flutter_banking_security/src/bridge/banking_security_bridge.dart';
import 'package:flutter_test/flutter_test.dart';

const String _pinA = 'sha256/47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';
const String _pinB = 'sha256/n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=';

final class _FakeNetworkBridge implements BankingSecurityBridge {
  int configureCalls = 0;
  int executeCalls = 0;
  int closeCalls = 0;
  final List<String> cancelledRequestIds = <String>[];
  NativePinnedHttpRequest? lastRequest;
  Future<NativePinnedHttpResponse> Function(NativePinnedHttpRequest req)?
  handler;

  @override
  bool get isSupportedPlatform => true;

  @override
  Future<void> configurePinnedClient({
    required String clientHandle,
    required BankingSecurityConfig config,
  }) async {
    configureCalls += 1;
  }

  @override
  Future<NativePinnedHttpResponse> executePinnedHttpRequest(
    NativePinnedHttpRequest request,
  ) async {
    executeCalls += 1;
    lastRequest = request;
    final fn = handler;
    if (fn != null) {
      return fn(request);
    }
    return NativePinnedHttpResponse(
      statusCode: 200,
      statusMessage: 'OK',
      headers: const <MapEntry<String, String>>[
        MapEntry<String, String>('content-type', 'application/json'),
        MapEntry<String, String>('x-trace', 't1'),
        MapEntry<String, String>('x-trace', 't2'),
      ],
      bodyBytes: Uint8List.fromList(utf8.encode('{"ok":true}')),
      tlsProtocol: 'TLSv1.3',
      cipherSuite: 'TLS_AES_256_GCM_SHA384',
    );
  }

  @override
  Future<void> cancelHttpRequest(String requestId) async {
    cancelledRequestIds.add(requestId);
  }

  @override
  Future<void> closeInstance(String clientHandle) async {
    closeCalls += 1;
  }

  @override
  Future<DeviceRegistrationProof> createDeviceRegistrationProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required DeviceRegistrationRequest request,
  }) => throw UnimplementedError();

  @override
  Future<DeviceResetProof> createDeviceResetProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required DeviceResetRequest request,
  }) => throw UnimplementedError();

  @override
  Future<LoginProof> createLoginProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required LoginProofRequest request,
  }) => throw UnimplementedError();

  @override
  Future<SessionRefreshProof> createSessionRefreshProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required SessionRefreshRequest request,
  }) => throw UnimplementedError();

  @override
  Future<TransactionProof> createTransactionProof({
    required String clientHandle,
    required BankingSecurityConfig config,
    required TransactionProofRequest request,
  }) => throw UnimplementedError();

  @override
  Future<void> preparePlayIntegrity({
    required String clientHandle,
    required PlayIntegrityConfig config,
  }) async {}

  @override
  Future<DeviceRiskReport> readDeviceRiskSignals() =>
      throw UnimplementedError();
}

void main() {
  late _FakeNetworkBridge bridge;
  late BankingSecurity security;
  late Dio dio;

  setUp(() {
    bridge = _FakeNetworkBridge();
    security = BankingSecurity.forTesting(
      config: BankingSecurityConfig(
        environment: BankingSecurityEnvironment.staging,
        playIntegrity: const PlayIntegrityConfig(
          cloudProjectNumber: 900100200300,
        ),
        pinning: PinningPolicy(
          hosts: <PinnedHostPolicy>[
            PinnedHostPolicy(
              host: 'api.bank.example',
              sha256Pins: const <String>[_pinA, _pinB],
            ),
          ],
          maxRequestBodyBytes: 256,
          maxResponseBodyBytes: 1024,
        ),
      ),
      bridge: bridge,
    );
    dio = Dio(
      BaseOptions(
        baseUrl: 'https://api.bank.example',
        connectTimeout: const Duration(seconds: 5),
        sendTimeout: const Duration(seconds: 5),
        receiveTimeout: const Duration(seconds: 8),
        followRedirects: false,
      ),
    );
    dio.httpClientAdapter = security.createPinnedDioAdapter();
  });

  tearDown(() async {
    await security.close();
  });

  test(
    'executes approved HTTPS request and preserves status, multi-value headers, and body',
    () async {
      final response = await dio.post<Map<String, dynamic>>(
        '/v1/accounts',
        data: <String, Object>{'scope': 'summary'},
      );

      expect(response.statusCode, 200);
      expect(response.data, <String, dynamic>{'ok': true});
      expect(response.headers['x-trace'], <String>['t1', 't2']);
      expect(bridge.executeCalls, 1);
      expect(bridge.lastRequest?.connectTimeoutMs, 5000);
      expect(bridge.lastRequest?.receiveTimeoutMs, 8000);
    },
  );

  test(
    'blocks HTTP downgrade, unapproved host, userinfo, conflicting Host header, and oversized body before bridge executes',
    () async {
      // 1. Cleartext HTTP
      await expectLater(
        dio.get<String>('http://api.bank.example/v1/accounts'),
        throwsA(
          isA<DioException>().having(
            (e) => (e.error as BankingSecurityException).code,
            'error.code',
            BankingSecurityErrorCode.unapprovedOrigin,
          ),
        ),
      );

      // 2. Unapproved destination host
      await expectLater(
        dio.get<String>('https://attacker.example/v1/accounts'),
        throwsA(
          isA<DioException>().having(
            (e) => (e.error as BankingSecurityException).code,
            'error.code',
            BankingSecurityErrorCode.unapprovedOrigin,
          ),
        ),
      );

      // 3. Embedded userinfo
      await expectLater(
        dio.get<String>('https://user:secret@api.bank.example/v1/accounts'),
        throwsA(
          isA<DioException>().having(
            (e) => (e.error as BankingSecurityException).code,
            'error.code',
            BankingSecurityErrorCode.unapprovedOrigin,
          ),
        ),
      );

      // 4. Conflicting Host header
      await expectLater(
        dio.get<String>(
          'https://api.bank.example/v1/accounts',
          options: Options(headers: <String, Object>{'Host': 'spoof.example'}),
        ),
        throwsA(
          isA<DioException>().having(
            (e) => (e.error as BankingSecurityException).code,
            'error.code',
            BankingSecurityErrorCode.unapprovedOrigin,
          ),
        ),
      );

      // 5. Oversized request body (> 256 bytes)
      await expectLater(
        dio.post<String>('/v1/upload', data: 'A' * 512),
        throwsA(
          isA<DioException>().having(
            (e) => (e.error as BankingSecurityException).code,
            'error.code',
            BankingSecurityErrorCode.requestBodyTooLarge,
          ),
        ),
      );

      // Zero protected requests ever touched the native transport!
      expect(bridge.executeCalls, 0);
    },
  );

  test(
    'blocks 3xx redirects and maps native pinMismatch, timeout, and cancellation cleanly',
    () async {
      // 302 redirect defense-in-depth
      bridge.handler = (_) async => NativePinnedHttpResponse(
        statusCode: 302,
        statusMessage: 'Found',
        headers: const <MapEntry<String, String>>[
          MapEntry<String, String>('location', 'https://attacker.example/'),
        ],
        bodyBytes: Uint8List(0),
      );
      await expectLater(
        dio.get<String>('/v1/payments'),
        throwsA(
          isA<DioException>().having(
            (e) => (e.error as BankingSecurityException).code,
            'error.code',
            BankingSecurityErrorCode.redirectBlocked,
          ),
        ),
      );

      // Native pin mismatch -> DioExceptionType.badCertificate + pinMismatch
      bridge.handler = (_) async => throw const BankingSecurityException(
        code: BankingSecurityErrorCode.pinMismatch,
        message: 'SPKI mismatch',
        recommendedAction: RecommendedNextAction.blockAction,
      );
      await expectLater(
        dio.get<String>('/v1/payments'),
        throwsA(
          isA<DioException>()
              .having((e) => e.type, 'type', DioExceptionType.badCertificate)
              .having(
                (e) => (e.error as BankingSecurityException).code,
                'error.code',
                BankingSecurityErrorCode.pinMismatch,
              ),
        ),
      );

      // Ambiguous submission timeout -> recommends checking transaction status
      bridge.handler = (_) async => throw const BankingSecurityException(
        code: BankingSecurityErrorCode.requestTimeoutUnknownStatus,
        message: 'Timed out waiting for response',
        recommendedAction: RecommendedNextAction.checkTransactionStatus,
      );
      await expectLater(
        dio.post<String>('/v1/payments/execute', data: '{}'),
        throwsA(
          isA<DioException>().having(
            (e) => (e.error as BankingSecurityException).recommendedAction,
            'recommendedAction',
            RecommendedNextAction.checkTransactionStatus,
          ),
        ),
      );

      // Cancellation propagates cancelHttpRequest to native bridge
      final inflight = Completer<NativePinnedHttpResponse>();
      bridge.handler = (_) => inflight.future;
      final cancelToken = CancelToken();
      final future = dio.get<String>('/v1/slow', cancelToken: cancelToken);
      await Future<void>.delayed(const Duration(milliseconds: 20));
      cancelToken.cancel('User navigated away');
      inflight.completeError(
        const BankingSecurityException(
          code: BankingSecurityErrorCode.userCancelled,
          message: 'Canceled',
          recommendedAction: RecommendedNextAction.blockAction,
        ),
      );
      await expectLater(
        future,
        throwsA(
          isA<DioException>().having(
            (e) => e.type,
            'type',
            DioExceptionType.cancel,
          ),
        ),
      );
      expect(bridge.cancelledRequestIds, isNotEmpty);
    },
  );

  test(
    'close() evicts native client and blocks subsequent requests with pluginClosed',
    () async {
      await security.close();
      expect(security.isClosed, isTrue);
      expect(bridge.closeCalls, 1);

      await expectLater(
        dio.get<String>('/v1/accounts'),
        throwsA(
          isA<DioException>().having(
            (e) => (e.error as BankingSecurityException).code,
            'error.code',
            BankingSecurityErrorCode.pluginClosed,
          ),
        ),
      );
    },
  );
}
