# Migration Guide: Moving to `flutter_banking_security`

This guide explains how to migrate an existing Flutter Android banking app from a custom Dart `IOHttpClientAdapter` (`badCertificateCallback` / `SecurityContext`) or a preflight pinning plugin such as `http_security_pinning` onto `BankingSecurity.createPinnedDioAdapter()`.

---

## 1. Why Previous Pinning Approaches Fail PT-002

| Legacy Pattern | Component Opening Connection | When Pinning Runs | Why PT-002 Failed |
| --- | --- | --- | --- |
| `http_security_pinning` preflight check | Separate platform socket opens connection A; Dart `HttpClient` opens connection B | Before Dio runs (returns a boolean `isPinned`) | **TOCTOU & Hookable Boolean**: attacker hooks the preflight boolean or intercepts connection B after preflight passes. |
| Custom `IOHttpClientAdapter` with `badCertificateCallback` | Dart `dart:io` `HttpClient` | Only invoked when system trust *fails*, or inspects leaf cert after handshake | Never runs if attacker installs a trusted user/system CA on a rooted device; often bypasses chain checks or hashes full cert instead of SPKI. |
| Dio interceptor checking certificate / custom `X-Pin-Valid` header | Default Dart `HttpClient` | Before or after request via Dart code | Pinning is not bound to the TLS socket transmitting the headers/body. |
| **`BankingSecurity.createPinnedDioAdapter()`** | **Native Android `OkHttpClient`** | **Inside TLS handshake (`CertificatePinner`) on the exact socket sending the request, before the first HTTP header or body byte is transmitted** | Preserves full system CA chain + validity + `OkHostnameVerifier` + exact SHA-256 SPKI pins + disabled redirects + fail-closed origin allowlist. |

---

## 2. Before & After Migration

### Before (Vulnerable `IOHttpClientAdapter` / `http_security_pinning`)

```dart
// REMOVE: preflight boolean check (TOCTOU + hookable)
// final ok = await HttpSecurityPinning.check(serverURL: baseUrl, sha256Pins: pins);
// if (!ok) throw Exception('Not pinned');

// REMOVE: custom Dart IOHttpClientAdapter + badCertificateCallback
final dio = Dio(BaseOptions(baseUrl: 'https://api.bank.example'));
dio.httpClientAdapter = IOHttpClientAdapter(
  createHttpClient: () {
    final client = HttpClient();
    client.badCertificateCallback = (cert, host, port) {
      // VULNERABLE: not called for trusted rogue CA; easy to misimplement
      return _matchesLeafCertHash(cert);
    };
    return client;
  },
);
```

### After (`BankingSecurity.createPinnedDioAdapter()`)

```dart
final bankingSecurity = BankingSecurity(config: activeFlavorSecurityConfig);

Dio buildDedicatedBankingDio(String baseUrl) {
  final dio = Dio(
    BaseOptions(
      baseUrl: baseUrl,
      connectTimeout: const Duration(seconds: 15),
      sendTimeout: const Duration(seconds: 15),
      receiveTimeout: const Duration(seconds: 30),
      followRedirects: false, // Also enforced unconditionally in native OkHttp
    ),
  );
  dio.httpClientAdapter = bankingSecurity.createPinnedDioAdapter();
  return dio;
}

// Install on EVERY banking Dio client:
final primaryBankingDio = buildDedicatedBankingDio(flavor.baseUrl);
final challengeAndRefreshDio = buildDedicatedBankingDio(flavor.baseUrl);
final recoveryDio = buildDedicatedBankingDio(flavor.baseUrl);

// Keep unrelated third-party traffic (CMS, maps, public docs) strictly on a
// separate Dio instance that NEVER carries banking tokens or proofs:
final publicContentDio = Dio(BaseOptions(baseUrl: 'https://cdn.public.example'));
```

---

## 3. Which Interceptors Stay vs. Must Be Removed

### Keep (with hardening)
- **Auth token attachment interceptor**: attaches `Authorization: Bearer ...` ONLY for hosts in the banking origin allowlist.
- **Session refresh interceptor**: use `challengeAndRefreshDio` (also pinned!) and call `bankingSecurity.createSessionRefreshProof(...)` (which coalesces concurrent refreshes for the same `sessionId`).
- **Safe observability interceptor**: logs route path, HTTP status, latency, and `BankingSecurityErrorCode` ONLY — **redact** `Authorization`, `Cookie`, `Set-Cookie`, `playIntegrityToken`, `signatureBase64`, `challenge`, and `certificateChainBase64`.
- **Business error mapper**: inspects `DioException.error is BankingSecurityException` and routes using `code` + `recommendedAction` (especially `checkTransactionStatus` on `requestTimeoutUnknownStatus`).

### Remove / Replace
- Remove any `http_security_pinning` preflight interceptor or startup `isPinned()` gate.
- Remove any `IOHttpClientAdapter` `badCertificateCallback` or custom `SecurityContext` override for banking hosts.
- Remove any automatic retry interceptor on non-idempotent POST/PUT/DELETE routes (payments, transfers, device reset, registration). OkHttp's `retryOnConnectionFailure` is already disabled in the native adapter.
- Remove any fallback interceptor that retries a failed pinned request using a default unpinned `Dio` instance!

---

## 4. Route & Uncovered Traffic Inventory Checklist

When integrating into an existing banking app, inventory and document every path below so no traffic silently bypasses `flutter_banking_security`:

| Category | Route / Component | Covered by `flutter_banking_security`? | Required Action |
| --- | --- | --- | --- |
| Device enrollment | `/v1/devices/register/start`, `/complete` | **Yes** (pinned Dio + `createDeviceRegistrationProof`) | Enforce hardware attestation & Play Integrity server-side. |
| Device reset / recovery | `/v1/devices/reset/*`, `/v1/recovery/*` | **Yes** (pinned Dio + `createDeviceResetProof`) | Route lost keys to independent out-of-band bank recovery. |
| Login & token issuance | `/v1/auth/login/*` (incl. legacy routes) | **Yes** (pinned Dio + `createLoginProof`) | Disable or require proofs on all legacy login routes. |
| Token refresh | `/v1/auth/refresh/*` | **Yes** (pinned Dio + `createSessionRefreshProof`) | Pin the refresh Dio client identically; coalesce per `sessionId`. |
| Payments & beneficiaries | `/v1/payments/*`, `/v1/beneficiaries/*` | **Yes** (pinned Dio + `createTransactionProof`) | Bind exact customer-reviewed terms & enforce `idempotencyKey`. |
| Uploads & downloads | KYC documents, statements | **Yes** (within bounded `maxRequestBodyBytes` / `maxResponseBodyBytes`) | Reject oversized bodies cleanly or use dedicated pinned streaming endpoint if > 10 MiB. |
| `WebView` / `webview_flutter` | Terms, 3DS, support chat | **NO (Uncovered)** | Document as uncovered; never inject banking bearer tokens or proofs; prefer Custom Tabs for external auth. |
| `WebSocket` / SSE | Live FX quotes, notifications | **NO (Uncovered)** | Document as uncovered; do not transmit auth credentials or payment approvals over unpinned WebSockets. |
| Background workers (`WorkManager`) | Sync jobs | **NO (Uncovered)** | Do not execute sensitive banking mutations from unpinned background HTTP stacks. |
| Native third-party SDKs | Analytics, crash, push, KYC SDKs | **NO (Uncovered)** | Isolate credentials and PII; never pass raw proof tokens or session secrets into third-party SDKs. |
