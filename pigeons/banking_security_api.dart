import 'package:pigeon/pigeon.dart';

@ConfigurePigeon(
  PigeonOptions(
    dartOut: 'lib/src/bridge/banking_security_api.g.dart',
    dartOptions: DartOptions(),
    kotlinOut:
        'android/src/main/kotlin/com/banking/security/flutter_banking_security/BankingSecurityApi.g.kt',
    kotlinOptions: KotlinOptions(
      package: 'com.banking.security.flutter_banking_security',
      errorClassName: 'BankingSecurityBridgeError',
    ),
  ),
)
enum BridgeEnvironment {
  staging,
  production,
}

enum BridgeKeyProtectionPreference {
  teeOrStrongBox,
  teeRequired,
}

enum BridgeRiskSignalState {
  detected,
  notDetected,
  unknown,
}

enum BridgeKeySecurityLevel {
  strongBox,
  trustedExecutionEnvironment,
  software,
  unknown,
}

class BridgePinnedHostPolicy {
  BridgePinnedHostPolicy({
    required this.host,
    required this.port,
    required this.sha256Pins,
    required this.allowSubdomains,
  });

  final String host;
  final int port;
  final List<String> sha256Pins;
  final bool allowSubdomains;
}

class BridgePinningClientConfig {
  BridgePinningClientConfig({
    required this.clientHandle,
    required this.environment,
    required this.hosts,
    required this.maxRequestBodyBytes,
    required this.maxResponseBodyBytes,
    required this.debugTestTrustAnchorsPem,
  });

  final String clientHandle;
  final BridgeEnvironment environment;
  final List<BridgePinnedHostPolicy> hosts;
  final int maxRequestBodyBytes;
  final int maxResponseBodyBytes;
  final List<String> debugTestTrustAnchorsPem;
}

class BridgeHttpHeader {
  BridgeHttpHeader({
    required this.name,
    required this.value,
  });

  final String name;
  final String value;
}

class BridgePinnedHttpRequest {
  BridgePinnedHttpRequest({
    required this.clientHandle,
    required this.requestId,
    required this.method,
    required this.url,
    required this.headers,
    this.bodyBytes,
    required this.connectTimeoutMs,
    required this.sendTimeoutMs,
    required this.receiveTimeoutMs,
  });

  final String clientHandle;
  final String requestId;
  final String method;
  final String url;
  final List<BridgeHttpHeader> headers;
  final Uint8List? bodyBytes;
  final int connectTimeoutMs;
  final int sendTimeoutMs;
  final int receiveTimeoutMs;
}

class BridgePinnedHttpResponse {
  BridgePinnedHttpResponse({
    required this.statusCode,
    required this.statusMessage,
    required this.headers,
    required this.bodyBytes,
    this.tlsProtocol,
    this.cipherSuite,
  });

  final int statusCode;
  final String statusMessage;
  final List<BridgeHttpHeader> headers;
  final Uint8List bodyBytes;
  final String? tlsProtocol;
  final String? cipherSuite;
}

class BridgePlayIntegrityConfig {
  BridgePlayIntegrityConfig({
    required this.clientHandle,
    required this.cloudProjectNumber,
    required this.maxTransientRetries,
    required this.initialRetryDelayMs,
    required this.maxRetryDelayMs,
  });

  final String clientHandle;
  final int cloudProjectNumber;
  final int maxTransientRetries;
  final int initialRetryDelayMs;
  final int maxRetryDelayMs;
}

class BridgeRiskSignalFinding {
  BridgeRiskSignalFinding({
    required this.id,
    required this.state,
    required this.detail,
  });

  final String id;
  final BridgeRiskSignalState state;
  final String detail;
}

class BridgeDeviceRiskReport {
  BridgeDeviceRiskReport({
    required this.collectedAtEpochMs,
    required this.suBinaryAndRootArtifacts,
    required this.readWriteSystemPartition,
    required this.emulatorIndicators,
    required this.debuggerAttached,
    required this.debuggableBuild,
    required this.runtimeTamperingIndicators,
    this.installerPackageName,
    required this.installerLooksLikePlayStore,
    this.signingCertificateSha256,
    required this.androidApiLevel,
    required this.findings,
  });

  final int collectedAtEpochMs;
  final BridgeRiskSignalState suBinaryAndRootArtifacts;
  final BridgeRiskSignalState readWriteSystemPartition;
  final BridgeRiskSignalState emulatorIndicators;
  final BridgeRiskSignalState debuggerAttached;
  final BridgeRiskSignalState debuggableBuild;
  final BridgeRiskSignalState runtimeTamperingIndicators;
  final String? installerPackageName;
  final BridgeRiskSignalState installerLooksLikePlayStore;
  final String? signingCertificateSha256;
  final int androidApiLevel;
  final List<BridgeRiskSignalFinding> findings;
}

class BridgeBiometricPromptConfig {
  BridgeBiometricPromptConfig({
    required this.title,
    required this.subtitle,
    required this.negativeButtonText,
  });

  final String title;
  final String subtitle;
  final String negativeButtonText;
}

class BridgeDeviceRegistrationRequest {
  BridgeDeviceRegistrationRequest({
    required this.clientHandle,
    required this.environment,
    required this.playIntegrity,
    required this.keyProtectionPreference,
    required this.operationId,
    required this.accountBindingId,
    required this.challenge,
    required this.attestationChallengeBytes,
    required this.expiresAtEpochMs,
    required this.intendedAction,
    required this.requireBiometricForKeyUse,
    this.replaceRetiredKeyReference,
    this.biometricPrompt,
  });

  final String clientHandle;
  final BridgeEnvironment environment;
  final BridgePlayIntegrityConfig playIntegrity;
  final BridgeKeyProtectionPreference keyProtectionPreference;
  final String operationId;
  final String accountBindingId;
  final String challenge;
  final Uint8List attestationChallengeBytes;
  final int expiresAtEpochMs;
  final String intendedAction;
  final bool requireBiometricForKeyUse;
  final String? replaceRetiredKeyReference;
  final BridgeBiometricPromptConfig? biometricPrompt;
}

class BridgeDeviceRegistrationProof {
  BridgeDeviceRegistrationProof({
    required this.protocolVersion,
    required this.operationId,
    required this.keyReference,
    required this.certificateChainBase64,
    required this.signatureBase64,
    required this.playIntegrityToken,
    required this.requestHashBase64Url,
    required this.advisoryKeySecurityLevel,
    required this.biometricBoundKey,
    required this.issuedAtEpochMs,
  });

  final String protocolVersion;
  final String operationId;
  final String keyReference;
  final List<String> certificateChainBase64;
  final String signatureBase64;
  final String playIntegrityToken;
  final String requestHashBase64Url;
  final BridgeKeySecurityLevel advisoryKeySecurityLevel;
  final bool biometricBoundKey;
  final int issuedAtEpochMs;
}

class BridgeLoginProofRequest {
  BridgeLoginProofRequest({
    required this.clientHandle,
    required this.environment,
    required this.playIntegrity,
    required this.operationId,
    required this.accountBindingId,
    required this.keyReference,
    required this.challenge,
    required this.expiresAtEpochMs,
    required this.intendedAction,
    required this.authContextId,
    this.biometricPrompt,
  });

  final String clientHandle;
  final BridgeEnvironment environment;
  final BridgePlayIntegrityConfig playIntegrity;
  final String operationId;
  final String accountBindingId;
  final String keyReference;
  final String challenge;
  final int expiresAtEpochMs;
  final String intendedAction;
  final String authContextId;
  final BridgeBiometricPromptConfig? biometricPrompt;
}

class BridgeLoginProof {
  BridgeLoginProof({
    required this.protocolVersion,
    required this.operationId,
    required this.keyReference,
    required this.signatureBase64,
    required this.playIntegrityToken,
    required this.requestHashBase64Url,
    required this.biometricCryptoVerifiedLocally,
    required this.issuedAtEpochMs,
  });

  final String protocolVersion;
  final String operationId;
  final String keyReference;
  final String signatureBase64;
  final String playIntegrityToken;
  final String requestHashBase64Url;
  final bool biometricCryptoVerifiedLocally;
  final int issuedAtEpochMs;
}

class BridgeSessionRefreshRequest {
  BridgeSessionRefreshRequest({
    required this.clientHandle,
    required this.environment,
    required this.playIntegrity,
    required this.operationId,
    required this.accountBindingId,
    required this.sessionId,
    required this.keyReference,
    required this.challenge,
    required this.expiresAtEpochMs,
    required this.intendedAction,
  });

  final String clientHandle;
  final BridgeEnvironment environment;
  final BridgePlayIntegrityConfig playIntegrity;
  final String operationId;
  final String accountBindingId;
  final String sessionId;
  final String keyReference;
  final String challenge;
  final int expiresAtEpochMs;
  final String intendedAction;
}

class BridgeSessionRefreshProof {
  BridgeSessionRefreshProof({
    required this.protocolVersion,
    required this.operationId,
    required this.sessionId,
    required this.keyReference,
    required this.signatureBase64,
    required this.playIntegrityToken,
    required this.requestHashBase64Url,
    required this.issuedAtEpochMs,
  });

  final String protocolVersion;
  final String operationId;
  final String sessionId;
  final String keyReference;
  final String signatureBase64;
  final String playIntegrityToken;
  final String requestHashBase64Url;
  final int issuedAtEpochMs;
}

class BridgeTransactionProofRequest {
  BridgeTransactionProofRequest({
    required this.clientHandle,
    required this.environment,
    required this.playIntegrity,
    required this.operationId,
    required this.accountBindingId,
    required this.keyReference,
    required this.challenge,
    required this.expiresAtEpochMs,
    required this.intendedAction,
    required this.sourceAccountRef,
    required this.destinationAccountRef,
    required this.payeeDisplayName,
    required this.amountMinorUnits,
    required this.currencyCode,
    required this.feeMinorUnits,
    this.paymentReference,
    required this.idempotencyKey,
    this.biometricPrompt,
  });

  final String clientHandle;
  final BridgeEnvironment environment;
  final BridgePlayIntegrityConfig playIntegrity;
  final String operationId;
  final String accountBindingId;
  final String keyReference;
  final String challenge;
  final int expiresAtEpochMs;
  final String intendedAction;
  final String sourceAccountRef;
  final String destinationAccountRef;
  final String payeeDisplayName;
  final int amountMinorUnits;
  final String currencyCode;
  final int feeMinorUnits;
  final String? paymentReference;
  final String idempotencyKey;
  final BridgeBiometricPromptConfig? biometricPrompt;
}

class BridgeTransactionProof {
  BridgeTransactionProof({
    required this.protocolVersion,
    required this.operationId,
    required this.idempotencyKey,
    required this.keyReference,
    required this.signatureBase64,
    required this.playIntegrityToken,
    required this.requestHashBase64Url,
    required this.usedBiometricCryptoObject,
    required this.issuedAtEpochMs,
  });

  final String protocolVersion;
  final String operationId;
  final String idempotencyKey;
  final String keyReference;
  final String signatureBase64;
  final String playIntegrityToken;
  final String requestHashBase64Url;
  final bool usedBiometricCryptoObject;
  final int issuedAtEpochMs;
}

class BridgeDeviceResetRequest {
  BridgeDeviceResetRequest({
    required this.clientHandle,
    required this.environment,
    required this.playIntegrity,
    required this.operationId,
    required this.accountBindingId,
    required this.keyReference,
    required this.challenge,
    required this.expiresAtEpochMs,
    required this.intendedAction,
    required this.reasonCode,
    this.biometricPrompt,
  });

  final String clientHandle;
  final BridgeEnvironment environment;
  final BridgePlayIntegrityConfig playIntegrity;
  final String operationId;
  final String accountBindingId;
  final String keyReference;
  final String challenge;
  final int expiresAtEpochMs;
  final String intendedAction;
  final String reasonCode;
  final BridgeBiometricPromptConfig? biometricPrompt;
}

class BridgeDeviceResetProof {
  BridgeDeviceResetProof({
    required this.protocolVersion,
    required this.operationId,
    required this.keyReference,
    required this.signatureBase64,
    required this.playIntegrityToken,
    required this.requestHashBase64Url,
    required this.issuedAtEpochMs,
  });

  final String protocolVersion;
  final String operationId;
  final String keyReference;
  final String signatureBase64;
  final String playIntegrityToken;
  final String requestHashBase64Url;
  final int issuedAtEpochMs;
}

@HostApi()
abstract class BankingSecurityHostApi {
  @async
  void configurePinnedClient(BridgePinningClientConfig config);

  @async
  BridgePinnedHttpResponse executePinnedHttpRequest(
    BridgePinnedHttpRequest request,
  );

  void cancelHttpRequest(String requestId);

  @async
  void preparePlayIntegrity(BridgePlayIntegrityConfig config);

  @async
  BridgeDeviceRiskReport readDeviceRiskSignals();

  @async
  BridgeDeviceRegistrationProof createDeviceRegistrationProof(
    BridgeDeviceRegistrationRequest request,
  );

  @async
  BridgeLoginProof createLoginProof(BridgeLoginProofRequest request);

  @async
  BridgeSessionRefreshProof createSessionRefreshProof(
    BridgeSessionRefreshRequest request,
  );

  @async
  BridgeTransactionProof createTransactionProof(
    BridgeTransactionProofRequest request,
  );

  @async
  BridgeDeviceResetProof createDeviceResetProof(
    BridgeDeviceResetRequest request,
  );

  @async
  void closeInstance(String clientHandle);
}
