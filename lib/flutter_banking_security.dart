/// Reusable Android banking security plugin providing:
/// - Native OkHttp SPKI-pinned [HttpClientAdapter] for Dio (`PT-002`)
/// - Google Play Integrity Standard provider preparation and token binding (`PT-001`)
/// - Hardware-backed Android Keystore EC P-256 attestation and proofs (`PT-001`)
/// - Structured, tri-state advisory device risk reporting (`PT-001`)
///
/// The public API is independent of generated Pigeon bridge types.
library;

export 'src/banking_security.dart' show BankingSecurity;
export 'src/errors/banking_security_exception.dart'
    show
        BankingSecurityErrorCode,
        BankingSecurityException,
        RecommendedNextAction;
export 'src/models/banking_security_config.dart'
    show
        BankingSecurityConfig,
        BankingSecurityEnvironment,
        KeyProtectionPreference,
        PinnedHostPolicy,
        PinningPolicy,
        PlayIntegrityConfig;
export 'src/models/device_risk_report.dart'
    show DeviceRiskReport, RiskSignalFinding, RiskSignalState;
export 'src/models/proof_models.dart'
    show
        BiometricPromptConfig,
        DeviceRegistrationProof,
        DeviceRegistrationRequest,
        DeviceResetProof,
        DeviceResetRequest,
        KeySecurityLevelAdvisory,
        LoginProof,
        LoginProofRequest,
        ProofOperationType,
        ProofProtocol,
        SessionRefreshProof,
        SessionRefreshRequest,
        TransactionDetails,
        TransactionProof,
        TransactionProofRequest;
export 'src/protocol/canonical_proof_encoder.dart' show CanonicalProofEncoder;

export 'src/enrolled_keys.dart';
export 'src/device_controls.dart';
export 'src/apple_security.dart';
export 'src/banking_lock.dart';
