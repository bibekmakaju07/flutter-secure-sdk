package com.banking.security.flutter_banking_security

/**
 * Typed native exception raised by `flutter_banking_security` components and
 * translated into a safe [BankingSecurityBridgeError] across the Pigeon bridge.
 *
 * Messages and detail codes MUST NOT contain raw Play Integrity tokens,
 * signatures, private keys, challenges, authorization headers, or customer PII.
 *
 * @property code Stable machine-readable error code matching Dart
 *   `BankingSecurityErrorCode`.
 * @property message Safe non-sensitive diagnostic description.
 * @property detailCode Optional opaque platform status code (for example a
 *   Play Integrity numeric error code).
 */
class BankingSecurityNativeException(
    val code: String,
    override val message: String,
    val detailCode: String? = null,
    cause: Throwable? = null,
) : Exception(message, cause) {

    /**
     * Converts this native exception into a Pigeon [BankingSecurityBridgeError]
     * without leaking stack traces or sensitive runtime values.
     */
    fun toBridgeError(): BankingSecurityBridgeError =
        BankingSecurityBridgeError(
            code = code,
            message = message,
            details = detailCode,
        )

    companion object {
        const val UNSUPPORTED_PLATFORM = "UNSUPPORTED_PLATFORM"
        const val INVALID_CONFIGURATION = "INVALID_CONFIGURATION"
        const val PLUGIN_CLOSED = "PLUGIN_CLOSED"
        const val UNAPPROVED_ORIGIN = "UNAPPROVED_ORIGIN"
        const val REDIRECT_BLOCKED = "REDIRECT_BLOCKED"
        const val TLS_TRUST_FAILURE = "TLS_TRUST_FAILURE"
        const val PIN_MISMATCH = "PIN_MISMATCH"
        const val NETWORK_UNAVAILABLE = "NETWORK_UNAVAILABLE"
        const val REQUEST_TIMEOUT_UNKNOWN_STATUS = "REQUEST_TIMEOUT_UNKNOWN_STATUS"
        const val REQUEST_BODY_TOO_LARGE = "REQUEST_BODY_TOO_LARGE"
        const val RESPONSE_BODY_TOO_LARGE = "RESPONSE_BODY_TOO_LARGE"
        const val PLAY_INTEGRITY_UNAVAILABLE = "PLAY_INTEGRITY_UNAVAILABLE"
        const val PLAY_INTEGRITY_QUOTA_EXCEEDED = "PLAY_INTEGRITY_QUOTA_EXCEEDED"
        const val PLAY_INTEGRITY_TRANSIENT_FAILURE = "PLAY_INTEGRITY_TRANSIENT_FAILURE"
        const val CHALLENGE_EXPIRED = "CHALLENGE_EXPIRED"
        const val KEY_NOT_FOUND = "KEY_NOT_FOUND"
        const val KEY_ALREADY_EXISTS = "KEY_ALREADY_EXISTS"
        const val KEY_INVALIDATED = "KEY_INVALIDATED"
        const val HARDWARE_UNSUPPORTED = "HARDWARE_UNSUPPORTED"
        const val BIOMETRIC_UNAVAILABLE = "BIOMETRIC_UNAVAILABLE"
        const val USER_CANCELLED = "USER_CANCELLED"
        const val ACTIVITY_UNAVAILABLE = "ACTIVITY_UNAVAILABLE"
        const val SERVER_DENIED = "SERVER_DENIED"
        const val INTERNAL_ERROR = "INTERNAL_ERROR"
    }
}

/**
 * Clock abstraction enabling deterministic challenge expiry and backoff tests.
 */
fun interface SecurityClock {
    /** Returns current UTC wall-clock time in epoch milliseconds. */
    fun nowEpochMs(): Long

    companion object {
        /** Default production system clock. */
        val SYSTEM: SecurityClock = SecurityClock { System.currentTimeMillis() }
    }
}
