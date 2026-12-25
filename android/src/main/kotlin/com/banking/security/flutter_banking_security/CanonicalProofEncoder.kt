package com.banking.security.flutter_banking_security

import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

/**
 * Deterministic length-prefixed UTF-8 binary encoder for the `FBS_PROOF_V1`
 * proof protocol.
 *
 * Produces byte-for-byte identical canonical output to the Dart
 * `CanonicalProofEncoder` and the documented banking backend verifier contract.
 * Never signs arbitrary caller-supplied buffers or map stringifications.
 */
object CanonicalProofEncoder {

    /** Version identifier embedded in every canonical payload. */
    const val PROTOCOL_VERSION: String = "FBS_PROOF_V1"

    private val MAGIC_HEADER: ByteArray = "FBS-PROOF-V1\n".toByteArray(StandardCharsets.UTF_8)

    /**
     * Encodes the canonical `FBS_PROOF_V1` payload for a device registration
     * operation.
     *
     * When to call: internally inside `createDeviceRegistrationProof` right
     * after generating the new key reference and before computing the Play
     * Integrity `requestHash` and possession signature.
     * Security purpose: binds registration parameters, attestation nonce, and
     * key reference into an unambiguous binary format.
     * Backend verification: required; the bank recomputes these exact bytes
     * from server-side registration state.
     * Failure handling: deterministic encoding does not fail on valid inputs.
     * Limits: does not encrypt payload fields; protects integrity only.
     */
    fun encodeDeviceRegistration(
        environment: BridgeEnvironment,
        operationId: String,
        accountBindingId: String,
        keyReference: String,
        challenge: String,
        attestationChallengeBytes: ByteArray,
        expiresAtEpochMs: Long,
        intendedAction: String,
        requireBiometricForKeyUse: Boolean,
        replaceRetiredKeyReference: String?,
    ): ByteArray {
        val attestationChallengeB64Url =
            Base64.getUrlEncoder().withoutPadding().encodeToString(attestationChallengeBytes)
        return encodeFields(
            listOf(
                "protocol_version" to PROTOCOL_VERSION,
                "operation_type" to "DEVICE_REGISTRATION",
                "environment" to environment.wireName(),
                "operation_id" to operationId,
                "account_binding_id" to accountBindingId,
                "key_reference" to keyReference,
                "challenge" to challenge,
                "attestation_challenge_b64url" to attestationChallengeB64Url,
                "expires_at_epoch_ms" to expiresAtEpochMs.toString(),
                "intended_action" to intendedAction,
                "require_biometric_for_key_use" to if (requireBiometricForKeyUse) "true" else "false",
                "replace_retired_key_reference" to replaceRetiredKeyReference,
            )
        )
    }

    /**
     * Encodes the canonical `FBS_PROOF_V1` payload for a login proof.
     */
    fun encodeLogin(
        environment: BridgeEnvironment,
        operationId: String,
        accountBindingId: String,
        keyReference: String,
        challenge: String,
        expiresAtEpochMs: Long,
        intendedAction: String,
        authContextId: String,
    ): ByteArray = encodeFields(
        listOf(
            "protocol_version" to PROTOCOL_VERSION,
            "operation_type" to "LOGIN",
            "environment" to environment.wireName(),
            "operation_id" to operationId,
            "account_binding_id" to accountBindingId,
            "key_reference" to keyReference,
            "challenge" to challenge,
            "expires_at_epoch_ms" to expiresAtEpochMs.toString(),
            "intended_action" to intendedAction,
            "auth_context_id" to authContextId,
        )
    )

    /**
     * Encodes the canonical `FBS_PROOF_V1` payload for a session refresh proof.
     */
    fun encodeSessionRefresh(
        environment: BridgeEnvironment,
        operationId: String,
        accountBindingId: String,
        sessionId: String,
        keyReference: String,
        challenge: String,
        expiresAtEpochMs: Long,
        intendedAction: String,
    ): ByteArray = encodeFields(
        listOf(
            "protocol_version" to PROTOCOL_VERSION,
            "operation_type" to "SESSION_REFRESH",
            "environment" to environment.wireName(),
            "operation_id" to operationId,
            "account_binding_id" to accountBindingId,
            "session_id" to sessionId,
            "key_reference" to keyReference,
            "challenge" to challenge,
            "expires_at_epoch_ms" to expiresAtEpochMs.toString(),
            "intended_action" to intendedAction,
        )
    )

    /**
     * Encodes the canonical `FBS_PROOF_V1` payload for a high-risk transaction
     * proof binding all customer-reviewed payment parameters.
     */
    fun encodeTransaction(
        environment: BridgeEnvironment,
        operationId: String,
        accountBindingId: String,
        keyReference: String,
        challenge: String,
        expiresAtEpochMs: Long,
        intendedAction: String,
        sourceAccountRef: String,
        destinationAccountRef: String,
        payeeDisplayName: String,
        amountMinorUnits: Long,
        currencyCode: String,
        feeMinorUnits: Long,
        paymentReference: String?,
        idempotencyKey: String,
    ): ByteArray = encodeFields(
        listOf(
            "protocol_version" to PROTOCOL_VERSION,
            "operation_type" to "TRANSACTION",
            "environment" to environment.wireName(),
            "operation_id" to operationId,
            "account_binding_id" to accountBindingId,
            "key_reference" to keyReference,
            "challenge" to challenge,
            "expires_at_epoch_ms" to expiresAtEpochMs.toString(),
            "intended_action" to intendedAction,
            "source_account_ref" to sourceAccountRef,
            "destination_account_ref" to destinationAccountRef,
            "payee_display_name" to payeeDisplayName,
            "amount_minor_units" to amountMinorUnits.toString(),
            "currency_code" to currencyCode,
            "fee_minor_units" to feeMinorUnits.toString(),
            "payment_reference" to paymentReference,
            "idempotency_key" to idempotencyKey,
        )
    )

    /**
     * Encodes the canonical `FBS_PROOF_V1` payload for a device reset proof.
     */
    fun encodeDeviceReset(
        environment: BridgeEnvironment,
        operationId: String,
        accountBindingId: String,
        keyReference: String,
        challenge: String,
        expiresAtEpochMs: Long,
        intendedAction: String,
        reasonCode: String,
    ): ByteArray = encodeFields(
        listOf(
            "protocol_version" to PROTOCOL_VERSION,
            "operation_type" to "DEVICE_RESET",
            "environment" to environment.wireName(),
            "operation_id" to operationId,
            "account_binding_id" to accountBindingId,
            "key_reference" to keyReference,
            "challenge" to challenge,
            "expires_at_epoch_ms" to expiresAtEpochMs.toString(),
            "intended_action" to intendedAction,
            "reason_code" to reasonCode,
        )
    )

    /**
     * Encodes an ordered list of `(name, nullableValue)` pairs with explicit
     * big-endian uint32 UTF-8 byte lengths and null markers.
     */
    fun encodeFields(fields: List<Pair<String, String?>>): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(MAGIC_HEADER)
        writeUint32Be(out, fields.size)
        for ((name, value) in fields) {
            val nameBytes = name.toByteArray(StandardCharsets.UTF_8)
            writeUint32Be(out, nameBytes.size)
            out.write(nameBytes)
            if (value == null) {
                out.write(0x00)
            } else {
                out.write(0x01)
                val valueBytes = value.toByteArray(StandardCharsets.UTF_8)
                writeUint32Be(out, valueBytes.size)
                out.write(valueBytes)
            }
        }
        return out.toByteArray()
    }

    /**
     * Computes the unpadded Base64URL SHA-256 `requestHash` passed to the
     * Google Play Integrity Standard API from [canonicalBytes].
     */
    fun computeRequestHash(canonicalBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(canonicalBytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
    }

    private fun writeUint32Be(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 24) and 0xFF)
        out.write((value ushr 16) and 0xFF)
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun BridgeEnvironment.wireName(): String = when (this) {
        BridgeEnvironment.STAGING -> "staging"
        BridgeEnvironment.PRODUCTION -> "production"
    }
}
