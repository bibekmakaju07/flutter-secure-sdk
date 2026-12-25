package com.banking.security.flutter_banking_security

/**
 * Core Android coordinator implementing the typed `BankingSecurityHostApi`
 * operations off the UI thread by composing [PinnedHttpClientManager],
 * [PlayIntegrityService], [KeystoreCryptoGateway], and [DeviceRiskCollector].
 *
 * Designed without direct Flutter embedding dependencies so every workflow can
 * be exercised thoroughly in fast JVM unit tests as well as on real devices.
 */
class BankingSecurityController(
    private val httpClientManager: PinnedHttpClientManager,
    private val playIntegrityService: PlayIntegrityService,
    private val keystoreGateway: KeystoreCryptoGateway,
    private val deviceRiskCollector: DeviceRiskCollector,
    private val clock: SecurityClock = SecurityClock.SYSTEM,
    private val keyReferenceGenerator: () -> String = KeystoreAliasDeriver::generateOpaqueKeyReference,
) : BankingSecurityHostApi {

    private companion object {
        val CURRENCY_REGEX = Regex("^[A-Z]{3}$")
    }

    override suspend fun configurePinnedClient(config: BridgePinningClientConfig) {
        executeSafely {
            httpClientManager.configureClient(config)
        }
    }

    override suspend fun executePinnedHttpRequest(
        request: BridgePinnedHttpRequest,
    ): BridgePinnedHttpResponse = executeSafely {
        httpClientManager.executeRequest(request)
    }

    override fun cancelHttpRequest(requestId: String) {
        httpClientManager.cancelRequest(requestId)
    }

    override suspend fun preparePlayIntegrity(config: BridgePlayIntegrityConfig) {
        executeSafely {
            playIntegrityService.prepareProvider(config)
        }
    }

    override suspend fun readDeviceRiskSignals(): BridgeDeviceRiskReport = executeSafely {
        deviceRiskCollector.collect()
    }

    override suspend fun createDeviceRegistrationProof(
        request: BridgeDeviceRegistrationRequest,
    ): BridgeDeviceRegistrationProof = executeSafely {
        validateCommonProofInputs(
            operationId = request.operationId,
            accountBindingId = request.accountBindingId,
            challenge = request.challenge,
            expiresAtEpochMs = request.expiresAtEpochMs,
            intendedAction = request.intendedAction,
        )
        if (request.attestationChallengeBytes.size !in 16..64) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                message = "attestationChallengeBytes must be between 16 and 64 bytes.",
            )
        }
        if (request.requireBiometricForKeyUse && request.biometricPrompt == null) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                message = "biometricPrompt is required when enrolling a biometric-bound key.",
            )
        }

        val keyReference = keyReferenceGenerator()
        val alias = KeystoreAliasDeriver.deriveAlias(
            environment = request.environment,
            accountBindingId = request.accountBindingId,
            keyReference = keyReference,
        )

        val generatedKey = keystoreGateway.generateKey(
            alias = alias,
            keyReference = keyReference,
            attestationChallengeBytes = request.attestationChallengeBytes,
            preference = request.keyProtectionPreference,
            requireBiometricForKeyUse = request.requireBiometricForKeyUse,
        )

        try {
            val canonicalBytes = CanonicalProofEncoder.encodeDeviceRegistration(
                environment = request.environment,
                operationId = request.operationId,
                accountBindingId = request.accountBindingId,
                keyReference = generatedKey.keyReference,
                challenge = request.challenge,
                attestationChallengeBytes = request.attestationChallengeBytes,
                expiresAtEpochMs = request.expiresAtEpochMs,
                intendedAction = request.intendedAction,
                requireBiometricForKeyUse = request.requireBiometricForKeyUse,
                replaceRetiredKeyReference = request.replaceRetiredKeyReference,
            )
            val requestHash = CanonicalProofEncoder.computeRequestHash(canonicalBytes)

            val playToken = playIntegrityService.requestFreshToken(
                config = request.playIntegrity,
                environment = request.environment,
                requestHash = requestHash,
                expiresAtEpochMs = request.expiresAtEpochMs,
            )

            ensureNotExpired(request.expiresAtEpochMs)

            val signingOutcome = keystoreGateway.signCanonicalPayload(
                alias = alias,
                canonicalPayload = canonicalBytes,
                biometricPrompt = if (request.requireBiometricForKeyUse) request.biometricPrompt else null,
            )

            BridgeDeviceRegistrationProof(
                protocolVersion = CanonicalProofEncoder.PROTOCOL_VERSION,
                operationId = request.operationId,
                keyReference = generatedKey.keyReference,
                certificateChainBase64 = generatedKey.certificateChainBase64,
                signatureBase64 = signingOutcome.signatureBase64,
                playIntegrityToken = playToken,
                requestHashBase64Url = requestHash,
                advisoryKeySecurityLevel = generatedKey.advisoryKeySecurityLevel,
                biometricBoundKey = generatedKey.biometricBoundKey,
                issuedAtEpochMs = clock.nowEpochMs(),
            )
        } catch (error: Throwable) {
            // Roll back only the uncommitted newly staged key so a failed
            // registration does not leak orphaned aliases. Active keys are never touched.
            keystoreGateway.deleteStagedKeyIfPresent(alias)
            throw error
        }
    }

    override suspend fun createLoginProof(
        request: BridgeLoginProofRequest,
    ): BridgeLoginProof = executeSafely {
        validateCommonProofInputs(
            operationId = request.operationId,
            accountBindingId = request.accountBindingId,
            challenge = request.challenge,
            expiresAtEpochMs = request.expiresAtEpochMs,
            intendedAction = request.intendedAction,
            keyReference = request.keyReference,
        )
        if (request.authContextId.isBlank()) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                message = "authContextId must not be blank.",
            )
        }

        val canonicalBytes = CanonicalProofEncoder.encodeLogin(
            environment = request.environment,
            operationId = request.operationId,
            accountBindingId = request.accountBindingId,
            keyReference = request.keyReference,
            challenge = request.challenge,
            expiresAtEpochMs = request.expiresAtEpochMs,
            intendedAction = request.intendedAction,
            authContextId = request.authContextId,
        )
        val requestHash = CanonicalProofEncoder.computeRequestHash(canonicalBytes)

        val playToken = playIntegrityService.requestFreshToken(
            config = request.playIntegrity,
            environment = request.environment,
            requestHash = requestHash,
            expiresAtEpochMs = request.expiresAtEpochMs,
        )

        ensureNotExpired(request.expiresAtEpochMs)

        val alias = KeystoreAliasDeriver.deriveAlias(
            environment = request.environment,
            accountBindingId = request.accountBindingId,
            keyReference = request.keyReference,
        )
        val signingOutcome = keystoreGateway.signCanonicalPayload(
            alias = alias,
            canonicalPayload = canonicalBytes,
            biometricPrompt = request.biometricPrompt,
        )

        BridgeLoginProof(
            protocolVersion = CanonicalProofEncoder.PROTOCOL_VERSION,
            operationId = request.operationId,
            keyReference = request.keyReference,
            signatureBase64 = signingOutcome.signatureBase64,
            playIntegrityToken = playToken,
            requestHashBase64Url = requestHash,
            biometricCryptoVerifiedLocally = signingOutcome.usedBiometricCryptoObject,
            issuedAtEpochMs = clock.nowEpochMs(),
        )
    }

    override suspend fun createSessionRefreshProof(
        request: BridgeSessionRefreshRequest,
    ): BridgeSessionRefreshProof = executeSafely {
        validateCommonProofInputs(
            operationId = request.operationId,
            accountBindingId = request.accountBindingId,
            challenge = request.challenge,
            expiresAtEpochMs = request.expiresAtEpochMs,
            intendedAction = request.intendedAction,
            keyReference = request.keyReference,
        )
        if (request.sessionId.isBlank()) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                message = "sessionId must not be blank.",
            )
        }

        val canonicalBytes = CanonicalProofEncoder.encodeSessionRefresh(
            environment = request.environment,
            operationId = request.operationId,
            accountBindingId = request.accountBindingId,
            sessionId = request.sessionId,
            keyReference = request.keyReference,
            challenge = request.challenge,
            expiresAtEpochMs = request.expiresAtEpochMs,
            intendedAction = request.intendedAction,
        )
        val requestHash = CanonicalProofEncoder.computeRequestHash(canonicalBytes)

        val playToken = playIntegrityService.requestFreshToken(
            config = request.playIntegrity,
            environment = request.environment,
            requestHash = requestHash,
            expiresAtEpochMs = request.expiresAtEpochMs,
        )

        ensureNotExpired(request.expiresAtEpochMs)

        val alias = KeystoreAliasDeriver.deriveAlias(
            environment = request.environment,
            accountBindingId = request.accountBindingId,
            keyReference = request.keyReference,
        )
        val signingOutcome = keystoreGateway.signCanonicalPayload(
            alias = alias,
            canonicalPayload = canonicalBytes,
            biometricPrompt = null,
        )

        BridgeSessionRefreshProof(
            protocolVersion = CanonicalProofEncoder.PROTOCOL_VERSION,
            operationId = request.operationId,
            sessionId = request.sessionId,
            keyReference = request.keyReference,
            signatureBase64 = signingOutcome.signatureBase64,
            playIntegrityToken = playToken,
            requestHashBase64Url = requestHash,
            issuedAtEpochMs = clock.nowEpochMs(),
        )
    }

    override suspend fun createTransactionProof(
        request: BridgeTransactionProofRequest,
    ): BridgeTransactionProof = executeSafely {
        validateCommonProofInputs(
            operationId = request.operationId,
            accountBindingId = request.accountBindingId,
            challenge = request.challenge,
            expiresAtEpochMs = request.expiresAtEpochMs,
            intendedAction = request.intendedAction,
            keyReference = request.keyReference,
        )
        if (request.sourceAccountRef.isBlank() ||
            request.destinationAccountRef.isBlank() ||
            request.payeeDisplayName.isBlank() ||
            request.idempotencyKey.isBlank()
        ) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                message = "Transaction account references, payee name, and idempotencyKey must not be blank.",
            )
        }
        if (request.amountMinorUnits <= 0L) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                message = "amountMinorUnits must be > 0.",
            )
        }
        if (request.feeMinorUnits < 0L) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                message = "feeMinorUnits must be >= 0.",
            )
        }
        if (!CURRENCY_REGEX.matches(request.currencyCode)) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                message = "currencyCode must be a 3-letter uppercase ISO 4217 code.",
            )
        }

        val canonicalBytes = CanonicalProofEncoder.encodeTransaction(
            environment = request.environment,
            operationId = request.operationId,
            accountBindingId = request.accountBindingId,
            keyReference = request.keyReference,
            challenge = request.challenge,
            expiresAtEpochMs = request.expiresAtEpochMs,
            intendedAction = request.intendedAction,
            sourceAccountRef = request.sourceAccountRef,
            destinationAccountRef = request.destinationAccountRef,
            payeeDisplayName = request.payeeDisplayName,
            amountMinorUnits = request.amountMinorUnits,
            currencyCode = request.currencyCode,
            feeMinorUnits = request.feeMinorUnits,
            paymentReference = request.paymentReference,
            idempotencyKey = request.idempotencyKey,
        )
        val requestHash = CanonicalProofEncoder.computeRequestHash(canonicalBytes)

        val playToken = playIntegrityService.requestFreshToken(
            config = request.playIntegrity,
            environment = request.environment,
            requestHash = requestHash,
            expiresAtEpochMs = request.expiresAtEpochMs,
        )

        ensureNotExpired(request.expiresAtEpochMs)

        val alias = KeystoreAliasDeriver.deriveAlias(
            environment = request.environment,
            accountBindingId = request.accountBindingId,
            keyReference = request.keyReference,
        )
        val signingOutcome = keystoreGateway.signCanonicalPayload(
            alias = alias,
            canonicalPayload = canonicalBytes,
            biometricPrompt = request.biometricPrompt,
        )

        BridgeTransactionProof(
            protocolVersion = CanonicalProofEncoder.PROTOCOL_VERSION,
            operationId = request.operationId,
            idempotencyKey = request.idempotencyKey,
            keyReference = request.keyReference,
            signatureBase64 = signingOutcome.signatureBase64,
            playIntegrityToken = playToken,
            requestHashBase64Url = requestHash,
            usedBiometricCryptoObject = signingOutcome.usedBiometricCryptoObject,
            issuedAtEpochMs = clock.nowEpochMs(),
        )
    }

    override suspend fun createDeviceResetProof(
        request: BridgeDeviceResetRequest,
    ): BridgeDeviceResetProof = executeSafely {
        validateCommonProofInputs(
            operationId = request.operationId,
            accountBindingId = request.accountBindingId,
            challenge = request.challenge,
            expiresAtEpochMs = request.expiresAtEpochMs,
            intendedAction = request.intendedAction,
            keyReference = request.keyReference,
        )
        if (request.reasonCode.isBlank()) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                message = "reasonCode must not be blank.",
            )
        }

        val canonicalBytes = CanonicalProofEncoder.encodeDeviceReset(
            environment = request.environment,
            operationId = request.operationId,
            accountBindingId = request.accountBindingId,
            keyReference = request.keyReference,
            challenge = request.challenge,
            expiresAtEpochMs = request.expiresAtEpochMs,
            intendedAction = request.intendedAction,
            reasonCode = request.reasonCode,
        )
        val requestHash = CanonicalProofEncoder.computeRequestHash(canonicalBytes)

        val playToken = playIntegrityService.requestFreshToken(
            config = request.playIntegrity,
            environment = request.environment,
            requestHash = requestHash,
            expiresAtEpochMs = request.expiresAtEpochMs,
        )

        ensureNotExpired(request.expiresAtEpochMs)

        // Never silently enroll a new key if the old key is lost or invalidated.
        val alias = KeystoreAliasDeriver.deriveAlias(
            environment = request.environment,
            accountBindingId = request.accountBindingId,
            keyReference = request.keyReference,
        )
        val signingOutcome = keystoreGateway.signCanonicalPayload(
            alias = alias,
            canonicalPayload = canonicalBytes,
            biometricPrompt = request.biometricPrompt,
        )

        BridgeDeviceResetProof(
            protocolVersion = CanonicalProofEncoder.PROTOCOL_VERSION,
            operationId = request.operationId,
            keyReference = request.keyReference,
            signatureBase64 = signingOutcome.signatureBase64,
            playIntegrityToken = playToken,
            requestHashBase64Url = requestHash,
            issuedAtEpochMs = clock.nowEpochMs(),
        )
    }

    override suspend fun closeInstance(clientHandle: String) {
        httpClientManager.closeClient(clientHandle)
        playIntegrityService.clearClient(clientHandle)
    }

    /**
     * Releases every owned native OkHttp client and cached Play Integrity
     * provider when the Flutter engine detaches.
     */
    suspend fun disposeAll() {
        httpClientManager.closeAll()
        playIntegrityService.clearAll()
    }

    private fun validateCommonProofInputs(
        operationId: String,
        accountBindingId: String,
        challenge: String,
        expiresAtEpochMs: Long,
        intendedAction: String,
        keyReference: String? = null,
    ) {
        if (operationId.isBlank() ||
            accountBindingId.isBlank() ||
            challenge.isBlank() ||
            intendedAction.isBlank() ||
            (keyReference != null && keyReference.isBlank())
        ) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                message = "Required proof identifiers and challenge fields must not be blank.",
            )
        }
        ensureNotExpired(expiresAtEpochMs)
    }

    private fun ensureNotExpired(expiresAtEpochMs: Long) {
        if (clock.nowEpochMs() >= expiresAtEpochMs) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.CHALLENGE_EXPIRED,
                message = "The server-issued challenge has expired.",
            )
        }
    }

    private suspend inline fun <T> executeSafely(block: () -> T): T {
        return try {
            block()
        } catch (e: BankingSecurityNativeException) {
            throw e.toBridgeError()
        } catch (e: BankingSecurityBridgeError) {
            throw e
        } catch (e: Throwable) {
            throw BankingSecurityBridgeError(
                code = BankingSecurityNativeException.INTERNAL_ERROR,
                message = "An unexpected native security failure occurred.",
                details = e.javaClass.simpleName,
            )
        }
    }
}
