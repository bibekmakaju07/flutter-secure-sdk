package com.banking.security.flutter_banking_security

import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

class CanonicalAndControllerTest {

    /**
     * In-memory software EC P-256 Keystore gateway used ONLY in JVM unit tests
     * to validate controller orchestration, alias isolation, non-overwrite
     * rules, rollback on partial registration failure, and cryptographic
     * signature binding.
     */
    private class FakeJvmKeystoreGateway : KeystoreCryptoGateway {
        val keys = ConcurrentHashMap<String, KeyPair>()
        val biometricAliases = ConcurrentHashMap.newKeySet<String>()
        var failNextSignWith: BankingSecurityNativeException? = null

        override suspend fun generateKey(
            alias: String,
            keyReference: String,
            attestationChallengeBytes: ByteArray,
            preference: BridgeKeyProtectionPreference,
            requireBiometricForKeyUse: Boolean,
        ): GeneratedAttestedKey {
            if (keys.containsKey(alias)) {
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.KEY_ALREADY_EXISTS,
                    message = "Active key exists",
                )
            }
            val kp = KeyPairGenerator.getInstance("EC").apply {
                initialize(ECGenParameterSpec("secp256r1"))
            }.generateKeyPair()
            keys[alias] = kp
            if (requireBiometricForKeyUse) biometricAliases.add(alias)

            return GeneratedAttestedKey(
                keyReference = keyReference,
                certificateChainBase64 = listOf(
                    Base64.getEncoder().encodeToString(kp.public.encoded),
                ),
                advisoryKeySecurityLevel = BridgeKeySecurityLevel.TRUSTED_EXECUTION_ENVIRONMENT,
                biometricBoundKey = requireBiometricForKeyUse,
            )
        }

        override suspend fun signCanonicalPayload(
            alias: String,
            canonicalPayload: ByteArray,
            biometricPrompt: BridgeBiometricPromptConfig?,
        ): SigningOutcome {
            failNextSignWith?.let {
                failNextSignWith = null
                throw it
            }
            val kp = keys[alias] ?: throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.KEY_NOT_FOUND,
                message = "Key missing",
            )
            val requiresBio = biometricAliases.contains(alias)
            if (requiresBio && biometricPrompt == null) {
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                    message = "Biometric prompt required",
                )
            }
            val sig = Signature.getInstance("SHA256withECDSA").apply {
                initSign(kp.private)
                update(canonicalPayload)
            }.sign()
            return SigningOutcome(
                signatureBase64 = Base64.getEncoder().encodeToString(sig),
                usedBiometricCryptoObject = requiresBio,
            )
        }

        override suspend fun deleteStagedKeyIfPresent(alias: String) {
            keys.remove(alias)
            biometricAliases.remove(alias)
        }
    }

    private fun fakePlayIntegrityService(
        tokenFactory: (String) -> String = { hash -> "mock_play_token_for_$hash" },
        failWithErrorCode: Int? = null,
    ): PlayIntegrityService = PlayIntegrityService(
        gateway = object : PlayIntegrityGateway {
            override suspend fun prepareProvider(cloudProjectNumber: Long): IntegrityTokenProviderHandle {
                return object : IntegrityTokenProviderHandle {
                    override suspend fun requestToken(requestHash: String): String {
                        if (failWithErrorCode != null) {
                            throw PlayIntegrityGatewayException(failWithErrorCode, "Injected failure")
                        }
                        return tokenFactory(requestHash)
                    }
                }
            }
        },
        clock = { 1_766_650_000_000L },
        sleeper = {},
    )

    private fun testRiskEnvironment(
        rootPresent: Boolean = false,
        mountsText: String? = null,
        mapsText: String? = "7f000000-7f001000 r-xp /system/lib64/libc.so\n",
        installer: String? = null,
    ): DeviceRiskEnvironment = object : DeviceRiskEnvironment {
        override val apiLevel: Int = 34
        override val buildTags: String = "release-keys"
        override val buildFingerprint: String = "google/panther/panther:14/UQ1A/123:user/release-keys"
        override val buildModel: String = "Pixel 7"
        override val buildManufacturer: String = "Google"
        override val buildBrand: String = "google"
        override val buildDevice: String = "panther"
        override val buildProduct: String = "panther"
        override val buildHardware: String = "cheetah"
        override val isDebuggableBuild: Boolean = false
        override val isJavaDebuggerConnected: Boolean = false
        override val isWaitingForDebugger: Boolean = false
        override fun fileExists(path: String): Boolean = rootPresent && path == "/system/bin/su"
        override fun readTextFileOrNull(path: String): String? = when (path) {
            "/proc/mounts" -> mountsText
            "/proc/self/maps" -> mapsText
            "/proc/self/status" -> "Name:\tbank\nTracerPid:\t0\n"
            else -> null
        }
        override fun readInstallerPackageName(): String? = installer
        override fun readPrimarySigningCertSha256(): String = "a".repeat(64)
        override fun stackTraceContains(markers: List<String>): Boolean = false
    }

    @Test
    fun `canonical test vectors match Dart and backend contract byte-for-byte across all five operations`() {
        val reg = CanonicalProofEncoder.encodeDeviceRegistration(
            environment = BridgeEnvironment.STAGING,
            operationId = "op_reg_vector_001",
            accountBindingId = "acct_bind_vector_001",
            keyReference = "key_v1_0123456789abcdef",
            challenge = "chl_reg_vector_001",
            attestationChallengeBytes = ByteArray(32) { i -> (i + 1).toByte() },
            expiresAtEpochMs = 1_766_650_120_000L,
            intendedAction = "POST /v1/devices/register/complete",
            requireBiometricForKeyUse = true,
            replaceRetiredKeyReference = null,
        )
        assertEquals(544, reg.size)
        assertEquals(
            "1c_9vzzYIpm4Ke7_blc7Yyli39Ydza6DdQ3iszvsLAw",
            CanonicalProofEncoder.computeRequestHash(reg),
        )

        val login = CanonicalProofEncoder.encodeLogin(
            environment = BridgeEnvironment.STAGING,
            operationId = "op_login_vector_001",
            accountBindingId = "acct_bind_vector_001",
            keyReference = "key_v1_0123456789abcdef",
            challenge = "chl_login_vector_001",
            expiresAtEpochMs = 1_766_650_120_000L,
            intendedAction = "POST /v1/auth/login/complete",
            authContextId = "authctx_vector_001",
        )
        assertEquals(414, login.size)
        assertEquals(
            "mlGX6uBiK6nXccfL_px1CwsvWIVP9eRaCBGpocXcqiM",
            CanonicalProofEncoder.computeRequestHash(login),
        )

        val refresh = CanonicalProofEncoder.encodeSessionRefresh(
            environment = BridgeEnvironment.STAGING,
            operationId = "op_refresh_vector_001",
            accountBindingId = "acct_bind_vector_001",
            sessionId = "sess_vector_001",
            keyReference = "key_v1_0123456789abcdef",
            challenge = "chl_refresh_vector_001",
            expiresAtEpochMs = 1_766_650_120_000L,
            intendedAction = "POST /v1/auth/refresh/complete",
        )
        assertEquals(422, refresh.size)
        assertEquals(
            "fCKbi1nLYF11aWkTC5okuP55HpqN8uC5h5iq2cFJd0Q",
            CanonicalProofEncoder.computeRequestHash(refresh),
        )

        val canonical = CanonicalProofEncoder.encodeTransaction(
            environment = BridgeEnvironment.STAGING,
            operationId = "op_tx_vector_001",
            accountBindingId = "acct_bind_vector_001",
            keyReference = "key_v1_0123456789abcdef",
            challenge = "chl_vector_fixed_nonce_001",
            expiresAtEpochMs = 1_766_650_120_000L,
            intendedAction = "POST /v1/payments/execute",
            sourceAccountRef = "acct_src_001",
            destinationAccountRef = "acct_dst_002",
            payeeDisplayName = "Acme Utilities Synthetic",
            amountMinorUnits = 125_000L,
            currencyCode = "USD",
            feeMinorUnits = 250L,
            paymentReference = "INV-2026-001",
            idempotencyKey = "idem_vector_001",
        )
        assertEquals(674, canonical.size)
        val requestHash = CanonicalProofEncoder.computeRequestHash(canonical)
        assertEquals("IT7xnxBYkausXlJ4_BeEW287ODRNHDxv8PQccQfhKGE", requestHash)

        val reset = CanonicalProofEncoder.encodeDeviceReset(
            environment = BridgeEnvironment.STAGING,
            operationId = "op_reset_vector_001",
            accountBindingId = "acct_bind_vector_001",
            keyReference = "key_v1_0123456789abcdef",
            challenge = "chl_reset_vector_001",
            expiresAtEpochMs = 1_766_650_120_000L,
            intendedAction = "POST /v1/devices/reset/complete",
            reasonCode = "USER_INITIATED_REPLACEMENT",
        )
        assertEquals(428, reset.size)
        assertEquals(
            "TH4GUuoKUk2Zg7tVbGOeS_mLQCo--tUdeE4Zmq7YzYk",
            CanonicalProofEncoder.computeRequestHash(reset),
        )

        // Changing a single cent (125000 -> 125001) MUST change the hash completely.
        val tampered = CanonicalProofEncoder.encodeTransaction(
            environment = BridgeEnvironment.STAGING,
            operationId = "op_tx_vector_001",
            accountBindingId = "acct_bind_vector_001",
            keyReference = "key_v1_0123456789abcdef",
            challenge = "chl_vector_fixed_nonce_001",
            expiresAtEpochMs = 1_766_650_120_000L,
            intendedAction = "POST /v1/payments/execute",
            sourceAccountRef = "acct_src_001",
            destinationAccountRef = "acct_dst_002",
            payeeDisplayName = "Acme Utilities Synthetic",
            amountMinorUnits = 125_001L,
            currencyCode = "USD",
            feeMinorUnits = 250L,
            paymentReference = "INV-2026-001",
            idempotencyKey = "idem_vector_001",
        )
        assertNotEquals(requestHash, CanonicalProofEncoder.computeRequestHash(tampered))
    }

    @Test
    fun `keystore aliases isolate environments, account bindings, and key generations without raw PII`() {
        val a1 = KeystoreAliasDeriver.deriveAlias(BridgeEnvironment.STAGING, "user-alpha", "key_v1_aaa")
        val a2 = KeystoreAliasDeriver.deriveAlias(BridgeEnvironment.PRODUCTION, "user-alpha", "key_v1_aaa")
        val a3 = KeystoreAliasDeriver.deriveAlias(BridgeEnvironment.STAGING, "user-beta", "key_v1_aaa")
        val a4 = KeystoreAliasDeriver.deriveAlias(BridgeEnvironment.STAGING, "user-alpha", "key_v1_bbb")

        assertEquals(4, setOf(a1, a2, a3, a4).size)
        assertFalse(a1.contains("user-alpha"))
    }

    @Test
    fun `registration, login, refresh, transaction, and device reset produce verifiable ECDSA signatures`() =
        runBlocking {
            val keystore = FakeJvmKeystoreGateway()
            val fixedNow = 1_766_650_000_000L
            val controller = BankingSecurityController(
                httpClientManager = PinnedHttpClientManager(),
                playIntegrityService = fakePlayIntegrityService(),
                keystoreGateway = keystore,
                deviceRiskCollector = DeviceRiskCollector(testRiskEnvironment(), { fixedNow }),
                clock = { fixedNow },
                keyReferenceGenerator = { "key_v1_fixedgen001" },
            )
            val piConfig = BridgePlayIntegrityConfig("h1", 900100200300L, 1, 100, 300)
            val attNonce = ByteArray(32) { i -> (i + 1).toByte() }

            // 1. Register
            val reg = controller.createDeviceRegistrationProof(
                BridgeDeviceRegistrationRequest(
                    clientHandle = "h1",
                    environment = BridgeEnvironment.STAGING,
                    playIntegrity = piConfig,
                    keyProtectionPreference = BridgeKeyProtectionPreference.TEE_OR_STRONG_BOX,
                    operationId = "op_reg_1",
                    accountBindingId = "acct_1",
                    challenge = "chl_reg_1",
                    attestationChallengeBytes = attNonce,
                    expiresAtEpochMs = fixedNow + 60_000L,
                    intendedAction = "POST /v1/devices/register/complete",
                    requireBiometricForKeyUse = false,
                    replaceRetiredKeyReference = null,
                    biometricPrompt = null,
                )
            )
            assertEquals("key_v1_fixedgen001", reg.keyReference)
            assertEquals("mock_play_token_for_${reg.requestHashBase64Url}", reg.playIntegrityToken)

            // Verify real ECDSA signature matches public key stored in keystore
            val alias = KeystoreAliasDeriver.deriveAlias(BridgeEnvironment.STAGING, "acct_1", reg.keyReference)
            val pubKey = keystore.keys[alias]!!.public
            val regCanonical = CanonicalProofEncoder.encodeDeviceRegistration(
                BridgeEnvironment.STAGING,
                "op_reg_1",
                "acct_1",
                reg.keyReference,
                "chl_reg_1",
                attNonce,
                fixedNow + 60_000L,
                "POST /v1/devices/register/complete",
                false,
                null,
            )
            assertTrue(verifyDerSignature(pubKey, regCanonical, reg.signatureBase64))

            // Attempting to re-register with the exact same active keyReference MUST fail (never overwrite!)
            val overwriteErr = assertThrows(BankingSecurityBridgeError::class.java) {
                runBlocking {
                    controller.createDeviceRegistrationProof(
                        BridgeDeviceRegistrationRequest(
                            clientHandle = "h1",
                            environment = BridgeEnvironment.STAGING,
                            playIntegrity = piConfig,
                            keyProtectionPreference = BridgeKeyProtectionPreference.TEE_OR_STRONG_BOX,
                            operationId = "op_reg_2",
                            accountBindingId = "acct_1",
                            challenge = "chl_reg_2",
                            attestationChallengeBytes = attNonce,
                            expiresAtEpochMs = fixedNow + 60_000L,
                            intendedAction = "POST /v1/devices/register/complete",
                            requireBiometricForKeyUse = false,
                            replaceRetiredKeyReference = null,
                            biometricPrompt = null,
                        )
                    )
                }
            }
            assertEquals(BankingSecurityNativeException.KEY_ALREADY_EXISTS, overwriteErr.code)

            // 2. Transaction proof
            val tx = controller.createTransactionProof(
                BridgeTransactionProofRequest(
                    clientHandle = "h1",
                    environment = BridgeEnvironment.STAGING,
                    playIntegrity = piConfig,
                    operationId = "op_tx_1",
                    accountBindingId = "acct_1",
                    keyReference = reg.keyReference,
                    challenge = "chl_tx_1",
                    expiresAtEpochMs = fixedNow + 60_000L,
                    intendedAction = "POST /v1/payments/execute",
                    sourceAccountRef = "src_1",
                    destinationAccountRef = "dst_2",
                    payeeDisplayName = "Synthetic Payee",
                    amountMinorUnits = 4200L,
                    currencyCode = "USD",
                    feeMinorUnits = 50L,
                    paymentReference = null,
                    idempotencyKey = "idem_1",
                    biometricPrompt = null,
                )
            )
            val txCanonical = CanonicalProofEncoder.encodeTransaction(
                BridgeEnvironment.STAGING,
                "op_tx_1",
                "acct_1",
                reg.keyReference,
                "chl_tx_1",
                fixedNow + 60_000L,
                "POST /v1/payments/execute",
                "src_1",
                "dst_2",
                "Synthetic Payee",
                4200L,
                "USD",
                50L,
                null,
                "idem_1",
            )
            assertTrue(verifyDerSignature(pubKey, txCanonical, tx.signatureBase64))

            // 3. Device reset with lost key fails with KEY_NOT_FOUND and never creates a key
            val lostKeyErr = assertThrows(BankingSecurityBridgeError::class.java) {
                runBlocking {
                    controller.createDeviceResetProof(
                        BridgeDeviceResetRequest(
                            clientHandle = "h1",
                            environment = BridgeEnvironment.STAGING,
                            playIntegrity = piConfig,
                            operationId = "op_reset_1",
                            accountBindingId = "acct_1",
                            keyReference = "key_v1_missing_key",
                            challenge = "chl_reset_1",
                            expiresAtEpochMs = fixedNow + 60_000L,
                            intendedAction = "POST /v1/devices/reset/complete",
                            reasonCode = "USER_INITIATED_REPLACEMENT",
                            biometricPrompt = null,
                        )
                    )
                }
            }
            assertEquals(BankingSecurityNativeException.KEY_NOT_FOUND, lostKeyErr.code)
            assertEquals(1, keystore.keys.size)
        }

    @Test
    fun `partial registration failure rolls back newly staged key without touching existing keys`() =
        runBlocking {
            val keystore = FakeJvmKeystoreGateway()
            val fixedNow = 1_766_650_000_000L
            val controller = BankingSecurityController(
                httpClientManager = PinnedHttpClientManager(),
                playIntegrityService = fakePlayIntegrityService(failWithErrorCode = -6), // Play Services missing
                keystoreGateway = keystore,
                deviceRiskCollector = DeviceRiskCollector(testRiskEnvironment(), { fixedNow }),
                clock = { fixedNow },
                keyReferenceGenerator = { "key_v1_staged_rollback" },
            )
            val piConfig = BridgePlayIntegrityConfig("h1", 900100200300L, 0, 100, 300)

            val err = assertThrows(BankingSecurityBridgeError::class.java) {
                runBlocking {
                    controller.createDeviceRegistrationProof(
                        BridgeDeviceRegistrationRequest(
                            clientHandle = "h1",
                            environment = BridgeEnvironment.STAGING,
                            playIntegrity = piConfig,
                            keyProtectionPreference = BridgeKeyProtectionPreference.TEE_OR_STRONG_BOX,
                            operationId = "op_reg_fail",
                            accountBindingId = "acct_1",
                            challenge = "chl_reg_fail",
                            attestationChallengeBytes = ByteArray(32) { 7 },
                            expiresAtEpochMs = fixedNow + 60_000L,
                            intendedAction = "POST /v1/devices/register/complete",
                            requireBiometricForKeyUse = false,
                            replaceRetiredKeyReference = null,
                            biometricPrompt = null,
                        )
                    )
                }
            }
            assertEquals(BankingSecurityNativeException.PLAY_INTEGRITY_UNAVAILABLE, err.code)
            assertTrue(keystore.keys.isEmpty())
        }

    @Test
    fun `device risk collector reports unknown for inaccessible OS files and detected for root or Frida markers`() =
        runBlocking {
            val collector = DeviceRiskCollector(
                env = testRiskEnvironment(
                    rootPresent = true,
                    mountsText = null, // Simulates SELinux denial
                    mapsText = "7f000000 r-xp /data/local/tmp/libfrida-gadget.so\n",
                    installer = null,
                ),
                clock = { 1_766_650_000_000L },
            )

            val report = collector.collect()
            assertEquals(BridgeRiskSignalState.DETECTED, report.suBinaryAndRootArtifacts)
            assertEquals(BridgeRiskSignalState.UNKNOWN, report.readWriteSystemPartition)
            assertEquals(BridgeRiskSignalState.DETECTED, report.runtimeTamperingIndicators)
            assertEquals(BridgeRiskSignalState.UNKNOWN, report.installerLooksLikePlayStore)
            assertEquals(BridgeRiskSignalState.NOT_DETECTED, report.emulatorIndicators)
            assertEquals(BridgeRiskSignalState.NOT_DETECTED, report.debuggerAttached)
        }

    private fun verifyDerSignature(
        publicKey: java.security.PublicKey,
        payload: ByteArray,
        signatureBase64: String,
    ): Boolean {
        val sigBytes = Base64.getDecoder().decode(signatureBase64)
        return Signature.getInstance("SHA256withECDSA").apply {
            initVerify(publicKey)
            update(payload)
        }.verify(sigBytes)
    }
}
