package com.banking.security.flutter_banking_security

import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.lang.ref.WeakReference
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.CopyOnWriteArraySet
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Result of generating a fresh attested EC P-256 key in Android Keystore.
 */
data class GeneratedAttestedKey(
    val keyReference: String,
    val certificateChainBase64: List<String>,
    val advisoryKeySecurityLevel: BridgeKeySecurityLevel,
    val biometricBoundKey: Boolean,
)

/**
 * Result of signing canonical `FBS_PROOF_V1` bytes with an Android Keystore key.
 */
data class SigningOutcome(
    val signatureBase64: String,
    val usedBiometricCryptoObject: Boolean,
)

/**
 * Tracks the currently attached foreground Android [Activity] and notifies
 * pending biometric prompt waiters when the activity detaches or recreates.
 */
class PluginActivityHolder {
    @Volatile
    private var activityRef: WeakReference<Activity>? = null
    private val detachListeners = CopyOnWriteArraySet<() -> Unit>()

    /** Updates the currently attached foreground [Activity]. */
    fun attach(activity: Activity) {
        activityRef = WeakReference(activity)
    }

    /** Clears the attached [Activity] and notifies active prompt listeners. */
    fun detach() {
        activityRef = null
        for (listener in detachListeners) {
            listener.invoke()
        }
    }

    /** Returns the attached [FragmentActivity], if any. */
    fun currentFragmentActivity(): FragmentActivity? = activityRef?.get() as? FragmentActivity

    /** Registers a callback fired if the attached activity detaches mid-flow. */
    fun addDetachListener(listener: () -> Unit) {
        detachListeners.add(listener)
    }

    /** Unregisters a previously registered detach listener. */
    fun removeDetachListener(listener: () -> Unit) {
        detachListeners.remove(listener)
    }
}

/**
 * Testable gateway encapsulating Android Keystore key generation, attestation
 * export, and ECDSA P-256 signing (including `BiometricPrompt.CryptoObject`).
 */
interface KeystoreCryptoGateway {
    /**
     * Generates a fresh non-exportable EC P-256 signing key under [alias] with
     * [attestationChallengeBytes] and returns its X.509 attestation chain and
     * advisory local security level.
     *
     * MUST throw [BankingSecurityNativeException] with `KEY_ALREADY_EXISTS` if
     * [alias] already exists.
     */
    suspend fun generateKey(
        alias: String,
        keyReference: String,
        attestationChallengeBytes: ByteArray,
        preference: BridgeKeyProtectionPreference,
        requireBiometricForKeyUse: Boolean,
    ): GeneratedAttestedKey

    /**
     * Signs [canonicalPayload] with the existing non-exportable EC P-256 key
     * stored at [alias], invoking `BiometricPrompt.CryptoObject` when the key
     * requires biometric authentication.
     */
    suspend fun signCanonicalPayload(
        alias: String,
        canonicalPayload: ByteArray,
        biometricPrompt: BridgeBiometricPromptConfig?,
    ): SigningOutcome

    /**
     * Deletes a newly staged, uncommitted key alias when registration fails
     * before returning a proof to the host app. Never called on active keys.
     */
    suspend fun deleteStagedKeyIfPresent(alias: String)
}

/**
 * Production Android Keystore + AndroidX `BiometricPrompt` implementation for
 * API 27+ (Android 8.1 and later).
 *
 * Keeps all private keys non-exportable inside Android Keystore (TEE on API 27+
 * or StrongBox on compatible API 28+ devices when requested and available).
 */
class AndroidKeystoreCryptoGateway(
    private val context: Context,
    private val activityHolder: PluginActivityHolder,
) : KeystoreCryptoGateway {

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val SIGNATURE_ALGORITHM = "SHA256withECDSA"
    }

    private val keyMutex = Mutex()
    private val approvalMutex = Mutex()

    override suspend fun generateKey(
        alias: String,
        keyReference: String,
        attestationChallengeBytes: ByteArray,
        preference: BridgeKeyProtectionPreference,
        requireBiometricForKeyUse: Boolean,
    ): GeneratedAttestedKey = withContext(Dispatchers.IO) {
        keyMutex.withLock {
            val keyStore = loadAndroidKeyStore()
            if (keyStore.containsAlias(alias)) {
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.KEY_ALREADY_EXISTS,
                    message = "An active device signing key already exists for this alias; refusing to overwrite.",
                )
            }

            if (requireBiometricForKeyUse) {
                ensureBiometricEnrollmentAvailable()
            }

            val tryStrongBox = preference == BridgeKeyProtectionPreference.TEE_OR_STRONG_BOX &&
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

            var generated = false
            if (tryStrongBox) {
                try {
                    generateKeyPairInternal(
                        alias = alias,
                        attestationChallengeBytes = attestationChallengeBytes,
                        requireBiometricForKeyUse = requireBiometricForKeyUse,
                        useStrongBox = true,
                    )
                    generated = true
                } catch (_: StrongBoxUnavailableException) {
                    // Fall back cleanly to TEE; backend still verifies actual attestation level.
                } catch (e: Exception) {
                    if (e.cause is StrongBoxUnavailableException) {
                        // Fall back cleanly to TEE.
                    } else {
                        throw mapKeyGenerationFailure(e)
                    }
                }
            }

            if (!generated) {
                try {
                    generateKeyPairInternal(
                        alias = alias,
                        attestationChallengeBytes = attestationChallengeBytes,
                        requireBiometricForKeyUse = requireBiometricForKeyUse,
                        useStrongBox = false,
                    )
                } catch (e: Exception) {
                    throw mapKeyGenerationFailure(e)
                }
            }

            val certChain = keyStore.getCertificateChain(alias)
            if (certChain == null || certChain.isEmpty()) {
                runCatching { keyStore.deleteEntry(alias) }
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.HARDWARE_UNSUPPORTED,
                    message = "Android Keystore did not produce an X.509 attestation certificate chain.",
                )
            }

            val encodedChain = certChain.map { cert ->
                Base64.getEncoder().encodeToString(cert.encoded)
            }

            val privateKey = keyStore.getKey(alias, null) as? PrivateKey
                ?: throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.INTERNAL_ERROR,
                    message = "Generated Keystore private key could not be loaded.",
                )

            val advisoryLevel = inspectAdvisorySecurityLevel(privateKey)
            GeneratedAttestedKey(
                keyReference = keyReference,
                certificateChainBase64 = encodedChain,
                advisoryKeySecurityLevel = advisoryLevel,
                biometricBoundKey = requireBiometricForKeyUse,
            )
        }
    }

    override suspend fun signCanonicalPayload(
        alias: String,
        canonicalPayload: ByteArray,
        biometricPrompt: BridgeBiometricPromptConfig?,
    ): SigningOutcome {
        val privateKey = withContext(Dispatchers.IO) {
            val keyStore = loadAndroidKeyStore()
            if (!keyStore.containsAlias(alias)) {
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.KEY_NOT_FOUND,
                    message = "Referenced device signing key does not exist on this device. Start bank recovery.",
                )
            }
            keyStore.getKey(alias, null) as? PrivateKey
                ?: throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.KEY_NOT_FOUND,
                    message = "Referenced Android Keystore entry is not a private signing key.",
                )
        }

        val keyRequiresAuth = withContext(Dispatchers.IO) {
            isUserAuthenticationRequired(privateKey)
        }

        val signature = try {
            Signature.getInstance(SIGNATURE_ALGORITHM).apply {
                initSign(privateKey)
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.KEY_INVALIDATED,
                message = "The enrolled device signing key was permanently invalidated. Bank-approved re-enrollment is required.",
                cause = e,
            )
        } catch (e: UserNotAuthenticatedException) {
            // Key requires authentication prior to initSign; if biometricPrompt
            // is absent fail clearly.
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.BIOMETRIC_UNAVAILABLE,
                message = "Signing key requires per-use biometric authentication via CryptoObject.",
                cause = e,
            )
        } catch (e: Exception) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INTERNAL_ERROR,
                message = "Failed to initialize Android Keystore signing operation.",
                detailCode = e.javaClass.simpleName,
                cause = e,
            )
        }

        if (keyRequiresAuth || biometricPrompt != null) {
            if (biometricPrompt == null) {
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                    message = "biometricPrompt must be supplied when signing with a biometric-bound key.",
                )
            }
            if (!keyRequiresAuth) {
                // Keep device possession separate from biometric approval: do NOT
                // silently pretend a non-auth-bound key performed biometric CryptoObject
                // approval unless the key itself is authentication-bound.
                // Still prompt via CryptoObject only if key requires auth; otherwise
                // reject misconfigured policy cleanly.
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                    message = "Biometric prompt requested for a key that was not enrolled as biometric authentication-bound.",
                )
            }

            if (!approvalMutex.tryLock()) {
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.BIOMETRIC_UNAVAILABLE,
                    message = "Another biometric approval is in progress.",
                )
            }
            val unlockedSignature = try {
                authenticateCryptoObject(signature, biometricPrompt)
            } finally {
                approvalMutex.unlock()
            }
            val signedBytes = withContext(Dispatchers.IO) {
                try {
                    unlockedSignature.update(canonicalPayload)
                    unlockedSignature.sign()
                } catch (e: Exception) {
                    throw BankingSecurityNativeException(
                        code = BankingSecurityNativeException.INTERNAL_ERROR,
                        message = "Biometric-bound signature finalization failed.",
                        detailCode = e.javaClass.simpleName,
                        cause = e,
                    )
                }
            }
            return SigningOutcome(
                signatureBase64 = Base64.getEncoder().encodeToString(signedBytes),
                usedBiometricCryptoObject = true,
            )
        }

        val signedBytes = withContext(Dispatchers.IO) {
            try {
                signature.update(canonicalPayload)
                signature.sign()
            } catch (e: KeyPermanentlyInvalidatedException) {
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.KEY_INVALIDATED,
                    message = "The enrolled device signing key was permanently invalidated.",
                    cause = e,
                )
            } catch (e: UserNotAuthenticatedException) {
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.BIOMETRIC_UNAVAILABLE,
                    message = "Signing key requires user biometric authentication.",
                    cause = e,
                )
            } catch (e: Exception) {
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.INTERNAL_ERROR,
                    message = "Android Keystore ECDSA signing failed.",
                    detailCode = e.javaClass.simpleName,
                    cause = e,
                )
            }
        }

        return SigningOutcome(
            signatureBase64 = Base64.getEncoder().encodeToString(signedBytes),
            usedBiometricCryptoObject = false,
        )
    }

    override suspend fun deleteStagedKeyIfPresent(alias: String) {
        withContext(Dispatchers.IO) {
            keyMutex.withLock {
                runCatching {
                    val keyStore = loadAndroidKeyStore()
                    if (keyStore.containsAlias(alias)) {
                        keyStore.deleteEntry(alias)
                    }
                }
            }
        }
    }

    private fun generateKeyPairInternal(
        alias: String,
        attestationChallengeBytes: ByteArray,
        requireBiometricForKeyUse: Boolean,
        useStrongBox: Boolean,
    ) {
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(attestationChallengeBytes)

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        if (requireBiometricForKeyUse) {
            builder.setUserAuthenticationRequired(true)
            builder.setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG,
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }
        }

        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            ANDROID_KEYSTORE,
        )
        generator.initialize(builder.build())
        generator.generateKeyPair()
    }

    private fun ensureBiometricEnrollmentAvailable() {
        val biometricManager = BiometricManager.from(context)
        val status = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            biometricManager.canAuthenticate()
        }
        when (status) {
            BiometricManager.BIOMETRIC_SUCCESS -> return
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.HARDWARE_UNSUPPORTED,
                    message = "Strong biometric hardware is unavailable on this device.",
                    detailCode = "BIOMETRIC_$status",
                )
            else ->
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.BIOMETRIC_UNAVAILABLE,
                    message = "Strong biometric authentication is not enrolled or available on this device.",
                    detailCode = "BIOMETRIC_$status",
                )
        }
    }

    private suspend fun authenticateCryptoObject(
        signature: Signature,
        promptConfig: BridgeBiometricPromptConfig,
    ): Signature = withContext(Dispatchers.Main) {
        ensureBiometricEnrollmentAvailable()

        val activity = activityHolder.currentFragmentActivity()
            ?: throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.ACTIVITY_UNAVAILABLE,
                message = "A foreground FragmentActivity (FlutterFragmentActivity) is required for biometric CryptoObject signing.",
            )

        suspendCancellableCoroutine { continuation ->
            val executor = ContextCompat.getMainExecutor(activity)
            lateinit var detachListener: () -> Unit

            val prompt = BiometricPrompt(
                activity,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        activityHolder.removeDetachListener(detachListener)
                        val unlocked = result.cryptoObject?.signature
                        if (!continuation.isActive) return
                        if (unlocked == null) {
                            continuation.resumeWithException(
                                BankingSecurityNativeException(
                                    code = BankingSecurityNativeException.INTERNAL_ERROR,
                                    message = "BiometricPrompt succeeded without returning an unlocked CryptoObject signature.",
                                )
                            )
                        } else {
                            continuation.resume(unlocked)
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        activityHolder.removeDetachListener(detachListener)
                        if (!continuation.isActive) return
                        val mappedCode = when (errorCode) {
                            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                            BiometricPrompt.ERROR_USER_CANCELED,
                            BiometricPrompt.ERROR_CANCELED ->
                                BankingSecurityNativeException.USER_CANCELLED

                            BiometricPrompt.ERROR_NO_BIOMETRICS,
                            BiometricPrompt.ERROR_LOCKOUT,
                            BiometricPrompt.ERROR_LOCKOUT_PERMANENT ->
                                BankingSecurityNativeException.BIOMETRIC_UNAVAILABLE

                            BiometricPrompt.ERROR_HW_NOT_PRESENT,
                            BiometricPrompt.ERROR_HW_UNAVAILABLE ->
                                BankingSecurityNativeException.HARDWARE_UNSUPPORTED

                            else -> BankingSecurityNativeException.BIOMETRIC_UNAVAILABLE
                        }
                        continuation.resumeWithException(
                            BankingSecurityNativeException(
                                code = mappedCode,
                                message = "Biometric cryptographic approval did not complete.",
                                detailCode = "BIOMETRIC_PROMPT_$errorCode",
                            )
                        )
                    }
                },
            )

            detachListener = {
                runCatching { prompt.cancelAuthentication() }
                if (continuation.isActive) {
                    continuation.resumeWithException(
                        BankingSecurityNativeException(
                            code = BankingSecurityNativeException.ACTIVITY_UNAVAILABLE,
                            message = "Activity detached or recreated while biometric approval was in progress.",
                        )
                    )
                }
            }
            activityHolder.addDetachListener(detachListener)

            continuation.invokeOnCancellation {
                activityHolder.removeDetachListener(detachListener)
                runCatching { prompt.cancelAuthentication() }
            }

            val promptInfoBuilder = BiometricPrompt.PromptInfo.Builder()
                .setTitle(promptConfig.title)
                .setSubtitle(promptConfig.subtitle)
                .setNegativeButtonText(promptConfig.negativeButtonText)
                .setConfirmationRequired(true)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                promptInfoBuilder.setAllowedAuthenticators(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG,
                )
            }

            try {
                prompt.authenticate(
                    promptInfoBuilder.build(),
                    BiometricPrompt.CryptoObject(signature),
                )
            } catch (e: Exception) {
                activityHolder.removeDetachListener(detachListener)
                if (continuation.isActive) {
                    continuation.resumeWithException(
                        BankingSecurityNativeException(
                            code = BankingSecurityNativeException.BIOMETRIC_UNAVAILABLE,
                            message = "Failed to launch BiometricPrompt with CryptoObject.",
                            detailCode = e.javaClass.simpleName,
                            cause = e,
                        )
                    )
                }
            }
        }
    }

    private fun inspectAdvisorySecurityLevel(privateKey: PrivateKey): BridgeKeySecurityLevel {
        return try {
            val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
            val keyInfo = factory.getKeySpec(privateKey, KeyInfo::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (keyInfo.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> BridgeKeySecurityLevel.STRONG_BOX
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ->
                        BridgeKeySecurityLevel.TRUSTED_EXECUTION_ENVIRONMENT
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> BridgeKeySecurityLevel.SOFTWARE
                    else -> BridgeKeySecurityLevel.UNKNOWN
                }
            } else {
                @Suppress("DEPRECATION")
                if (keyInfo.isInsideSecureHardware) {
                    BridgeKeySecurityLevel.TRUSTED_EXECUTION_ENVIRONMENT
                } else {
                    BridgeKeySecurityLevel.SOFTWARE
                }
            }
        } catch (_: Exception) {
            BridgeKeySecurityLevel.UNKNOWN
        }
    }

    private fun isUserAuthenticationRequired(privateKey: PrivateKey): Boolean {
        return try {
            val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
            val keyInfo = factory.getKeySpec(privateKey, KeyInfo::class.java)
            keyInfo.isUserAuthenticationRequired
        } catch (e: Exception) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INTERNAL_ERROR,
                message = "Cannot determine key authentication policy.",
                cause = e,
            )
        }
    }

    private fun loadAndroidKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun mapKeyGenerationFailure(e: Exception): BankingSecurityNativeException {
        if (e is BankingSecurityNativeException) return e
        val msg = e.message ?: ""
        if (e.javaClass.simpleName.contains("ProviderException", ignoreCase = true) ||
            msg.contains("attestation", ignoreCase = true) ||
            msg.contains("KeyStore", ignoreCase = true)
        ) {
            return BankingSecurityNativeException(
                code = BankingSecurityNativeException.HARDWARE_UNSUPPORTED,
                message = "Device Keystore could not generate a hardware-attested EC P-256 key.",
                detailCode = e.javaClass.simpleName,
                cause = e,
            )
        }
        return BankingSecurityNativeException(
            code = BankingSecurityNativeException.INTERNAL_ERROR,
            message = "Failed to generate EC P-256 signing key in Android Keystore.",
            detailCode = e.javaClass.simpleName,
            cause = e,
        )
    }
}

/**
 * Derives isolated, opaque Android Keystore aliases scoped by environment,
 * hashed account binding, and key generation reference without embedding raw
 * customer PII in keystore metadata.
 */
object KeystoreAliasDeriver {
    private val secureRandom = SecureRandom()

    /** Generates a new opaque key reference for a single enrollment generation. */
    fun generateOpaqueKeyReference(): String {
        val bytes = ByteArray(16)
        secureRandom.nextBytes(bytes)
        val hex = bytes.joinToString("") { b -> "%02x".format(b) }
        return "key_v1_$hex"
    }

    /**
     * Derives the internal Android Keystore alias isolating [environment],
     * [accountBindingId], and [keyReference].
     */
    fun deriveAlias(
        environment: BridgeEnvironment,
        accountBindingId: String,
        keyReference: String,
    ): String {
        val envTag = when (environment) {
            BridgeEnvironment.STAGING -> "stg"
            BridgeEnvironment.PRODUCTION -> "prd"
        }
        val accountDigest = MessageDigest.getInstance("SHA-256")
            .digest(accountBindingId.toByteArray(StandardCharsets.UTF_8))
            .take(8)
            .joinToString("") { b -> "%02x".format(b) }
        val sanitizedKeyRef = keyReference.replace(Regex("[^A-Za-z0-9_-]"), "_")
        return "fbs_v1_${envTag}_${accountDigest}_$sanitizedKeyRef"
    }
}
