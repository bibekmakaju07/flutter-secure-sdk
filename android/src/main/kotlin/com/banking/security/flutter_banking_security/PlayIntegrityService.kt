package com.banking.security.flutter_banking_security

import android.content.Context
import com.google.android.gms.tasks.Task
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityException
import com.google.android.play.core.integrity.StandardIntegrityManager
import com.google.android.play.core.integrity.model.StandardIntegrityErrorCode
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Result of a Play Integrity gateway operation carrying either a value or a
 * Play Integrity status error code.
 */
class PlayIntegrityGatewayException(
    val errorCode: Int,
    override val message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * Handle representing a warmed Play Integrity Standard token provider.
 */
interface IntegrityTokenProviderHandle {
    /**
     * Requests a fresh single-use Standard Play Integrity token bound to
     * [requestHash]. Never caches or reuses previously issued tokens.
     */
    suspend fun requestToken(requestHash: String): String
}

/**
 * Abstraction over Google Play Integrity's [StandardIntegrityManager] enabling
 * JVM unit tests of provider caching, single refresh on `-19`, bounded retries,
 * and challenge-expiry cutoffs without contacting Google servers.
 */
interface PlayIntegrityGateway {
    /**
     * Prepares a [IntegrityTokenProviderHandle] for the public Google Cloud
     * [cloudProjectNumber].
     */
    suspend fun prepareProvider(cloudProjectNumber: Long): IntegrityTokenProviderHandle
}

/**
 * Production Android gateway backed by `com.google.android.play:integrity:1.7.0`
 * Standard API. Keeps all verdict decryption and Google credentials off-device.
 */
class GooglePlayIntegrityGateway(
    context: Context,
) : PlayIntegrityGateway {

    private val standardIntegrityManager: StandardIntegrityManager =
        IntegrityManagerFactory.createStandard(context.applicationContext)

    override suspend fun prepareProvider(cloudProjectNumber: Long): IntegrityTokenProviderHandle {
        val request = StandardIntegrityManager.PrepareIntegrityTokenRequest.builder()
            .setCloudProjectNumber(cloudProjectNumber)
            .build()
        val provider = awaitPlayTask(standardIntegrityManager.prepareIntegrityToken(request))
        return object : IntegrityTokenProviderHandle {
            override suspend fun requestToken(requestHash: String): String {
                val tokenRequest = StandardIntegrityManager.StandardIntegrityTokenRequest.builder()
                    .setRequestHash(requestHash)
                    .build()
                val response = awaitPlayTask(provider.request(tokenRequest))
                return response.token()
            }
        }
    }

    private suspend fun <T> awaitPlayTask(task: Task<T>): T =
        suspendCancellableCoroutine { continuation ->
            task.addOnSuccessListener { result ->
                if (continuation.isActive) {
                    continuation.resume(result)
                }
            }
            task.addOnFailureListener { exception ->
                if (continuation.isActive) {
                    val mapped = if (exception is StandardIntegrityException) {
                        PlayIntegrityGatewayException(
                            errorCode = exception.errorCode,
                            message = "Play Integrity Standard API failed with error code ${exception.errorCode}.",
                            cause = exception,
                        )
                    } else {
                        PlayIntegrityGatewayException(
                            errorCode = StandardIntegrityErrorCode.INTERNAL_ERROR,
                            message = "Play Integrity Standard API failed unexpectedly.",
                            cause = exception,
                        )
                    }
                    continuation.resumeWithException(mapped)
                }
            }
            task.addOnCanceledListener {
                if (continuation.isActive) {
                    continuation.cancel()
                }
            }
        }
}

/**
 * Manages lifecycle, in-memory reuse, concurrent warm-up coalescing, single
 * invalid-provider refresh, and bounded exponential backoff for Google Play
 * Integrity Standard token requests.
 */
class PlayIntegrityService(
    private val gateway: PlayIntegrityGateway,
    private val clock: SecurityClock = SecurityClock.SYSTEM,
    private val sleeper: suspend (Long) -> Unit = { ms -> delay(ms) },
) {
    private data class ProviderKey(
        val clientHandle: String,
        val cloudProjectNumber: Long,
    )

    private val providerMutex = Mutex()
    private val cachedProviders = ConcurrentHashMap<ProviderKey, IntegrityTokenProviderHandle>()
    private val inFlightPrepares = HashMap<ProviderKey, CompletableDeferred<IntegrityTokenProviderHandle>>()

    /**
     * Warms and caches the Play Integrity Standard token provider in memory,
     * coalescing concurrent calls for the same client handle and project number.
     *
     * When to call: at startup or before the first protected banking operation.
     * Security purpose: prepares the Standard Integrity service off the UI thread.
     * Backend verification: no result to verify; grants no banking access.
     * Failure handling: maps Play Store/Play Services availability, quota, and
     * transient errors into typed [BankingSecurityNativeException] codes.
     * Limits: preparation establishes no integrity verdict; every action must
     * still request a fresh token bound to its specific canonical hash.
     */
    suspend fun prepareProvider(config: BridgePlayIntegrityConfig) {
        OriginValidator.validatePlayIntegrityConfig(config)
        withContext(Dispatchers.IO) {
            getOrPrepareProvider(
                key = ProviderKey(config.clientHandle, config.cloudProjectNumber),
                forceRefresh = false,
            )
        }
    }

    /**
     * Requests a fresh Standard Play Integrity token bound to [requestHash],
     * refreshing an invalidated provider (`-19`) at most once and retrying
     * transient errors with bounded exponential backoff strictly within
     * [expiresAtEpochMs].
     *
     * Never returns a previously cached token on failure.
     */
    suspend fun requestFreshToken(
        config: BridgePlayIntegrityConfig,
        environment: BridgeEnvironment,
        requestHash: String,
        expiresAtEpochMs: Long,
    ): String {
        OriginValidator.validatePlayIntegrityConfig(config, environment)
        return withContext(Dispatchers.IO) {
            val key = ProviderKey(config.clientHandle, config.cloudProjectNumber)
            val maxRetries = config.maxTransientRetries.toInt().coerceIn(0, 3)

            var providerRefreshedOnce = false
            var transientAttempt = 0

            while (true) {
                ensureChallengeNotExpired(expiresAtEpochMs)

                val provider = try {
                    getOrPrepareProvider(key, forceRefresh = false)
                } catch (e: PlayIntegrityGatewayException) {
                    if (isTransient(e.errorCode) && transientAttempt < maxRetries) {
                        val backoffMs = computeBackoffMs(config, transientAttempt)
                        transientAttempt++
                        sleepWithinChallengeLifetime(backoffMs, expiresAtEpochMs)
                        continue
                    }
                    throw mapPlayIntegrityError(e)
                }

                try {
                    val token = provider.requestToken(requestHash)
                    if (token.isBlank()) {
                        throw BankingSecurityNativeException(
                            code = BankingSecurityNativeException.PLAY_INTEGRITY_TRANSIENT_FAILURE,
                            message = "Play Integrity returned an empty token.",
                        )
                    }
                    ensureChallengeNotExpired(expiresAtEpochMs)
                    return@withContext token
                } catch (e: PlayIntegrityGatewayException) {
                    if (e.errorCode == StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID &&
                        !providerRefreshedOnce
                    ) {
                        providerRefreshedOnce = true
                        cachedProviders.remove(key)
                        ensureChallengeNotExpired(expiresAtEpochMs)
                        // Refresh provider once immediately within challenge window.
                        try {
                            getOrPrepareProvider(key, forceRefresh = true)
                        } catch (refreshError: PlayIntegrityGatewayException) {
                            throw mapPlayIntegrityError(refreshError)
                        }
                        continue
                    }

                    if (isTransient(e.errorCode) && transientAttempt < maxRetries) {
                        val backoffMs = computeBackoffMs(config, transientAttempt)
                        transientAttempt++
                        sleepWithinChallengeLifetime(backoffMs, expiresAtEpochMs)
                        continue
                    }

                    throw mapPlayIntegrityError(e)
                }
            }
            @Suppress("UNREACHABLE_CODE")
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INTERNAL_ERROR,
                message = "Play Integrity request loop terminated unexpectedly.",
            )
        }
    }

    /**
     * Releases any cached provider references owned by [clientHandle].
     */
    suspend fun clearClient(clientHandle: String) {
        providerMutex.withLock {
            cachedProviders.keys.removeIf { it.clientHandle == clientHandle }
            val iterator = inFlightPrepares.entries.iterator()
            while (iterator.hasNext()) {
                val entry = iterator.next()
                if (entry.key.clientHandle == clientHandle) {
                    entry.value.cancel()
                    iterator.remove()
                }
            }
        }
    }

    /** Releases all cached providers on engine detach. */
    suspend fun clearAll() {
        providerMutex.withLock {
            cachedProviders.clear()
            inFlightPrepares.values.forEach { it.cancel() }
            inFlightPrepares.clear()
        }
    }

    private suspend fun getOrPrepareProvider(
        key: ProviderKey,
        forceRefresh: Boolean,
    ): IntegrityTokenProviderHandle {
        if (!forceRefresh) {
            cachedProviders[key]?.let { return it }
        }

        val deferredToAwait: CompletableDeferred<IntegrityTokenProviderHandle>
        var isOwner = false

        providerMutex.withLock {
            if (!forceRefresh) {
                cachedProviders[key]?.let { return it }
            } else {
                cachedProviders.remove(key)
            }

            val existing = inFlightPrepares[key]
            if (existing != null) {
                deferredToAwait = existing
            } else {
                val created = CompletableDeferred<IntegrityTokenProviderHandle>()
                inFlightPrepares[key] = created
                deferredToAwait = created
                isOwner = true
            }
        }

        if (!isOwner) {
            return deferredToAwait.await()
        }

        return try {
            val prepared = gateway.prepareProvider(key.cloudProjectNumber)
            cachedProviders[key] = prepared
            deferredToAwait.complete(prepared)
            prepared
        } catch (error: Throwable) {
            deferredToAwait.completeExceptionally(error)
            throw error
        } finally {
            providerMutex.withLock {
                if (inFlightPrepares[key] === deferredToAwait) {
                    inFlightPrepares.remove(key)
                }
            }
        }
    }

    private fun ensureChallengeNotExpired(expiresAtEpochMs: Long) {
        if (clock.nowEpochMs() >= expiresAtEpochMs) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.CHALLENGE_EXPIRED,
                message = "The server-issued challenge expired before Play Integrity completed.",
            )
        }
    }

    private suspend fun sleepWithinChallengeLifetime(delayMs: Long, expiresAtEpochMs: Long) {
        val remainingMs = expiresAtEpochMs - clock.nowEpochMs()
        if (remainingMs <= delayMs || remainingMs <= 0L) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.CHALLENGE_EXPIRED,
                message = "Insufficient challenge lifetime remaining to retry Play Integrity.",
            )
        }
        if (delayMs > 0L) {
            sleeper(delayMs)
        }
        ensureChallengeNotExpired(expiresAtEpochMs)
    }

    private fun computeBackoffMs(config: BridgePlayIntegrityConfig, attempt: Int): Long {
        val factor = 1L shl attempt.coerceAtMost(10)
        val raw = config.initialRetryDelayMs * factor
        return raw.coerceAtMost(config.maxRetryDelayMs)
    }

    private fun isTransient(errorCode: Int): Boolean = when (errorCode) {
        StandardIntegrityErrorCode.CLIENT_TRANSIENT_ERROR,
        StandardIntegrityErrorCode.GOOGLE_SERVER_UNAVAILABLE,
        StandardIntegrityErrorCode.CANNOT_BIND_TO_SERVICE,
        StandardIntegrityErrorCode.INTERNAL_ERROR -> true
        else -> false
    }

    private fun mapPlayIntegrityError(e: PlayIntegrityGatewayException): BankingSecurityNativeException {
        val detail = "PLAY_INTEGRITY_${e.errorCode}"
        return when (e.errorCode) {
            StandardIntegrityErrorCode.API_NOT_AVAILABLE,
            StandardIntegrityErrorCode.PLAY_STORE_NOT_FOUND,
            StandardIntegrityErrorCode.PLAY_SERVICES_NOT_FOUND,
            StandardIntegrityErrorCode.PLAY_STORE_VERSION_OUTDATED,
            StandardIntegrityErrorCode.PLAY_SERVICES_VERSION_OUTDATED ->
                BankingSecurityNativeException(
                    code = BankingSecurityNativeException.PLAY_INTEGRITY_UNAVAILABLE,
                    message = "Google Play Integrity is unavailable; update or enable Google Play Store and Play Services.",
                    detailCode = detail,
                    cause = e,
                )

            StandardIntegrityErrorCode.TOO_MANY_REQUESTS ->
                BankingSecurityNativeException(
                    code = BankingSecurityNativeException.PLAY_INTEGRITY_QUOTA_EXCEEDED,
                    message = "Google Play Integrity request quota was exceeded.",
                    detailCode = detail,
                    cause = e,
                )

            StandardIntegrityErrorCode.NETWORK_ERROR ->
                BankingSecurityNativeException(
                    code = BankingSecurityNativeException.NETWORK_UNAVAILABLE,
                    message = "Network error while contacting Google Play Integrity services.",
                    detailCode = detail,
                    cause = e,
                )

            StandardIntegrityErrorCode.CLOUD_PROJECT_NUMBER_IS_INVALID,
            StandardIntegrityErrorCode.REQUEST_HASH_TOO_LONG ->
                BankingSecurityNativeException(
                    code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                    message = "Play Integrity request configuration is invalid.",
                    detailCode = detail,
                    cause = e,
                )

            StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID,
            StandardIntegrityErrorCode.CLIENT_TRANSIENT_ERROR,
            StandardIntegrityErrorCode.GOOGLE_SERVER_UNAVAILABLE,
            StandardIntegrityErrorCode.CANNOT_BIND_TO_SERVICE,
            StandardIntegrityErrorCode.INTERNAL_ERROR ->
                BankingSecurityNativeException(
                    code = BankingSecurityNativeException.PLAY_INTEGRITY_TRANSIENT_FAILURE,
                    message = "Play Integrity experienced a transient error and could not issue a token.",
                    detailCode = detail,
                    cause = e,
                )

            StandardIntegrityErrorCode.APP_NOT_INSTALLED,
            StandardIntegrityErrorCode.APP_UID_MISMATCH ->
                BankingSecurityNativeException(
                    code = BankingSecurityNativeException.PLAY_INTEGRITY_UNAVAILABLE,
                    message = "App identity could not be verified by Google Play services.",
                    detailCode = detail,
                    cause = e,
                )

            else ->
                BankingSecurityNativeException(
                    code = BankingSecurityNativeException.PLAY_INTEGRITY_TRANSIENT_FAILURE,
                    message = "Google Play Integrity failed with an unrecognized status code.",
                    detailCode = detail,
                    cause = e,
                )
        }
    }
}
