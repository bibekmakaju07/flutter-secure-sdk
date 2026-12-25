package com.banking.security.flutter_banking_security

import com.google.android.play.core.integrity.model.StandardIntegrityErrorCode
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicInteger

class PlayIntegrityServiceTest {

    private fun config(retries: Long = 2) = BridgePlayIntegrityConfig(
        clientHandle = "client-1",
        cloudProjectNumber = 900100200300L,
        maxTransientRetries = retries,
        initialRetryDelayMs = 100L,
        maxRetryDelayMs = 500L,
    )

    @Test
    fun `concurrent prepareProvider calls coalesce into a single native warm-up and cache provider`() =
        runBlocking {
            val prepareCalls = AtomicInteger(0)
            val tokenCalls = AtomicInteger(0)

            val gateway = object : PlayIntegrityGateway {
                override suspend fun prepareProvider(cloudProjectNumber: Long): IntegrityTokenProviderHandle {
                    prepareCalls.incrementAndGet()
                    delay(50)
                    return object : IntegrityTokenProviderHandle {
                        override suspend fun requestToken(requestHash: String): String =
                            "token_${tokenCalls.incrementAndGet()}_$requestHash"
                    }
                }
            }

            val service = PlayIntegrityService(gateway = gateway, clock = { 1_000L })

            // Fire 5 concurrent prepares -> should coalesce into 1 gateway prepare.
            val jobs = (1..5).map { async { service.prepareProvider(config()) } }
            jobs.awaitAll()
            assertEquals(1, prepareCalls.get())

            // Subsequent token requests reuse the prepared provider, but emit fresh tokens.
            val t1 = service.requestFreshToken(config(), BridgeEnvironment.STAGING, "hashA", 60_000L)
            val t2 = service.requestFreshToken(config(), BridgeEnvironment.STAGING, "hashB", 60_000L)
            assertEquals(1, prepareCalls.get())
            assertNotEquals(t1, t2)
            assertEquals(2, tokenCalls.get())
        }

    @Test
    fun `invalid provider (-19) refreshes once and succeeds without reusing stale token`() =
        runBlocking {
            val prepareCalls = AtomicInteger(0)
            val gateway = object : PlayIntegrityGateway {
                override suspend fun prepareProvider(cloudProjectNumber: Long): IntegrityTokenProviderHandle {
                    val generation = prepareCalls.incrementAndGet()
                    return object : IntegrityTokenProviderHandle {
                        override suspend fun requestToken(requestHash: String): String {
                            if (generation == 1) {
                                throw PlayIntegrityGatewayException(
                                    StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID,
                                    "Provider expired",
                                )
                            }
                            return "fresh_gen_${generation}_$requestHash"
                        }
                    }
                }
            }

            val service = PlayIntegrityService(gateway = gateway, clock = { 1_000L })
            val token = service.requestFreshToken(config(), BridgeEnvironment.STAGING, "hash1", 60_000L)

            assertEquals("fresh_gen_2_hash1", token)
            assertEquals(2, prepareCalls.get())
        }

    @Test
    fun `transient errors retry with bounded exponential backoff strictly within challenge lifetime`() =
        runBlocking {
            var now = 1_000L
            val sleepLog = ArrayList<Long>()
            val attempts = AtomicInteger(0)

            val gateway = object : PlayIntegrityGateway {
                override suspend fun prepareProvider(cloudProjectNumber: Long): IntegrityTokenProviderHandle {
                    return object : IntegrityTokenProviderHandle {
                        override suspend fun requestToken(requestHash: String): String {
                            val attempt = attempts.incrementAndGet()
                            if (attempt <= 2) {
                                throw PlayIntegrityGatewayException(
                                    StandardIntegrityErrorCode.CLIENT_TRANSIENT_ERROR,
                                    "Transient failure #$attempt",
                                )
                            }
                            return "recovered_token_$requestHash"
                        }
                    }
                }
            }

            val service = PlayIntegrityService(
                gateway = gateway,
                clock = { now },
                sleeper = { ms ->
                    sleepLog.add(ms)
                    now += ms
                },
            )

            val token = service.requestFreshToken(config(retries = 2), BridgeEnvironment.STAGING, "h1", 5_000L)
            assertEquals("recovered_token_h1", token)
            assertEquals(listOf(100L, 200L), sleepLog)
            assertEquals(3, attempts.get())
        }

    @Test
    fun `retry stops with CHALLENGE_EXPIRED when remaining challenge lifetime is shorter than backoff`() {
        val now = 1_000L
        val gateway = object : PlayIntegrityGateway {
            override suspend fun prepareProvider(cloudProjectNumber: Long): IntegrityTokenProviderHandle {
                return object : IntegrityTokenProviderHandle {
                    override suspend fun requestToken(requestHash: String): String {
                        throw PlayIntegrityGatewayException(
                            StandardIntegrityErrorCode.GOOGLE_SERVER_UNAVAILABLE,
                            "Unavailable",
                        )
                    }
                }
            }
        }

        val service = PlayIntegrityService(gateway = gateway, clock = { now }, sleeper = {})

        val thrown = assertThrows(BankingSecurityNativeException::class.java) {
            runBlocking {
                // Only 50ms left, smaller than initialRetryDelayMs = 100ms
                service.requestFreshToken(config(retries = 2), BridgeEnvironment.STAGING, "h2", 1_050L)
            }
        }
        assertEquals(BankingSecurityNativeException.CHALLENGE_EXPIRED, thrown.code)
    }

    @Test
    fun `maps Play Services unavailable, quota exceeded, and network error to distinct typed failures`() {
        fun runWithError(playErrorCode: Int): BankingSecurityNativeException {
            val gateway = object : PlayIntegrityGateway {
                override suspend fun prepareProvider(cloudProjectNumber: Long): IntegrityTokenProviderHandle {
                    throw PlayIntegrityGatewayException(playErrorCode, "Error $playErrorCode")
                }
            }
            val service = PlayIntegrityService(gateway = gateway, clock = { 1_000L }, sleeper = {})
            return assertThrows(BankingSecurityNativeException::class.java) {
                runBlocking {
                    service.requestFreshToken(config(retries = 0), BridgeEnvironment.STAGING, "h", 10_000L)
                }
            }
        }

        assertEquals(
            BankingSecurityNativeException.PLAY_INTEGRITY_UNAVAILABLE,
            runWithError(StandardIntegrityErrorCode.PLAY_SERVICES_NOT_FOUND).code,
        )
        assertEquals(
            BankingSecurityNativeException.PLAY_INTEGRITY_QUOTA_EXCEEDED,
            runWithError(StandardIntegrityErrorCode.TOO_MANY_REQUESTS).code,
        )
        assertEquals(
            BankingSecurityNativeException.NETWORK_UNAVAILABLE,
            runWithError(StandardIntegrityErrorCode.NETWORK_ERROR).code,
        )
    }
}
