package com.banking.security.flutter_banking_security

import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import okhttp3.CertificatePinner
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.net.InetAddress
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.TimeUnit

class PinnedHttpClientManagerTest {

    private lateinit var manager: PinnedHttpClientManager
    private lateinit var server: MockWebServer
    private lateinit var secondServer: MockWebServer
    private lateinit var rootCa: HeldCertificate
    private lateinit var untrustedCa: HeldCertificate
    private lateinit var activeLeaf: HeldCertificate
    private lateinit var backupLeaf: HeldCertificate
    private lateinit var wrongKeyLeaf: HeldCertificate
    private lateinit var expiredLeafMatchingKey: HeldCertificate
    private lateinit var wrongHostLeafMatchingKey: HeldCertificate
    private lateinit var untrustedLeafMatchingKey: HeldCertificate

    private val localHost = InetAddress.getByName("127.0.0.1").canonicalHostName.lowercase()
    private val hostName = "localhost"

    @BeforeEach
    fun setUp() {
        manager = PinnedHttpClientManager()
        server = MockWebServer()
        secondServer = MockWebServer()

        rootCa = HeldCertificate.Builder()
            .certificateAuthority(1)
            .commonName("Synthetic Test Bank Root CA")
            .duration(365, TimeUnit.DAYS)
            .build()

        untrustedCa = HeldCertificate.Builder()
            .certificateAuthority(1)
            .commonName("Untrusted Rogue CA")
            .duration(365, TimeUnit.DAYS)
            .build()

        val activeKeyPair = generateEcKeyPair()
        val backupKeyPair = generateEcKeyPair()
        val wrongKeyPair = generateEcKeyPair()

        activeLeaf = HeldCertificate.Builder()
            .signedBy(rootCa)
            .keyPair(activeKeyPair)
            .commonName(hostName)
            .addSubjectAlternativeName(hostName)
            .addSubjectAlternativeName("127.0.0.1")
            .duration(30, TimeUnit.DAYS)
            .build()

        backupLeaf = HeldCertificate.Builder()
            .signedBy(rootCa)
            .keyPair(backupKeyPair)
            .commonName(hostName)
            .addSubjectAlternativeName(hostName)
            .addSubjectAlternativeName("127.0.0.1")
            .duration(30, TimeUnit.DAYS)
            .build()

        // Signed by the TEST-TRUSTED CA with valid hostname, but different SPKI key.
        wrongKeyLeaf = HeldCertificate.Builder()
            .signedBy(rootCa)
            .keyPair(wrongKeyPair)
            .commonName(hostName)
            .addSubjectAlternativeName(hostName)
            .addSubjectAlternativeName("127.0.0.1")
            .duration(30, TimeUnit.DAYS)
            .build()

        // Same SPKI key as activeLeaf, but expired yesterday.
        val now = System.currentTimeMillis()
        expiredLeafMatchingKey = HeldCertificate.Builder()
            .signedBy(rootCa)
            .keyPair(activeKeyPair)
            .commonName(hostName)
            .addSubjectAlternativeName(hostName)
            .addSubjectAlternativeName("127.0.0.1")
            .validityInterval(now - TimeUnit.DAYS.toMillis(10), now - TimeUnit.HOURS.toMillis(2))
            .build()

        // Same SPKI key as activeLeaf, signed by trusted CA, but wrong hostname SAN.
        wrongHostLeafMatchingKey = HeldCertificate.Builder()
            .signedBy(rootCa)
            .keyPair(activeKeyPair)
            .commonName("other-bank.example")
            .addSubjectAlternativeName("other-bank.example")
            .duration(30, TimeUnit.DAYS)
            .build()

        // Same SPKI key as activeLeaf and right hostname, but signed by UNTRUSTED CA.
        untrustedLeafMatchingKey = HeldCertificate.Builder()
            .signedBy(untrustedCa)
            .keyPair(activeKeyPair)
            .commonName(hostName)
            .addSubjectAlternativeName(hostName)
            .addSubjectAlternativeName("127.0.0.1")
            .duration(30, TimeUnit.DAYS)
            .build()
    }

    @AfterEach
    fun tearDown() {
        manager.closeAll()
        runCatching { server.shutdown() }
        runCatching { secondServer.shutdown() }
    }

    @Test
    fun `valid TLS identity succeeds with active pin and then backup pin`() = runBlocking {
        val activePin = CertificatePinner.pin(activeLeaf.certificate)
        val backupPin = CertificatePinner.pin(backupLeaf.certificate)

        // 1. Active leaf certificate
        server.useHttps(serverCertificates(activeLeaf, rootCa).sslSocketFactory(), false)
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .addHeader("X-Bank-Trace", "active-pin")
                .setBody("""{"status":"active_ok"}"""),
        )
        server.start(InetAddress.getByName("127.0.0.1"), 0)

        manager.configureClient(
            stagingConfig(
                handle = "client-1",
                host = hostName,
                port = server.port,
                pins = listOf(activePin, backupPin),
                trustAnchorsPem = listOf(rootCa.certificatePem()),
            )
        )

        val activeResp = manager.executeRequest(
            httpsRequest(
                handle = "client-1",
                id = "req-active",
                url = "https://$hostName:${server.port}/v1/accounts",
            )
        )
        assertEquals(200L, activeResp.statusCode)
        assertEquals("""{"status":"active_ok"}""", activeResp.bodyBytes.decodeToString())
        assertEquals(1, server.requestCount)

        // 2. Rotate server to backup leaf certificate (matching backupPin)
        secondServer.useHttps(serverCertificates(backupLeaf, rootCa).sslSocketFactory(), false)
        secondServer.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setBody("""{"status":"backup_ok"}"""),
        )
        secondServer.start(InetAddress.getByName("127.0.0.1"), 0)

        manager.configureClient(
            stagingConfig(
                handle = "client-1",
                host = hostName,
                port = secondServer.port,
                pins = listOf(activePin, backupPin),
                trustAnchorsPem = listOf(rootCa.certificatePem()),
            )
        )

        val backupResp = manager.executeRequest(
            httpsRequest(
                handle = "client-1",
                id = "req-backup",
                url = "https://$hostName:${secondServer.port}/v1/accounts",
            )
        )
        assertEquals(200L, backupResp.statusCode)
        assertEquals("""{"status":"backup_ok"}""", backupResp.bodyBytes.decodeToString())
        assertEquals(1, secondServer.requestCount)
    }

    @Test
    fun `test-trusted cert with valid hostname and wrong SPKI is rejected BEFORE server receives any header or body`() =
        runBlocking {
            val activePin = CertificatePinner.pin(activeLeaf.certificate)
            val backupPin = CertificatePinner.pin(backupLeaf.certificate)

            // Server presents wrongKeyLeaf: signed by trusted rootCa + valid localhost SAN,
            // so standard TLS trust SUCCEEDS, isolating SPKI CertificatePinner enforcement!
            server.useHttps(serverCertificates(wrongKeyLeaf, rootCa).sslSocketFactory(), false)
            server.enqueue(MockResponse().setResponseCode(200).setBody("should never reach"))
            server.start(InetAddress.getByName("127.0.0.1"), 0)

            manager.configureClient(
                stagingConfig(
                    handle = "client-pin-test",
                    host = hostName,
                    port = server.port,
                    pins = listOf(activePin, backupPin),
                    trustAnchorsPem = listOf(rootCa.certificatePem()),
                )
            )

            val thrown = assertThrows(BankingSecurityNativeException::class.java) {
                runBlocking {
                    manager.executeRequest(
                        httpsRequest(
                            handle = "client-pin-test",
                            id = "req-wrong-spki",
                            url = "https://$hostName:${server.port}/v1/payments/execute",
                            headers = listOf(
                                BridgeHttpHeader("Authorization", "Bearer synthetic-secret-token"),
                                BridgeHttpHeader("X-Banking-Proof", "synthetic-proof-payload"),
                            ),
                            body = """{"amount":50000}""".encodeToByteArray(),
                        )
                    )
                }
            }

            assertEquals(BankingSecurityNativeException.PIN_MISMATCH, thrown.code)
            // Crucial PT-002 proof: zero HTTP requests reached the server!
            assertEquals(0, server.requestCount)
        }

    @Test
    fun `untrusted CA chain with matching SPKI pin is rejected by standard TLS validation`() =
        runBlocking {
            val matchingPin = CertificatePinner.pin(activeLeaf.certificate)

            server.useHttps(serverCertificates(untrustedLeafMatchingKey, untrustedCa).sslSocketFactory(), false)
            server.enqueue(MockResponse().setResponseCode(200).setBody("never"))
            server.start(InetAddress.getByName("127.0.0.1"), 0)

            manager.configureClient(
                stagingConfig(
                    handle = "client-untrusted-ca",
                    host = hostName,
                    port = server.port,
                    pins = listOf(matchingPin),
                    trustAnchorsPem = listOf(rootCa.certificatePem()),
                )
            )

            val thrown = assertThrows(BankingSecurityNativeException::class.java) {
                runBlocking {
                    manager.executeRequest(
                        httpsRequest(
                            handle = "client-untrusted-ca",
                            id = "req-untrusted-ca",
                            url = "https://$hostName:${server.port}/v1/auth/login",
                        )
                    )
                }
            }

            assertEquals(BankingSecurityNativeException.TLS_TRUST_FAILURE, thrown.code)
            assertEquals(0, server.requestCount)
        }

    @Test
    fun `expired certificate with matching SPKI pin is rejected by standard TLS validation`() =
        runBlocking {
            val matchingPin = CertificatePinner.pin(activeLeaf.certificate)

            server.useHttps(serverCertificates(expiredLeafMatchingKey, rootCa).sslSocketFactory(), false)
            server.enqueue(MockResponse().setResponseCode(200).setBody("never"))
            server.start(InetAddress.getByName("127.0.0.1"), 0)

            manager.configureClient(
                stagingConfig(
                    handle = "client-expired",
                    host = hostName,
                    port = server.port,
                    pins = listOf(matchingPin),
                    trustAnchorsPem = listOf(rootCa.certificatePem()),
                )
            )

            val thrown = assertThrows(BankingSecurityNativeException::class.java) {
                runBlocking {
                    manager.executeRequest(
                        httpsRequest(
                            handle = "client-expired",
                            id = "req-expired",
                            url = "https://$hostName:${server.port}/v1/auth/login",
                        )
                    )
                }
            }

            assertEquals(BankingSecurityNativeException.TLS_TRUST_FAILURE, thrown.code)
            assertEquals(0, server.requestCount)
        }

    @Test
    fun `wrong hostname certificate with matching SPKI pin is rejected by hostname verifier`() =
        runBlocking {
            val matchingPin = CertificatePinner.pin(activeLeaf.certificate)

            server.useHttps(serverCertificates(wrongHostLeafMatchingKey, rootCa).sslSocketFactory(), false)
            server.enqueue(MockResponse().setResponseCode(200).setBody("never"))
            server.start(InetAddress.getByName("127.0.0.1"), 0)

            manager.configureClient(
                stagingConfig(
                    handle = "client-wrong-host",
                    host = hostName,
                    port = server.port,
                    pins = listOf(matchingPin),
                    trustAnchorsPem = listOf(rootCa.certificatePem()),
                )
            )

            val thrown = assertThrows(BankingSecurityNativeException::class.java) {
                runBlocking {
                    manager.executeRequest(
                        httpsRequest(
                            handle = "client-wrong-host",
                            id = "req-wrong-host",
                            url = "https://$hostName:${server.port}/v1/auth/login",
                        )
                    )
                }
            }

            assertEquals(BankingSecurityNativeException.TLS_TRUST_FAILURE, thrown.code)
            assertEquals(0, server.requestCount)
        }

    @Test
    fun `cross-origin redirect is blocked without forwarding authorization headers or proofs`() =
        runBlocking {
            val activePin = CertificatePinner.pin(activeLeaf.certificate)

            secondServer.start(InetAddress.getByName("127.0.0.1"), 0)
            secondServer.enqueue(MockResponse().setResponseCode(200).setBody("attacker"))

            server.useHttps(serverCertificates(activeLeaf, rootCa).sslSocketFactory(), false)
            server.enqueue(
                MockResponse()
                    .setResponseCode(302)
                    .addHeader("Location", "http://127.0.0.1:${secondServer.port}/steal"),
            )
            server.start(InetAddress.getByName("127.0.0.1"), 0)

            manager.configureClient(
                stagingConfig(
                    handle = "client-redirect",
                    host = hostName,
                    port = server.port,
                    pins = listOf(activePin),
                    trustAnchorsPem = listOf(rootCa.certificatePem()),
                )
            )

            val thrown = assertThrows(BankingSecurityNativeException::class.java) {
                runBlocking {
                    manager.executeRequest(
                        httpsRequest(
                            handle = "client-redirect",
                            id = "req-redirect",
                            url = "https://$hostName:${server.port}/v1/payments/execute",
                            headers = listOf(
                                BridgeHttpHeader("Authorization", "Bearer synthetic-secret"),
                            ),
                        )
                    )
                }
            }

            assertEquals(BankingSecurityNativeException.REDIRECT_BLOCKED, thrown.code)
            assertEquals(0, secondServer.requestCount)
        }

    @Test
    fun `policy update retires pooled keep-alive connections so obsolete pins cannot be reused`() =
        runBlocking {
            val activePin = CertificatePinner.pin(activeLeaf.certificate)
            val backupPin = CertificatePinner.pin(backupLeaf.certificate)

            server.useHttps(serverCertificates(activeLeaf, rootCa).sslSocketFactory(), false)
            server.enqueue(MockResponse().setResponseCode(200).setBody("first"))
            server.enqueue(MockResponse().setResponseCode(200).setBody("should-not-reuse"))
            server.start(InetAddress.getByName("127.0.0.1"), 0)

            // First configure with activePin -> establishes pooled HTTPS connection
            manager.configureClient(
                stagingConfig(
                    handle = "client-pool",
                    host = hostName,
                    port = server.port,
                    pins = listOf(activePin),
                    trustAnchorsPem = listOf(rootCa.certificatePem()),
                )
            )
            val first = manager.executeRequest(
                httpsRequest(
                    handle = "client-pool",
                    id = "req-1",
                    url = "https://$hostName:${server.port}/v1/ping",
                )
            )
            assertEquals(200L, first.statusCode)
            assertEquals(1, server.requestCount)

            // Replace policy to pin ONLY backupPin (retiring activePin) -> must evict pool!
            manager.configureClient(
                stagingConfig(
                    handle = "client-pool",
                    host = hostName,
                    port = server.port,
                    pins = listOf(backupPin),
                    trustAnchorsPem = listOf(rootCa.certificatePem()),
                )
            )

            val thrown = assertThrows(BankingSecurityNativeException::class.java) {
                runBlocking {
                    manager.executeRequest(
                        httpsRequest(
                            handle = "client-pool",
                            id = "req-2",
                            url = "https://$hostName:${server.port}/v1/ping",
                        )
                    )
                }
            }
            assertEquals(BankingSecurityNativeException.PIN_MISMATCH, thrown.code)
            // Second request NEVER reached the server over a stale pooled socket!
            assertEquals(1, server.requestCount)
        }

    @Test
    fun `canceling an in-flight pinned call aborts cleanly with USER_CANCELLED`() = runBlocking {
        val activePin = CertificatePinner.pin(activeLeaf.certificate)
        server.useHttps(serverCertificates(activeLeaf, rootCa).sslSocketFactory(), false)
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setHeadersDelay(5, TimeUnit.SECONDS)
                .setBody("slow"),
        )
        server.start(InetAddress.getByName("127.0.0.1"), 0)

        manager.configureClient(
            stagingConfig(
                handle = "client-cancel",
                host = hostName,
                port = server.port,
                pins = listOf(activePin),
                trustAnchorsPem = listOf(rootCa.certificatePem()),
            )
        )

        val deferred = async {
            runCatching {
                manager.executeRequest(
                    httpsRequest(
                        handle = "client-cancel",
                        id = "req-cancel-1",
                        url = "https://$hostName:${server.port}/v1/slow",
                    )
                )
            }
        }

        delay(150)
        manager.cancelRequest("req-cancel-1")

        val outcome = deferred.await()
        assertTrue(outcome.isFailure)
        val thrown = outcome.exceptionOrNull() as BankingSecurityNativeException
        assertEquals(BankingSecurityNativeException.USER_CANCELLED, thrown.code)
    }

    @Test
    fun `request timeout maps to REQUEST_TIMEOUT_UNKNOWN_STATUS and oversized bodies fail closed`() =
        runBlocking {
            val activePin = CertificatePinner.pin(activeLeaf.certificate)
            server.useHttps(serverCertificates(activeLeaf, rootCa).sslSocketFactory(), false)
            // First response exceeds receiveTimeout -> ambiguous timeout
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setHeadersDelay(2, TimeUnit.SECONDS)
                    .setBody("late"),
            )
            // Second response exceeds maxResponseBodyBytes (256 bytes)
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody("X".repeat(1024)),
            )
            server.start(InetAddress.getByName("127.0.0.1"), 0)

            manager.configureClient(
                BridgePinningClientConfig(
                    clientHandle = "client-limits",
                    environment = BridgeEnvironment.STAGING,
                    hosts = listOf(
                        BridgePinnedHostPolicy(
                            host = hostName,
                            port = server.port.toLong(),
                            sha256Pins = listOf(activePin),
                            allowSubdomains = false,
                        )
                    ),
                    maxRequestBodyBytes = 128,
                    maxResponseBodyBytes = 256,
                    debugTestTrustAnchorsPem = listOf(rootCa.certificatePem()),
                )
            )

            // Oversized request rejected locally BEFORE server receives anything
            val reqTooLarge = assertThrows(BankingSecurityNativeException::class.java) {
                runBlocking {
                    manager.executeRequest(
                        httpsRequest(
                            handle = "client-limits",
                            id = "req-too-large",
                            url = "https://$hostName:${server.port}/v1/upload",
                            body = ByteArray(256) { 0x41 },
                        )
                    )
                }
            }
            assertEquals(BankingSecurityNativeException.REQUEST_BODY_TOO_LARGE, reqTooLarge.code)
            assertEquals(0, server.requestCount)

            // Timeout -> REQUEST_TIMEOUT_UNKNOWN_STATUS
            val timeoutErr = assertThrows(BankingSecurityNativeException::class.java) {
                runBlocking {
                    manager.executeRequest(
                        BridgePinnedHttpRequest(
                            clientHandle = "client-limits",
                            requestId = "req-timeout",
                            method = "POST",
                            url = "https://$hostName:${server.port}/v1/payments/execute",
                            headers = emptyList(),
                            bodyBytes = "{}".encodeToByteArray(),
                            connectTimeoutMs = 2_000,
                            sendTimeoutMs = 2_000,
                            receiveTimeoutMs = 200,
                        )
                    )
                }
            }
            assertEquals(
                BankingSecurityNativeException.REQUEST_TIMEOUT_UNKNOWN_STATUS,
                timeoutErr.code,
            )

            // Oversized response -> RESPONSE_BODY_TOO_LARGE
            val respTooLarge = assertThrows(BankingSecurityNativeException::class.java) {
                runBlocking {
                    manager.executeRequest(
                        httpsRequest(
                            handle = "client-limits",
                            id = "req-resp-large",
                            url = "https://$hostName:${server.port}/v1/download",
                        )
                    )
                }
            }
            assertEquals(BankingSecurityNativeException.RESPONSE_BODY_TOO_LARGE, respTooLarge.code)
        }

    @Test
    fun `origin validator rejects HTTP downgrade, unapproved host, userinfo, conflicting Host header, and unsafe prod config`() {
        val activePin = CertificatePinner.pin(activeLeaf.certificate)
        val backupPin = CertificatePinner.pin(backupLeaf.certificate)

        // Production with test trust anchors -> rejected
        val prodWithTestCa = assertThrows(BankingSecurityNativeException::class.java) {
            manager.configureClient(
                BridgePinningClientConfig(
                    clientHandle = "prod-bad-ca",
                    environment = BridgeEnvironment.PRODUCTION,
                    hosts = listOf(
                        BridgePinnedHostPolicy(
                            host = "api.synthetic-bank.org",
                            port = 443,
                            sha256Pins = listOf(activePin, backupPin),
                            allowSubdomains = false,
                        )
                    ),
                    maxRequestBodyBytes = 1024 * 1024,
                    maxResponseBodyBytes = 1024 * 1024,
                    debugTestTrustAnchorsPem = listOf(rootCa.certificatePem()),
                )
            )
        }
        assertEquals(BankingSecurityNativeException.INVALID_CONFIGURATION, prodWithTestCa.code)

        // Production with single pin -> rejected
        val prodSinglePin = assertThrows(BankingSecurityNativeException::class.java) {
            manager.configureClient(
                BridgePinningClientConfig(
                    clientHandle = "prod-single-pin",
                    environment = BridgeEnvironment.PRODUCTION,
                    hosts = listOf(
                        BridgePinnedHostPolicy(
                            host = "api.synthetic-bank.org",
                            port = 443,
                            sha256Pins = listOf(activePin),
                            allowSubdomains = false,
                        )
                    ),
                    maxRequestBodyBytes = 1024 * 1024,
                    maxResponseBodyBytes = 1024 * 1024,
                    debugTestTrustAnchorsPem = emptyList(),
                )
            )
        }
        assertEquals(BankingSecurityNativeException.INVALID_CONFIGURATION, prodSinglePin.code)

        // Production with placeholder pin -> rejected
        val prodPlaceholder = assertThrows(BankingSecurityNativeException::class.java) {
            manager.configureClient(
                BridgePinningClientConfig(
                    clientHandle = "prod-placeholder",
                    environment = BridgeEnvironment.PRODUCTION,
                    hosts = listOf(
                        BridgePinnedHostPolicy(
                            host = "api.synthetic-bank.org",
                            port = 443,
                            sha256Pins = listOf(
                                "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                                backupPin,
                            ),
                            allowSubdomains = false,
                        )
                    ),
                    maxRequestBodyBytes = 1024 * 1024,
                    maxResponseBodyBytes = 1024 * 1024,
                    debugTestTrustAnchorsPem = emptyList(),
                )
            )
        }
        assertEquals(BankingSecurityNativeException.INVALID_CONFIGURATION, prodPlaceholder.code)

        val allowed = listOf(
            BridgePinnedHostPolicy(
                host = "api.synthetic-bank.org",
                port = 443,
                sha256Pins = listOf(activePin, backupPin),
                allowSubdomains = false,
            )
        )

        // HTTP downgrade
        assertEquals(
            BankingSecurityNativeException.UNAPPROVED_ORIGIN,
            assertThrows(BankingSecurityNativeException::class.java) {
                OriginValidator.validateOutboundRequest(
                    "http://api.synthetic-bank.org/v1/login",
                    emptyList(),
                    allowed,
                )
            }.code,
        )

        // Userinfo
        assertEquals(
            BankingSecurityNativeException.UNAPPROVED_ORIGIN,
            assertThrows(BankingSecurityNativeException::class.java) {
                OriginValidator.validateOutboundRequest(
                    "https://user:pass@api.synthetic-bank.org/v1/login",
                    emptyList(),
                    allowed,
                )
            }.code,
        )

        // Unapproved host
        assertEquals(
            BankingSecurityNativeException.UNAPPROVED_ORIGIN,
            assertThrows(BankingSecurityNativeException::class.java) {
                OriginValidator.validateOutboundRequest(
                    "https://evil.synthetic-bank.org/v1/login",
                    emptyList(),
                    allowed,
                )
            }.code,
        )

        // Conflicting Host header
        assertEquals(
            BankingSecurityNativeException.UNAPPROVED_ORIGIN,
            assertThrows(BankingSecurityNativeException::class.java) {
                OriginValidator.validateOutboundRequest(
                    "https://api.synthetic-bank.org/v1/login",
                    listOf(BridgeHttpHeader("Host", "other.host.invalid")),
                    allowed,
                )
            }.code,
        )

        // Verify test harness resolves localhost cleanly
        assertTrue(localHost.isNotEmpty())
    }

    private fun serverCertificates(leaf: HeldCertificate, ca: HeldCertificate): HandshakeCertificates =
        HandshakeCertificates.Builder()
            .heldCertificate(leaf, ca.certificate)
            .build()

    private fun stagingConfig(
        handle: String,
        host: String,
        port: Int,
        pins: List<String>,
        trustAnchorsPem: List<String>,
    ): BridgePinningClientConfig = BridgePinningClientConfig(
        clientHandle = handle,
        environment = BridgeEnvironment.STAGING,
        hosts = listOf(
            BridgePinnedHostPolicy(
                host = host,
                port = port.toLong(),
                sha256Pins = pins,
                allowSubdomains = false,
            )
        ),
        maxRequestBodyBytes = 1024 * 1024,
        maxResponseBodyBytes = 1024 * 1024,
        debugTestTrustAnchorsPem = trustAnchorsPem,
    )

    private fun httpsRequest(
        handle: String,
        id: String,
        url: String,
        headers: List<BridgeHttpHeader> = emptyList(),
        body: ByteArray? = null,
    ): BridgePinnedHttpRequest = BridgePinnedHttpRequest(
        clientHandle = handle,
        requestId = id,
        method = if (body == null) "GET" else "POST",
        url = url,
        headers = headers,
        bodyBytes = body,
        connectTimeoutMs = 5_000,
        sendTimeoutMs = 5_000,
        receiveTimeoutMs = 5_000,
    )

    private fun generateEcKeyPair() = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()
}
