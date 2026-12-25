package com.banking.security.flutter_banking_security

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.Callback
import okhttp3.CertificatePinner
import okhttp3.ConnectionPool
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.internal.http.HttpMethod
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InterruptedIOException
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Single documented owner of native OkHttp clients, their TLS `CertificatePinner`
 * instances, active calls, and connection pools.
 *
 * Every banking HTTP request from `BankingPinnedDioAdapter` executes directly
 * through an [OkHttpClient] owned by this manager so TLS chain validation,
 * hostname verification, and SHA-256 SPKI pin verification run on the actual
 * TLS socket before a single HTTP header or body byte is transmitted.
 *
 * When a policy is replaced or an instance is closed, this manager immediately
 * cancels in-flight calls and evicts the retiring client's [ConnectionPool] so
 * HTTP/1.1 keep-alive or HTTP/2 connections negotiated under obsolete pins are
 * never reused.
 */
class PinnedHttpClientManager {

    private data class OwnedClient(
        val config: BridgePinningClientConfig,
        val client: OkHttpClient,
    )

    private data class ActiveCall(
        val clientHandle: String,
        val call: Call,
    )

    private val clients = ConcurrentHashMap<String, OwnedClient>()
    private val inFlightCalls = ConcurrentHashMap<String, ActiveCall>()

    /**
     * Configures or replaces the native pinned [OkHttpClient] for
     * `config.clientHandle`.
     *
     * When to call: before the first pinned banking request for a given
     * `BankingSecurity` owner, or when rotating pin policies.
     * Security purpose: constructs a fail-closed OkHttp client with SPKI
     * pinning, disabled redirects, and disabled automatic retries, retiring any
     * previously pooled connections for the same handle.
     * Backend verification: no result to verify.
     * Failure handling: throws [BankingSecurityNativeException] with
     * `INVALID_CONFIGURATION` if any pin, host, or trust anchor violates policy.
     * Limits: protects only traffic routed through the Dio adapter attached to
     * this client handle.
     */
    fun configureClient(config: BridgePinningClientConfig) {
        OriginValidator.validateClientConfig(config)

        val pinnerBuilder = CertificatePinner.Builder()
        for (hostPolicy in config.hosts) {
            for (pin in hostPolicy.sha256Pins) {
                pinnerBuilder.add(hostPolicy.host, pin)
                if (hostPolicy.allowSubdomains) {
                    pinnerBuilder.add("*.${hostPolicy.host}", pin)
                }
            }
        }

        val builder = OkHttpClient.Builder()
            .certificatePinner(pinnerBuilder.build())
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .connectionPool(ConnectionPool(5, 5, TimeUnit.MINUTES))

        // Strictly limited to non-production staging/automated TLS tests.
        // Production configs with any test trust anchor are rejected above.
        if (config.environment == BridgeEnvironment.STAGING &&
            config.debugTestTrustAnchorsPem.isNotEmpty()
        ) {
            val (sslSocketFactory, trustManager) =
                buildExplicitTestTrustStore(config.debugTestTrustAnchorsPem)
            builder.sslSocketFactory(sslSocketFactory, trustManager)
        }

        val newOwned = OwnedClient(config = config, client = builder.build())
        val previous = clients.put(config.clientHandle, newOwned)
        if (previous != null) {
            retireClient(config.clientHandle, previous.client)
        }
    }

    /**
     * Executes a single HTTPS request on the native OkHttp client belonging to
     * `request.clientHandle`, off the UI thread.
     *
     * When to call: invoked internally by `BankingPinnedDioAdapter.fetch`.
     * Security purpose: enforces origin allowlist, `Host` header consistency,
     * standard TLS trust, hostname verification, SPKI pinning, disabled
     * redirects, and bounded body sizes directly on the transport socket.
     * Backend verification: no local pin result to verify.
     * Failure handling: throws typed [BankingSecurityNativeException]
     * distinguishing `UNAPPROVED_ORIGIN`, `REDIRECT_BLOCKED`,
     * `TLS_TRUST_FAILURE`, `PIN_MISMATCH`, `REQUEST_TIMEOUT_UNKNOWN_STATUS`,
     * `REQUEST_BODY_TOO_LARGE`, `RESPONSE_BODY_TOO_LARGE`, `USER_CANCELLED`,
     * and `NETWORK_UNAVAILABLE`.
     * Limits: cannot prevent runtime memory inspection inside a compromised
     * app process.
     */
    suspend fun executeRequest(request: BridgePinnedHttpRequest): BridgePinnedHttpResponse =
        withContext(Dispatchers.IO) {
            val owned = clients[request.clientHandle]
                ?: throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                    message = "Pinned HTTP client is not configured or has been closed.",
                )

            val url = OriginValidator.validateOutboundRequest(
                rawUrl = request.url,
                headers = request.headers,
                allowedHosts = owned.config.hosts,
            )

            val bodyBytes = request.bodyBytes
            if (bodyBytes != null && bodyBytes.size.toLong() > owned.config.maxRequestBodyBytes) {
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.REQUEST_BODY_TOO_LARGE,
                    message = "Request body exceeded configured limit of " +
                        "${owned.config.maxRequestBodyBytes} bytes before sending.",
                )
            }

            val method = request.method.uppercase()
            val contentTypeHeader = request.headers
                .firstOrNull { it.name.equals("content-type", ignoreCase = true) }
                ?.value
            val mediaType = contentTypeHeader?.toMediaTypeOrNull()

            val okBody: RequestBody? = when {
                bodyBytes != null -> bodyBytes.toRequestBody(mediaType)
                HttpMethod.requiresRequestBody(method) -> ByteArray(0).toRequestBody(mediaType)
                else -> null
            }

            val okRequestBuilder = Request.Builder()
                .url(url)
                .method(method, okBody)

            for (header in request.headers) {
                // Skip explicit Host header after validation so OkHttp emits the
                // canonical authority host without duplicate headers.
                if (header.name.equals("host", ignoreCase = true)) continue
                okRequestBuilder.addHeader(header.name, header.value)
            }

            val perRequestClient = owned.client.newBuilder()
                .connectTimeout(request.connectTimeoutMs.coerceAtLeast(1L), TimeUnit.MILLISECONDS)
                .writeTimeout(request.sendTimeoutMs.coerceAtLeast(1L), TimeUnit.MILLISECONDS)
                .readTimeout(request.receiveTimeoutMs.coerceAtLeast(1L), TimeUnit.MILLISECONDS)
                .build()

            val call = perRequestClient.newCall(okRequestBuilder.build())
            inFlightCalls[request.requestId] = ActiveCall(request.clientHandle, call)

            try {
                val response = awaitCall(call)
                response.use { res ->
                    if (res.code in 300..399) {
                        throw BankingSecurityNativeException(
                            code = BankingSecurityNativeException.REDIRECT_BLOCKED,
                            message = "Blocked HTTP ${res.code} redirect on a protected banking request.",
                            detailCode = "HTTP_${res.code}",
                        )
                    }

                    val responseBytes = readBoundedBody(
                        response = res,
                        maxBytes = owned.config.maxResponseBodyBytes,
                    )

                    val responseHeaders = ArrayList<BridgeHttpHeader>(res.headers.size)
                    for (i in 0 until res.headers.size) {
                        responseHeaders.add(
                            BridgeHttpHeader(
                                name = res.headers.name(i),
                                value = res.headers.value(i),
                            )
                        )
                    }

                    BridgePinnedHttpResponse(
                        statusCode = res.code.toLong(),
                        statusMessage = res.message,
                        headers = responseHeaders,
                        bodyBytes = responseBytes,
                        tlsProtocol = res.handshake?.tlsVersion?.javaName,
                        cipherSuite = res.handshake?.cipherSuite?.javaName,
                    )
                }
            } catch (e: BankingSecurityNativeException) {
                throw e
            } catch (e: CancellationException) {
                call.cancel()
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.USER_CANCELLED,
                    message = "Banking HTTP request was canceled.",
                    cause = e,
                )
            } catch (e: Throwable) {
                throw classifyTransportFailure(call, e)
            } finally {
                inFlightCalls.remove(request.requestId)
            }
        }

    /**
     * Cancels an in-flight OkHttp request identified by [requestId].
     */
    fun cancelRequest(requestId: String) {
        inFlightCalls.remove(requestId)?.call?.cancel()
    }

    /**
     * Cancels all in-flight calls and retires the OkHttp client and connection
     * pool owned by [clientHandle].
     */
    fun closeClient(clientHandle: String) {
        val removed = clients.remove(clientHandle)
        if (removed != null) {
            retireClient(clientHandle, removed.client)
        } else {
            cancelCallsForHandle(clientHandle)
        }
    }

    /**
     * Cancels every active call and evicts every owned OkHttp connection pool
     * (invoked on Flutter engine detach).
     */
    fun closeAll() {
        val handles = clients.keys.toList()
        for (handle in handles) {
            closeClient(handle)
        }
        for ((requestId, active) in inFlightCalls.entries) {
            active.call.cancel()
            inFlightCalls.remove(requestId)
        }
    }

    /** Returns the number of currently active pooled connections for tests. */
    internal fun connectionCountForTesting(clientHandle: String): Int =
        clients[clientHandle]?.client?.connectionPool?.connectionCount() ?: 0

    private suspend fun awaitCall(call: Call): Response =
        suspendCancellableCoroutine { continuation ->
            continuation.invokeOnCancellation {
                call.cancel()
            }
            call.enqueue(
                object : Callback {
                    override fun onFailure(call: Call, e: IOException) {
                        if (continuation.isActive) {
                            continuation.resumeWithException(e)
                        }
                    }

                    override fun onResponse(call: Call, response: Response) {
                        if (continuation.isActive) {
                            continuation.resume(response)
                        } else {
                            response.close()
                        }
                    }
                }
            )
        }

    private fun readBoundedBody(response: Response, maxBytes: Long): ByteArray {
        val body = response.body ?: return ByteArray(0)
        val declaredLength = body.contentLength()
        if (declaredLength > maxBytes) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.RESPONSE_BODY_TOO_LARGE,
                message = "Response Content-Length exceeded configured limit of $maxBytes bytes.",
            )
        }

        val input = body.byteStream()
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0L
        while (true) {
            val read = input.read(buffer)
            if (read == -1) break
            total += read
            if (total > maxBytes) {
                throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.RESPONSE_BODY_TOO_LARGE,
                    message = "Response stream exceeded configured limit of $maxBytes bytes.",
                )
            }
            output.write(buffer, 0, read)
        }
        return output.toByteArray()
    }

    private fun retireClient(clientHandle: String, client: OkHttpClient) {
        cancelCallsForHandle(clientHandle)
        client.dispatcher.cancelAll()
        client.connectionPool.evictAll()
        client.dispatcher.executorService.shutdown()
    }

    private fun cancelCallsForHandle(clientHandle: String) {
        for ((requestId, active) in inFlightCalls.entries) {
            if (active.clientHandle == clientHandle) {
                active.call.cancel()
                inFlightCalls.remove(requestId)
            }
        }
    }

    private fun classifyTransportFailure(call: Call, error: Throwable): BankingSecurityNativeException {
        if (call.isCanceled()) {
            return BankingSecurityNativeException(
                code = BankingSecurityNativeException.USER_CANCELLED,
                message = "Banking HTTP request was canceled.",
                cause = error,
            )
        }

        if (isPinMismatch(error)) {
            return BankingSecurityNativeException(
                code = BankingSecurityNativeException.PIN_MISMATCH,
                message = "Server public-key pin did not match any configured SHA-256 SPKI pin.",
                detailCode = "SPKI_PIN_MISMATCH",
                cause = error,
            )
        }

        if (isTlsTrustFailure(error)) {
            return BankingSecurityNativeException(
                code = BankingSecurityNativeException.TLS_TRUST_FAILURE,
                message = "TLS certificate chain, validity window, or hostname verification failed.",
                detailCode = error.javaClass.simpleName,
                cause = error,
            )
        }

        if (error is SocketTimeoutException || error is InterruptedIOException) {
            return BankingSecurityNativeException(
                code = BankingSecurityNativeException.REQUEST_TIMEOUT_UNKNOWN_STATUS,
                message = "Banking request timed out; verify original operation status before retrying.",
                detailCode = error.javaClass.simpleName,
                cause = error,
            )
        }

        if (error is IOException) {
            return BankingSecurityNativeException(
                code = BankingSecurityNativeException.NETWORK_UNAVAILABLE,
                message = "Network transport failed before completing the banking request.",
                detailCode = error.javaClass.simpleName,
                cause = error,
            )
        }

        return BankingSecurityNativeException(
            code = BankingSecurityNativeException.INTERNAL_ERROR,
            message = "Unexpected error while executing pinned banking request.",
            detailCode = error.javaClass.simpleName,
            cause = error,
        )
    }

    private fun isPinMismatch(error: Throwable): Boolean {
        var current: Throwable? = error
        while (current != null) {
            if (current is SSLPeerUnverifiedException) {
                val msg = current.message ?: ""
                if (msg.contains("Certificate pinning failure", ignoreCase = true) ||
                    msg.contains("Pinned certificates for", ignoreCase = true)
                ) {
                    return true
                }
            }
            current = current.cause
        }
        return false
    }

    private fun isTlsTrustFailure(error: Throwable): Boolean {
        var current: Throwable? = error
        while (current != null) {
            if (current is SSLPeerUnverifiedException ||
                current is SSLHandshakeException ||
                current is SSLException ||
                current is CertificateException ||
                current is CertPathValidatorException
            ) {
                return true
            }
            current = current.cause
        }
        return false
    }

    /**
     * Builds a strict PKIX [X509TrustManager] trusting ONLY the explicitly
     * supplied staging/test CA PEM certificates. Standard X.509 chain,
     * expiration, and hostname verification remain fully enforced.
     */
    private fun buildExplicitTestTrustStore(
        pemCertificates: List<String>,
    ): Pair<javax.net.ssl.SSLSocketFactory, X509TrustManager> {
        try {
            val certFactory = CertificateFactory.getInstance("X.509")
            val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
            }
            pemCertificates.forEachIndexed { index, pem ->
                val bytes = pem.toByteArray(StandardCharsets.UTF_8)
                val cert = certFactory.generateCertificate(ByteArrayInputStream(bytes))
                keyStore.setCertificateEntry("test_ca_$index", cert)
            }

            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(keyStore)
            val trustManager = tmf.trustManagers
                .filterIsInstance<X509TrustManager>()
                .firstOrNull()
                ?: throw BankingSecurityNativeException(
                    code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                    message = "Unable to initialize PKIX X509TrustManager for staging test CA.",
                )

            val sslContext = SSLContext.getInstance("TLS")
            sslContext.init(null, arrayOf(trustManager), null)
            return Pair(sslContext.socketFactory, trustManager)
        } catch (e: BankingSecurityNativeException) {
            throw e
        } catch (e: Exception) {
            throw BankingSecurityNativeException(
                code = BankingSecurityNativeException.INVALID_CONFIGURATION,
                message = "Failed to parse staging debugTestTrustAnchorsPem.",
                cause = e,
            )
        }
    }
}
