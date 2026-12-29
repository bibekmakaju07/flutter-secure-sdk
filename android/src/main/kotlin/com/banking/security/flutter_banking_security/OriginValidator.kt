package com.banking.security.flutter_banking_security

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.util.Base64

/**
 * Authoritative native validator for pinning policies, SPKI pin syntax,
 * release fail-closed invariants, and outbound HTTPS request origins.
 */
object OriginValidator {

    private val HOSTNAME_PATTERN =
        Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
    private val IPV4_PATTERN = Regex("^(?:\\d{1,3}\\.){3}\\d{1,3}$")
    private val PIN_PATTERN = Regex("^sha256/[A-Za-z0-9+/]{43}=$")

    private val PLACEHOLDER_PIN_BODIES = setOf(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
        "0000000000000000000000000000000000000000000=",
        "1111111111111111111111111111111111111111111=",
    )

    private val PLACEHOLDER_CLOUD_PROJECTS = setOf(
        0L,
        1L,
        123456L,
        123456789L,
        123456789012L,
        111111111111L,
        999999999999L,
    )

    /**
     * Validates a pinning client configuration fail-closed before constructing
     * an OkHttp client.
     *
     * Rejects missing host policies, invalid or placeholder SPKI pins,
     * single-pin production policies, loopback/test production hosts, and any
     * test trust anchors in production.
     */
    fun validateClientConfig(config: BridgePinningClientConfig) {
        val isProd = config.environment == BridgeEnvironment.PRODUCTION

        if (config.clientHandle.isBlank()) {
            invalidConfig("clientHandle must not be blank.")
        }
        if (config.maxRequestBodyBytes <= 0L || config.maxResponseBodyBytes <= 0L) {
            invalidConfig("Bounded request and response body limits must be > 0.")
        }
        if (isProd && config.debugTestTrustAnchorsPem.isNotEmpty()) {
            invalidConfig("Test trust anchors are strictly prohibited in production.")
        }
        for (pem in config.debugTestTrustAnchorsPem) {
            if (!pem.contains("-----BEGIN CERTIFICATE-----") ||
                !pem.contains("-----END CERTIFICATE-----")
            ) {
                invalidConfig("Every debugTestTrustAnchorsPem entry must be a PEM X.509 certificate.")
            }
        }
        if (config.hosts.isEmpty()) {
            invalidConfig("At least one approved banking host policy must be configured.")
        }

        val seenOrigins = HashSet<String>()
        for (hostPolicy in config.hosts) {
            validateHostPolicy(hostPolicy, requireProductionRules = isProd)
            val originKey = hostPolicy.host
            if (config.hosts.any { parent ->
                    parent.allowSubdomains && originKey.endsWith(".${parent.host}") &&
                        originKey.count { it == '.' } == parent.host.count { it == '.' } + 1
                }) invalidConfig("Overlapping hostname pin policies.")
            if (!seenOrigins.add(originKey)) {
                invalidConfig("Duplicate pinning policy configured for $originKey.")
            }
        }
    }

    /**
     * Validates Play Integrity configuration parameters before preparation or
     * token requests.
     */
    fun validatePlayIntegrityConfig(
        config: BridgePlayIntegrityConfig,
        environment: BridgeEnvironment? = null,
    ) {
        if (config.cloudProjectNumber <= 0L) {
            invalidConfig("Play Integrity cloudProjectNumber must be positive.")
        }
        if (environment == BridgeEnvironment.PRODUCTION &&
            PLACEHOLDER_CLOUD_PROJECTS.contains(config.cloudProjectNumber)
        ) {
            invalidConfig("Production builds cannot use a placeholder cloudProjectNumber.")
        }
        if (config.maxTransientRetries < 0L || config.maxTransientRetries > 3L) {
            invalidConfig("maxTransientRetries must be between 0 and 3.")
        }
        if (config.initialRetryDelayMs < 0L || config.maxRetryDelayMs < config.initialRetryDelayMs) {
            invalidConfig("Play Integrity retry delays are invalid.")
        }
    }

    /**
     * Validates an outbound HTTP request URL and explicit `Host` headers
     * against [allowedHosts] before opening a connection.
     *
     * @return Parsed canonical [HttpUrl] verified against the allowlist.
     */
    fun validateOutboundRequest(
        rawUrl: String,
        headers: List<BridgeHttpHeader>,
        allowedHosts: List<BridgePinnedHostPolicy>,
    ): HttpUrl {
        val parsed = rawUrl.toHttpUrlOrNull()
            ?: unapprovedOrigin("Request URL is malformed or uses an unsupported scheme.")

        if (!parsed.isHttps) {
            unapprovedOrigin("Cleartext HTTP is prohibited; only HTTPS origins are permitted.")
        }
        if (parsed.username.isNotEmpty() || parsed.password.isNotEmpty()) {
            unapprovedOrigin("URLs with embedded userinfo are rejected.")
        }

        val host = parsed.host.lowercase()
        val port = parsed.port

        for (header in headers) {
            if (header.name.equals("host", ignoreCase = true)) {
                val value = header.value.trim().lowercase()
                val matches = (port == 443 && value == host) || value == "$host:$port"
                if (!matches) {
                    unapprovedOrigin("Explicit Host header conflicts with the request URI origin.")
                }
            }
        }

        val matched = allowedHosts.any { candidate ->
            candidate.port.toInt() == port && (
                candidate.host == host ||
                    (candidate.allowSubdomains && host.endsWith(".${candidate.host}") &&
                        host.count { it == '.' } == candidate.host.count { it == '.' } + 1)
                )
        }
        if (!matched) {
            unapprovedOrigin("Origin https://$host:$port is not in the approved banking host allowlist.")
        }

        return parsed
    }

    private fun validateHostPolicy(
        policy: BridgePinnedHostPolicy,
        requireProductionRules: Boolean,
    ) {
        val host = policy.host
        if (host.isEmpty() ||
            host != host.trim() ||
            host != host.lowercase() ||
            host.contains("://") ||
            host.contains("/") ||
            host.contains("@") ||
            host.contains(":") ||
            host.contains("*")
        ) {
            invalidConfig("Pinned host must be a canonical lowercase hostname without scheme, port, or wildcards.")
        }

        val isIpv4 = isValidIpv4(host)
        if (!HOSTNAME_PATTERN.matches(host) && !isIpv4) {
            invalidConfig("Pinned host '$host' is not a valid hostname.")
        }

        if (policy.port < 1L || policy.port > 65535L) {
            invalidConfig("Pinned port for '$host' must be between 1 and 65535.")
        }

        if (requireProductionRules) {
            if (host == "localhost" ||
                isIpv4 ||
                host.endsWith(".local") ||
                host.endsWith(".example") ||
                host.endsWith(".test") ||
                host.endsWith(".invalid") ||
                !host.contains(".")
            ) {
                invalidConfig("Production builds cannot pin loopback, IP literal, or test host '$host'.")
            }
        }

        if (policy.sha256Pins.isEmpty()) {
            invalidConfig("Host '$host' must define at least one SHA-256 SPKI pin.")
        }

        val distinctPins = HashSet<String>()
        for (pin in policy.sha256Pins) {
            validateSpkiPin(pin, rejectPlaceholders = requireProductionRules)
            distinctPins.add(pin)
        }

        if (requireProductionRules && distinctPins.size < 2) {
            invalidConfig("Production host '$host' requires at least two distinct SHA-256 SPKI pins.")
        }
    }

    private fun validateSpkiPin(pin: String, rejectPlaceholders: Boolean) {
        if (!PIN_PATTERN.matches(pin)) {
            invalidConfig("Invalid SPKI pin format; expected sha256/<43-char-Base64>=.")
        }
        val body = pin.removePrefix("sha256/")
        val decoded = try {
            Base64.getDecoder().decode(body)
        } catch (_: IllegalArgumentException) {
            invalidConfig("SPKI pin body is not valid standard Base64.")
        }
        if (decoded.size != 32) {
            invalidConfig("Decoded SPKI pin digest must be 32 bytes.")
        }
        if (rejectPlaceholders) {
            val allEqual = decoded.all { it == decoded[0] }
            if (allEqual || PLACEHOLDER_PIN_BODIES.contains(body)) {
                invalidConfig("Placeholder SPKI pins are prohibited in production.")
            }
        }
    }

    private fun isValidIpv4(host: String): Boolean {
        if (!IPV4_PATTERN.matches(host)) return false
        return host.split('.').all { part ->
            val n = part.toIntOrNull()
            n != null && n in 0..255
        }
    }

    private fun invalidConfig(message: String): Nothing {
        throw BankingSecurityNativeException(
            code = BankingSecurityNativeException.INVALID_CONFIGURATION,
            message = message,
        )
    }

    private fun unapprovedOrigin(message: String): Nothing {
        throw BankingSecurityNativeException(
            code = BankingSecurityNativeException.UNAPPROVED_ORIGIN,
            message = message,
        )
    }
}
