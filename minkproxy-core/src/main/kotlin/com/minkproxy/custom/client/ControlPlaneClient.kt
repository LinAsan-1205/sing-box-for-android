package com.minkproxy.custom.client

import com.minkproxy.custom.crypto.ApiCrypto
import com.minkproxy.custom.crypto.ApiCryptoErrorCodes
import com.minkproxy.custom.crypto.ApiCryptoException
import com.minkproxy.custom.crypto.ApiCryptoExchange
import com.minkproxy.custom.crypto.ApiCryptoHeaders
import com.minkproxy.custom.crypto.PublicApiCryptoConfig
import com.minkproxy.custom.crypto.X25519
import com.minkproxy.custom.crypto.X25519Engine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.net.URI
import java.net.URLEncoder
import kotlin.coroutines.CoroutineContext

/**
 * Encrypted Control-Plane API client for `/api/proxy/client/` endpoints using `X25519-AES256GCM`,
 * automatic `/api/public/crypto` discovery & key rotation retries, `If-None-Match` ETag caching,
 * and automatic failover across backup API endpoints.
 */
class ControlPlaneClient(
    primaryBaseUrl: String,
    fallbackEndpoints: List<String> = emptyList(),
    private val transport: HttpTransport = JvmHttpTransport(),
    private val x25519Engine: X25519Engine = X25519,
    private val clockMillis: () -> Long = { System.currentTimeMillis() },
    private val ioContext: CoroutineContext = Dispatchers.IO,
) {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }

    private val stateLock = Any()
    private val endpoints: MutableList<String> = mutableListOf()
    private var cachedCryptoState: CachedCryptoState? = null

    private data class CachedCryptoState(
        val config: PublicApiCryptoConfig,
        val serverPublicKey: ByteArray?,
        val fetchedAtMillis: Long,
        val clockOffsetMillis: Long,
    )

    init {
        val normalizedPrimary = normalizeBaseUrl(primaryBaseUrl)
        endpoints.add(normalizedPrimary)
        for (fallback in fallbackEndpoints) {
            runCatching { normalizeBaseUrl(fallback) }.getOrNull()?.let { normalized ->
                if (!endpoints.contains(normalized)) {
                    endpoints.add(normalized)
                }
            }
        }
    }

    fun currentEndpoints(): List<String> = synchronized(stateLock) { endpoints.toList() }

    fun setFallbackEndpoints(fallbackEndpoints: List<String>) = synchronized(stateLock) {
        if (endpoints.isEmpty()) return@synchronized
        val primary = endpoints.first()
        endpoints.clear()
        endpoints.add(primary)
        for (fallback in fallbackEndpoints) {
            runCatching { normalizeBaseUrl(fallback) }.getOrNull()?.let { normalized ->
                if (!endpoints.contains(normalized)) {
                    endpoints.add(normalized)
                }
            }
        }
    }

    suspend fun refreshCryptoConfig(): PublicApiCryptoConfig? = withContext(ioContext) {
        val candidates = currentEndpoints()
        var lastError: Throwable? = null
        for (base in candidates) {
            try {
                val fresh = fetchCryptoConfigFrom(base)
                synchronized(stateLock) { cachedCryptoState = fresh }
                return@withContext fresh.config
            } catch (error: ControlPlaneException) {
                lastError = error
            }
        }
        if (lastError != null) throw lastError
        null
    }

    suspend fun bind(request: ClientBindRequest): ClientBindResponse =
        requestJson(
            method = "POST",
            path = "/api/proxy/client/bind",
            accessToken = null,
            bodyJson = json.encodeToString(request),
        )

    suspend fun refresh(request: ClientRefreshRequest): ClientRefreshResponse =
        requestJson(
            method = "POST",
            path = "/api/proxy/client/refresh",
            accessToken = null,
            bodyJson = json.encodeToString(request),
        )

    suspend fun fetchProfile(accessToken: String): ClientProfileResponse {
        val profile: ClientProfileResponse = requestJson(
            method = "GET",
            path = "/api/proxy/client/profile",
            accessToken = accessToken,
            bodyJson = null,
        )
        if (profile.fallbackApiEndpoints.isNotEmpty()) {
            setFallbackEndpoints(profile.fallbackApiEndpoints)
        }
        return profile
    }

    suspend fun fetchConfig(
        accessToken: String,
        mode: RoutingMode = RoutingMode.Rule,
        platform: String = "android",
        ifNoneMatch: String? = null,
    ): ConfigFetchResult = withContext(ioContext) {
        val encodedMode = URLEncoder.encode(mode.wireValue, "UTF-8")
        val encodedPlatform = URLEncoder.encode(platform.trim().ifEmpty { "android" }, "UTF-8")
        val path = "/api/proxy/client/config?mode=$encodedMode&platform=$encodedPlatform"
        val extraHeaders = linkedMapOf<String, String>()
        if (!ifNoneMatch.isNullOrBlank()) {
            extraHeaders["If-None-Match"] = ifNoneMatch.trim()
        }

        val response = executeWithFailover(
            method = "GET",
            path = path,
            accessToken = accessToken,
            serializedBody = null,
            extraHeaders = extraHeaders,
        )

        val responseEtag = response.header("ETag")
        val effectiveMode = RoutingMode.fromWireValue(response.header("X-Proxy-Routing-Mode") ?: mode.wireValue)
        val effectivePlatform = response.header("X-Proxy-Platform")?.takeIf { it.isNotBlank() } ?: platform

        if (response.statusCode == HTTP_NOT_MODIFIED) {
            return@withContext ConfigFetchResult.NotModified(
                etag = responseEtag ?: ifNoneMatch,
                mode = effectiveMode,
            )
        }
        ConfigFetchResult.Updated(
            etag = responseEtag,
            mode = effectiveMode,
            platform = effectivePlatform,
            configJson = response.plainBody,
        )
    }

    suspend fun listDevices(accessToken: String): List<ClientDeviceDto> =
        requestJson(
            method = "GET",
            path = "/api/proxy/client/devices",
            accessToken = accessToken,
            bodyJson = null,
        )

    suspend fun revokeDevice(accessToken: String, deviceId: String) = withContext(ioContext) {
        val encodedId = URLEncoder.encode(deviceId.trim(), "UTF-8")
        executeWithFailover(
            method = "DELETE",
            path = "/api/proxy/client/devices/$encodedId",
            accessToken = accessToken,
            serializedBody = null,
            extraHeaders = emptyMap(),
        )
        Unit
    }

    suspend fun unbind(accessToken: String) = withContext(ioContext) {
        executeWithFailover(
            method = "POST",
            path = "/api/proxy/client/unbind",
            accessToken = accessToken,
            serializedBody = "{}",
            extraHeaders = emptyMap(),
        )
        Unit
    }

    suspend fun heartbeat(
        accessToken: String,
        request: ClientHeartbeatRequest,
    ): ClientHeartbeatResponse =
        requestJson(
            method = "POST",
            path = "/api/proxy/client/heartbeat",
            accessToken = accessToken,
            bodyJson = json.encodeToString(request),
        )

    suspend fun listNotifications(accessToken: String): List<ClientAlertDto> =
        requestJson(
            method = "GET",
            path = "/api/proxy/client/notifications",
            accessToken = accessToken,
            bodyJson = null,
        )

    suspend fun ackNotifications(accessToken: String) = withContext(ioContext) {
        executeWithFailover(
            method = "POST",
            path = "/api/proxy/client/notifications/ack",
            accessToken = accessToken,
            serializedBody = "{}",
            extraHeaders = emptyMap(),
        )
        Unit
    }

    suspend fun reportUnreachable(
        accessToken: String,
        request: ClientReportUnreachableRequest,
    ): ClientReportUnreachableResponse =
        requestJson(
            method = "POST",
            path = "/api/proxy/client/report-unreachable",
            accessToken = accessToken,
            bodyJson = json.encodeToString(request),
        )

    private suspend inline fun <reified Resp> requestJson(
        method: String,
        path: String,
        accessToken: String?,
        bodyJson: String?,
    ): Resp = withContext(ioContext) {
        val result = executeWithFailover(
            method = method,
            path = path,
            accessToken = accessToken,
            serializedBody = bodyJson,
            extraHeaders = emptyMap(),
        )
        try {
            json.decodeFromString<Resp>(result.plainBody)
        } catch (cause: Exception) {
            throw ControlPlaneException.ApiError(
                statusCode = result.statusCode,
                errorCode = null,
                message = "Failed to decode JSON response for $path: ${cause.message}",
            )
        }
    }

    private data class DecryptedResponse(
        val statusCode: Int,
        val headers: Map<String, String>,
        val plainBody: String,
    ) {
        fun header(name: String): String? {
            headers[name]?.let { return it }
            return headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value
        }
    }

    private fun executeWithFailover(
        method: String,
        path: String,
        accessToken: String?,
        serializedBody: String?,
        extraHeaders: Map<String, String>,
    ): DecryptedResponse {
        val candidates = currentEndpoints()
        var lastError: ControlPlaneException? = null
        for (baseUrl in candidates) {
            try {
                return executeOnEndpoint(
                    baseUrl = baseUrl,
                    method = method,
                    path = path,
                    accessToken = accessToken,
                    serializedBody = serializedBody,
                    extraHeaders = extraHeaders,
                )
            } catch (error: ControlPlaneException) {
                if (isFailoverEligible(error)) {
                    lastError = error
                    // Reset cached crypto state because fallback endpoint may carry a distinct key or time offset.
                    synchronized(stateLock) { cachedCryptoState = null }
                } else {
                    throw error
                }
            }
        }
        throw lastError ?: ControlPlaneException.InvalidConfiguration("No control-plane endpoints configured")
    }

    private fun executeOnEndpoint(
        baseUrl: String,
        method: String,
        path: String,
        accessToken: String?,
        serializedBody: String?,
        extraHeaders: Map<String, String>,
    ): DecryptedResponse {
        for (attempt in 0 until 2) {
            val cryptoState = ensureCryptoState(baseUrl, forceRefresh = attempt > 0)
            val requestUrl = joinUrl(baseUrl, path)
            val headers = linkedMapOf<String, String>()
            headers.putAll(extraHeaders)
            if (!accessToken.isNullOrBlank()) {
                headers["Authorization"] = "Bearer ${accessToken.trim()}"
            }

            var outgoingBody = serializedBody
            var activeExchange: ApiCryptoExchange? = null

            if (cryptoState != null && cryptoState.config.enabled) {
                val keyId = cryptoState.config.keyId?.trim()?.takeIf { it.isNotEmpty() }
                val serverPub = cryptoState.serverPublicKey
                if (keyId != null && serverPub != null) {
                    val adjustedNow = clockMillis() + cryptoState.clockOffsetMillis
                    val prepared = try {
                        ApiCrypto.prepareEncryptedRequest(
                            serverPublicKey = serverPub,
                            keyId = keyId,
                            mode = cryptoState.config.mode,
                            serializedBody = serializedBody,
                            timestampMillis = adjustedNow,
                            engine = x25519Engine,
                        )
                    } catch (cause: ApiCryptoException) {
                        throw ControlPlaneException.CryptoError("Failed to prepare encrypted request", cause)
                    }
                    headers.putAll(prepared.headers)
                    outgoingBody = prepared.body
                    activeExchange = prepared.exchange
                }
            }

            val bodyBytes = outgoingBody?.let {
                headers["Content-Type"] = "application/json; charset=utf-8"
                it.toByteArray(Charsets.UTF_8)
            }

            val rawResponse = transport.execute(
                HttpRequestSpec(
                    method = method,
                    url = requestUrl,
                    headers = headers,
                    body = bodyBytes,
                ),
            )
            updateStateFromResponseHeaders(rawResponse)

            val rawText = rawResponse.bodyText()
            val plainText = if (rawResponse.header(ApiCryptoHeaders.ENCRYPTED) == "1") {
                if (rawText.isBlank()) {
                    ""
                } else {
                    val exchange = activeExchange
                        ?: throw ControlPlaneException.CryptoError("Received encrypted response without active exchange")
                    try {
                        ApiCrypto.openEncryptedResponse(exchange, rawText).toString(Charsets.UTF_8)
                    } catch (cause: ApiCryptoException) {
                        throw ControlPlaneException.CryptoError("Failed to decrypt response envelope", cause)
                    }
                }
            } else {
                rawText
            }

            if (rawResponse.statusCode in 200..299 || rawResponse.statusCode == HTTP_NOT_MODIFIED) {
                return DecryptedResponse(
                    statusCode = rawResponse.statusCode,
                    headers = rawResponse.headers,
                    plainBody = plainText,
                )
            }

            val parsedError = runCatching { json.decodeFromString<ApiErrorBody>(plainText) }.getOrNull()
            val errorCode = parsedError?.code?.takeIf { it.isNotBlank() }
            val errorMessage = parsedError?.message?.takeIf { it.isNotBlank() }
                ?: plainText.takeIf { it.isNotBlank() }
                ?: "HTTP ${rawResponse.statusCode}"

            if (attempt == 0 && shouldRetryCryptoCode(errorCode)) {
                synchronized(stateLock) { cachedCryptoState = null }
                continue
            }

            throw ControlPlaneException.ApiError(
                statusCode = rawResponse.statusCode,
                errorCode = errorCode,
                message = errorMessage,
            )
        }
        throw ControlPlaneException.CryptoError("API crypto handshake retry exhausted")
    }

    private fun ensureCryptoState(baseUrl: String, forceRefresh: Boolean): CachedCryptoState? {
        if (!forceRefresh) {
            val existing = synchronized(stateLock) { cachedCryptoState }
            if (existing != null && clockMillis() - existing.fetchedAtMillis < CRYPTO_CACHE_TTL_MS) {
                return existing
            }
        }
        return try {
            val fresh = fetchCryptoConfigFrom(baseUrl)
            synchronized(stateLock) { cachedCryptoState = fresh }
            fresh
        } catch (_: ControlPlaneException) {
            synchronized(stateLock) { cachedCryptoState }
        }
    }

    private fun fetchCryptoConfigFrom(baseUrl: String): CachedCryptoState {
        val response = transport.execute(
            HttpRequestSpec(
                method = "GET",
                url = joinUrl(baseUrl, "/api/public/crypto"),
            ),
        )
        if (response.statusCode !in 200..299) {
            throw ControlPlaneException.ApiError(
                statusCode = response.statusCode,
                errorCode = null,
                message = response.bodyText().ifBlank { "Failed to fetch /api/public/crypto" },
            )
        }
        val config = try {
            json.decodeFromString<PublicApiCryptoConfig>(response.bodyText())
        } catch (cause: Exception) {
            throw ControlPlaneException.CryptoError("Invalid /api/public/crypto JSON", cause)
        }
        val serverKey = if (config.enabled && !config.publicKey.isNullOrBlank()) {
            try {
                ApiCrypto.decodeKeyBase64Url(config.publicKey)
            } catch (cause: ApiCryptoException) {
                throw ControlPlaneException.CryptoError("Invalid server X25519 public key", cause)
            }
        } else {
            null
        }
        val now = clockMillis()
        val offset = if (config.serverTime > 0L) config.serverTime - now else 0L
        return CachedCryptoState(
            config = config,
            serverPublicKey = serverKey,
            fetchedAtMillis = now,
            clockOffsetMillis = offset,
        )
    }

    private fun updateStateFromResponseHeaders(response: HttpResponseData) {
        val serverTime = response.header(ApiCryptoHeaders.SERVER_TIME)?.trim()?.toLongOrNull()?.takeIf { it > 0L }
        val disabled = response.header(ApiCryptoHeaders.ENABLED)?.trim() == "0"
        val stale = response.header(ApiCryptoHeaders.KEY_STALE)?.trim() == "1"
        if (serverTime == null && !disabled && !stale) return

        synchronized(stateLock) {
            val current = cachedCryptoState ?: return@synchronized
            var updatedConfig = current.config
            var updatedKey = current.serverPublicKey
            var updatedFetchedAt = current.fetchedAtMillis
            var updatedOffset = current.clockOffsetMillis

            if (serverTime != null) {
                updatedOffset = serverTime - clockMillis()
            }
            if (disabled) {
                updatedConfig = updatedConfig.copy(enabled = false, keyId = null, publicKey = null)
                updatedKey = null
            }
            if (stale) {
                updatedFetchedAt = 0L
            }
            cachedCryptoState = CachedCryptoState(
                config = updatedConfig,
                serverPublicKey = updatedKey,
                fetchedAtMillis = updatedFetchedAt,
                clockOffsetMillis = updatedOffset,
            )
        }
    }

    companion object {
        private const val CRYPTO_CACHE_TTL_MS = 5 * 60 * 1000L
        private const val HTTP_NOT_MODIFIED = 304

        private fun shouldRetryCryptoCode(code: String?): Boolean =
            code == ApiCryptoErrorCodes.REQUIRED ||
                code == ApiCryptoErrorCodes.KEY_EXPIRED ||
                code == ApiCryptoErrorCodes.TIMESTAMP_EXPIRED

        private fun isFailoverEligible(error: ControlPlaneException): Boolean = when (error) {
            is ControlPlaneException.NetworkError -> true
            is ControlPlaneException.ApiError -> error.statusCode >= 500
            else -> false
        }

        internal fun normalizeBaseUrl(raw: String): String {
            val trimmed = raw.trim().trimEnd('/')
            if (trimmed.isEmpty()) {
                throw ControlPlaneException.InvalidConfiguration("Base URL must not be empty")
            }
            val uri = try {
                URI(trimmed)
            } catch (cause: Exception) {
                throw ControlPlaneException.InvalidConfiguration("Invalid base URL: $raw")
            }
            val scheme = uri.scheme?.lowercase()
            if (scheme != "http" && scheme != "https" || uri.host.isNullOrBlank()) {
                throw ControlPlaneException.InvalidConfiguration("Base URL must be http(s) with host: $raw")
            }
            return trimmed
        }

        internal fun joinUrl(baseUrl: String, pathAndQuery: String): String {
            val cleanBase = baseUrl.trimEnd('/')
            val cleanPath = if (pathAndQuery.startsWith("/")) pathAndQuery else "/$pathAndQuery"
            return "$cleanBase$cleanPath"
        }
    }
}
