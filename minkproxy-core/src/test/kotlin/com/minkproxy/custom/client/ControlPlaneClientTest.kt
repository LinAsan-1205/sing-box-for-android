package com.minkproxy.custom.client

import com.minkproxy.custom.crypto.API_CRYPTO_PROTOCOL_VERSION
import com.minkproxy.custom.crypto.ApiCrypto
import com.minkproxy.custom.crypto.ApiCryptoDirection
import com.minkproxy.custom.crypto.ApiCryptoEnvelope
import com.minkproxy.custom.crypto.ApiCryptoErrorCodes
import com.minkproxy.custom.crypto.ApiCryptoHeaders
import com.minkproxy.custom.crypto.ApiCryptoMode
import com.minkproxy.custom.crypto.Base64Url
import com.minkproxy.custom.crypto.PublicApiCryptoConfig
import com.minkproxy.custom.crypto.X25519
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicInteger

class ControlPlaneClientTest {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private class MockEncryptedBackend(
        var keyId: String,
    ) {
        var keyPair = X25519.generateKeyPair()
        val server: HttpServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val baseUrl: String
            get() = "http://127.0.0.1:${server.address.port}"

        fun rotateKey(newKeyId: String) {
            keyId = newKeyId
            keyPair = X25519.generateKeyPair()
        }

        fun decryptRequest(exchange: HttpExchange, rawBody: String): String {
            val clientKey = Base64Url.decode(exchange.requestHeaders.getFirst(ApiCryptoHeaders.CLIENT_KEY))
            val ts = exchange.requestHeaders.getFirst(ApiCryptoHeaders.TIMESTAMP)
            val nonce = exchange.requestHeaders.getFirst(ApiCryptoHeaders.NONCE)
            val keys = ApiCrypto.deriveServerDirectionalKeys(keyPair.privateKey, clientKey, keyId)
            val aad = ApiCrypto.buildAdditionalData(ApiCryptoDirection.Request, keyId, ts, nonce)
            val envelope = Json.decodeFromString<ApiCryptoEnvelope>(rawBody)
            return ApiCrypto.openEnvelope(keys.requestKey, envelope, aad).toString(Charsets.UTF_8)
        }

        fun respondEncrypted(
            exchange: HttpExchange,
            statusCode: Int,
            plainJson: String,
            extraHeaders: Map<String, String> = emptyMap(),
        ) {
            val clientKey = Base64Url.decode(exchange.requestHeaders.getFirst(ApiCryptoHeaders.CLIENT_KEY))
            val ts = exchange.requestHeaders.getFirst(ApiCryptoHeaders.TIMESTAMP)
            val nonce = exchange.requestHeaders.getFirst(ApiCryptoHeaders.NONCE)
            val keys = ApiCrypto.deriveServerDirectionalKeys(keyPair.privateKey, clientKey, keyId)
            val aad = ApiCrypto.buildAdditionalData(ApiCryptoDirection.Response, keyId, ts, nonce)
            val envelope = ApiCrypto.sealEnvelope(keys.responseKey, plainJson.toByteArray(Charsets.UTF_8), aad)
            val bodyBytes = Json.encodeToString(envelope).toByteArray(Charsets.UTF_8)

            exchange.responseHeaders.set("Content-Type", "application/json; charset=utf-8")
            exchange.responseHeaders.set(ApiCryptoHeaders.ENCRYPTED, "1")
            exchange.responseHeaders.set(ApiCryptoHeaders.VERSION, API_CRYPTO_PROTOCOL_VERSION.toString())
            exchange.responseHeaders.set(ApiCryptoHeaders.KEY_ID, keyId)
            for ((k, v) in extraHeaders) {
                exchange.responseHeaders.set(k, v)
            }
            exchange.sendResponseHeaders(statusCode, bodyBytes.size.toLong())
            exchange.responseBody.use { it.write(bodyBytes) }
        }

        fun respondPlain(exchange: HttpExchange, statusCode: Int, text: String, extraHeaders: Map<String, String> = emptyMap()) {
            val bytes = text.toByteArray(Charsets.UTF_8)
            exchange.responseHeaders.set("Content-Type", "application/json; charset=utf-8")
            for ((k, v) in extraHeaders) {
                exchange.responseHeaders.set(k, v)
            }
            if (statusCode == 304 || bytes.isEmpty()) {
                exchange.sendResponseHeaders(statusCode, -1)
                exchange.close()
            } else {
                exchange.sendResponseHeaders(statusCode, bytes.size.toLong())
                exchange.responseBody.use { it.write(bytes) }
            }
        }

        fun start() = server.start()
        fun stop() = server.stop(0)
    }

    @Test
    fun fullEncryptedLifecycleWithEtagCachingAndKeyRotationRetry() = runTest {
        val backend = MockEncryptedBackend(keyId = "k-v1")
        val revokedDeviceIds = mutableListOf<String>()
        val unbindCalls = AtomicInteger(0)
        val reportCalls = AtomicInteger(0)
        val ackCalls = AtomicInteger(0)

        backend.server.createContext("/api/public/crypto") { ex ->
            val cfg = PublicApiCryptoConfig(
                enabled = true,
                mode = ApiCryptoMode.Both,
                scopes = listOf("app", "admin"),
                keyId = backend.keyId,
                publicKey = Base64Url.encode(backend.keyPair.publicKey),
                replayProtection = true,
                serverTime = System.currentTimeMillis(),
            )
            backend.respondPlain(ex, 200, json.encodeToString(cfg))
        }

        backend.server.createContext("/api/proxy/client/") { ex ->
            val path = ex.requestURI.path
            val query = ex.requestURI.rawQuery.orEmpty()
            val reqKeyId = ex.requestHeaders.getFirst(ApiCryptoHeaders.KEY_ID)
            if (reqKeyId != backend.keyId) {
                backend.respondPlain(
                    ex,
                    401,
                    """{"code":"${ApiCryptoErrorCodes.KEY_EXPIRED}","message":"key rotated"}""",
                )
                return@createContext
            }
            val rawBody = ex.requestBody.readBytes().toString(Charsets.UTF_8)

            when {
                path == "/api/proxy/client/bind" && ex.requestMethod == "POST" -> {
                    val plain = backend.decryptRequest(ex, rawBody)
                    val req = json.decodeFromString<ClientBindRequest>(plain)
                    assertEquals("BIND-ANDROID-01", req.bindCode)
                    assertEquals("android", req.platform)
                    backend.respondEncrypted(
                        ex,
                        200,
                        json.encodeToString(
                            ClientBindResponse(
                                accessToken = "acc-1",
                                refreshToken = "ref-1",
                                deviceId = "dev-android-1",
                                groupId = "grp-1",
                                expiresAt = "2027-01-01T00:00:00Z",
                            ),
                        ),
                    )
                }

                path == "/api/proxy/client/refresh" && ex.requestMethod == "POST" -> {
                    val plain = backend.decryptRequest(ex, rawBody)
                    val req = json.decodeFromString<ClientRefreshRequest>(plain)
                    assertEquals("ref-1", req.refreshToken)
                    backend.respondEncrypted(
                        ex,
                        200,
                        json.encodeToString(
                            ClientRefreshResponse(
                                accessToken = "acc-2",
                                refreshToken = "ref-2",
                                deviceId = "dev-android-1",
                                groupId = "grp-1",
                                expiresAt = "2027-02-01T00:00:00Z",
                            ),
                        ),
                    )
                }

                path == "/api/proxy/client/profile" && ex.requestMethod == "GET" -> {
                    assertEquals("Bearer acc-2", ex.requestHeaders.getFirst("Authorization"))
                    backend.respondEncrypted(
                        ex,
                        200,
                        json.encodeToString(
                            ClientProfileResponse(
                                groupId = "grp-1",
                                groupName = "Team VIP",
                                quotaMode = "shared_pool",
                                usedBytes = 250_000_000L,
                                totalBytes = 10_000_000_000L,
                                expiryTime = 1800000000000L,
                                activeDeviceCount = 2,
                                hwidLimit = 5,
                                nodesSummary = listOf(
                                    ClientNodeSummary(
                                        nodeId = "n-hk-1",
                                        nodeName = "HK-01",
                                        region = "HK",
                                        inboundId = "in-1",
                                        tag = "hk-vless",
                                        protocol = "vless",
                                        status = "healthy",
                                    ),
                                ),
                                fallbackApiEndpoints = listOf("https://backup-cdn.example.com"),
                                pendingAlerts = listOf(
                                    ClientAlertDto(
                                        id = "al-1",
                                        alertKind = "quota_low",
                                        severity = "warning",
                                        title = "Quota 80%",
                                        body = "80% quota used",
                                        createdAt = "2026-12-25T10:00:00Z",
                                    ),
                                ),
                                notice = "Welcome",
                            ),
                        ),
                    )
                }

                path == "/api/proxy/client/config" && ex.requestMethod == "GET" -> {
                    assertTrue(query.contains("mode=rule"))
                    assertTrue(query.contains("platform=android"))
                    val inm = ex.requestHeaders.getFirst("If-None-Match")
                    if (inm == "\"cfg-etag-1\"") {
                        backend.respondPlain(
                            ex,
                            304,
                            "",
                            extraHeaders = mapOf(
                                "ETag" to "\"cfg-etag-1\"",
                                "X-Proxy-Routing-Mode" to "rule",
                                "X-Proxy-Platform" to "android",
                            ),
                        )
                    } else {
                        backend.respondEncrypted(
                            ex,
                            200,
                            """{"outbounds":[{"type":"direct","tag":"direct"}]}""",
                            extraHeaders = mapOf(
                                "ETag" to "\"cfg-etag-1\"",
                                "X-Proxy-Routing-Mode" to "rule",
                                "X-Proxy-Platform" to "android",
                            ),
                        )
                    }
                }

                path == "/api/proxy/client/devices" && ex.requestMethod == "GET" -> {
                    backend.respondEncrypted(
                        ex,
                        200,
                        json.encodeToString(
                            listOf(
                                ClientDeviceDto(
                                    id = "dev-android-1",
                                    deviceName = "Pixel 9",
                                    platform = "android",
                                    osVersion = "15",
                                    appVersion = "1.14.11",
                                ),
                                ClientDeviceDto(
                                    id = "dev-other-2",
                                    deviceName = "MacBook",
                                    platform = "macos",
                                ),
                            ),
                        ),
                    )
                }

                path.startsWith("/api/proxy/client/devices/") && ex.requestMethod == "DELETE" -> {
                    revokedDeviceIds.add(path.substringAfterLast('/'))
                    backend.respondEncrypted(ex, 200, """{"ok":true}""")
                }

                path == "/api/proxy/client/heartbeat" && ex.requestMethod == "POST" -> {
                    val plain = backend.decryptRequest(ex, rawBody)
                    val req = json.decodeFromString<ClientHeartbeatRequest>(plain)
                    assertEquals("vpn", req.proxyMode)
                    backend.respondEncrypted(
                        ex,
                        200,
                        json.encodeToString(
                            ClientHeartbeatResponse(
                                usedBytes = 260_000_000L,
                                totalBytes = 10_000_000_000L,
                                expiryTime = 1800000000000L,
                            ),
                        ),
                    )
                }

                path == "/api/proxy/client/notifications" && ex.requestMethod == "GET" -> {
                    backend.respondEncrypted(
                        ex,
                        200,
                        json.encodeToString(listOf(ClientAlertDto(id = "al-1", alertKind = "quota_low", title = "Quota"))),
                    )
                }

                path == "/api/proxy/client/notifications/ack" && ex.requestMethod == "POST" -> {
                    ackCalls.incrementAndGet()
                    backend.respondEncrypted(ex, 200, """{"ok":true}""")
                }

                path == "/api/proxy/client/report-unreachable" && ex.requestMethod == "POST" -> {
                    val plain = backend.decryptRequest(ex, rawBody)
                    val req = json.decodeFromString<ClientReportUnreachableRequest>(plain)
                    assertEquals("n-hk-1", req.nodeId)
                    reportCalls.incrementAndGet()
                    backend.respondEncrypted(
                        ex,
                        200,
                        json.encodeToString(ClientReportUnreachableResponse(ok = true, nodeId = "n-hk-1", reportedCount = 1)),
                    )
                }

                path == "/api/proxy/client/unbind" && ex.requestMethod == "POST" -> {
                    unbindCalls.incrementAndGet()
                    backend.respondEncrypted(ex, 200, """{"ok":true}""")
                }

                else -> backend.respondPlain(ex, 404, """{"message":"not found"}""")
            }
        }

        backend.start()
        try {
            val store = InMemoryCredentialStore()
            val hwid1 = store.getOrCreateHwid()
            assertEquals(hwid1, store.getOrCreateHwid())

            val client = ControlPlaneClient(primaryBaseUrl = backend.baseUrl)
            val bound = client.bind(
                ClientBindRequest(
                    bindCode = "BIND-ANDROID-01",
                    hwid = hwid1,
                    deviceName = "Pixel 9",
                    osVersion = "Android 15",
                    appVersion = "1.14.11",
                ),
            )
            assertEquals("acc-1", bound.accessToken)
            assertEquals("dev-android-1", bound.deviceId)

            val refreshed = client.refresh(ClientRefreshRequest(refreshToken = bound.refreshToken))
            assertEquals("acc-2", refreshed.accessToken)

            // Rotate server key mid-session -> client must transparently catch API_CRYPTO_KEY_EXPIRED,
            // refresh /api/public/crypto, and retry!
            backend.rotateKey("k-v2")

            val profile = client.fetchProfile(refreshed.accessToken)
            assertEquals("Team VIP", profile.groupName)
            assertEquals(1, profile.nodesSummary.size)
            assertEquals(1, profile.pendingAlerts.size)
            assertTrue(client.currentEndpoints().contains("https://backup-cdn.example.com"))

            // Config fetch + ETag 304 cache hit
            val firstConfig = client.fetchConfig(refreshed.accessToken, RoutingMode.Rule)
            assertTrue(firstConfig is ConfigFetchResult.Updated)
            val updated = firstConfig as ConfigFetchResult.Updated
            assertEquals("\"cfg-etag-1\"", updated.etag)
            assertTrue(updated.configJson.contains("\"outbounds\""))

            val secondConfig = client.fetchConfig(refreshed.accessToken, RoutingMode.Rule, ifNoneMatch = updated.etag)
            assertTrue(secondConfig is ConfigFetchResult.NotModified)

            // Devices + revoke
            val devices = client.listDevices(refreshed.accessToken)
            assertEquals(2, devices.size)
            client.revokeDevice(refreshed.accessToken, "dev-other-2")
            assertEquals(listOf("dev-other-2"), revokedDeviceIds)

            // Heartbeat, notifications, ack, report-unreachable, unbind
            val hb = client.heartbeat(
                refreshed.accessToken,
                ClientHeartbeatRequest(activeNodeId = "n-hk-1", proxyMode = "vpn", routingMode = "rule", latencyMs = 45),
            )
            assertEquals(260_000_000L, hb.usedBytes)

            val alerts = client.listNotifications(refreshed.accessToken)
            assertEquals(1, alerts.size)
            client.ackNotifications(refreshed.accessToken)
            assertEquals(1, ackCalls.get())

            val report = client.reportUnreachable(
                refreshed.accessToken,
                ClientReportUnreachableRequest(nodeId = "n-hk-1", inboundId = "in-1", errorKind = "timeout", latencyMs = 4000),
            )
            assertTrue(report.ok)
            assertEquals(1, reportCalls.get())

            client.unbind(refreshed.accessToken)
            assertEquals(1, unbindCalls.get())

            // Credential store save & clear
            store.saveCredentials(
                StoredCredentials(
                    serverUrl = backend.baseUrl,
                    accessToken = refreshed.accessToken,
                    refreshToken = refreshed.refreshToken,
                    deviceId = bound.deviceId,
                    groupId = bound.groupId,
                ),
            )
            assertEquals("dev-android-1", store.loadCredentials()?.deviceId)
            store.clearCredentials()
            assertNull(store.loadCredentials())
            assertNotEquals("", store.getOrCreateHwid())
        } finally {
            backend.stop()
        }
    }

    @Test
    fun failsOverFromDownPrimaryToHealthyFallbackEndpoint() = runTest {
        val failingPrimary = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        failingPrimary.createContext("/") { ex ->
            val msg = """{"message":"gateway unavailable"}""".toByteArray(Charsets.UTF_8)
            ex.sendResponseHeaders(503, msg.size.toLong())
            ex.responseBody.use { it.write(msg) }
        }
        failingPrimary.start()

        val healthyBackup = MockEncryptedBackend(keyId = "k-backup")
        healthyBackup.server.createContext("/api/public/crypto") { ex ->
            val cfg = PublicApiCryptoConfig(
                enabled = true,
                mode = ApiCryptoMode.Both,
                keyId = healthyBackup.keyId,
                publicKey = Base64Url.encode(healthyBackup.keyPair.publicKey),
                serverTime = System.currentTimeMillis(),
            )
            healthyBackup.respondPlain(ex, 200, json.encodeToString(cfg))
        }
        healthyBackup.server.createContext("/api/proxy/client/profile") { ex ->
            healthyBackup.respondEncrypted(
                ex,
                200,
                json.encodeToString(ClientProfileResponse(groupName = "Recovered Via Fallback")),
            )
        }
        healthyBackup.start()

        try {
            val client = ControlPlaneClient(
                primaryBaseUrl = "http://127.0.0.1:${failingPrimary.address.port}",
                fallbackEndpoints = listOf(healthyBackup.baseUrl),
            )
            val profile = client.fetchProfile("tok-xyz")
            assertEquals("Recovered Via Fallback", profile.groupName)
        } finally {
            failingPrimary.stop(0)
            healthyBackup.stop()
        }
    }
}
