package com.minkproxy.custom.client

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.InetSocketAddress

class ApkUpdaterAndRuleSetCacheTest {
    @Test
    fun apkUpdaterChecksDownloadsAndVerifiesSha256FailClosed(@TempDir tempDir: File) = runTest {
        val apkBytes = "PK\u0003\u0004MOCK_MINKPROXY_ANDROID_APK_PAYLOAD_v1.15.0".toByteArray(Charsets.UTF_8)
        val validSha = ApkUpdaterClient.sha256Hex(apkBytes)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val baseUrl = "http://127.0.0.1:${server.address.port}"

        server.createContext("/api/updates/v1/proxy-android/check") { ex ->
            val query = ex.requestURI.rawQuery.orEmpty()
            assertTrue(query.contains("clientKind=android"))
            assertTrue(query.contains("os=android"))
            assertTrue(query.contains("arch=arm64-v8a"))
            assertTrue(query.contains("currentVersion=1.14.11"))
            assertEquals("upd-secret-token", ex.requestHeaders.getFirst(HEADER_UPDATE_TOKEN))
            assertEquals("dev-android-1", ex.requestHeaders.getFirst(HEADER_DEVICE_ID))

            val body = """
                {
                  "hasUpdate": true,
                  "forceUpdate": false,
                  "minSupportedVersion": "1.14.0",
                  "channel": "stable",
                  "release": {
                    "id": "rel-android-1",
                    "version": "1.15.0",
                    "versionCode": 11500,
                    "releaseName": "v1.15.0",
                    "releaseNotes": "Android 16 support and X25519 hardening",
                    "publishedAt": "2026-12-25T12:00:00Z"
                  },
                  "artifact": {
                    "id": "art-apk-1",
                    "kind": "apk",
                    "fileName": "minkproxy-1.15.0-arm64-v8a.apk",
                    "size": ${apkBytes.size},
                    "downloadUrl": "$baseUrl/api/updates/v1/proxy-android/download/art-apk-1",
                    "sha256": "$validSha"
                  }
                }
            """.trimIndent().toByteArray(Charsets.UTF_8)
            ex.responseHeaders.set("Content-Type", "application/json")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }

        server.createContext("/api/updates/v1/proxy-android/download/art-apk-1") { ex ->
            assertEquals("upd-secret-token", ex.requestHeaders.getFirst(HEADER_UPDATE_TOKEN))
            ex.responseHeaders.set("Content-Type", "application/vnd.android.package-archive")
            ex.sendResponseHeaders(200, apkBytes.size.toLong())
            ex.responseBody.use { it.write(apkBytes) }
        }

        server.start()
        try {
            val updater = ApkUpdaterClient(
                baseUrl = baseUrl,
                appKey = DEFAULT_ANDROID_UPDATE_APP_KEY,
                updateToken = "upd-secret-token",
            )
            val check = updater.checkForUpdate(
                UpdateCheckRequest(
                    currentVersion = "1.14.11",
                    versionCode = 11411,
                    arch = "arm64-v8a",
                    deviceId = "dev-android-1",
                    osVersion = "15",
                ),
            )
            assertTrue(check.hasUpdate)
            assertEquals("1.15.0", check.release?.version)
            val artifact = check.artifact!!

            // Valid SHA-256 download succeeds and commits atomically.
            val destApk = File(tempDir, "updates/${artifact.fileName}")
            val saved = updater.downloadAndVerifyApk(artifact, destApk)
            assertTrue(saved.isFile)
            assertArrayEquals(apkBytes, saved.readBytes())
            assertEquals(validSha, ApkUpdaterClient.sha256Hex(saved))

            // Mismatched SHA-256 fails closed without creating corrupted destination file.
            val badDest = File(tempDir, "updates/tampered.apk")
            val badArtifact = artifact.copy(sha256 = "0".repeat(64))
            var mismatchThrown = false
            try {
                updater.downloadAndVerifyApk(badArtifact, badDest)
            } catch (_: ControlPlaneException.ChecksumMismatch) {
                mismatchThrown = true
            }
            assertTrue(mismatchThrown, "Expected ChecksumMismatch for tampered SHA-256")
            assertFalse(badDest.exists(), "Tampered APK must never be committed to destination")

            // Missing SHA-256 fails closed when requireSha256=true.
            val missingShaArtifact = artifact.copy(sha256 = null)
            var invalidConfigThrown = false
            try {
                updater.downloadAndVerifyApk(missingShaArtifact, badDest, requireSha256 = true)
            } catch (_: ControlPlaneException.InvalidConfiguration) {
                invalidConfigThrown = true
            }
            assertTrue(invalidConfigThrown, "Expected InvalidConfiguration when sha256 missing")
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun ruleSetCacheDownloadsVerifiesSha256AndHandlesEtag304(@TempDir tempDir: File) = runTest {
        val payload = "SRS_BINARY_RULE_SET_CN_V1".toByteArray(Charsets.UTF_8)
        val expectedSha = ApkUpdaterClient.sha256Hex(payload)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val baseUrl = "http://127.0.0.1:${server.address.port}"

        server.createContext("/api/proxy/rulesets/geosite-cn.srs") { ex ->
            val inm = ex.requestHeaders.getFirst("If-None-Match")
            if (inm == "\"srs-v1\"") {
                ex.responseHeaders.set("ETag", "\"srs-v1\"")
                ex.sendResponseHeaders(304, -1)
                ex.close()
            } else {
                ex.responseHeaders.set("ETag", "\"srs-v1\"")
                ex.responseHeaders.set("Content-Type", "application/octet-stream")
                ex.sendResponseHeaders(200, payload.size.toLong())
                ex.responseBody.use { it.write(payload) }
            }
        }
        server.start()
        try {
            val cache = RuleSetCacheManager(File(tempDir, "rulesets"))
            val url = RuleSetCacheManager.buildControlPlaneMirrorUrl(baseUrl, "srs:geosite-cn")
            assertEquals("$baseUrl/api/proxy/rulesets/geosite-cn.srs", url)

            // Mismatched SHA-256 must fail closed.
            var mismatch = false
            try {
                cache.syncRuleSet(RuleSetSpec(tag = "geosite-cn", url = url, expectedSha256 = "f".repeat(64)))
            } catch (_: ControlPlaneException.ChecksumMismatch) {
                mismatch = true
            }
            assertTrue(mismatch)
            assertNull(cache.getVerifiedFile("geosite-cn"))

            // First valid sync downloads and records ETag + SHA-256.
            val first = cache.syncRuleSet(RuleSetSpec(tag = "geosite-cn", url = url, expectedSha256 = expectedSha))
            assertTrue(first is RuleSetSyncOutcome.Downloaded)
            val downloaded = first as RuleSetSyncOutcome.Downloaded
            assertEquals(expectedSha, downloaded.entry.sha256)
            assertEquals("\"srs-v1\"", downloaded.entry.etag)
            assertArrayEquals(payload, downloaded.file.readBytes())
            assertEquals(downloaded.file, cache.cachedFileMap()["geosite-cn"])

            // Second sync gets 304 Not Modified and reuses local verified cache.
            val second = cache.syncRuleSet(RuleSetSpec(tag = "geosite-cn", url = url, expectedSha256 = expectedSha))
            assertTrue(second is RuleSetSyncOutcome.UpToDate)

            // On-disk tampering invalidates verification.
            downloaded.file.writeBytes("corrupted".toByteArray(Charsets.UTF_8))
            assertNull(cache.getVerifiedFile("geosite-cn"))
            assertTrue(cache.cachedFileMap().isEmpty())
        } finally {
            server.stop(0)
        }
    }
}
