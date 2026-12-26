package com.minkproxy.custom.client

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.URLEncoder
import java.security.MessageDigest
import kotlin.coroutines.CoroutineContext

const val DEFAULT_ANDROID_UPDATE_APP_KEY = "proxy-android"
const val HEADER_UPDATE_TOKEN = "X-Update-Token"
const val HEADER_DEVICE_ID = "X-Device-Id"

data class UpdateCheckRequest(
    val currentVersion: String,
    val versionCode: Int? = null,
    val channel: String = "stable",
    val arch: String = "arm64-v8a",
    val osVersion: String? = null,
    val deviceId: String? = null,
    val lang: String? = null,
)

/**
 * In-app APK updater client targeting `minkAdmin` `/api/updates/v1/proxy-android/check`.
 *
 * Verifies downloaded APKs against SHA-256 (failing closed on mismatch or missing digest)
 * before atomically committing the file for Android `FileProvider` + `ACTION_INSTALL_PACKAGE`.
 */
class ApkUpdaterClient(
    baseUrl: String,
    private val appKey: String = DEFAULT_ANDROID_UPDATE_APP_KEY,
    updateToken: String? = null,
    private val transport: HttpTransport = JvmHttpTransport(connectTimeoutMs = 15_000, readTimeoutMs = 60_000),
    private val ioContext: CoroutineContext = Dispatchers.IO,
) {
    private val normalizedBaseUrl = ControlPlaneClient.normalizeBaseUrl(baseUrl)
    private val sanitizedUpdateToken = updateToken?.trim()?.takeIf { it.isNotEmpty() }
    private val json = Json { ignoreUnknownKeys = true }

    suspend fun checkForUpdate(request: UpdateCheckRequest): UpdateCheckResult = withContext(ioContext) {
        val queryParts = mutableListOf(
            "clientKind=android",
            "os=android",
            "arch=${encodeQuery(request.arch)}",
            "channel=${encodeQuery(request.channel)}",
            "currentVersion=${encodeQuery(request.currentVersion)}",
        )
        request.versionCode?.let { queryParts.add("versionCode=$it") }
        request.osVersion?.trim()?.takeIf { it.isNotEmpty() }?.let { queryParts.add("osVersion=${encodeQuery(it)}") }
        request.deviceId?.trim()?.takeIf { it.isNotEmpty() }?.let { queryParts.add("deviceId=${encodeQuery(it)}") }
        request.lang?.trim()?.takeIf { it.isNotEmpty() }?.let { queryParts.add("lang=${encodeQuery(it)}") }

        val path = "/api/updates/v1/${encodeQuery(appKey)}/check?${queryParts.joinToString("&")}"
        val headers = linkedMapOf<String, String>()
        sanitizedUpdateToken?.let { headers[HEADER_UPDATE_TOKEN] = it }
        request.deviceId?.trim()?.takeIf { it.isNotEmpty() }?.let { headers[HEADER_DEVICE_ID] = it }

        val response = transport.execute(
            HttpRequestSpec(
                method = "GET",
                url = ControlPlaneClient.joinUrl(normalizedBaseUrl, path),
                headers = headers,
            ),
        )
        if (response.statusCode !in 200..299) {
            throw ControlPlaneException.ApiError(
                statusCode = response.statusCode,
                errorCode = null,
                message = response.bodyText().ifBlank { "Update check failed" },
            )
        }
        try {
            json.decodeFromString<UpdateCheckResult>(response.bodyText())
        } catch (cause: Exception) {
            throw ControlPlaneException.ApiError(
                statusCode = response.statusCode,
                errorCode = null,
                message = "Failed to decode update check response: ${cause.message}",
            )
        }
    }

    /**
     * Downloads `artifact.downloadUrl`, verifies SHA-256 (failing closed when [requireSha256] is true
     * or whenever `artifact.sha256` is present), and atomically writes to [destinationFile].
     */
    suspend fun downloadAndVerifyApk(
        artifact: UpdateArtifactDto,
        destinationFile: File,
        requireSha256: Boolean = true,
        onProgress: ((downloadedBytes: Long, totalBytes: Long) -> Unit)? = null,
    ): File = withContext(ioContext) {
        val rawUrl = artifact.downloadUrl?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw ControlPlaneException.InvalidConfiguration("Update artifact missing downloadUrl")
        val resolvedUrl = if (rawUrl.startsWith("http://") || rawUrl.startsWith("https://")) {
            rawUrl
        } else {
            ControlPlaneClient.joinUrl(normalizedBaseUrl, rawUrl)
        }

        val expectedSha256 = artifact.sha256?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        if (requireSha256 && expectedSha256 == null) {
            throw ControlPlaneException.InvalidConfiguration("Update artifact missing required sha256 digest")
        }

        val headers = linkedMapOf<String, String>()
        sanitizedUpdateToken?.let { headers[HEADER_UPDATE_TOKEN] = it }

        val response = transport.execute(
            HttpRequestSpec(
                method = "GET",
                url = resolvedUrl,
                headers = headers,
            ),
        )
        if (response.statusCode !in 200..299) {
            throw ControlPlaneException.ApiError(
                statusCode = response.statusCode,
                errorCode = null,
                message = response.bodyText().ifBlank { "APK download failed" },
            )
        }

        val payload = response.bodyBytes
        val total = if (artifact.size > 0L) artifact.size else payload.size.toLong()
        onProgress?.invoke(payload.size.toLong(), total)

        if (expectedSha256 != null) {
            verifySha256(payload, expectedSha256)
        }

        destinationFile.parentFile?.mkdirs()
        val tempFile = File(destinationFile.parentFile, "${destinationFile.name}.download.tmp")
        try {
            FileOutputStream(tempFile).use { fos ->
                fos.write(payload)
                fos.fd.sync()
            }
            if (destinationFile.exists()) {
                destinationFile.delete()
            }
            if (!tempFile.renameTo(destinationFile)) {
                tempFile.copyTo(destinationFile, overwrite = true)
                tempFile.delete()
            }
        } catch (error: Exception) {
            tempFile.delete()
            throw error
        }
        destinationFile
    }

    companion object {
        fun sha256Hex(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            return digest.joinToString(separator = "") { "%02x".format(it.toInt() and 0xFF) }
        }

        fun sha256Hex(file: File): String {
            val md = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { input ->
                val chunk = ByteArray(8192)
                while (true) {
                    val read = input.read(chunk)
                    if (read <= 0) break
                    md.update(chunk, 0, read)
                }
            }
            return md.digest().joinToString(separator = "") { "%02x".format(it.toInt() and 0xFF) }
        }

        fun verifySha256(bytes: ByteArray, expectedHex: String) {
            val normalizedExpected = expectedHex.trim().lowercase()
            val actual = sha256Hex(bytes)
            if (actual != normalizedExpected) {
                throw ControlPlaneException.ChecksumMismatch(expected = normalizedExpected, actual = actual)
            }
        }

        private fun encodeQuery(value: String): String = URLEncoder.encode(value.trim(), "UTF-8")
    }
}
