package com.minkproxy.custom.client

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileOutputStream
import kotlin.coroutines.CoroutineContext

@Serializable
data class RuleSetSpec(
    val tag: String,
    val url: String,
    val expectedSha256: String? = null,
)

@Serializable
data class RuleSetCacheEntry(
    val tag: String,
    val url: String,
    val fileName: String,
    val sha256: String,
    val etag: String? = null,
    val sizeBytes: Long,
    val updatedAtEpochMs: Long,
)

sealed class RuleSetSyncOutcome {
    data class UpToDate(
        val file: File,
        val entry: RuleSetCacheEntry,
    ) : RuleSetSyncOutcome()

    data class Downloaded(
        val file: File,
        val entry: RuleSetCacheEntry,
    ) : RuleSetSyncOutcome()
}

@Serializable
private data class RuleSetIndex(
    val entries: Map<String, RuleSetCacheEntry> = emptyMap(),
)

/**
 * Local `.srs` binary rule-set cache manager with `If-None-Match` ETag revalidation
 * and fail-closed SHA-256 integrity verification.
 */
class RuleSetCacheManager(
    val cacheDir: File,
    private val transport: HttpTransport = JvmHttpTransport(connectTimeoutMs = 15_000, readTimeoutMs = 30_000),
    private val clockMillis: () -> Long = { System.currentTimeMillis() },
    private val ioContext: CoroutineContext = Dispatchers.IO,
) {
    private val json = Json {
        ignoreUnknownKeys = true
        prettyPrint = true
        encodeDefaults = true
    }

    private val indexFile: File
        get() = File(cacheDir, "index.json")

    suspend fun syncRuleSet(spec: RuleSetSpec): RuleSetSyncOutcome = withContext(ioContext) {
        cacheDir.mkdirs()
        val index = loadIndex()
        val safeFileName = "${sanitizeKey(spec.tag)}.srs"
        val targetFile = File(cacheDir, safeFileName)

        val existingValid = index.entries[spec.tag]?.let { entry ->
            val candidate = File(cacheDir, entry.fileName)
            if (!candidate.isFile) {
                null
            } else {
                val actualSha = ApkUpdaterClient.sha256Hex(candidate)
                val matchesStored = actualSha.equals(entry.sha256, ignoreCase = true)
                val matchesExpected = spec.expectedSha256?.trim()?.takeIf { it.isNotEmpty() }
                    ?.let { actualSha.equals(it, ignoreCase = true) } ?: true
                if (matchesStored && matchesExpected) candidate to entry else null
            }
        }

        val requestHeaders = linkedMapOf<String, String>()
        existingValid?.second?.etag?.trim()?.takeIf { it.isNotEmpty() }?.let { etag ->
            requestHeaders["If-None-Match"] = etag
        }

        val response = transport.execute(
            HttpRequestSpec(
                method = "GET",
                url = spec.url,
                headers = requestHeaders,
            ),
        )

        if (response.statusCode == HTTP_NOT_MODIFIED && existingValid != null) {
            return@withContext RuleSetSyncOutcome.UpToDate(
                file = existingValid.first,
                entry = existingValid.second,
            )
        }

        if (response.statusCode !in 200..299) {
            throw ControlPlaneException.ApiError(
                statusCode = response.statusCode,
                errorCode = null,
                message = response.bodyText().ifBlank { "Rule-set download failed for ${spec.tag}" },
            )
        }

        val payload = response.bodyBytes
        val actualSha = ApkUpdaterClient.sha256Hex(payload)
        val expectedSha = spec.expectedSha256?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        if (expectedSha != null && actualSha != expectedSha) {
            throw ControlPlaneException.ChecksumMismatch(expected = expectedSha, actual = actualSha)
        }

        val tempFile = File(cacheDir, "$safeFileName.tmp")
        try {
            FileOutputStream(tempFile).use { fos ->
                fos.write(payload)
                fos.fd.sync()
            }
            if (targetFile.exists()) {
                targetFile.delete()
            }
            if (!tempFile.renameTo(targetFile)) {
                tempFile.copyTo(targetFile, overwrite = true)
                tempFile.delete()
            }
        } catch (error: Exception) {
            tempFile.delete()
            throw error
        }

        val newEntry = RuleSetCacheEntry(
            tag = spec.tag,
            url = spec.url,
            fileName = safeFileName,
            sha256 = actualSha,
            etag = response.header("ETag"),
            sizeBytes = payload.size.toLong(),
            updatedAtEpochMs = clockMillis(),
        )
        val updatedEntries = index.entries.toMutableMap()
        updatedEntries[spec.tag] = newEntry
        saveIndex(RuleSetIndex(updatedEntries))

        RuleSetSyncOutcome.Downloaded(file = targetFile, entry = newEntry)
    }

    suspend fun syncAll(specs: List<RuleSetSpec>): Map<String, Result<RuleSetSyncOutcome>> =
        specs.associate { spec ->
            spec.tag to runCatching { syncRuleSet(spec) }
        }

    fun getVerifiedFile(tag: String): File? {
        val entry = loadIndex().entries[tag] ?: return null
        val file = File(cacheDir, entry.fileName)
        if (!file.isFile) return null
        return if (ApkUpdaterClient.sha256Hex(file).equals(entry.sha256, ignoreCase = true)) {
            file
        } else {
            null
        }
    }

    fun cachedFileMap(): Map<String, File> {
        val index = loadIndex()
        val result = linkedMapOf<String, File>()
        for ((tag, entry) in index.entries) {
            val file = File(cacheDir, entry.fileName)
            if (file.isFile && ApkUpdaterClient.sha256Hex(file).equals(entry.sha256, ignoreCase = true)) {
                result[tag] = file
            }
        }
        return result
    }

    fun listEntries(): List<RuleSetCacheEntry> = loadIndex().entries.values.toList()

    private fun loadIndex(): RuleSetIndex {
        if (!indexFile.isFile) return RuleSetIndex()
        val text = runCatching { indexFile.readText(Charsets.UTF_8) }.getOrNull().orEmpty()
        if (text.isBlank()) return RuleSetIndex()
        return runCatching { json.decodeFromString<RuleSetIndex>(text) }.getOrElse { RuleSetIndex() }
    }

    private fun saveIndex(index: RuleSetIndex) {
        cacheDir.mkdirs()
        val encoded = json.encodeToString(index).toByteArray(Charsets.UTF_8)
        val temp = File(cacheDir, "index.json.tmp")
        FileOutputStream(temp).use { fos ->
            fos.write(encoded)
            fos.fd.sync()
        }
        if (indexFile.exists()) {
            indexFile.delete()
        }
        if (!temp.renameTo(indexFile)) {
            temp.copyTo(indexFile, overwrite = true)
            temp.delete()
        }
    }

    companion object {
        private const val HTTP_NOT_MODIFIED = 304

        fun buildControlPlaneMirrorUrl(baseUrl: String, ruleSetKey: String): String {
            val cleanKey = ruleSetKey.trim().removePrefix("srs:").removeSuffix(".srs")
            return ControlPlaneClient.joinUrl(baseUrl, "/api/proxy/rulesets/$cleanKey.srs")
        }

        private fun sanitizeKey(raw: String): String =
            raw.map { ch ->
                if (ch.isLetterOrDigit() || ch == '-' || ch == '_') ch else '_'
            }.joinToString(separator = "")
    }
}
