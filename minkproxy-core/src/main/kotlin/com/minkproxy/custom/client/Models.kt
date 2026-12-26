package com.minkproxy.custom.client

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * 4-mode routing selector supported by `GET /api/proxy/client/config?mode=...`.
 */
@Serializable
enum class RoutingMode(val wireValue: String) {
    @SerialName("rule")
    Rule("rule"),

    @SerialName("global")
    Global("global"),

    @SerialName("direct")
    Direct("direct"),

    @SerialName("custom")
    Custom("custom"),
    ;

    companion object {
        fun fromWireValue(raw: String?): RoutingMode = when (raw?.trim()?.lowercase()) {
            "global" -> Global
            "direct" -> Direct
            "custom" -> Custom
            else -> Rule
        }
    }
}

@Serializable
data class ClientBindRequest(
    val bindCode: String,
    val hwid: String,
    val deviceName: String,
    val platform: String = "android",
    val osVersion: String,
    val appVersion: String,
)

@Serializable
data class ClientBindResponse(
    val accessToken: String,
    val refreshToken: String,
    val deviceId: String,
    val groupId: String = "",
    val expiresAt: String,
)

@Serializable
data class ClientRefreshRequest(
    val refreshToken: String,
)

@Serializable
data class ClientRefreshResponse(
    val accessToken: String,
    val refreshToken: String = "",
    val deviceId: String = "",
    val groupId: String = "",
    val expiresAt: String,
)

@Serializable
data class ClientNodeSummary(
    val nodeId: String = "",
    val nodeCode: String = "",
    val nodeName: String = "",
    val region: String = "",
    val inboundId: String = "",
    val tag: String = "",
    val remark: String = "",
    val protocol: String = "",
    val singboxCompat: String = "compatible",
    val status: String = "healthy",
)

@Serializable
data class ClientFilteredNotice(
    val nodeName: String = "",
    val inboundTag: String = "",
    val protocol: String = "",
    val reason: String = "",
)

@Serializable
data class RoutingProfileSummary(
    val id: String = "",
    val code: String = "",
    val name: String = "",
    val mode: RoutingMode = RoutingMode.Rule,
    val isDefault: Boolean = false,
    val ruleSetKeys: List<String> = emptyList(),
    val remark: String = "",
)

@Serializable
data class ClientAlertDto(
    val id: String = "",
    val groupId: String? = null,
    val clientId: String? = null,
    val alertKind: String = "",
    val thresholdKey: String = "",
    val cycleKey: String = "",
    val severity: String = "warning",
    val title: String = "",
    val body: String = "",
    val createdAt: String = "",
)

@Serializable
data class ClientProfileResponse(
    val groupId: String = "",
    val groupName: String = "",
    val quotaMode: String = "per_inbound",
    val usedBytes: Long = 0L,
    val upBytes: Long = 0L,
    val downBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val expiryTime: Long = 0L,
    val activeDeviceCount: Int = 0,
    val hwidLimit: Int = 0,
    val speedLimitBps: Long = 0L,
    val nodesSummary: List<ClientNodeSummary> = emptyList(),
    val filteredNotices: List<ClientFilteredNotice> = emptyList(),
    val routingProfiles: List<RoutingProfileSummary> = emptyList(),
    val fallbackApiEndpoints: List<String> = emptyList(),
    val pendingAlerts: List<ClientAlertDto> = emptyList(),
    val notice: String = "",
)

@Serializable
data class DeviceLiveStateDto(
    val activeNodeId: String = "",
    val activeInboundId: String = "",
    val proxyMode: String = "",
    val routingMode: String = "",
    val latencyMs: Int = 0,
    val updatedAt: String = "",
)

@Serializable
data class ClientDeviceDto(
    val id: String = "",
    val groupId: String? = null,
    val clientId: String? = null,
    val hwidPreview: String = "",
    val deviceName: String = "",
    val platform: String = "",
    val osVersion: String = "",
    val appVersion: String = "",
    val clientKind: String = "custom",
    val tokenVersion: Int = 1,
    val lastIp: String = "",
    val lastSeenAt: String = "",
    val lastAckedAlertAt: String? = null,
    val revokedAt: String? = null,
    val isRevoked: Boolean = false,
    val liveState: DeviceLiveStateDto? = null,
    val createdAt: String = "",
    val updatedAt: String = "",
)

@Serializable
data class ClientHeartbeatRequest(
    val activeNodeId: String? = null,
    val activeInboundId: String? = null,
    val proxyMode: String = "vpn",
    val routingMode: String = "rule",
    val latencyMs: Int? = null,
)

@Serializable
data class ClientHeartbeatResponse(
    val usedBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val expiryTime: Long = 0L,
    val pendingAlerts: List<ClientAlertDto> = emptyList(),
)

@Serializable
data class ClientReportUnreachableRequest(
    val nodeId: String,
    val inboundId: String? = null,
    val errorKind: String,
    val latencyMs: Int? = null,
)

@Serializable
data class ClientReportUnreachableResponse(
    val ok: Boolean = true,
    val nodeId: String = "",
    val reportedCount: Int = 0,
)

sealed class ConfigFetchResult {
    data class NotModified(
        val etag: String?,
        val mode: RoutingMode,
    ) : ConfigFetchResult()

    data class Updated(
        val etag: String?,
        val mode: RoutingMode,
        val platform: String,
        val configJson: String,
    ) : ConfigFetchResult()
}

@Serializable
data class UpdateReleaseDto(
    val id: String = "",
    val version: String = "",
    val versionCode: Int? = null,
    val releaseName: String? = null,
    val releaseNotes: String = "",
    val publishedAt: String = "",
)

@Serializable
data class UpdateArtifactDto(
    val id: String = "",
    val kind: String = "",
    val fileName: String = "",
    val size: Long = 0L,
    val downloadUrl: String? = null,
    val storeUrl: String? = null,
    val manifestUrl: String? = null,
    val installUrl: String? = null,
    val sha256: String? = null,
    val sha512: String? = null,
    val signature: String? = null,
    val signatureAlg: String? = null,
)

@Serializable
data class UpdateCheckResult(
    val hasUpdate: Boolean = false,
    val forceUpdate: Boolean = false,
    val minSupportedVersion: String? = null,
    val channel: String = "stable",
    val release: UpdateReleaseDto? = null,
    val artifact: UpdateArtifactDto? = null,
)

@Serializable
data class ApiErrorBody(
    val message: String? = null,
    val code: String? = null,
    val requestId: String? = null,
)

sealed class ControlPlaneException(message: String, cause: Throwable? = null) : RuntimeException(message, cause) {
    class NetworkError(message: String, cause: Throwable? = null) : ControlPlaneException(message, cause)

    class ApiError(
        val statusCode: Int,
        val errorCode: String?,
        override val message: String,
    ) : ControlPlaneException("HTTP $statusCode${errorCode?.let { " ($it)" } ?: ""}: $message")

    class CryptoError(message: String, cause: Throwable? = null) : ControlPlaneException(message, cause)

    class ChecksumMismatch(
        val expected: String,
        val actual: String,
    ) : ControlPlaneException("SHA-256 mismatch: expected=$expected actual=$actual")

    class InvalidConfiguration(message: String) : ControlPlaneException(message)
}
