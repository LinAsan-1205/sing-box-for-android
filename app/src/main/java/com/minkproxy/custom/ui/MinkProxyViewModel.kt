package com.minkproxy.custom.ui

import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.minkproxy.custom.client.AndroidApkInstaller
import com.minkproxy.custom.client.AndroidKeystoreCredentialStore
import com.minkproxy.custom.client.ApkUpdaterClient
import com.minkproxy.custom.client.ClientBindRequest
import com.minkproxy.custom.client.ClientDeviceDto
import com.minkproxy.custom.client.ClientHeartbeatRequest
import com.minkproxy.custom.client.ClientProfileResponse
import com.minkproxy.custom.client.ClientRefreshRequest
import com.minkproxy.custom.client.ClientReportUnreachableRequest
import com.minkproxy.custom.client.ConfigFetchResult
import com.minkproxy.custom.client.ControlPlaneClient
import com.minkproxy.custom.client.ControlPlaneException
import com.minkproxy.custom.client.ManagedProfileBridge
import com.minkproxy.custom.client.MinkProxyAlertNotifier
import com.minkproxy.custom.client.RoutingMode
import com.minkproxy.custom.client.SecureCredentialStore
import com.minkproxy.custom.client.StoredCredentials
import com.minkproxy.custom.client.UpdateCheckRequest
import com.minkproxy.custom.client.UpdateCheckResult
import io.nekohasekai.sfa.BuildConfig
import io.nekohasekai.sfa.utils.CommandTarget
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class MinkProxyUiState(
    val serverUrl: String = BuildConfig.MINKPROXY_DEFAULT_SERVER_URL,
    val bindCode: String = "",
    val isBound: Boolean = false,
    val isStandaloneMode: Boolean = false,
    val isBusy: Boolean = false,
    val isTestingLatency: Boolean = false,
    val isCheckingUpdate: Boolean = false,
    val isDownloadingUpdate: Boolean = false,
    val deviceId: String = "",
    val routingMode: RoutingMode = RoutingMode.Rule,
    val profile: ClientProfileResponse? = null,
    val devices: List<ClientDeviceDto> = emptyList(),
    val syncedRuleSetCount: Int = 0,
    val updateResult: UpdateCheckResult? = null,
    val statusMessage: String? = null,
    val errorMessage: String? = null,
)

class MinkProxyViewModel(
    private val appContext: Context,
    private val credentialStore: SecureCredentialStore = AndroidKeystoreCredentialStore(appContext),
    private val profileBridge: ManagedProfileBridge = ManagedProfileBridge(appContext),
) : ViewModel() {
    private val _uiState = MutableStateFlow(MinkProxyUiState())
    val uiState: StateFlow<MinkProxyUiState> = _uiState.asStateFlow()

    init {
        restoreSavedSession()
    }

    private fun restoreSavedSession() {
        val saved = credentialStore.loadCredentials()
        if (saved != null) {
            _uiState.update {
                it.copy(
                    serverUrl = saved.serverUrl.ifBlank { BuildConfig.MINKPROXY_DEFAULT_SERVER_URL },
                    isBound = !saved.standaloneMode && saved.accessToken.isNotBlank(),
                    isStandaloneMode = saved.standaloneMode,
                    deviceId = saved.deviceId,
                    routingMode = saved.routingMode,
                    syncedRuleSetCount = profileBridge.ruleSetCache.cachedFileMap().size,
                )
            }
            if (!saved.standaloneMode && saved.accessToken.isNotBlank()) {
                syncAccountAndConfig()
                checkForUpdates()
            }
        }
    }

    fun updateServerUrl(url: String) {
        _uiState.update { it.copy(serverUrl = url, errorMessage = null) }
    }

    fun updateBindCode(code: String) {
        _uiState.update { it.copy(bindCode = code, errorMessage = null) }
    }

    fun dismissBannerMessages() {
        _uiState.update { it.copy(statusMessage = null, errorMessage = null) }
    }

    fun enterStandaloneMode() {
        val currentServer = _uiState.value.serverUrl.trim().ifEmpty { BuildConfig.MINKPROXY_DEFAULT_SERVER_URL }
        credentialStore.saveCredentials(
            StoredCredentials(
                serverUrl = currentServer,
                accessToken = "",
                refreshToken = "",
                deviceId = "",
                standaloneMode = true,
            ),
        )
        _uiState.update {
            it.copy(
                isBound = false,
                isStandaloneMode = true,
                profile = null,
                devices = emptyList(),
                statusMessage = "Standalone / Third-Party mode active",
                errorMessage = null,
            )
        }
    }

    fun bindDevice(onBoundSuccess: (() -> Unit)? = null) {
        val server = _uiState.value.serverUrl.trim()
        val code = _uiState.value.bindCode.trim()
        if (server.isEmpty() || code.isEmpty()) {
            _uiState.update { it.copy(errorMessage = "Server URL and Bind Code are required") }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null, statusMessage = null) }
            try {
                val fallbacks = parseConfiguredFallbacks()
                val client = ControlPlaneClient(primaryBaseUrl = server, fallbackEndpoints = fallbacks)
                val hwid = credentialStore.getOrCreateHwid()
                val deviceLabel = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifEmpty { "Android Device" }
                val bound = client.bind(
                    ClientBindRequest(
                        bindCode = code,
                        hwid = hwid,
                        deviceName = deviceLabel,
                        platform = "android",
                        osVersion = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
                        appVersion = BuildConfig.VERSION_NAME,
                    ),
                )
                val saved = StoredCredentials(
                    serverUrl = server,
                    fallbackApiEndpoints = fallbacks,
                    accessToken = bound.accessToken,
                    refreshToken = bound.refreshToken,
                    deviceId = bound.deviceId,
                    groupId = bound.groupId,
                    expiresAt = bound.expiresAt,
                    routingMode = _uiState.value.routingMode,
                    standaloneMode = false,
                )
                credentialStore.saveCredentials(saved)
                MinkProxyAlertNotifier.ensureChannel(appContext)
                MinkProxyAlertNotifier.schedulePeriodicSync(appContext)

                _uiState.update {
                    it.copy(
                        isBound = true,
                        isStandaloneMode = false,
                        deviceId = bound.deviceId,
                        bindCode = "",
                        statusMessage = "Device bound successfully",
                    )
                }
                syncAccountAndConfig()
                checkForUpdates()
                onBoundSuccess?.invoke()
            } catch (error: Exception) {
                _uiState.update { it.copy(isBusy = false, errorMessage = error.message ?: "Bind failed") }
            }
        }
    }

    fun syncAccountAndConfig(forceConfigRefresh: Boolean = false) {
        val creds = credentialStore.loadCredentials() ?: return
        if (creds.standaloneMode || creds.accessToken.isBlank()) return

        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            try {
                val activeCreds = executeWithAutoRefresh(creds) { client, token ->
                    val profile = client.fetchProfile(token)
                    val mergedFallbacks = profile.fallbackApiEndpoints.ifEmpty { creds.fallbackApiEndpoints }
                    val etagToSend = if (forceConfigRefresh) null else creds.configEtag
                    val configResult = client.fetchConfig(
                        accessToken = token,
                        mode = creds.routingMode,
                        platform = "android",
                        ifNoneMatch = etagToSend,
                    )
                    val syncedRuleSets = profileBridge.syncRuleSetsForProfile(creds.serverUrl, profile)

                    var nextEtag = creds.configEtag
                    if (configResult is ConfigFetchResult.Updated) {
                        nextEtag = configResult.etag
                        profileBridge.applyManagedConfig(
                            groupName = profile.groupName,
                            routingMode = configResult.mode,
                            configJson = configResult.configJson,
                        )
                    }

                    if (profile.pendingAlerts.isNotEmpty()) {
                        MinkProxyAlertNotifier.showAlerts(appContext, profile.pendingAlerts)
                        runCatching { client.ackNotifications(token) }
                        profile.pendingAlerts.maxOfOrNull { it.createdAt }?.let { newest ->
                            credentialStore.setLastAckedAlertAt(newest)
                        }
                    }

                    val updatedCreds = creds.copy(
                        accessToken = token,
                        fallbackApiEndpoints = mergedFallbacks,
                        configEtag = nextEtag,
                    )
                    credentialStore.saveCredentials(updatedCreds)

                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            profile = profile,
                            syncedRuleSetCount = maxOf(syncedRuleSets, profileBridge.ruleSetCache.cachedFileMap().size),
                            statusMessage = when (configResult) {
                                is ConfigFetchResult.NotModified -> "Profile synced (config up to date)"
                                is ConfigFetchResult.Updated -> "Profile & sing-box config updated"
                            },
                        )
                    }
                    updatedCreds
                }
                if (activeCreds == null) {
                    _uiState.update { it.copy(isBusy = false) }
                }
            } catch (error: Exception) {
                _uiState.update { it.copy(isBusy = false, errorMessage = error.message ?: "Sync failed") }
            }
        }
    }

    fun selectRoutingMode(mode: RoutingMode) {
        val creds = credentialStore.loadCredentials()
        _uiState.update { it.copy(routingMode = mode) }
        if (creds != null && !creds.standaloneMode && creds.accessToken.isNotBlank()) {
            credentialStore.saveCredentials(creds.copy(routingMode = mode, configEtag = null))
            syncAccountAndConfig(forceConfigRefresh = true)
        }
    }

    fun triggerLatencyTest(groupTag: String = "proxy") {
        viewModelScope.launch {
            _uiState.update { it.copy(isTestingLatency = true, errorMessage = null) }
            try {
                withContext(Dispatchers.IO) {
                    CommandTarget.standaloneClient().urlTest(groupTag)
                }
                _uiState.update {
                    it.copy(
                        isTestingLatency = false,
                        statusMessage = "Latency probe triggered for outbound group '$groupTag'",
                    )
                }
            } catch (error: Exception) {
                _uiState.update {
                    it.copy(
                        isTestingLatency = false,
                        errorMessage = error.message ?: "Start VPN before running latency test",
                    )
                }
            }
        }
    }

    fun loadDevices() {
        val creds = credentialStore.loadCredentials() ?: return
        if (creds.standaloneMode || creds.accessToken.isBlank()) return

        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            try {
                executeWithAutoRefresh(creds) { client, token ->
                    val devices = client.listDevices(token)
                    _uiState.update { it.copy(isBusy = false, devices = devices) }
                }
            } catch (error: Exception) {
                _uiState.update { it.copy(isBusy = false, errorMessage = error.message ?: "Failed to load devices") }
            }
        }
    }

    fun revokeDevice(targetDeviceId: String) {
        val creds = credentialStore.loadCredentials() ?: return
        if (creds.standaloneMode || creds.accessToken.isBlank()) return

        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            try {
                executeWithAutoRefresh(creds) { client, token ->
                    client.revokeDevice(token, targetDeviceId)
                    val remaining = client.listDevices(token)
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            devices = remaining,
                            statusMessage = "Device revoked",
                        )
                    }
                }
            } catch (error: Exception) {
                _uiState.update { it.copy(isBusy = false, errorMessage = error.message ?: "Revoke failed") }
            }
        }
    }

    fun unbindCurrentDevice(onUnbound: (() -> Unit)? = null) {
        val creds = credentialStore.loadCredentials()
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            if (creds != null && !creds.standaloneMode && creds.accessToken.isNotBlank()) {
                runCatching {
                    val client = ControlPlaneClient(creds.serverUrl, creds.fallbackApiEndpoints)
                    client.unbind(creds.accessToken)
                }
            }
            profileBridge.removeManagedProfile()
            credentialStore.clearCredentials()
            MinkProxyAlertNotifier.cancelPeriodicSync(appContext)
            _uiState.update {
                MinkProxyUiState(
                    serverUrl = creds?.serverUrl?.ifBlank { BuildConfig.MINKPROXY_DEFAULT_SERVER_URL }
                        ?: BuildConfig.MINKPROXY_DEFAULT_SERVER_URL,
                    statusMessage = "Device unbound",
                )
            }
            onUnbound?.invoke()
        }
    }

    fun reportNodeUnreachable(nodeId: String, inboundId: String?, errorKind: String, latencyMs: Int? = null) {
        val creds = credentialStore.loadCredentials() ?: return
        if (creds.standaloneMode || creds.accessToken.isBlank()) return
        viewModelScope.launch {
            runCatching {
                executeWithAutoRefresh(creds) { client, token ->
                    client.reportUnreachable(
                        token,
                        ClientReportUnreachableRequest(
                            nodeId = nodeId,
                            inboundId = inboundId,
                            errorKind = errorKind,
                            latencyMs = latencyMs,
                        ),
                    )
                }
            }
        }
    }

    fun sendConnectedHeartbeat(activeNodeId: String?, activeInboundId: String?, latencyMs: Int?) {
        val creds = credentialStore.loadCredentials() ?: return
        if (creds.standaloneMode || creds.accessToken.isBlank()) return
        viewModelScope.launch {
            runCatching {
                executeWithAutoRefresh(creds) { client, token ->
                    val hb = client.heartbeat(
                        token,
                        ClientHeartbeatRequest(
                            activeNodeId = activeNodeId,
                            activeInboundId = activeInboundId,
                            proxyMode = "vpn",
                            routingMode = _uiState.value.routingMode.wireValue,
                            latencyMs = latencyMs,
                        ),
                    )
                    if (hb.pendingAlerts.isNotEmpty()) {
                        MinkProxyAlertNotifier.showAlerts(appContext, hb.pendingAlerts)
                        runCatching { client.ackNotifications(token) }
                    }
                }
            }
        }
    }

    fun checkForUpdates() {
        val server = _uiState.value.serverUrl.trim().ifEmpty { BuildConfig.MINKPROXY_DEFAULT_SERVER_URL }
        if (server.isEmpty()) return

        viewModelScope.launch {
            _uiState.update { it.copy(isCheckingUpdate = true) }
            try {
                val updater = ApkUpdaterClient(
                    baseUrl = server,
                    appKey = BuildConfig.MINKPROXY_UPDATE_APP_KEY,
                    updateToken = BuildConfig.MINKPROXY_UPDATE_TOKEN.takeIf { it.isNotBlank() },
                )
                val primaryAbi = Build.SUPPORTED_ABIS.firstOrNull()?.takeIf { it.isNotBlank() } ?: "arm64-v8a"
                val result = updater.checkForUpdate(
                    UpdateCheckRequest(
                        currentVersion = BuildConfig.VERSION_NAME,
                        versionCode = BuildConfig.VERSION_CODE,
                        channel = BuildConfig.MINKPROXY_UPDATE_CHANNEL,
                        arch = primaryAbi,
                        osVersion = Build.VERSION.RELEASE,
                        deviceId = _uiState.value.deviceId.takeIf { it.isNotBlank() },
                    ),
                )
                _uiState.update { it.copy(isCheckingUpdate = false, updateResult = result) }
            } catch (_: Exception) {
                _uiState.update { it.copy(isCheckingUpdate = false) }
            }
        }
    }

    fun downloadAndPrepareUpdateInstall(onInstallIntentReady: (Intent) -> Unit) {
        val artifact = _uiState.value.updateResult?.artifact ?: return
        val server = _uiState.value.serverUrl.trim().ifEmpty { BuildConfig.MINKPROXY_DEFAULT_SERVER_URL }

        viewModelScope.launch {
            _uiState.update { it.copy(isDownloadingUpdate = true, errorMessage = null) }
            try {
                if (!AndroidApkInstaller.canRequestPackageInstalls(appContext)) {
                    val settingsIntent = AndroidApkInstaller.createUnknownAppSourcesSettingsIntent(appContext)
                    _uiState.update {
                        it.copy(
                            isDownloadingUpdate = false,
                            statusMessage = "Allow installing unknown apps for MinkProxy, then tap Update again",
                        )
                    }
                    if (settingsIntent != null) {
                        onInstallIntentReady(settingsIntent)
                    }
                    return@launch
                }
                val updater = ApkUpdaterClient(
                    baseUrl = server,
                    appKey = BuildConfig.MINKPROXY_UPDATE_APP_KEY,
                    updateToken = BuildConfig.MINKPROXY_UPDATE_TOKEN.takeIf { it.isNotBlank() },
                )
                val installIntent = AndroidApkInstaller.downloadVerifyAndPrepareInstallIntent(
                    context = appContext,
                    updaterClient = updater,
                    artifact = artifact,
                )
                _uiState.update {
                    it.copy(
                        isDownloadingUpdate = false,
                        statusMessage = "APK SHA-256 verified. Launching installer…",
                    )
                }
                onInstallIntentReady(installIntent)
            } catch (error: Exception) {
                _uiState.update {
                    it.copy(
                        isDownloadingUpdate = false,
                        errorMessage = error.message ?: "APK download or SHA-256 verification failed",
                    )
                }
            }
        }
    }

    private suspend fun <T> executeWithAutoRefresh(
        creds: StoredCredentials,
        block: suspend (ControlPlaneClient, String) -> T,
    ): T? {
        val client = ControlPlaneClient(creds.serverUrl, creds.fallbackApiEndpoints)
        return try {
            block(client, creds.accessToken)
        } catch (error: ControlPlaneException.ApiError) {
            if (error.statusCode == 401 && creds.refreshToken.isNotBlank()) {
                val refreshed = client.refresh(ClientRefreshRequest(refreshToken = creds.refreshToken))
                val updated = creds.copy(
                    accessToken = refreshed.accessToken,
                    refreshToken = refreshed.refreshToken.ifBlank { creds.refreshToken },
                    expiresAt = refreshed.expiresAt,
                )
                credentialStore.saveCredentials(updated)
                block(client, updated.accessToken)
            } else {
                throw error
            }
        }
    }

    private fun parseConfiguredFallbacks(): List<String> =
        BuildConfig.MINKPROXY_FALLBACK_SERVER_URLS
            .split(',')
            .map { it.trim() }
            .filter { it.isNotEmpty() }

    class Factory(private val context: Context) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T =
            MinkProxyViewModel(context.applicationContext) as T
    }
}
