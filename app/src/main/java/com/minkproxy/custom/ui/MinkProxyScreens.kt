package com.minkproxy.custom.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.outlined.CloudSync
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Devices
import androidx.compose.material.icons.outlined.FilterAlt
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Speed
import androidx.compose.material.icons.outlined.SystemUpdate
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.minkproxy.custom.client.RoutingMode
import io.nekohasekai.sfa.compose.topbar.LocalScaffoldPadding
import io.nekohasekai.sfa.compose.topbar.OverrideTopBar
import io.nekohasekai.sfa.constant.Status
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object MinkProxyRoutes {
    const val BIND = "minkproxy/bind"
    const val DEVICES = "minkproxy/devices"
    const val PER_APP_PROXY = "settings/profile_override/manage"
}

/**
 * Compact Material 3 dashboard card embedded at the top of upstream SFA's `DashboardScreen`.
 *
 * Exposes quota/expiry/devices, 4-mode routing selector (`rule`/`global`/`direct`/`custom`),
 * latency probe trigger, per-app split-tunneling shortcut, and in-app APK update banner while
 * preserving all upstream `VpnService`, QuickSettings tile, and third-party Profile/QR features.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun MinkProxyDashboardCard(
    viewModel: MinkProxyViewModel,
    serviceStatus: Status,
    onOpenBind: () -> Unit,
    onOpenDevices: () -> Unit,
    onOpenPerAppProxy: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val state by viewModel.uiState.collectAsState()
    val context = LocalContext.current

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // In-App APK Update Banner
        val update = state.updateResult
        if (update != null && update.hasUpdate && update.release != null) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                ),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Update available: v${update.release.version}",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onTertiaryContainer,
                        )
                        if (update.release.releaseNotes.isNotBlank()) {
                            Text(
                                text = update.release.releaseNotes.lineSequence().firstOrNull().orEmpty(),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onTertiaryContainer,
                            )
                        }
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Button(
                        enabled = !state.isDownloadingUpdate && update.artifact != null,
                        onClick = {
                            viewModel.downloadAndPrepareUpdateInstall { intent ->
                                context.startActivity(intent)
                            }
                        },
                    ) {
                        if (state.isDownloadingUpdate) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp,
                            )
                        } else {
                            Icon(Icons.Outlined.SystemUpdate, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Install")
                        }
                    }
                }
            }
        }

        // Control-Plane Account & Routing Dashboard Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainer,
            ),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = state.profile?.groupName?.takeIf { it.isNotBlank() } ?: "MinkProxy Control Plane",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                        )
                        val subtitle = when {
                            state.isBound -> {
                                val devicesText = if ((state.profile?.hwidLimit ?: 0) > 0) {
                                    "${state.profile?.activeDeviceCount ?: 0}/${state.profile?.hwidLimit} devices"
                                } else {
                                    "${state.profile?.activeDeviceCount ?: 0} devices"
                                }
                                val expiryText = formatExpiry(state.profile?.expiryTime ?: 0L)
                                "$devicesText • $expiryText • ${state.syncedRuleSetCount} .srs cached"
                            }
                            state.isStandaloneMode -> "Standalone / Third-Party Profile Mode"
                            else -> "Bind device or continue using third-party profiles"
                        }
                        Text(
                            text = subtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (state.isBound) {
                        IconButton(
                            enabled = !state.isBusy,
                            onClick = { viewModel.syncAccountAndConfig() },
                        ) {
                            if (state.isBusy) {
                                CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                            } else {
                                Icon(Icons.Outlined.CloudSync, contentDescription = "Sync config")
                            }
                        }
                    } else {
                        Button(onClick = onOpenBind) {
                            Icon(Icons.Outlined.Key, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Bind")
                        }
                    }
                }

                // Quota bar when bound
                val profile = state.profile
                if (state.isBound && profile != null) {
                    val usedText = formatBytes(profile.usedBytes)
                    val totalText = if (profile.totalBytes > 0L) formatBytes(profile.totalBytes) else "Unlimited"
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = "Traffic Quota",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Text(
                                text = "$usedText / $totalText",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                        if (profile.totalBytes > 0L) {
                            val ratio = (profile.usedBytes.toFloat() / profile.totalBytes.toFloat()).coerceIn(0f, 1f)
                            LinearProgressIndicator(
                                progress = { ratio },
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                }

                // 4-mode routing selector
                if (state.isBound) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = "Routing Mode",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            RoutingMode.entries.forEach { mode ->
                                FilterChip(
                                    selected = state.routingMode == mode,
                                    onClick = { viewModel.selectRoutingMode(mode) },
                                    label = { Text(mode.name) },
                                )
                            }
                        }
                    }
                }

                // Quick actions: Latency Test, Per-App Proxy shortcut, Bound Devices
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    OutlinedButton(
                        enabled = serviceStatus == Status.Started && !state.isTestingLatency,
                        onClick = { viewModel.triggerLatencyTest() },
                    ) {
                        Icon(Icons.Outlined.Speed, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (state.isTestingLatency) "Testing…" else "Latency Test")
                    }
                    OutlinedButton(onClick = onOpenPerAppProxy) {
                        Icon(Icons.Outlined.FilterAlt, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Per-App Proxy")
                    }
                    if (state.isBound) {
                        OutlinedButton(onClick = onOpenDevices) {
                            Icon(Icons.Outlined.Devices, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Devices")
                        }
                    }
                }

                state.statusMessage?.let { msg ->
                    Text(
                        text = msg,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                state.errorMessage?.let { err ->
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        }
    }
}

/**
 * Control-Plane Onboarding / Device Bind screen supporting Hybrid Standalone bypass.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MinkProxyBindScreen(
    viewModel: MinkProxyViewModel,
    onBack: () -> Unit,
) {
    val state by viewModel.uiState.collectAsState()
    val scaffoldPadding = LocalScaffoldPadding.current

    OverrideTopBar {
        TopAppBar(
            title = { Text("Bind MinkProxy Control Plane") },
            navigationIcon = {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                }
            },
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(scaffoldPadding)
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Text(
            text = "Connect this device to your MinkProxy panel using X25519-AES256GCM encrypted transport, or continue in standalone mode with third-party profiles and QR imports.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        OutlinedTextField(
            value = state.serverUrl,
            onValueChange = viewModel::updateServerUrl,
            label = { Text("Control-Plane Server URL") },
            placeholder = { Text("https://proxy.example.com") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )

        OutlinedTextField(
            value = state.bindCode,
            onValueChange = viewModel::updateBindCode,
            label = { Text("Subscription Bind Code") },
            placeholder = { Text("BIND-XXXX-XXXX") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )

        state.errorMessage?.let { err ->
            Text(
                text = err,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }

        Button(
            onClick = { viewModel.bindDevice(onBoundSuccess = onBack) },
            enabled = !state.isBusy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            if (state.isBusy) {
                CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                Spacer(modifier = Modifier.width(8.dp))
            }
            Text("Bind Device")
        }

        OutlinedButton(
            onClick = {
                viewModel.enterStandaloneMode()
                onBack()
            },
            enabled = !state.isBusy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Continue in Standalone / Third-Party Mode")
        }
    }
}

/**
 * Bound HWID devices, update checker, and unbind management screen.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MinkProxyDevicesScreen(
    viewModel: MinkProxyViewModel,
    onBack: () -> Unit,
) {
    val state by viewModel.uiState.collectAsState()
    val scaffoldPadding = LocalScaffoldPadding.current

    LaunchedEffect(Unit) {
        viewModel.loadDevices()
    }

    OverrideTopBar {
        TopAppBar(
            title = { Text("Bound Devices & Account") },
            navigationIcon = {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                }
            },
            actions = {
                TextButton(
                    enabled = !state.isCheckingUpdate,
                    onClick = { viewModel.checkForUpdates() },
                ) {
                    Text(if (state.isCheckingUpdate) "Checking…" else "Check Update")
                }
            },
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(scaffoldPadding)
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (state.isBusy && state.devices.isEmpty()) {
            CircularProgressIndicator(modifier = Modifier.align(Alignment.CenterHorizontally))
        }

        state.devices.forEach { device ->
            val isCurrent = device.id == state.deviceId
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            ) {
                ListItem(
                    headlineContent = {
                        Text(
                            text = buildString {
                                append(device.deviceName.ifBlank { device.platform })
                                if (isCurrent) append(" (This device)")
                            },
                            fontWeight = if (isCurrent) FontWeight.SemiBold else FontWeight.Normal,
                        )
                    },
                    supportingContent = {
                        Text(
                            text = "${device.platform} ${device.osVersion} • v${device.appVersion} • ${device.lastIp.ifBlank { "—" }}",
                        )
                    },
                    trailingContent = {
                        if (!isCurrent) {
                            IconButton(
                                enabled = !state.isBusy,
                                onClick = { viewModel.revokeDevice(device.id) },
                            ) {
                                Icon(
                                    Icons.Outlined.DeleteOutline,
                                    contentDescription = "Revoke device",
                                    tint = MaterialTheme.colorScheme.error,
                                )
                            }
                        }
                    },
                )
            }
        }

        Spacer(modifier = Modifier.height(8.dp))
        HorizontalDivider()

        OutlinedButton(
            enabled = !state.isBusy,
            onClick = { viewModel.unbindCurrentDevice(onUnbound = onBack) },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Unbind & Sign Out This Device", color = MaterialTheme.colorScheme.error)
        }
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val units = arrayOf("B", "KB", "MB", "GB", "TB")
    var value = bytes.toDouble()
    var idx = 0
    while (value >= 1024.0 && idx < units.lastIndex) {
        value /= 1024.0
        idx++
    }
    return String.format(Locale.US, "%.2f %s", value, units[idx])
}

private fun formatExpiry(expiryTimeMs: Long): String {
    if (expiryTimeMs == 0L) return "Never expires"
    if (expiryTimeMs < 0L) {
        val days = (-expiryTimeMs) / (24L * 3600L * 1000L)
        return "${days}d after first connect"
    }
    val formatter = SimpleDateFormat("yyyy-MM-dd", Locale.US)
    return "Exp ${formatter.format(Date(expiryTimeMs))}"
}
