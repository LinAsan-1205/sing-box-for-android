package com.minkproxy.custom.client

import android.content.Context
import io.nekohasekai.sfa.database.Profile
import io.nekohasekai.sfa.database.ProfileManager
import io.nekohasekai.sfa.database.Settings
import io.nekohasekai.sfa.database.TypedProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Date

/**
 * Bridges MinkProxy's managed Control-Plane `sing-box` JSON into upstream SFA's [ProfileManager]
 * while preserving all user-imported third-party profiles, QR imports, `VpnService`, per-app
 * split tunneling, and QuickSettings tile untouched.
 */
class ManagedProfileBridge(context: Context) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(BRIDGE_PREFS, Context.MODE_PRIVATE)
    val ruleSetCache = RuleSetCacheManager(File(appContext.cacheDir, RULESET_CACHE_DIR))

    suspend fun applyManagedConfig(
        groupName: String,
        routingMode: RoutingMode,
        configJson: String,
    ): Profile = withContext(Dispatchers.IO) {
        val configsDir = File(appContext.filesDir, "configs").apply { mkdirs() }
        val managedConfigFile = File(configsDir, MANAGED_CONFIG_FILE_NAME)
        managedConfigFile.writeText(configJson, Charsets.UTF_8)

        val displayName = "${groupName.ifBlank { "MinkProxy" }} (${routingMode.wireValue})"
        val existingId = prefs.getLong(KEY_MANAGED_PROFILE_ID, -1L)
        val existing = if (existingId > 0L) ProfileManager.get(existingId) else null

        if (existing != null) {
            existing.name = displayName
            existing.typed.type = TypedProfile.Type.Local
            existing.typed.path = managedConfigFile.path
            existing.typed.lastUpdated = Date()
            ProfileManager.update(existing)
            Settings.selectedProfile = existing.id
            existing
        } else {
            val typed = TypedProfile().apply {
                type = TypedProfile.Type.Local
                path = managedConfigFile.path
                lastUpdated = Date()
            }
            val created = Profile(
                name = displayName,
                userOrder = ProfileManager.nextOrder(),
                typed = typed,
            )
            val saved = ProfileManager.create(created, andSelect = true)
            prefs.edit().putLong(KEY_MANAGED_PROFILE_ID, saved.id).apply()
            saved
        }
    }

    suspend fun removeManagedProfile() = withContext(Dispatchers.IO) {
        val existingId = prefs.getLong(KEY_MANAGED_PROFILE_ID, -1L)
        if (existingId > 0L) {
            ProfileManager.get(existingId)?.let { ProfileManager.delete(it) }
        }
        File(File(appContext.filesDir, "configs"), MANAGED_CONFIG_FILE_NAME).delete()
        prefs.edit().remove(KEY_MANAGED_PROFILE_ID).apply()
    }

    suspend fun syncRuleSetsForProfile(
        serverBaseUrl: String,
        profile: ClientProfileResponse,
    ): Int = withContext(Dispatchers.IO) {
        val keys = profile.routingProfiles
            .flatMap { it.ruleSetKeys }
            .distinct()
            .filter { it.isNotBlank() }
        if (keys.isEmpty()) return@withContext 0

        val specs = keys.map { key ->
            RuleSetSpec(
                tag = key.removePrefix("srs:").removeSuffix(".srs"),
                url = RuleSetCacheManager.buildControlPlaneMirrorUrl(serverBaseUrl, key),
            )
        }
        val outcomes = ruleSetCache.syncAll(specs)
        outcomes.values.count { it.isSuccess }
    }

    companion object {
        private const val BRIDGE_PREFS = "minkproxy_managed_bridge"
        private const val KEY_MANAGED_PROFILE_ID = "managed_profile_id"
        private const val MANAGED_CONFIG_FILE_NAME = "minkproxy_managed.json"
        private const val RULESET_CACHE_DIR = "minkproxy_rulesets"
    }
}
