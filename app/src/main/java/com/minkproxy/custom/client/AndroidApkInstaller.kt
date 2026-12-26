package com.minkproxy.custom.client

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import java.io.File

/**
 * Android APK installer helper wired to [ApkUpdaterClient] and the manifest's `FileProvider`
 * (`${applicationId}.cache`, exposing `<cache-path name="cache" path="/" />`).
 */
object AndroidApkInstaller {
    private const val APK_MIME_TYPE = "application/vnd.android.package-archive"
    private const val DEFAULT_FILE_PROVIDER_SUFFIX = ".cache"
    private const val UPDATES_CACHE_DIR = "minkproxy_updates"

    fun resolveApkDestinationFile(context: Context, fileName: String): File {
        val safeName = fileName.trim()
            .ifEmpty { "minkproxy-update.apk" }
            .replace(Regex("[^A-Za-z0-9._-]"), "_")
        val dir = File(context.cacheDir, UPDATES_CACHE_DIR).apply { mkdirs() }
        return File(dir, safeName)
    }

    fun canRequestPackageInstalls(context: Context): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.packageManager.canRequestPackageInstalls()
        } else {
            true
        }

    fun createUnknownAppSourcesSettingsIntent(context: Context): Intent? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES).apply {
                data = Uri.parse("package:${context.packageName}")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        } else {
            null
        }

    /**
     * Downloads and SHA-256 verifies the APK into the FileProvider-shared cache directory, then
     * returns a ready-to-launch `ACTION_INSTALL_PACKAGE` [Intent].
     */
    suspend fun downloadVerifyAndPrepareInstallIntent(
        context: Context,
        updaterClient: ApkUpdaterClient,
        artifact: UpdateArtifactDto,
        authoritySuffix: String = DEFAULT_FILE_PROVIDER_SUFFIX,
        onProgress: ((downloadedBytes: Long, totalBytes: Long) -> Unit)? = null,
    ): Intent {
        val destination = resolveApkDestinationFile(context, artifact.fileName)
        val verifiedApk = updaterClient.downloadAndVerifyApk(
            artifact = artifact,
            destinationFile = destination,
            requireSha256 = true,
            onProgress = onProgress,
        )
        return createInstallPackageIntent(context, verifiedApk, authoritySuffix)
    }

    @Suppress("DEPRECATION")
    fun createInstallPackageIntent(
        context: Context,
        verifiedApkFile: File,
        authoritySuffix: String = DEFAULT_FILE_PROVIDER_SUFFIX,
    ): Intent {
        val contentUri = FileProvider.getUriForFile(
            context,
            "${context.packageName}$authoritySuffix",
            verifiedApkFile,
        )
        val action = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            Intent.ACTION_VIEW
        } else {
            Intent.ACTION_INSTALL_PACKAGE
        }
        return Intent(action).apply {
            setDataAndType(contentUri, APK_MIME_TYPE)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (action == Intent.ACTION_INSTALL_PACKAGE) {
                putExtra(Intent.EXTRA_NOT_UNKNOWN_SOURCE, true)
                putExtra(Intent.EXTRA_RETURN_RESULT, false)
            }
        }
    }
}
