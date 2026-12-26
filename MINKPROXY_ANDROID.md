# MinkProxy Android Customization Guide

`apps/client-android/` is our fork of `SagerNet/sing-box-for-android`, keeping upstream `VpnService`, `libbox.aar`, QuickSettings tile, per-app split tunneling, and third-party Profile/QR import intact while isolating all MinkProxy features inside:

- **`:minkproxy-core`** (`minkproxy-core/src/main/kotlin/com/minkproxy/custom/`): Pure-JVM Kotlin module (zero Android SDK dependency) containing:
  - `com.minkproxy.custom.crypto`: Byte-for-byte `X25519 + HKDF-SHA256 + AES-256-GCM` (`X25519-AES256GCM`, `v=1`, unpadded Base64URL) matching Go/TS/Rust/Swift golden vectors, preferring Java 11+ JCA `X25519` with a constant-time pure-Kotlin RFC 7748 fallback for Android API 21–32.
  - `com.minkproxy.custom.client`: Encrypted `/api/proxy/client/*` client (`bind`, `refresh`, `profile`, `config` with `If-None-Match` ETag caching, `devices`, `devices/:id`, `unbind`, `heartbeat`, `notifications`, `notifications/ack`, `report-unreachable`, automatic endpoint failover), `SecureCredentialStore` abstraction, `/api/updates/v1/proxy-android/check` APK updater with fail-closed SHA-256 verification, and `.srs` rule-set local cache manager.
- **Android Integration & Compose UI** (`app/src/main/java/com/minkproxy/custom/`):
  - `AndroidKeystoreCredentialStore`: Android Keystore AES-256-GCM encrypted credential & stable HWID store (API 23+ `AndroidKeyStore`, API 21–22 legacy fallback).
  - `AndroidApkInstaller`: Downloads & SHA-256 verifies APK into `FileProvider` (`${applicationId}.cache`) and launches `ACTION_INSTALL_PACKAGE` / `ACTION_VIEW`.
  - `MinkProxyAlertNotifier` + `MinkProxyAlertSyncWorker`: Zero-FCM quota/expiry notifications via Android `NotificationChannel` and `WorkManager`.
  - `ManagedProfileBridge`: Syncs managed `sing-box` configs into `ProfileManager` without touching third-party profiles or QR imports.
  - `MinkProxyViewModel` & `MinkProxyScreens`: Material 3 Compose Onboarding/Bind, Dashboard Card (quota/expiry/devices, 4-mode routing selector, latency test trigger, per-app proxy shortcut, update banner), and Bound Devices screen.

## 1. Pure-JVM Verification (No Android SDK Required)

```bash
cd apps/client-android
./gradlew :minkproxy-core:test
```

On macOS with Homebrew OpenJDK 21:

```bash
cd apps/client-android
JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home ./gradlew :minkproxy-core:test
```

When `ANDROID_HOME` / `ANDROID_SDK_ROOT` / `local.properties` (`sdk.dir=`) is absent and only `:minkproxy-core:*` tasks are invoked, `settings.gradle.kts` evaluates `:minkproxy-core` cleanly without requiring an Android SDK.

## 2. Branding & Release Configuration

1. Copy the brandable build properties template (git-ignored):
   ```bash
   cp minkproxy.properties.example minkproxy.properties
   ```
   Edit `minkproxy.applicationId`, `minkproxy.appName`, `minkproxy.defaultServerUrl`, and optional `minkproxy.fallbackServerUrls` / `minkproxy.updateToken`.
2. Build or copy `libbox.aar` from `apps/sing-box` into `app/libs/libbox.aar` using `scripts/sing-box/build-core.sh`.
3. Configure signing credentials in `local.properties` (never committed):
   ```properties
   sdk.dir=/path/to/Android/Sdk
   KEYSTORE_PASS=...
   ALIAS_NAME=...
   ALIAS_PASS=...
   ```
   Place your keystore at `app/release.keystore`.

## 3. Building the Release APK (Requires Android SDK + NDK 28)

```bash
cd apps/client-android

# Direct-distribution APK (with in-app updater, API 24+):
./gradlew :app:assembleOtherRelease

# Or build all flavors/APKs:
./gradlew :app:assembleRelease
```

Release APKs are written under `app/build/outputs/apk/` (split by ABI `arm64-v8a`, `armeabi-v7a`, `x86_64`, plus `universal`), ready to upload to `minkAdmin` under updater `appKey = proxy-android`.
