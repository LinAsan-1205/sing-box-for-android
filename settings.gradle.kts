pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven { url = uri("https://jitpack.io") }
        maven { url = uri("https://api.xposed.info/") }
    }
}
rootProject.name = "sing-box"
val hasAndroidSdk =
    !System.getenv("ANDROID_HOME").isNullOrBlank() ||
        !System.getenv("ANDROID_SDK_ROOT").isNullOrBlank() ||
        file("local.properties").takeIf { it.exists() }?.readText()?.contains("sdk.dir=") == true
val requestedTasks = gradle.startParameter.taskNames
val onlyPureJvmCoreRequested =
    requestedTasks.isNotEmpty() &&
        requestedTasks.all { task ->
            task.startsWith(":minkproxy-core:") || task.startsWith("minkproxy-core:")
        }
if (hasAndroidSdk || !onlyPureJvmCoreRequested) {
    include(":app")
    include(":libxposed-api")
    project(":libxposed-api").projectDir = file("third_party/libxposed-api")
}
include(":minkproxy-core")
