plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "dev.globalghost.net"
    compileSdk = 34

    defaultConfig {
        applicationId = "dev.globalghost.net"
        minSdk = 26
        targetSdk = 34
        val cargoVersion = file("../../Cargo.toml").readLines()
            .firstOrNull { it.trim().startsWith("version = ") }
            ?.substringAfter("\"")?.substringBefore("\"") ?: throw GradleException(
            "Cannot read `version` from ../../Cargo.toml. The Android version is derived from it."
        )
        val parts = cargoVersion.split(".").map { it.toIntOrNull() ?: 0 }
        versionCode = parts.getOrElse(0) { 3 } * 10000 + parts.getOrElse(1) { 8 } * 100 + parts.getOrElse(2) { 3 }
        versionName = cargoVersion
    }

    signingConfigs {
        // G11: signing material is never in the repository. The release key comes
        // from the environment only (CI secrets); a missing key fails the build on
        // purpose instead of falling back to a committed keystore and a literal
        // password. See SECURITY.md / android/README.md.
        create("release") {
            val isReleaseTask = gradle.startParameter.taskNames.any {
                it.contains("release", ignoreCase = true) || it.contains("bundle", ignoreCase = true)
            }
            val envStore = System.getenv("ANDROID_KEYSTORE_PATH")
            if (envStore.isNullOrBlank()) {
                if (isReleaseTask) {
                    throw GradleException(
                        "ANDROID_KEYSTORE_PATH is not set. Release signing material is not " +
                            "stored in the repository. Export ANDROID_KEYSTORE_PATH, " +
                            "ANDROID_KEYSTORE_PASSWORD, ANDROID_KEY_ALIAS and " +
                            "ANDROID_KEY_PASSWORD, or build an unsigned release APK."
                    )
                }
                return@create
            }
            val storePasswordEnv = System.getenv("ANDROID_KEYSTORE_PASSWORD")?.trim('\r', '\n')
            val keyPasswordEnv = System.getenv("ANDROID_KEY_PASSWORD")?.trim('\r', '\n')
            if (storePasswordEnv.isNullOrBlank() || keyPasswordEnv.isNullOrBlank()) {
                if (isReleaseTask) {
                    throw GradleException(
                        "ANDROID_KEYSTORE_PASSWORD and ANDROID_KEY_PASSWORD must be set for a " +
                            "release build. There is no fallback password."
                    )
                }
                return@create
            }
            storeFile = file(envStore.trim())
            storePassword = storePasswordEnv
            keyAlias = System.getenv("ANDROID_KEY_ALIAS")?.trim()
            keyPassword = keyPasswordEnv
        }
    }

    buildTypes {
        // Debug builds use the standard local debug keystore (~/.android/debug.keystore),
        // which the Android toolchain generates. It must never be the release key.
        getByName("debug") {
            signingConfig = signingConfigs.getByName("debug")
        }
        getByName("release") {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("release")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    lint {
        checkReleaseBuilds = false
        abortOnError = false
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    packaging {
        jniLibs.useLegacyPackaging = false
    }
    sourceSets {
        getByName("main") {
            jniLibs.srcDirs("src/main/jniLibs")
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.appcompat:appcompat:1.6.1")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
}
