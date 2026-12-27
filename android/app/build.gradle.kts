import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Release signing reads a properties file kept outside the repo, named by
// PM_RELEASE_PROPERTIES (storeFile, storePassword, keyAlias, keyPassword).
// Without it the release build comes out unsigned.
val releaseProps = System.getenv("PM_RELEASE_PROPERTIES")?.let { path ->
    Properties().apply { file(path).inputStream().use { load(it) } }
}

android {
    namespace = "com.purgemark.mobile"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.purgemark.mobile"
        minSdk = 29 // Android 10: file-based encryption is mandatory from here on
        // Stays at 33: from 34 on, wipeData() from a device admin only removes the calling user,
        // and wipeDevice() needs a permission normal apps can't hold.
        targetSdk = 33
        versionCode = 3
        versionName = "0.4.2"
    }

    signingConfigs {
        if (releaseProps != null) {
            create("release") {
                storeFile = file(releaseProps.getProperty("storeFile"))
                storePassword = releaseProps.getProperty("storePassword")
                keyAlias = releaseProps.getProperty("keyAlias")
                keyPassword = releaseProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (releaseProps != null) signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.09.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.core:core-ktx:1.19.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.0")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")

    testImplementation("junit:junit:4.13.2")
}
