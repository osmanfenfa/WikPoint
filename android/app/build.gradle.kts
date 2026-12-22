plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Release signing comes from environment variables (CI) or ~/.gradle/gradle.properties,
// never from files in the repository.
fun secret(name: String): String? =
    System.getenv(name) ?: (project.findProperty(name) as String?)

android {
    namespace = "com.wikpoint.agent"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.wikpoint.agent"
        minSdk = 26          // Android 8.0
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
    }

    signingConfigs {
        create("release") {
            val storePath = secret("WIKPOINT_KEYSTORE")
            if (storePath != null) {
                storeFile = file(storePath)
                storePassword = secret("WIKPOINT_KEYSTORE_PASSWORD")
                keyAlias = secret("WIKPOINT_KEY_ALIAS")
                keyPassword = secret("WIKPOINT_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (secret("WIKPOINT_KEYSTORE") != null) signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    implementation("androidx.work:work-runtime-ktx:2.10.0")
}
