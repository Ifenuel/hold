plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "online.eagleeye.holdagent"
    compileSdk = 34

    defaultConfig {
        applicationId = "online.eagleeye.holdagent"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "1.0.0"
    }

    buildFeatures { buildConfig = true }

    flavorDimensions += "edition"
    productFlavors {
        create("standard") {
            dimension = "edition"
            buildConfigField("boolean", "HAS_SMS_MODULE", "false")
            applicationIdSuffix = ""
        }
        create("sms") {
            dimension = "edition"
            buildConfigField("boolean", "HAS_SMS_MODULE", "true")
            applicationIdSuffix = ".sms"
        }
    }

    signingConfigs {
        create("release") {
            val ks = System.getenv("HOLD_ANDROID_KEYSTORE")
            if (!ks.isNullOrBlank() && file(ks).exists()) {
                storeFile = file(ks)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ANDROID_KEY_ALIAS")
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // Unsigned unless HOLD_ANDROID_KEYSTORE and password env vars are set.
            if (signingConfigs.getByName("release").storeFile != null) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
}
