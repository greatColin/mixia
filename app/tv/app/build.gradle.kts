plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.mixia.tv"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.mixia.tv"
        minSdk = 21          // Android 5.0, 老电视也能装
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"
    }

    // 两个 ABI 各打一个包: 鹤 6 26 款(MT9653, 64 位)装 arm64-v8a, 老的 32 位电视装 armeabi-v7a
    splits {
        abi {
            isEnable = true
            reset()
            include("armeabi-v7a", "arm64-v8a")
            isUniversalApk = false
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // 自己家用, 先用 debug 签名占位; 要正式分发再配 keystore
            signingConfig = signingConfigs.getByName("debug")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    // 刻意零依赖: 只有一个 Activity + 一个 WebView, 不引 AppCompat, 包小、老电视也跑得动
}
