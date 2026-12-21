import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val abis = setOf("armeabi-v7a", "arm64-v8a", "x86", "x86_64")

android {
    namespace = "io.github.romanvht.byedpi"
    //noinspection GradleDependency
    compileSdk = 36

    defaultConfig {
        applicationId = "io.github.romanvht.byedpi.mod"
        minSdk = 21
        //noinspection OldTargetApi
        targetSdk = 34
        versionCode = 1860
        versionName = "1.8.6-Mod"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        // Зафиксированная версия NDK: нативный слой (byedpi/cmake + hev-socks5-tunnel/ndk-build)
        // собирается под r27. Без фиксации Gradle может выбрать другую версию и упасть.
        ndkVersion = "27.0.12077973"

        ndk {
            abiFilters.addAll(abis)
        }
    }

    // Постоянная подпись: раньше каждый CI-раннер подписывал APK своим случайным debug-ключом,
    // и новая версия не ставилась поверх старой («конфликт пакетов»). Теперь все сборки подписаны
    // одним ключом — обновление из приложения (кнопка «Обновить») ставится поверх.
    // Ключ можно переопределить переменными окружения (например, из секретов GitHub).
    signingConfigs {
        create("shared") {
            storeFile = file(System.getenv("HIAGAIN_KEYSTORE") ?: "../signing/hiagainytie.p12")
            storePassword = System.getenv("HIAGAIN_KEYSTORE_PASSWORD") ?: "hiagainytie"
            keyAlias = System.getenv("HIAGAIN_KEY_ALIAS") ?: "hiagainytie"
            keyPassword = System.getenv("HIAGAIN_KEY_PASSWORD") ?: "hiagainytie"
            storeType = "pkcs12"
        }
    }

    buildFeatures {
        buildConfig = true
        viewBinding = true
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("shared")
            buildConfigField("String", "VERSION_NAME",  "\"${defaultConfig.versionName}\"")
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            isMinifyEnabled = true
            isShrinkResources = true
        }
        debug {
            buildConfigField("String", "VERSION_NAME",  "\"${defaultConfig.versionName}-debug\"")
            signingConfig = signingConfigs.getByName("shared")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }

    kotlin {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_1_8)
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    // https://android.izzysoft.de/articles/named/iod-scan-apkchecks?lang=en#blobs
    dependenciesInfo {
        // Disables dependency metadata when building APKs.
        includeInApk = false
        // Disables dependency metadata when building Android App Bundles.
        includeInBundle = false
    }

    splits {
        abi {
            isEnable = true
            reset()
            include(*abis.toTypedArray())
            isUniversalApk = true
        }
    }
}

dependencies {
    //noinspection GradleDependency
    implementation("androidx.core:core-ktx:1.17.0")
    implementation("androidx.fragment:fragment-ktx:1.8.9")
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.9.4")
    implementation("androidx.lifecycle:lifecycle-service:2.9.4")
    implementation("androidx.preference:preference-ktx:1.2.1")
    implementation("com.google.android.material:material:1.13.0")
    implementation("com.google.code.gson:gson:2.14.0")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.7.0")
}

tasks.register<Exec>("runNdkBuild") {
    group = "build"

    val ndkDir = android.ndkDirectory
    executable = if (System.getProperty("os.name").startsWith("Windows", ignoreCase = true)) {
        "$ndkDir\\ndk-build.cmd"
    } else {
        "$ndkDir/ndk-build"
    }
    setArgs(listOf(
        "NDK_PROJECT_PATH=build/intermediates/ndkBuild",
        "NDK_LIBS_OUT=src/main/jniLibs",
        "APP_BUILD_SCRIPT=src/main/jni/Android.mk",
        "NDK_APPLICATION_MK=src/main/jni/Application.mk"
    ))

    println("Command: $commandLine")
}

tasks.preBuild {
    dependsOn("runNdkBuild")
}
