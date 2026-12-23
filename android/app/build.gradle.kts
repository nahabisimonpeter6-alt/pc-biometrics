plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}
android {
    namespace = "com.phoneunlock"
    compileSdk = 34
    defaultConfig {
        applicationId = "com.phoneunlock"
        minSdk = 30
        targetSdk = 34
        versionCode = 1
        versionName = "0.2"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}
dependencies { implementation("com.journeyapps:zxing-android-embedded:4.3.0") }
dependencies { implementation("androidx.core:core:1.13.1") }
