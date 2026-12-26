# ProGuard / R8 rules for App Warden (release builds)
# OkHttp 4.x / Okio
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
-keepnames class okhttp3.internal.publicsuffix.PublicSuffixDatabase
-keep class okhttp3.** { *; }
-keep interface okhttp3.** { *; }

# Keep org.json / coroutines / generic signatures safely
-keepattributes Signature,InnerClasses,EnclosingMethod
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
-dontwarn org.json.**
-keepclassmembers class kotlinx.coroutines.** { volatile <fields>; }

# Keep model classes referenced cleanly across serialization / Compose
-keep class com.appshield.scanner.model.** { *; }

# Keep AndroidManifest components
-keep public class com.appshield.scanner.AppShieldApplication
-keep public class com.appshield.scanner.MainActivity
-keep public class com.appshield.scanner.scanner.PackageInstallReceiver

# Keep ViewModel constructors used by reflection in viewModel()
-keepclassmembers class * extends androidx.lifecycle.ViewModel {
    public <init>(...);
}
