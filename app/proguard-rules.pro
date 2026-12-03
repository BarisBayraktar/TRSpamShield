# Android Telecom CallScreeningService (system binds via reflection)
-keep class com.privacy.trspamshield.SpamCallScreeningService { *; }

# Keep readable crash stack traces in release builds
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# Strip verbose/debug logging calls if added in future
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
}
