# ProGuard / R8 rules for N Ultimate Protection Maker
# Preserves Room database entities/DAOs, apksig signing classes, and reflection-sensitive types.

# Keep line numbers for crash diagnostics
-keepattributes SourceFile,LineNumberTable
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

# Room Database
-keep class * extends androidx.room.RoomDatabase
-keep @androidx.room.Entity class * { *; }
-dontwarn androidx.room.paging.**

# Google apksig (Android APK signing & verification library)
-keep class com.android.apksig.** { *; }
-dontwarn com.android.apksig.**

# Application models & engines
-keep class com.example.model.** { *; }
-keep class com.example.data.** { *; }

# Coroutines
-dontwarn kotlinx.coroutines.**

# Coil
-dontwarn coil.**
