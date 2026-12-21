# Keep kotlinx.serialization generated serializers and DTOs
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.thecoin.wallet.**$$serializer { *; }
-keepclassmembers class com.thecoin.wallet.** {
    *** Companion;
}
-keepclasseswithmembers class com.thecoin.wallet.** {
    kotlinx.serialization.KSerializer serializer(...);
}
# Keep BouncyCastle / secp256k1 & OkHttp
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn org.bouncycastle.**
