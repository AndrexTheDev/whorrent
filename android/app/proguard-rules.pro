# The Rust core is reached through JNI, keep the exported symbols.
-keepclasseswithmembernames class org.whorrent.core.WhorrentNative {
    native <methods>;
}
