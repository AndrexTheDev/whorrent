# The Rust core is reached through JNI, keep the exported symbols.
-keepclasseswithmembernames class org.blackbox.core.BlackBoxNative {
    native <methods>;
}
