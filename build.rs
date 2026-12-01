fn main() {
    println!("cargo:rerun-if-changed=partitions.csv");

    // Emit ESP-HAL linker script argument only when targeting an ESP32 chip.
    if std::env::var_os("CARGO_FEATURE_ESP").is_some() {
        println!("cargo:rustc-link-arg=-Tlinkall.x");
    }
}
