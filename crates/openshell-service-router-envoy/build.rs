// SPDX-License-Identifier: Apache-2.0

fn main() {
    // Envoy supplies these symbols when loading the module. macOS otherwise
    // rejects the cdylib before native workspace builds can complete.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-undefined,dynamic_lookup");
    }
}
