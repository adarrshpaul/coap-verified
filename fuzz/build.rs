//! Compiles the C side of the comparison. `scripts/fuzz.sh` sets `LIBCOAP_PREFIX`.
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=oracle/libcoap.c");
    println!("cargo:rerun-if-env-changed=LIBCOAP_PREFIX");
    if std::env::var_os("CARGO_FEATURE_LIBCOAP").is_none() {
        return;
    }
    let prefix = std::env::var_os("LIBCOAP_PREFIX").expect("run scripts/fuzz.sh");
    let prefix = PathBuf::from(prefix);
    cc::Build::new()
        .file("oracle/libcoap.c")
        .include(prefix.join("include"))
        .compile("oracle");
    println!(
        "cargo:rustc-link-search=native={}",
        prefix.join("lib").display()
    );
    println!("cargo:rustc-link-lib=static=coap-3");
}
