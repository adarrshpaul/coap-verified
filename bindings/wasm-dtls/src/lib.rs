//! DTLS only. It is larger than all the rest, so a program loads it only for `coaps`.

mod shared {
    pub use coap_verified_shared::{bad_request, Dtls as Handle, Error};
}
#[path = "../../wasm/src/values.rs"]
mod values;
