//! The code behind the website: a replay of one incident, and the byte inspector.
//!
//! Both use the published interface of `coap-verified` only. `cargo test -p coap-demo` checks
//! what the pages say.

pub mod inspect;
pub mod sim;

use wasm_bindgen::prelude::*;

/// Runs the incident and returns its trace as JSON.
#[wasm_bindgen]
pub fn replay(seed: u32, loss: u8, late: u8, state_saved: bool) -> String {
    let settings = sim::Settings {
        seed,
        loss,
        late,
        state_saved,
    };
    sim::run(settings).to_json()
}

/// Reads one datagram and returns its fields and problems as JSON.
#[wasm_bindgen]
pub fn inspect(bytes: &[u8]) -> String {
    inspect::inspect(bytes).to_json()
}

/// A JSON string.
pub(crate) fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c < ' ' => out += &format!("\\u{:04x}", c as u32),
            c => out.push(c),
        }
    }
    out + "\""
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
