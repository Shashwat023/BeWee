//! Browser entry points for the mls spike (built with wasm-pack, target web).
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn roundtrip() -> String {
    match mls_spike::roundtrip() {
        Ok(s) => format!("PASS roundtrip: {s}"),
        Err(e) => format!("FAIL roundtrip: {e}"),
    }
}

#[wasm_bindgen]
pub fn scenario() -> String {
    let r = mls_spike::scenario();
    format!("{}\n{}", if r.all_ok() { "ALL PASS" } else { "SOME FAILED" }, r.render())
}
