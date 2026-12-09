//! Browser entry points for the olm spike (built with wasm-pack, target web).
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn roundtrip() -> String {
    match olm_spike::roundtrip() {
        Ok(s) => format!("PASS roundtrip: {s}"),
        Err(e) => format!("FAIL roundtrip: {e}"),
    }
}

#[wasm_bindgen]
pub fn scenario() -> String {
    let r = olm_spike::scenario();
    format!("{}\n{}", if r.all_ok() { "ALL PASS" } else { "SOME FAILED" }, r.render())
}
