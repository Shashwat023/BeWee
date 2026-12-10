//! Kotlin/Android entry points for the vodozemac spike, generated with UniFFI.
//! Only wraps the existing spike; no crypto is implemented here.
uniffi::setup_scaffolding!();

/// Two Olm accounts, one pre-key message. Returns "PASS ..." or "FAIL ...".
#[uniffi::export]
pub fn olm_roundtrip() -> String {
    match olm_spike::roundtrip() {
        Ok(s) => format!("PASS roundtrip: {s}"),
        Err(e) => format!("FAIL roundtrip: {e}"),
    }
}

/// The full multi-device scenario from docs/crypto-spike-plan.md.
#[uniffi::export]
pub fn olm_scenario() -> String {
    let r = olm_spike::scenario();
    format!("{}\n{}", if r.all_ok() { "ALL PASS" } else { "SOME FAILED" }, r.render())
}
