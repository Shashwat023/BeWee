//! Kotlin/Android entry points for the OpenMLS spike, generated with UniFFI.
//! Only wraps the existing spike; no crypto is implemented here.
uniffi::setup_scaffolding!();

/// Two devices, one MLS group, one encrypted message. Returns "PASS ..." or "FAIL ...".
#[uniffi::export]
pub fn mls_roundtrip() -> String {
    match mls_spike::roundtrip() {
        Ok(s) => format!("PASS roundtrip: {s}"),
        Err(e) => format!("FAIL roundtrip: {e}"),
    }
}

/// The full multi-device scenario from docs/crypto-spike-plan.md.
#[uniffi::export]
pub fn mls_scenario() -> String {
    let r = mls_spike::scenario();
    format!("{}\n{}", if r.all_ok() { "ALL PASS" } else { "SOME FAILED" }, r.render())
}
