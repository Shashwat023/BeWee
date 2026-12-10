// Hide the console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Tauri desktop integration spike for the OpenMLS core.
//!
//! The webview calls these commands over Tauri's IPC. They only wrap the
//! existing `mls-spike` crate (the same core used by the WASM and Android
//! builds); there is no cryptography in this file.

use std::{env, fs, process};

#[tauri::command]
fn host_info() -> String {
    format!(
        "os={} arch={} tauri={}",
        env::consts::OS,
        env::consts::ARCH,
        tauri::VERSION
    )
}

/// Two devices, one MLS group, one encrypted message.
#[tauri::command]
fn mls_roundtrip() -> String {
    match mls_spike::roundtrip() {
        Ok(s) => format!("PASS roundtrip: {s}"),
        Err(e) => format!("FAIL roundtrip: {e}"),
    }
}

/// The full multi-device scenario (enrol, offline catch-up, revocation, ...).
#[tauri::command]
fn mls_scenario() -> String {
    let r = mls_spike::scenario();
    format!("{}\n{}", if r.all_ok() { "ALL PASS" } else { "SOME FAILED" }, r.render())
}

/// True when launched by the automated check (BEWEE_SPIKE_AUTOTEST is set).
#[tauri::command]
fn is_autotest() -> bool {
    env::var_os("BEWEE_SPIKE_AUTOTEST").is_some()
}

/// Called by the webview after it ran the tests through IPC. Writes the report
/// to BEWEE_SPIKE_AUTOTEST_OUT (if set) and exits with 0 (pass) or 1 (fail).
#[tauri::command]
fn report_autotest(passed: bool, report: String) {
    if env::var_os("BEWEE_SPIKE_AUTOTEST").is_none() {
        return; // ignore stray calls outside the automated check
    }
    if let Some(path) = env::var_os("BEWEE_SPIKE_AUTOTEST_OUT") {
        let _ = fs::write(path, &report);
    }
    process::exit(if passed { 0 } else { 1 });
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            host_info,
            mls_roundtrip,
            mls_scenario,
            is_autotest,
            report_autotest
        ])
        .run(tauri::generate_context!())
        .expect("error while running the Tauri application");
}

#[cfg(test)]
mod tests {
    #[test]
    fn commands_pass_without_webview() {
        assert!(super::mls_roundtrip().starts_with("PASS"));
        assert!(super::mls_scenario().starts_with("ALL PASS"));
    }
}
