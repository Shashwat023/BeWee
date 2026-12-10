# Tauri (desktop) compatibility test: OpenMLS

**Date:** 2026-12-10
**Question:** does the existing OpenMLS Rust core build and work inside a Tauri desktop app (gate 2 in [crypto-spike-results.md](crypto-spike-results.md))?
**Code:** [`spikes/tauri-app`](../spikes/tauri-app)

> **Result: ✅ PASS on Windows.** The same `mls-spike` core used by the WASM and Android builds compiled into a Tauri app with **no code changes and no workarounds**. The webview called it over Tauri's IPC and the round-trip plus the full multi-device scenario passed.

---

## 1. Glossary (short)

| Term | Meaning |
|---|---|
| **Tauri** | A framework for desktop apps: a Rust backend plus the operating system's own webview for the UI (smaller than Electron, which bundles Chromium) |
| **WebView2** | Windows' built-in Edge/Chromium webview that Tauri uses on Windows. It was already installed (v158) |
| **IPC** | Inter-process communication. Here: the webview's JavaScript calling a Rust function by name (`invoke('mls_roundtrip')`) |
| **Command** | A Rust function marked `#[tauri::command]` that the webview may call |
| **Capability** | Tauri's permission file saying which windows may call which APIs |

## 2. What was built

A deliberately tiny app:

```
spikes/tauri-app/
  Cargo.toml          depends on tauri 2.13 + ../mls-spike (path dependency, the shared OpenMLS core)
  src/main.rs         5 commands: host_info, mls_roundtrip, mls_scenario, is_autotest, report_autotest
  frontend/           index.html + app.js: a button that calls the commands over IPC
  tauri.conf.json     window, strict CSP (no inline scripts), bundling disabled
  capabilities/       minimal permissions (core:default)
```

- **No new cryptography.** `main.rs` only forwards to `mls_spike::roundtrip()` and `mls_spike::scenario()`.
- **Isolated from the other builds.** The app has its own Cargo workspace and lockfile (542 packages), so Tauri's dependencies are **not** in `spikes/Cargo.lock`. The WASM, Android and native OpenMLS builds are unchanged (verified: `spikes/Cargo.toml` and `Cargo.lock` have no diff).
- **No `tauri-cli` needed.** It's a plain `cargo build`. The CLI is only needed later for installers/bundling and `tauri dev`.

## 3. Test method

1. `cargo build --release` for the Tauri app.
2. Launch the real executable with `BEWEE_SPIKE_AUTOTEST=1`. The app opens its real window, the page's JavaScript runs the tests **through Tauri IPC**, then calls `report_autotest(passed, report)`. Rust writes the report to a file and exits with code 0 (pass) or 1 (fail).
3. `cargo test --release` for a Rust-only test of the commands (no webview).

This proves the whole path: webview JS → Tauri IPC → Rust command → OpenMLS → back to JS.

## 4. Results

| Check | Result |
|---|---|
| Build | ✅ `cargo build --release`, 3 min 26 s from scratch, no errors |
| Executable size | **8.8 MB** (release, `opt-level="s"`, thin LTO, stripped, includes the whole Tauri runtime plus OpenMLS) |
| App starts and webview loads | ✅ Chromium/Edge 158 via WebView2 |
| Round-trip through IPC | ✅ PASS (3.2 ms including IPC) |
| Multi-device scenario through IPC | ✅ **ALL PASS**, 11/11 steps (15.7 ms) |
| Exit code of the automated run | ✅ 0 (whole run, launch to exit: 1.7 s) |
| Rust unit test (`cargo test --release`) | ✅ 1 passed |

The 11 steps are the same as on native, WASM and Android: enrol a second device, reject an unendorsed device, everyone decrypts everyone, offline catch-up of 10 messages, out-of-order messages, revocation (including skipping the removal commit), a new device can't read history, and concurrent commits.

## 5. Issues found

None blocking. Notes:

- The report file is UTF-8, and the em dashes in step names look garbled (`â€”`) when printed by Windows PowerShell 5.1 without `-Encoding UTF8`. That's a display issue only.
- `tauri-build` needs a Windows icon (`icons/icon.ico`) even with bundling disabled. A placeholder is included.

## 6. Limitations (not tested)

- **Only Windows 11 (x64) was tested.** macOS (WKWebView) and Linux (WebKitGTK) webviews are untested. The Rust core itself is portable, since it's the same code that runs natively, in WASM and on Android.
- **No installer / signed build.** Bundling is disabled (`bundle.active=false`); MSI/NSIS packaging, code signing and auto-update were not tried.
- **Keys are in memory only**, as in the other spikes. Storing group state and keys encrypted on disk (OS keychain via Windows DPAPI / Credential Manager) isn't covered.
- **The UI is a test harness**, not product UI. No real network transport, no WebRTC.
- **Tauri's own mobile targets** (Tauri 2 can build for Android/iOS) were not used. Android uses the UniFFI path from [android-crypto-test-results.md](android-crypto-test-results.md).
- **Security hardening** (strict command permissions per window, CSP review, webview navigation lockdown) was only done at a basic level: a strict CSP and `core:default` only.

## 7. Conclusion

**Tauri gate: ✅ PASS.** OpenMLS integrates with Tauri without changes, so one Rust core can serve the web (WASM), Android (UniFFI) and desktop (Tauri).

## 8. How to reproduce

```powershell
# PowerShell with the VS developer environment loaded (vcvars64), Rust installed
cd spikes\tauri-app
cargo build --release
$env:BEWEE_SPIKE_AUTOTEST = '1'
$env:BEWEE_SPIKE_AUTOTEST_OUT = "$PWD\report.txt"
.\target\release\bewee-tauri-spike.exe       # exit code 0 = pass; report.txt has the details
# or run it without the env vars and click "Run OpenMLS tests"
```
