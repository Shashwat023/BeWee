# Android crypto test results: OpenMLS vs vodozemac

> **Historical record.** On 2026-12-10 **OpenMLS was selected** as BeWee's crypto candidate and **vodozemac was dropped**. Its spike code was removed from `spikes/`. The vodozemac results below are kept as the record of the comparison. See [architecture-decisions.md](architecture-decisions.md) (OD-1).

> The reproduce steps in §9 now build and test **OpenMLS only** (`mls-ffi`, 2 instrumented tests).

**Date:** 2026-12-10
**Goal:** gate 1 from [crypto-spike-results.md](crypto-spike-results.md): build both libraries for Android through UniFFI and run them on an emulator.
**Code:** `spikes/mls-ffi`, `spikes/olm-ffi`, `spikes/uniffi-bindgen`, `spikes/android-app`, `spikes/build-android.ps1`

> **Result:** both libraries **build for Android (arm64 + x86_64) without any code changes or workarounds**, and **pass the round-trip and the full multi-device scenario** through Kotlin on an Android 15 emulator. **OpenMLS passes the Android compatibility gate**, on the emulator **and on a real ARM64 phone** (§5b; see §6 for what is still untested).

---

## 1. Glossary (short)

| Term | Meaning |
|---|---|
| **NDK** | Android Native Development Kit: the compilers and linkers that turn Rust/C code into Android `.so` libraries |
| **ABI** | The CPU type a native library is built for. `arm64-v8a` = almost every real phone; `x86_64` = the PC emulator |
| **`.so`** | A shared native library that Android loads into the app |
| **UniFFI** | Mozilla's tool: annotate Rust functions with `#[uniffi::export]`, and it generates a Kotlin file that calls them |
| **JNA** | Java Native Access: the library the UniFFI-generated Kotlin uses to call into the `.so` |
| **cargo-ndk** | Runs `cargo build` with the right NDK linker for each Android ABI |
| **AVD / emulator** | Android Virtual Device: a virtual phone running on the PC |
| **WHPX** | Windows Hypervisor Platform: lets the emulator use hardware virtualization on a PC that runs Hyper-V |
| **Instrumented test** | A JUnit test that runs *inside* the app on the device/emulator |
| **16 KB page alignment** | Android 15+ devices may use 16 KB memory pages. Native libraries must be aligned for that, and Google Play requires it for new apps |

## 2. Toolchain (installed with approval)

| Component | Version | Location |
|---|---|---|
| Rust | 1.100.1, targets `aarch64-linux-android`, `x86_64-linux-android` | `~/.cargo` |
| VS 2026 Build Tools (C++) | MSVC 14.52 (host linker for build scripts) | `C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools` |
| JDK | Temurin 17.0.21 | `C:\Program Files\Eclipse Adoptium` |
| Android command-line tools | 24.0.0 (the new `android` CLI) | `D:\Android\Sdk` |
| Android NDK | 30.0.16248370 | `D:\Android\Sdk\ndk` |
| Android platform / build-tools | android-35 / 36.0.0 | `D:\Android\Sdk` |
| Emulator + image | 37.3.10, `android-35/google_apis/x86_64` | `D:\Android\Sdk`, AVD `bewee35` (2 GB RAM) |
| Gradle / Android Gradle Plugin | 9.9.3 / 9.5.3 (built-in Kotlin) | `D:\Android\gradle` |
| cargo-ndk / UniFFI / JNA | 4.1.2 / 0.33.0 / 5.17.0 | |

## 3. Build compatibility

| Target | OpenMLS 0.9.2 | vodozemac 0.12.0 |
|---|---|---|
| `aarch64-linux-android` (phones) | ✅ builds, no changes | ✅ builds, no changes |
| `x86_64-linux-android` (emulator) | ✅ builds, no changes | ✅ builds, no changes |
| UniFFI Kotlin bindings | ✅ generated (`uniffi/mls_ffi/mls_ffi.kt`) | ✅ generated (`uniffi/olm_ffi/olm_ffi.kt`) |
| 16 KB page alignment | ✅ all LOAD segments `0x4000` | ✅ all LOAD segments `0x4000` |
| JNA `libjnidispatch.so` alignment | ✅ `0x4000` (shared dependency) | ✅ |

**Library-specific workarounds needed: none.** Unlike WASM, OpenMLS needs no special feature on Android (the `js` feature is only for browsers).

### Errors hit and how they were fixed (all environment, none library-specific)

| Problem | Cause | Fix |
|---|---|---|
| `linker 'link.exe' not found` | The VS C++ tools had been removed from the PC. Rust needs a Windows linker for build scripts even when cross-compiling | Installed VS 2026 Build Tools (C++ workload) |
| `sdkmanager` installed only part of the packages | In command-line tools 24, `sdkmanager` is a deprecated wrapper; package names with `;` were silently skipped | Used the new CLI: `android sdk install ndk/30.0.16248370 …` (slashes) |
| First VS installer attempt exited with `1602` | The UAC prompt was cancelled | Re-ran; the prompt was approved |

## 4. Binary sizes (release, `opt-level="z"`, LTO)

These are wrapper libraries that also contain the spike code. Each one also ships with JNA's `libjnidispatch.so` (~124–172 KB per ABI).

| Library | ABI | Raw | Stripped | Stripped + gzip |
|---|---|---|---|---|
| OpenMLS (`libmls_ffi.so`) | arm64-v8a | 4,830 KB | **2,136 KB** | **1,027 KB** |
| OpenMLS | x86_64 | 4,478 KB | 2,560 KB | 1,055 KB |
| vodozemac (`libolm_ffi.so`) | arm64-v8a | 1,358 KB | **725 KB** | **365 KB** |
| vodozemac | x86_64 | 1,285 KB | 845 KB | 397 KB |

The debug test APK (both libraries, both ABIs, **unstripped**) is 13.9 MB. AGP stores native libraries **uncompressed** in the APK (so they can be loaded directly), so stripping matters for release builds.

> **Note:** UniFFI's "library mode" reads its metadata from the **unstripped** `.so` to generate Kotlin. So generate bindings from the unstripped build, and ship the stripped one.

## 5. Test results on the emulator

Emulator: AVD `bewee35`, Android 15, x86_64, WHPX acceleration, 2 GB RAM. Run with `gradle connectedDebugAndroidTest`, which ran 4 instrumented tests calling the UniFFI-generated Kotlin functions.

| Test | OpenMLS | vodozemac |
|---|---|---|
| Round-trip (encrypt → decrypt) | ✅ PASS (48 ms, including first load) | ✅ PASS (0.8 ms) |
| Full multi-device scenario | ✅ **ALL PASS**, 11/11 steps (202 ms) | ✅ **ALL PASS**, 10/10 steps (549 ms) |
| JUnit summary | `tests=4 failures=0 errors=0` | |

The scenario steps and results are **identical** to native Windows and WASM (see [crypto-spike-results.md](crypto-spike-results.md)), including:
- OpenMLS: a revoked device can't read new messages even if it skips the removal commit; concurrent commits are resolved by DS order.
- vodozemac: the stale-device-list **leak to a revoked device is reproduced on Android too** (step 5c).

Timings are from a single run on an emulator and are only indicative.

## 5b. Real ARM phone

**Device:** Nothing A015 (`Tetris`), MediaTek MT6878, **Android 16 (API 36)**, ABI `arm64-v8a` only, process arch `aarch64`, not an emulator (`ro.kernel.qemu` empty, on-screen "Emulator: false"). Memory page size on this phone is **4 KB**.

**Verification that the right code ran:** the APK installed on the phone was pulled back over adb and its SHA-256 (`C270EE20…CCF058`) matches the APK built here byte for byte.

Two independent runs, both on the phone's CPU:

| Run | How | OpenMLS round-trip | OpenMLS scenario |
|---|---|---|---|
| 1. On-screen test | Tapped "Run OpenMLS tests" in the app (screenshot provided by the project owner) | ✅ PASS, 44.6 ms | ✅ ALL PASS 11/11, 28.4 ms |
| 2. JUnit via adb | `gradle connectedDebugAndroidTest` with the phone as the only device; the phone screen was locked, which instrumented tests don't need | ✅ PASS, 33.0 ms | ✅ ALL PASS 11/11, 37.8 ms |

JUnit summary on the phone: `tests=2 failures=0 errors=0`. Timings are single runs (the first call also includes loading the library), so they are only indicative. For comparison, the x86_64 emulator took ~200–250 ms for the scenario.

**Requirement-by-requirement on the real phone**

| What you asked to verify | Scenario step | Result |
|---|---|---|
| Encryption / decryption | round-trip; step 2 (every device decrypts every other device) | ✅ |
| Multi-device messaging | steps 1, 2: enrol a second device, 3 devices exchange messages | ✅ (see caveat) |
| Offline message catch-up | step 3: device offline for 10 messages, then catches up | ✅ 10 of 10 decrypted |
| Device revocation | steps 5a, 5b: revoked device can't read new messages, even if it skips the removal commit | ✅ |
| Also | 1b unendorsed device rejected; 4 out-of-order; 6 new device can't read history; 7/7b concurrent commits | ✅ |

> **Caveat on "multi-device":** in this spike, the 3 devices (A1, A2, B1, plus B2 later) are **objects inside one app on one phone**, talking through an in-process mock server. This proves OpenMLS's logic runs correctly on real ARM hardware. It does **not** prove phone ↔ PC messaging over a real network. That needs the transport and mailbox work, which is Phase 2/3 and has not been started.

**Notes**
- Running Gradle's `connectedDebugAndroidTest` **uninstalls the app** from the phone when it finishes. The app was reinstalled from the same APK afterwards.
- The phone uses 4 KB pages, so the **16 KB page path was not exercised on-device**. The libraries are 16 KB-aligned (checked with `llvm-readelf`, §3), and Android 15+ devices with 16 KB pages remain untested.
- The debug APK carries `arm64-v8a` and `x86_64` libraries only. **32-bit ARM phones (`armeabi-v7a`) would fail to load the library.** Modern phones are 64-bit; adding `armv7-linux-androideabi` is a small change if needed.

## 6. What remains untested

- ~~Real ARM hardware~~: ✅ done on a Nothing A015 (§5b). Still untested: other phones/brands, other Android versions, **devices with 16 KB pages**, and 32-bit ARM.
- **Real multi-device over a network:** the scenario runs all devices inside one app (see §5b caveat).
- **Older Android versions:** only Android 15 was run (`minSdk` is 26 / Android 8).
- **Release builds:** R8/ProGuard shrinking needs keep-rules for JNA and the UniFFI classes, and stripped `.so` files. Not tried.
- **Persistence:** OpenMLS storage provider on disk, keys protected with the Android Keystore. Not part of this spike.
- **Real network transport:** the scenario uses an in-process mock server, as before.
- **Tauri leg** (gate 2) and **Firefox WASM**: still open from the previous spike.

## 7. Security notes

- No custom cryptography was written. The FFI crates only expose the existing spike functions, which call the audited/upstream library APIs.
- **JNA** is a broad native-call bridge. It's what UniFFI uses on Android today, so treat it as a dependency to keep updated.
- **Keys are in memory only** in this spike. Production needs OpenMLS's storage provider encrypted at rest, with the wrapping key in the **Android Keystore** (ideally hardware-backed).
- **Release builds must strip symbols** and use R8 keep-rules. Unstripped debug builds expose internal function names.
- The vodozemac revocation-leak finding (5c) is unchanged by platform: it's a design property, not an Android issue.

## 8. Comparison on Android

| | OpenMLS | vodozemac |
|---|---|---|
| Builds for arm64 + x86_64 | ✅ no changes | ✅ no changes |
| Kotlin via UniFFI | ✅ | ✅ |
| Round-trip on emulator | ✅ | ✅ |
| Multi-device scenario on emulator | ✅ 11/11 | ✅ 10/10 (leak in 5c reproduced) |
| Size, arm64 stripped + gzip | ~1.0 MB | ~0.37 MB |
| Speed | Fast enough for chat (scenario ~0.2 s) | Fast |
| Revocation guaranteed by the protocol | ✅ | ❌ depends on every sender rotating |

**Gate 1 (Android): OpenMLS PASSES.** It builds for phone and emulator ABIs, is 16 KB-aligned, is callable from Kotlin, and the round-trip plus the full scenario pass on the emulator. It also passes on a real ARM64 phone (Nothing A015, Android 16). Remaining caveats: only one phone model was tried, and the multi-device scenario runs in-process rather than across real devices.

## 9. How to reproduce

```powershell
# environment: JAVA_HOME = Temurin 17, ANDROID_HOME = D:\Android\Sdk,
# ANDROID_NDK_HOME = D:\Android\Sdk\ndk\30.0.16248370, Gradle 9.9.3 on PATH
cd spikes
.\build-android.ps1                        # builds .so files + Kotlin bindings
emulator -avd bewee35 -no-window -no-audio -gpu swiftshader_indirect
cd android-app
gradle connectedDebugAndroidTest          # 4 instrumented tests
adb logcat -d -s BeWeeSpike:I             # scenario output
```
