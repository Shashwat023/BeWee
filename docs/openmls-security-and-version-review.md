# OpenMLS security and version review

**Date:** 2026-12-10
**Scope:** the SRLabs audit, known advisories, our dependency tree, and whether to stay on OpenMLS **0.9.2** or move to **0.10**.
**Status:** assessment only. **No dependency or working code in the repository was changed.** The upgrade test was done on a throwaway copy outside the repo.
**Related:** [architecture-decisions.md](architecture-decisions.md) (OD-1), [message-ordering-architecture-proposal.md](message-ordering-architecture-proposal.md)

---

## 1. Summary

| Question | Answer |
|---|---|
| Is there an official SRLabs audit? | **Yes.** Report v1.2, 11 March 2026, funded by the Sovereign Tech Agency, requested by Phoenix R&D (OpenMLS's maintainer). 8 findings: 0 critical, 1 high, 3 medium, 2 low, 2 informational. |
| Does 0.9.2 include the fixes? | Of the 8 findings: **4 are confirmed fixed in released code** (including the High one), **1 is a documentation fix**, **1 (S2-6) is marked fixed by the auditors but I could not confirm it independently**, and **2 are not fixed by design** (S1-3 acknowledged and open, S0-1 accepted risk). All **six** public security advisories I found for OpenMLS are fixed in 0.9.2, which is the **first** 0.9.x release with all of them. |
| Is 0.10.0 a stable release? | **No.** The latest published version is **0.10.0-rc.2** (a release candidate, 2026-12-08). There is no `0.10.0` on crates.io and no `openmls-v0.10.0` git tag. The latest **stable** release is **0.9.2**. |
| Does upgrading break anything? | In a throwaway trial on 0.10.0-rc.2: **no source changes needed**. Native tests pass, WASM passes in a browser, the Android library passes on an emulator, and Tauri compiles. |
| Recommendation | **Stay on 0.9.2 now. Migrate to 0.10.0 when the final release is published**, and before we store real group data on disk. Details and triggers in §7. |

Two corrections to the question as asked: **"0.10.0 stable" does not exist yet**, and the audit examined an **older code snapshot** than 0.9.2 (see §2.3).

## 2. The SRLabs audit

### 2.1 What it is

| | |
|---|---|
| Title | *OpenMLS Security Assurance Assessment*, "threat model and hacking assessment report" |
| Auditor | Security Research Labs (SRLabs). Team: Constantin Schwarz, Nils Ollrogge, Bruno Produit, Marc Heuse |
| Version / date | v1.2, 11 March 2026 (draft Feb 2026, final 3 Mar 2026, v1.2 adds developer comments). 41 pages, public |
| Funded by / client | Sovereign Tech Agency / Phoenix R&D |
| Code examined | `openmls`, `traits`, `basic_credential` crates **up to commit `a3402f2`, 22 October 2025** |
| Method | STRIDE threat model, security-design coverage check against RFC 9420, implementation check, static analysis, and three fuzzers (decoding, stateful, differential) |
| **Not in scope** | **crypto providers, storage providers, the example messenger and delivery service** |
| Links | [report PDF](https://blog.openmls.tech/SRL-OpenMLS_security_assurance_assessment.pdf), [OpenMLS announcement](https://blog.openmls.tech/posts/2026-05-27-independent-audit/), [Phoenix R&D write-up](https://blog.phnx.im/openmls-independent-security-audit/) |

The auditors say the code was "structured and written with a security-first approach", and most findings were denial-of-service or state-synchronisation bugs.

### 2.2 All findings and their status

"Status" is the auditors' own column. "Fixed in" is from OpenMLS's changelog and advisories. "Our replay" means I re-ran the report's proof of concept (rewritten with public APIs) against **0.9.2** in a scratch crate.

| ID | Finding | Severity | Auditor status | Fixed in | In 0.9.2? | Our replay |
|---|---|---|---|---|---|---|
| S3-7 | MAC verification accepts truncated or empty tags (membership/confirmation tags). Lets someone with a stolen signing key bypass a defence-in-depth check | **High** | Mitigated | **0.7.2 and 0.8.0** ([GHSA-8x3w-qj7j-gqhf](https://github.com/advisories/GHSA-8x3w-qj7j-gqhf)) | ✅ | not replayable (uses internal APIs). OSV reports no advisory affecting 0.9.2 |
| S2-5 | `MlsGroup::store()` does not check for a duplicate `GroupId`, so a second group can overwrite the first | Medium | Mitigated | **0.8.0** (PR #1929): creating a group with an existing ID now fails; replacing is opt-in | ✅ | ✅ second group with the same ID is rejected (`GroupAlreadyExists`) |
| S2-2 | Past-epoch messages can be verified with the wrong credential after a member is removed | Medium | Mitigated | **0.7.2** (PR #1944) | ✅ | ✅ both past-epoch messages decrypt correctly on 0.9.2 |
| S2-6 | A joiner does not check it supports every extension in the GroupContext | Medium | Mitigated | **not identifiable** in the public changelog or pull requests | ⚠️ per auditor | ⚠️ partial: the *adder* refuses (`InsufficientCapabilities`), so the report's scenario cannot be reached. The joiner-side check itself could not be observed through public APIs |
| S1-4 | Documentation of validation checks does not match the code | Low | Mitigated | documentation | n/a | n/a |
| S1-3 | State-changing group operations are not atomic with storage: if the storage provider errors, the in-memory group has already changed | Low | **Acknowledged** (open) | **not fixed**; maintainers say the application must use an atomic storage provider (for example a SQLite transaction) | ❌ **by design** | not replayed. The changelog up to 0.10 contains no change for it |
| S0-1 | Unbounded allocations: a malicious member can put a huge (e.g. 50 MiB) unknown extension in a key package and slow or crash other members | Info | **Risk accepted** | **not fixed**; maintainers say applications should check payload sizes first | ❌ **by design** | not replayed |
| S0-8 | OpenMLS is slightly stricter than RFC 9420 about proposal types supported by members being removed | Info | Mitigated | **0.8.0** (PR #1943) | ✅ | n/a |

**Reading this honestly:**
- Four findings are confirmed fixed (S3-7, S2-5, S2-2, S0-8) and one is documentation-only (S1-4). **S2-6's fix version could not be confirmed from public sources**, so I rely on the auditors' "Mitigated" plus the partial replay.
- **S1-3 and S0-1 remain by design and affect how we build BeWee** (see §2.4).
- The maintainers said in May 2026 that 7 of 8 were fixed in published releases, with the remaining "Low" one in progress. That is S1-3.

### 2.3 What the audit does *not* tell us

- It examined a snapshot from **October 2025**, before OpenMLS 0.8.0. Our 0.9.2 is a year newer and contains a lot of new code (post-quantum suites, extension drafts, targeted messages, subgroup features). **No release we can use is exactly what was audited.** The audit lowers the risk of the core protocol code, which we use; it is not a certificate for 0.9.2.
- It **excluded the crypto provider**. We use `openmls_rust_crypto`, which is built on third-party RustCrypto crates. The in-scope crates do not cover it (see §4).
- It did not cover the storage provider, the delivery service or any client app. Those are ours to build and test.
- We build with **default features only**. None of the draft, post-quantum, libcrux or fork-resolution features are enabled, which keeps us on the better-reviewed core path.

### 2.4 What S1-3 and S0-1 mean for BeWee (requirements for later phases)

| Finding | Requirement for us |
|---|---|
| S1-3 (non-atomic storage) | When we add encrypted local storage (Phase 4), save the MLS group state and our sync cursor in **one transaction**. After any storage error, **reload the group from storage** and stop using the in-memory copy. Add a crash-recovery test. |
| S0-1 (unbounded sizes) | Enforce **maximum message and key-package sizes before parsing**, on both the log/mailbox service and the client. The signaling server already limits messages to 64 KB; the mailbox needs the same. |

## 3. Public security advisories

OpenMLS publishes security advisories on GitHub. I read each one in full.

| Advisory | Severity | Problem | Affected | Fixed in | 0.9.2 affected? |
|---|---|---|---|---|---|
| [GHSA-qr9h-x63w-vqfm](https://github.com/advisories/GHSA-qr9h-x63w-vqfm) (2025-09) | Medium (CVSS 4.1) | Secret tree not persisted correctly during message processing; hurts forward secrecy if an attacker gets the stored state | up to 0.7.0 | 0.7.1 | **No** |
| [GHSA-8x3w-qj7j-gqhf](https://github.com/advisories/GHSA-8x3w-qj7j-gqhf) (2026-02) | **High** (CVSS 7.1) | Improper tag validation (= audit S3-7) | below 0.7.2 | 0.7.2 / 0.8.0 | **No** |
| GHSA-rrmv-c79f-cf5r (2026-08) | Moderate (6.5) | Out-of-bounds panic when decoding crafted messages; remote denial of service | below 0.9.0 | **0.9.0** | **No** |
| GHSA-gc79-23g3-8g52 (2026-10-08) | **High** (8.7) | Unbounded recursion decoding nested extensions can abort the process; reachable by any party that can send a message, including the delivery service | below 0.8.2 and 0.9.0 | 0.8.2 / **0.9.1** | **No** |
| GHSA-94v4-rg25-x625 (2026-10-22) | Moderate | After an external commit, a **removed member can stay in the ratchet tree** and keep receiving future secrets. Only groups accepting external commits are affected. Already-affected groups are **not repaired** by upgrading | 0.5.0 to 0.8.2, 0.9.0, 0.9.1 | 0.8.3 / **0.9.2** | **No** |
| GHSA-p276-g3f3-wwgh (2026-10-22) | Low (3.7) | A group member can make a rejected message burn another member's ratchet generation, blocking that sender for the rest of an epoch | 0.9.0, 0.9.1, below 0.8.3 | 0.8.3 / **0.9.2** | **No** |

**Consequences:**
- **0.9.2 is the minimum acceptable 0.9.x version.** 0.9.0 and 0.9.1 each still have an advisory. Never allow them (pin `>= 0.9.2`).
- **Automated scanners miss four of these.** When I checked on 2026-12-10, OSV and GitHub's curated database listed only the two oldest advisories. The four from 2026-08 to 2026-10 appear only in the project's own advisory pages and changelog. **A clean `cargo audit` is not proof that a version is safe.** We should watch the OpenMLS repository's security advisories directly.
- The project **backports security fixes to the previous minor line**: 0.8.2/0.8.3 shipped on the same days as 0.9.1/0.9.2, six to eight weeks after 0.9.0, and 0.7.2 to 0.7.4 followed 0.8.0 by up to a month. That suggests 0.9.x will keep getting fixes for a while after 0.10 is final. This is **my inference from release dates, not a published support policy**.

## 4. Dependency audit (our lockfile against OSV)

I checked every registry crate in `spikes/Cargo.lock` (254) against OSV.

| Crate (ours) | Advisory | Issue | Do we hit it? |
|---|---|---|---|
| `curve25519-dalek 4.1.3` (via `openmls_rust_crypto`, `ed25519-dalek`, `x25519-dalek`) | RUSTSEC-2026-0620 | Wrong results in the **AVX-512 backend** only (not the default one). x-only X25519 unaffected | **No.** For 4.1.x that backend needs a **nightly** compiler and an AVX-512 CPU. We build on stable, and phones are ARM. |
| `crypto-bigint 0.5.5` (via RustCrypto P-256/P-384) | RUSTSEC-2026-0387 | Timing variability in "constant-time" operations | **Not on our path.** It is compiled in, but our ciphersuite uses Ed25519/X25519, not NIST curves. Matters if we ever pick a P-256 suite. |
| `libcrux-kem 0.0.9` (via `hpke-rs-libcrux`) | RUSTSEC-2026-0330, -0331 | Panics on short hybrid (post-quantum) keys | **No.** It is in the lockfile, but `cargo tree` finds no path to it for Windows, Android or WASM, and no `libcrux_kem` symbols exist in the Android library. We use no hybrid suite. |
| `basic-toml 0.1.10` | RUSTSEC-2026-0374 | Unmaintained | Build-time only (`uniffi`'s Kotlin generator). Not shipped. |
| `proc-macro-error2 2.0.1` | RUSTSEC-2026-0173 | Unmaintained | Build-time only (a procedural macro). Not shipped. |

**With 0.10.0-rc.2** the same check on the trial lockfile (232 packages) finds **only the two build-time "unmaintained" notices**. The newer provider moves to `curve25519-dalek 5.1.0`, `ed25519-dalek 3.0.0`, `crypto-bigint 0.7.12`, `hpke-rs 0.8.2` and `libcrux-kem 0.0.12`. So 0.10 would remove three advisories we currently carry, **none of which we are exposed to today**.

## 5. OpenMLS 0.10: status and breaking changes

### 5.1 Release status

| Item | Finding |
|---|---|
| Latest published | `0.10.0-rc.1` (2026-11-23), `0.10.0-rc.2` (2026-12-08) |
| Final `0.10.0` | **Not published** (crates.io, git tags) |
| Companion crates | also pre-releases: `openmls_rust_crypto 0.7.0-rc.2`, `openmls_traits 0.7.0-rc.2`, `openmls_basic_credential 0.7.0-rc.2` |
| Still moving | The changelog's "Unreleased" section on `main` lists further **breaking** changes not in rc.2: removal of the `OpenMlsRand` trait (#2328) and new post-quantum code points (#2354) |
| Precedent | 0.9.0 went through four release candidates over about three weeks (3 to 24 Aug 2026) before the final. No date for 0.10.0 final has been announced. |
| Needs | Rust 1.94 or newer (0.9.x: 1.91). We have 1.100. |

### 5.2 Changes that matter for BeWee

| Change in 0.10 | Breaking? | Effect on us |
|---|---|---|
| Capabilities no longer carry hardcoded defaults; leaf validation stricter (#2205) | behaviour | **None in the trial** (our code unchanged). If we customise capabilities later, set them explicitly. |
| Secret exporters return `ExportedSecret<T>` (zeroized on drop) instead of `Vec<u8>` (#2202) | API | We don't use exporters yet. The ordering proposal would (mailbox IDs), so code written then must use the right type. |
| Commit rejects a leaf whose signature key duplicates another member's (#2207) | behaviour | A hardening that fits our "each device has its own key" model. Not in 0.9.2. |
| Post-quantum ciphersuite changes (#2170, #2261, #2354) | breaking, feature-gated | None: we don't enable PQ. Code points are still changing. |
| Async storage mode (#1923, feature `async`) | additive | Possibly useful for a persistent store on Android/desktop. |
| `OpenMlsRand` trait removed (#2328, **unreleased**) | API for custom providers | Matters when we write our own storage or crypto provider (Phase 4). Our spike uses the stock providers. |
| MSRV 1.91 to 1.94 | toolchain | Fine for us. CI must use Rust >= 1.94. |
| `js-test` feature removed; `js` is enough for WASM | build | We use `js` already. No change. |
| Security fixes: three advisories above | n/a | **Already in 0.9.1/0.9.2**, so they are not a reason to move. |

## 6. Upgrade trial (throwaway copy, repo untouched)

**Method:** I copied the OpenMLS spike crates (core, WASM, UniFFI/Android wrapper, Tauri app) into a scratch folder, changed **only the version numbers** in the copy (`openmls 0.10.0-rc.2` and the three companion crates at `0.7.0-rc.2`), and built and ran each target. The Android run used the emulator only. The repository was not modified.

| Area | Result on 0.10.0-rc.2 | Code changes needed |
|---|---|---|
| **Existing tests** (native) | ✅ 2 of 2 pass (round-trip and the full 11-step scenario) | none |
| **WASM** | ✅ builds. ✅ **runs in the browser**: round-trip 35 ms, scenario 38 ms, ALL PASS. Size: 1,236 KB raw, 495 KB gzip (0.9.2: 1,263 / 495) | none |
| **Android** | ✅ builds for arm64-v8a and x86_64. ✅ **instrumented tests on the emulator: 2 of 2 pass**, scenario ALL PASS | none (Kotlin bindings unchanged) |
| **Tauri** | ✅ `cargo check --release` passes (not re-run at runtime) | none |
| **Dependencies** | 254 to 232 registry packages; runtime advisories gone (§4) | n/a |

**Size comparison**, the same measurement for both versions (Android libraries built with the same flags):

| | 0.9.2 | 0.10.0-rc.2 | Change |
|---|---|---|---|
| arm64 library, raw | 4,774 KB | 4,865 KB | +1.9% |
| arm64, stripped | 2,096 KB | 2,175 KB | +3.8% |
| arm64, stripped + gzip | 993 KB | 989 KB | about 0 |
| x86_64, stripped + gzip | 1,032 KB | 1,017 KB | -1.5% |
| WASM, gzip | 495 KB | 495 KB | 0 |

**Not tested:**
- **0.9.2 and 0.10 devices talking to each other.** During a staged app rollout different platforms may briefly run different versions. The GHSA-94v4 advisory already says patched and unpatched OpenMLS clients reject each other's external commits in some cases, so this needs a real test before any production release.
- The 0.10 libraries on the **real phone** and the Tauri app at runtime.
- Persistence. Nothing is stored yet, so there is no storage-format migration to test.
- The two moving items still on `main` (`OpenMlsRand`, PQ code points).

## 7. Recommendation

**Stay on 0.9.2 for now. Plan the move to 0.10.0 once it is final.**

**Why stay now**
1. **0.9.2 is the latest stable release** and has every known advisory fix (§3). 0.10.0 is not stable. It is a two-day-old release candidate with more breaking changes still queued on `main`.
2. **Everything we validated ran on 0.9.2**: native, WASM, Android emulator, a real ARM phone, and Tauri.
3. **No security reason to rush.** The things 0.10 adds (§4, §5.2) are hardening and dependency freshness. None is a known flaw that affects us.
4. **The trial shows the move is cheap**: no source changes, tests pass everywhere. We lose little by waiting.

**Why not wait indefinitely**
- Phase 4 will start storing group state on disk, and from then on upgrades must also consider **stored-state compatibility**. The cheapest moment to move is **before that**.
- 0.9.x is the previous line once 0.10 is final. It will probably still get security backports for a while (§3), but I would not plan on it for long.

**Triggers to migrate**
1. `0.10.0` final is published on crates.io, **or**
2. an advisory is fixed only in 0.10, **or**
3. a runtime dependency advisory becomes reachable for us, **or**
4. Phase 4 (persistent storage) is about to start, whichever comes first.

**Checklist for the migration** (so it is a short task, not a project)
- Re-run the whole matrix: native, WASM in a browser, Android emulator **and** the real phone, Tauri at runtime.
- Re-read the final changelog for the two items still on `main`, and re-run the OSV check on the new lockfile.
- Run a **0.9.2 to 0.10 compatibility test** (see §6).
- Update `docs/architecture-decisions.md` (a new decision entry).

**What to do while we stay on 0.9.2** (no code change needed now)
- Keep `openmls = "0.9.2"` (this allows only 0.9.x patches) and **commit `Cargo.lock`** so builds are reproducible. Never allow 0.9.0 or 0.9.1.
- **Watch the OpenMLS repository's security advisories** (GitHub "Watch → Security alerts"), because scanners lag (§3).
- Add `cargo audit` or `cargo deny` to CI as a second line, knowing its limits.
- Do **not** build with `-C target-cpu=native` or AVX-512 flags (§4).
- When Phase 2 starts, put all OpenMLS calls behind **one small internal crate**, so a version bump touches one place. Our spike already uses only a handful of APIs.

## 8. Limits of this review

- I could not identify the fix for **S2-6** from public sources and could only partly replay it.
- I replayed three of the report's proofs of concept (S2-5, S2-2, S2-6). S3-7, S1-3 and S0-1 are not replayable through public APIs, or not worth replaying, so their status comes from the report, the advisories and the changelog.
- Advisory data is from GitHub and OSV on **2026-12-10**. New advisories can appear at any time.
- The trial used release candidates; the final 0.10.0 may differ.
- Sizes and timings are single builds and single runs.
- I did not review `openmls_rust_crypto` or the third-party crypto crates themselves.

## 9. How to reproduce

```powershell
# Advisories and lockfile check (OSV, no credentials needed)
python osv_lock.py spikes/Cargo.lock        # script used for §4: POST each crates.io package to api.osv.dev/v1/querybatch

# Upgrade trial: copy spikes/{mls-spike,mls-wasm,mls-ffi,uniffi-bindgen,tauri-app} to a scratch folder, then in the COPY:
#   openmls                  = "0.10.0-rc.2"
#   openmls_basic_credential = "0.7.0-rc.2"
#   openmls_rust_crypto      = "0.7.0-rc.2"
#   openmls_traits           = "0.7.0-rc.2"
cargo test -p mls-spike
wasm-pack build mls-wasm --release --target web
cargo ndk -t x86_64 -t arm64-v8a --platform 26 build --release -p mls-ffi
cargo check --release        # in tauri-app
```

**Sources:** SRLabs report v1.2 (PDF above); OpenMLS CHANGELOG on GitHub `main`; GitHub security advisories for `openmls/openmls`; OSV.dev records for RUSTSEC-2026-0620, -0330, -0331, -0387, -0374, -0173; crates.io version history; RFC 9750.
