# Crypto spike results: OpenMLS vs vodozemac

> **Historical record.** On 2026-12-10 **OpenMLS was selected** as BeWee's crypto candidate and **vodozemac was dropped**. Its spike code was removed from `spikes/`. The vodozemac results below are kept as the record of the comparison. See [architecture-decisions.md](architecture-decisions.md) (OD-1).

**Date:** 2026-12-10
**Plan:** [crypto-spike-plan.md](crypto-spike-plan.md)
**Code:** [`spikes/`](../spikes) (throwaway, not part of the product)

| | OpenMLS | vodozemac |
|---|---|---|
| Version tested | `openmls 0.9.2` (latest stable; 0.10 is still a release candidate), `openmls_rust_crypto 0.6`, ciphersuite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` | `vodozemac 0.12.0`, Olm + Megolm `SessionConfig::version_1()` |
| Model | One MLS group per conversation, **every device is a leaf** | Matrix-style: pairwise **Olm** between devices; each device has an outbound **Megolm** session whose key is shared with every member device over Olm |

> **Update (2026-12-10): the Android and Tauri legs have since been run and passed** (see [android-crypto-test-results.md](android-crypto-test-results.md) and [tauri-crypto-test-results.md](tauri-crypto-test-results.md)). The status below is the original status at the time of this spike.
>
> **Status: partial.** Stage 2 is complete, and Stage 1 is complete for native and WASM. The **Tauri and Android legs were not run** (no Android SDK on this machine; Tauri was deferred). OD-1 stays open until at least the Android leg passes.

---

## Stage 1: build matrix

| Target | OpenMLS | vodozemac |
|---|---|---|
| Native Rust (Windows, MSVC) | ✅ builds, round-trip passes | ✅ builds, round-trip passes |
| WASM in a browser (Chromium-based) | ✅ needs the `openmls` **`js` feature** (randomness + clock) | ✅ no library changes |
| WASM in Firefox | ⏳ not run | ⏳ not run |
| Tauri desktop | ⏳ not run | ⏳ not run |
| Android (UniFFI + Kotlin, emulator) | ⏳ not run (no SDK/NDK installed) | ⏳ not run |

**WASM size** (release, `opt-level="z"`, LTO, wasm-opt; each wrapper also contains our spike code):

| | Raw | gzip |
|---|---|---|
| OpenMLS | 1,263 KB | **493 KB** |
| vodozemac | 258 KB | **127 KB** |

**Runtime in the browser** (whole Stage 2 scenario, a single run, so only indicative): OpenMLS 120 ms, vodozemac 133 ms. Both are negligible for 1:1 chat.

**Workarounds needed** (both libraries):
- `getrandom` must be told to use the browser's crypto API on `wasm32-unknown-unknown`. We set the 0.2 `js` and 0.4 `wasm_js` features plus the `getrandom_backend="wasm_js"` cfg in `spikes/.cargo/config.toml`.
- Machine setup, not library-specific: Rust MSVC needs the Windows SDK, and Git Bash's `link` shadows MSVC's `link.exe`. Build from PowerShell with `vcvars64` loaded.

---

## Stage 2: multi-device scenario

Both libraries were run on the same storyline, natively **and** in the browser, with identical results.

| # | Step | OpenMLS | vodozemac |
|---|---|---|---|
| 0 | A1 ↔ B1 conversation | ✅ | ✅ |
| 1 | A1 enrolls A2; B1 verifies that A2 really belongs to Alice | ✅ | ✅ |
| 1b | A device without a valid endorsement is rejected | ✅ | ✅ |
| 2 | Every device decrypts every other device | ✅ | ✅ |
| 3 | A2 offline for 10 messages, then catches up | ✅ | ✅ |
| 4 | Out-of-order delivery (message 2 before message 1) | ✅ (within an epoch) | ✅ |
| 5 | Revoked A2 can't read new messages | ✅ **enforced by the protocol**: new epoch keys. Even if A2 skips the removal commit it fails ("epoch differs") | ✅ **only if every sender rotates** its Megolm session |
| 5c | Risk check: a sender with a stale device list | n/a (not possible: you can't encrypt to the new epoch with A2 still in it) | ⚠️ **Leak reproduced**: a sender that hadn't refreshed the device list kept using a session A2 already had, and **A2 read the message** |
| 6 | New device B2 can't read history, can read new messages | ✅ | ✅ (keys shared at the current ratchet index) |
| 7 | Concurrent changes | ✅ with glue: the DS orders the commits; the loser must `clear_pending_commit` and redo its change; a stale commit is rejected ("epoch differs") | ✅ no conflict concept at all |

### Glue code we had to write (Plan: "how much glue")

Non-blank, non-comment lines in `spikes/*-spike/src/lib.rs`:

| | OpenMLS | vodozemac |
|---|---|---|
| Glue (identity, endorsements, mock server, device logic) | **191** | **253** |
| Scenario/test code | 146 | 136 |

What the glue does:

| Concern | OpenMLS | vodozemac |
|---|---|---|
| "Which **user** owns this device?" | Our own endorsement: the user key signs the device's credential and signature key. MLS `BasicCredential` is just bytes. | Same, plus a **signed per-user device list** (needed to know *who* to share keys with) |
| Key distribution | KeyPackages (one per add) + Welcome | One-time keys (claim API) + to-device queues + Megolm key sharing |
| Membership change | One Add/Remove commit; the protocol rekeys everyone | **Our policy:** detect removals, rotate the outbound session, re-share. This is easy to get wrong (see 5c) |
| Ordering | **Required:** handshake messages need a total order per group | Not required |
| Routing | Single group per conversation | Map `session_id → inbound session`; also handle multiple Olm sessions per peer ("session race") |

### Server-side state each one needs

| | OpenMLS | vodozemac |
|---|---|---|
| Key material | KeyPackages (single-use) per device | Identity keys + a pool of one-time keys per device (single-use) |
| Messages | **Ordered** per-group log (commits *and* app messages); clients keep a cursor | Room log (any order) + per-device to-device queues |
| Coordination | **Must serialize commits**: the server (or someone) decides which commit wins an epoch | None |
| Metadata the server sees | Group ID, epoch, sender leaf (unless app messages use `PrivateMessage` only), message sizes and timing | Device→device fan-out pattern (who shares keys with whom), session IDs, sizes and timing |

### How they fail

| Failure | OpenMLS | vodozemac |
|---|---|---|
| Lost / out-of-order **app** messages | Tolerated within an epoch (sender ratchet window, configurable) | Tolerated (Megolm is indexed) |
| Lost / reordered **commit** | ❌ The device is stuck in an old epoch until it gets the missing commit. It needs reliable, ordered delivery from the DS | n/a |
| Two devices change membership at once | One commit wins and the other must be redone (tested) | No conflict |
| Sender forgets to rotate after revocation | Impossible (rekey is part of the commit) | ⚠️ Silent leak to the revoked device (tested) |
| Revoked device keeps old ciphertext | It can still read **past** messages it already had keys for (same in both) | same |

---

## Stage 3: scorecard

Weights from the plan. Scores are 1–5 (5 = best for BeWee).

| Criterion | Weight | OpenMLS | vodozemac | Notes |
|---|---|---|---|---|
| Builds on all 4 targets | **Must pass** | ⏳ 2/4 verified | ⏳ 2/4 verified | Android + Tauri pending for both |
| Audit & maturity | High | 3 | 4 | vodozemac has a published security audit and production use in Matrix clients. OpenMLS: audit status **not verified in this spike**; the 0.9 → 0.10 API is still moving |
| Multi-device & revocation complexity | High | **5** | 2 | MLS makes revocation and post-compromise rekeying a protocol guarantee. Olm/Megolm leaves rotation to every sender, and we reproduced a leak |
| Server state & metadata | High | 3 | 3 | MLS needs an **ordering** server (stronger role, and in the critical path for membership changes). Olm needs a one-time-key store and to-device queues, and its fan-out reveals the device graph |
| Path to group chats | Medium | **5** | 3 | MLS scales to large groups (log-size rekeying), and the same model serves 1:1 and groups |
| Fit with "P2P when both online" | (added) | 3 | **4** | App messages can go P2P with either. MLS commits still need a single orderer, so the mailbox server (AD-5) becomes mandatory for membership changes |
| WASM size & performance | Low | 2 | **5** | 493 KB vs 127 KB gzip; both are fast |

**Weighted reading:** OpenMLS wins on the things that are hardest to get right later (revocation, multi-device, groups). vodozemac wins on maturity, size and P2P-friendliness.

---

## Recommendation (for discussion, not locked)

**Lean towards OpenMLS**, provided it passes the remaining gates:

1. ✅ **Android leg (must pass): PASSED on 2026-12-10** (emulator, and later a real ARM64 phone, a Nothing A015 on Android 16). Both libraries were built for arm64 + x86_64 and the full scenario ran through Kotlin/UniFFI on an Android 15 emulator. See [android-crypto-test-results.md](android-crypto-test-results.md). Original gate: build `openmls` through UniFFI for `aarch64-linux-android` and run the round-trip on an emulator. Same for vodozemac, so the comparison stays fair.
2. ✅ **Tauri leg: PASSED on 2026-12-10.** Original gate: the native build already works on Windows; confirm it inside a Tauri command. See [tauri-crypto-test-results.md](tauri-crypto-test-results.md).
3. **Ordering design:** accept that the encrypted mailbox / DS (AD-5) is also the **commit sequencer** for each conversation. App messages can still flow P2P over WebRTC within an epoch. Write this down as a new architecture decision.
4. **Audit and maturity check:** find out the current audit status of OpenMLS. Decide whether to target 0.9 or wait for 0.10 final.

Why not vodozemac, despite the audit: the leak in 5c is a *design-level* property. Every BeWee client, on every platform, would have to get rotation exactly right forever. With MLS that guarantee lives in the protocol. If OpenMLS fails gate 1 or 4, vodozemac is a solid fallback, but it would need a hardened rotation layer and tests for it.

## Not covered by this spike
- Persistence: OpenMLS storage provider, vodozemac pickles, encrypted at rest.
- A real network transport: the spike uses an in-process mock server.
- A true Olm "session race" (both sides creating sessions simultaneously). The code handles multiple sessions per peer, but the scenario didn't trigger a real race.
- Account recovery, key backup, and safety-number / QR verification UX.
- Firefox / Safari WASM.

## How to reproduce

```powershell
# Native (from PowerShell, with the VS developer environment loaded: vcvars64)
cd spikes
cargo test -p mls-spike -p olm-spike -- --nocapture

# WASM
wasm-pack build mls-wasm --release --target web --out-dir ..\pkg\mls
wasm-pack build olm-wasm --release --target web --out-dir ..\pkg\olm
python -m http.server 8090 --bind 127.0.0.1
# open http://127.0.0.1:8090/browser/index.html
```
