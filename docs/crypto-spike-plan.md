# Crypto Spike Plan (decides OD-1)

> **Historical record.** On 2026-12-10 **OpenMLS was selected** as BeWee's crypto candidate and **vodozemac was dropped**. Its spike code was removed from `spikes/`. This plan is kept as the record of the comparison. See [architecture-decisions.md](architecture-decisions.md) (OD-1).

**Goal:** choose between OpenMLS and vodozemac using evidence from real builds, not feature lists.
**Timebox:** about 1 to 2 weeks. All spike code is throwaway and lives in `spikes/`, not in `bewee-core`.

---

## Stage 1: Build matrix
Each candidate must build **and** pass a basic encrypt/decrypt round trip on every target.

| Target | OpenMLS | vodozemac |
|---|---|---|
| Native Rust (Windows host) | | |
| WASM in a browser (Chrome + Firefox) | | |
| Tauri desktop | | |
| Android (UniFFI + Kotlin, on an emulator) | | |

Record for each cell:
- whether it built,
- any workarounds needed,
- the binary or WASM size.

If a candidate fails WASM or Android with no reasonable workaround, it is out.

## Stage 2: Multi-device scenario
Simulate this in-process first, then over two browser tabs:

1. Alice has 2 devices (A1, A2). Bob has 1 device (B1).
2. A1 enrolls A2 as a trusted device.
3. Alice and Bob exchange messages. Every device decrypts every message.
4. A2 goes offline. While it is away, 10 messages are sent through a mock mailbox. A2 comes back and catches up.
5. Alice **revokes** A2. Messages sent after that must be unreadable on A2.
6. Bob adds a second device, B2. B2 must not be able to read messages sent before it joined.

For each candidate, measure:
- how many lines of glue code we had to write for enrollment, key distribution, revocation and delivery,
- what server-side state it needs (key packages, commit ordering or a delivery service for MLS; one-time key upload for Olm),
- how it fails: what happens with out-of-order messages, lost messages, or two concurrent commits.

## Stage 3: Scorecard
| Criterion | Weight |
|---|---|
| Builds on all 4 targets | Must pass |
| Audit and maturity | High |
| Complexity of multi-device and revocation | High |
| Server-side state and metadata it exposes | High |
| Path to future group chats | Medium |
| WASM size and performance | Low |

**Output:** a short write-up that turns OD-1 into AD-7 in `architecture-decisions.md`.

---

## In parallel: walking skeleton (independent of crypto)
This work does not depend on the library choice, so it can run alongside the spike:

- Signaling server (TypeScript or Rust WebSocket, stateless, keyed by rendezvous IDs).
- A web client where two tabs connect over a WebRTC DataChannel and messages flow over it.
- Messages travel only as an opaque `bytes` payload. The crypto library plugs in once OD-1 is decided.
- A local coturn instance in Docker to test the TURN fallback.
