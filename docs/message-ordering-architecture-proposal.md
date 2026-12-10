# Message-ordering architecture: proposal

**Status:** proposal for discussion. **Nothing here is implemented or decided.** No Phase 2 work has started.
**Date:** 2026-12-10
**Builds on:** [AD-1 to AD-6 and OD-1](architecture-decisions.md), the [crypto spike](crypto-spike-results.md) (step 7, concurrent commits), and the [OpenMLS review](openmls-security-and-version-review.md).
**Source for MLS rules:** RFC 9750 (MLS architecture), sections 5.2 to 5.3, and RFC 9420.

> **Plain-language glossary**
> **MLS group:** the shared encrypted state of one conversation. Every device is a member.
> **Epoch:** a numbered version of that state. Every membership or key change creates the next epoch.
> **Commit:** the message that ends one epoch and starts the next (add a device, remove a device, rotate keys).
> **Delivery service (DS):** whatever carries MLS messages between devices. It does not need to be trusted with content.
> **Fork:** two devices believe in different "next epochs", so they can no longer read each other's messages.

---

## 1. The problem

MLS lets members send **application messages** in almost any order, but it needs **one agreed Commit per epoch**. RFC 9750 §5.2 says the group "must agree on a single MLS Commit message that ends each epoch". Proposals must also arrive before the Commit that references them.

If two devices create a Commit from the same epoch at the same time, someone has to break the tie, or the group forks. In the spike, step 7 showed what the client side looks like: one Commit wins, the loser discards its pending Commit and retries, and a stale Commit is rejected with "epoch differs".

BeWee's plan is peer-to-peer with no central chat server, so **nobody currently breaks ties**. The mailbox (AD-5) was already planned for offline delivery. This document proposes that it also becomes the **tie-breaker**, with as little trust and metadata as possible.

**What does not need ordering:** ordinary chat messages. They only need to reach each device and be processed in the right *epoch*.

## 2. Requirements and constraints

From decisions already made:

| Source | Constraint |
|---|---|
| AD-3 | No username directory. Contacts are added by invite link or QR. |
| AD-4 | Infrastructure is self-hosted and minimal: signaling, TURN, mailbox. |
| AD-5 | An encrypted mailbox arrives early (Phase 3 or 4), so offline devices work. |
| AD-6 | Threat model includes a **curious or compromised server**, and **device revocation**. |
| OD-1 | OpenMLS is the selected library. |

From the [OpenMLS review](openmls-security-and-version-review.md), design rules we must follow:

| Finding | Rule for this design |
|---|---|
| Audit S1-3 (open): in-memory group state can diverge from storage if a save fails | The device cursor and the MLS group state are saved **in one atomic transaction**. After any storage error, reload from storage and do not keep using the in-memory group. |
| Audit S0-1 (accepted risk): OpenMLS accepts unbounded extension sizes | The service and clients **enforce maximum message and extension sizes before parsing**. |
| GHSA-94v4 (fixed in 0.9.2): external commits could resurrect a removed leaf | Require OpenMLS >= 0.9.2. After any external commit, check that removed leaves are really gone. |
| GHSA-p276 (fixed in 0.9.2) | Rejected messages must not burn a sender's ratchet generation. Already true from 0.9.2. |

**Non-goals for now:** federation between different servers, large groups, anonymity networks such as Tor, and any code.

## 3. Options considered

| | A. Ordered log on the server | B. Leader device | C. Leaderless (peer to peer) | D. Blockchain or DAG consensus |
|---|---|---|---|---|
| Idea | The server appends messages to one numbered list per group; devices apply the first valid Commit per epoch | One designated device may create Commits; others only send Proposals | Devices detect conflicts themselves, tie-break by a rule, and roll back the loser | Distributed agreement on the order |
| Tie-breaking | Server order | The leader never conflicts with itself | Deterministic rule + rollback (RFC 9750 §5.2.2) | Consensus protocol |
| Works while a device is offline | ✅ (server holds the log) | ❌ if the leader is offline, **membership changes and revocation stall** | ⚠️ only among online devices | ⚠️ |
| Trust placed in the server | Low: can delay, censor or fork, but cannot read content | None | None | None |
| Forward-secrecy cost | None | None | **Real:** must keep old group state around to roll back (RFC 9750 requires deleting it soon) | Higher |
| Metadata exposure | Server sees group ID, epoch, sizes, timing, IPs | Lowest | Lowest | Public ledger (rejected in the initial doc) |
| Complexity | Low | Medium (leader election, leader loss) | **High** | Very high |
| Fits the plan already made | ✅ extends AD-5 | partly | ✅ in spirit | ❌ |

**Why not B:** revocation is the feature users most need to work when a device is lost. A design where it stalls whenever one particular device is offline is the wrong default.
**Why not C:** rolling back needs old key material, which fights forward secrecy, and RFC 9750 describes it as the harder option, aimed at systems with no server at all.
**Why not D:** already rejected in the initial document (public, persistent, correlatable).

## 4. Recommended design: an ordered log service

### 4.1 Roles

- **Log service** (new, small, self-hosted; evolves the planned mailbox): holds one append-only log per conversation. It only stores and forwards ciphertext. It does not know who is in the group.
- **Devices:** all MLS logic and all validation stay on the devices.
- **Signaling and TURN:** unchanged.

### 4.2 What goes in the log

Each entry is one opaque MLS message plus a few cleartext fields that MLS already exposes:

```
seq            assigned by the service: 1, 2, 3, ... per conversation
epoch          from the MLS message header (cleartext even for private messages)
content_type   handshake (Commit/Proposal) or application
blob           the MLS ciphertext, untouched
posted_at      for expiry
```

MLS private messages expose group ID, epoch and content type in the clear (RFC 9420), so the service can order by epoch **without** reading content.

### 4.3 The ordering rule (devices decide, the server only appends)

1. The server assigns `seq` and **never judges validity**. RFC 9750 §5.3 warns that a server which filters Commits by its own idea of the epoch can end up out of step with the group and leave it stuck.
2. Every device processes the log **strictly in `seq` order**.
3. For each epoch, the **first valid Commit in `seq` order wins**. Later Commits for the same epoch are ignored by everyone.
4. A device that creates a Commit **applies it only after seeing it in the log** (RFC 9750 §5.2.1). If another Commit came first, it discards its pending Commit, applies the winner, and decides whether to try again.
5. **Welcome messages** are posted together with their Commit. A new device uses only the Welcome whose Commit won (RFC 9750 §5.2.3).

This matches the client behaviour already proven in spike step 7.

### 4.4 Which messages use the log

Three choices, in order of simplicity. This is a **decision for you** (see §6).

| Policy | How it works | Server learns | Verdict |
|---|---|---|---|
| **P1: everything through the log** | All MLS messages go through the log; direct WebRTC is an optional fast path with the same bytes (duplicates dropped by message hash) | timing and size of every message | Simplest, most reliable |
| **P2: handshake always via the log, chat messages direct first** | Commits, Proposals and Welcomes always go through the log. A chat message goes directly (WebRTC) to online devices, and is also posted to the log only for devices that did not acknowledge within a short timeout | timing of membership changes, plus chat traffic only for offline devices | **My recommendation as the target**, closest to the "direct P2P where possible" vision |
| **P3: log only for offline devices** | Same as P2 but Commits can also go direct | least | Not recommended: Commits must have a single order, so they need the log |

P2 needs a small acknowledgement protocol between devices. It can be added on top of P1, so start with P1 and move to P2 once the basics work.

### 4.5 Addressing and access (no accounts, no directory)

- The invite or QR code carries the **service address** and a random **conversation token**. Possession of the token is the permission to append and read (a capability, in AD-3's spirit).
- Inside a group, per-device mailbox IDs can be **derived from an MLS exporter secret** that changes every epoch, so the service cannot link an old mailbox to a new one. (OpenMLS exposes exporter secrets; the return type changes between 0.9 and 0.10, see the review.)
- **One service per conversation**, named in the invite. The creator's service is used. Federation is out of scope.
- Abuse limits: per-token quotas, maximum entry size, maximum log length, expiry (see §4.7).

### 4.6 Offline devices and revocation

- Every device keeps a **cursor** (`last processed seq`) saved atomically with its MLS state (audit S1-3).
- On reconnect it fetches everything after its cursor and processes it **in order**. Chat messages must be decrypted in their own epoch, so a device that was offline for several epochs reads the log from its cursor and cannot skip ahead. (The spike's offline catch-up, step 3, already works this way.)
- **Revocation:** the Remove Commit goes through the log like any other. Devices that are offline learn about it when they next sync. The revoked device cannot read anything after the new epoch. It keeps whatever it already stored (a limit stated earlier).
- `max_past_epochs` (how many old epochs' keys are kept so late messages still decrypt) is a tuning knob: more means more tolerance for reordering, but weaker forward secrecy.

### 4.7 Retention

Entries are deleted when **every known device has acknowledged them** or after a **TTL** (proposal: 30 days for handshake entries, 7 days for chat entries). The service stores only ciphertext. This is the "temporary ciphertext storage" already accepted for AD-5.

## 5. What a malicious or broken server can do

| Attack or failure | Effect | Mitigation |
|---|---|---|
| Reads messages | Cannot: everything is MLS-encrypted | none needed |
| Learns metadata (who talks when, how much, from which IP) | Yes, partly | Pseudonymous tokens, rotating mailbox IDs, padding (MLS supports it), no accounts. **Cannot be eliminated.** |
| Drops, delays or censors messages | Availability only | Devices notice cursor gaps; with P2P (P2) chat still flows between online devices |
| **Shows different Commits to different devices (fork)** | Group silently splits | Devices **compare `epoch_authenticator` hashes** over the direct channel (RFC 9750 §5.2 says out-of-band comparison is the way to detect this). Show a "group integrity" warning on mismatch. |
| Replays or rolls back the log | Confusing state | Devices remember the highest `seq` and epoch they have seen and refuse to go back |
| Floods the log (a token holder) | Storage and DoS | Quotas and size limits, enforced before parsing (audit S0-1) |
| Group gets "stuck" after a bad Commit, or a device ends up on a forked epoch | That device cannot follow the group | Preferred: another member **re-adds** the device. OpenMLS has an opt-in `fork-resolution` feature with helpers for this (to be evaluated; we do not enable it today). Fallback: external commit, with the GHSA-94v4 checks, knowing it trusts the service's GroupInfo (RFC 9750 §5.3) |
| Service is down | New Commits blocked; chat continues over direct connections between online devices | Queue locally; retry with backoff (already implemented in the web client) |

## 6. Decisions I need from you

1. **Message path:** start with P1 and target P2, or accept P1 permanently?
2. **Who runs the service?** Each user self-hosts, or one operator runs it for everyone? This changes the trust story and the abuse limits.
3. **One service per conversation** (creator's), or per user?
4. **External commits** (a device rejoining by itself): allowed for recovery, or disabled to remove a whole class of risk?
5. **Retention:** are 30 and 7 days acceptable?
6. **Fork detection:** accept the epoch-authenticator comparison with a visible warning?
7. **Limits:** maximum devices per user (suggest 10), maximum message size.

## 7. How it fits the roadmap (nothing started)

| Phase | What changes |
|---|---|
| 2: E2EE and key management | Define the log entry format and the ordering rule. KeyPackage publication and claiming. |
| 3: Real-time messaging | Direct path plus the log service. P1 first. |
| 4: Encrypted local history | Atomic persistence of group state and cursor (audit S1-3). |
| 5: Offline delivery | Retention, acknowledgements, quotas; P2 acknowledgement protocol. |

## 8. How we would validate it before building it

A proof of concept that extends the existing spike scenario with a real in-process log service and fault injection:

- concurrent Commits (already covered), duplicate and out-of-order delivery, service restart;
- a **malicious service that forks the group**, to check the integrity warning fires;
- a crash between "Commit applied" and "state saved", to check recovery;
- oversized entries rejected before parsing.

Acceptance: every scenario ends with all honest devices on the same epoch or an explicit integrity warning, never a silent divergence.

## 9. Open risks

- A single log service is a **single point of availability**, and its metadata view is real.
- P2 adds protocol complexity (acknowledgements, timeouts).
- Cross-version behaviour (devices running different OpenMLS versions during an app rollout) is **untested**.
- Account recovery when every device is lost is still an open item from the initial document.
