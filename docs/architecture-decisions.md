# BeWee: Architecture Decisions

**Status:** Working draft, 2026-12-10
**Companion to:** `private_p2p_project_initial_documentation.md`

This file records which architecture decisions are **locked** and which are still **open**.
A locked decision can still change later, but only through a new decision entry that says why.

---

## Locked decisions

### AD-1: Shared Rust core as the target architecture
- Protocol, crypto, session and sync logic live in one Rust library (`bewee-core`).
- **Web** uses it through WASM. **Desktop** uses it through Tauri. **Android** uses it through UniFFI and Kotlin bindings.
- **Caveat:** we have to prove each target in an actual build. A library listing a target is not proof that it works there. Tauri needs its own platform integration; dropping in the UniFFI bindings is not enough.

### AD-2: Platform order
1. Web (TypeScript) prototype: two browser tabs messaging each other.
2. Desktop (Tauri).
3. Android (Kotlin).

The web client is treated as the **least-trusted** client. Its JavaScript is loaded from a server on every visit, so a compromised server could ship malicious code. Desktop and Android are the long-term trusted clients.

### AD-3: Directory-less, invite-based contacts
- There is no username or phone directory.
- Contacts are added with an invite link or a QR code that users exchange out of band.
- The signaling server only sees random rendezvous IDs that rotate. It never sees real identities.

### AD-4: Self-hosted infrastructure
| Component | Role | What it sees |
|---|---|---|
| Signaling (WebSocket) | Exchanges SDP and ICE so peers can find each other | Rendezvous IDs, IPs, timing |
| TURN (coturn) | **Transport relay**, used only when a direct connection fails | Ciphertext, IPs, timing, volume |
| Mailbox | **Persistent ciphertext storage** for offline delivery, with a TTL | Ciphertext, recipient mailbox ID, size, timing |

TURN and the mailbox are different things:
- TURN relays traffic in transit and stores nothing.
- The mailbox does store data. Choosing it means accepting that some encrypted data and metadata will exist on a server for a limited time.

### AD-5: Offline delivery is pulled earlier
The encrypted mailbox moves from Phase 5 to Phase 3 or 4. Without it, real users can't message someone who is offline, and two devices of the same user can't sync unless both are online at the same time.

### AD-6: MVP threat model (starting point)
**In scope:**
- Network attackers (passive and active).
- A curious or compromised signaling, TURN or mailbox server.
- A stolen device that is locked.
- **A malicious or compromised client update.** This covers supply chain risk, the web JS serving risk, and update signing.
- **Device revocation.** A revoked device must not be able to read new messages.

**Out of scope for MVP:**
- A compromised device that is unlocked.
- A malicious recipient (screenshots, copying).
- Global passive adversaries doing metadata or traffic analysis.

### AD-7: User identity, trusted devices, and recovery
**Status: identity core plus Windows and Android local key storage implemented and validated; Web storage and remaining Phase 1 work are pending.** Step 2 is not complete across targets until Web storage is implemented and validated. The detailed design, platform limits, and implementation details are in [phase1-identity-design.md](phase1-identity-design.md).

- A user identity is a locally generated cryptographic root signing key pair. Its public key, represented by a fingerprint, is the identity anchor; there is no central username, phone, or email directory.
- Each installation has a distinct device identifier and device signing key. The device key is separate from the user root key. The root key signs a versioned certificate binding the device public key and identifier to the user identity.
- The encrypted root signing key is available on every trusted device, protected by platform secure storage where available. Sensitive operations, especially device approval, revocation, and identity rotation, require local re-authentication where the platform supports it. A compromise of any trusted device may compromise the account root and therefore the whole account.
- Adding a device requires explicit approval on an existing trusted device through a QR-assisted pairing flow with fingerprint verification. Scanning a QR code, knowing a signaling room ID, or receiving a server response is never sufficient proof of identity or approval.
- A trusted device can revoke another device. Revocation must be reflected in each affected MLS conversation by an ordered Remove Commit. Once that commit is applied, honest members send future messages only in the new epoch; the revoked device cannot decrypt those future MLS messages. Previously received or stored data cannot be recalled. The ordering and delivery mechanism remains a prerequisite and is not implemented by this decision.
- Recovery uses a randomly generated recovery phrase/secret stored offline by the user to restore the same root identity on a replacement device. No email- or phone-based recovery is included. Losing every trusted device and the recovery secret means permanent identity loss.
- If the root key is suspected compromised, the account must be treated as compromised. The owner creates a new identity, tells contacts through a separately verified channel, and each contact explicitly accepts the new public key/fingerprint. A signature from the compromised key alone is not sufficient proof of the replacement identity. Contacts stop trusting the old identity and establish fresh MLS membership under the new identity; old identity and prior data are not silently migrated.

This decision selects the identity model and recovery policy. Windows key storage uses current-user DPAPI. Android storage uses separate per-slot AES-GCM wrapping keys in Android Keystore and ciphertext files under `noBackupFilesDir`, with per-use biometric/device-credential authentication (device credential is supported for the crypto-object flow on API 30+). For each store, load, and delete, the adapter initializes a cipher, authenticates that cipher through `BiometricPrompt.CryptoObject`, then applies slot-bound AAD and performs the operation using the exact cipher returned by the successful callback. It fails closed on cancellation, cipher mismatch, missing/invalidated keys, or malformed records and never silently recreates a key. The physical Nothing A015 (Android 16) tests passed as recorded in the design document; Android Keystore reported TEE for both slots. This is the platform-reported security level, not a separate hardware attestation. Automated emulator tests passed 16/16, including lifecycle-order and fake auth-gated cipher regression coverage; emulator results do not independently validate the phone's Keystore. Web Crypto storage remains unimplemented, so Step 2 is not complete across targets. The QR handshake transcript, recovery phrase encoding/envelope format, and ordered service required for reliable MLS removal are also open. OpenMLS remains pinned at 0.9.2.

---

## Open decisions

### OD-1: E2EE protocol and library: **OpenMLS selected candidate** (not finally locked)

**Decision (2026-12-10):** **OpenMLS** is BeWee's selected crypto engine candidate. **vodozemac has been dropped**, and its spike code was removed from the repository. Reasons:
- MLS enforces revocation and rekeying in the protocol. With vodozemac, a sender with a stale device list leaked to a revoked device; this reproduced on native, WASM and Android.
- MLS supports groups natively.
- OpenMLS passed the Android gate.

**Gates still open before OpenMLS is finally locked:**
- ~~Tauri leg~~ ✅ passed on Windows ([tauri-crypto-test-results.md](tauri-crypto-test-results.md))
- the commit-ordering / delivery-service design: **proposal written**, awaiting decisions ([message-ordering-architecture-proposal.md](message-ordering-architecture-proposal.md))
- ~~the OpenMLS audit and maturity check (0.9 vs 0.10)~~ ✅ done: stay on **0.9.2** for now (0.10.0 is only a release candidate) and migrate to 0.10.0 when it is final; see [openmls-security-and-version-review.md](openmls-security-and-version-review.md)
- ~~a run on a real ARM phone~~ ✅ passed on a Nothing A015, Android 16 ([android-crypto-test-results.md](android-crypto-test-results.md), §5b)

The comparison history follows.

**Candidates:**
- **OpenMLS** (IETF MLS, RFC 9420)
  - Designed for two or more clients, with asynchronous membership changes.
  - Prototype this one first.
- **vodozemac** (Olm / Double Ratchet)
  - Has a security audit with no significant findings.
  - A mature 1:1 model.

**Important correction:** MLS does **not** solve multi-device by itself. With either library we still have to design:
- per-device identity and credentials,
- device enrollment and authorization by an existing trusted device,
- key package distribution (who hosts it, and how it is authenticated),
- revocation, and what it does to existing sessions and group state,
- message delivery and ordering (for MLS, commit ordering and a delivery service).

**How we decide:** by running the crypto spike in `crypto-spike-plan.md`. Feature lists alone are not enough to decide.

**Status (2026-12-10):** Stage 2 and the native + WASM legs of Stage 1 are done. Both libraries passed. The recommendation leans towards **OpenMLS**, because revocation and rekeying are enforced by the protocol, while vodozemac leaked to a revoked device when a sender's device list was stale. It is still conditional on the Android and Tauri legs, an ordering (DS) design, and an audit check. See [crypto-spike-results.md](crypto-spike-results.md).

**Update (2026-12-10): the Android leg passed.** OpenMLS and vodozemac both built for arm64 + x86_64 and passed the full scenario through Kotlin on an Android 15 emulator ([android-crypto-test-results.md](android-crypto-test-results.md)). Still open: the Tauri leg, the ordering design, and the audit check.

### Other open items (from the initial doc)
- The exact QR pairing protocol and its verification UX.
- The exact recovery phrase encoding and encrypted recovery backup format.
- Web Crypto/IndexedDB storage adapter and browser security limitations remain unimplemented and unvalidated. Android A015 physical tests passed, but other Android devices and OS versions remain unverified.
- The ordered delivery/commit service needed to reliably apply device removal across MLS conversations (see [message-ordering-architecture-proposal.md](message-ordering-architecture-proposal.md)).
- The active-device viewing lock policy. Proposed: defer it to Phase 4 as a UX deterrent, not a security guarantee.
- Sync protocol details: message IDs, ordering, acknowledgements, conflict handling.
