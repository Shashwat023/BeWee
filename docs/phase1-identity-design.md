# Phase 1: User identity and trusted devices

**Status:** Phase 1 Step 1 (identity core) is implemented. Step 2 local storage is implemented and validated on Windows and Android; Web storage remains pending, so Step 2 is not complete across targets. Later Phase 1 steps are not started.
**Decision record:** [AD-7](architecture-decisions.md#ad-7-user-identity-trusted-devices-and-recovery).  
**Crypto constraint:** OpenMLS remains at 0.9.2. `zeroize` is pinned to 1.9.2 so the core matches the version already required by OpenMLS when linked into the Android UniFFI workspace.

## 1. Goals and boundaries

BeWee has no central username, phone, or email directory. A user's identity is a public signing key that the user creates and shares directly with contacts. The private root signing key establishes the user's identity and authorizes their devices. Each device has its own key and can be removed independently.

This document defines the account identity, device trust, recovery, and compromise response. It does not add identity to the running web chat, define a server-side account service, or replace MLS. The existing web prototype and OpenMLS spike remain separate until a later integration step.

## 2. Identity and key model

### User identity

- On account creation, generate a random 32-byte root signing-key seed using the operating system cryptographic random number generator. Use an established Ed25519 implementation to create the signing key; do not implement signing or randomness ourselves.
- The root public key is the stable identity anchor. The app displays a fingerprint computed from a versioned, canonical encoding of the public key. The fingerprint is for comparison; the public key, not a short display string, is what signatures are verified against.
- Encode the root seed as a randomly generated 24-word recovery phrase using a maintained BIP-39 implementation. The phrase represents the root secret, so possession of it grants root-key authority. It is shown once at setup and must be stored offline.
- Store an encrypted copy of the root seed on every trusted device. Use platform-protected storage where available and require local re-authentication for sensitive operations where the platform supports it. The web target has weaker guarantees: page code can request use of a key even when direct extraction is restricted.

The root key signs device certificates and identity-management records. It is not used as the device's MLS message-signing key.

### Device identity

- Each installation independently generates a random device ID and a distinct device signing key. The ID is an app identifier, not an IMEI, serial number, MAC address, IP address, or proof of trust.
- The root key signs a versioned device certificate binding the user public-key fingerprint, device ID, device public key, and certificate version. The device key proves possession for device authentication and signs that device's MLS messages.
- The MLS credential contains the device's identity/certificate data. Because OpenMLS `BasicCredential` is only an identity byte string, BeWee must validate the root signature and device-key binding in its own authentication layer. OpenMLS does not establish which user owns a credential. [OpenMLS credentials guide](https://book.openmls.tech/user_manual/identity.html)
- The root signing key and every device signing key are stored separately. Device keys are independently generated; they are not derived from the root key.

For the root key, `ed25519-dalek` is a candidate maintained Rust implementation with key generation from a cryptographic random source. The exact crate versions and feature set must be checked when implementation begins. [Ed25519-Dalek `SigningKey` documentation](https://docs.rs/ed25519-dalek/latest/ed25519_dalek/struct.SigningKey.html)

## 3. Key lifecycle and storage

1. **Create:** generate the root seed locally; show the recovery phrase and require the user to confirm they recorded it. Generate the first device ID and device key. The root signs the first device certificate.
2. **Persist:** save the encrypted root key and device private key in separate protected entries. Prefer OS keychain/keystore-backed encryption. On platforms without an adequate protected store, use an explicit local unlock secret and a standard password-based KDF plus authenticated encryption; never store plaintext key bytes in app-managed files or logs.
3. **Use:** unlock root authority only for operations that need it, such as approving a device, revoking devices, or rotating identity. Request platform re-authentication for those operations when available. Keep root-key use out of ordinary chat message signing.
4. **Back up:** the recovery phrase is an offline backup of the root seed. It is never uploaded, included in a QR pairing request, or sent to signaling/TURN services.
5. **Delete/revoke:** deleting a device's local key does not revoke it from other devices or MLS groups. The authenticated device list and MLS removal process must both be updated.

The exact platform APIs differ. A browser cannot offer the same protection as a hardware-backed mobile keystore: a compromised web app can ask the browser to perform key operations. Treat platform storage as protection against offline disk theft, not against malicious code running in an unlocked app.

### Step 2 implementation status

The Rust core now defines a platform-independent `KeyStorage` contract with separate root and device slots. Its implementations must protect data before durable writes, authenticate before returning secret bytes, and fail closed. `UserRootKey::store/load/delete` and `DeviceSigningKey::store/load/delete` use that contract. Loaded secret buffers and serialized key records use zeroizing memory.

On Windows, `WindowsDpapiKeyStorage` protects each record with the current-user DPAPI scope and distinct optional entropy for each key slot, then writes only ciphertext under `%LOCALAPPDATA%\\BeWee\\keys`. It uses a same-directory temporary file and atomic rename for replacement. DPAPI binds records to the same Windows user on the same machine by default; it is not hardware-backed and this implementation does not prompt for a biometric or Windows Hello re-authentication on each load. The current logged-in Windows account is the access boundary. A damaged blob and a blob opened by the wrong user may produce the same protection error. [Microsoft's DPAPI documentation](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)

The Android adapter is implemented in the UniFFI host layer, not in `bewee-core`. Rust keeps the existing platform-independent `KeyStorage` contract. Kotlin implements its UniFFI callback with two distinct Android Keystore AES-256/GCM wrapping-key aliases (root and device) and two ciphertext files under `noBackupFilesDir`. Each envelope is versioned, slot-bound, uses a fresh GCM IV, and authenticates its header as additional data. Replacement uses a synced same-directory temporary file and `ATOMIC_MOVE`; unsupported atomic replacement fails closed. No ciphertext or private key is stored in ordinary preferences or logs.

Each encrypt, decrypt, and delete operation requires a per-use `BiometricPrompt` authorization bound to the actual AES-GCM `Cipher`. API 30 and later accepts strong biometrics or the device credential. API 26–29 uses strong biometrics because Android does not support a device-credential prompt with this cryptographic-object flow on those versions. Synchronous Rust calls are made from worker threads; Kotlin dispatches the prompt to the UI thread, blocks the worker for the callback, and fails closed on cancel, timeout, interruption, or Activity teardown. Plaintext is returned to Rust only after the authenticated GCM decrypt succeeds. Kotlin clears temporary byte arrays on a best-effort basis; Rust-loaded buffers use `Zeroizing<Vec<u8>>`.

The adapter never recreates a missing or invalidated wrapping key when a record exists. It reports actual Keystore security information from `KeyInfo` (StrongBox, TEE, software, or unknown on supported API levels; hardware/software only on older versions). The Nothing phone has not yet been queried in this session, so no hardware-backed claim is made. On app reinstall, device reset, Keystore invalidation, or loss of the app's local files, these device-bound records may be unrecoverable; recovery phrase support is not part of Step 2. [Android Keystore authentication controls](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder)

The WebAssembly target is configured to obtain random bytes from browser Web Crypto, but it has no persistence adapter. A browser implementation should keep a non-extractable wrapping `CryptoKey` in IndexedDB and store authenticated ciphertext for the Rust key records. Web Crypto permits non-extractable keys and serializable `CryptoKey` objects, but malicious JavaScript running in the page may still invoke permitted operations, and browser storage does not provide a reliable per-operation biometric authorization prompt. [MDN `SubtleCrypto.generateKey`](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/generateKey), [MDN `SubtleCrypto` storage guidance](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto)

## 4. Device approval and verification

### Approval flow

1. A new installation generates its own device ID and device signing key locally. It displays a pairing QR request containing only the public request material needed to identify that pending device and establish the pairing session. It contains no root private key, recovery phrase, or device private key.
2. An existing trusted device scans the request. The app shows the account fingerprint and the pending device's fingerprint/details. The user explicitly approves or rejects the request on the existing device.
3. Both devices perform fingerprint verification over the pairing transcript. The approval action is bound to the pending device public key and a fresh session, so a copied/stale QR cannot silently authorize a different key.
4. After approval, the trusted device signs the new device certificate with the user root key. The new device receives the root key through a separately protected local pairing transfer, not through a signaling server. It verifies the transferred root public key matches the approved account identity.
5. The new device is added to the trusted-device list and must be added as a member to each MLS conversation through MLS membership changes before it can read future messages.

**Never treat any of these alone as proof of identity or approval:** scanning a QR code, knowing a signaling room ID, an IP address, or receiving a server response. QR is a bootstrap/transport for a request; fingerprint comparison and explicit approval establish trust. The concrete authenticated channel and transcript format must use an established, reviewed protocol/library and must be selected before implementation.

### Contact identity verification

- Initial contact establishment exchanges the full user public key or an invite that cryptographically binds to it, over a channel the users trust.
- Both apps show a full fingerprint (with a shorter comparison form for usability). Users compare it through an independent trusted channel or in person before accepting the contact.
- The accepted public key is saved locally as the contact's identity anchor. Later device certificates are checked against it.
- A fingerprint confirms that both sides have the same key; it does not establish a legal name or prevent a user from accepting an attacker's key at first contact.

The signaling room ID only provides rendezvous. It is random, temporary routing data and is not an identity credential.

## 5. Device revocation and MLS effects

An authorized user revokes a device by marking its certificate revoked in the signed device registry and removing its MLS leaf from every affected conversation. The application must not consider revocation complete until the required MLS Remove Commit has been accepted and applied for each group.

After a group's removal commit is ordered and applied, honest devices send future MLS messages only in the resulting epoch. The removed device lacks the new epoch secret and cannot decrypt those future messages, even if it reconnects to signaling or receives ciphertext. This guarantee is conditional on every remaining sender using the committed MLS state and on commit delivery/order being consistent.

Revocation cannot erase plaintext or keys the device already received. Messages created before the removal takes effect may remain readable by that device. If the removed device was compromised, assume its prior local history and any root key copy may have been exposed.

**Important dependency:** the repository's [message-ordering proposal](message-ordering-architecture-proposal.md) is not decided or implemented. Concurrent MLS commits and offline catch-up require a consistent order. Device revocation cannot be promised across groups until the delivery/ordering design guarantees that all honest members process the same removal commit before sending new-epoch messages. Keep OpenMLS 0.9.2 unchanged; ordering is an application/service dependency, not a reason to upgrade OpenMLS.

## 6. Recovery

### Lost devices, recovery phrase retained

1. Install BeWee on a replacement device and select recovery.
2. Enter the 24-word phrase locally. The app validates the mnemonic checksum and reconstructs the same root signing key and public identity.
3. Generate a new device ID and device signing key. The restored root signs its device certificate.
4. Mark all unavailable device certificates revoked and remove those devices from every MLS group. If any old device may have been stolen, treat its local data and root-key copy as potentially exposed while the revocation commits are being applied.

The recovery phrase must remain offline and private. Anyone who obtains it can reconstruct the root key and approve devices. If every trusted device and the recovery phrase are lost, the root key cannot be reconstructed and the identity is permanently lost. BeWee has no email/phone reset path or central party that can override this.

The phrase restores identity only. It does not restore chat history or group state; those require a separate encrypted backup/sync design.

### Root key suspected or confirmed compromised

Recovery of the same root key is not a remedy for root compromise. Create a new identity with a fresh root key and recovery phrase, then:

1. Stop using the old identity for approvals and new MLS membership changes. Locally mark it compromised and revoke its known devices where possible.
2. Tell each contact about the replacement through an independently verified channel (in person, a previously trusted channel, or another agreed verification method). Show the new full fingerprint and require explicit acceptance.
3. Do not accept a notice signed only by the old root key as proof that the replacement belongs to the same person: an attacker holding the old key can forge that notice.
4. Contacts mark the old identity compromised, pin the new public key only after verification, and create fresh MLS membership under the new identity. Do not silently replace the key or trust a server-mediated redirect.
5. Treat messages and device approvals under the compromised root as potentially forged. There is no global directory to publish a universally authoritative revocation; contacts who have not received and verified the replacement may continue to trust the old key.

If the root is not compromised and the owner still controls it, a signed old-to-new transition record may help contacts connect the identities, but it is supplementary evidence only. It does not replace independent verification when compromise is suspected.

## 7. Threat model and security risks

### In scope

- A network attacker or curious/compromised signaling server tries to impersonate a device, substitute a pairing request, or replay an old request.
- A lost or stolen locked device exposes local key material.
- An attacker obtains one trusted unlocked device or its root-key copy.
- A malicious client update accesses keys through legitimate app operations.
- A revoked device attempts to read later MLS messages or rejoin using an old certificate.
- A user loses all devices or the offline recovery phrase.

### Risks and limits

| Risk | Effect | Design response and limit |
|---|---|---|
| One trusted device is compromised | Because every trusted device stores the root key, the attacker may impersonate the user, approve devices, or fork the device list. | Protect each copy with platform storage and local re-authentication; expose root operations only when needed; notify/review device approvals. If root compromise is plausible, rotate to a new identity and re-verify contacts. |
| Recovery phrase is copied or phished | Attacker reconstructs the root key even without a trusted device. | Show once, require confirmation, advise offline storage, never send it to a service. Treat phrase loss or exposure as root compromise; replace identity. |
| QR/session substitution or relay | User may approve an attacker's device if the visual comparison is skipped or pairing lacks transcript binding. | Bind approval to the exact pending public key and fresh session; require fingerprint/SAS verification and explicit approval. QR scanning alone is never trust. Pairing protocol/library and UX review remain required. |
| First-contact fingerprint is not checked | A contact may pin an attacker's key. | Explain first-contact verification and allow later fingerprint re-checks. No directory means no automatic name-to-key authority. |
| Revocation commit is delayed, forked, or skipped | Devices may disagree on group membership or continue sending to an old epoch. | Require an ordered delivery service, apply Remove Commit before new-epoch sends, detect inconsistent epoch authenticators. Current repository proposal is not implemented; this is a release-blocking dependency for claiming effective MLS revocation. |
| Old device keeps prior keys/plaintext | Revocation cannot erase already received content. | State this plainly; only future MLS epochs are protected. |
| Malicious web JavaScript | Code can ask the browser to sign or export secrets during use, depending on storage design. | Treat web as least trusted; platform-protected storage reduces at-rest risk but cannot neutralize malicious code served to an active session. |
| Total device and phrase loss | No party can prove/recreate the public identity's private key. | Permanent identity loss is the intentional consequence of avoiding a central recovery authority. |

## 8. Later implementation direction

- Add identity logic to the shared Rust core direction in AD-1, separate from the current throwaway `mls-spike` scenario. Keep the current TypeScript chat and OpenMLS spike working while the identity types and crypto operations are developed in isolation.
- Define versioned, canonical encodings for public identity, device certificate, and signed registry changes. Use standard signature and hashing libraries; never sign ambiguous ad-hoc concatenated strings.
- Add platform storage adapters behind a narrow interface. No plaintext secret logging, debug formatting, or accidental serialization of private key structs.
- Integrate the device certificate with OpenMLS credentials only after the identity verifier is defined. Pin the dependency at OpenMLS 0.9.2.
- Test key generation, certificate validation, invalid signatures, replayed/expired pairing requests, recovery round-trip, revocation ordering, and rejected old-epoch messages before enabling account features.

## 9. Step 1 implementation

The first isolated implementation is in [`crates/bewee-core`](../crates/bewee-core). It does not depend on or modify the web app, signaling server, or OpenMLS spike.

- `UserRootKey` and `DeviceSigningKey` are distinct secret-key types backed by Ed25519 signing keys. Both are generated from `rand_core`'s OS CSPRNG; temporary seed buffers are zeroized after key construction. Device signing and strict public-key verification are available as primitives; callers must domain-separate and version application messages.
- `UserIdentity` contains a version and validated 32-byte root public key. Its stable fingerprint is SHA-256 over a domain-separated, versioned public-key representation and is displayed as 64 lowercase hex characters.
- `DeviceId` is 16 random bytes from the OS CSPRNG. It is an installation label, not authentication proof.
- `DeviceCertificate` version 1 binds the user fingerprint, device ID, and separate device public key. The root key signs an unambiguous fixed-width representation with a domain separator. Verification rejects unsupported versions, invalid, weak, or non-canonical root/device public keys, certificates for another identity, and invalid signatures.
- The crate uses `ed25519-dalek` 2.2.0, `rand_core` 0.6.4, `sha2` 0.10.9, and `zeroize` 1.8.2. OpenMLS remains at 0.9.2; no OpenMLS dependency or spike file was changed.
- Unit tests cover distinct key generation, random device IDs, valid root-signed certificates, wrong identity, tampered certificate data/signatures, invalid public keys, unsupported versions, root-key mismatch, and stable fingerprints after public identity import.

Run these tests with `cargo test --manifest-path crates/bewee-core/Cargo.toml`.

### Step 1 limitations

At the end of Step 1, the identity types had no persistence or encryption. Step 2 adds the storage APIs and Windows backend below. Recovery phrase import/export, root-key transfer, pairing, a device registry, revocation, and MLS credential integration remain later work. Certificate verification proves that the root key issued a device public key; it does not prove that the current peer possesses that device private key. Those later capabilities must not be inferred from a valid certificate alone.

## 10. Step 2 implementation

The storage contract and Windows backend are in [`crates/bewee-core/src/storage.rs`](../crates/bewee-core/src/storage.rs) and [`windows_storage.rs`](../crates/bewee-core/src/windows_storage.rs). No web chat, signaling, cipher, or OpenMLS code changed.

- `KeyStorage` exposes `store_secret`, `load_secret`, and `delete_secret`, keyed by the distinct `UserRoot` and `DeviceSigning` slots. The contract requires platform protection, local authorization, atomic replacement, and zeroizing load buffers.
- Root record v1 is a fixed-format `BWRK` header, version, and 32-byte Ed25519 seed. Device record v1 is a `BWDK` header, version, 16-byte device ID, and its separate 32-byte Ed25519 seed. Both records are passed to the platform store for protection; the core has no plaintext file fallback.
- Windows DPAPI uses current-user protection and slot-specific entropy, writes only encrypted records, validates record size, and fails closed on missing, malformed, unreadable, or unauthenticated data. Deletion removes the selected record; it does not guarantee forensic erasure from SSDs, filesystem journals, or backups.
- The standalone crate uses the Step 1 Ed25519/RNG/hash dependencies. `zeroize` is now pinned to 1.9.2 to unify with the version required by OpenMLS 0.9.2 when `bewee-core` is linked into the UniFFI workspace. OpenMLS itself remains at 0.9.2. The WebAssembly target enables `getrandom`'s browser-JS backend for secure randomness.
- Tests cover save/load across storage instances, key separation, unauthorized backend failure, malformed records, missing keys, Windows DPAPI ciphertext corruption, slot swapping, replacement, and deletion. The in-memory backend is a test double only; it stores data in process memory and is not suitable for application use.

### Backup, migration, deletion, and failures

- **Backup/migration:** Windows DPAPI blobs are machine/user-bound. Android Keystore aliases are app/device-bound and the ciphertext files are excluded from Android backup in `noBackupFilesDir`; neither is a portable backup. There is no export, migration, cloud sync, or recovery phrase in Step 2. The versioned record headers make a future migration detectable; migration must read and validate old records, protect the new record, verify it can be reopened, and only then replace the prior record.
- **Deletion:** `delete` removes one key slot and reports missing records. Deleting local keys is not device revocation and does not remove that device from remote MLS groups. File deletion is not a promise of secure physical erasure.
- **Failure:** missing records, local authorization denial, protection rejection, malformed payloads, unavailable platform protection, and I/O failure are separate error outcomes where the platform can distinguish them. The core does not fall back to plaintext on any failure. Windows DPAPI may report wrong-account and damaged-record cases identically.
- **Authorization:** the Windows backend relies on DPAPI's current-user account boundary and does not add a separate prompt. Android prompts for each AES-GCM operation. Browser unlock behavior is not implemented.

### Android test app

The Android spike has a separate local key-storage panel alongside the existing OpenMLS test button. It can generate/store independent root and device keys, load either slot, deliberately corrupt the root ciphertext record, delete both slots, and report the Keystore's security level. All Rust storage calls are dispatched on worker threads.

**Automated emulator tests:** Android instrumentation passed 16/16 tests on the configured emulator. This included OpenMLS coverage, envelope/diagnostic checks, lifecycle ordering, exact authenticated-cipher identity, and a fake auth-gated cipher regression that reproduces the old pre-authentication AAD failure and verifies the corrected order. These tests validate app behavior and the simulated failure; they do not prove the physical device's Keystore behavior.

**Manual physical-device tests:** The owner reports successful testing on a Nothing A015 running Android 16. Root and device keys were created and stored independently; Android Keystore reported **TEE** for both wrapping keys. Both slots loaded after force-stop and app restart with the same identity fingerprint and device ID. Authentication cancellation was tested manually. Each slot could be accessed independently; corrupting the root record was detected without affecting the device slot; deleting both records resulted in both being reported missing. These are user-reported device results, not automated measurements. The TEE value is the security level reported by Android Keystore; no separate hardware attestation or independent verification was performed.

The emulator and phone checks validate the current adapter paths. They do not establish behavior on other Android vendors/API levels, backup/restore migration, app reinstall or OS reset recovery, every lifecycle interruption, or resistance to a compromised process while unlocked. Web storage remains unimplemented.

## 11. Decisions still required before later implementation

1. **Pairing protocol:** select a maintained, reviewed protocol/library and exact transcript (including freshness, mutual authentication, QR contents, SAS display, and protected transfer of the root key). The high-level trust rule is decided; the wire protocol is not.
2. **Mnemonic compatibility:** confirm BIP-39 is the desired 24-word encoding for the 32-byte root seed, including normalization, language, and import/export behavior. Never accept arbitrary low-entropy user-chosen words as equivalent to generated recovery material.
3. **Canonical formats and algorithms:** freeze versioned serialization, fingerprint display length/format, signature scheme, hash, and certificate expiry/renewal policy. These must remain interoperable across web, Tauri, and Android.
4. **Storage and local unlock:** Android Keystore was exercised on a Nothing A015 running Android 16; it reported TEE for both key slots and passed the manual storage checks recorded above. Implement and validate the Web Crypto/IndexedDB adapter and document browser limitations. Windows DPAPI does not provide a per-use prompt. Android behavior on other devices and OS versions remains unverified.
5. **Device-list consistency:** decide how contacts learn signed revocations and detect conflicting device lists, including what to do when the same root signs two inconsistent views.
6. **MLS removal delivery:** resolve the ordered-log/delivery-service proposal and define whether the UI reports revocation as pending until every group's Remove Commit is applied.
7. **Compromise transition UX:** decide how users verify a new identity with each contact, and what contacts see when they cannot reach the user through an independent channel.


### Android storage failure diagnostics update (2026-12-14)

The root-slot report `protected key record could not be opened` was ambiguous: the same Rust-facing error had been used for some store-side and load-side cryptographic failures. Inspection of the A015 app's `noBackupFilesDir` found no encrypted root record; the existing flow writes the record only after Keystore key acquisition, cipher initialization, authenticated prompt completion, GCM encryption, and atomic replacement. Since root storage returns an error before the device slot is attempted, the missing device key is a consequence of the root failure. The evidence rules out record loading, GCM decryption, and Rust payload validation for that run, but cannot identify which store-side operation failed because the previous implementation did not log its stage.

The Android adapter now logs fixed diagnostic codes with operation, slot, stage, and exception class only. It does not log exception messages or cryptographic bytes. Codes distinguish key invalidation, prompt cancellation/lifecycle abort, key lookup/generation, cipher initialization, encryption/decryption, GCM tag rejection, malformed record, and record I/O. The adapter preserves the original exception class for safe classification. General security exceptions during root storage no longer become the misleading “could not be opened” result; invalidated keys still fail closed and are never silently recreated. A successful BiometricPrompt callback must supply its authenticated `CryptoObject` cipher; absence is an explicit failure.

The follow-up Keystore diagnostics traverse up to eight causes and log fully qualified exception class names plus Android `KeyStoreException`'s public numeric error code, retry policy, system/transient flags, and authentication-required flag on API 33+. Unknown codes and retry policies are retained numerically and labeled unknown. Log output excludes exception messages and stack traces. Diagnostics are best-effort and do not alter the storage failure mapping or recreate keys.

The physical-device diagnostic identified `ERROR_USER_AUTHENTICATION_REQUIRED` during `STORE_ENCRYPT`, with `IllegalBlockSizeException` wrapping `KeyStoreException`. The cause was AAD being submitted to the Keystore cipher before per-use BiometricPrompt authorization. Store, load, and delete now follow `Cipher.init → CryptoObject prompt → successful authentication → returned cipher → updateAAD → doFinal`. The callback cipher must be the same object as the initialized cipher; mismatch fails closed. AES-GCM settings, per-use authentication, slot-bound AAD, and key recreation behavior were not weakened or changed. Automated regression tests cover event ordering, cipher identity, and a fake auth-gated cipher reproducing the prior cached failure.

After this fix, the owner reports that the physical A015 tests described in §10 passed, including authentication cancellation. Emulator instrumentation also passed 16/16 tests. These test classes are reported separately because fake/emulator tests cannot validate actual hardware Keystore behavior.

Instrumented tests exercise the Android envelope helper: `BWAG`, version 1, root/device slot binding, 12-byte IV, 128-bit GCM tag, and 7-byte AAD; they round-trip a Rust-compatible `BWRK` version-1 32-byte-seed payload and verify header/tag tampering rejection. The fake auth-gated cipher lifecycle tests validate the prior failure and corrected ordering. Neither these tests nor the safe diagnostics log cryptographic material. The owner has confirmed successful retesting on the A015 after the AAD ordering fix; see the physical-device results in §10.
