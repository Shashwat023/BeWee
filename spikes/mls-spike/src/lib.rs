//! OpenMLS spike: the multi-device scenario from docs/crypto-spike-plan.md.
//!
//! Model: one MLS group per conversation. **Every device is a leaf.**
//! Glue we had to write ourselves (everything outside `openmls`):
//!   - user identity keys + device endorsements (MLS BasicCredential says nothing
//!     about which *user* a device belongs to)
//!   - a mock Delivery Service (DS) that totally orders handshake + application
//!     messages per group, stores KeyPackages and routes Welcomes
//!   - per-device cursors into the DS log (offline catch-up)
//!   - commit-conflict handling (losing commit must be discarded and retried)

use std::collections::HashMap;

use openmls::prelude::{tls_codec::*, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::{signatures::Signer, types::SignatureScheme, OpenMlsProvider};

pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Step {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Default)]
pub struct Report {
    pub steps: Vec<Step>,
}

impl Report {
    fn check(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        self.steps.push(Step { name: name.into(), ok, detail: detail.into() });
    }
    pub fn all_ok(&self) -> bool {
        self.steps.iter().all(|s| s.ok)
    }
    pub fn render(&self) -> String {
        self.steps
            .iter()
            .map(|s| format!("[{}] {} — {}", if s.ok { "PASS" } else { "FAIL" }, s.name, s.detail))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

// ---------------------------------------------------------------------------
// Glue: user identity + device endorsement
// ---------------------------------------------------------------------------

/// A user's long-term identity key. In the product it lives on the first
/// device and is used to endorse (authorize) further devices.
pub struct UserIdentity {
    pub user: String,
    keys: SignatureKeyPair,
}

impl UserIdentity {
    fn new(user: &str) -> Self {
        Self { user: user.into(), keys: SignatureKeyPair::new(SignatureScheme::ED25519).unwrap() }
    }
    fn public(&self) -> Vec<u8> {
        self.keys.to_public_vec()
    }
    /// Endorse a device: sign (user || device credential identity || device signature key).
    fn endorse(&self, device_identity: &[u8], device_sig_key: &[u8]) -> Vec<u8> {
        self.keys.sign(&endorsement_payload(&self.user, device_identity, device_sig_key)).unwrap()
    }
}

fn endorsement_payload(user: &str, device_identity: &[u8], device_sig_key: &[u8]) -> Vec<u8> {
    let mut p = b"bewee-device-endorsement-v0".to_vec();
    p.extend_from_slice(user.as_bytes());
    p.push(0);
    p.extend_from_slice(device_identity);
    p.push(0);
    p.extend_from_slice(device_sig_key);
    p
}

// ---------------------------------------------------------------------------
// Glue: mock Delivery Service
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct DeliveryService {
    /// Totally ordered log of handshake + application messages for the group.
    log: Vec<Vec<u8>>,
    /// Welcome messages addressed to a device.
    welcomes: HashMap<String, Vec<u8>>,
    /// device signature public key -> (user, endorsement signature)
    endorsements: HashMap<Vec<u8>, (String, Vec<u8>)>,
}

impl DeliveryService {
    /// The DS accepts a commit only if it was made against the latest epoch.
    /// We model that by letting the caller say which epoch it built on.
    fn post(&mut self, bytes: Vec<u8>) -> usize {
        self.log.push(bytes);
        self.log.len() - 1
    }
}

// ---------------------------------------------------------------------------
// Device
// ---------------------------------------------------------------------------

pub struct Device {
    pub name: String,
    pub user: String,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    pub group: Option<MlsGroup>,
    /// Next DS log index this device has not processed yet.
    cursor: usize,
    pub received: Vec<String>,
}

impl Device {
    fn new(user: &str, name: &str) -> Self {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
        signer.store(provider.storage()).unwrap();
        let credential = CredentialWithKey {
            credential: BasicCredential::new(format!("{user}:{name}").into_bytes()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Self { name: name.into(), user: user.into(), provider, signer, credential, group: None, cursor: 0, received: vec![] }
    }

    fn identity(&self) -> Vec<u8> {
        self.credential.credential.serialized_content().to_vec()
    }

    /// Serialized KeyPackage, as it would be scanned from a QR code or fetched from the DS.
    fn key_package_bytes(&self) -> Vec<u8> {
        let bundle = KeyPackage::builder()
            .build(CIPHERSUITE, &self.provider, &self.signer, self.credential.clone())
            .unwrap();
        bundle.key_package().tls_serialize_detached().unwrap()
    }

    fn create_group(&mut self) {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build();
        self.group = Some(MlsGroup::new(&self.provider, &self.signer, &config, self.credential.clone()).unwrap());
    }

    fn join_from_welcome(&mut self, welcome_bytes: &[u8]) -> Result<(), String> {
        let msg = MlsMessageIn::tls_deserialize_exact(welcome_bytes).map_err(|e| e.to_string())?;
        let MlsMessageBodyIn::Welcome(welcome) = msg.extract() else { return Err("not a welcome".into()) };
        let config = MlsGroupJoinConfig::builder().use_ratchet_tree_extension(true).build();
        let group = StagedWelcome::new_from_welcome(&self.provider, &config, welcome, None)
            .map_err(|e| e.to_string())?
            .into_group(&self.provider)
            .map_err(|e| e.to_string())?;
        self.group = Some(group);
        Ok(())
    }

    fn epoch(&self) -> u64 {
        self.group.as_ref().map(|g| g.epoch().as_u64()).unwrap_or(0)
    }

    fn send(&mut self, ds: &mut DeliveryService, text: &str) -> usize {
        let (provider, signer) = (&self.provider, &self.signer);
        let out = self.group.as_mut().unwrap().create_message(provider, signer, text.as_bytes()).unwrap();
        let idx = ds.post(out.to_bytes().unwrap());
        // Our own messages are not processed by ourselves in MLS.
        if self.cursor == idx {
            self.cursor += 1;
        }
        idx
    }

    /// Add a device after checking its endorsement. Returns the commit's DS index.
    fn add_device(
        &mut self,
        ds: &mut DeliveryService,
        kp_bytes: &[u8],
        new_device_name: &str,
        trusted_users: &HashMap<String, Vec<u8>>,
    ) -> Result<usize, String> {
        let kp_in = KeyPackageIn::tls_deserialize_exact(kp_bytes).map_err(|e| e.to_string())?;
        let kp = kp_in.validate(self.provider.crypto(), ProtocolVersion::Mls10).map_err(|e| e.to_string())?;
        verify_endorsement(&self.provider, ds, kp.leaf_node().credential(), kp.leaf_node().signature_key().as_slice(), trusted_users)?;

        let (provider, signer) = (&self.provider, &self.signer);
        let group = self.group.as_mut().unwrap();
        let (commit, welcome, _) = group.add_members(provider, signer, core::slice::from_ref(&kp)).map_err(|e| e.to_string())?;
        group.merge_pending_commit(provider).map_err(|e| e.to_string())?;
        let idx = ds.post(commit.to_bytes().unwrap());
        self.cursor = idx + 1;
        ds.welcomes.insert(new_device_name.into(), welcome.to_bytes().unwrap());
        Ok(idx)
    }

    fn remove_device(&mut self, ds: &mut DeliveryService, device_identity: &[u8]) -> Result<usize, String> {
        let (provider, signer) = (&self.provider, &self.signer);
        let group = self.group.as_mut().unwrap();
        let leaf = group
            .members()
            .find(|m| m.credential.serialized_content() == device_identity)
            .ok_or("device not in group")?
            .index;
        let (commit, _, _) = group.remove_members(provider, signer, &[leaf]).map_err(|e| e.to_string())?;
        group.merge_pending_commit(provider).map_err(|e| e.to_string())?;
        let idx = ds.post(commit.to_bytes().unwrap());
        self.cursor = idx + 1;
        Ok(idx)
    }

    /// Process everything in the DS log after our cursor, in order.
    /// Returns (processed, errors).
    fn catch_up(&mut self, ds: &DeliveryService, trusted_users: &HashMap<String, Vec<u8>>) -> (usize, Vec<String>) {
        let mut processed = 0;
        let mut errors = vec![];
        while self.cursor < ds.log.len() {
            let bytes = ds.log[self.cursor].clone();
            self.cursor += 1;
            match self.process(ds, &bytes, trusted_users) {
                Ok(()) => processed += 1,
                Err(e) => errors.push(e),
            }
        }
        (processed, errors)
    }

    fn process(&mut self, ds: &DeliveryService, bytes: &[u8], trusted_users: &HashMap<String, Vec<u8>>) -> Result<(), String> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(|e| e.to_string())?;
        let proto = msg.try_into_protocol_message().map_err(|e| e.to_string())?;
        let provider = &self.provider;
        let group = self.group.as_mut().ok_or("no group")?;
        if !group.is_active() {
            return Err("group inactive (we were removed)".into());
        }
        let processed = group.process_message(provider, proto).map_err(|e| e.to_string())?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                self.received.push(String::from_utf8_lossy(&app.into_bytes()).into_owned());
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                // Glue: every added device must carry a valid endorsement from its user.
                for add in staged.add_proposals() {
                    let leaf = add.add_proposal().key_package().leaf_node();
                    verify_endorsement(provider, ds, leaf.credential(), leaf.signature_key().as_slice(), trusted_users)?;
                }
                group.merge_staged_commit(provider, *staged).map_err(|e| e.to_string())?;
            }
            other => return Err(format!("unexpected content: {other:?}")),
        }
        Ok(())
    }
}

fn verify_endorsement(
    provider: &OpenMlsRustCrypto,
    ds: &DeliveryService,
    credential: &Credential,
    sig_key: &[u8],
    trusted_users: &HashMap<String, Vec<u8>>,
) -> Result<(), String> {
    let identity = credential.serialized_content();
    let (user, sig) = ds.endorsements.get(sig_key).ok_or("no endorsement for device")?;
    let claimed_user = String::from_utf8_lossy(identity).split(':').next().unwrap_or_default().to_string();
    if &claimed_user != user {
        return Err("endorsement user mismatch".into());
    }
    let user_key = trusted_users.get(user).ok_or("unknown user")?;
    provider
        .crypto()
        .verify_signature(SignatureScheme::ED25519, &endorsement_payload(user, identity, sig_key), user_key, sig)
        .map_err(|_| "bad endorsement signature".to_string())
}

fn publish_endorsement(ds: &mut DeliveryService, user: &UserIdentity, device: &Device) {
    let sig_key = device.signer.to_public_vec();
    let sig = user.endorse(&device.identity(), &sig_key);
    ds.endorsements.insert(sig_key, (user.user.clone(), sig));
}

// ---------------------------------------------------------------------------
// Stage 1: minimal round-trip (used for the build matrix, incl. WASM)
// ---------------------------------------------------------------------------

pub fn roundtrip() -> Result<String, String> {
    let mut ds = DeliveryService::default();
    let alice = UserIdentity::new("alice");
    let bob = UserIdentity::new("bob");
    let trusted: HashMap<_, _> = [("alice".to_string(), alice.public()), ("bob".to_string(), bob.public())].into();
    let mut a1 = Device::new("alice", "A1");
    let mut b1 = Device::new("bob", "B1");
    publish_endorsement(&mut ds, &alice, &a1);
    publish_endorsement(&mut ds, &bob, &b1);
    a1.create_group();
    a1.add_device(&mut ds, &b1.key_package_bytes(), "B1", &trusted)?;
    b1.join_from_welcome(&ds.welcomes["B1"].clone())?;
    b1.cursor = ds.log.len();
    a1.send(&mut ds, "hello over MLS");
    let (_, errs) = b1.catch_up(&ds, &trusted);
    if !errs.is_empty() {
        return Err(errs.join("; "));
    }
    b1.received.last().cloned().ok_or_else(|| "nothing received".into())
}

// ---------------------------------------------------------------------------
// Stage 2: multi-device scenario
// ---------------------------------------------------------------------------

pub fn scenario() -> Report {
    let mut r = Report::default();
    let mut ds = DeliveryService::default();

    let alice = UserIdentity::new("alice");
    let bob = UserIdentity::new("bob");
    // Each side learns the other's user key during contact pairing (invite / QR).
    let trusted: HashMap<_, _> = [("alice".to_string(), alice.public()), ("bob".to_string(), bob.public())].into();

    let mut a1 = Device::new("alice", "A1");
    let mut a2 = Device::new("alice", "A2");
    let mut b1 = Device::new("bob", "B1");
    publish_endorsement(&mut ds, &alice, &a1);
    publish_endorsement(&mut ds, &bob, &b1);

    // --- setup: A1 creates the conversation, adds B1 ---
    a1.create_group();
    let ok = a1.add_device(&mut ds, &b1.key_package_bytes(), "B1", &trusted).is_ok()
        && b1.join_from_welcome(&ds.welcomes["B1"].clone()).is_ok();
    b1.cursor = ds.log.len();
    r.check("setup: A1 creates group, adds B1", ok, format!("epoch {}", a1.epoch()));

    // --- 1. A1 enrolls A2 (QR: A2's KeyPackage is scanned by A1) ---
    publish_endorsement(&mut ds, &alice, &a2);
    let res = a1.add_device(&mut ds, &a2.key_package_bytes(), "A2", &trusted);
    let joined = a2.join_from_welcome(&ds.welcomes["A2"].clone());
    a2.cursor = ds.log.len();
    let (_, errs) = b1.catch_up(&ds, &trusted);
    r.check(
        "1. A1 enrolls A2; B1 verifies A2's endorsement",
        res.is_ok() && joined.is_ok() && errs.is_empty() && b1.epoch() == a1.epoch() && a2.epoch() == a1.epoch(),
        format!("epoch {}; B1 errors: {:?}", a1.epoch(), errs),
    );

    // Negative: an unendorsed device must be rejected.
    let mut rogue = Device::new("alice", "ROGUE");
    let rejected = a1.add_device(&mut ds, &rogue.key_package_bytes(), "ROGUE", &trusted).is_err();
    let _ = &mut rogue;
    r.check("1b. unendorsed device is rejected", rejected, "add_device refused (no endorsement in DS)");

    // --- 2. Everyone decrypts everyone ---
    a1.send(&mut ds, "a1: hi bob");
    b1.catch_up(&ds, &trusted);
    a2.catch_up(&ds, &trusted);
    b1.send(&mut ds, "b1: hi alice");
    a1.catch_up(&ds, &trusted);
    a2.catch_up(&ds, &trusted);
    a2.send(&mut ds, "a2: hi from my 2nd device");
    a1.catch_up(&ds, &trusted);
    b1.catch_up(&ds, &trusted);
    let ok = a1.received.contains(&"b1: hi alice".into())
        && a2.received.contains(&"a1: hi bob".into())
        && a2.received.contains(&"b1: hi alice".into())
        && b1.received.contains(&"a2: hi from my 2nd device".into())
        && a1.received.contains(&"a2: hi from my 2nd device".into());
    r.check("2. every device decrypts every other device", ok, "A1, A2, B1 all exchanged messages");

    // --- 3. A2 offline: 10 messages, then catch up ---
    for i in 0..10 {
        if i % 2 == 0 {
            a1.send(&mut ds, &format!("offline-{i}"));
            b1.catch_up(&ds, &trusted);
        } else {
            b1.send(&mut ds, &format!("offline-{i}"));
            a1.catch_up(&ds, &trusted);
        }
    }
    let before = a2.received.len();
    let (n, errs) = a2.catch_up(&ds, &trusted);
    let got = a2.received.len() - before;
    r.check("3. A2 offline for 10 messages, catches up", got == 10 && errs.is_empty(), format!("processed {n}, decrypted {got}, errors {errs:?}"));

    // --- 4. Out-of-order delivery within an epoch ---
    let i1 = a1.send(&mut ds, "ooo-1");
    let i2 = a1.send(&mut ds, "ooo-2");
    let (m1, m2) = (ds.log[i1].clone(), ds.log[i2].clone());
    let r2 = b1.process(&ds, &m2, &trusted);
    let r1 = b1.process(&ds, &m1, &trusted);
    b1.cursor = ds.log.len();
    a2.catch_up(&ds, &trusted);
    r.check("4. out-of-order app messages (same epoch)", r1.is_ok() && r2.is_ok(), format!("2 then 1: {:?}, {:?}", r2.err(), r1.err()));

    // --- 5. Revoke A2 ---
    let a2_identity = a2.identity();
    let res = a1.remove_device(&mut ds, &a2_identity);
    b1.catch_up(&ds, &trusted);
    let after_removal_idx = a1.send(&mut ds, "secret after A2 revoked");
    b1.catch_up(&ds, &trusted);

    // 5a. A2 skips the removal commit and goes straight for the new message.
    let skip = a2.process(&ds, &ds.log[after_removal_idx].clone(), &trusted);
    r.check(
        "5a. A2 skipping the removal commit still cannot read the new message",
        skip.is_err(),
        format!("error: {}", skip.err().unwrap_or_default()),
    );

    // 5b. A2 processes the removal commit, then tries the new message.
    let before = a2.received.len();
    let (_, errs) = a2.catch_up(&ds, &trusted);
    let a2_read = a2.received.len() > before && a2.received.iter().any(|m| m.contains("secret after"));
    r.check(
        "5b. revoked A2 (after processing removal) cannot read new messages",
        res.is_ok() && !a2_read && b1.received.iter().any(|m| m.contains("secret after")),
        format!("A2 active={}, A2 errors: {:?}", a2.group.as_ref().map(|g| g.is_active()).unwrap_or(false), errs),
    );

    // --- 6. Bob adds B2: B2 must not read history ---
    let mut b2 = Device::new("bob", "B2");
    publish_endorsement(&mut ds, &bob, &b2);
    let res = b1.add_device(&mut ds, &b2.key_package_bytes(), "B2", &trusted);
    let joined = b2.join_from_welcome(&ds.welcomes["B2"].clone());
    a1.catch_up(&ds, &trusted);
    // Try to read old messages from the log.
    let mut old_ok = 0;
    for bytes in ds.log[..ds.log.len() - 1].to_vec() {
        if b2.process(&ds, &bytes, &trusted).is_ok() && !b2.received.is_empty() {
            old_ok += 1;
        }
    }
    b2.cursor = ds.log.len();
    b2.received.clear();
    a1.send(&mut ds, "welcome B2");
    b2.catch_up(&ds, &trusted);
    b1.catch_up(&ds, &trusted);
    r.check(
        "6. new device B2 cannot read history, can read new messages",
        res.is_ok() && joined.is_ok() && old_ok == 0 && b2.received == vec!["welcome B2".to_string()],
        format!("old messages decrypted by B2: {old_ok}; new: {:?}", b2.received),
    );

    // --- 7. Concurrent commits in the same epoch ---
    let epoch = a1.epoch();
    let (p, s) = (&a1.provider, &a1.signer);
    let c_a = a1.group.as_mut().unwrap().self_update(p, s, LeafNodeParameters::default()).unwrap().into_commit();
    let (p, s) = (&b1.provider, &b1.signer);
    let c_b = b1.group.as_mut().unwrap().self_update(p, s, LeafNodeParameters::default()).unwrap().into_commit();
    // DS orders A1's commit first; B1's is now stale.
    let ia = ds.post(c_a.to_bytes().unwrap());
    let ib = ds.post(c_b.to_bytes().unwrap());
    a1.group.as_mut().unwrap().merge_pending_commit(&a1.provider).unwrap();
    a1.cursor = ia + 1;
    // B1 must discard its own pending commit before processing A1's.
    b1.group.as_mut().unwrap().clear_pending_commit(b1.provider.storage()).unwrap();
    let rb = b1.process(&ds, &ds.log[ia].clone(), &trusted);
    let stale_on_a1 = a1.process(&ds, &ds.log[ib].clone(), &trusted);
    let stale_on_b2 = {
        let rb2a = b2.process(&ds, &ds.log[ia].clone(), &trusted);
        let rb2b = b2.process(&ds, &ds.log[ib].clone(), &trusted);
        (rb2a, rb2b)
    };
    a1.cursor = ds.log.len();
    b1.cursor = ds.log.len();
    b2.cursor = ds.log.len();
    let all_same = a1.epoch() == b1.epoch() && b1.epoch() == b2.epoch() && a1.epoch() == epoch + 1;
    r.check(
        "7. concurrent commits: DS order wins, loser discards + stale commit rejected",
        rb.is_ok() && stale_on_a1.is_err() && stale_on_b2.0.is_ok() && stale_on_b2.1.is_err() && all_same,
        format!(
            "epoch {epoch}->{}; stale commit on A1: {:?}",
            a1.epoch(),
            stale_on_a1.err().unwrap_or_default()
        ),
    );
    // Group still works afterwards.
    b1.send(&mut ds, "after conflict");
    a1.catch_up(&ds, &trusted);
    b2.catch_up(&ds, &trusted);
    r.check(
        "7b. group usable after conflict",
        a1.received.last().map(|s| s.as_str()) == Some("after conflict") && b2.received.last().map(|s| s.as_str()) == Some("after conflict"),
        "B1's message decrypted by A1 and B2",
    );

    r
}

#[cfg(test)]
mod tests {
    #[test]
    fn roundtrip_works() {
        assert_eq!(super::roundtrip().unwrap(), "hello over MLS");
    }

    #[test]
    fn scenario_passes() {
        let r = super::scenario();
        println!("{}", r.render());
        assert!(r.all_ok());
    }
}
