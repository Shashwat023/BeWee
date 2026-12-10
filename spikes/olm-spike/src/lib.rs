//! vodozemac spike: the multi-device scenario from docs/crypto-spike-plan.md.
//!
//! Model (Matrix-style, "Olm + Megolm"):
//!   - every device has an Olm `Account` (Curve25519 + Ed25519 identity, one-time keys)
//!   - devices talk pairwise over Olm (Double Ratchet) "to-device" messages
//!   - each device has one outbound Megolm `GroupSession` per conversation; its
//!     key is shared with every other member device over Olm
//!   - conversation messages are Megolm-encrypted and posted once to a room log
//!
//! Glue we had to write ourselves (everything outside `vodozemac`):
//!   - user identity keys, device endorsements, signed per-user device lists
//!   - a mock server: key bundles + one-time-key claiming, to-device queues, room log
//!   - session-key distribution and the *rotation policy* on membership change
//!   - routing (which inbound session decrypts which message) and Olm session races

use std::collections::{HashMap, HashSet, VecDeque};

use vodozemac::megolm::{GroupSession, InboundGroupSession, MegolmMessage, SessionConfig as MegolmConfig, SessionKey};
use vodozemac::olm::{Account, OlmMessage, Session, SessionConfig};
use vodozemac::{Curve25519PublicKey, Ed25519Keypair, Ed25519PublicKey, Ed25519Signature};

// ---------------------------------------------------------------------------
// Report (same shape as the MLS spike)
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
// Glue: user identity, endorsements, device lists
// ---------------------------------------------------------------------------

pub struct UserIdentity {
    pub user: String,
    keys: Ed25519Keypair,
}

impl UserIdentity {
    fn new(user: &str) -> Self {
        Self { user: user.into(), keys: Ed25519Keypair::new() }
    }
    fn public(&self) -> Ed25519PublicKey {
        self.keys.public_key()
    }
    fn endorse(&self, d: &Device) -> Ed25519Signature {
        let ik = d.account.identity_keys();
        self.keys.sign(&endorsement_payload(&self.user, &d.name, &ik.curve25519, &ik.ed25519))
    }
    fn sign_device_list(&self, version: u64, devices: &[&str]) -> SignedDeviceList {
        let devices: Vec<String> = devices.iter().map(|s| s.to_string()).collect();
        let sig = self.keys.sign(&device_list_payload(&self.user, version, &devices));
        SignedDeviceList { user: self.user.clone(), version, devices, sig }
    }
}

fn endorsement_payload(user: &str, device: &str, curve: &Curve25519PublicKey, ed: &Ed25519PublicKey) -> Vec<u8> {
    let mut p = b"bewee-device-endorsement-v0".to_vec();
    for part in [user.as_bytes(), device.as_bytes(), curve.as_bytes(), ed.as_bytes()] {
        p.extend_from_slice(part);
        p.push(0);
    }
    p
}

fn device_list_payload(user: &str, version: u64, devices: &[String]) -> Vec<u8> {
    let mut p = format!("bewee-device-list-v0|{user}|{version}").into_bytes();
    for d in devices {
        p.push(b'|');
        p.extend_from_slice(d.as_bytes());
    }
    p
}

#[derive(Clone)]
pub struct SignedDeviceList {
    user: String,
    version: u64,
    devices: Vec<String>,
    sig: Ed25519Signature,
}

#[derive(Clone)]
pub struct KeyBundle {
    user: String,
    curve: Curve25519PublicKey,
    ed: Ed25519PublicKey,
    endorsement: Ed25519Signature,
    one_time_keys: Vec<Curve25519PublicKey>,
}

// ---------------------------------------------------------------------------
// Glue: mock server
// ---------------------------------------------------------------------------

pub struct ToDevice {
    from: String,
    sender_curve: Curve25519PublicKey,
    message: OlmMessage,
}

pub struct RoomMsg {
    from: String,
    session_id: String,
    body: Vec<u8>,
}

#[derive(Default)]
pub struct Server {
    bundles: HashMap<String, KeyBundle>,
    device_lists: HashMap<String, SignedDeviceList>,
    to_device: HashMap<String, VecDeque<ToDevice>>,
    room: Vec<RoomMsg>,
}

impl Server {
    fn publish_bundle(&mut self, d: &mut Device, endorsement: Ed25519Signature) {
        d.account.generate_one_time_keys(20);
        let ik = d.account.identity_keys();
        let otks = d.account.one_time_keys().into_values().collect();
        d.account.mark_keys_as_published();
        self.bundles.insert(
            d.name.clone(),
            KeyBundle { user: d.user.clone(), curve: ik.curve25519, ed: ik.ed25519, endorsement, one_time_keys: otks },
        );
    }
    /// Claim (and remove) one one-time key of a device, like Matrix /keys/claim.
    fn claim(&mut self, device: &str) -> Option<(KeyBundle, Curve25519PublicKey)> {
        let b = self.bundles.get_mut(device)?;
        let otk = b.one_time_keys.pop()?;
        Some((b.clone(), otk))
    }
}

// ---------------------------------------------------------------------------
// Device
// ---------------------------------------------------------------------------

pub struct Device {
    pub name: String,
    pub user: String,
    account: Account,
    /// Pairwise Olm sessions per peer device. A Vec because both sides may
    /// create a session at the same time ("session race").
    olm: HashMap<String, Vec<Session>>,
    outbound: GroupSession,
    shared_with: HashSet<String>,
    /// Devices we currently consider members of the conversation.
    members: HashSet<String>,
    inbound: HashMap<String, InboundGroupSession>,
    cursor: usize,
    pub received: Vec<String>,
    pub rotations: usize,
}

impl Device {
    fn new(user: &str, name: &str) -> Self {
        Self {
            name: name.into(),
            user: user.into(),
            account: Account::new(),
            olm: HashMap::new(),
            outbound: GroupSession::new(MegolmConfig::version_1()),
            shared_with: HashSet::new(),
            members: HashSet::new(),
            inbound: HashMap::new(),
            cursor: 0,
            received: vec![],
            rotations: 0,
        }
    }

    /// Recompute the member set from signed device lists + endorsed bundles.
    /// If any device was removed, rotate our outbound Megolm session.
    fn refresh_members(&mut self, server: &Server, trusted: &HashMap<String, Ed25519PublicKey>) -> Result<(), String> {
        let mut members = HashSet::new();
        for (user, key) in trusted {
            let Some(list) = server.device_lists.get(user) else { continue };
            key.verify(&device_list_payload(&list.user, list.version, &list.devices), &list.sig)
                .map_err(|_| format!("bad device list signature for {user}"))?;
            for d in &list.devices {
                let b = server.bundles.get(d).ok_or(format!("no bundle for {d}"))?;
                if &b.user != user {
                    return Err(format!("{d} claims user {} but is in {user}'s list", b.user));
                }
                if key.verify(&endorsement_payload(user, d, &b.curve, &b.ed), &b.endorsement).is_err() {
                    return Err(format!("bad endorsement for {d}"));
                }
                members.insert(d.clone());
            }
        }
        members.remove(&self.name);
        let removed = self.members.difference(&members).count() > 0;
        if removed {
            // Rotation policy (glue): a removed device must never get our next key.
            self.outbound = GroupSession::new(MegolmConfig::version_1());
            self.shared_with.clear();
            self.rotations += 1;
        }
        self.members = members;
        Ok(())
    }

    fn olm_encrypt(&mut self, server: &mut Server, peer: &str, payload: &[u8]) -> Result<(), String> {
        if self.olm.get(peer).map(|v| v.is_empty()).unwrap_or(true) {
            let (bundle, otk) = server.claim(peer).ok_or(format!("no one-time key for {peer}"))?;
            let s = self
                .account
                .create_outbound_session(SessionConfig::version_1(), bundle.curve, otk)
                .map_err(|e| e.to_string())?;
            self.olm.entry(peer.into()).or_default().push(s);
        }
        let session = self.olm.get_mut(peer).unwrap().last_mut().unwrap();
        let message = session.encrypt(payload).map_err(|e| e.to_string())?;
        server.to_device.entry(peer.into()).or_default().push_back(ToDevice {
            from: self.name.clone(),
            sender_curve: self.account.curve25519_key(),
            message,
        });
        Ok(())
    }

    /// Send a conversation message: share our Megolm key with members who
    /// don't have it yet, then post one Megolm ciphertext to the room.
    fn send(&mut self, server: &mut Server, trusted: &HashMap<String, Ed25519PublicKey>, text: &str, refresh: bool) -> Result<usize, String> {
        if refresh {
            self.refresh_members(server, trusted)?;
        }
        let key = self.outbound.session_key().to_bytes();
        let missing: Vec<String> = self.members.difference(&self.shared_with).cloned().collect();
        for peer in missing {
            let mut payload = self.outbound.session_id().into_bytes();
            payload.push(b'|');
            payload.extend_from_slice(&key);
            self.olm_encrypt(server, &peer, &payload)?;
            self.shared_with.insert(peer);
        }
        let msg = self.outbound.encrypt(text.as_bytes());
        server.room.push(RoomMsg { from: self.name.clone(), session_id: self.outbound.session_id(), body: msg.to_bytes() });
        let idx = server.room.len() - 1;
        if self.cursor == idx {
            self.cursor += 1;
        }
        Ok(idx)
    }

    fn process_to_device(&mut self, server: &mut Server) -> Vec<String> {
        let mut errors = vec![];
        let queue = server.to_device.remove(&self.name).unwrap_or_default();
        for td in queue {
            let plaintext = match &td.message {
                OlmMessage::PreKey(pre) => {
                    // Try existing sessions first (they may already match this pre-key message).
                    let existing = self.olm.get_mut(&td.from).and_then(|v| v.iter_mut().find_map(|s| s.decrypt(&td.message).ok()));
                    match existing {
                        Some(p) => Ok(p),
                        None => self
                            .account
                            .create_inbound_session(SessionConfig::version_1(), td.sender_curve, pre)
                            .map(|r| {
                                self.olm.entry(td.from.clone()).or_default().push(r.session);
                                r.plaintext
                            })
                            .map_err(|e| e.to_string()),
                    }
                }
                OlmMessage::Normal(_) => self
                    .olm
                    .get_mut(&td.from)
                    .and_then(|v| v.iter_mut().find_map(|s| s.decrypt(&td.message).ok()))
                    .ok_or_else(|| "no olm session decrypts this".to_string()),
            };
            match plaintext {
                Ok(p) => {
                    let sep = p.iter().position(|b| *b == b'|').unwrap_or(0);
                    let (sid, key) = (String::from_utf8_lossy(&p[..sep]).into_owned(), &p[sep + 1..]);
                    match SessionKey::from_bytes(key) {
                        Ok(k) => {
                            self.inbound.insert(sid, InboundGroupSession::new(&k, MegolmConfig::version_1()));
                        }
                        Err(e) => errors.push(e.to_string()),
                    }
                }
                Err(e) => errors.push(format!("from {}: {e}", td.from)),
            }
        }
        errors
    }

    fn decrypt_room(&mut self, m: &RoomMsg) -> Result<String, String> {
        let ib = self.inbound.get_mut(&m.session_id).ok_or(format!("no inbound session from {}", m.from))?;
        let msg = MegolmMessage::from_bytes(&m.body).map_err(|e| e.to_string())?;
        let d = ib.decrypt(&msg).map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&d.plaintext).into_owned())
    }

    /// Process to-device queue, then the room log from our cursor.
    fn catch_up(&mut self, server: &mut Server) -> (usize, Vec<String>) {
        let mut errors = self.process_to_device(server);
        let mut ok = 0;
        while self.cursor < server.room.len() {
            let i = self.cursor;
            self.cursor += 1;
            if server.room[i].from == self.name {
                continue;
            }
            let m = RoomMsg { from: server.room[i].from.clone(), session_id: server.room[i].session_id.clone(), body: server.room[i].body.clone() };
            match self.decrypt_room(&m) {
                Ok(t) => {
                    self.received.push(t);
                    ok += 1;
                }
                Err(e) => errors.push(e),
            }
        }
        (ok, errors)
    }
}

fn room_msg(sv: &Server, i: usize) -> RoomMsg {
    let m = &sv.room[i];
    RoomMsg { from: m.from.clone(), session_id: m.session_id.clone(), body: m.body.clone() }
}

// ---------------------------------------------------------------------------
// Stage 1: minimal round-trip (build matrix, incl. WASM)
// ---------------------------------------------------------------------------

pub fn roundtrip() -> Result<String, String> {
    let mut a = Account::new();
    let mut b = Account::new();
    b.generate_one_time_keys(1);
    let otk = *b.one_time_keys().values().next().ok_or("no otk")?;
    b.mark_keys_as_published();
    let mut s = a.create_outbound_session(SessionConfig::version_1(), b.curve25519_key(), otk).map_err(|e| e.to_string())?;
    let msg = s.encrypt("hello over Olm").map_err(|e| e.to_string())?;
    let OlmMessage::PreKey(pre) = &msg else { return Err("expected pre-key message".into()) };
    let res = b.create_inbound_session(SessionConfig::version_1(), a.curve25519_key(), pre).map_err(|e| e.to_string())?;
    let _ = &mut a;
    Ok(String::from_utf8_lossy(&res.plaintext).into_owned())
}

// ---------------------------------------------------------------------------
// Stage 2: multi-device scenario
// ---------------------------------------------------------------------------

pub fn scenario() -> Report {
    let mut r = Report::default();
    let mut sv = Server::default();
    let alice = UserIdentity::new("alice");
    let bob = UserIdentity::new("bob");
    let trusted: HashMap<String, Ed25519PublicKey> = [("alice".into(), alice.public()), ("bob".into(), bob.public())].into();

    let mut a1 = Device::new("alice", "A1");
    let mut a2 = Device::new("alice", "A2");
    let mut b1 = Device::new("bob", "B1");
    let e = alice.endorse(&a1);
    sv.publish_bundle(&mut a1, e);
    let e = bob.endorse(&b1);
    sv.publish_bundle(&mut b1, e);
    sv.device_lists.insert("alice".into(), alice.sign_device_list(1, &["A1"]));
    sv.device_lists.insert("bob".into(), bob.sign_device_list(1, &["B1"]));

    // --- setup ---
    let ok = a1.send(&mut sv, &trusted, "setup: hi", true).is_ok();
    let (n, errs) = b1.catch_up(&mut sv);
    r.check("setup: A1 <-> B1 conversation", ok && n == 1 && errs.is_empty(), format!("errors {errs:?}"));

    // --- 1. A1 enrolls A2 ---
    let e = alice.endorse(&a2);
    sv.publish_bundle(&mut a2, e);
    sv.device_lists.insert("alice".into(), alice.sign_device_list(2, &["A1", "A2"]));
    let ok = b1.refresh_members(&sv, &trusted).is_ok() && b1.members.contains("A2");
    r.check("1. A1 enrolls A2; B1 verifies endorsement + signed device list", ok, format!("B1 members: {:?}", b1.members));

    // Negative: a device in Alice's list without a valid endorsement.
    let mut rogue = Device::new("alice", "ROGUE");
    let bogus = bob.endorse(&rogue); // signed by the wrong user
    sv.publish_bundle(&mut rogue, bogus);
    sv.device_lists.insert("alice".into(), alice.sign_device_list(3, &["A1", "A2", "ROGUE"]));
    let rejected = b1.refresh_members(&sv, &trusted).is_err();
    sv.device_lists.insert("alice".into(), alice.sign_device_list(4, &["A1", "A2"]));
    sv.bundles.remove("ROGUE");
    r.check("1b. device with a bad endorsement is rejected", rejected, "refresh_members refused the list");

    // --- 2. Everyone decrypts everyone ---
    let mut ok = a1.send(&mut sv, &trusted, "a1: hi bob", true).is_ok();
    b1.catch_up(&mut sv);
    a2.cursor = sv.room.len() - 1; // A2 joined now; history before this is not for it
    a2.catch_up(&mut sv);
    ok &= b1.send(&mut sv, &trusted, "b1: hi alice", true).is_ok();
    a1.catch_up(&mut sv);
    a2.catch_up(&mut sv);
    ok &= a2.send(&mut sv, &trusted, "a2: hi from my 2nd device", true).is_ok();
    a1.catch_up(&mut sv);
    b1.catch_up(&mut sv);
    let ok = ok
        && a1.received.contains(&"b1: hi alice".into())
        && a2.received.contains(&"a1: hi bob".into())
        && a2.received.contains(&"b1: hi alice".into())
        && b1.received.contains(&"a2: hi from my 2nd device".into())
        && a1.received.contains(&"a2: hi from my 2nd device".into());
    r.check("2. every device decrypts every other device", ok, "A1, A2, B1 all exchanged messages");

    // --- 3. A2 offline: 10 messages, then catch up ---
    for i in 0..10 {
        if i % 2 == 0 {
            a1.send(&mut sv, &trusted, &format!("offline-{i}"), true).unwrap();
            b1.catch_up(&mut sv);
        } else {
            b1.send(&mut sv, &trusted, &format!("offline-{i}"), true).unwrap();
            a1.catch_up(&mut sv);
        }
    }
    let before = a2.received.len();
    let (_, errs) = a2.catch_up(&mut sv);
    let got = a2.received.len() - before;
    r.check("3. A2 offline for 10 messages, catches up", got == 10 && errs.is_empty(), format!("decrypted {got}, errors {errs:?}"));

    // --- 4. Out-of-order delivery ---
    let i1 = a1.send(&mut sv, &trusted, "ooo-1", true).unwrap();
    let i2 = a1.send(&mut sv, &trusted, "ooo-2", true).unwrap();
    b1.process_to_device(&mut sv);
    let (m1, m2) = (room_msg(&sv, i1), room_msg(&sv, i2));
    let r2 = b1.decrypt_room(&m2);
    let r1 = b1.decrypt_room(&m1);
    b1.cursor = sv.room.len();
    a2.catch_up(&mut sv);
    r.check("4. out-of-order messages", r1.is_ok() && r2.is_ok(), format!("2 then 1: {:?}, {:?}", r2.err(), r1.err()));

    // --- 5. Revoke A2 ---
    sv.device_lists.insert("alice".into(), alice.sign_device_list(5, &["A1"]));
    sv.bundles.remove("A2");
    let rot_before = a1.rotations + b1.rotations;
    a1.send(&mut sv, &trusted, "secret after A2 revoked (A1)", true).unwrap();
    b1.catch_up(&mut sv);
    b1.send(&mut sv, &trusted, "secret after A2 revoked (B1)", true).unwrap();
    a1.catch_up(&mut sv);
    let (_, errs) = a2.catch_up(&mut sv);
    let leaked = a2.received.iter().any(|m| m.contains("secret after"));
    r.check(
        "5. revoked A2 cannot read new messages (all senders rotate)",
        !leaked && a1.received.iter().any(|m| m.contains("(B1)")) && b1.received.iter().any(|m| m.contains("(A1)")),
        format!("rotations: {}, A2 errors: {}", a1.rotations + b1.rotations - rot_before, errs.len()),
    );

    // 5c. Risk: a sender that hasn't refreshed the device list keeps sharing
    // its *existing* session, which A2 already holds.
    let mut b1_stale = Device::new("bob", "B1-stale");
    // B1-stale shares a session with A2 before the revocation is seen...
    let e = bob.endorse(&b1_stale);
    sv.publish_bundle(&mut b1_stale, e);
    b1_stale.members = ["A2".to_string()].into();
    // re-add a bundle for A2 just for this sub-test
    let e = alice.endorse(&a2);
    sv.publish_bundle(&mut a2, e);
    b1_stale.send(&mut sv, &trusted, "pre-revocation", false).unwrap();
    sv.bundles.remove("A2");
    // ...then keeps sending without refreshing.
    b1_stale.send(&mut sv, &trusted, "stale sender leak", false).unwrap();
    a2.catch_up(&mut sv);
    let leak_reproduced = a2.received.iter().any(|m| m == "stale sender leak");
    r.check(
        "5c. (risk check) a sender with a stale device list leaks to a revoked device",
        leak_reproduced,
        "reproduced: revocation is only as good as every sender's rotation discipline",
    );

    // --- 6. Bob adds B2: no history ---
    let mut b2 = Device::new("bob", "B2");
    let e = bob.endorse(&b2);
    sv.publish_bundle(&mut b2, e);
    sv.device_lists.insert("bob".into(), bob.sign_device_list(2, &["B1", "B2"]));
    a1.send(&mut sv, &trusted, "welcome B2 (A1)", true).unwrap();
    b1.send(&mut sv, &trusted, "welcome B2 (B1)", true).unwrap();
    b2.process_to_device(&mut sv);
    // Try every older room message.
    let mut old_ok = 0;
    for i in 0..sv.room.len() - 2 {
        if b2.decrypt_room(&room_msg(&sv, i)).is_ok() {
            old_ok += 1;
        }
    }
    b2.cursor = sv.room.len() - 2;
    let (_, errs) = b2.catch_up(&mut sv);
    r.check(
        "6. new device B2 cannot read history, can read new messages",
        old_ok == 0 && b2.received.len() == 2 && errs.is_empty(),
        format!("old messages decrypted by B2: {old_ok}; new: {:?}", b2.received),
    );

    // --- 7. Concurrent sends + simultaneous Olm session creation ---
    a1.catch_up(&mut sv);
    b1.catch_up(&mut sv);
    let x = a1.send(&mut sv, &trusted, "concurrent A1", true);
    let y = b2.send(&mut sv, &trusted, "concurrent B2", true);
    let (_, e1) = a1.catch_up(&mut sv);
    let (_, e2) = b1.catch_up(&mut sv);
    let (_, e3) = b2.catch_up(&mut sv);
    r.check(
        "7. concurrent sends: no ordering/conflict problem",
        x.is_ok() && y.is_ok() && e1.is_empty() && e2.is_empty() && e3.is_empty()
            && a1.received.last().map(|s| s.as_str()) == Some("concurrent B2")
            && b2.received.last().map(|s| s.as_str()) == Some("concurrent A1"),
        format!("olm sessions A1<->B2: {} / {}", a1.olm.get("B2").map(|v| v.len()).unwrap_or(0), b2.olm.get("A1").map(|v| v.len()).unwrap_or(0)),
    );

    r
}

#[cfg(test)]
mod tests {
    #[test]
    fn roundtrip_works() {
        assert_eq!(super::roundtrip().unwrap(), "hello over Olm");
    }

    #[test]
    fn scenario_passes() {
        let r = super::scenario();
        println!("{}", r.render());
        assert!(r.all_ok());
    }
}
