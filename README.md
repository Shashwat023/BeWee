# BeWee

**Private, local-first, peer-to-peer messaging.**

BeWee lets two people talk directly from one device to the other, for example one person in Uttar Pradesh and another in Kerala. No cloud chat server ever holds a readable copy of the conversation.

> **Status:** early prototype (walking skeleton). There is **no end-to-end encryption yet**. Do not use it for anything sensitive.

---

## The idea

Most chat apps route every message through a company's servers and keep the history in a central database. Even when the content is encrypted, those servers still sit in the middle of every conversation.

BeWee works the other way round:

- **Messages go device to device.** When both people are online, their apps open a direct peer-to-peer (WebRTC) connection, and messages travel over it.
- **End-to-end encrypted.** Messages are encrypted on the sender's device and decrypted only on the recipient's devices. This is planned; see the roadmap.
- **History lives on your devices.** Conversation history is stored encrypted on the user's own devices. There is no central chat database.
- **No phone number or email directory.** You add a contact with an invite link or a QR code that you share yourself. Nobody can look you up.
- **Explicit device trust.** One account can use several devices (web, desktop, Android). Every device has its own keys, a new device has to be approved by one you already trust, and any device can be revoked.
- **Minimal infrastructure.** Servers do only what peer-to-peer can't do on its own:
  - **Signaling** introduces two devices so they can connect. It never sees message content.
  - **TURN** relays encrypted traffic when a direct connection is blocked, for example behind mobile carrier NAT.
  - **Mailbox** (planned) holds *encrypted* messages for someone who is offline, with automatic expiry.

### Honest security claims

No system is "unhackable" or "zero trace". BeWee aims to *minimise* what anyone in the middle can learn, and it is explicit about what it does not protect against. That includes a compromised unlocked device, a recipient who screenshots messages, and global traffic analysis. See [docs/architecture-decisions.md](docs/architecture-decisions.md) for the threat model.

---

## Where things stand

| Area | Status |
|---|---|
| Signaling server (rendezvous rooms, SDP/ICE relay) | ✅ skeleton |
| Web client: two peers chatting over a WebRTC DataChannel | ✅ skeleton |
| Auto-reconnect, queued messages, delivery acks | ✅ skeleton (in-memory) |
| TURN relay fallback (local coturn, relay-only mode) | ✅ tested over UDP, see [TURN test results](docs/turn-test-results.md) |
| End-to-end encryption | 🔬 **OpenMLS selected** (vodozemac dropped after the [spike](docs/crypto-spike-results.md)). Native, WASM, [Android emulator](docs/android-crypto-test-results.md) and [Tauri](docs/tauri-crypto-test-results.md) pass; real ARM phone passed too. [Security and version review](docs/openmls-security-and-version-review.md) done (stay on 0.9.2 for now); [ordering design](docs/message-ordering-architecture-proposal.md) proposed, awaiting decisions |
| Device identity, QR pairing, trusted devices | ⏳ Phase 1 |
| Encrypted local history and multi-device sync | ⏳ |
| Encrypted offline mailbox | ⏳ |
| Desktop (Tauri) and Android clients | ⏳ |
| Files and media | ⏳ later |

The full background is in [private_p2p_project_initial_documentation.md](private_p2p_project_initial_documentation.md). Locked and open decisions are tracked in [docs/architecture-decisions.md](docs/architecture-decisions.md).

---

## Repository layout

```
apps/
  signaling/   WebSocket signaling server (Node + ws)
  web/         Web client (Vite + TypeScript, no framework)
packages/
  protocol/    Signaling message types shared by server and client
infra/
  coturn/      Local TURN/STUN server for testing (dev only)
docs/          Architecture decisions and the crypto spike plan
```

The target architecture puts protocol and crypto logic in a shared Rust core, compiled to WASM for the web, used natively by Tauri, and used through UniFFI on Android. The skeleton is pure TypeScript until the crypto choice is made.

## Running the prototype

Requires Node.js 20+.

```bash
npm install
npm run dev:signaling   # terminal 1 -> ws://127.0.0.1:8787
npm run dev:web         # terminal 2 -> http://127.0.0.1:5173
```

1. Open http://127.0.0.1:5173 and click **Start a new chat**.
2. Click **Copy invite link** and open the link in a second tab or window.
3. Send messages both ways. Close one tab and reopen the link: the chat reconnects, and messages typed while the other side was away are delivered once it is back.

By default no STUN or TURN servers are used, so no IPs go to third-party servers. That works on the same machine or LAN. To test across networks, or to force the TURN relay, run the local coturn and set `VITE_ICE_SERVERS` as shown in [apps/web/.env.example](apps/web/.env.example):

```bash
docker compose -f infra/coturn/docker-compose.yml up -d
```

### How a connection is made

```
Tab A                    Signaling server                  Tab B
  | join(room)  -------->  |                                  |
  |                        |  <--------------  join(room)     |
  |  <--- peer-joined      |   joined(initiator) --------->   |
  |                        |  <-------------- offer (SDP)     |
  |  <--- offer            |                                  |
  | answer ------------->  |  ------------------> answer      |
  | ICE candidates <---->  |  <----> ICE candidates           |
  |                                                           |
  |<===== direct WebRTC DataChannel (DTLS): messages ========>|
```

The room ID lives in the URL fragment (`#r=...`), which browsers never send to the web server. The signaling server only relays connection setup data and never sees messages.

## License

Not decided yet.
