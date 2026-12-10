# TURN relay test results

**Date:** 2026-12-10
**Setup:** Windows 11, Docker Desktop, `coturn/coturn:latest` from `infra/coturn/`, Chrome-based browser pane, two tabs on the same machine.
**Scope:** transport only. **No E2EE** is in place. The only protection on the wire is WebRTC's mandatory DTLS.

---

## 1. Configuration

`apps/web/.env.local` (gitignored):

```
VITE_ICE_SERVERS=[{"urls":["turn:127.0.0.1:3478?transport=udp"],"username":"bewee","credential":"dev-only-password"}]
VITE_ICE_TRANSPORT_POLICY=relay
```

- `iceTransportPolicy: "relay"` makes the browser discard host and server-reflexive (srflx) candidates. **The only possible path is through TURN.**
- No STUN server is configured, and no third-party servers are involved.

## 2. How we verified traffic really goes through TURN

We used three independent checks:

1. **ICE stats in the client.** After connecting, the client reads `RTCPeerConnection.getStats()` and reports the selected candidate pair. Both tabs reported `relay/relay/udp` (local and remote candidates are both `relay`). The UI now shows **"Connected (via TURN relay)"** or **"Connected (direct P2P)"** based on these stats, instead of always saying "direct".
2. **Kill switch.** Stopping the coturn container mid-chat broke the connection immediately. With relay-only mode there is no other path, so this proves the traffic depended on TURN.
3. **coturn logs** (with `verbose` temporarily on):
   ```
   allocation new, realm=<bewee.local>, username=<bewee>, lifetime=600 (session ...01)
   allocation new, realm=<bewee.local>, username=<bewee>, lifetime=600 (session ...01)
   peer 172.21.0.2 lifetime updated: 300            <- CreatePermission
   incoming packet CHANNEL_BIND processed, success
   ...
   peer usage: rp=60, rb=6291, sp=59, sb=6356       <- bytes relayed to/from the other peer
   peer usage: rp=59, rb=6136, sp=60, sb=6515
   closed (2nd stage), user <bewee> ... remote 172.21.0.1:53383, reason: allocation timeout
   ```
   Two allocations (one per tab), permissions and channel bindings were created, and about 6 KB were relayed in each direction.

## 3. Test matrix

| # | Scenario | Result |
|---|---|---|
| 1 | Connect two tabs, relay-only | ✅ Connected in about 1 s. Route `relay/relay/udp` on both sides |
| 2 | Messages A→B and B→A | ✅ Delivered, delivery acks received |
| 3 | B leaves, A sends while B is away, B rejoins | ✅ Message queued on A, then delivered and acked after B reconnected over TURN |
| 4 | Short TURN outage (~20 s, coturn stopped and started) | ✅ Connection dropped and the message was queued. Auto-recovered after coturn came back, and the queued message was delivered |
| 5 | Long TURN outage (74 s) — **before fix** | ❌ **Stuck at "Connecting…" forever**, even after TURN came back (bug, see §4) |
| 6 | Long TURN outage (98 s) — **after fix** | ✅ Retried every ~17–23 s with backoff, no request storm. Reconnected over TURN within ~30 s of coturn restarting, and the queued message was delivered |
| 7 | Signaling server down while connected (earlier test) | ✅ Chat kept working. Signaling isn't on the data path |
| 8 | Regression: default config (no ICE servers, policy `all`) after the fix | ✅ Connected `host/host/udp`, UI shows "direct P2P", message delivered and acked |

## 4. Issues found

### 4.1 Fixed: client stuck after a long relay outage
- **Symptom:** after TURN was unreachable for more than about 40 s, the chat stayed at "Connecting…" permanently, even once TURN was back.
- **Cause:** the renegotiated connection gathered **zero ICE candidates**, because the TURN allocation failed. A connection with no candidates never moves to `failed`, so the client never retried. Short outages only recovered by luck: the browser was still retrying its TURN allocation when coturn came back.
- **Fix** (`apps/web/src/peer.ts`, `apps/web/src/chat.ts`):
  - A **15 s connect timeout**: an attempt whose DataChannel hasn't opened by then counts as failed.
  - **Exponential backoff with jitter** (1 s up to 30 s) between renegotiations, reset on a successful connection. This also stops both clients from hammering the signaling server during long outages.
  - The normal flow (join, offer/answer, queue, ack) is unchanged.

### 4.2 Config fix: `external-ip` was wrong for this test
- The first version of `turnserver.conf` set `external-ip=127.0.0.1`. Relay addresses were then advertised as `127.0.0.1:<port>`, which inside the container points at the container's own loopback, not at the other allocation.
- For a two-tab test where **both** sides use relay, relay addresses only need to be reachable from inside the container, so it's removed.
- **Production note:** a TURN server behind NAT needs `external-ip=<public>/<private>`.

### 4.3 Open (not fixed, noted for later)
- **Only UDP was tested.** TURN over TCP (`?transport=tcp`) and TURN over TLS on 443 (`turns:`) were not. TURN over TLS is what gets through strict corporate or college firewalls.
- **Static credentials.** `user=bewee:dev-only-password` is shared by everyone and never expires. Production must use time-limited credentials (coturn `use-auth-secret`, with credentials issued by our backend per session).
- **No `denied-peer-ip` rules.** Without them, an attacker can use a TURN server to reach private or internal network ranges (SSRF-style). Production must deny RFC 1918, loopback and link-local peers (except the relay's own range if needed).
- **Logging.** At the default level coturn still logs sessions on close, including the client IP and port and byte counts. A privacy-focused deployment must decide what to log and how long to keep it.
- **One machine only.** Both "users" were on the same host, so a real cross-network NAT test (for example a mobile hotspot against home Wi-Fi) is still pending. It needs a TURN server with a public IP.
- **No proof yet via packet capture.** We did not capture relayed packets to show they're unreadable. That claim rests on WebRTC's mandatory DTLS for DataChannels (SCTP over DTLS). A `tcpdump` inside the coturn network namespace would confirm it.

## 5. What TURN can and cannot see

TURN is a **packet relay**. It forwards UDP or TCP payloads between a client and a peer address without understanding them.

### TURN **can** see
| Data | Example from our logs | Why |
|---|---|---|
| **Client's IP address and port** | `remote 172.21.0.1:53383` (the Docker gateway locally; in production, the user's **public IP**) | Packets come from it |
| **The peer relay addresses it forwards to** | `peer 172.21.0.2` | It creates permissions and channels for them |
| **TURN username and realm** | `username=<bewee>` | Allocation requires authentication. With per-session credentials this can be made pseudonymous |
| **Which two allocations talk to each other** | two sessions relaying to each other | It does the forwarding, so it can link "who talks to whom" (at IP level) |
| **Timing, duration and volume** | `rp=60, rb=6291, sp=59, sb=6356` | Packet and byte counters per session |
| **Connection lifecycle** | allocation created, refreshed, timed out | Reveals when users are online and chatting |

### TURN **cannot** see
| Data | Why not |
|---|---|
| **Message content** | DataChannel traffic is SCTP inside **DTLS**, negotiated end to end between the two browsers. TURN only forwards the encrypted DTLS records and holds no keys |
| **DTLS keys** | The handshake is between the peers. TURN only relays it |
| **The rendezvous room ID or invite link** | That goes only to the signaling server, never to TURN |
| **Signaling data (SDP)** | It goes over the signaling WebSocket, not through TURN |

### Important caveats
- **DTLS alone is not E2EE in our threat model.** The DTLS certificate fingerprints are exchanged **through the signaling server**. A malicious signaling server could swap fingerprints and put itself in the middle (MITM), and a malicious signaling server working with TURN could read traffic. Application-level E2EE with verified identity keys (OD-1, the crypto spike) is what closes this gap. Until then, the "no E2EE" banner stays.
- **Metadata is the real TURN exposure.** Even with perfect E2EE, the TURN operator learns IP addresses, who connects to whom, when, and how much. That's why TURN is a **fallback only** (AD-4), and why we self-host it.
- **Relay hides IPs from the peer.** With relay-only mode, the other user never learns your IP address; only the TURN server does. This could become an optional privacy setting ("always relay"), trading latency for IP privacy from contacts.

## 6. How to reproduce

```bash
docker compose -f infra/coturn/docker-compose.yml up -d
# create apps/web/.env.local with the config in §1
npm run dev:signaling
npm run dev:web
# open http://127.0.0.1:5173, start a chat, open the invite link in a 2nd tab
# the status pill should say "Connected (via TURN relay)"
docker compose -f infra/coturn/docker-compose.yml stop    # simulate outage
docker compose -f infra/coturn/docker-compose.yml start   # should auto-recover
```
