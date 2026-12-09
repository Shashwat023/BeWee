# Private P2P Communication Platform

## Initial Project Discussion & Requirements Document

**Document status:** Initial working draft\
**Purpose:** Consolidate the ideas, requirements, tentative decisions,
open questions, and future roadmap discussed so far. This document is
intended to be shared with another AI or collaborator for further
discussion.

------------------------------------------------------------------------

## 1. Product vision

Build a privacy-focused communication platform that allows two users
(and potentially more later) to exchange messages over long
distances---for example, one user in Uttar Pradesh and another in
Kerala.

The primary goal is:

> Enable real-time, end-to-end encrypted messaging directly between
> users' devices, without sending message content to a third-party cloud
> chat server or storing plaintext conversation history centrally.

The project should prioritize privacy, security, reliable reconnection,
and user-controlled device access. Documents and media were part of the
original idea, but the current immediate scope has been narrowed to
messaging first.

**Important:** No system can guarantee absolute security or eliminate
every possible trace. The project should minimize trust, exposed
metadata, and attack surface, and should define a realistic threat
model.

------------------------------------------------------------------------

## 2. Current MVP scope

### In scope now

-   Long-distance communication over the internet.
-   Real-time text messaging between User A and User B.
-   End-to-end encryption (E2EE).
-   Direct peer-to-peer (P2P) communication wherever possible.
-   No third-party cloud database or cloud service storing message
    content.
-   Encrypted local message history on users' devices.
-   Automatic reconnection after temporary connectivity loss.
-   Synchronization of conversation state/history between authorized
    devices.
-   Multiple devices per user, with a trusted-device approval system.
-   A single active device for viewing/decrypting a conversation is
    being considered as an additional privacy feature.

### Deferred for later phases

-   Document and media sharing.
-   Encrypted temporary object storage / offline mailbox.
-   Google Drive or other personal-cloud synchronization.
-   Bluetooth / Wi-Fi Direct nearby mode.
-   LoRa or other offline mesh messaging.
-   Advanced automation.
-   Broader multi-user group channels, unless later prioritized.

The immediate MVP assumes internet connectivity is available. Offline
mesh networking is not part of the initial MVP.

------------------------------------------------------------------------

## 3. Core user and communication flow

1.  User A and User B each have an account identity and one or more
    registered devices.
2.  The users establish trust/pairing with each other.
3.  When both users are online, their apps establish a secure
    communication session.
4.  Messages are encrypted on the sender's device.
5.  Message content is transmitted through a direct P2P connection where
    possible.
6.  The recipient verifies and decrypts messages locally.
7.  Conversation history is retained locally in encrypted form on
    authorized devices.
8.  If connectivity drops, the active connection ends. When users return
    online, the app automatically re-establishes the session and
    synchronizes available history.
9.  When the chat is closed, the live connection is terminated.

**Current offline-delivery limitation:** If User B is offline, User A
cannot deliver a new message without some intermediary retaining it or
without User A's device remaining available until B reconnects. The
initial MVP will not solve offline message delivery through a mailbox.
Messages are expected to be delivered while both users are online;
reliable history synchronization and delivery semantics still need
design.

------------------------------------------------------------------------

## 4. Requirements collected so far

### 4.1 Identity and account

-   Each user needs a persistent cryptographic identity.
-   Identity should preferably be pseudonymous and not inherently
    dependent on a phone number or email address.
-   Email/phone may be considered for recovery or optional verification,
    but this is not decided.
-   User identity and device identity must be separate concepts.

### 4.2 Unique device identity

-   Every device independently generates its own unique Device ID.
-   Device ID generation must work without internet connectivity.
-   Device IDs must be unrelated to the IDs of other devices belonging
    to the same account.
-   Suggested mechanism: generate a cryptographically random identifier
    locally using the operating system's secure random number generator
    (CSPRNG).
-   Each device should also generate its own cryptographic key pair.
-   The device's private key must be stored securely using
    platform-provided secure storage where available.
-   Do not rely on IMEI, MAC address, serial number, or public IP
    address as the app's device identity.

### 4.3 Trusted devices / multi-device accounts

-   One user may use the same account on multiple devices: Android, web,
    desktop, etc.
-   The account should have a **Trusted Devices** section listing
    approved devices.
-   Add a new-device flow should exist in account settings.
-   Only approved devices may participate in account synchronization or
    access protected conversation data.
-   Each device should be individually revocable.
-   A new device should be approved through a cryptographic pairing
    process. QR-code pairing with approval from an already trusted
    device is the current recommendation, but not yet a final decision.
-   IP address must not be used as proof of device identity or trust. IP
    addresses can change, be shared, or be masked by VPNs.
-   IP addresses may be used as network-routing information, but the
    project should minimize unnecessary IP exposure and retention.

### 4.4 Authentication

Ideas discussed: - Passkeys / WebAuthn for account authentication. -
Device private-key proof for device authentication. - Biometric or
device PIN to unlock local access. - QR-based approval by an existing
trusted device. - Recovery key or recovery process if all trusted
devices are lost.

**Not finalized:** Whether email/phone OTP will be used, whether
passkeys will be mandatory, and what the complete account recovery flow
will be.

### 4.5 Messaging

-   Text messages are the first and only content type in the initial
    MVP.
-   Messages must be end-to-end encrypted.
-   No plaintext message content should be logged or stored on a central
    server.
-   No third-party cloud chat database.
-   Messages should be delivered in near real time when both users are
    online.
-   The app should show connection and delivery state.
-   The live connection should close when the chat/session ends.
-   The app should reconnect automatically after temporary connectivity
    loss.

### 4.6 Local history and synchronization

-   Preserve conversation history locally in encrypted form.
-   Do not rely on a cloud chat database for history.
-   When a connection is interrupted, users should be able to reconnect
    and synchronize history.
-   The exact synchronization protocol, conflict resolution, message
    identifiers, acknowledgement model, and behavior when one device has
    messages the other does not have are still open questions.
-   Local storage technology such as SQLite is a candidate, not a final
    selection.
-   Local history must be protected at rest, not merely encrypted during
    network transmission.

### 4.7 Active viewing device (proposed privacy feature)

A feature was proposed for accounts logged in on multiple devices: - A
user may have the app open on web and Android, for example. - When a
different trusted device becomes the active viewing device, other
devices should immediately hide or blur conversation content and clear
decrypted content from the UI. - Only the most recently
authorized/active device should be able to display decrypted messages. -
This is intended to reduce the risk of someone viewing an unattended or
secondary logged-in device.

**Important limitations and open questions:** - A disconnected device
cannot receive an immediate lock command. A short-lived authorization
lease or periodic revalidation may be needed so it locks after a
timeout. - Content already copied, photographed, screenshotted, or
otherwise captured cannot be reliably revoked. - Blocking screenshots is
platform-dependent and cannot be guaranteed on every device or
browser. - The precise rule for selecting the active device and handling
simultaneous sessions is undecided. - This feature must be designed
without weakening E2EE.

### 4.8 Security and privacy

-   E2EE for message content.
-   Separate authentication from encryption/key management.
-   Use established, audited cryptographic protocols and libraries
    rather than inventing cryptography.
-   Forward secrecy is desired.
-   Key rotation and device revocation are required design topics.
-   Minimize metadata collection and retention.
-   Avoid plaintext logs.
-   Protect local data at rest.
-   Define a threat model before making security claims.
-   Do not promise absolute anonymity or zero traces.

------------------------------------------------------------------------

## 5. Networking concepts discussed

### 5.1 WebRTC

WebRTC DataChannels were considered for real-time P2P messaging.

Security concern raised: a connection/tunnel must be established for
communication, and the user worried that a broken or intercepted tunnel
could leak packets.

Clarification discussed: - WebRTC DataChannels use DTLS for transport
encryption and authentication. - A WebRTC connection requires connection
setup, including signaling, ICE negotiation, and a DTLS handshake. - The
application can automate this process. - If both devices go offline, the
connection does not remain active. It must be re-established when they
return. - DTLS protects data in transit, but application-level E2EE and
proper key verification are still important design requirements.

### 5.2 Signaling and NAT traversal

-   Some signaling/coordination mechanism is needed to help peers
    discover each other and negotiate a connection.
-   ICE and STUN were discussed for NAT traversal.
-   TURN can relay traffic when direct connectivity fails, but the
    initial MVP may disable TURN to avoid routing message traffic
    through a third-party relay.
-   Whether to operate a minimal self-hosted signaling service, use
    another discovery approach, or allow a narrowly scoped third-party
    signaling service is unresolved.
-   A signaling service should never receive plaintext message content
    or encryption keys.
-   Direct P2P cannot be guaranteed on every network. Disabling TURN
    means some users may fail to connect in restrictive network
    conditions.

### 5.3 IP address privacy

-   IP addresses are necessary for internet routing.
-   IP address should not be used as a device ID or proof of device
    trust.
-   IP exposure between peers is a privacy consideration.
-   A relay can hide each peer's IP address from the other peer, but
    then the relay handles traffic.
-   VPNs shift trust to the VPN provider and do not provide complete
    anonymity.
-   The goal is to minimize unnecessary IP exposure, not claim that IP
    addresses are never used.

------------------------------------------------------------------------

## 6. Ideas considered but not selected for the current MVP

### 6.1 YouTube infrastructure

An idea was raised to use YouTube/Google infrastructure as an
internet-connected way to host or connect users. This was not selected.
YouTube is not designed as a general-purpose private signaling,
messaging, or relay service and would introduce platform dependency and
privacy concerns.

### 6.2 Web3 / blockchain

Web3 was considered as a way to hide or remove user footprints. It was
not selected for the core communication system because public blockchain
records can be persistent and correlatable. Blockchain does not
inherently erase traces and may conflict with deletion/privacy goals.

### 6.3 VPNs

VPNs were discussed as a way to mask a user's public IP from a
destination or peer in some network designs. A VPN does not eliminate
traces; it shifts some trust to the VPN provider. It is not currently a
core requirement.

### 6.4 LoRa / offline mesh messaging

Offline mesh networking was explored: - Radio devices can relay small
packets across multiple nodes without internet. - LoRa is suitable for
small messages, not large document transfers. - Long-distance delivery
across states would require a large, available network of relay nodes. -
Since the current MVP assumes internet connectivity, LoRa/Bluetooth mesh
is deferred.

Projects mentioned for future study: - Briar:
https://github.com/briar/briar - Bitchat:
https://github.com/permissionlesstech/bitchat - Meshtastic:
https://meshtastic.org/ - Knit: https://github.com/getknit/knit

These are research references, not selected dependencies.

------------------------------------------------------------------------

## 7. Future document and media sharing plan

Document sharing was part of the original product vision but is deferred
until messaging works.

Potential future requirements: - Direct P2P document/media transfer when
both users are online. - Chunked/streamed transfers for large files. -
Encrypted temporary object storage when the recipient is offline. - The
sender encrypts files locally; the recipient decrypts locally. - No
plaintext documents stored by intermediary storage. - Selective saving
of messages/documents to a user's own storage, potentially Google
Drive. - Automatic expiry and cleanup of unsaved temporary content. - A
proposed 15--20 minute visibility window: countdown starts when the chat
is first opened; closing the chat does not reset the timer. - Saved
content should survive temporary-message expiry.

**Clarification:** "Zero storage" was used informally in discussion. The
intended goal is no plaintext or centrally hosted conversation database.
Any temporary mailbox/object storage would still physically store
encrypted ciphertext and minimal metadata.

------------------------------------------------------------------------

## 8. Tentative project roadmap

The following seven-phase roadmap was proposed. It is a planning
outline, not a frozen commitment.

### Phase 1 --- Identity, Authentication & Device Pairing

-   User cryptographic identity.
-   Independent Device ID and key pair per device.
-   Trusted-device registry.
-   Add/revoke devices.
-   Pairing and device authorization.
-   Account authentication and recovery.
-   Multi-device account model.
-   Consider exclusive active viewing/decryption device.

### Phase 2 --- E2EE & Key Management

-   Key generation and storage.
-   Secure key exchange.
-   Session key establishment.
-   Forward secrecy.
-   Key rotation.
-   Device authorization and revocation effects on encryption keys.

### Phase 3 --- Real-Time P2P Messaging

-   Connection establishment.
-   Signaling and peer discovery.
-   NAT traversal.
-   WebRTC DataChannels or validated alternative.
-   E2EE message transport.
-   Delivery acknowledgements and connection status.
-   Session termination.

### Phase 4 --- Encrypted Local History & Reconnection Sync

-   Encrypted local message database.
-   Message IDs and ordering.
-   Reconnection after network interruption.
-   Synchronization across trusted devices.
-   Conflict handling and delivery-state reconciliation.
-   Active-device viewing lock, if retained.

### Phase 5 --- Offline Message Delivery

-   Encrypted temporary mailbox.
-   Minimal routing metadata.
-   Expiry and cleanup.
-   Delivery and deletion acknowledgements.
-   This phase introduces temporary ciphertext storage and therefore
    does not meet a strict "no intermediary storage" requirement.

### Phase 6 --- Secure Document/Media Sharing

-   Direct P2P file transfer.
-   Chunking and resumable transfers.
-   Encrypted temporary object storage for offline recipients.
-   Selective saving.
-   Personal Drive integration.

### Phase 7 --- Security Auditing & Cross-Platform Release

-   Threat modeling and security review.
-   Penetration testing and cryptographic implementation review.
-   Privacy/metadata review.
-   Android, iOS, desktop and web hardening.
-   Reliability, performance and release readiness.

------------------------------------------------------------------------

## 9. Current Phase 1 status

### Discussed / provisionally agreed

-   Multiple devices per user should be supported.
-   Every device gets its own independently generated Device ID.
-   Each device gets its own cryptographic key pair.
-   Device IDs are generated locally using secure randomness and do not
    depend on internet connectivity.
-   Device IDs are unrelated to each other, even when devices belong to
    the same account.
-   A trusted-device registry will control which devices can
    synchronize.
-   IP address will not be used as the device's identity or approval
    proof.
-   QR-based pairing, approved by an existing trusted device, is the
    current recommendation.

### Still undecided

-   Pseudonymous identity versus email/phone-based identity (or a
    combination).
-   Passkeys versus OTP and their roles.
-   Exact QR pairing protocol and verification UX.
-   Recovery if all trusted devices are lost.
-   Whether one device must be the exclusive active viewing device.
-   How device revocation affects already established sessions and
    encrypted history.
-   Whether the account has a server-side identity directory or a fully
    decentralized identity/discovery model.

### Suggested next discussion

Finalize Phase 1 identity and authentication decisions in this order: 1.
Account identity model. 2. Authentication method. 3. Device registration
and QR approval. 4. Trusted-device registry and revocation. 5. Recovery
process. 6. Multi-device active-viewing policy.

------------------------------------------------------------------------

## 10. Important unresolved engineering questions

1.  Can the system establish remote P2P connections reliably without
    TURN?
2.  What minimal signaling/discovery infrastructure is acceptable?
3.  How will peers authenticate each other and prevent man-in-the-middle
    attacks?
4.  How will trusted devices synchronize without a central message
    database?
5.  How will local history remain consistent if one device misses
    messages?
6.  What happens when one device is offline while the other sends
    messages?
7.  How should active-device lock state be enforced when a device is
    disconnected?
8.  How will key backup/recovery work without weakening E2EE?
9.  What metadata can signaling/STUN/network providers observe?
10. What is the precise threat model: network attackers, malicious
    infrastructure, compromised devices, account takeover, or an
    authorized but malicious recipient?

------------------------------------------------------------------------

## 11. Design principles

-   **E2EE by default:** Message content is encrypted on the sender's
    device and decrypted on the recipient's device.
-   **Local-first:** Keep conversation history on user-controlled
    devices wherever possible.
-   **No plaintext central storage:** No server should store readable
    conversation content.
-   **Minimal infrastructure:** Use only the infrastructure required for
    discovery, signaling, or connectivity.
-   **No invented cryptography:** Prefer mature, audited protocols and
    libraries.
-   **Explicit trust:** Only approved devices should access account
    data.
-   **Minimize metadata:** Collect and retain as little identifying
    information as practical.
-   **Honest security claims:** No absolute "unhackable," "zero trace,"
    or guaranteed deletion claims.
-   **Incremental development:** Build and validate messaging before
    adding documents, offline delivery, mesh networking, or automation.

------------------------------------------------------------------------

## 12. Terminology used in this document

-   **P2P:** Peer-to-peer communication directly between devices.
-   **E2EE:** End-to-end encryption; only authorized endpoints hold the
    keys needed to read content.
-   **DTLS:** Datagram Transport Layer Security; protects datagram-based
    transport, including WebRTC DataChannels.
-   **Signaling:** Coordination used by peers to exchange connection
    setup information.
-   **ICE:** Framework for finding a viable network path between peers.
-   **STUN:** Helps a device discover its public-facing network address
    for connectivity.
-   **TURN:** Relays traffic when a direct peer connection cannot be
    established.
-   **CSPRNG:** Cryptographically secure random number generator.
-   **Device ID:** App-generated identifier for one installation/device,
    independent of other devices.
-   **Trusted Device Registry:** The account's list of devices
    authorized to access/synchronize account data.
-   **Forward secrecy:** A property intended to prevent compromise of a
    current key from exposing past session content.

------------------------------------------------------------------------

**End of initial working document.**
