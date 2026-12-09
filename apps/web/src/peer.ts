import { parseSignalData, type SignalData } from '@shuru/protocol';

type PeerLinkOptions = {
  iceServers: RTCIceServer[];
  iceTransportPolicy: RTCIceTransportPolicy;
  sendSignal(data: SignalData): void;
  onChannelOpen(): void;
  onChannelClose(): void;
  onBytes(bytes: Uint8Array): void;
  onState(state: RTCPeerConnectionState): void;
  /** Connection is unrecoverable; the owner should tear it down and renegotiate. */
  onFailed(): void;
};

/** How long a "disconnected" connection may try to recover before we give up. */
const DISCONNECTED_GRACE_MS = 5_000;

/**
 * One WebRTC connection attempt between two peers.
 * Create a new PeerLink for every (re)negotiation; never reuse a closed one.
 */
export class PeerLink {
  private readonly pc: RTCPeerConnection;
  private channel: RTCDataChannel | null = null;
  private pendingCandidates: RTCIceCandidateInit[] = [];
  private remoteDescriptionSet = false;
  private disconnectTimer: ReturnType<typeof setTimeout> | undefined;
  private closed = false;

  constructor(private readonly opts: PeerLinkOptions) {
    this.pc = new RTCPeerConnection({
      iceServers: opts.iceServers,
      iceTransportPolicy: opts.iceTransportPolicy,
    });

    this.pc.onicecandidate = ({ candidate }) => {
      if (!candidate) return; // end of candidates
      opts.sendSignal({
        kind: 'candidate',
        candidate: {
          candidate: candidate.candidate,
          sdpMid: candidate.sdpMid,
          sdpMLineIndex: candidate.sdpMLineIndex,
          usernameFragment: candidate.usernameFragment,
        },
      });
    };

    this.pc.ondatachannel = ({ channel }) => this.attachChannel(channel);

    this.pc.onconnectionstatechange = () => {
      const state = this.pc.connectionState;
      opts.onState(state);
      clearTimeout(this.disconnectTimer);
      if (state === 'failed') {
        this.fail();
      } else if (state === 'disconnected') {
        this.disconnectTimer = setTimeout(() => this.fail(), DISCONNECTED_GRACE_MS);
      }
    };
  }

  get isOpen(): boolean {
    return this.channel?.readyState === 'open';
  }

  /** Called on the side that creates the offer. */
  async startAsInitiator(): Promise<void> {
    this.attachChannel(this.pc.createDataChannel('chat', { ordered: true }));
    const offer = await this.pc.createOffer();
    await this.pc.setLocalDescription(offer);
    this.sendDescription();
  }

  async handleSignal(raw: unknown): Promise<void> {
    const signal = parseSignalData(raw);
    if (!signal || this.closed) return;

    if (signal.kind === 'description') {
      await this.pc.setRemoteDescription(signal.description);
      this.remoteDescriptionSet = true;
      for (const c of this.pendingCandidates) await this.pc.addIceCandidate(c);
      this.pendingCandidates = [];

      if (signal.description.type === 'offer') {
        const answer = await this.pc.createAnswer();
        await this.pc.setLocalDescription(answer);
        this.sendDescription();
      }
      return;
    }

    if (this.remoteDescriptionSet) {
      await this.pc.addIceCandidate(signal.candidate);
    } else {
      this.pendingCandidates.push(signal.candidate);
    }
  }

  send(bytes: Uint8Array): boolean {
    if (!this.isOpen || !this.channel) return false;
    this.channel.send(bytes as Uint8Array<ArrayBuffer>);
    return true;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.disconnectTimer);
    this.channel?.close();
    this.pc.close();
  }

  private sendDescription(): void {
    const local = this.pc.localDescription;
    if (!local || (local.type !== 'offer' && local.type !== 'answer')) return;
    this.opts.sendSignal({ kind: 'description', description: { type: local.type, sdp: local.sdp } });
  }

  private attachChannel(channel: RTCDataChannel): void {
    this.channel = channel;
    channel.binaryType = 'arraybuffer';
    channel.onopen = () => this.opts.onChannelOpen();
    channel.onclose = () => {
      if (!this.closed) this.opts.onChannelClose();
    };
    channel.onmessage = (event) => {
      if (event.data instanceof ArrayBuffer) this.opts.onBytes(new Uint8Array(event.data));
    };
  }

  private fail(): void {
    if (this.closed) return;
    this.opts.onFailed();
  }
}
