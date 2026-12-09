import type { ServerMessage } from '@shuru/protocol';
import type { FrameCipher } from './cipher.ts';
import { config } from './config.ts';
import { decodeFrame, encodeFrame, MAX_TEXT_LENGTH, type Frame } from './frames.ts';
import { randomId } from './ids.ts';
import { PeerLink } from './peer.ts';
import { SignalingClient, type SignalingStatus } from './signaling.ts';

export type DeliveryStatus = 'queued' | 'sent' | 'delivered';

export type ChatMessage = {
  id: string;
  from: 'me' | 'peer';
  text: string;
  sentAt: number;
  status: DeliveryStatus;
};

export type PeerStatus = 'waiting' | 'connecting' | 'connected' | 'reconnecting';

export type SessionView = {
  signaling: SignalingStatus;
  peer: PeerStatus;
  error: string | null;
};

/**
 * One 1:1 conversation over a rendezvous room.
 *
 * - Messages typed while disconnected are queued and flushed on reconnect.
 * - Messages that were sent but never acknowledged are re-sent after a
 *   reconnect; the receiver de-duplicates by message ID.
 * - History is in memory only in the skeleton (encrypted local storage is Phase 4).
 */
export class ChatSession {
  readonly messages = new Map<string, ChatMessage>();
  readonly view: SessionView = { signaling: 'connecting', peer: 'waiting', error: null };

  private readonly signaling: SignalingClient;
  private link: PeerLink | null = null;
  private flushing = false;

  constructor(
    room: string,
    private readonly cipher: FrameCipher,
    private readonly onChange: () => void,
  ) {
    this.signaling = new SignalingClient(config.signalingUrl, room, {
      onStatus: (status) => {
        this.view.signaling = status;
        if (status === 'open') this.view.error = null;
        this.onChange();
      },
      onMessage: (msg) => this.onServerMessage(msg),
    });
  }

  start(): void {
    this.signaling.start();
  }

  stop(): void {
    this.closeLink();
    this.signaling.stop();
  }

  sendText(rawText: string): void {
    const text = rawText.trim().slice(0, MAX_TEXT_LENGTH);
    if (!text) return;
    const id = randomId();
    this.messages.set(id, { id, from: 'me', text, sentAt: Date.now(), status: 'queued' });
    this.onChange();
    void this.flush();
  }

  // ---- signaling ----

  private onServerMessage(msg: ServerMessage): void {
    switch (msg.t) {
      case 'joined':
        if (msg.initiator) {
          this.newLink(true);
        } else {
          this.closeLink();
          this.view.peer = 'waiting';
        }
        break;
      case 'peer-joined':
        // The newcomer creates the offer; we wait for it.
        this.newLink(false);
        break;
      case 'peer-left':
        this.closeLink();
        this.view.peer = 'waiting';
        break;
      case 'signal':
        if (!this.link) this.newLink(false);
        this.link?.handleSignal(msg.data).catch((err: unknown) => {
          console.warn('[chat] signal handling failed', err);
          this.renegotiate();
        });
        break;
      case 'error':
        this.view.error =
          msg.code === 'room-full'
            ? 'This chat already has two participants.'
            : `Signaling error: ${msg.code}`;
        break;
    }
    this.onChange();
  }

  // ---- peer connection ----

  private newLink(initiator: boolean): void {
    this.closeLink();
    this.view.peer = 'connecting';

    const link: PeerLink = new PeerLink({
      iceServers: config.iceServers,
      iceTransportPolicy: config.iceTransportPolicy,
      sendSignal: (data) => this.signaling.sendSignal(data),
      onChannelOpen: () => {
        if (this.link !== link) return;
        this.view.peer = 'connected';
        this.onChange();
        void this.flush();
      },
      onChannelClose: () => {
        if (this.link !== link) return;
        this.requeueUnacknowledged();
        this.view.peer = 'reconnecting';
        this.onChange();
      },
      onBytes: (bytes) => {
        if (this.link === link) void this.receive(bytes);
      },
      onState: () => {},
      onFailed: () => {
        if (this.link === link) this.renegotiate();
      },
    });
    this.link = link;

    if (initiator) {
      link.startAsInitiator().catch((err: unknown) => {
        console.warn('[chat] failed to create offer', err);
        this.renegotiate();
      });
    }
  }

  private closeLink(): void {
    if (!this.link) return;
    this.link.close();
    this.link = null;
    this.requeueUnacknowledged();
  }

  /** Tear down the broken connection and negotiate a fresh one via the signaling server. */
  private renegotiate(): void {
    this.closeLink();
    this.view.peer = 'reconnecting';
    this.onChange();
    this.signaling.rejoin();
  }

  // ---- messages ----

  private requeueUnacknowledged(): void {
    for (const m of this.messages.values()) {
      if (m.from === 'me' && m.status === 'sent') m.status = 'queued';
    }
  }

  private async flush(): Promise<void> {
    if (this.flushing) return;
    this.flushing = true;
    try {
      for (const m of this.messages.values()) {
        if (m.from !== 'me' || m.status !== 'queued') continue;
        const ok = await this.sendFrame({ type: 'msg', id: m.id, sentAt: m.sentAt, text: m.text });
        if (!ok) break;
        m.status = 'sent';
        this.onChange();
      }
    } finally {
      this.flushing = false;
    }
  }

  private async sendFrame(frame: Frame): Promise<boolean> {
    const link = this.link;
    if (!link?.isOpen) return false;
    const sealed = await this.cipher.seal(encodeFrame(frame));
    return link.send(sealed);
  }

  private async receive(bytes: Uint8Array): Promise<void> {
    let frame: Frame | null;
    try {
      frame = decodeFrame(await this.cipher.open(bytes));
    } catch {
      frame = null;
    }
    if (!frame) return;

    if (frame.type === 'msg') {
      if (!this.messages.has(frame.id)) {
        this.messages.set(frame.id, {
          id: frame.id,
          from: 'peer',
          text: frame.text,
          sentAt: frame.sentAt,
          status: 'delivered',
        });
        this.onChange();
      }
      // Always ack, including duplicates, so the sender stops re-sending.
      await this.sendFrame({ type: 'ack', id: frame.id });
      return;
    }

    const mine = this.messages.get(frame.id);
    if (mine && mine.from === 'me' && mine.status !== 'delivered') {
      mine.status = 'delivered';
      this.onChange();
    }
  }
}
