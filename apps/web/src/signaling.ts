import { parseServerMessage, type ServerMessage, type SignalData } from '@shuru/protocol';

export type SignalingStatus = 'connecting' | 'open' | 'closed';

type Handlers = {
  onStatus(status: SignalingStatus): void;
  onMessage(msg: ServerMessage): void;
};

const BASE_DELAY_MS = 500;
const MAX_DELAY_MS = 10_000;

/** WebSocket client for the signaling server, with automatic reconnect + rejoin. */
export class SignalingClient {
  private ws: WebSocket | null = null;
  private stopped = false;
  private attempt = 0;
  private retryTimer: ReturnType<typeof setTimeout> | undefined;

  constructor(
    private readonly url: string,
    private readonly room: string,
    private readonly handlers: Handlers,
  ) {}

  start(): void {
    this.stopped = false;
    this.connect();
  }

  stop(): void {
    this.stopped = true;
    clearTimeout(this.retryTimer);
    this.ws?.close(1000);
    this.ws = null;
  }

  sendSignal(data: SignalData): void {
    this.send({ t: 'signal', data });
  }

  /** Leave and re-join the room, so the peer connection is renegotiated from scratch. */
  rejoin(): void {
    this.send({ t: 'leave' });
    this.send({ t: 'join', room: this.room });
  }

  private send(msg: object): void {
    if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify(msg));
  }

  private connect(): void {
    this.handlers.onStatus('connecting');
    const ws = new WebSocket(this.url);
    this.ws = ws;

    ws.onopen = () => {
      this.attempt = 0;
      this.handlers.onStatus('open');
      this.send({ t: 'join', room: this.room });
    };

    ws.onmessage = (event) => {
      if (typeof event.data !== 'string') return;
      const msg = parseServerMessage(event.data);
      if (msg) this.handlers.onMessage(msg);
    };

    ws.onclose = () => {
      if (this.ws !== ws) return;
      this.ws = null;
      this.handlers.onStatus('closed');
      if (!this.stopped) this.scheduleReconnect();
    };
  }

  private scheduleReconnect(): void {
    const exp = Math.min(MAX_DELAY_MS, BASE_DELAY_MS * 2 ** this.attempt);
    const delay = exp / 2 + Math.random() * (exp / 2); // jitter
    this.attempt += 1;
    this.retryTimer = setTimeout(() => this.connect(), delay);
  }
}
