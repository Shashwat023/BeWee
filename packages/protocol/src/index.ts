/**
 * Signaling protocol shared by the signaling server and clients.
 *
 * The signaling server only coordinates connection setup (SDP + ICE).
 * It never sees message content or keys: `signal.data` is relayed as-is
 * and is never interpreted by the server.
 */

/** Rendezvous IDs are random base64url strings (>= 16 bytes of entropy). */
export const ROOM_ID_PATTERN = /^[A-Za-z0-9_-]{22,64}$/;

/** Upper bound for a single signaling message (SDP fits comfortably). */
export const MAX_SIGNALING_MESSAGE_BYTES = 64 * 1024;

/** A rendezvous is strictly 1:1 in the skeleton. */
export const ROOM_CAPACITY = 2;

// ---- Opaque signal payloads (interpreted only by clients) ----

export type SessionDescription = {
  type: 'offer' | 'answer';
  sdp: string;
};

export type IceCandidate = {
  candidate: string;
  sdpMid?: string | null;
  sdpMLineIndex?: number | null;
  usernameFragment?: string | null;
};

export type SignalData =
  | { kind: 'description'; description: SessionDescription }
  | { kind: 'candidate'; candidate: IceCandidate };

// ---- Client -> server ----

export type ClientMessage =
  | { t: 'join'; room: string }
  | { t: 'signal'; data: unknown }
  | { t: 'leave' };

// ---- Server -> client ----

export type ServerErrorCode = 'bad-request' | 'room-full' | 'not-joined';

export type ServerMessage =
  /** You joined. `initiator` is true when a peer was already waiting: you create the offer. */
  | { t: 'joined'; initiator: boolean }
  /** Another peer joined your room: expect an offer from them. */
  | { t: 'peer-joined' }
  /** The other peer left or disconnected. */
  | { t: 'peer-left' }
  | { t: 'signal'; data: unknown }
  | { t: 'error'; code: ServerErrorCode };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function parseClientMessage(text: string): ClientMessage | null {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isRecord(value)) return null;

  switch (value.t) {
    case 'join':
      return typeof value.room === 'string' && ROOM_ID_PATTERN.test(value.room)
        ? { t: 'join', room: value.room }
        : null;
    case 'signal':
      return isRecord(value.data) ? { t: 'signal', data: value.data } : null;
    case 'leave':
      return { t: 'leave' };
    default:
      return null;
  }
}

export function parseServerMessage(text: string): ServerMessage | null {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isRecord(value)) return null;

  switch (value.t) {
    case 'joined':
      return typeof value.initiator === 'boolean' ? { t: 'joined', initiator: value.initiator } : null;
    case 'peer-joined':
    case 'peer-left':
      return { t: value.t };
    case 'signal':
      return { t: 'signal', data: value.data };
    case 'error':
      return value.code === 'bad-request' || value.code === 'room-full' || value.code === 'not-joined'
        ? { t: 'error', code: value.code }
        : null;
    default:
      return null;
  }
}

/** Client-side validation of a relayed signal payload. */
export function parseSignalData(value: unknown): SignalData | null {
  if (!isRecord(value)) return null;

  if (value.kind === 'description' && isRecord(value.description)) {
    const { type, sdp } = value.description;
    if ((type === 'offer' || type === 'answer') && typeof sdp === 'string') {
      return { kind: 'description', description: { type, sdp } };
    }
    return null;
  }

  if (value.kind === 'candidate' && isRecord(value.candidate)) {
    const c = value.candidate;
    if (typeof c.candidate !== 'string') return null;
    return {
      kind: 'candidate',
      candidate: {
        candidate: c.candidate,
        sdpMid: typeof c.sdpMid === 'string' ? c.sdpMid : null,
        sdpMLineIndex: typeof c.sdpMLineIndex === 'number' ? c.sdpMLineIndex : null,
        usernameFragment: typeof c.usernameFragment === 'string' ? c.usernameFragment : null,
      },
    };
  }

  return null;
}
