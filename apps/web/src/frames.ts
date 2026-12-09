/**
 * Application frames carried over the DataChannel (before sealing).
 * Encoded as JSON bytes in the skeleton; the format will be revisited
 * together with the crypto choice.
 */
export type Frame =
  | { type: 'msg'; id: string; sentAt: number; text: string }
  | { type: 'ack'; id: string };

export const MAX_TEXT_LENGTH = 4000;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function encodeFrame(frame: Frame): Uint8Array {
  return encoder.encode(JSON.stringify(frame));
}

export function decodeFrame(bytes: Uint8Array): Frame | null {
  let value: unknown;
  try {
    value = JSON.parse(decoder.decode(bytes));
  } catch {
    return null;
  }
  if (typeof value !== 'object' || value === null) return null;
  const v = value as Record<string, unknown>;

  if (
    v.type === 'msg' &&
    typeof v.id === 'string' &&
    typeof v.sentAt === 'number' &&
    typeof v.text === 'string' &&
    v.text.length <= MAX_TEXT_LENGTH
  ) {
    return { type: 'msg', id: v.id, sentAt: v.sentAt, text: v.text };
  }
  if (v.type === 'ack' && typeof v.id === 'string') {
    return { type: 'ack', id: v.id };
  }
  return null;
}
