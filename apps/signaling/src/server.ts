/**
 * Shuru signaling server (walking skeleton).
 *
 * Responsibilities:
 *  - Pair two clients that know the same random rendezvous ID ("room").
 *  - Relay opaque connection-setup payloads (SDP / ICE) between them.
 *
 * Non-responsibilities (by design):
 *  - It never stores, logs or inspects message content: chat traffic goes
 *    over the WebRTC DataChannel, not through this server.
 *  - It keeps no state beyond in-memory room membership.
 *  - It does not log room IDs, IPs or payloads.
 */
import { WebSocketServer, WebSocket, type RawData } from 'ws';
import {
  MAX_SIGNALING_MESSAGE_BYTES,
  ROOM_CAPACITY,
  parseClientMessage,
  type ServerMessage,
} from '@shuru/protocol';

const HOST = process.env.HOST ?? '127.0.0.1';
const PORT = Number(process.env.PORT ?? 8787);
const HEARTBEAT_MS = 15_000;
/** Comma-separated list of allowed browser origins. Empty = allow any (dev only). */
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS ?? '')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

type Client = WebSocket & { room?: string; alive: boolean };

const rooms = new Map<string, Set<Client>>();

function send(ws: Client, msg: ServerMessage): void {
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg));
}

function peersOf(ws: Client): Client[] {
  if (!ws.room) return [];
  return [...(rooms.get(ws.room) ?? [])].filter((c) => c !== ws);
}

function leaveRoom(ws: Client): void {
  const room = ws.room;
  if (!room) return;
  ws.room = undefined;

  const members = rooms.get(room);
  if (!members) return;
  members.delete(ws);
  for (const other of members) send(other, { t: 'peer-left' });
  if (members.size === 0) rooms.delete(room);
}

function joinRoom(ws: Client, room: string): void {
  leaveRoom(ws);

  let members = rooms.get(room);
  if (!members) {
    members = new Set();
    rooms.set(room, members);
  }
  if (members.size >= ROOM_CAPACITY) {
    if (members.size === 0) rooms.delete(room);
    send(ws, { t: 'error', code: 'room-full' });
    return;
  }

  const initiator = members.size > 0;
  members.add(ws);
  ws.room = room;

  send(ws, { t: 'joined', initiator });
  for (const other of peersOf(ws)) send(other, { t: 'peer-joined' });
}

function onMessage(ws: Client, data: RawData, isBinary: boolean): void {
  if (isBinary) {
    send(ws, { t: 'error', code: 'bad-request' });
    return;
  }
  const msg = parseClientMessage(data.toString());
  if (!msg) {
    send(ws, { t: 'error', code: 'bad-request' });
    return;
  }

  switch (msg.t) {
    case 'join':
      joinRoom(ws, msg.room);
      return;
    case 'leave':
      leaveRoom(ws);
      return;
    case 'signal': {
      if (!ws.room) {
        send(ws, { t: 'error', code: 'not-joined' });
        return;
      }
      // Relay verbatim; the payload is opaque to the server.
      for (const other of peersOf(ws)) send(other, { t: 'signal', data: msg.data });
      return;
    }
  }
}

const wss = new WebSocketServer({
  host: HOST,
  port: PORT,
  maxPayload: MAX_SIGNALING_MESSAGE_BYTES,
  verifyClient: ({ origin }: { origin: string }) =>
    ALLOWED_ORIGINS.length === 0 || ALLOWED_ORIGINS.includes(origin),
});

wss.on('connection', (socket) => {
  const ws = socket as Client;
  ws.alive = true;
  ws.on('pong', () => {
    ws.alive = true;
  });
  ws.on('message', (data, isBinary) => onMessage(ws, data, isBinary));
  ws.on('close', () => leaveRoom(ws));
  ws.on('error', () => ws.terminate());
});

// Drop dead connections so the other peer learns quickly that its partner is gone.
const heartbeat = setInterval(() => {
  for (const socket of wss.clients) {
    const ws = socket as Client;
    if (!ws.alive) {
      ws.terminate();
      continue;
    }
    ws.alive = false;
    ws.ping();
  }
}, HEARTBEAT_MS);

wss.on('close', () => clearInterval(heartbeat));
wss.on('listening', () => {
  console.log(`[signaling] listening on ws://${HOST}:${PORT}`);
  if (ALLOWED_ORIGINS.length === 0) {
    console.warn('[signaling] ALLOWED_ORIGINS is empty: accepting any origin (dev only)');
  }
});

function shutdown(): void {
  for (const client of wss.clients) client.close(1001, 'server shutting down');
  wss.close(() => process.exit(0));
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
