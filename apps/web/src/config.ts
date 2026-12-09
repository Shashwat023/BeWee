function parseIceServers(raw: string | undefined): RTCIceServer[] {
  if (!raw) return [];
  try {
    const value: unknown = JSON.parse(raw);
    return Array.isArray(value) ? (value as RTCIceServer[]) : [];
  } catch {
    console.warn('[config] VITE_ICE_SERVERS is not valid JSON; using no ICE servers');
    return [];
  }
}

export const config = {
  signalingUrl: import.meta.env.VITE_SIGNALING_URL ?? 'ws://127.0.0.1:8787',
  iceServers: parseIceServers(import.meta.env.VITE_ICE_SERVERS),
  iceTransportPolicy: (import.meta.env.VITE_ICE_TRANSPORT_POLICY === 'relay'
    ? 'relay'
    : 'all') as RTCIceTransportPolicy,
};
