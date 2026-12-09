import { ROOM_ID_PATTERN } from '@shuru/protocol';
import { ChatSession, type ChatMessage, type PeerStatus } from './chat.ts';
import { insecurePassthroughCipher } from './cipher.ts';
import { randomId } from './ids.ts';
import './style.css';

const app = document.querySelector<HTMLDivElement>('#app')!;

/**
 * The rendezvous ID lives in the URL fragment (#r=...). Fragments are never
 * sent to the web server, so only the signaling server ever sees it.
 */
function roomFromHash(): string | null {
  const room = new URLSearchParams(location.hash.slice(1)).get('r');
  return room && ROOM_ID_PATTERN.test(room) ? room : null;
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Partial<HTMLElementTagNameMap[K]> = {},
  children: (Node | string)[] = [],
): HTMLElementTagNameMap[K] {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

// ---- landing ----

function renderLanding(): void {
  const input = el('input', {
    placeholder: 'Paste an invite link',
    autocomplete: 'off',
    spellcheck: false,
  });
  const error = el('p', { className: 'error' });

  const startBtn = el('button', { className: 'primary', textContent: 'Start a new chat' });
  startBtn.onclick = () => {
    location.hash = `r=${randomId()}`;
  };

  const joinForm = el('form', { className: 'join' }, [
    input,
    el('button', { type: 'submit', textContent: 'Join' }),
  ]);
  joinForm.onsubmit = (e) => {
    e.preventDefault();
    const value = input.value.trim();
    const hash = value.includes('#') ? value.slice(value.indexOf('#') + 1) : `r=${value}`;
    const room = new URLSearchParams(hash).get('r');
    if (room && ROOM_ID_PATTERN.test(room)) {
      location.hash = `r=${room}`;
    } else {
      error.textContent = 'That does not look like a valid invite link.';
    }
  };

  app.replaceChildren(
    el('main', { className: 'landing' }, [
      el('h1', { textContent: 'Shuru' }),
      el('p', {
        className: 'muted',
        textContent: 'Private, peer-to-peer messaging. Walking-skeleton prototype.',
      }),
      startBtn,
      el('p', { className: 'muted small', textContent: 'or join with an invite link' }),
      joinForm,
      error,
    ]),
  );
  startBtn.focus();
}

// ---- chat ----

const PEER_LABEL: Record<PeerStatus, string> = {
  waiting: 'Waiting for the other person',
  connecting: 'Connecting…',
  connected: 'Connected',
  reconnecting: 'Reconnecting…',
};

const STATUS_LABEL: Record<ChatMessage['status'], string> = {
  queued: 'queued',
  sent: 'sent',
  delivered: 'delivered',
};

function renderChat(room: string): void {
  const inviteLink = `${location.origin}${location.pathname}#r=${room}`;

  const signalPill = el('span', { className: 'pill' });
  const peerPill = el('span', { className: 'pill' });
  const errorBox = el('p', { className: 'error' });
  const list = el('ol', { className: 'messages', ariaLive: 'polite' });
  const input = el('input', {
    placeholder: 'Type a message',
    autocomplete: 'off',
    maxLength: 4000,
  });

  const copyBtn = el('button', { textContent: 'Copy invite link' });
  copyBtn.onclick = async () => {
    try {
      await navigator.clipboard.writeText(inviteLink);
      copyBtn.textContent = 'Copied';
    } catch {
      prompt('Copy this invite link:', inviteLink);
    }
    setTimeout(() => (copyBtn.textContent = 'Copy invite link'), 1500);
  };

  const leaveBtn = el('button', { textContent: 'Leave' });
  leaveBtn.onclick = () => {
    location.hash = '';
  };

  const form = el('form', { className: 'composer' }, [
    input,
    el('button', { type: 'submit', className: 'primary', textContent: 'Send' }),
  ]);

  const cipher = insecurePassthroughCipher;

  const session = new ChatSession(room, cipher, render);
  form.onsubmit = (e) => {
    e.preventDefault();
    session.sendText(input.value);
    input.value = '';
    input.focus();
  };

  function render(): void {
    const { signaling, peer, error } = session.view;
    signalPill.textContent = `Signaling: ${signaling}`;
    signalPill.dataset.state = signaling === 'open' ? 'ok' : 'warn';
    const { route } = session.view;
    peerPill.textContent =
      peer === 'connected' && route
        ? `${PEER_LABEL[peer]} (${route.localType === 'relay' || route.remoteType === 'relay' ? 'via TURN relay' : 'direct P2P'})`
        : PEER_LABEL[peer];
    peerPill.dataset.route = route ? `${route.localType}/${route.remoteType}/${route.protocol ?? '?'}` : '';
    peerPill.dataset.state = peer === 'connected' ? 'ok' : 'warn';
    errorBox.textContent = error ?? '';

    list.replaceChildren(
      ...[...session.messages.values()].map((m) =>
        el('li', { className: `msg ${m.from}` }, [
          el('span', { className: 'text', textContent: m.text }),
          el('span', {
            className: 'meta',
            textContent:
              new Date(m.sentAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) +
              (m.from === 'me' ? ` · ${STATUS_LABEL[m.status]}` : ''),
          }),
        ]),
      ),
    );
    list.scrollTop = list.scrollHeight;
  }

  app.replaceChildren(
    el('main', { className: 'chat' }, [
      el('header', {}, [
        el('div', { className: 'title' }, [
          el('h1', { textContent: 'Shuru' }),
          el('code', { className: 'room', textContent: room.slice(0, 8) + '…', title: room }),
        ]),
        el('div', { className: 'actions' }, [copyBtn, leaveBtn]),
      ]),
      el('div', { className: 'status' }, [signalPill, peerPill]),
      cipher.endToEndEncrypted
        ? el('span')
        : el('p', {
            className: 'banner',
            textContent:
              'Prototype: no end-to-end encryption yet. Messages are protected in transit by WebRTC (DTLS) only.',
          }),
      errorBox,
      list,
      form,
    ]),
  );

  render();
  session.start();
  input.focus();

  window.addEventListener('hashchange', () => session.stop(), { once: true });
}

// ---- routing ----

function route(): void {
  const room = roomFromHash();
  if (room) renderChat(room);
  else renderLanding();
}

window.addEventListener('hashchange', route);
route();
