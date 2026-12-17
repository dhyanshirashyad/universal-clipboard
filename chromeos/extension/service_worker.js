import {
  SessionCipher,
  b64Decode,
  b64Encode,
  concatBytes,
  generateIdentity,
  hkdfSha256,
  hmacSha256,
  sha256,
  signTranscript,
  toHex,
  verifyHmacSha256,
  verifyTranscript,
} from './crypto/protocol.js';

const enc = new TextEncoder();
let ws = null;
let cipher = null;
let keepAliveId = null;
let reconnectTimer = null;
let clock = 0;
let seq = 0;
let statusText = 'Disconnected';
let pendingPairing = null;
let pendingPairingSocket = null;
const recentEvents = new Map();

function openKeyDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('uclip_keystore', 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains('keys')) {
        req.result.createObjectStore('keys');
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGetKey(name) {
  const db = await openKeyDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('keys', 'readonly');
    const r = tx.objectStore('keys').get(name);
    r.onsuccess = () => resolve(r.result || null);
    r.onerror = () => reject(r.error);
  });
}

async function idbPutKey(name, key) {
  const db = await openKeyDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('keys', 'readwrite');
    tx.objectStore('keys').put(key, name);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function getState() {
  const data = await chrome.storage.local.get(['identity', 'peer', 'paused', 'privateMode']);
  let privKey = typeof indexedDB !== 'undefined' ? await idbGetKey('ed25519_private') : null;
  if (typeof indexedDB !== 'undefined' && !privKey && data.identity && data.identity.pkcs8B64) {
    privKey = await crypto.subtle.importKey('pkcs8', b64Decode(data.identity.pkcs8B64), { name: 'Ed25519' }, false, ['sign']);
    await idbPutKey('ed25519_private', privKey);
    const migrated = { deviceId: data.identity.deviceId, certFp: data.identity.certFp, spkiB64: data.identity.spkiB64 };
    data.identity = migrated;
    await chrome.storage.local.set({ identity: migrated });
  } else if (!data.identity || (typeof indexedDB !== 'undefined' && !privKey && !data.identity.pkcs8B64)) {
    const generated = await generateIdentity();
    privKey = generated.privateKey || null;
    if (privKey) {
      await idbPutKey('ed25519_private', privKey);
    }
    data.identity = {
      deviceId: generated.deviceId,
      certFp: generated.certFp,
      spkiB64: generated.spkiB64,
      ...(generated.pkcs8B64 ? { pkcs8B64: generated.pkcs8B64 } : {}),
    };
    await chrome.storage.local.set({ identity: data.identity });
  }
  const identityWithKey = privKey ? { ...data.identity, privateKey: privKey } : data.identity;
  return {
    identity: identityWithKey,
    peer: data.peer || null,
    paused: Boolean(data.paused),
    privateMode: Boolean(data.privateMode),
  };
}

async function ensureOffscreen(active) {
  const existing = await chrome.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'] });
  if (active && existing.length === 0) {
    await chrome.offscreen.createDocument({
      url: 'offscreen.html',
      reasons: ['CLIPBOARD'],
      justification: 'Read and write ChromeOS system clipboard for Universal Clipboard synchronization.',
    });
  } else if (!active && existing.length > 0) {
    await chrome.offscreen.closeDocument();
  }
}

function stopKeepAlive() {
  if (keepAliveId) {
    clearInterval(keepAliveId);
    keepAliveId = null;
  }
}

function startKeepAlive() {
  stopKeepAlive();
  keepAliveId = setInterval(() => {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'ping', ts: Date.now() }));
    }
  }, 20000);
}

async function startPairing(host, port, pin) {
  const { identity } = await getState();
  const socket = new WebSocket(`ws://${host}:${port}`);
  const eph = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const ephPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const nonce = crypto.getRandomValues(new Uint8Array(16));

  return new Promise((resolve, reject) => {
    let responderInfo = null;
    let authKey = null;
    let tHash = null;

    socket.onopen = () => {
      socket.send(JSON.stringify({ type: 'pair_hello_init' }));
    };

    socket.onmessage = async (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'pair_server_info') {
          const sig = await signTranscript(identity.privateKey || identity.pkcs8B64, [
            enc.encode('uclip-v1-pair-hello'),
            enc.encode('initiator'),
            enc.encode(identity.deviceId),
            enc.encode(msg.device_id),
            enc.encode(identity.certFp),
            enc.encode(msg.cert_fp),
            ephPub,
            nonce,
          ]);
          socket.send(
            JSON.stringify({
              type: 'pair_request',
              platform_family: 'chromeos',
              cert_der_b64: identity.spkiB64,
              hello: {
                device_id: identity.deviceId,
                device_name: 'ChromeOS',
                cert_fp: identity.certFp,
                x25519_pub_b64: b64Encode(ephPub),
                nonce_b64: b64Encode(nonce),
                signature_b64: b64Encode(sig),
              },
            })
          );
          return;
        }
        if (msg.type === 'pair_challenge') {
          const r = msg.hello;
          const spkiB64 = msg.responder_spki_b64;
          if (!spkiB64) throw new Error('missing_responder_spki');
          const rPubBytes = b64Decode(r.x25519_pub_b64);
          const rNonce = b64Decode(r.nonce_b64);
          const sigValid = await verifyTranscript(spkiB64, r.signature_b64, [
            enc.encode('uclip-v1-pair-hello'),
            enc.encode('responder'),
            enc.encode(r.device_id),
            enc.encode(identity.deviceId),
            enc.encode(r.cert_fp),
            enc.encode(identity.certFp),
            rPubBytes,
            rNonce,
          ]);
          if (!sigValid) throw new Error('bad_responder_signature');

          responderInfo = { ...r, spkiB64 };
          const rPub = await crypto.subtle.importKey('raw', rPubBytes, { name: 'X25519' }, false, []);
          const shared = new Uint8Array(
            await crypto.subtle.deriveBits({ name: 'X25519', public: rPub }, eph.privateKey, 256)
          );
          const [lowId, highId, lowFp, highFp, lowPub, highPub, lowNonce, highNonce] =
            identity.deviceId < r.device_id
              ? [identity.deviceId, r.device_id, identity.certFp, r.cert_fp, ephPub, rPubBytes, nonce, rNonce]
              : [r.device_id, identity.deviceId, r.cert_fp, identity.certFp, rPubBytes, ephPub, rNonce, nonce];
          const pipe = enc.encode('|');
          tHash = await sha256(
            concatBytes(
              enc.encode(lowId), pipe, enc.encode(highId), pipe,
              enc.encode(lowFp), pipe, enc.encode(highFp), pipe,
              lowPub, pipe, highPub, pipe, lowNonce, pipe, highNonce
            )
          );
          authKey = await hkdfSha256(shared, tHash, `uclip-v1-pair-auth:${pin}`, 32);
          const pairRoot = await hkdfSha256(shared, tHash, 'uclip-v1-pair-root', 32);
          const sasBytes = await hkdfSha256(shared, tHash, 'uclip-v1-sas', 4);
          const sasNum = new DataView(sasBytes.buffer).getUint32(0, false) % 1_000_000;
          const sas = String(sasNum).padStart(6, '0');
          const proof = await hmacSha256(authKey, concatBytes(enc.encode('initiator:'), tHash));
          responderInfo.pairRootB64 = b64Encode(pairRoot);
          responderInfo.sas = sas;
          socket.send(JSON.stringify({ type: 'pair_verify', proof_b64: b64Encode(proof) }));
        } else if (msg.type === 'pair_confirm') {
          if (!authKey || !tHash || !msg.proof_b64) throw new Error('missing_responder_proof');
          const proofValid = await verifyHmacSha256(
            authKey,
            concatBytes(enc.encode('responder:'), tHash),
            b64Decode(msg.proof_b64)
          );
          if (!proofValid) throw new Error('bad_responder_proof');

          pendingPairing = {
            deviceId: responderInfo.device_id,
            name: msg.responder_device_name || responderInfo.device_name || 'Peer',
            host,
            port: Number(port),
            certFp: msg.responder_cert_fp || responderInfo.cert_fp,
            spkiB64: responderInfo.spkiB64,
            pairRootB64: responderInfo.pairRootB64,
            sas: responderInfo.sas,
          };
          // Keep pairing socket open until user confirms SAS in popup (pair_commit).
          pendingPairingSocket = socket;
          resolve(pendingPairing);
        } else if (msg.type === 'pair_rejected') {
          socket.close();
          reject(new Error(msg.reason || 'pair_rejected'));
        }
      } catch (err) {
        socket.close();
        reject(err);
      }
    };
    socket.onerror = () => reject(new Error('websocket_connect_failed'));
  });
}

async function connectPeer() {
  const { identity, peer, paused } = await getState();
  if (!peer || paused) {
    statusText = paused ? 'Paused' : 'Not Paired';
    await ensureOffscreen(false);
    return;
  }
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
  statusText = 'Connecting…';

  const eph = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const ephPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  const socket = new WebSocket(`ws://${peer.host}:${peer.port}`);
  ws = socket;
  cipher = null;

  socket.onopen = async () => {
    const sig = await signTranscript(identity.privateKey || identity.pkcs8B64, [
      enc.encode('uclip-v1-sync-auth'),
      enc.encode('initiator'),
      enc.encode(identity.deviceId),
      enc.encode(peer.deviceId),
      enc.encode(identity.certFp),
      enc.encode(peer.certFp),
      ephPub,
      nonce,
    ]);
    socket.send(
      JSON.stringify({
        type: 'sync_hello',
        device_id: identity.deviceId,
        x25519_pub_b64: b64Encode(ephPub),
        nonce_b64: b64Encode(nonce),
        signature_b64: b64Encode(sig),
      })
    );
  };

  socket.onmessage = async (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg.type === 'sync_rejected') {
        statusText = `Rejected (${msg.reason})`;
        socket.close();
        return;
      }
      if (msg.type === 'sync_ack') {
        const rPubBytes = b64Decode(msg.x25519_pub_b64);
        const rNonce = b64Decode(msg.nonce_b64);
        if (msg.device_id !== peer.deviceId || !peer.spkiB64) {
          throw new Error('missing_or_mismatched_peer_identity');
        }
        const ackValid = await verifyTranscript(peer.spkiB64, msg.signature_b64, [
          enc.encode('uclip-v1-sync-auth'),
          enc.encode('responder'),
          enc.encode(peer.deviceId),
          enc.encode(identity.deviceId),
          enc.encode(peer.certFp),
          enc.encode(identity.certFp),
          rPubBytes,
          rNonce,
        ]);
        if (!ackValid) throw new Error('bad_sync_ack_signature');

        const rPub = await crypto.subtle.importKey('raw', rPubBytes, { name: 'X25519' }, false, []);
        const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'X25519', public: rPub }, eph.privateKey, 256));
        const cmp = nonce.every((v, i) => v === rNonce[i]) ? 0 : nonce.findIndex((v, i) => v !== rNonce[i]);
        const firstLess = cmp >= 0 && nonce[cmp] < rNonce[cmp];
        const salt = await sha256(firstLess ? concatBytes(nonce, rNonce) : concatBytes(rNonce, nonce));
        cipher = await SessionCipher.create(identity.deviceId, peer.deviceId, b64Decode(peer.pairRootB64), shared, salt);
        return;
      }
      if (msg.type === 'sync_ready' && cipher && statusText !== 'Connected') {
        const ready = cipher.open(msg.envelope, 'sync_ready');
        clock = Math.max(clock, ready.lamport_clock || 0);
        const env = cipher.seal('sync_ready', cipher.sessionId, clock, 0, Date.now(), 60, {
          ready: true,
          device_id: identity.deviceId,
          lamport_clock: clock,
          features: ['clipboard_text_v1', 'clipboard_text_only_v1', 'clipboard_pull_v1'],
        });
        socket.send(JSON.stringify({ type: 'sync_ready', envelope: env }));
        statusText = 'Connected';
        startKeepAlive();
        await ensureOffscreen(true);
        return;
      }
      if (msg.type === 'ping') {
        socket.send(JSON.stringify({ type: 'pong', ts: msg.ts }));
        return;
      }
      if (msg.type === 'clipboard_event' && cipher) {
        const envHeader = msg.envelope;
        const payload = cipher.open(envHeader, 'clipboard_event');
        if (
          payload.event_id !== envHeader.event_id ||
          payload.origin_device_id !== envHeader.origin_device_id ||
          payload.lamport_clock !== envHeader.lamport_clock ||
          payload.origin_seq !== envHeader.origin_seq ||
          payload.created_at_ms !== envHeader.created_at_ms ||
          payload.ttl_seconds !== envHeader.ttl_seconds ||
          payload.content_type !== 'text/plain;charset=utf-8'
        ) {
          throw new Error('mismatched_clipboard_metadata');
        }
        const rawBytes = enc.encode(payload.text);
        if (
          rawBytes.length !== payload.byte_length ||
          toHex(await sha256(rawBytes)) !== payload.content_sha256
        ) {
          throw new Error('mismatched_clipboard_digest');
        }

        const { paused: isPaused } = await getState();
        const now = Date.now();
        let outcome = 'applied_to_os';
        if (isPaused) {
          outcome = 'rejected_policy';
        } else if (now - payload.created_at_ms > Math.min(payload.ttl_seconds || 120, 120) * 1000) {
          outcome = 'rejected_expired';
        } else if (recentEvents.has(payload.event_id)) {
          outcome = 'already_processed';
        } else {
          if (recentEvents.size >= 1000) {
            const oldestKey = recentEvents.keys().next().value;
            recentEvents.delete(oldestKey);
          }
          recentEvents.set(payload.event_id, now);
          clock = Math.max(clock, payload.lamport_clock || 0);
          await ensureOffscreen(true);
          const resp = await chrome.runtime.sendMessage({
            target: 'offscreen',
            type: 'write_clipboard',
            text: payload.text,
          });
          if (!resp || !resp.ok) outcome = 'write_failed';
        }
        const recEnv = cipher.seal('clipboard_receipt', payload.event_id, clock, 0, Date.now(), 60, {
          event_id: payload.event_id,
          responder_device_id: identity.deviceId,
          outcome,
          applied_to_os: outcome === 'applied_to_os',
          responder_lamport_clock: clock,
        });
        socket.send(JSON.stringify({ type: 'clipboard_receipt', envelope: recEnv }));
      }
    } catch {
      socket.close();
    }
  };

  socket.onclose = async () => {
    stopKeepAlive();
    cipher = null;
    const { peer: currentPeer, paused: isPaused } = await getState();
    statusText = isPaused ? 'Paused' : currentPeer ? 'Disconnected' : 'Not Paired';
    if (currentPeer && !isPaused) {
      clearTimeout(reconnectTimer);
      reconnectTimer = setTimeout(connectPeer, 5000);
    }
  };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === 'local_clipboard_changed') {
    (async () => {
      const { identity, paused, privateMode } = await getState();
      if (paused || privateMode || !ws || ws.readyState !== WebSocket.OPEN || !cipher) return;
      const text = msg.text;
      const raw = enc.encode(text);
      if (raw.length === 0 || raw.length > 96 * 1024) return;
      clock += 1;
      seq += 1;
      const eventId = toHex(crypto.getRandomValues(new Uint8Array(16)));
      const now = Date.now();
      const digestHex = toHex(await sha256(raw));
      const env = cipher.seal('clipboard_event', eventId, clock, seq, now, 120, {
        event_id: eventId,
        origin_device_id: identity.deviceId,
        origin_device_name: 'ChromeOS',
        lamport_clock: clock,
        origin_seq: seq,
        created_at_ms: now,
        ttl_seconds: 120,
        content_type: 'text/plain;charset=utf-8',
        text,
        content_sha256: digestHex,
        byte_length: raw.length,
      });
      ws.send(JSON.stringify({ type: 'clipboard_event', envelope: env }));
    })();
    return;
  }
  if (msg.type === 'get_ui_state') {
    getState().then((s) => sendResponse({ ...s, status: statusText, pendingPairing }));
    return true;
  }
  if (msg.type === 'pair_start') {
    startPairing(msg.host, msg.port, msg.pin)
      .then((proof) => sendResponse({ ok: true, proof }))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }
  if (msg.type === 'pair_confirm') {
    (async () => {
      if (!pendingPairing || !pendingPairingSocket || pendingPairingSocket.readyState !== WebSocket.OPEN) {
        pendingPairing = null;
        if (pendingPairingSocket) { pendingPairingSocket.close(); pendingPairingSocket = null; }
        return sendResponse({ ok: false, error: 'pairing_session_expired' });
      }
      const sock = pendingPairingSocket;
      const { sas, ...peer } = pendingPairing;
      try {
        await new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('pair_commit_timeout')), 5000);
          sock.onmessage = (ev) => {
            clearTimeout(timer);
            const resp = JSON.parse(ev.data);
            if (resp.type === 'pair_committed') resolve();
            else reject(new Error(resp.reason || 'pair_rejected'));
          };
          sock.send(JSON.stringify({ type: 'pair_commit' }));
        });
        sock.close();
        pendingPairing = null;
        pendingPairingSocket = null;
        await chrome.storage.local.set({ peer });
        connectPeer();
        sendResponse({ ok: true });
      } catch (err) {
        sock.close();
        pendingPairing = null;
        pendingPairingSocket = null;
        sendResponse({ ok: false, error: err.message });
      }
    })();
    return true;
  }
  if (msg.type === 'pair_cancel') {
    if (pendingPairingSocket && pendingPairingSocket.readyState === WebSocket.OPEN) {
      pendingPairingSocket.send(JSON.stringify({ type: 'pair_abort' }));
      pendingPairingSocket.close();
    }
    pendingPairing = null;
    pendingPairingSocket = null;
    sendResponse({ ok: true });
    return true;
  }
  if (msg.type === 'toggle_pause') {
    (async () => {
      const { paused } = await getState();
      const next = !paused;
      await chrome.storage.local.set({ paused: next });
      if (next && ws) ws.close();
      else connectPeer();
      sendResponse({ paused: next });
    })();
    return true;
  }
  if (msg.type === 'toggle_private') {
    (async () => {
      const { privateMode } = await getState();
      const next = !privateMode;
      await chrome.storage.local.set({ privateMode: next });
      if (!next) {
        await ensureOffscreen(false);
        const { paused } = await getState();
        if (!paused && ws && ws.readyState === WebSocket.OPEN) {
          await ensureOffscreen(true);
        }
      }
      sendResponse({ privateMode: next });
    })();
    return true;
  }
  if (msg.type === 'forget_peer') {
    (async () => {
      pendingPairing = null;
      await chrome.storage.local.remove('peer');
      if (ws) ws.close();
      await ensureOffscreen(false);
      statusText = 'Not Paired';
      sendResponse({ ok: true });
    })();
    return true;
  }
});

chrome.runtime.onStartup.addListener(connectPeer);
chrome.runtime.onInstalled.addListener(connectPeer);
connectPeer();
