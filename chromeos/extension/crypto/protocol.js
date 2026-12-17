import { openChaCha20Poly1305, sealChaCha20Poly1305 } from './chacha20poly1305.js';

const enc = new TextEncoder();
const dec = new TextDecoder();

export function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function b64Encode(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function b64Decode(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

export async function hkdfSha256(ikm, salt, infoStr, length) {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(infoStr) },
    key,
    length * 8
  );
  return new Uint8Array(bits);
}

export async function hmacSha256(keyBytes, messageBytes) {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, messageBytes));
}

export function canonicalAAD(fields) {
  const ordered = {
    created_at_ms: fields.created_at_ms,
    event_id: fields.event_id,
    lamport_clock: fields.lamport_clock,
    msg_counter: fields.msg_counter,
    msg_type: fields.msg_type,
    origin_device_id: fields.origin_device_id,
    origin_seq: fields.origin_seq,
    protocol_version: 1,
    session_id: fields.session_id,
    target_device_id: fields.target_device_id,
    ttl_seconds: fields.ttl_seconds,
  };
  return enc.encode(JSON.stringify(ordered));
}

export async function generateIdentity({ nonExtractable = typeof indexedDB !== 'undefined' } = {}) {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, !nonExtractable, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const rawPub = spki.slice(spki.length - 32);
  const deviceId = toHex(await sha256(rawPub));
  // Bind identity to SPKI DER hash for WebSocket peer fingerprint.
  const certFp = toHex(await sha256(spki));
  if (nonExtractable) {
    return {
      deviceId,
      certFp,
      spkiB64: b64Encode(spki),
      privateKey: kp.privateKey,
    };
  }
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  return {
    deviceId,
    certFp,
    spkiB64: b64Encode(spki),
    pkcs8B64: b64Encode(pkcs8),
  };
}

export async function signTranscript(keyOrPkcs8B64, fields) {
  const key =
    typeof keyOrPkcs8B64 === 'string'
      ? await crypto.subtle.importKey('pkcs8', b64Decode(keyOrPkcs8B64), { name: 'Ed25519' }, false, ['sign'])
      : keyOrPkcs8B64;
  const pipe = enc.encode('|');
  const joined = fields.reduce((acc, cur, idx) => (idx === 0 ? cur : concatBytes(acc, pipe, cur)));
  return new Uint8Array(await crypto.subtle.sign('Ed25519', key, joined));
}

export async function verifyTranscript(spkiB64, signatureB64, fields) {
  const key = await crypto.subtle.importKey('spki', b64Decode(spkiB64), { name: 'Ed25519' }, false, ['verify']);
  const pipe = enc.encode('|');
  const joined = fields.reduce((acc, cur, idx) => (idx === 0 ? cur : concatBytes(acc, pipe, cur)));
  return crypto.subtle.verify('Ed25519', key, b64Decode(signatureB64), joined);
}

export async function verifyHmacSha256(keyBytes, messageBytes, proofBytes) {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );
  return crypto.subtle.verify('HMAC', key, proofBytes, messageBytes);
}

export class SessionCipher {
  constructor(localId, remoteId, sessionId, sendKey, receiveKey) {
    this.localId = localId;
    this.remoteId = remoteId;
    this.sessionId = sessionId;
    this.sendKey = sendKey;
    this.receiveKey = receiveKey;
    this.prefix = crypto.getRandomValues(new Uint8Array(4));
    this.sent = 0;
    this.received = 0;
  }

  static async create(localId, remoteId, pairRoot, ephShared, salt) {
    const sid = toHex(await sha256(concatBytes(salt, enc.encode(':uclip-sid')))).slice(0, 24);
    const [low, high] = localId < remoteId ? [localId, remoteId] : [remoteId, localId];
    const material = await hkdfSha256(
      concatBytes(pairRoot, ephShared),
      salt,
      `uclip-v1-session:${low}:${high}`,
      64
    );
    const lowToHigh = material.slice(0, 32);
    const highToLow = material.slice(32, 64);
    const [sendKey, recvKey] = localId === low ? [lowToHigh, highToLow] : [highToLow, lowToHigh];
    return new SessionCipher(localId, remoteId, sid, sendKey, recvKey);
  }

  seal(msgType, eventId, clock, sequence, issuedMs, ttlSeconds, payload) {
    this.sent += 1;
    const counter = this.sent;
    const nonce = new Uint8Array(12);
    nonce.set(this.prefix, 0);
    new DataView(nonce.buffer).setBigUint64(4, BigInt(counter), false);
    const header = {
      protocol_version: 1,
      msg_type: msgType,
      event_id: eventId,
      origin_device_id: this.localId,
      target_device_id: this.remoteId,
      session_id: this.sessionId,
      lamport_clock: clock,
      origin_seq: sequence,
      created_at_ms: issuedMs,
      ttl_seconds: ttlSeconds,
      msg_counter: counter,
    };
    const aad = canonicalAAD(header);
    const ct = sealChaCha20Poly1305(this.sendKey, nonce, enc.encode(JSON.stringify(payload)), aad);
    return {
      ...header,
      nonce_b64: b64Encode(nonce),
      ciphertext_b64: b64Encode(ct),
    };
  }

  open(envelope, expectedType) {
    if (envelope.protocol_version !== 1 || envelope.msg_type !== expectedType || envelope.session_id !== this.sessionId) {
      throw new Error('invalid_envelope_header');
    }
    if (envelope.origin_device_id !== this.remoteId || envelope.target_device_id !== this.localId) {
      throw new Error('wrong_envelope_direction');
    }
    if (envelope.msg_counter <= this.received) {
      throw new Error('replay_counter');
    }
    const nonce = b64Decode(envelope.nonce_b64);
    if (nonce.length !== 12) throw new Error('invalid_nonce');
    const aad = canonicalAAD(envelope);
    const pt = openChaCha20Poly1305(this.receiveKey, nonce, b64Decode(envelope.ciphertext_b64), aad);
    this.received = envelope.msg_counter;
    return JSON.parse(dec.decode(pt));
  }
}
