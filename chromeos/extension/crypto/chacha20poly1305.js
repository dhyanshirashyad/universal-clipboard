// Pure-JS RFC 8439 ChaCha20-Poly1305 AEAD for ChromeOS MV3 (no external dependencies).

function rotl32(v, c) {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function quarterRound(s, a, b, c, d) {
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 7);
}

function readU32LE(buf, off) {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
}

function chacha20Block(key, counter, nonce) {
  const s = new Uint32Array(16);
  s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) s[4 + i] = readU32LE(key, i * 4);
  s[12] = counter >>> 0;
  for (let i = 0; i < 3; i++) s[13 + i] = readU32LE(nonce, i * 4);

  const w = new Uint32Array(s);
  for (let i = 0; i < 10; i++) {
    quarterRound(w, 0, 4, 8, 12); quarterRound(w, 1, 5, 9, 13);
    quarterRound(w, 2, 6, 10, 14); quarterRound(w, 3, 7, 11, 15);
    quarterRound(w, 0, 5, 10, 15); quarterRound(w, 1, 6, 11, 12);
    quarterRound(w, 2, 7, 8, 13); quarterRound(w, 3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const v = (w[i] + s[i]) >>> 0;
    out[i * 4] = v & 0xff;
    out[i * 4 + 1] = (v >>> 8) & 0xff;
    out[i * 4 + 2] = (v >>> 16) & 0xff;
    out[i * 4 + 3] = (v >>> 24) & 0xff;
  }
  return out;
}

function chacha20Xor(key, counter, nonce, input) {
  const out = new Uint8Array(input.length);
  for (let off = 0; off < input.length; off += 64) {
    const block = chacha20Block(key, counter + (off >>> 6), nonce);
    const end = Math.min(64, input.length - off);
    for (let i = 0; i < end; i++) out[off + i] = input[off + i] ^ block[i];
  }
  return out;
}

function bytesToBigIntLE(bytes) {
  let r = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) r = (r << 8n) | BigInt(bytes[i]);
  return r;
}

function bigIntTo16LE(v) {
  const out = new Uint8Array(16);
  let x = v;
  for (let i = 0; i < 16; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function poly1305Tag(otk, macData) {
  const rBytes = new Uint8Array(otk.slice(0, 16));
  rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
  rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
  const r = bytesToBigIntLE(rBytes);
  const s = bytesToBigIntLE(otk.slice(16, 32));
  const p = (1n << 130n) - 5n;
  let acc = 0n;
  for (let off = 0; off < macData.length; off += 16) {
    const chunk = macData.subarray(off, Math.min(off + 16, macData.length));
    const n = bytesToBigIntLE(chunk) | (1n << BigInt(chunk.length * 8));
    acc = ((acc + n) * r) % p;
  }
  return bigIntTo16LE((acc + s) & ((1n << 128n) - 1n));
}

function buildMacData(aad, ciphertext) {
  const pad16 = (len) => (16 - (len % 16)) % 16;
  const aadPad = pad16(aad.length);
  const ctPad = pad16(ciphertext.length);
  const out = new Uint8Array(aad.length + aadPad + ciphertext.length + ctPad + 16);
  out.set(aad, 0);
  out.set(ciphertext, aad.length + aadPad);
  const dv = new DataView(out.buffer);
  dv.setBigUint64(aad.length + aadPad + ciphertext.length + ctPad, BigInt(aad.length), true);
  dv.setBigUint64(aad.length + aadPad + ciphertext.length + ctPad + 8, BigInt(ciphertext.length), true);
  return out;
}

export function sealChaCha20Poly1305(key, nonce, plaintext, aad) {
  const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
  const ct = chacha20Xor(key, 1, nonce, plaintext);
  const tag = poly1305Tag(otk, buildMacData(aad, ct));
  const out = new Uint8Array(ct.length + 16);
  out.set(ct, 0);
  out.set(tag, ct.length);
  return out;
}

export function openChaCha20Poly1305(key, nonce, ciphertextWithTag, aad) {
  if (ciphertextWithTag.length < 16) throw new Error('invalid_ciphertext_length');
  const ct = ciphertextWithTag.subarray(0, ciphertextWithTag.length - 16);
  const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - 16);
  const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
  const expected = poly1305Tag(otk, buildMacData(aad, ct));
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= tag[i] ^ expected[i];
  if (diff !== 0) throw new Error('aead_auth_failed');
  return chacha20Xor(key, 1, nonce, ct);
}
