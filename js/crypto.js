/* ChanONE phone crypto — protocol v4 (5.72).
 *
 * v4 removes every v3 construction:
 *   - NO channelKey = PBKDF2(VIN:code) / deriveChannel / deriveMqttPass /
 *     deriveSignKey / deriveE2EKey / deriveBleAdminKey;
 *   - NO v2 E2E envelope and no fallback to raw secrets.
 *
 * Long-term channel key `ck` = 32 random bytes (CSPRNG) delivered only inside
 * the encrypted pairing transfer; `cid` is a stable random routing id independent
 * of `ck`. Key schedule = HKDF-SHA256(ck, salt="ChanONE-v4-hkdf-salt",
 * info=label || 0x00 || cid_lower || 0x00 || epoch_be32).
 * Reference: %TEMP%\opencode\hu_protocol_v4_proto\v4_ref.py + hu_protocol_v4_pake_draft.md.
 */
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

export function sha256Bytes(input) {
  const msg = input instanceof Uint8Array ? input : new Uint8Array(input);
  const bitLen = msg.length * 8;
  const withPad = new Uint8Array(((msg.length + 8) >> 6) * 64 + 64);
  withPad.set(msg);
  withPad[msg.length] = 0x80;
  const dv = new DataView(withPad.buffer);
  dv.setUint32(withPad.length - 8, Math.floor(bitLen / 0x100000000));
  dv.setUint32(withPad.length - 4, bitLen >>> 0);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < withPad.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => odv.setUint32(i * 4, v));
  return out;
}

export const enc = new TextEncoder();
const dec = new TextDecoder();

export function bytesToHex(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < b.length; i++) out += b[i].toString(16).padStart(2, '0');
  return out;
}

export function hexToBytes(hex) {
  const h = String(hex || '').trim();
  if (h.length % 2 !== 0 || (h && !/^[0-9a-fA-F]+$/.test(h))) return new Uint8Array(0);
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function sha256Hex(input) {
  const bytes = typeof input === 'string' ? enc.encode(input) : input;
  return bytesToHex(sha256Bytes(bytes));
}

export function hmacSha256Bytes(key, msg) {
  let k = key instanceof Uint8Array ? key : enc.encode(String(key));
  if (k.length > 64) k = sha256Bytes(k);
  const ipad = new Uint8Array(64);
  const opad = new Uint8Array(64);
  for (let i = 0; i < 64; i++) {
    ipad[i] = (k[i] || 0) ^ 0x36;
    opad[i] = (k[i] || 0) ^ 0x5c;
  }
  const m = msg instanceof Uint8Array ? msg : enc.encode(String(msg));
  const inner = new Uint8Array(64 + m.length);
  inner.set(ipad); inner.set(m, 64);
  const innerHash = sha256Bytes(inner);
  const outer = new Uint8Array(64 + 32);
  outer.set(opad); outer.set(innerHash, 64);
  return sha256Bytes(outer);
}

export function hmacSha256Hex(key, msg) {
  return bytesToHex(hmacSha256Bytes(key, msg));
}

export function randomBytes(n) {
  const a = new Uint8Array(n);
  globalThis.crypto.getRandomValues(a);
  return a;
}

export function randomHex(bytes = 16) {
  return bytesToHex(randomBytes(bytes));
}

export function constantTimeEqual(a, b) {
  const x = String(a), y = String(b);
  if (x.length !== y.length) return false;
  let r = 0;
  for (let i = 0; i < x.length; i++) r |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return r === 0;
}

export function concatBytes(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

export function v4Error(code, message) {
  const e = new Error(message || code);
  e.code = code;
  return e;
}

/* ============ base64 / base64url ============ */

const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function bytesToBase64(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((b[i + 1] || 0) << 8) | (b[i + 2] || 0);
    out += B64_CHARS[(n >> 18) & 63] + B64_CHARS[(n >> 12) & 63]
      + (i + 1 < b.length ? B64_CHARS[(n >> 6) & 63] : '=')
      + (i + 2 < b.length ? B64_CHARS[n & 63] : '=');
  }
  return out;
}

export function base64ToBytes(text) {
  const s = String(text || '').replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 === 1) throw new Error('E2E: неверный base64');
  const out = [];
  for (let i = 0; i < s.length; i += 4) {
    const c = [0, 1, 2, 3].map(k => s[i + k] === '=' || s[i + k] === undefined ? 0 : B64_CHARS.indexOf(s[i + k]));
    if (c.some(x => x < 0)) throw new Error('E2E: неверный base64');
    const n = (c[0] << 18) | (c[1] << 12) | (c[2] << 6) | c[3];
    out.push((n >> 16) & 255);
    if (s[i + 2] !== '=' && s[i + 2] !== undefined) out.push((n >> 8) & 255);
    if (s[i + 3] !== '=' && s[i + 3] !== undefined) out.push(n & 255);
  }
  return new Uint8Array(out);
}

/** base64url without padding (v4 wire format). */
export function b64u(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64uDec(text) {
  const s = String(text == null ? '' : text).trim();
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw v4Error('BAD_B64', 'некорректный base64url');
  if (s.length % 4 === 1) throw v4Error('BAD_B64', 'некорректная длина base64url');
  const norm = s.replace(/-/g, '+').replace(/_/g, '/');
  return base64ToBytes(norm + '='.repeat((4 - (norm.length % 4)) % 4));
}

/** SHA-256 over bytes; base64url helper kept for callers that need 8-byte id. */
export function sha256b64u(input) {
  return b64u(sha256Bytes(typeof input === 'string' ? enc.encode(input) : input));
}

/* ============ PBKDF2 (PIN-only; never used for channel keys) ============ */

export function pbkdf2BytesSync(secret, salt, iterations = 100000) {
  const p = enc.encode(String(secret));
  const s = enc.encode(String(salt));
  const block = new Uint8Array(s.length + 4);
  block.set(s);
  block[s.length + 3] = 1;
  let u = hmacSha256Bytes(p, block);
  const out = new Uint8Array(u);
  for (let i = 1; i < iterations; i++) {
    u = hmacSha256Bytes(p, u);
    for (let j = 0; j < out.length; j++) out[j] ^= u[j];
  }
  return out;
}

export async function pbkdf2Hex(secret, salt, iterations = 120000, bits = 256) {
  const iters = Math.floor(Number(iterations));
  if (!Number.isFinite(iters) || iters < 1) {
    throw new Error('PBKDF2: некорректное число итераций (' + iterations + ')');
  }
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    return bytesToHex(pbkdf2BytesSync(secret, salt, iters));
  }
  const key = await subtle.importKey('raw', enc.encode(String(secret)), 'PBKDF2', false, ['deriveBits']);
  const buf = await subtle.deriveBits({ name: 'PBKDF2', salt: enc.encode(String(salt)), iterations: iters, hash: 'SHA-256' }, key, bits);
  return bytesToHex(new Uint8Array(buf));
}

/** PIN hashing stays PBKDF2 (separate local UX secret, not a channel key). */
export async function pinHash(pin, salt) {
  return pbkdf2Hex(pin, salt, 120000, 256);
}

/* ============ v4 HKDF-SHA256 key schedule ============ */

export const HKDF_SALT = enc.encode('ChanONE-v4-hkdf-salt');

/** RFC 5869 HKDF-SHA256 (Extract + Expand). Sync, works without WebCrypto. */
export function hkdfSha256(ikm, salt, info, length = 32) {
  const ikmB = ikm instanceof Uint8Array ? ikm : enc.encode(String(ikm));
  const saltB = salt instanceof Uint8Array ? salt : enc.encode(String(salt || ''));
  const infoB = info instanceof Uint8Array ? info : enc.encode(String(info || ''));
  const prk = hmacSha256Bytes(saltB.length ? saltB : new Uint8Array(32), ikmB);
  const n = Math.ceil(length / 32);
  const out = new Uint8Array(n * 32);
  let t = new Uint8Array(0);
  for (let i = 1; i <= n; i++) {
    t = hmacSha256Bytes(prk, concatBytes(t, infoB, new Uint8Array([i])));
    out.set(t, (i - 1) * 32);
  }
  return out.slice(0, length);
}

export function be32(n) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, Number(n) >>> 0);
  return out;
}

export function isV4Cid(cid) {
  return typeof cid === 'string' && /^c4[0-9a-f]{32}$/.test(cid.toLowerCase());
}

export function newCid() {
  return 'c4' + randomHex(16);
}

export function newChannelKeyHex() {
  return randomHex(32);
}

const KEY_LABELS = [
  ['k_mqtt', 'mqtt-pass'],
  ['k_e2e_p2h', 'e2e-phone-to-hu'],
  ['k_e2e_h2p', 'e2e-hu-to-phone'],
  ['k_cmd', 'cmd-sign'],
  ['k_ack', 'ack-sign'],
  ['k_http_enc', 'http-enc'],
  ['k_http_mac', 'http-mac'],
  ['k_ble_enc', 'ble-enc'],
  ['k_ble_mac', 'ble-mac'],
];

/** Derive the full v4 key schedule from ck (hex64 or 32 bytes), cid and epoch. */
export function deriveKeySet(ckInput, cidInput, epochInput) {
  const ck = ckInput instanceof Uint8Array ? ckInput : hexToBytes(String(ckInput || '').trim());
  if (ck.length !== 32) throw v4Error('BAD_KEY_LEN', 'Ключ канала v4 должен быть 32 байта');
  const cid = String(cidInput || '').trim().toLowerCase();
  if (!(cid.length >= 4 && cid.length <= 64 && /^[a-z0-9_-]+$/.test(cid))) throw v4Error('BAD_CID', 'Некорректный cid');
  const epoch = Number(epochInput);
  if (!Number.isInteger(epoch) || epoch < 1 || epoch > 0xFFFFFFFF) throw v4Error('BAD_EPOCH', 'Некорректный epoch');
  const ctx = concatBytes(enc.encode(cid), new Uint8Array([0]), be32(epoch));
  const ks = { v: 4, cid, epoch, ck: bytesToHex(ck) };
  for (const [name, label] of KEY_LABELS) {
    ks[name] = bytesToHex(hkdfSha256(ck, HKDF_SALT, concatBytes(enc.encode(label), new Uint8Array([0]), ctx), 32));
  }
  return ks;
}

export function mqttCredentials(ks) {
  if (!ks || !ks.cid || !ks.k_mqtt) throw v4Error('BAD_KEYSET', 'Нет ключей v4');
  return { username: ks.cid, password: ks.k_mqtt };
}

export function v4Topic(cid, suffix, prefix = 'changan') {
  const p = String(prefix || 'changan').replace(/\/+$/, '');
  return `${p}/v4/${String(cid || '').toLowerCase()}/${String(suffix || '').replace(/^\/+/, '')}`;
}

export function v4PairTopic(routeHex, prefix = 'changan') {
  const p = String(prefix || 'changan').replace(/\/+$/, '');
  return `${p}/v4/pair/${String(routeHex || '').toLowerCase()}`;
}

/** Same v3 domain as license_tool/license_core.py channel_hash(). */
export function licenseChannelHash(cid) {
  const digest = sha256Bytes(concatBytes(enc.encode('ChanONE-CH-v1\0'), enc.encode(String(cid || '').trim().toLowerCase())));
  return bytesToHex(digest.slice(0, 8));
}

/* ============ v4 E2E envelope (AES-256-GCM + AAD) ============ */

const E2E_MAX_PLAINTEXT = 96 * 1024;

export function e2eAad(cid, epoch, suffix, direction) {
  return enc.encode(`ChanONE-v4|e2e|${String(cid).toLowerCase()}|${Number(epoch)}|${suffix}|${direction}`);
}

export function looksLikeEnvelope(j) {
  return !!j && typeof j === 'object' && !Array.isArray(j)
    && ('v' in j || 'alg' in j || ('iv' in j && 'ct' in j));
}

export function isEnvelope(j) {
  return !!j && typeof j === 'object' && !Array.isArray(j)
    && Number(j.v) === 4 && j.alg === 'A256GCM'
    && Number.isInteger(Number(j.e)) && Number(j.e) >= 1
    && typeof j.iv === 'string' && j.iv.length > 0
    && typeof j.ct === 'string' && j.ct.length > 0;
}

export function isV2Envelope(j) {
  return !!j && typeof j === 'object' && !Array.isArray(j) && Number(j.v) === 2;
}

/** Classify a raw MQTT payload: plaintext JSON, v4 envelope, legacy v2 or garbage. */
export function classifyPayload(text) {
  let j;
  try { j = JSON.parse(typeof text === 'string' ? text : String(text)); } catch { return { kind: 'not-json' }; }
  if (!j || typeof j !== 'object' || Array.isArray(j)) return { kind: 'not-json' };
  if (looksLikeEnvelope(j)) {
    if (isEnvelope(j)) return { kind: 'envelope', json: j };
    if (isV2Envelope(j)) return { kind: 'v2-envelope', json: j };
    return { kind: 'invalid-envelope', json: j };
  }
  return { kind: 'plaintext', json: j };
}

async function aesGcmEncryptRaw(keyHex, iv, aadBytes, ptBytes) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw v4Error('NO_WEBCRYPTO', 'WebCrypto (crypto.subtle) недоступен');
  const key = await subtle.importKey('raw', hexToBytes(keyHex), 'AES-GCM', false, ['encrypt']);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aadBytes }, key, ptBytes);
  return new Uint8Array(ct);
}

async function aesGcmDecryptRaw(keyHex, iv, aadBytes, ctBytes) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw v4Error('NO_WEBCRYPTO', 'WebCrypto (crypto.subtle) недоступен');
  const key = await subtle.importKey('raw', hexToBytes(keyHex), 'AES-GCM', false, ['decrypt']);
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aadBytes }, key, ctBytes);
  return new Uint8Array(pt);
}

function requireSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || !globalThis.crypto?.getRandomValues) {
    throw v4Error('NO_WEBCRYPTO', 'WebCrypto (crypto.subtle) недоступен — нужен HTTPS или localhost');
  }
  return subtle;
}

export async function e2eEncryptV4(ks, suffix, direction, plaintext) {
  if (!ks || !ks.v || !ks.cid) throw v4Error('BAD_KEYSET', 'E2E v4: нет ключей канала');
  if (direction !== 'p2h' && direction !== 'h2p') throw v4Error('BAD_DIR', 'E2E v4: неверное направление');
  const keyHex = direction === 'p2h' ? ks.k_e2e_p2h : ks.k_e2e_h2p;
  if (!keyHex) throw v4Error('BAD_KEYSET', 'E2E v4: нет ключа направления');
  requireSubtle();
  const pt = typeof plaintext === 'string' ? enc.encode(plaintext) : plaintext;
  if (pt.length > E2E_MAX_PLAINTEXT) throw v4Error('TOO_LARGE', 'E2E v4: слишком большое сообщение');
  const iv = randomBytes(12);
  const aad = e2eAad(ks.cid, ks.epoch, suffix, direction);
  const ct = await aesGcmEncryptRaw(keyHex, iv, aad, pt);
  return JSON.stringify({ v: 4, alg: 'A256GCM', e: Number(ks.epoch), iv: b64u(iv), ct: b64u(ct) });
}

export async function e2eDecryptV4(ks, suffix, direction, wire) {
  if (!ks || !ks.v || !ks.cid) throw v4Error('BAD_KEYSET', 'E2E v4: нет ключей канала');
  if (direction !== 'p2h' && direction !== 'h2p') throw v4Error('BAD_DIR', 'E2E v4: неверное направление');
  const keyHex = direction === 'p2h' ? ks.k_e2e_p2h : ks.k_e2e_h2p;
  if (!keyHex) throw v4Error('BAD_KEYSET', 'E2E v4: нет ключа направления');
  let env;
  try {
    env = typeof wire === 'string' ? JSON.parse(wire) : wire;
  } catch {
    throw v4Error('BAD_JSON', 'E2E v4: конверт не JSON');
  }
  if (isV2Envelope(env)) throw v4Error('V2_REJECTED', 'Конверт v2 не поддерживается — нужна привязка v4');
  if (!env || typeof env !== 'object' || Number(env.v) !== 4 || env.alg !== 'A256GCM') {
    throw v4Error('BAD_ENVELOPE', 'E2E v4: некорректный конверт');
  }
  if (Number(env.e) !== Number(ks.epoch)) throw v4Error('BAD_EPOCH', 'E2E v4: чужой epoch');
  let iv, ct;
  try {
    iv = b64uDec(env.iv);
    ct = b64uDec(env.ct);
  } catch {
    throw v4Error('BAD_B64', 'E2E v4: некорректный base64url');
  }
  if (iv.length !== 12) throw v4Error('BAD_LEN', 'E2E v4: IV должен быть 12 байт');
  if (ct.length < 16) throw v4Error('BAD_LEN', 'E2E v4: слишком короткий шифротекст');
  requireSubtle();
  const aad = e2eAad(ks.cid, ks.epoch, suffix, direction);
  let pt;
  try {
    pt = await aesGcmDecryptRaw(keyHex, iv, aad, ct);
  } catch {
    throw v4Error('DECRYPT_FAILED', 'E2E v4: не удалось расшифровать (тег/ключ/AAD)');
  }
  return dec.decode(pt);
}

/* ============ v4 command / ack HMAC signatures ============ */

export function cmdSig(ks, reqId, cmd, ts) {
  if (!ks || !ks.k_cmd) throw v4Error('BAD_KEYSET', 'Нет ключа подписи команд v4');
  const msg = `ChanONE-v4|cmd|${ks.cid}|${Number(ks.epoch)}|${reqId}|${cmd}|${ts}`;
  return hmacSha256Hex(hexToBytes(ks.k_cmd), msg);
}

export function verifyCmdSig(ks, reqId, cmd, ts, sig) {
  try { return constantTimeEqual(cmdSig(ks, reqId, cmd, ts), String(sig || '').toLowerCase()); } catch { return false; }
}

export function ackSig(ks, reqId, status, ts) {
  if (!ks || !ks.k_ack) throw v4Error('BAD_KEYSET', 'Нет ключа подписи ACK v4');
  const msg = `ChanONE-v4|ack|${ks.cid}|${Number(ks.epoch)}|${reqId}|${status}|${ts}`;
  return hmacSha256Hex(hexToBytes(ks.k_ack), msg);
}

export function verifyAckSig(ks, reqId, status, ts, sig) {
  try { return constantTimeEqual(ackSig(ks, reqId, status, ts), String(sig || '').toLowerCase()); } catch { return false; }
}

/* ============ v4 HTTP :8765 envelope ============ */

export function httpAad(ks, method, path, tsSec, nonceB64) {
  const m = String(method || 'GET').toUpperCase();
  return enc.encode(`ChanONE-v4|http|${m}|${path}|${ks.cid}|${Number(ks.epoch)}|${Number(tsSec)}|${nonceB64}`);
}

export async function httpEncryptV4(ks, method, path, tsSec, nonceBytes, plaintextObj) {
  if (!ks || !ks.v || !ks.k_http_enc || !ks.k_http_mac) throw v4Error('BAD_KEYSET', 'HTTP v4: нет ключей канала');
  if (!(nonceBytes instanceof Uint8Array) || nonceBytes.length !== 16) throw v4Error('BAD_NONCE', 'HTTP v4: nonce должен быть 16 байт');
  requireSubtle();
  const m = String(method || 'GET').toUpperCase();
  const p = String(path || '/').split('?')[0] || '/';
  const nonceB64 = b64u(nonceBytes);
  const pt = enc.encode(typeof plaintextObj === 'string' ? plaintextObj : JSON.stringify(plaintextObj));
  const iv = randomBytes(12);
  const aad = httpAad(ks, m, p, tsSec, nonceB64);
  const ct = await aesGcmEncryptRaw(ks.k_http_enc, iv, aad, pt);
  const ptSha = sha256Hex(pt);
  const sig = hmacSha256Hex(hexToBytes(ks.k_http_mac),
    `ChanONE-v4|http|${m}|${p}|${ks.cid}|${Number(ks.epoch)}|${Number(tsSec)}|${nonceB64}|${ptSha}`);
  return {
    v: 4, alg: 'A256GCM', e: Number(ks.epoch), cid: ks.cid, iv: b64u(iv), ct: b64u(ct),
    ts: Number(tsSec), nonce: nonceB64, sig,
  };
}

export async function httpDecryptV4(ks, method, path, envInput, opts = {}) {
  if (!ks || !ks.v || !ks.k_http_enc || !ks.k_http_mac) throw v4Error('BAD_KEYSET', 'HTTP v4: нет ключей канала');
  let env = envInput;
  if (typeof env === 'string') {
    try { env = JSON.parse(env); } catch { throw v4Error('BAD_JSON', 'HTTP v4: конверт не JSON'); }
  }
  if (!env || typeof env !== 'object' || Number(env.v) !== 4 || env.alg !== 'A256GCM'
    || Number(env.e) !== Number(ks.epoch) || String(env.cid || '').toLowerCase() !== String(ks.cid).toLowerCase()) {
    throw v4Error('BAD_ENVELOPE', 'HTTP v4: некорректный конверт');
  }
  const tsSec = Number(env.ts);
  const ttlSec = Number(opts.ttlSec ?? 30);
  const nowSec = Number(opts.nowSec ?? Math.floor(Date.now() / 1000));
  if (!Number.isFinite(tsSec) || Math.abs(nowSec - tsSec) > ttlSec) throw v4Error('STALE', 'HTTP v4: устаревший запрос');
  const nonceB64 = String(env.nonce || '');
  let nonce, iv, ct;
  try { nonce = b64uDec(nonceB64); iv = b64uDec(env.iv); ct = b64uDec(env.ct); } catch { throw v4Error('BAD_B64', 'HTTP v4: некорректный base64url'); }
  if (nonce.length !== 16) throw v4Error('BAD_NONCE', 'HTTP v4: nonce должен быть 16 байт');
  if (iv.length !== 12) throw v4Error('BAD_LEN', 'HTTP v4: IV должен быть 12 байт');
  if (ct.length < 16) throw v4Error('BAD_LEN', 'HTTP v4: слишком короткий шифротекст');
  requireSubtle();
  const m = String(method || 'GET').toUpperCase();
  const p = String(path || '/').split('?')[0] || '/';
  let pt;
  try {
    pt = await aesGcmDecryptRaw(ks.k_http_enc, iv, httpAad(ks, m, p, tsSec, nonceB64), ct);
  } catch {
    throw v4Error('DECRYPT_FAILED', 'HTTP v4: не удалось расшифровать');
  }
  const ptSha = sha256Hex(pt);
  const expect = hmacSha256Hex(hexToBytes(ks.k_http_mac),
    `ChanONE-v4|http|${m}|${p}|${ks.cid}|${Number(ks.epoch)}|${tsSec}|${nonceB64}|${ptSha}`);
  if (!constantTimeEqual(expect, String(env.sig || '').toLowerCase())) throw v4Error('BAD_SIG', 'HTTP v4: неверная подпись');
  try { return JSON.parse(dec.decode(pt)); } catch { throw v4Error('BAD_JSON', 'HTTP v4: plaintext не JSON'); }
}

/** Response envelope uses method "RESP" and the request path. */
export function httpDecryptResponseV4(ks, path, envInput, opts = {}) {
  return httpDecryptV4(ks, 'RESP', path, envInput, { ttlSec: 120, ...opts });
}

/** Build v4 HTTP headers: X-Chan-V/Cid/Epoch/TS/Nonce + X-Chan-Env (b64url JSON envelope). */
export async function httpEnvelopeHeadersV4(ks, method, path, bodyObj = null, opts = {}) {
  requireSubtle();
  const m = String(method || 'GET').toUpperCase();
  const u = String(path || '/').split('?')[0] || '/';
  const ts = Number.isFinite(Number(opts.tsSec)) ? Math.floor(Number(opts.tsSec)) : Math.floor(Date.now() / 1000);
  const payload = { m, u, ts };
  if (bodyObj && typeof bodyObj === 'object' && !Array.isArray(bodyObj)) {
    for (const k of Object.keys(bodyObj)) {
      if (k === 'token' || k === 'channel_id' || k === 'm' || k === 'u' || k === 'ts') continue;
      payload[k] = bodyObj[k];
    }
  }
  const nonce = opts.nonce instanceof Uint8Array ? opts.nonce : randomBytes(16);
  const env = await httpEncryptV4(ks, m, u, ts, nonce, payload);
  return {
    'Content-Type': 'application/json',
    'X-Chan-V': '4',
    'X-Chan-Cid': ks.cid,
    'X-Chan-Epoch': String(Number(ks.epoch)),
    'X-Chan-TS': String(ts),
    'X-Chan-Nonce': b64u(nonce),
    'X-Chan-Env': b64u(enc.encode(JSON.stringify(env))),
  };
}

/* ============ v4 pairing (one-time code + ephemeral P-256 ECDH) ============ */

export const PAIR_TTL_MS = 120000;
export const PAIR_MAX_ATTEMPTS = 3;
export const PAIR_CLOCK_SKEW_MS = 10000;
export const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
export const PAIR_CODE_PREFIX = 'CH4';
const PAIR_DOMAIN = enc.encode('ChanONE-v4-pair\0');
const PAIR_SALT_DOMAIN = enc.encode('ChanONE-v4-pair-salt\0');

export function b32cEncode(data) {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  let bits = 0, val = 0, out = '';
  for (const b of bytes) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += CROCKFORD[(val >> bits) & 31];
    }
    val &= (1 << bits) - 1;
  }
  if (bits) out += CROCKFORD[(val << (5 - bits)) & 31];
  return out;
}

export function b32cDecode(text) {
  const t = String(text || '').toUpperCase().replace(/[\s-]/g, '');
  if (!t) throw v4Error('BAD_CODE', 'пустой код');
  let bits = 0, val = 0;
  const out = [];
  for (let ch of t) {
    if (ch === 'I' || ch === 'L') ch = '1';
    else if (ch === 'O') ch = '0';
    const idx = CROCKFORD.indexOf(ch);
    if (idx < 0) throw v4Error('BAD_CODE', 'недопустимый символ в коде');
    val = (val << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((val >> bits) & 0xFF);
    }
    val &= (1 << bits) - 1;
  }
  return new Uint8Array(out);
}

/** 16 bytes (route 4 + secret 12) -> "CH4-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X". */
export function formatPairCode(raw16) {
  const s = b32cEncode(raw16);
  const groups = [];
  for (let i = 0; i < s.length; i += 5) groups.push(s.slice(i, i + 5));
  return PAIR_CODE_PREFIX + '-' + groups.join('-');
}

export function parsePairCode(text) {
  let t = String(text || '').trim().toUpperCase().replace(/[\s-]+/g, '');
  if (t.startsWith(PAIR_CODE_PREFIX)) {
    const rest = t.slice(PAIR_CODE_PREFIX.length);
    if (rest.length === 26) t = rest;
    else if (rest.length === 0) throw v4Error('BAD_CODE', 'пустой код');
    else throw v4Error('BAD_CODE', 'неверный префикс/длина кода');
  }
  const raw = b32cDecode(t);
  if (raw.length !== 16) throw v4Error('BAD_CODE', 'код должен содержать 26 символов (16 байт)');
  return { route: raw.slice(0, 4), code: raw.slice(4, 16), routeHex: bytesToHex(raw.slice(0, 4)) };
}

function be64(n) {
  const v = Number(n);
  if (!Number.isFinite(v) || v < 0) throw v4Error('BAD_NUMBER', 'некорректное число');
  const out = new Uint8Array(8);
  const dv = new DataView(out.buffer);
  const hi = Math.floor(v / 0x100000000);
  dv.setUint32(0, hi >>> 0);
  dv.setUint32(4, v >>> 0);
  return out;
}

function be16(n) {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, Number(n) & 0xFFFF);
  return out;
}

function nameBytes(name) {
  const s = String(name == null ? '' : name).slice(0, 64);
  return enc.encode(s);
}

export function pairTranscript(route, expMs, aUncomp, bUncomp, phonePubComp, nonceP, name, tsMs) {
  const nb = nameBytes(name);
  return concatBytes(
    PAIR_DOMAIN, route, be64(expMs), aUncomp, bUncomp, phonePubComp, nonceP,
    be16(nb.length), nb, be64(tsMs),
  );
}

export function pairKeys(z, route, code, tHash) {
  const salt = sha256Bytes(concatBytes(PAIR_SALT_DOMAIN, route, code));
  const hk = (label) => bytesToHex(hkdfSha256(z, salt, concatBytes(enc.encode(label + '\0'), tHash), 32));
  return { phone_mac: hk('phone-mac'), hu_mac: hk('hu-mac'), enc: hk('transfer-enc'), sas: hk('sas') };
}

export function sasCode(sasKeyHex, tHash) {
  const raw = hmacSha256Bytes(hexToBytes(sasKeyHex), concatBytes(enc.encode('sas|'), tHash));
  const v = new DataView(raw.buffer, raw.byteOffset, 4).getUint32(0) % 1000000;
  return String(v).padStart(6, '0');
}

export function compressP256(uncomp65) {
  if (!(uncomp65 instanceof Uint8Array) || uncomp65.length !== 65 || uncomp65[0] !== 4) {
    throw v4Error('BAD_POINT', 'Нужна несжатая точка P-256 (65 байт)');
  }
  const out = new Uint8Array(33);
  out[0] = (uncomp65[64] & 1) ? 0x03 : 0x02;
  out.set(uncomp65.slice(1, 33), 1);
  return out;
}

export function validateUncompressedP256(u) {
  if (!(u instanceof Uint8Array) || u.length !== 65 || u[0] !== 4) {
    throw v4Error('BAD_POINT', 'Нужна несжатая точка P-256 (65 байт)');
  }
  return u;
}

async function generateP256() {
  const subtle = requireSubtle();
  return subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
}

async function importPeerP256(uncomp65) {
  const subtle = requireSubtle();
  validateUncompressedP256(uncomp65);
  try {
    return await subtle.importKey('raw', uncomp65, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  } catch {
    throw v4Error('BAD_POINT', 'Точка P-256 не на кривой');
  }
}

async function exportUncompressed(keyPair) {
  const subtle = requireSubtle();
  const raw = new Uint8Array(await subtle.exportKey('raw', keyPair.publicKey));
  validateUncompressedP256(raw);
  return raw;
}

async function ecdhP256(privKey, peerUncomp) {
  const subtle = requireSubtle();
  const peer = await importPeerP256(peerUncomp);
  const bits = await subtle.deriveBits({ name: 'ECDH', public: peer }, privKey, 256);
  const z = new Uint8Array(bits);
  if (z.length !== 32) throw v4Error('BAD_POINT', 'ECDH вернул не 32 байта');
  return z;
}

function routeHexOf(route) {
  return bytesToHex(route instanceof Uint8Array ? route : new Uint8Array(route));
}

/** Build pair_probe for the manual-code flow (HU answers pair_announce with A). */
export function buildPairProbe(routeHex, nowMs = Date.now()) {
  return { v: 4, t: 'pair_probe', route: String(routeHex).toLowerCase(), ts_ms: Number(nowMs) };
}

/** Validate pair_announce from HU (manual code): carries A, no HMAC/verifier. */
export function validatePairAnnounce(msg, routeHex, nowMs = Date.now()) {
  if (!msg || typeof msg !== 'object' || Number(msg.v) !== 4 || msg.t !== 'pair_announce') {
    throw v4Error('BAD_ANNOUNCE', 'Некорректный pair_announce');
  }
  if (String(msg.route || '').toLowerCase() !== String(routeHex).toLowerCase()) throw v4Error('BAD_ROUTE', 'Чужой route');
  const expMs = Number(msg.exp_ms != null ? msg.exp_ms : msg.expMs);
  if (!Number.isFinite(expMs) || nowMs > expMs) throw v4Error('OFFER_EXPIRED', 'Окно привязки истекло');
  let a;
  try { a = b64uDec(msg.A != null ? msg.A : msg.a); } catch { throw v4Error('BAD_ANNOUNCE', 'Некорректный A'); }
  if (!(a instanceof Uint8Array) || a.length !== 65) throw v4Error('BAD_POINT', 'Точка P-256 должна быть 65 байт');
  validateUncompressedP256(a);
  return { routeHex: String(routeHex).toLowerCase(), expMs, a, huName: String(msg.hu_name || msg.name || 'Changan CS75 Plus').slice(0, 64) };
}

/**
 * Phone side of the v4 pairing handshake (QR with A, or manual code after
 * pair_announce). Only public messages + one-time code; ck arrives inside the
 * AEAD transfer after the owner pressed "Connect" on the HU screen.
 *
 * ticket: { route: Uint8Array(4), code: Uint8Array(12), a: Uint8Array(65), expMs }
 */
export async function phonePairStart(ticket, opts = {}) {
  requireSubtle();
  if (!ticket || typeof ticket !== 'object') throw v4Error('BAD_TICKET', 'Нет данных привязки');
  const route = ticket.route instanceof Uint8Array ? ticket.route : hexToBytes(ticket.routeHex || '');
  const code = ticket.code instanceof Uint8Array ? ticket.code : hexToBytes(ticket.codeHex || '');
  const aUncomp = ticket.a instanceof Uint8Array ? ticket.a : b64uDec(ticket.a || '');
  if (route.length !== 4) throw v4Error('BAD_ROUTE', 'route должен быть 4 байта');
  if (code.length !== 12) throw v4Error('BAD_CODE', 'Секрет привязки должен быть 12 байт (96 бит)');
  validateUncompressedP256(aUncomp);
  const expMs = Number(ticket.expMs);
  if (!Number.isFinite(expMs) || expMs <= 0) throw v4Error('BAD_EXP', 'Некорректный срок привязки');
  const nowMs = Number.isFinite(Number(opts.nowMs)) ? Number(opts.nowMs) : Date.now();
  if (nowMs > expMs) throw v4Error('OFFER_EXPIRED', 'Окно привязки истекло — обновите QR/код на ГУ');
  const routeHex = routeHexOf(route);
  const name = String(opts.name || 'ChanONE phone').slice(0, 64);

  const phoneKp = await generateP256();
  const bKp = await generateP256();
  const bUncomp = await exportUncompressed(bKp);
  const phonePubFull = await exportUncompressed(phoneKp);
  const phonePubComp = compressP256(phonePubFull);
  const nonceP = randomBytes(16);
  const t = pairTranscript(route, expMs, aUncomp, bUncomp, phonePubComp, nonceP, name, nowMs);
  const tHash = sha256Bytes(t);
  const z = await ecdhP256(bKp.privateKey, aUncomp);
  const keys = pairKeys(z, route, code, tHash);
  try { z.fill(0); } catch {}
  const phoneMacKey = hexToBytes(keys.phone_mac);
  const huMacKey = hexToBytes(keys.hu_mac);
  const encKey = hexToBytes(keys.enc);
  const macHello = bytesToHex(hmacSha256Bytes(phoneMacKey, concatBytes(enc.encode('hello|'), tHash)));
  const hello = {
    v: 4, t: 'pair_hello', route: routeHex, exp_ms: expMs,
    B: b64u(bUncomp), phone_pub: b64u(phonePubComp), nonce_p: b64u(nonceP),
    name, ts_ms: nowMs, mac: macHello,
  };

  let nonceH = null;
  let challenge = null;
  let transfer = null;
  let ctShaBytes = null;
  let ctShaHex = '';
  let sas = '';
  let received = null;
  let doneMsg = null;

  const session = {
    hello,
    routeHex,
    expMs,
    get sas() { return sas; },
    get result() {
      return received ? { ...received } : null;
    },
    get done() { return !!doneMsg; },

    async onChallenge(ch) {
      if (!ch || typeof ch !== 'object' || Number(ch.v) !== 4 || ch.t !== 'pair_challenge') {
        throw v4Error('BAD_CHALLENGE', 'Некорректный pair_challenge');
      }
      if (String(ch.route || '').toLowerCase() !== routeHex) throw v4Error('BAD_ROUTE', 'Чужой route в challenge');
      if (ch.exp_ms != null && Number(ch.exp_ms) !== expMs) throw v4Error('BAD_EXP', 'Не совпал срок привязки');
      let aCh;
      try { aCh = b64uDec(ch.A); } catch { throw v4Error('BAD_CHALLENGE', 'Некорректный A в challenge'); }
      if (!constantTimeEqual(bytesToHex(aCh), bytesToHex(aUncomp))) throw v4Error('A_MISMATCH', 'A в ответе ГУ не совпал с QR');
      let nh;
      try { nh = b64uDec(ch.nonce_h); } catch { throw v4Error('BAD_NONCE', 'Некорректный nonce_h'); }
      if (nh.length !== 16) throw v4Error('BAD_NONCE', 'nonce_h должен быть 16 байт');
      const expectHu = bytesToHex(hmacSha256Bytes(huMacKey, concatBytes(enc.encode('challenge|'), tHash)));
      if (!constantTimeEqual(expectHu, String(ch.mac || '').toLowerCase())) {
        throw v4Error('BAD_HU_MAC', 'ГУ не подтвердило ключ (возможна подмена)');
      }
      if (Number.isFinite(Number(ch.ts_ms))) {
        const drift = Math.abs(Date.now() - Number(ch.ts_ms));
        if (drift > PAIR_CLOCK_SKEW_MS + 5000) throw v4Error('STALE_CHALLENGE', 'Часы телефона и ГУ сильно расходятся');
      }
      const computedSas = sasCode(keys.sas, tHash);
      if (ch.sas != null && String(ch.sas) !== computedSas) throw v4Error('BAD_SAS', 'Код сверки SAS не совпал');
      nonceH = nh;
      challenge = ch;
      sas = computedSas;
      return { sas, phoneName: String(ch.phone_name || name).slice(0, 64) };
    },

    confirm() {
      if (!challenge || !nonceH) throw v4Error('BAD_STATE', 'Сначала нужен pair_challenge');
      const mac = bytesToHex(hmacSha256Bytes(phoneMacKey, concatBytes(enc.encode('confirm|'), tHash, enc.encode('|'), nonceH)));
      return { v: 4, t: 'pair_confirm', route: routeHex, nonce_h: b64u(nonceH), mac };
    },

    async onTransfer(tr) {
      if (!tr || typeof tr !== 'object' || Number(tr.v) !== 4 || tr.t !== 'pair_transfer') {
        throw v4Error('BAD_TRANSFER', 'Некорректный pair_transfer');
      }
      if (tr.route != null && String(tr.route).toLowerCase() !== routeHex) throw v4Error('BAD_ROUTE', 'Чужой route в transfer');
      let iv, ct;
      try { iv = b64uDec(tr.iv); ct = b64uDec(tr.ct); } catch { throw v4Error('BAD_B64', 'Некорректный transfer'); }
      if (iv.length !== 12 || ct.length < 16) throw v4Error('BAD_LEN', 'Некорректный размер transfer');
      const shaRaw = sha256Bytes(ct);
      const shaHex = bytesToHex(shaRaw);
      if (String(tr.ct_sha256 || '').toLowerCase() !== shaHex) throw v4Error('BAD_TRANSFER_REF', 'Хэш transfer не совпал');
      const expectMac = bytesToHex(hmacSha256Bytes(huMacKey, concatBytes(enc.encode('transfer|'), tHash, enc.encode('|'), shaRaw)));
      if (!constantTimeEqual(expectMac, String(tr.mac || '').toLowerCase())) {
        throw v4Error('BAD_TRANSFER_MAC', 'Подпись transfer не совпала');
      }
      const aad = concatBytes(enc.encode('transfer|'), tHash);
      let ptBytes;
      try {
        ptBytes = await aesGcmDecryptRaw(keys.enc, iv, aad, ct);
      } catch {
        throw v4Error('DECRYPT_FAILED', 'Не удалось расшифровать transfer');
      }
      let payload;
      try { payload = JSON.parse(dec.decode(ptBytes)); } catch { throw v4Error('BAD_TRANSFER_JSON', 'transfer не JSON'); }
      if (!payload || Number(payload.v) !== 4 || payload.t !== 'pair_transfer') throw v4Error('BAD_TRANSFER', 'Некорректный payload');
      const cid = String(payload.cid || '').toLowerCase();
      if (!isV4Cid(cid)) throw v4Error('BAD_CID', 'Некорректный cid в transfer');
      let ck;
      try { ck = b64uDec(payload.ck); } catch { throw v4Error('BAD_KEY_LEN', 'Некорректный ck'); }
      if (ck.length !== 32) throw v4Error('BAD_KEY_LEN', 'Ключ канала v4 должен быть 32 байта');
      const epoch = Number(payload.epoch);
      if (!Number.isInteger(epoch) || epoch < 1 || epoch > 0xFFFFFFFF) throw v4Error('BAD_EPOCH', 'Некорректный epoch в transfer');
      transfer = tr;
      ctShaBytes = shaRaw;
      ctShaHex = shaHex;
      received = {
        v: 4, cid, epoch, channelKey: bytesToHex(ck),
        huName: String(payload.hu_name || 'Changan CS75 Plus').slice(0, 64),
        issuedMs: Number(payload.issued_ms) || 0,
      };
      const macAck = bytesToHex(hmacSha256Bytes(phoneMacKey, concatBytes(enc.encode('ack|'), tHash, enc.encode('|'), shaRaw)));
      return { v: 4, t: 'pair_ack', route: routeHex, ct_sha256: shaHex, mac: macAck };
    },

    onDone(done) {
      if (!transfer || !ctShaBytes) throw v4Error('BAD_STATE', 'pair_done без transfer');
      if (!done || typeof done !== 'object' || Number(done.v) !== 4 || done.t !== 'pair_done') {
        throw v4Error('BAD_DONE', 'Некорректный pair_done');
      }
      if (done.route != null && String(done.route).toLowerCase() !== routeHex) throw v4Error('BAD_ROUTE', 'Чужой route в done');
      if (String(done.ct_sha256 || '').toLowerCase() !== ctShaHex) throw v4Error('BAD_TRANSFER_REF', 'Хэш transfer в done не совпал');
      const expect = bytesToHex(hmacSha256Bytes(huMacKey, concatBytes(enc.encode('done|'), tHash, enc.encode('|'), ctShaBytes)));
      if (!constantTimeEqual(expect, String(done.mac || '').toLowerCase())) {
        throw v4Error('BAD_DONE_MAC', 'Подпись pair_done не совпала');
      }
      doneMsg = done;
      return true;
    },
  };
  return session;
}
