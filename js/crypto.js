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

export function sha256Hex(str) {
  return Array.from(sha256Bytes(enc.encode(String(str)))).map(b => b.toString(16).padStart(2, '0')).join('');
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
  return Array.from(hmacSha256Bytes(key, msg)).map(b => b.toString(16).padStart(2, '0')).join('');
}

export function randomHex(bytes = 16) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return Array.from(a).map(b => b.toString(16).padStart(2, '0')).join('');
}

export function constantTimeEqual(a, b) {
  const x = String(a), y = String(b);
  if (x.length !== y.length) return false;
  let r = 0;
  for (let i = 0; i < x.length; i++) r |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return r === 0;
}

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
    // Pure-JS fallback must honor the requested iteration count: pinHash uses
    // 120000 while deriveChannel uses 100000 (same as HU MqttRelay).
    return Array.from(pbkdf2BytesSync(secret, salt, iters))
      .map(b => b.toString(16).padStart(2, '0')).join('');
  }
  const key = await subtle.importKey('raw', enc.encode(String(secret)), 'PBKDF2', false, ['deriveBits']);
  const buf = await subtle.deriveBits({ name: 'PBKDF2', salt: enc.encode(String(salt)), iterations: iters, hash: 'SHA-256' }, key, bits);
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

export async function deriveChannel(vin, password) {
  const material = `${String(vin || '').trim()}:${String(password || '')}`;
  const keyHex = await pbkdf2Hex(material, 'changan-connect-v1', 100000, 256);
  const keyBytes = new Uint8Array(keyHex.match(/.{2}/g).map(x => parseInt(x, 16)));
  const digest = Array.from(sha256Bytes(keyBytes)).map(b => b.toString(16).padStart(2, '0')).join('');
  return { keyHex, channelId: digest.slice(0, 20) };
}

/** MQTT password derived from channelKey (HU 1.67.56+):
    lowercase_hex(HMAC-SHA256(key = raw bytes of channelKey (hex-decoded),
                              msg = UTF-8 "chanone-mqtt-auth-v1")).
    Used ONLY for the MQTT CONNECT password; username stays channelId.
    Returns '' if channelKey is not valid hex (caller keeps old fallback). */
export function deriveMqttPass(channelKey) {
  const keyHex = String(channelKey || '').trim();
  if (!keyHex || keyHex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(keyHex)) return '';
  return hmacSha256Hex(hexToBytes(keyHex), 'chanone-mqtt-auth-v1');
}

/** BLE admin key derived from channelKey (HU 1.67.55+ / 1.67.59):
    ikm = hexDecode(channelKey); prk = HMAC-SHA256(UTF8("changan-ble-admin-v1"), ikm);
    okm = HMAC-SHA256(prk, UTF8("ble-admin") || 0x01); bleKey = lower_hex(okm).
    The BLE signature uses the 64-hex ASCII string as the HMAC key (not raw okm).
    Returns '' if channelKey is not valid hex. */
export function deriveBleAdminKey(channelKey) {
  const keyHex = String(channelKey || '').trim();
  if (!keyHex || keyHex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(keyHex)) return '';
  const ikm = hexToBytes(keyHex);
  const prk = hmacSha256Bytes(enc.encode('changan-ble-admin-v1'), ikm);
  const info = new Uint8Array(10);
  info.set(enc.encode('ble-admin'), 0);
  info[9] = 0x01;
  return Array.from(hmacSha256Bytes(prk, info)).map(b => b.toString(16).padStart(2, '0')).join('');
}

export async function pinHash(pin, salt) {
  return pbkdf2Hex(pin, salt, 120000, 256);
}

export function aesKeyBytes(secret, salt) {
  return sha256Bytes(`changan-aes|${salt}|${secret}`);
}

export async function aesGcmEncrypt(secret, salt, plaintext) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto недоступен');
  const key = await subtle.importKey('raw', aesKeyBytes(secret, salt), 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plaintext));
  return { v: 1, n: Array.from(iv).map(b => b.toString(16).padStart(2, '0')).join(''), c: Array.from(new Uint8Array(ct)).map(b => b.toString(16).padStart(2, '0')).join('') };
}

export async function aesGcmDecrypt(secret, salt, env) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto недоступен');
  const key = await subtle.importKey('raw', aesKeyBytes(secret, salt), 'AES-GCM', false, ['decrypt']);
  const iv = new Uint8Array(env.n.match(/.{2}/g).map(x => parseInt(x, 16)));
  const ct = new Uint8Array(env.c.match(/.{2}/g).map(x => parseInt(x, 16)));
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return new TextDecoder().decode(pt);
}

/* ============ Key separation + E2E payload envelope (v2) ============
   channelKey salt "changan-connect-v1"  -> MQTT username/password only
   signKey    salt "changan-connect-sign-v1" -> HMAC of command envelopes
   e2eKey     salt "changan-connect-e2e-v1"  -> AES-256-GCM payloads        */

const KEY_CACHE = new Map();

function keyCacheId(kind, vin, password) {
  return kind + '|' + String(vin || '') + '\u0000' + String(password || '');
}

function cachedKey(id, factory) {
  if (!KEY_CACHE.has(id)) {
    const p = factory();
    p.catch(() => KEY_CACHE.delete(id));
    KEY_CACHE.set(id, p);
  }
  return KEY_CACHE.get(id);
}

function hexToBytes(hex) {
  const h = String(hex || '');
  const out = new Uint8Array(Math.floor(h.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16) || 0;
  return out;
}

export async function deriveSignKey(vin, password) {
  const material = `${String(vin || '').trim()}:${String(password || '')}`;
  return pbkdf2Hex(material, 'changan-connect-sign-v1', 100000, 256);
}

export async function deriveE2EKey(vin, password) {
  const material = `${String(vin || '').trim()}:${String(password || '')}`;
  return pbkdf2Hex(material, 'changan-connect-e2e-v1', 100000, 256);
}

/** Cached signKey (hex) for HMAC command signatures. */
export function getSignKeyHex(vin, password) {
  return cachedKey(keyCacheId('sign', vin, password), () => deriveSignKey(vin, password));
}

/** Cached AES-GCM CryptoKey for payload encryption. */
export function getE2EKey(vin, password) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    return Promise.reject(new Error('E2E: WebCrypto (crypto.subtle) недоступен. Нужен HTTPS (https://changan.local) или localhost.'));
  }
  return cachedKey(keyCacheId('e2e', vin, password), async () => {
    const raw = hexToBytes(await deriveE2EKey(vin, password));
    try { return await subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']); }
    finally { raw.fill(0); }
  });
}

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

export function looksLikeEnvelope(j) {
  return !!j && typeof j === 'object' && !Array.isArray(j)
    && ('v' in j || 'alg' in j || ('iv' in j && 'ct' in j));
}

export function isEnvelope(j) {
  return !!j && typeof j === 'object' && !Array.isArray(j)
    && Number(j.v) === 2 && j.alg === 'A256GCM'
    && typeof j.iv === 'string' && j.iv.length > 0
    && typeof j.ct === 'string' && j.ct.length > 0;
}

/** Classify a raw MQTT payload: plaintext JSON, v2 envelope or garbage. */
export function classifyPayload(text) {
  let j;
  try { j = JSON.parse(typeof text === 'string' ? text : String(text)); } catch { return { kind: 'not-json' }; }
  if (!j || typeof j !== 'object' || Array.isArray(j)) return { kind: 'not-json' };
  if (looksLikeEnvelope(j)) return isEnvelope(j) ? { kind: 'envelope', json: j } : { kind: 'invalid-envelope', json: j };
  return { kind: 'plaintext', json: j };
}

export async function encryptPayload(vin, password, plaintext) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('E2E: WebCrypto (crypto.subtle) недоступен. Нужен HTTPS (https://changan.local) или localhost.');
  if (!globalThis.crypto?.getRandomValues) throw new Error('E2E: crypto.getRandomValues недоступен');
  const key = await getE2EKey(vin, password);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(String(plaintext ?? ''))));
  return JSON.stringify({ v: 2, alg: 'A256GCM', iv: bytesToBase64(iv), ct: bytesToBase64(ct) });
}

export async function decryptPayload(vin, password, envelope) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('E2E: WebCrypto (crypto.subtle) недоступен. Нужен HTTPS (https://changan.local) или localhost.');
  let env = envelope;
  if (typeof env === 'string') {
    try { env = JSON.parse(env); } catch { throw new Error('E2E: конверт не является JSON'); }
  }
  if (!isEnvelope(env)) throw new Error('E2E: некорректный конверт (нужно {"v":2,"alg":"A256GCM","iv":"…","ct":"…"})');
  const iv = base64ToBytes(env.iv);
  const ct = base64ToBytes(env.ct);
  if (iv.length !== 12) throw new Error('E2E: IV должен быть 12 байт');
  if (ct.length < 16) throw new Error('E2E: слишком короткий шифротекст');
  const key = await getE2EKey(vin, password);
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return new TextDecoder().decode(pt);
}
