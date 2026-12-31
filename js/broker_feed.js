/* Signed HTTPS broker-preset feed (bootstrap when every MQTT broker fails).
   The feed is a static JSON file served over HTTPS and signed offline with an
   ECDSA P-256 key: the phone only needs the public key. The private key never
   ships in the APK/JS - signing lives in work_fix_20261218/broker_feed/keys.

   Envelope: { alg:'ES256', payload:<b64 UTF-8 JSON>, signature:<b64 r||s> }
   Payload:  { version:<int>, updated_at:<iso>, brokers:[...same as DEFAULT] }

   This module is wired by app.js/transport.js later; it exports pure helpers
   plus checkAndApplyBrokerPreset() and never throws from the orchestrator. */

import {
  applyRemotePreset, applyDiscoveredBrokers, getPresetVersion, validateBrokers, isPublicBrokerHost,
  BROKER_CANDIDATES, getBlockedBrokers, getBrokers, getPreferredBroker, isBrokerPinned,
} from './brokers.js';

/** Public key only: raw uncompressed P-256 point (0x04 || X || Y), base64. */
/* Diagnostic logger hook (globalThis.CCLog from js/logger.js); guarded no-op. */
function __ccLogFeed(category, event, data) {
  try {
    const L = (typeof globalThis !== 'undefined' && globalThis.CCLog) || null;
    if (L && typeof L.log === 'function') L.log(category, event, data);
  } catch { /* logging must never break the feed */ }
}

export const BROKER_FEED_PUBLIC_KEY = 'BPGKAwuykLCbBRfUBLYgNnpAWdkicTUMN05/x6ag4wYQWfzcfa383k/+25ee7RR+LMXnu38Q3r8TIxgXHywqNbc=';

/** No built-in hosting: the previous GitHub/jsDelivr candidates were
    placeholders (HTTP 404), so the manual check could never succeed. Set the
    real signed-feed URL via localStorage changan_broker_feed_urls (JSON array
    or comma/newline separated list). */
export const BROKER_FEED_URLS = Object.freeze([]);

export const BROKER_FEED_URLS_KEY = 'changan_broker_feed_urls';
export const BROKER_FEED_CACHE_KEY = 'changan_broker_feed_cache_v1';
export const BROKER_FEED_LAST_CHECK_KEY = 'changan_broker_feed_last_check_v1';
export const BROKER_FEED_ALL_FAILED_KEY = 'changan_broker_feed_all_failed_v1';
export const BROKER_FEED_THROTTLE_MS = 24 * 60 * 60 * 1000;
export const BROKER_FEED_FAIL_COOLDOWN_MS = 60 * 1000;
export const BROKER_FEED_TIMEOUT_MS = 5000;
export const BROKER_FEED_MAX_BROKERS = 8;
/** Hard cap on the raw feed response before parsing/verification. */
export const BROKER_FEED_MAX_BODY_BYTES = 256 * 1024;
/** Payload schema version this client understands (preset_version=3). */
export const BROKER_FEED_SCHEMA_VERSION = 3;

const URL_OVERRIDE_FIELDS = Object.freeze([
  'url', 'ws_url', 'wsUrl', 'mqtt_url', 'mqttUrl', 'tls_url', 'host_url', 'endpoint',
]);
const FEED_TOP_FIELDS = new Set(['version', 'updated_at', 'brokers']);
const FEED_BROKER_FIELDS = new Set(['id', 'name', 'host', 'tls_port', 'ws_port', 'ws_path']);

function defaultStorage() {
  try { return typeof localStorage !== 'undefined' ? localStorage : null; } catch { return null; }
}

function readJson(st, key) {
  try {
    const raw = st?.getItem(key);
    if (!raw) return null;
    const val = JSON.parse(raw);
    return val && typeof val === 'object' ? val : null;
  } catch { return null; }
}

function writeJson(st, key, value) {
  try { st?.setItem(key, JSON.stringify(value)); } catch {}
}

const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** Standard base64 (RFC 4648) of a byte array. */
export function bytesToBase64(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
  let out = '';
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((b[i + 1] || 0) << 8) | (b[i + 2] || 0);
    out += B64_CHARS[(n >> 18) & 63] + B64_CHARS[(n >> 12) & 63]
      + (i + 1 < b.length ? B64_CHARS[(n >> 6) & 63] : '=')
      + (i + 2 < b.length ? B64_CHARS[n & 63] : '=');
  }
  return out;
}

/** Accepts standard and base64url, with or without padding. Throws on junk. */
export function base64ToBytes(value) {
  const s = String(value || '').replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (!s) return new Uint8Array(0);
  if (s.length % 4 === 1 || !/^[A-Za-z0-9+/]+$/.test(s)) throw new Error('broker_feed: некорректный base64');
  const padded = s + '='.repeat((4 - (s.length % 4)) % 4);
  const out = [];
  for (let i = 0; i < padded.length; i += 4) {
    const c = [0, 1, 2, 3].map(k => {
      const ch = padded[i + k];
      if (ch === '=' || ch === undefined) return 0;
      const idx = B64_CHARS.indexOf(ch);
      if (idx < 0) throw new Error('broker_feed: некорректный base64');
      return idx;
    });
    const n = (c[0] << 18) | (c[1] << 12) | (c[2] << 6) | c[3];
    out.push((n >> 16) & 255);
    if (padded[i + 2] !== '=' && padded[i + 2] !== undefined) out.push((n >> 8) & 255);
    if (padded[i + 3] !== '=' && padded[i + 3] !== undefined) out.push(n & 255);
  }
  return new Uint8Array(out);
}

/** Verify the ES256 envelope BEFORE the payload is parsed as JSON.
    verifyImpl is injectable for tests without WebCrypto:
      async ({ payloadBytes, signatureBytes, publicKey }) => boolean
    Returns false (never throws) on any malformed input. */
export async function verifyFeedEnvelope(env, publicKey = BROKER_FEED_PUBLIC_KEY, verifyImpl = null) {
  try {
    if (!env || typeof env !== 'object' || Array.isArray(env)) return false;
    if (String(env.alg || '') !== 'ES256') return false;
    if (typeof env.payload !== 'string' || typeof env.signature !== 'string') return false;
    const payloadBytes = base64ToBytes(env.payload);
    const signatureBytes = base64ToBytes(env.signature);
    if (!payloadBytes.length || signatureBytes.length !== 64) return false;
    const key = String(publicKey || '');
    if (!key) return false;
    if (typeof verifyImpl === 'function') {
      return (await verifyImpl({ payloadBytes, signatureBytes, publicKey: key })) === true;
    }
    const subtle = typeof crypto !== 'undefined' ? crypto?.subtle : null;
    if (!subtle) return false;
    const keyBytes = base64ToBytes(key);
    if (keyBytes.length !== 65 || keyBytes[0] !== 4) return false;
    const cryptoKey = await subtle.importKey(
      'raw', keyBytes, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    // WebCrypto ECDSA expects IEEE P1363 r||s, exactly what the envelope holds.
    return (await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, cryptoKey, signatureBytes, payloadBytes)) === true;
  } catch { return false; }
}

/** Strict payload schema + broker validation (same rules as broker_sync).
    Rejects version <= currentVersion (anti-rollback), duplicates and any
    URL-override field. Returns {version, updated_at, brokers}. */
export function parseFeedPayload(payloadBytes, opts = {}) {
  const bytes = payloadBytes instanceof Uint8Array ? payloadBytes : new Uint8Array(payloadBytes || []);
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
  catch { throw new Error('broker_feed: payload не UTF-8'); }
  let obj;
  try { obj = JSON.parse(text); } catch { throw new Error('broker_feed: payload не JSON'); }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('broker_feed: payload должен быть объектом');
  for (const key of Object.keys(obj)) {
    if (!FEED_TOP_FIELDS.has(key)) throw new Error(`broker_feed: неизвестное поле ${key}`);
  }
  const version = obj.version;
  // isSafeInteger: 1e100 is an "integer" in JS but must never be persisted as
  // the preset version (it would block every later feed).
  if (!Number.isSafeInteger(version) || version <= 0) throw new Error('broker_feed: version должен быть положительным целым');
  const current = Number.isFinite(Number(opts.currentVersion)) ? Number(opts.currentVersion) : getPresetVersion();
  if (version <= current) {
    const err = new Error(`broker_feed: версия ${version} не больше текущей ${current}`);
    err.code = 'stale_version';
    err.version = version;
    throw err;
  }
  if (typeof obj.updated_at !== 'string' || !obj.updated_at.trim() || obj.updated_at.length > 64) {
    throw new Error('broker_feed: updated_at должен быть непустой строкой');
  }
  const rawBrokers = obj.brokers;
  if (!Array.isArray(rawBrokers) || rawBrokers.length < 1 || rawBrokers.length > BROKER_FEED_MAX_BROKERS) {
    throw new Error(`broker_feed: brokers должен содержать 1..${BROKER_FEED_MAX_BROKERS}`);
  }
  for (const raw of rawBrokers) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('broker_feed: брокер должен быть объектом');
    for (const field of URL_OVERRIDE_FIELDS) {
      if (Object.prototype.hasOwnProperty.call(raw, field)) {
        throw new Error(`broker_feed: поле ${field} не разрешено в брокере`);
      }
    }
    for (const field of Object.keys(raw)) {
      if (!FEED_BROKER_FIELDS.has(field)) throw new Error(`broker_feed: неизвестное поле брокера ${field}`);
    }
    for (const field of ['id', 'name', 'host', 'ws_path']) {
      if (raw[field] !== undefined && typeof raw[field] !== 'string') {
        throw new Error(`broker_feed: ${field} должен быть строкой`);
      }
    }
    // normalizeBroker() would silently default a missing/zero port; the signed
    // feed must be explicit (same 1..65535 range as the HU validator) and a
    // real integer, never a string/float.
    for (const field of ['tls_port', 'ws_port']) {
      if (raw[field] === undefined || raw[field] === null) {
        throw new Error(`broker_feed: ${field} обязателен у ${raw.id || raw.host || '?'}`);
      }
      if (typeof raw[field] !== 'number' || !Number.isInteger(raw[field])
          || raw[field] <= 0 || raw[field] > 65535) {
        throw new Error(`broker_feed: неверный ${field} у ${raw.id || raw.host || '?'}`);
      }
    }
    if (raw.ws_path === undefined || raw.ws_path === null) {
      throw new Error(`broker_feed: ws_path обязателен у ${raw.id || raw.host || '?'}`);
    }
  }
  // Same host/port/path/id rules as brokers.js validateBrokers (HU parity).
  const checked = validateBrokers(rawBrokers, { min: 1, max: BROKER_FEED_MAX_BROKERS });
  if (!checked.ok) throw new Error('broker_feed: ' + checked.errors.join('; '));
  if (checked.brokers.length !== rawBrokers.length) throw new Error('broker_feed: недопустимая запись брокера');
  const ids = new Set();
  const endpoints = new Set();
  for (const b of checked.brokers) {
    if (ids.has(b.id)) throw new Error(`broker_feed: дублирующийся id ${b.id}`);
    ids.add(b.id);
    // Unambiguous key: host:port+path collided (1883 + /mqtt vs 188 + /3/mqtt).
    const endpoint = `${b.host.toLowerCase()}|${b.ws_port}|${b.ws_path}`;
    if (endpoints.has(endpoint)) throw new Error(`broker_feed: дублирующийся брокер ${b.host}`);
    endpoints.add(endpoint);
  }
  return { version, updated_at: obj.updated_at, brokers: checked.brokers };
}

export const BROKER_FEED_URLS_MAX = 4;
export const BROKER_FEED_URL_MAX_LEN = 300;

/** Strict HTTPS feed URL import from a scanned pairing QR. The feed payload
    itself is still ES256-verified; a QR can only point the client at a feed,
    never inject unsigned brokers. Stores the override list atomically. */
export function setBrokerFeedUrlsFromQr(urls, storage = defaultStorage()) {
  if (!Array.isArray(urls) || !urls.length) {
    return { ok: false, error: 'В QR нет URL фида брокеров' };
  }
  const out = [];
  const seen = new Set();
  for (const raw of urls) {
    const s = String(raw ?? '').trim();
    if (!s) continue;
    if (s.length > BROKER_FEED_URL_MAX_LEN) return { ok: false, error: 'URL фида слишком длинный' };
    let u;
    try { u = new URL(s); } catch { return { ok: false, error: 'Некорректный URL фида в QR' }; }
    if (u.protocol !== 'https:') return { ok: false, error: 'Фид брокеров допускает только HTTPS' };
    if (u.username || u.password) return { ok: false, error: 'URL фида не должен содержать логин/пароль' };
    // Same public-DNS policy as the HU address / broker list: no IP literals
    // (loopback/private/link-local/metadata included), no localhost/.local/
    // .internal/.lan/.home/.arpa, no single-label host.
    if (!u.hostname || !isPublicBrokerHost(u.hostname)) {
      return { ok: false, error: 'Недопустимый хост фида в QR' };
    }
    const norm = u.href;
    if (seen.has(norm)) continue;
    seen.add(norm);
    out.push(norm);
    if (out.length > BROKER_FEED_URLS_MAX) return { ok: false, error: `Не более ${BROKER_FEED_URLS_MAX} URL фида` };
  }
  if (!out.length) return { ok: false, error: 'В QR нет URL фида брокеров' };
  try {
    if (!storage || typeof storage.setItem !== 'function') return { ok: false, error: 'Хранилище недоступно' };
    storage.setItem(BROKER_FEED_URLS_KEY, JSON.stringify(out));
  } catch {
    return { ok: false, error: 'Не удалось сохранить URL фида' };
  }
  return { ok: true, urls: out };
}

/** Configured feed URLs: localStorage override first, then built-ins. */
export function getBrokerFeedUrls(storage = defaultStorage()) {
  try {
    const raw = storage?.getItem(BROKER_FEED_URLS_KEY);
    if (raw) {
      let list = null;
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) list = parsed;
        else if (typeof parsed === 'string') list = [parsed];
      } catch {
        list = String(raw).split(/[\n,]+/);
      }
      const cleaned = (list || []).map(u => String(u || '').trim()).filter(Boolean);
      if (cleaned.length) return cleaned;
    }
  } catch {}
  return Array.from(BROKER_FEED_URLS);
}

function fetchWithTimeout(fetchImpl, url, timeoutMs, init) {
  // redirect:'error' keeps the HTTPS-only promise: https -> http downgrade
  // must fail instead of being followed silently.
  const opts = { redirect: 'error', ...init, cache: 'no-store' };
  const hasAbort = typeof AbortController === 'function';
  const ctrl = hasAbort ? new AbortController() : null;
  if (ctrl) opts.signal = ctrl.signal;
  const request = fetchImpl(url, opts);
  if (typeof setTimeout !== 'function' || !(timeoutMs > 0)) return request;
  let timer = null;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      try { ctrl?.abort(); } catch {}
      reject(new Error('таймаут запроса'));
    }, timeoutMs);
  });
  return Promise.race([request, timeout]).finally(() => { try { clearTimeout(timer); } catch {} });
}

/** Read at most maxBytes from a fetch Response: bounded before JSON/signature. */
async function readBoundedBody(res, maxBytes) {
  const declared = Number(res?.headers?.get?.('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) throw new Error('ответ фида слишком большой');
  if (res?.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        const len = value && value.length ? value.length : 0;
        total += len;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch {}
          throw new Error('ответ фида слишком большой');
        }
        if (len) chunks.push(value);
      }
    } finally {
      try { reader.releaseLock?.(); } catch {}
    }
    const all = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) { all.set(c, off); off += c.length; }
    try { return new TextDecoder('utf-8', { fatal: true }).decode(all); }
    catch { throw new Error('ответ фида не UTF-8'); }
  }
  const text = typeof res.text === 'function' ? await res.text() : String(res.body ?? '');
  if (text.length > maxBytes) throw new Error('ответ фида слишком большой');
  return text;
}

/** Try each HTTPS URL sequentially: fetch -> JSON envelope -> verify signature
    -> parse/validate payload. Throws with .errors when every URL fails. */
export async function fetchBrokerPreset({
  urls, fetchImpl, publicKey, timeoutMs, verifyImpl, currentVersion, storage,
} = {}) {
  const doFetch = typeof fetchImpl === 'function' ? fetchImpl
    : (typeof fetch === 'function' ? fetch : null);
  if (!doFetch) throw new Error('broker_feed: fetch недоступен');
  const list = Array.isArray(urls) && urls.length ? urls : getBrokerFeedUrls(storage);
  if (!list.length) {
    throw new Error('broker_feed: URL фида не настроен (changan_broker_feed_urls)');
  }
  const errors = [];
  const timeout = Number(timeoutMs) > 0 ? Number(timeoutMs) : BROKER_FEED_TIMEOUT_MS;
  for (const raw of list) {
    const url = String(raw || '').trim();
    // HTTPS only: an http:// feed could be rewritten in transit.
    if (!/^https:\/\//i.test(url)) { errors.push(`${url || '(empty)'}: разрешён только HTTPS`); continue; }
    try {
      const res = await fetchWithTimeout(doFetch, url, timeout, {
        method: 'GET', credentials: 'omit', cache: 'no-store',
      });
      if (!res || res.ok === false) throw new Error(`HTTP ${Number(res?.status) || 'error'}`);
      // Defense in depth for engines that ignore redirect:'error'.
      if (res.url && !/^https:\/\//i.test(String(res.url))) throw new Error('редирект не на HTTPS');
      // Bound the body BEFORE parsing/verifying: a misconfigured URL must not
      // be able to exhaust phone memory.
      const text = await readBoundedBody(res, BROKER_FEED_MAX_BODY_BYTES);
      let env;
      try { env = JSON.parse(text); } catch { throw new Error('ответ не JSON'); }
      const verified = await verifyFeedEnvelope(env, publicKey || BROKER_FEED_PUBLIC_KEY, verifyImpl);
      if (!verified) throw new Error('подпись не верна');
      // Verify happened above; decode exactly the same payload bytes.
      return parseFeedPayload(base64ToBytes(env.payload), { currentVersion });
    } catch (e) {
      errors.push(`${url}: ${String(e?.message || e)}`);
    }
  }
  const err = new Error('broker_feed: не удалось получить пресет');
  err.errors = errors;
  throw err;
}

/** Throttled orchestration: fetch -> verify -> validate -> applyRemotePreset.
    Never throws; returns {ok, applied, reason?|error?, version?}. */
export async function checkAndApplyBrokerPreset({
  force = false, fetchImpl, storage, now, publicKey, urls,
  throttleMs, timeoutMs, verifyImpl, currentVersion,
} = {}) {
  const st = storage || defaultStorage();
  const t = Number.isFinite(Number(now)) ? Number(now) : Date.now();
  const throttle = Number(throttleMs) > 0 ? Number(throttleMs) : BROKER_FEED_THROTTLE_MS;
  try {
    const last = readJson(st, BROKER_FEED_LAST_CHECK_KEY);
    const lastAt = Number(last?.at) || 0;
    // PH8-08: a failed network attempt gets only a short cooldown (60 s), not
    // the full 24 h success throttle. Older records without `ok` count as success.
    const throttleWindow = last && last.ok === false ? Math.min(throttle, BROKER_FEED_FAIL_COOLDOWN_MS) : throttle;
    if (!force && lastAt && t >= lastAt && t - lastAt < throttleWindow) {
      return { ok: true, applied: false, reason: 'throttled', next_allowed_at: lastAt + throttleWindow };
    }
    const configured = Array.isArray(urls) && urls.length ? urls : getBrokerFeedUrls(st);
    if (!configured.length) {
      try { __ccLogFeed('broker', 'feed_check', { ok: false, applied: false, reason: 'no_urls' }); } catch { /* logging only */ }
      return { ok: false, applied: false, reason: 'no_urls', error: 'URL фида не настроен (changan_broker_feed_urls)' };
    }
    try { __ccLogFeed('broker', 'feed_check_begin', { force: !!force, urls: configured.length }); } catch { /* logging only */ }
    const current = Number.isFinite(Number(currentVersion)) ? Number(currentVersion) : getPresetVersion();
    try {
      // Fetch without anti-rollback so a stale-but-valid feed becomes a no-op
      // 'up_to_date' instead of an error; parse/apply still enforce the version.
      const payload = await fetchBrokerPreset({
        urls, fetchImpl, publicKey, timeoutMs, verifyImpl, storage: st, currentVersion: 0,
      });
      if (payload.version <= current) {
        writeJson(st, BROKER_FEED_LAST_CHECK_KEY, { at: t, ok: true, reason: 'up_to_date' });
        try { __ccLogFeed('broker', 'feed_check', { ok: true, applied: false, reason: 'up_to_date', version: payload.version, current_version: current }); } catch { /* logging only */ }
        return { ok: true, applied: false, reason: 'up_to_date', version: payload.version };
      }
      const applied = applyRemotePreset(payload);
      if (!applied.ok) {
        writeJson(st, BROKER_FEED_LAST_CHECK_KEY, { at: t, ok: false, reason: applied.reason || 'apply_failed' });
        try { __ccLogFeed('broker', 'feed_check', { ok: false, applied: false, reason: applied.reason || 'apply_failed', version: payload.version }); } catch { /* logging only */ }
        return { ok: false, applied: false, error: applied.reason || 'apply_failed', detail: applied };
      }
      writeJson(st, BROKER_FEED_LAST_CHECK_KEY, { at: t, ok: true, applied: true });
      writeJson(st, BROKER_FEED_CACHE_KEY, {
        version: payload.version, updated_at: payload.updated_at, brokers: payload.brokers, at: t,
      });
      try { __ccLogFeed('broker', 'feed_check', { ok: true, applied: true, version: payload.version, brokers: Array.isArray(payload.brokers) ? payload.brokers.length : null }); } catch { /* logging only */ }
      return { ok: true, applied: true, version: payload.version, brokers: payload.brokers };
    } catch (e) {
      writeJson(st, BROKER_FEED_LAST_CHECK_KEY, { at: t, ok: false });
      throw e;
    }
  } catch (e) {
    try { __ccLogFeed('broker', 'feed_check', { ok: false, applied: false, error: String(e?.message || e), details: Array.isArray(e?.errors) ? e.errors.slice(0, 5) : undefined }); } catch { /* logging only */ }
    return {
      ok: false, applied: false,
      error: String(e?.message || e),
      details: Array.isArray(e?.errors) ? e.errors : undefined,
    };
  }
}

/** Called by transport when every broker failed: starts the 60 s cooldown. */
export function markAllBrokersFailed(now = Date.now(), storage = defaultStorage()) {
  const t = Number(now) || Date.now();
  writeJson(storage, BROKER_FEED_ALL_FAILED_KEY, { at: t });
  return t;
}

/** Cooldown policy: true when a feed refresh may run (no hammering). */
export function shouldRefreshOnAllFailed(now = Date.now(), storage = defaultStorage(), cooldownMs = BROKER_FEED_FAIL_COOLDOWN_MS) {
  const rec = readJson(storage, BROKER_FEED_ALL_FAILED_KEY);
  const at = Number(rec?.at) || 0;
  const t = Number(now) || Date.now();
  if (!at) return true;
  const cooldown = Number(cooldownMs) > 0 ? Number(cooldownMs) : BROKER_FEED_FAIL_COOLDOWN_MS;
  return t < at || t - at >= cooldown;
}

/** Snapshot for the UI (settings/status): no secrets, public key omitted. */
export function getBrokerFeedState(storage = defaultStorage()) {
  const last = readJson(storage, BROKER_FEED_LAST_CHECK_KEY);
  const cache = readJson(storage, BROKER_FEED_CACHE_KEY);
  const failed = readJson(storage, BROKER_FEED_ALL_FAILED_KEY);
  return {
    urls: getBrokerFeedUrls(storage),
    presetVersion: getPresetVersion(),
    lastCheckAt: Number(last?.at) || 0,
    cachedVersion: Number(cache?.version) || 0,
    cachedUpdatedAt: String(cache?.updated_at || ''),
    cachedAt: Number(cache?.at) || 0,
    allFailedAt: Number(failed?.at) || 0,
    throttleMs: BROKER_FEED_THROTTLE_MS,
    failCooldownMs: BROKER_FEED_FAIL_COOLDOWN_MS,
  };
}

/* ================= automatic public-broker discovery (no URL needed) ================= */
export const BROKER_AUTO_CHECK_KEY = 'changan_broker_autocheck_v1';
export const BROKER_AUTO_THROTTLE_MS = 24 * 60 * 60 * 1000;
export const BROKER_PROBE_TIMEOUT_MS = 4500;

/** MQTT 3.1.1 CONNECT packet with clean session and no credentials. */
export function mqttProbeConnectFrame(clientId) {
  const cid = String(clientId || ('ccprobe-' + Math.floor(Math.random() * 1e9).toString(36))).slice(0, 40);
  const idBytes = new TextEncoder().encode(cid);
  const len = 10 + 2 + idBytes.length;
  const out = new Uint8Array(2 + len);
  out[0] = 0x10;
  out[1] = len;
  out[2] = 0x00; out[3] = 0x04; out[4] = 0x4d; out[5] = 0x51; out[6] = 0x54; out[7] = 0x54;
  out[8] = 0x04; out[9] = 0x02; out[10] = 0x00; out[11] = 0x1e;
  out[12] = (idBytes.length >> 8) & 0xff; out[13] = idBytes.length & 0xff;
  out.set(idBytes, 14);
  return out;
}

/** Probe one candidate: WSS upgrade + MQTT CONNECT → CONNACK return code 0. */
export function probeBrokerWss(candidate, { timeoutMs = BROKER_PROBE_TIMEOUT_MS, WebSocketImpl, clientId } = {}) {
  return new Promise(resolve => {
    let WS = WebSocketImpl;
    if (!WS) {
      try { WS = typeof WebSocket === 'function' ? WebSocket : (typeof window !== 'undefined' ? window.WebSocket : null); } catch { WS = null; }
    }
    if (!WS || typeof WS !== 'function' || !candidate || !candidate.host) { resolve(false); return; }
    let ws = null;
    let done = false;
    const finish = ok => {
      if (done) return;
      done = true;
      try { clearTimeout(timer); } catch {}
      try { ws?.close?.(); } catch {}
      resolve(!!ok);
    };
    const timer = setTimeout(() => finish(false), Math.max(500, Number(timeoutMs) || BROKER_PROBE_TIMEOUT_MS));
    try {
      const url = `wss://${candidate.host}:${Number(candidate.ws_port) || 443}${candidate.ws_path || '/mqtt'}`;
      ws = new WS(url, ['mqtt']);
      ws.binaryType = 'arraybuffer';
      ws.onopen = () => {
        try { ws.send(mqttProbeConnectFrame(clientId)); } catch { finish(false); }
      };
      ws.onmessage = async ev => {
        try {
          let d = ev?.data;
          if (typeof d === 'string') return; // MQTT over WS is binary
          if (d && typeof d.arrayBuffer === 'function') d = await d.arrayBuffer();
          let bytes = null;
          if (d instanceof ArrayBuffer) bytes = new Uint8Array(d);
          else if (ArrayBuffer.isView(d)) bytes = new Uint8Array(d.buffer, d.byteOffset, d.byteLength);
          if (bytes && bytes.length >= 4 && bytes[0] === 0x20) {
            const rc = bytes[3];
            finish(bytes[1] === 0x02 && rc === 0);
          }
        } catch { finish(false); }
      };
      ws.onerror = () => finish(false);
      ws.onclose = () => finish(false);
    } catch { finish(false); }
  });
}

export async function discoverBrokers({
  candidates = BROKER_CANDIDATES, timeoutMs, probeImpl, WebSocketImpl, blocked,
} = {}) {
  const blockedList = Array.isArray(blocked) ? blocked : getBlockedBrokers();
  const isBlocked = c => blockedList.some(b => (b.id && b.id === c.id)
    || (b.host && String(b.host).toLowerCase() === String(c.host).toLowerCase()));
  const list = (Array.isArray(candidates) ? candidates : BROKER_CANDIDATES).filter(c => c && c.host && !isBlocked(c));
  const probe = typeof probeImpl === 'function'
    ? c => probeImpl(c)
    : c => probeBrokerWss(c, { timeoutMs, WebSocketImpl });
  const results = await Promise.all(list.map(async c => {
    try { return (await probe(c)) ? c : null; } catch { return null; }
  }));
  const reachable = results.filter(Boolean);
  return {
    ok: reachable.length > 0,
    reachable,
    checked: list.length,
    error: reachable.length ? '' : 'Ни один публичный брокер не ответил',
  };
}

/** Probe public candidates, apply reachable ones (keeping quarantine and custom
    entries), and return a UI-friendly summary. */
export async function discoverAndApplyBrokers(opts = {}) {
  const __discAt = Date.now();
  try { __ccLogFeed('broker', 'discover_begin', { timeout_ms: opts && opts.timeoutMs || null, has_fetch_impl: !!(opts && opts.fetchImpl) }); } catch { /* logging only */ }
  let disc;
  try { disc = await discoverBrokers(opts); }
  catch (e) {
    try { __ccLogFeed('broker', 'discover_error', { error: String(e?.message || e) }); } catch { /* logging only */ }
    return { ok: false, applied: false, reachable: 0, checked: 0, error: String(e?.message || e) };
  }
  if (!disc.ok) {
    try { __ccLogFeed('broker', 'discover_result', { ok: false, reachable: 0, checked: disc.checked, error: disc.error, elapsed_ms: Date.now() - __discAt }); } catch { /* logging only */ }
    return { ok: false, applied: false, reachable: 0, checked: disc.checked, error: disc.error };
  }
  // PH5-01: never treat a missing getBrokersImpl as an empty list - that used
  // to replace the user's list (and drop a pinned broker) with whatever
  // happened to answer the probe right now.
  let existing = [];
  try {
    if (typeof opts.getBrokersImpl === 'function') existing = opts.getBrokersImpl();
    else if (typeof getBrokers === 'function') existing = getBrokers();
    else if (typeof window !== 'undefined' && window.BrokerManager?.getBrokers) existing = window.BrokerManager.getBrokers();
  } catch { existing = []; }
  let pinned = null;
  try {
    if (typeof opts.getPinnedBrokerImpl === 'function') pinned = opts.getPinnedBrokerImpl();
    else if (typeof isBrokerPinned === 'function' && isBrokerPinned()) pinned = getPreferredBroker();
    else if (typeof window !== 'undefined' && window.BrokerManager?.isBrokerPinned?.() && window.BrokerManager.getPreferredBroker) {
      pinned = window.BrokerManager.getPreferredBroker();
    }
  } catch { pinned = null; }
  const sameEntry = (a, b) => !!a && !!b && (a.id === b.id
    || (String(a.host || '').toLowerCase() === String(b.host || '').toLowerCase() && Number(a.ws_port) === Number(b.ws_port)));
  const slim = b => ({ id: b.id, name: b.name, host: b.host, tls_port: b.tls_port, ws_port: b.ws_port, ws_path: b.ws_path });
  const existingList = (Array.isArray(existing) ? existing : []).filter(b => b && b.host);
  const merged = [];
  const push = b => {
    if (!b || !b.host || merged.length >= 8) return;
    if (merged.some(m => sameEntry(m, b))) return;
    merged.push(slim(b));
  };
  // Keep the user's list intact (custom + temporarily unreachable brokers),
  // with the pinned broker first so a 8-entry cap can never evict it.
  if (pinned && pinned.host) push(pinned);
  for (const b of existingList) push(b);
  for (const b of disc.reachable || []) push(b);
  const checked = validateBrokers(merged, { min: 1, max: 8 });
  if (!checked.ok) return { ok: false, applied: false, reachable: disc.reachable.length, checked: disc.checked, error: checked.errors[0] || 'некорректный список' };
  let applied;
  try { applied = applyDiscoveredBrokers(checked.brokers); }
  catch (e) { return { ok: false, applied: false, reachable: disc.reachable.length, checked: disc.checked, error: String(e?.message || e) }; }
  if (!applied.ok) return { ok: false, applied: false, reachable: disc.reachable.length, checked: disc.checked, error: (applied.errors && applied.errors[0]) || 'список отклонён' };
  try {
    __ccLogFeed('broker', 'discover_result', {
      ok: true, applied: !!applied.applied, changed: !!applied.changed,
      reachable: disc.reachable.length, checked: disc.checked, elapsed_ms: Date.now() - __discAt,
      brokers: (disc.reachable || []).map(b => ({ id: b.id || '', host: b.host || '', ws_port: b.ws_port || null })),
    });
  } catch { /* logging only */ }
  return {
    ok: true, applied: !!applied.applied, changed: !!applied.changed,
    reachable: disc.reachable.length, checked: disc.checked, brokers: applied.brokers,
  };
}

/** Throttled automatic discovery for app startup (24 h); never throws. */
export async function maybeAutoDiscoverBrokers({
  force = false, now, storage, ...opts
} = {}) {
  const __autoAt = Date.now();
  try {
    const st = storage || defaultStorage();
    const t = Number.isFinite(Number(now)) ? Number(now) : Date.now();
    if (!force) {
      const last = readJson(st, BROKER_AUTO_CHECK_KEY);
      const at = Number(last?.at) || 0;
      if (at && t >= at && t - at < BROKER_AUTO_THROTTLE_MS) {
        try { __ccLogFeed('broker', 'auto_discover_skip', { reason: 'throttled', last_age_ms: t - at }); } catch { /* logging only */ }
        return { ok: true, skipped: true, applied: false };
      }
    }
    if (typeof navigator !== 'undefined' && navigator && navigator.onLine === false) {
      try { __ccLogFeed('broker', 'auto_discover_skip', { reason: 'offline' }); } catch { /* logging only */ }
      return { ok: false, skipped: true, applied: false, error: 'нет сети' };
    }
    try { __ccLogFeed('broker', 'auto_discover_begin', { force: !!force }); } catch { /* logging only */ }
    const res = await discoverAndApplyBrokers({ ...opts, storage: st });
    if (res.ok) writeJson(st, BROKER_AUTO_CHECK_KEY, { at: t });
    try { __ccLogFeed('broker', 'auto_discover_end', { ok: !!(res && res.ok), applied: !!(res && res.applied), changed: !!(res && res.changed), reachable: res && res.reachable, checked: res && res.checked, error: res && res.error || '', elapsed_ms: Date.now() - __autoAt }); } catch { /* logging only */ }
    return res;
  } catch (e) {
    try { __ccLogFeed('broker', 'auto_discover_error', { error: String(e?.message || e) }); } catch { /* logging only */ }
    return { ok: false, applied: false, error: String(e?.message || e) };
  }
}
