import { uid, normBase, isLocalHost, sleep } from './util.js';
import {
  hmacSha256Hex, hmacSha256Bytes,
  e2eEncryptV4, e2eDecryptV4, classifyPayload,
  deriveKeySet, v4Topic, v4PairTopic, cmdSig, ackSig, verifyAckSig,
  httpEnvelopeHeadersV4, httpDecryptResponseV4,
  b64uDec, b64u, bytesToHex, hexToBytes, sha256Bytes, enc, concatBytes, v4Error,
  phonePairStart, buildPairProbe, validatePairAnnounce, parsePairCode, constantTimeEqual, randomBytes,
} from './crypto.js';
import { demoInitialState, demoApply } from './demo.js';
import { MqttWsClient, normalizeWsUrl } from './mqtt-ws.js';
import {
  DEFAULT_BROKERS, normalizeBrokers, getBrokers, getBrokersEpoch, getBrokerStatus,
  setActiveBroker, setHuActiveBroker, addListener, removeListener,
  brokerWsUrl, brokerWsTimeoutMs, brokersHash, brokerSyncPayload, BrokerSyncState,
  pickNextBroker, validateBrokers, persistBrokerAck, getBrokerAck,
  getUsableBrokers, getBlockedBrokers, isBrokerBlocked, quarantineBroker,
  getSecurityAlert, markBrokerSyncAck, reconcileBrokersEpoch,
  setSecurityModeHandler, selectBroker, resetSecurityState,
  setResetSecurityHandler, getActiveBroker,
  getPreferredBroker, isBrokerPinned, pinBroker, unpinBroker,
  setLiveBroker, commitLiveBroker, rememberBroker,
} from './brokers.js';
import {
  checkAndApplyBrokerPreset, markAllBrokersFailed, shouldRefreshOnAllFailed,
} from './broker_feed.js';

/* Diagnostic logger hook (globalThis.CCLog from js/logger.js); guarded no-op. */
function __ccLogTr(category, event, data) {
  try {
    const L = (typeof globalThis !== 'undefined' && globalThis.CCLog) || null;
    if (L && typeof L.log === 'function') L.log(category, event, data);
  } catch { /* logging must never break transport */ }
}
function __ccBrokerTr(b) {
  try {
    if (!b) return null;
    return { id: b.id || '', name: b.name || '', host: b.host || '', ws_port: b.ws_port || null };
  } catch { return null; }
}
/* Phone battery context (owner threshold + main-screen calibration) attached to
   presence/wake_hu/get_state so HU/backend gate on the same displayed voltage. */
function __ccBatteryWakeCtx() {
  try {
    const fn = (typeof globalThis !== 'undefined' && globalThis.__ccBatteryWakeCtx) || null;
    if (typeof fn !== 'function') return null;
    const ctx = fn();
    return ctx && typeof ctx === 'object' ? ctx : null;
  } catch { return null; }
}
/* Attach canonical displayed voltage + owner threshold context to the commands
   that trigger T-Box wake/fresh props on every transport (MQTT/HTTP/BLE/manager.send). */
function __ccBatteryCtxAction(action) {
  const c = cmdName(action);
  return c === 'presence' || c === 'get_state' || c === 'wake_hu';
}
function __ccMergeBatteryCtx(action, params) {
  const base = params && typeof params === 'object' ? params : {};
  if (!__ccBatteryCtxAction(action)) return base;
  const ctx = __ccBatteryWakeCtx();
  return ctx ? { ...base, ...ctx } : base;
}

/* 5.47: the phone does not require a license — the gate always allows.
 * Commands go to the HU, which checks its own license and replies with
 * license_required/invalid when inactive; the phone just shows that reply. */
function licenseAllows(action) {
  return true;
}

/* Native HTTP bridge (APK): direct HU access without CORS/mixed-content issues. */
const nativeHttp = typeof window !== 'undefined' ? window.AndroidHttp : null;
const nativeHttpPending = new Map();
if (typeof window !== 'undefined') {
  // 5.72: 4th arg = response headers JSON (allow-listed X-Chan-* from the native
  // bridge) so the phone can verify the encrypted HTTP response envelope.
  window.__ccHttpResult = (id, status, body, headersJson) => {
    const p = nativeHttpPending.get(String(id));
    if (!p) return;
    nativeHttpPending.delete(String(id));
    let headers = {};
    if (headersJson != null) {
      try {
        const h = typeof headersJson === 'string' ? JSON.parse(headersJson) : headersJson;
        if (h && typeof h === 'object' && !Array.isArray(h)) headers = h;
      } catch { headers = {}; }
    }
    p({ status: Number(status), body: String(body ?? ''), headers });
  };
}
let nativeHttpSeq = 0;
export function nativeFetch(url, method, headers, body, timeoutMs) {
  return new Promise((resolve, reject) => {
    const id = 'r' + (++nativeHttpSeq) + '-' + Date.now();
    const waitMs = Math.max(1000, Number(timeoutMs) || 13000);
    const timer = setTimeout(() => {
      if (nativeHttpPending.delete(id)) reject(new Error('HTTP timeout'));
    }, waitMs);
    nativeHttpPending.set(id, result => { clearTimeout(timer); resolve(result); });
    try {
      nativeHttp.request(id, url, method || 'GET', JSON.stringify(headers || {}), body || '');
    } catch (e) {
      clearTimeout(timer);
      nativeHttpPending.delete(id);
      reject(e);
    }
  });
}

/* Retained state/status older than this is not treated as "online" (E6).
   30-45 s tolerates a stalled HU publisher without flapping the UI offline;
   while the broker is connected the state is polled automatically below. */
export const STATE_STALE_MS = 20000;
export const FRESH_CHECK_MS = 5000;
/* Connected broker + silent car: ask for state (E2E, tokenless get_state)
   instead of flipping offline/blocking commands. Never more than one per gap. */
export const STATE_POLL_MS = 12000;
const STATE_POLL_MIN_GAP_MS = 10000;
/* Periodic stale check on a silent live link: ask the HU at most once per
   this interval (aligned with PRESENCE_WAKE_RETRY_MS 45 s), so the 5 s
   freshness timer cannot turn into a get_state storm / wake loop. Explicit
   user actions (ping/command/resume) keep the short 3 s force gap. */
export const STALE_POLL_GAP_MS = 45000;
/* A "live" (retain=0) message is fresh only if its own payload ts is within
   this bound (R4 P3-1): a replayed old payload must not mark the car online. */
const LIVE_MSG_MAX_AGE_MS = STATE_STALE_MS;
/* Presence while the HU is online: tiny signed QoS0 packet every 15 s (no
   PUBACK wait, no persistent-queue accumulation, no _rememberSent). While the
   HU is offline/asleep/silent: one QoS1 wake presence (expires 90 s), repeated
   no more often than ~45 s; background sends a single QoS0 leave. */
const PRESENCE_MIN_GAP_MS = 1000;
export const PRESENCE_INTERVAL_MS = 15000;
const PRESENCE_WAKE_RETRY_MS = 45000;
/* 4.97 (4.82 behavior): foreground/app_open wake events are rate-limited to
   one QoS1 wake presence per 5 s. The 4.87 fast follow-up retries are disabled
   (MAX = 0): they queued bursts of up to 3 QoS1 packets into the HU's
   persistent session queue without making pickup faster. */
const PRESENCE_WAKE_EVENT_GAP_MS = 5000;
const FAST_WAKE_RETRY_MS = 1800;
const FAST_WAKE_RETRY_MAX = 0;
const PRESENCE_LEASE_MS = 45000;
const PRESENCE_WAKE_LEASE_MS = 90000;
/* One wake mechanism: after wake_hu or an explicit wake request, do not send
   parallel presence wake bursts or fast retries for this short window. */
const WAKE_HU_DEDUPE_MS = 10000;
/* Restored sleep context older than this is ignored (stale yesterday's sleep). */
const SLEEPCTX_MAX_AGE_MS = 12 * 3600 * 1000;
/* HU-reported broker cache: older than a day is not trusted for command hops. */
const HU_BROKER_MAX_AGE_MS = 24 * 3600 * 1000;
const HU_BROKER_RETRY_MS = 60000;
/* Reliable set_security intent: backoff caps at 60 s and the intent is kept
   until the HU confirms (ACK or authoritative state) or refuses terminally. */
const SECURITY_INTENT_MAX_ATTEMPTS = 8;
/* Old-session retained LWT may arrive right after a fresh state (HU publishes
   state every 5 s). Wait >2 publish intervals of silence before believing it. */
const LWT_GRACE_MS = 12000;
/* rolling_renew is expensive and rate-limited on the HU (10/min): ordinary
   state/ACK traffic may trigger at most one automatic provisioning attempt per
   cooldown, retries back off, retry_after_ms is obeyed. */
const ROLLING_PROVISION_MIN_MS = 15000;
const ROLLING_PROVISION_BACKOFF_MS = 30000;
const ROLLING_PROVISION_BACKOFF_MAX_MS = 120000;
/* Explicit user rotation (rolling_provision rotate:true) waits for the HU ACK. */
const ROLLING_ROTATE_TIMEOUT_MS = 20000;
/* Retained snapshot arrives in the first seconds after SUBSCRIBE. */
const RETAINED_BURST_MS = 3000;
/* Resend broker_sync until the HU acknowledges the list. */
const BROKER_SYNC_INTERVAL_MS = 30000;
/* 4.87/4.97: an unchanged broker list and target may skip broker_sync on a
   reconnect only while the HU ACK is younger than this; older ACKs resend. */
const RESUME_SYNC_MAX_AGE_MS = 10 * 60 * 1000;
/* Overall budget for one connect() pass over brokers (avoid multi-minute stalls). */
const BROKER_CONNECT_BUDGET_MS = 15000;
/* Parallel HU discovery while the car is silent: every unblocked broker is
   listened to at once (light WSS clients) instead of hopping one at a time. */
const SCAN_POOL_FRESH_MS = 60000;      // fresh timestamp bound for a non-retained sleeping status marker
const SCAN_POOL_SWITCH_FRESH_MS = 10000; // 5.76: primary-switch freshness window (replay/old state cannot move primary)
const SCAN_POOL_KEEPALIVE_S = 60;      // light listeners: one ping per minute
const SCAN_POOL_RETRY_MIN_MS = 5000;   // failed listener backoff 5..30 s
const SCAN_POOL_RETRY_MAX_MS = 30000;
const SCAN_POOL_SWITCH_MIN_MS = 5000;  // legacy constant (kept for old tests)
const SCAN_POOL_PIN_WINDOW_MS = 5000;  // legacy constant (manual pin uses forceBroker)
const SCAN_POOL_FOUND_HOLD_MS = 60000;// legacy constant (no auto-switch on hints)
/* 27.12: sticky main fallback: a dead main socket is retried on the SAME
   broker only. Auto mode never hops to another broker blindly; the listener
   pool moves main only on a live fresh vehicle signal (state/status). */
const MAIN_FAILOVER_RETRY_MS = 10000;
const MAIN_FAILOVER_ATTEMPTS = 3; // legacy constant (kept for old tests)
const MAIN_FAILOVER_WINDOW_MS = 30000; // legacy constant (kept for old tests)
/* A saved signed payload may be re-sent only while it is young: the HU
   rejects signed ts older than ~30 s as stale_ts, so an old retry is a
   guaranteed failure (and used to keep the UI pending forever). */
export const MAX_CMD_AGE_MS = 30000;
/* Manual retry after a busy/rebooted ACK rebuilds the envelope with a fresh
   ts/sig/expires_at (the HU rejects an old ts as rebooted). Bound the number
   of rebuilds per req_id and the HU-requested retry_after_ms delay. */
export const MAX_BUSY_REBUILDS = 3;
export const MAX_RETRY_AFTER_MS = 5000;
/* Absolute lifetime of one ACK waiter: repeated HU "pending" ACKs must not
   extend the wait forever (each one used to rearm the 12 s timer). */
export const MAX_CMD_WAIT_MS = 45000;
/* Rolling-off self-heal: at most one reset_security per throttle window. */
const ROLLING_RESET_THROTTLE_MS = 10 * 60 * 1000;
/* Reliable set_security toggle: the intent is persisted until the HU confirms
   the requested rolling_enabled (a toggle must survive an asleep HU). */
const SECURITY_INTENT_KEY = 'changan.security.intent.v1';
const SECURITY_INTENT_MIN_MS = 5000;
const SECURITY_INTENT_BACKOFF_MAX_MS = 60000;
const SECURITY_INTENT_WAIT_MS = 8000;
/* Persisted reset_security / rolling_unblock request (survives restart, retried
   until the HU confirms; used by the phone reset and offline queue paths). */
const RESET_INTENT_KEY = 'changan.security.reset.v1';
const RESET_RETRY_MIN_MS = 5000;
const RESET_RETRY_MAX_MS = 60000;

/* Signed broker-preset feed (broker_feed.js): retry backoff after a failed
   refresh, matching the module's 60 s all-failed cooldown. */
const BROKER_FEED_RETRY_MS = 60000;
/* One shared in-flight refresh for every transport/trigger: no parallel fetches. */
let _brokerFeedInFlight = null;
let _brokerFeedWaiters = [];

function brokerFeedFetch() {
  try {
    if (typeof fetch === 'function') return fetch;
    if (typeof window !== 'undefined' && typeof window.fetch === 'function') return window.fetch.bind(window);
  } catch {}
  return null;
}

/** Network/WebView prerequisites: fetch present and (if reported) online. */
export function brokerFeedAvailable() {
  try {
    if (!brokerFeedFetch()) return false;
    if (typeof navigator !== 'undefined' && navigator && navigator.onLine === false) return false;
    return true;
  } catch { return false; }
}

/** Boot/manual/failover refresh shared by every transport. broker_feed.js does
    the HTTPS-only fetch (AbortController timeout), signature check and 24 h
    throttle; this only guards against parallel requests. Never throws. */
export function requestBrokerFeedRefresh({ force = false, fetchImpl, storage, onResult } = {}) {
  if (typeof onResult === 'function') _brokerFeedWaiters.push(onResult);
  if (_brokerFeedInFlight) return _brokerFeedInFlight;
  const opts = { force };
  if (typeof fetchImpl === 'function') opts.fetchImpl = fetchImpl;
  if (storage) opts.storage = storage;
  _brokerFeedInFlight = Promise.resolve()
    .then(() => checkAndApplyBrokerPreset(opts))
    .catch(e => ({ ok: false, applied: false, error: String(e?.message || e) }))
    .then(res => {
      const waiters = _brokerFeedWaiters;
      _brokerFeedWaiters = [];
      _brokerFeedInFlight = null;
      for (const fn of waiters) { try { fn(res); } catch {} }
      return res;
    });
  return _brokerFeedInFlight;
}

/** Honest UI mapping: success only when a preset was really applied. */
export function brokerFeedCheckMessage(res) {
  if (res && res.applied === true) {
    return { text: `Список брокеров обновлён (v${Number(res.version) || '?'})`, type: 'ok', applied: true };
  }
  if (res && res.ok === true) return { text: 'Список брокеров актуален', type: 'ok', applied: false };
  let reason = String(res?.error || '');
  if (!reason && Array.isArray(res?.details) && res.details.length) reason = String(res.details[0]);
  reason = reason.replace(/^broker_feed:\s*/, '').slice(0, 140) || 'нет сети';
  return { text: 'Не удалось проверить брокеров: ' + reason, type: 'warn', applied: false };
}

/* app.js looks for window.setRollingCodeHooks and hands it the rolling hooks. */
let _currentMqttTransport = null;
if (typeof window !== 'undefined' && typeof window.setRollingCodeHooks !== 'function') {
  window.setRollingCodeHooks = hooks => {
    window.__changanRollingHooks = hooks;
    try { _currentMqttTransport?.setRollingCodeHooks(hooks); } catch {}
  };
}

function epochMs(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return n < 1e12 ? n * 1000 : n; // старые ГУ могли присылать секунды
}

/** Метка времени (epoch ms) из state/status/ack; поддержаны старые имена полей.
 *  server_ts — fallback для presence-ACK ГУ (там нет ts, только server_ts). */
function payloadTs(...objs) {
  for (const o of objs) {
    if (!o || typeof o !== 'object') continue;
    for (const k of ['ts', 'timestamp', 'updatedAt', 'time', 'server_ts']) {
      const t = epochMs(o[k]);
      if (t) return t;
    }
  }
  return 0;
}

const BLE_SERVICE = 'c4a90001-5105-4c48-9b7a-7105c4a90001';
const BLE_NONCE = 'c4a90002-5105-4c48-9b7a-7105c4a90001';
const BLE_CMD = 'c4a90003-5105-4c48-9b7a-7105c4a90001';
const BLE_RESP = 'c4a90004-5105-4c48-9b7a-7105c4a90001';

function cmdName(action) {
  return ({ 'engine.start': 'engine_start', 'engine.stop': 'engine_stop' })[action] || action;
}

function isSlowCommand(action, params) {
  const a = String(action || '');
  if (a === 'root_exec' || a === 'diag' || a === 'sh_exec' || a === 'ota_update' || a.startsWith('ota_')) return true;
  const sec = Number(params?.timeout);
  const ms = params?.timeout_ms != null ? Number(params.timeout_ms) : (Number.isFinite(sec) && sec > 0 ? sec * 1000 : 0);
  return Number.isFinite(ms) && ms > 12000;
}

/** ACK window for a command: camera 28 s, terminal/diag/OTA >= HU timeout+5 s. */
function ackTimeoutMsFor(action, params) {
  if (CAM_ACTIONS.has(action)) return CAM_TIMEOUT_MS;
  if (isSlowCommand(action, params)) {
    const sec = Number(params?.timeout);
    const ms = params?.timeout_ms != null ? Number(params.timeout_ms) : (Number.isFinite(sec) && sec > 0 ? sec * 1000 : 30000);
    return Math.max(32000, (Number.isFinite(ms) && ms > 0 ? ms : 30000) + 5000);
  }
  // HU queue/command window is 35 s (command expires_at = ts+35000). Wait a
  // little longer than expiry so a command executed near the deadline can
  // still deliver its real ACK instead of showing a false timeout.
  return 42000;
}

/* Read-only/service actions may use automatic transport fallback. Every
   actuator/security command is sent ONCE (never auto-retried or repeated over
   another leg): a duplicate could unlock/open/start the car. */
function isRetrySafeAction(action) {
  const a = cmdName(action);
  if (a === 'presence' || a === 'get_state' || a === 'ping' || a === 'sim_status'
      || a === 'diag' || a === 'ota_status' || a === 'broker_sync' || a === 'rolling_state') return true;
  return CAM_ACTIONS.has(a) || a.startsWith('ota_');
}

/* Camera commands need a longer ACK window (the HU stitches a 2×2 JPEG). */
const CAM_ACTIONS = new Set(['camera_snap', 'camera_quad', 'camera_quad_get']);
const CAM_CAPTURE_ACTIONS = new Set(['camera_snap', 'camera_quad']);
/* HU 1.67.59 transportExec confirm echo (MQTT/BLE/HTTP): action:"echo" or
   require_confirm:true + route:"confirm" + echo:{...}. */
function isConfirmEchoAck(j) {
  if (!j || typeof j !== 'object') return false;
  if (j.action === 'echo' || j.stage === 'echo') return true;
  return j.require_confirm === true && (!!j.echo || j.route === 'confirm');
}
function isCameraCaptureAction(action) {
  return CAM_CAPTURE_ACTIONS.has(cmdName(action));
}
const CAM_TIMEOUT_MS = 28000;
const CAM_MAX_CHUNKS = 64;
const CAM_MAX_CHUNK_B64 = 5.4e6; // ~4 MiB decoded
/* One E2E-only exemption list, identical to the HU 1.67.57 gate and to
   phone_rolling.js TOKENLESS_COMMANDS. These commands are signed+encrypted
   information/rolling-admin requests; rolling tokens are not verified for them
   on the HU. Dangerous commands (camera_*, hold_mode_set, ota_update, sh_exec,
   file_*) are NOT exempt: the HU requires a rolling token and confirm for them.
   This list is ONLY about token exemption, NOT about expiry safety. */
export const E2E_ONLY_COMMANDS = Object.freeze([
  'get_state', 'state', 'refresh', 'ping', 'sim_status', 'sim_state', 'diag', 'ota_status',
  'broker_sync', 'set_brokers', 'broker_get', 'broker_quarantine',
  'security_sync', 'security_lockdown', 'set_security', 'reset_security',
  'cmd_confirm', 'cmd_guard',
  'rolling_state', 'rolling_renew', 'rolling_renew_confirm', 'rolling_switch',
  'rolling_revoke', 'rolling_unblock', 'rolling_device_remove',
  'rolling_provision',
  'presence',
  // 5.39: license activation/status are E2E+HMAC only (no rolling token).
  'license_activate', 'license_status',
  // 5.51: synced with HU 1.67.57 Commands.E2E_ONLY_COMMANDS/e2eOnly() + tokenless specials.
  'logs_info', 'logs_read',
]);
/* Long 10-minute expires_at in the HU persistent queue. Mostly read-only
   commands. Everything else - including sh_exec/file_write/file_delete/
   rolling_provision/ota_update and actuator controls - keeps the short expiry.
   Still no automatic retry or fallback (not in isRetrySafeAction). */
export const LONG_EXPIRY_COMMANDS = Object.freeze([
  'get_state', 'ping', 'sim_status', 'diag', 'ota_status', 'broker_sync', 'rolling_state',
]);
// Early chunk/summary ACKs are kept for a bounded time: a manual retry reuses
// req_id, and a very old partial image must never poison the new waiter.
const EARLY_ACK_TTL_MS = 120000;
// Hard global bound on buffered req ids; finals are protected from non-final
// eviction but the map never grows past this.
const EARLY_ACK_MAX_KEYS = 16;
// Final ACK cache (late/cached responses): bounded by entries AND bytes. A
// camera ACK can carry a multi-MB image_b64; 32 of them used to pin tens of MB
// in the WebView. TTL is purged on every write, not only on read.
const ACK_CACHE_TTL_MS = 120000;
const ACK_CACHE_MAX_ENTRIES = 32;
const ACK_CACHE_MAX_BYTES = 2 * 1024 * 1024;
const ACK_CACHE_HEAVY_FIELDS = ['image_b64', 'data_b64', 'chunk_data'];

/** v4 (5.72): build the HKDF key schedule from the paired car (cid + ck + epoch).
 *  There is NO fallback to VIN/password or a raw key: without all three fields
 *  (or with a truncated ck) the transport fails closed. */
function keysetOfCar(car) {
  try {
    if (!car || typeof car !== 'object') return null;
    const cid = String(car.cid || '').toLowerCase();
    const epoch = Number(car.epoch);
    const ck = String(car.channelKey || car.ck || '').trim().toLowerCase();
    if (!/^c4[0-9a-f]{32}$/.test(cid)) return null;
    if (!Number.isInteger(epoch) || epoch < 1) return null;
    if (!/^[0-9a-f]{64}$/.test(ck)) return null;
    return deriveKeySet(ck, cid, epoch);
  } catch { return null; }
}

/** AAD suffix of a v4 MQTT topic: cmd/ack/state/status/cmd/res (last segment
 *  is not enough for cmd/res). */
function v4TopicSuffix(topic) {
  const t = String(topic || '');
  if (/\/cmd\/res$/.test(t)) return 'cmd/res';
  return t.split('/').pop() || '';
}

function bleAad(ks, dir, sid, seq) {
  return enc.encode(`ChanONE-v4|ble|${dir}|${ks.cid}|${Number(ks.epoch)}|${sid}|${Number(seq)}`);
}

/** BLE v4 frame: AES-256-GCM(k_ble_enc, AAD) + HMAC-SHA256(k_ble_mac, AAD|sha256(ct)). */
async function bleEncryptFrameV4(ks, dir, sid, seq, plaintext) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw v4Error('NO_WEBCRYPTO', 'BLE v4: WebCrypto недоступен');
  const iv = randomBytes(12);
  const key = await subtle.importKey('raw', hexToBytes(ks.k_ble_enc), 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: bleAad(ks, dir, sid, seq) }, key, enc.encode(String(plaintext))));
  const ctB64 = b64u(ct);
  const sha = bytesToHex(sha256Bytes(ct));
  const mac = hmacSha256Hex(hexToBytes(ks.k_ble_mac),
    `ChanONE-v4|ble|${dir}|${ks.cid}|${Number(ks.epoch)}|${sid}|${Number(seq)}|${sha}`);
  return { v: 4, sid, seq: Number(seq), e: Number(ks.epoch), iv: b64u(iv), ct: ctB64, mac };
}

async function bleDecryptFrameV4(ks, dir, frame) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw v4Error('NO_WEBCRYPTO', 'BLE v4: WebCrypto недоступен');
  if (!frame || Number(frame.v) !== 4 || Number(frame.e) !== Number(ks.epoch)) {
    throw v4Error('BAD_ENVELOPE', 'BLE v4: некорректный конверт');
  }
  if (frame.sid == null || frame.seq == null) throw v4Error('BAD_ENVELOPE', 'BLE v4: нет sid/seq');
  const iv = b64uDec(frame.iv);
  const ct = b64uDec(frame.ct);
  if (iv.length !== 12 || ct.length < 16) throw v4Error('BAD_LEN', 'BLE v4: некорректная длина');
  const sha = bytesToHex(sha256Bytes(ct));
  const expect = hmacSha256Hex(hexToBytes(ks.k_ble_mac),
    `ChanONE-v4|ble|${dir}|${ks.cid}|${Number(ks.epoch)}|${frame.sid}|${Number(frame.seq)}|${sha}`);
  if (!constantTimeEqual(expect, String(frame.mac || '').toLowerCase())) {
    throw v4Error('BAD_MAC', 'BLE v4: подпись не совпала');
  }
  const key = await subtle.importKey('raw', hexToBytes(ks.k_ble_enc), 'AES-GCM', false, ['decrypt']);
  const pt = await subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: bleAad(ks, dir, frame.sid, frame.seq) }, key, ct);
  return new TextDecoder().decode(new Uint8Array(pt));
}

/** Разбирает ответ ГУ. Подтверждением считается только явный ack/ok/result. */
function ackFields(j) {
  if (!j || typeof j !== 'object' || Array.isArray(j)) return { known: false, ok: null };  if (typeof j.ok === 'boolean') return { known: true, ok: j.ok };
  if (typeof j.ack === 'boolean') return { known: true, ok: j.ack };
  if (typeof j.confirmed === 'boolean') return { known: true, ok: j.confirmed };
  if (typeof j.success === 'boolean') return { known: true, ok: j.success };
  const value = String(j.result ?? j.status ?? '').toLowerCase();
  if (['ok', 'success', 'done', 'completed', 'accepted'].includes(value)) return { known: true, ok: true };
  if (['error', 'fail', 'failed', 'rejected', 'timeout', 'denied'].includes(value)) return { known: true, ok: false };
  return { known: false, ok: null };
}

/** Итог ack: явный отказ важнее ok:true; ok:true без confirmed НЕ успех.
    pending:true остаётся ожиданием, а не выполнением. */
function ackResult(j, state, pendingMessage = 'Ответ получен без подтверждения выполнения') {
  const obj = j && typeof j === 'object' && !Array.isArray(j) ? j : {};
  const result = String(obj.result ?? obj.status ?? '').toLowerCase();
  const okResult = ['ok', 'success', 'done', 'completed', 'accepted'].includes(result);
  const failResult = ['error', 'fail', 'failed', 'rejected', 'timeout', 'denied'].includes(result);
  const cancelledAck = obj.cancelled === true || ['cancelled', 'canceled'].includes(result);
  const cancelReason = String(obj.reason || '').toLowerCase();
  const cancelMessage = cancelledAck
    ? (cancelReason === 'ignition_active' ? 'engine_stop отменён: зажигание включено (ручной запуск)'
      : cancelReason === 'no_session' ? 'engine_stop отменён: нет активной сессии автозапуска'
      : cancelReason === 'stale_session' ? 'engine_stop отменён: сессия заменена новым запуском'
      : 'Команда отменена ГУ')
    : '';
  const message = obj.message || obj.detail || obj.error || cancelMessage || '';
  // HU busy/rebooted ACK (Commands.busyAck / MqttRelay.busyAckJson/rebootedAck):
  // ok:null, confirmed:false, pending:true, retryable:true, busy:true,
  // code/error "busy"|"rebooted", retry_after_ms. This is a short retryable
  // refusal, not a long pending wait: finish now so the UI can offer retry.
  const ackCode = String(obj.code || obj.error || '').toLowerCase();
  const retryableBusy = obj.retryable === true && obj.ok !== true
    && (obj.busy === true || ['busy', 'rebooted'].includes(ackCode)
        || ['busy', 'rebooted'].includes(result));
  // HU 1.67.8 terminal engine_stop refusal: ok:true, confirmed:false,
  // pending:false, result:"pending", route:"local", message "engine_stop
  // отменён: нет активной сессии автозапуска...". An explicit pending:false
  // (and/or a clear no-active-session message) wins over result:"pending":
  // this is a terminal answer, not a 42 s wait. Real pending ACKs
  // (pending:true / result:"pending" without pending:false) stay pending.
  const noSessionTerminal = /no_active_session|нет активной сессии|сессия автозапуска уже закрыта|engine_stop отменён|already stopped|уже останов/i.test(String(message || ''));
  const rawPendingResult = ['pending', 'queued', 'in_progress', 'running', 'waiting', 'sent'].includes(result);
  const pendingResult = rawPendingResult && obj.pending !== false && !noSessionTerminal && !cancelledAck;
  const positive = obj.ok === true || obj.ack === true || obj.success === true || okResult;
  const explicitFail = obj.ok === false || obj.ack === false || obj.success === false
    || failResult || (obj.confirmed === false && obj.pending !== true && !positive && !cancelledAck);
  const pendingFlag = !explicitFail && obj.pending === true && !noSessionTerminal && !cancelledAck;
  // Success only for an explicit confirmed:true with an ok/result-ok signal.
  const confirmed = !explicitFail && !pendingFlag && !pendingResult
    && obj.confirmed === true && (obj.ok === true || okResult);
  // Legacy HU result:"ok" without a confirmed field still counts as confirmed.
  const legacyConfirmed = !explicitFail && !pendingFlag && !pendingResult && okResult && obj.confirmed === undefined;
  const success = confirmed || legacyConfirmed;
  if (retryableBusy) {
    const raMs = Number(obj.retry_after_ms ?? obj.retryAfterMs ?? obj.retry_after);
    return {
      ok: false, confirmed: false, pending: false, retryable: true,
      code: ackCode || result || 'busy',
      ...(Number.isFinite(raMs) && raMs > 0 ? { retryAfterMs: Math.floor(raMs) } : {}),
      message: message || 'ГУ занята: повторите команду',
      state, raw: j,
    };
  }
  if (explicitFail) {
    return { ok: false, confirmed: false, pending: false, message: message || 'ГУ отклонил команду', state, raw: j };
  }
  if (success) {
    return { ok: true, confirmed: true, pending: false, message: message || 'Команда выполнена', state, raw: j };
  }
  if (cancelledAck) {
    // Explicit HU cancellation (engine_stop ignition_active/no_session):
    // delivered with the HU message, never confirmed success.
    return { ok: true, confirmed: false, pending: false, delivered: true, local: true, cancelled: true, message: message || 'Команда отменена ГУ', state, raw: j };
  }
  if (pendingFlag || pendingResult || (!positive && obj.pending !== false)) {
    return { ok: true, confirmed: false, pending: true, message: message || pendingMessage, state, raw: j };
  }
  if (!positive) {
    // Explicit pending:false without any positive signal: terminal unconfirmed
    // response, never a pending wait.
    return { ok: false, confirmed: false, pending: false, message: message || 'ГУ отклонил команду', state, raw: j };
  }
  // 4.95: ok:true without confirmed is a delivered local ACK (HU applied it,
  // just did not set the flag). It is not a timeout/pending and must not be
  // rejected as retryable: let the state/ACK settle without resending.
  const local = ['local', 'ok', 'success'].includes(result)
    || String(obj.route || '').toLowerCase() === 'local' || noSessionTerminal;
  return { ok: true, confirmed: false, pending: false, delivered: true, local, message: message || 'Команда выполнена', state, raw: j };
}

class BaseTransport {
  constructor(cfg, h = {}) {
    this.cfg = cfg;
    this.h = h;
    this.connected = false;
    this.state = {};
  }
  emitState(s, meta = null) { this.state = { ...this.state, ...(s || {}), updatedAt: Date.now() }; try { this.h.onState?.(this.state, meta); } catch {} }
  emitStatus(status, detail = '') {
    try { __ccLogTr('transport', 'leg_status', { kind: this.constructor && this.constructor.name || 'transport', status, detail: String(detail == null ? '' : detail).slice(0, 240) }); } catch { /* logging only */ }
    try { this.h.onStatus?.(status, detail); } catch {}
  }
  emitLog(entry) { try { this.h.onLog?.(entry); } catch {} }
  async connect() { throw new Error('not implemented'); }
  async disconnect() { this.connected = false; }
  async ping() { return { ok: true, message: 'OK' }; }
  async getState() { return this.state; }
  async command() { throw new Error('not implemented'); }
}

export class DemoTransport extends BaseTransport {
  constructor(cfg, h) {
    super(cfg, h);
    this.state = demoInitialState();
    this.connected = true;
    this.emitState(this.state);
  }
  async connect() { this.connected = true; this.emitStatus('connected', 'demo'); return this; }
  async ping() { return { ok: true, message: 'Демо-режим активен' }; }
  async getState() { return this.state; }
  async command(action, params = {}) {
    await sleep(320);
    const res = demoApply(this.state, action, params);
    this.state = res.state;
    this.emitState(this.state);
    return { ...res, ok: res.ok, confirmed: true, message: res.message, state: this.state };
  }
}

/* v4 (5.72): HTTP :8765 requests use the v4 AEAD envelope:
     key  = HKDF(ck, "http-enc"|cid|epoch), mac = HKDF(ck, "http-mac"|cid|epoch)
     AAD  = ChanONE-v4|http|<METHOD>|<PATH>|<cid>|<epoch>|<ts>|<nonce_b64>
     headers: X-Chan-V: 4, X-Chan-Cid, X-Chan-Epoch, X-Chan-TS,
              X-Chan-Nonce (b64url 16B), X-Chan-Env (b64url JSON v4 envelope)
   The v3 headers X-VIN / X-TS / X-NONCE / X-DATA / X-Channel-Signature are gone;
   no VIN/password/raw secret fallback exists. */
export async function httpEnvelopeHeaders(carOrKs, method, path, bodyObj = null, opts = {}) {
  if (typeof carOrKs === 'string') {
    throw v4Error('LEGACY_V3', 'HTTP v3-конверт (VIN+пароль) удалён: нужна привязка v4');
  }
  let ks = carOrKs;
  if (ks && !ks.k_http_enc) ks = keysetOfCar(carOrKs);
  if (!ks) throw v4Error('BAD_KEYSET', 'HTTP v4: канал не готов (нужна привязка v4)');
  return httpEnvelopeHeadersV4(ks, method, path, bodyObj, opts);
}

/** Case-insensitive header lookup for plain objects and browser Headers. */
function httpHeaderGet(headers, name) {
  if (!headers) return '';
  try {
    if (typeof headers.get === 'function') {
      const v = headers.get(name);
      if (v != null) return String(v);
      // Fallback: some Headers mocks are case-sensitive; scan entries below.
    }
  } catch { /* ignore */ }
  const low = String(name).toLowerCase();
  try {
    if (typeof headers.forEach === 'function' && typeof headers.get !== 'function') {
      let out = '';
      headers.forEach((v, k) => { if (String(k).toLowerCase() === low) out = String(v ?? ''); });
      return out;
    }
    if (typeof headers.forEach === 'function') {
      let out = '';
      headers.forEach((v, k) => { if (String(k).toLowerCase() === low) out = String(v ?? ''); });
      if (out !== '') return out;
    }
  } catch { /* ignore */ }
  for (const k of Object.keys(headers || {})) {
    if (String(k).toLowerCase() === low) return String(headers[k] ?? '');
  }
  return '';
}

/**
 * v4 HTTP response verification (contract §4.6): responses MUST be encrypted
 * with k_http_enc (AAD `ChanONE-v4|http|RESP|<path>|cid|epoch|ts|nonce`) and
 * signed with k_http_mac. HU 1.67.72+ sends the envelope in `X-Chan-Env`
 * (b64url JSON) plus matching X-Chan-V/Cid/Epoch/TS/Nonce headers; a newer HU
 * may also put the envelope in the body. Plaintext bodies are accepted ONLY
 * for GET /v4/ping (liveness, no secrets); everything else fails closed.
 */
export async function verifyHttpResponseV4(ks, path, status, plainBody, respHeaders, opts = {}) {
  const barePath = String(path || '/').split('?')[0] || '/';
  const method = String(opts.method || 'GET').toUpperCase();
  const isPing = (method === 'GET' && /\/v4\/ping$/.test(barePath))
    || (method === 'GET' && barePath === '/ping');
  let bodyJson = null;
  try { bodyJson = plainBody ? JSON.parse(plainBody) : null; } catch { bodyJson = null; }
  const vH = httpHeaderGet(respHeaders, 'X-Chan-V').trim();
  const envH = httpHeaderGet(respHeaders, 'X-Chan-Env').trim();
  const cidH = httpHeaderGet(respHeaders, 'X-Chan-Cid').trim();
  const epochH = httpHeaderGet(respHeaders, 'X-Chan-Epoch').trim();
  const tsH = httpHeaderGet(respHeaders, 'X-Chan-TS').trim();
  const nonceH = httpHeaderGet(respHeaders, 'X-Chan-Nonce').trim();

  if (isPing && !envH) {
    if (!bodyJson || typeof bodyJson !== 'object' || Array.isArray(bodyJson)) {
      throw v4Error('BAD_RESPONSE', 'HTTP v4: /v4/ping вернул не JSON');
    }
    if (bodyJson.v != null && Number(bodyJson.v) !== 4) {
      throw v4Error('LEGACY_V3', 'HTTP v4: /v4/ping отвечает не по протоколу v4');
    }
    return bodyJson;
  }
  if (!ks || !ks.cid || !ks.k_http_enc) throw v4Error('BAD_KEYSET', 'HTTP v4: нет ключей канала');

  let env = null;
  if (envH) {
    let raw;
    try { raw = b64uDec(envH); } catch { throw v4Error('BAD_ENV_HEADER', 'HTTP v4: некорректный X-Chan-Env (base64url)'); }
    let txt;
    try {
      if (typeof TextDecoder !== 'undefined') txt = new TextDecoder().decode(raw);
      else {
        let s = '';
        for (let i = 0; i < raw.length; i++) s += String.fromCharCode(raw[i]);
        txt = decodeURIComponent(escape(s));
      }
    } catch { throw v4Error('BAD_ENV_HEADER', 'HTTP v4: некорректный X-Chan-Env (UTF-8)'); }
    try { env = JSON.parse(txt); } catch { throw v4Error('BAD_ENV_HEADER', 'HTTP v4: X-Chan-Env не JSON'); }
  } else if (bodyJson && Number(bodyJson.v) === 4 && bodyJson.alg === 'A256GCM'
    && typeof bodyJson.ct === 'string' && typeof bodyJson.iv === 'string') {
    env = bodyJson;
  } else {
    throw v4Error('PLAINTEXT_RESPONSE', 'HTTP v4: ответ ГУ без зашифрованного конверта (X-Chan-Env) отклонён');
  }
  if (!env || typeof env !== 'object' || Array.isArray(env)) {
    throw v4Error('BAD_ENVELOPE', 'HTTP v4: некорректный конверт ответа');
  }
  // Header consistency: X-Chan-* headers must match the envelope and this channel.
  if (vH || cidH || epochH || tsH || nonceH) {
    if (vH !== '4') throw v4Error('BAD_HEADER', 'HTTP v4: X-Chan-V ответа не 4');
    if (cidH && cidH.toLowerCase() !== String(env.cid || '').toLowerCase()) {
      throw v4Error('BAD_HEADER', 'HTTP v4: X-Chan-Cid не совпал с конвертом ответа');
    }
    if (epochH && Number(epochH) !== Number(env.e)) {
      throw v4Error('BAD_HEADER', 'HTTP v4: X-Chan-Epoch не совпал с конвертом ответа');
    }
    if (tsH && Number(tsH) !== Number(env.ts)) {
      throw v4Error('BAD_HEADER', 'HTTP v4: X-Chan-TS не совпал с конвертом ответа');
    }
    if (nonceH && nonceH !== String(env.nonce || '')) {
      throw v4Error('BAD_HEADER', 'HTTP v4: X-Chan-Nonce не совпал с конвертом ответа');
    }
  }
  if (String(env.cid || '').toLowerCase() !== String(ks.cid).toLowerCase()
    || Number(env.e) !== Number(ks.epoch)) {
    throw v4Error('BAD_ENVELOPE', 'HTTP v4: конверт ответа от чужого канала/epoch');
  }
  let pt;
  try {
    pt = await httpDecryptResponseV4(ks, barePath, env, opts);
  } catch (e) {
    throw v4Error(e?.code || 'BAD_RESPONSE', 'HTTP v4: зашифрованный ответ ГУ не прошёл проверку: ' + (e?.message || e));
  }
  if (!pt || typeof pt !== 'object' || Array.isArray(pt)) {
    throw v4Error('BAD_RESPONSE', 'HTTP v4: расшифрованный ответ не JSON-объект');
  }
  if (pt.m != null && String(pt.m) !== 'RESP') throw v4Error('BAD_RESPONSE', 'HTTP v4: в ответе не m=RESP');
  if (pt.u != null && String(pt.u) !== barePath) throw v4Error('BAD_RESPONSE', 'HTTP v4: путь ответа не совпал');
  return pt;
}

export class HttpTransport extends BaseTransport {
  constructor(cfg, h) {
    super(cfg, h);
    this.base = normBase(cfg.car?.base || cfg.car?.host || '', cfg.car?.port || 8765);
    // v4: no VIN / password / pairing code is kept or transmitted.
    this.ks = keysetOfCar(cfg.car);
    this.cid = this.ks?.cid || '';
    this.channelId = this.cid;
    this.channelKey = cfg.car?.channelKey || '';
    this.epoch = Number(cfg.car?.epoch) || 0;
    this.pollTimer = null;
    this.failures = 0;
  }

  _url(path) {
    const direct = this.base + path;
    if (nativeHttp) return direct;
    // The panel served by hu_server shares the origin with its API: talk directly.
    try {
      if (location.protocol.startsWith('http') && new URL(direct, location.href).origin === location.origin) {
        return direct;
      }
    } catch (e) { /* fall through */ }
    // serve.py exposes /hu?url=... with CORS headers. Use it for any browser
    // panel; the HU itself does not send Access-Control-Allow-Origin.
    if (location.protocol.startsWith('http') && direct.startsWith('http://')) {
      return `${location.origin}/hu?url=${encodeURIComponent(direct)}`;
    }
    return direct;
  }

  async _fetch(path, opts = {}) {
    const method = String(opts.method || 'GET').toUpperCase();
    const barePath = String(path || '/').split('?')[0] || '/';
    // v4: /v4/ping (and /ping liveness) is plain GET without secrets; every
    // other request requires the channel keyset and the X-Chan-* envelope.
    let headers;
    let wireBody = opts.body;
    if (/\/ping$/.test(barePath) && method === 'GET') {
      headers = { 'Content-Type': 'application/json' };
      wireBody = undefined;
    } else {
      if (!this.ks) throw v4Error('BAD_KEYSET', 'HTTP v4: канал не готов (нужна привязка v4)');
      let bodyObj = null;
      if (opts.body) {
        try {
          const parsed = JSON.parse(opts.body);
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) bodyObj = parsed;
        } catch { bodyObj = null; }
      }
      headers = await httpEnvelopeHeaders(this.ks, method, barePath, bodyObj);
      wireBody = (method === 'GET' || method === 'HEAD') ? undefined : '{}';
    }
    const url = this._url(path);
    let text, status, ok;
    let respHeaders = {};
    if (nativeHttp) {
      const reqTimeout = Math.max(1000, Number(opts.timeout) || 13000);
      // The native bridge readTimeout is 12 s by default: tell it the budget
      // for camera (28 s) / root_exec (30 s) via an internal allow-listed-free
      // header that MainActivity consumes and never forwards.
      try { headers['X-CC-Timeout-Ms'] = String(reqTimeout + 4000); } catch {}
      const r = await nativeFetch(url, method, headers, wireBody, reqTimeout + 4000);
      text = r.body;
      status = r.status;
      ok = status >= 200 && status < 400;
      respHeaders = r.headers || {};
    } else {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), opts.timeout || 7000);
      try {
        const res = await fetch(url, {
          method,
          headers,
          body: wireBody,
          signal: controller.signal,
          cache: 'no-store',
          credentials: 'omit',
        });
        text = await res.text();
        status = res.status;
        ok = res.ok;
        respHeaders = res.headers;
      } finally {
        clearTimeout(timer);
      }
    }
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = null; }
    if (!ok) {
      try { __ccLogTr('http', 'error_status', { path, method, status, native: !!nativeHttp, error: String(json?.error || String(text || '').slice(0, 120)) }); } catch { /* logging only */ }
      throw new Error(`HTTP ${status}: ${json?.error || String(text).slice(0, 120)}`);
    }
    // v4: every non-ping response MUST carry a valid AEAD+HMAC envelope
    // (X-Chan-Env header or v4 envelope body). Plaintext responses fail closed;
    // plaintext error bodies are only used for the thrown HTTP <status> above.
    try {
      json = await verifyHttpResponseV4(this.ks, barePath, status, text, respHeaders, { method });
    } catch (e) {
      try { __ccLogTr('http', 'response_verify_failed', { path, method, status, error: e?.code || '', message: e?.message || String(e) }); } catch { /* logging only */ }
      const err = new Error(e?.message || 'HTTP v4: ответ ГУ не прошёл проверку');
      err.code = e?.code || 'RESPONSE_VERIFY_FAILED';
      throw err;
    }
    try { __ccLogTr('http', 'response', { path, method, status, native: !!nativeHttp, bytes: text ? text.length : 0, encrypted: true }); } catch { /* logging only */ }
    return json;
  }

  async _try(paths, opts) {
    let last;
    for (const p of paths) {
      try { return await this._fetch(p, opts); } catch (e) {
        last = e;
        try { __ccLogTr('http', 'request_error', { path: p, method: (opts && opts.method) || 'GET', error: e?.message || String(e), base: this.base || '' }); } catch { /* logging only */ }
      }
    }
    throw last || new Error('HTTP error');
  }

  async connect() {
    if (!this.base) throw new Error('Не задан адрес ГУ');
    this.emitStatus('connecting', this.base);
    // The real HU always exposes /state. Use it as the handshake: /ping may
    // not exist on older firmware, and any HTML/404 page must not count.
    let state = null;
    try {
      const st = await this._try(['/v4/state'], { timeout: 4500 });
      const s = st?.state || st;
      if (!s || typeof s !== 'object' || Array.isArray(s)) throw new Error('ГУ не вернул состояние');
      state = s;
    } catch (e) {
      const ping = await this._try(['/v4/ping'], { timeout: 4500 });
      if (!ping || typeof ping !== 'object' || Array.isArray(ping)) throw new Error('ГУ не отвечает');
    }
    this.connected = true;
    this.failures = 0;
    if (state) this.emitState(state);
    this.emitStatus('connected', this.base);
    this._startPoll();
    return this;
  }

  _startPoll() {
    this._stopPoll();
    this.pollTimer = setInterval(async () => {
      if (!this.connected) return;
      try {
        const st = await this._try(['/v4/state'], { timeout: 5000 });
        const s = st?.state || st;
        if (s && typeof s === 'object') { this.failures = 0; this.emitState(s); }
      } catch (e) {
        this.failures++;
        if (this.failures >= 3) {
          this.connected = false;
          this.emitStatus('lost', e.message);
          this._stopPoll();
        }
      }
    }, 5000);
  }

  _stopPoll() { if (this.pollTimer) clearInterval(this.pollTimer); this.pollTimer = null; }

  async disconnect() {
    this._stopPoll();
    this.connected = false;
    this.emitStatus('closed', 'by user');
  }

  async ping() {
    const j = await this._try(['/v4/ping'], { timeout: 4500 });
    if (Number(j?.v) !== 4) throw new Error('ГУ не поддерживает протокол v4');
    return { ok: true, message: j?.service || 'ГУ отвечает (v4)' };
  }

  async getState() {
    const st = await this._try(['/v4/state'], { timeout: 5000 });
    const s = st?.state || st;
    if (s && typeof s === 'object') this.emitState(s);
    return this.state;
  }

  async command(action, params = {}, reqId = uid()) {
    // 5.39/5.40: license gate (defense-in-depth; doSend/TransportManager block earlier).
    if (!licenseAllows(action)) {
      return { ok: false, confirmed: false, pending: false, code: 'license_required', error: 'license_required', message: 'Требуется активация лицензии' };
    }
    params = __ccMergeBatteryCtx(action, params);
    // The HU authenticates the body timestamp: X-TS and the signed body must
    // carry the same value, in unix SECONDS (Crypto.java parses X-TS as
    // seconds and requires body ts == X-TS with |now-ts| <= 30). Keep
    // params.ts (rolling) overridden by this ts.
    const ts = Math.floor(Date.now() / 1000);
    if (!this.ks) {
      return { ok: false, confirmed: false, pending: false, code: 'v4_not_paired', message: 'Канал v4 не готов: привяжите телефон заново' };
    }
    const payload = {
      v: 4,
      cid: this.ks.cid,
      e: this.ks.epoch,
      req_id: reqId,
      cmd: cmdName(action),
      action,
      params,
      ...params,
      ts,
    };
    const body = JSON.stringify(payload);
    // v4: command authentication = GCM tag + HMAC signature inside the
    // encrypted X-Chan-Env envelope (see httpEnvelopeHeaders). No v3 headers.
    let j = await this._try(['/v4/cmd'], {
      method: 'POST',
      body,
      timeout: Math.max(CAM_TIMEOUT_MS, ackTimeoutMsFor(action, params)),
    });
    const s = j?.state || j?.car_state;
    if (s && typeof s === 'object') this.emitState(s);
    // PH6-01: HTTP/Wi-Fi camera ACKs may arrive as one response with all
    // chunks in `chunk_data: [{idx, data}]` (or a partial set for recovery).
    const chunkList = Array.isArray(j?.chunk_data) ? j.chunk_data
      : (Array.isArray(j?.raw?.chunk_data) ? j.raw.chunk_data : []);
    if (chunkList.length) {
      const totalRaw = Number(j?.chunks ?? j?.chunk_total ?? j?.raw?.chunks ?? j?.raw?.chunk_total);
      const total = Number.isFinite(totalRaw) && totalRaw > 0 ? Math.floor(totalRaw) : chunkList.length;
      const parts = new Array(total);
      for (const it of chunkList) {
        if (!it || typeof it !== 'object') continue;
        const idx = Number(it.idx ?? it.index ?? it.chunk_idx);
        const data = typeof it.data === 'string' ? it.data
          : (typeof it.chunk_data === 'string' ? it.chunk_data : (typeof it.data_b64 === 'string' ? it.data_b64 : ''));
        if (Number.isInteger(idx) && idx >= 0 && idx < total && data) parts[idx] = data;
      }
      const got = parts.filter(p => typeof p === 'string');
      if (got.length && got.length === total) {
        const okValue = j.ok !== false;
        j = {
          ...j, image_b64: parts.join(''), mime: j.mime || j.raw?.mime || 'image/jpeg',
          pending: false, ok: okValue, confirmed: okValue ? true : j.confirmed, chunks: total,
        };
      }
      const result = ackResult(j, s, 'Команда отправлена, ГУ не подтвердил выполнение');
      if (got.length < total) {
        result.chunkTotal = total;
        result.chunkParts = parts.map((p, i) => [i, p]).filter(([, p]) => typeof p === 'string');
        result.chunkMime = String(j?.mime || j?.raw?.mime || 'image/jpeg');
        result.chunks = total;
      }
      return result;
    }
    return ackResult(j, s, 'Команда отправлена, ГУ не подтвердил выполнение');
  }
}

/* ================= Parallel broker scan pool =================
   While the HU is unreachable, keep one light WSS client per unblocked broker.
   Listeners only subscribe to this channel's state/status (QoS 0/1, keepalive
   60) and NEVER publish: no commands, no broker_sync, no rolling. The first
   live (retain=false) HU message on any listener wins; retained snapshots are
   stored on every broker the HU ever used and never trigger a switch. The main
   connection then moves there and the pool closes. */
class BrokerScanPool {
  constructor(host) {
    this.host = host;
    this.entries = new Map();
    this.startedAt = 0;
    this.stopped = true;
  }

  get size() { return this.entries.size; }
  /** Listeners that are really connected & subscribed (not entries in backoff). */
  get openCount() {
    let n = 0;
    for (const entry of this.entries.values()) {
      if (entry && entry.open && !entry.closed && entry.client && entry.client.connected) n++;
    }
    return n;
  }

  start(brokers) {
    this.stopped = false;
    this.startedAt = Date.now();
    this.refresh(brokers);
  }

  refresh(brokers) {
    if (this.stopped) return;
    const list = (Array.isArray(brokers) ? brokers : []).filter(b => b && b.id && !isBrokerBlocked(b));
    const wanted = new Set(list.map(b => String(b.id)));
    for (const entry of Array.from(this.entries.values())) {
      if (!wanted.has(String(entry.broker.id))) this._drop(entry);
    }
    for (const broker of list) {
      const existing = this.entries.get(String(broker.id));
      if (existing && (String(existing.broker.host) !== String(broker.host)
          || Number(existing.broker.ws_port) !== Number(broker.ws_port)
          || String(existing.broker.ws_path) !== String(broker.ws_path))) {
        this._drop(existing);
      }
      if (!this.entries.has(String(broker.id))) this._open(broker);
    }
  }

  stop() {
    this.stopped = true;
    for (const entry of Array.from(this.entries.values())) this._drop(entry);
    this.entries.clear();
  }

  _drop(entry) {
    if (!entry) return;
    if (entry.retryTimer) { clearTimeout(entry.retryTimer); entry.retryTimer = null; }
    const client = entry.client;
    entry.client = null;
    entry.closed = true;
    entry.open = false;
    entry.status = 'disconnected';
    if (client) { try { client.close(); } catch {} }
    this.entries.delete(String(entry.broker.id));
  }

  _open(broker) {
    if (this.stopped) return;
    const host = this.host;
    if (host._userClosed || host._emergencyPaused) return;
    const entry = {
      broker, client: null, closed: false, open: false,
      backoffMs: 0, retryTimer: null, subscribedAt: 0,
      rx: Promise.resolve(), attempts: 0,
      status: 'connecting', lastError: '', lastAttemptAt: Date.now(),
    };
    this.entries.set(String(broker.id), entry);
    try { host._onScanPoolChanged?.(); } catch {}
    this._connect(entry);
  }

  /** 5.75: per-broker listener connection status for UI (activator-like). */
  statusList() {
    const out = [];
    for (const entry of this.entries.values()) {
      if (!entry) continue;
      const connected = !!(entry.open && !entry.closed && entry.client && entry.client.connected);
      let st = connected ? 'connected'
        : entry.closed ? 'disconnected'
        : entry.retryTimer ? 'error'
        : (entry.status || 'connecting');
      if (entry.open && !connected) st = 'error';
      out.push({
        id: entry.broker.id, name: entry.broker.name || entry.broker.id, host: entry.broker.host || '',
        status: st, connected: st === 'connected', primary: false, detail: entry.lastError || '',
      });
    }
    return out;
  }

  _connect(entry) {
    if (this.stopped || entry.closed) return;
    const host = this.host;
    // The transport was closed/paused: drop the entry instead of leaving a
    // dead record in the pool (it would inflate size and hold no timer).
    if (host._userClosed || host._emergencyPaused) { this._drop(entry); return; }
    entry.retryTimer = null;
    entry.open = false;
    entry.status = 'connecting';
    entry.lastError = '';
    entry.lastAttemptAt = Date.now();
    try { host._onScanPoolChanged?.(); } catch {}
    let client = null;
    try {
      client = new MqttWsClient({
        url: brokerWsUrl(entry.broker),
        clientId: 'cc-scan-' + String(entry.broker.id || 'b').slice(0, 7) + '-' + uid().slice(0, 8),
        username: host.username,
        password: host.password,
        keepalive: SCAN_POOL_KEEPALIVE_S,
        wsOpenTimeoutMs: brokerWsTimeoutMs(entry.broker, 'open'),
        connackTimeoutMs: brokerWsTimeoutMs(entry.broker, 'connack'),
        // The pool owns reconnects (5..30 s backoff): the MQTT client must not
        // run its own faster reconnect loop behind our back.
        autoReconnect: false,
        onStatus: (s, d) => this._onStatus(entry, client, s, d),
        onMessage: (topic, payload, meta) => this._onMessage(entry, topic, payload, meta, client),
        onError: () => {},
      });
    } catch {
      this._scheduleRetry(entry);
      return;
    }
    entry.client = client;
    entry.attempts += 1;
    Promise.resolve()
      .then(() => client.connect())
      .then(() => {
        if (this.stopped || entry.closed || entry.client !== client) return;
        entry.open = true;
        entry.status = 'connected';
        entry.lastError = '';
        entry.backoffMs = 0;
        entry.subscribedAt = Date.now();
        try { host._onScanPoolChanged?.(); } catch {}
        // 5.01: real listening on every other broker: state/status (presence)
        // plus ACK topics so HU state/ACK arriving on any broker is received.
        // QoS 1 for state/ack/cmd-res, QoS 0 for status. Never publish here.
        try { client.subscribe(host.topic('state'), 1); } catch {}
        try { client.subscribe(host.topic('ack'), 1); } catch {}
        try { client.subscribe(host.topic('cmd/res'), 1); } catch {}
        try { client.subscribe(host.topic('status'), 0); } catch {}
        try { host._onScanPoolChanged?.(); } catch {}
      })
      .catch(e => {
        if (this.stopped || entry.closed || entry.client !== client) return;
        entry.status = 'error';
        entry.lastError = String((e && e.message) || e || '');
        try { host._onScanPoolChanged?.(); } catch {}
        this._scheduleRetry(entry);
      });
  }

  _onStatus(entry, client, s, d) {
    if (this.stopped || entry.closed || entry.client !== client) return;
    if (s === 'closed' || s === 'error') {
      entry.open = false;
      entry.status = 'error';
      entry.lastError = String(d || s || '');
      try { this.host._onScanPoolChanged?.(); } catch {}
      this._scheduleRetry(entry);
    }
  }

  /** 5.01: watchdog for listener sockets (called while foreground/auto). */
  ensureHealthy() {
    if (this.stopped) return 0;
    let repaired = 0;
    for (const entry of this.entries.values()) {
      if (!entry || entry.closed || entry.retryTimer) continue;
      if (entry.open && (!entry.client || entry.client.connected === false)) {
        this._scheduleRetry(entry);
        repaired++;
      }
    }
    return repaired;
  }

  _scheduleRetry(entry) {
    if (this.stopped || entry.closed || entry.retryTimer) return;
    const host = this.host;
    if (host._userClosed || host._emergencyPaused) return;
    const prev = Number(entry.backoffMs) || 0;
    const next = prev ? Math.min(SCAN_POOL_RETRY_MAX_MS, prev * 2) : SCAN_POOL_RETRY_MIN_MS;
    entry.backoffMs = next;
    const delay = Math.max(SCAN_POOL_RETRY_MIN_MS,
      Math.min(SCAN_POOL_RETRY_MAX_MS, Math.round(next * (0.8 + Math.random() * 0.4))));
    const client = entry.client;
    entry.client = null;
    entry.open = false;
    if (client) { try { client.close(); } catch {} }
    try { host._onScanPoolChanged?.(); } catch {}
    entry.retryTimer = setTimeout(() => {
      entry.retryTimer = null;
      this._connect(entry);
    }, delay);
  }

  _onMessage(entry, topic, payload, meta = {}, client = null) {
    if (this.stopped || entry.closed) return;
    const source = client || entry.client;
    entry.rx = entry.rx
      .then(() => this._handle(entry, topic, payload, meta, source))
      .catch(() => {});
    return entry.rx;
  }

  async _handle(entry, topic, payload, meta = {}, client = null) {
    const valid = () => !this.stopped && !entry.closed
      && this.host._scanPool === this && !this.host._userClosed && !this.host._emergencyPaused
      && (!client || entry.client === client);
    if (!valid()) return;
    const suffix = v4TopicSuffix(topic);
    const isAck = suffix === 'ack' || suffix === 'cmd/res';
    if (suffix !== 'state' && suffix !== 'status' && !isAck) return;
    // 4.97: retained state/status is stored on every broker the HU ever used
    // (including sleeping check-ins) and can look fresh; it is not proof that
    // the HU is live on this broker. Never switch the main link/broker_sync on
    // a retained snapshot: only a live non-retained publication counts.
    if (meta.retain === true) return;
    const text = typeof payload === 'string' ? payload : String(payload ?? '');
    const cls = classifyPayload(text);
    let j = null;
    if (cls.kind === 'envelope') {
      // Same E2E key as the main connection: a listener is not a bypass.
      // Plaintext / invalid envelopes are rejected exactly like the main link.
      try { j = JSON.parse(await this.host.decryptPayload(text, suffix, 'h2p')); } catch { return; }
    } else {
      return;
    }
    // 5.01 audit: decryption is async — the pool/session/entry/client could
    // have been stopped, replaced or reconnected while we were awaiting.
    if (!valid()) return;
    if (!j || typeof j !== 'object' || Array.isArray(j)) return;
    const shape = this.host._validateTopicPayload(topic, suffix, j);
    if (!shape.ok) return;
    const s = j.state && typeof j.state === 'object' && !Array.isArray(j.state) ? j.state : null;
    const ts = payloadTs(j, s);
    const live = meta.retain === false
      || (meta.retain === undefined && Number(entry.subscribedAt) > 0
          && Date.now() - entry.subscribedAt > RETAINED_BURST_MS);
    const fresh = !!ts && Date.now() - ts <= SCAN_POOL_FRESH_MS;
    if (!live) return;
    // A broker-side LWT (online:false, no ts) is not proof that the HU sits
    // on this broker: only a fresh sleeping marker counts.
    if (suffix === 'status' && j.online === false) {
      const reason = String(j.reason || '').toLowerCase();
      const sleeping = j.sleeping === true || j.ipo === true
        || reason === 'ipo' || reason === 'sleep' || reason === 'will_sleep'
        || reason === 'hold_pause' || reason === 'ign_off';
      if (!fresh || !sleeping) return;
    }
    if (!valid()) return;
    await this.host._onScanPoolFound(entry.broker, topic, text, meta, j, { pool: this, entry, client: client || entry.client });
  }
}

export class MqttTransport extends BaseTransport {
  constructor(cfg, h) {
    super(cfg, h);
    this.vehicleId = cfg.car?.id || '';
    // v4 (5.72): cid = stable random routing id (MQTT username + topic segment);
    // keys come only from HKDF(ck, cid, epoch). No VIN/password/raw key.
    this.ks = keysetOfCar(cfg.car);
    this.cid = this.ks?.cid || '';
    this.id = this.cid;
    this.epoch = this.ks?.epoch || 0;
    this.channelKey = cfg.car?.channelKey || '';
    this.prefix = (cfg.mqtt?.prefix || 'changan').replace(/\/+$/, '');
    this.username = this.ks ? this.ks.cid : '';
    // MQTT password = lower_hex(k_mqtt), derived by HKDF-SHA256 from ck.
    // cfg.mqtt.password / cfg.mqtt.signKey overrides are deliberately ignored:
    // no fallback to a raw secret or the old HMAC(channelKey) scheme.
    this.password = this.ks ? this.ks.k_mqtt : '';
    this.client = null;
    this.pending = new Map();
    this.online = false;
    this._lost = false;
    this.carAsleep = false;
    this.lastKnownSleeping = false;
    this.vehicleSeen = false;
    this.vehicleWaiters = [];
    this.stateMaxAgeMs = Math.max(1000, Number(cfg?.stateMaxAgeMs ?? cfg?.mqtt?.stateMaxAgeMs ?? cfg?.car?.stateMaxAgeMs ?? STATE_STALE_MS) || STATE_STALE_MS);
    this.lastVehicleTs = 0;
    this.lastSeenAt = 0;
    this.freshTimer = null;
    this._staleEmitted = false;
    this._lwtTimer = null;
    this._subscribedAt = 0;
    this._lastStatusKey = '';
    this.huBroker = null;
    /* E2E-статус из retained status ГУ (объект {active,algo,session_ts}). */
    this.lastStatusE2e = null;
    this.lastStatusAt = 0;
    /* Монотонный seq/boot_id от ГУ: устаревшие retained не перетирают свежие данные.
       Трекер НЕ сбрасывается при реконнекте (conn_always/agent_14). */
    this._lastSeqByBoot = {};
    /* Последнее зажигание из state: вывод «спит» по таймауту и защита от ложного wake. */
    this.lastStateIgnition = null;
    try {
      const saved = JSON.parse(localStorage.getItem('changan.vehicle.sleepctx') || 'null');
      if (saved && typeof saved === 'object') {
        const savedTs = Number(saved.ts) || 0;
        const age = savedTs > 0 ? Date.now() - savedTs : Infinity;
        // Валидируем возраст: вчерашний контекст сна не должен показываться
        // как текущий сон до первого реального ответа ГУ (R4 P2-2).
        if (savedTs > 0 && age >= -60000 && age <= SLEEPCTX_MAX_AGE_MS) {
          if (typeof saved.ign === 'boolean') this.lastStateIgnition = saved.ign;
          this.lastVehicleTs = savedTs;
          if (saved.asleep === true) this.carAsleep = true;
        }
      }
    } catch {}
    this.lastKnownSleeping = !!this.carAsleep;
    // A wake-only transport publishes one wake_hu and disconnects: no sync,
    // subscriptions, presence or timers on a temporary TLS session.
    this._wakeOnly = cfg?.wakeOnly === true || cfg?.mqtt?.wakeOnly === true || cfg?.car?.wakeOnly === true;
    this._wakePresenceSuppressUntil = 0;
    this._lastWakeHuAt = 0;
    try {
      const hb = JSON.parse(localStorage.getItem('changan.huBroker.v1') || 'null');
      if (hb && hb.host && Number(hb.at) > 0 && Date.now() - Number(hb.at) < HU_BROKER_MAX_AGE_MS) {
        this.huBroker = hb;
      }
    } catch {}
    /* App foreground/background + fixed 15 s presence timer while foreground. */
    this._foreground = true;
    this._lastPresenceAt = 0;
    this._lastWakePresenceAt = 0;
    this._fastWakeTimer = null;
    this._fastWakeTries = 0;
    this._presenceTimer = null;
    /* Serializes the HU-broker hop from parallel _publish calls (R4 P2-4). */
    this._huBrokerSwitching = false;
    this._huBrokerFailedAt = 0;
    /* Automatic get_state poll while the broker is connected but the car is
       silent (stale tolerance). Throttled; never opens a reconnect. */
    this._lastStatePollAt = 0;
    /* rolling_renew storm control: cooldown + exponential retry backoff. */
    this._lastRollingProvisionAt = 0;
    this._rollingProvisionBackoffMs = ROLLING_PROVISION_MIN_MS;
    this._rollingRetryAfterAt = 0;
    this._rollingProvisionAt = 0;
    /* Explicit rotation requested from the UI: one in-flight ACK promise. */
    this._rotateRollingReqId = '';
    this._rotateRollingPending = null;
    this._rotateRollingResolve = null;
    this._rotateRollingTimer = null;
    this._rollingProvisionNoRotate = false;
    this._openingBroker = 0;
    this._huBrokerFailCount = 0;
    this._lastHuBrokerPersistAt = 0;

    /* Broker failover: list order comes from BrokerManager (phone owns it). */
    this.explicitBrokers = Array.isArray(cfg.brokers) ? cfg.brokers : (Array.isArray(cfg.mqtt?.brokers) ? cfg.mqtt.brokers : null);
    const initial = this.explicitBrokers ? normalizeBrokers(this.explicitBrokers) : getBrokers();
    this.brokers = initial.length ? initial : normalizeBrokers(DEFAULT_BROKERS);
    this.brokerIndex = 0;
    this.brokerFailures = new Map();
    this.activeBroker = null;
    this._userClosed = false;
    this._attemptSeq = 0;
    this._brokerReady = false;
    this._failoverTimer = null;
    this._failoverTries = 0;
    this._failoverSince = 0;
    this._failoverBrokerId = '';
    this._scanHint = null;
    this._lastEmittedStateTs = 0; // 5.01: dedupe state from main link
    this._emittedStateKeys = new Set(); // main link boot/seq dedupe (main+ACK)
    // 5.75: secondary listener seq/dedupe trackers are completely separate from main:
    // a pool snapshot must never make the main link drop a live state (seq_stale/duplicate).
    this._secondaryEmittedKeys = new Set();
    this._secondarySeqByBoot = new Map();
    this._secondaryFpBroker = new Map(); // 5.76: fingerprint -> secondary broker (replay guard)
    this._switchedStateKeys = new Set(); // 5.76: snapshots already used to move primary
    this._openingBrokerId = '';
    this._lastBrokerFailure = null;
    this._silentProbeTimer = null;
    this._silentProbeActive = false;
    this._silentProbeTries = 0;
    this._manualBrokerAt = 0;
    /* Parallel scan pool: listen on every unblocked broker while the HU is away. */
    this._scanPool = null;
    this._scanFound = null;
    this._scanHoldUntil = 0;
    this._scanPoolHandling = false;
    this._scanSwitchTimer = null;
    this._pendingScanFound = null;
    this._lastBrokerSwitchAt = 0;
    this._scanPinAttempt = false;
    /* When the current broker socket was opened: the silent probe must not
       start before a full stale window has passed on a fresh link. */
    this._linkStartedAt = 0;
    /* UI "Автовыбор брокера": when off, the automatic broker search is disabled. */
    this.autoBrokerSelect = cfg?.autoBrokerSelect !== false;
    this._brokersChangedBound = null;
    if (!this.explicitBrokers) {
      const custom = this._brokerFromConfiguredUrl(cfg.mqtt?.url);
      if (custom) {
        const match = this.brokers.findIndex(b => b.host === custom.host && Number(b.ws_port) === Number(custom.ws_port));
        if (match >= 0) this.brokerIndex = match;
        else this.brokers = [custom, ...this.brokers];
      }
    }
    // Prefer the last explicitly selected/confirmed broker over the legacy
    // configured URL: after a restart the phone must return to the broker the
    // car is actually using instead of silently landing on EMQX again.
    try {
      const saved = getPreferredBroker() || getActiveBroker();
      const ai = saved && saved.id ? this.brokers.findIndex(b => b.id === saved.id) : -1;
      if (ai >= 0 && !isBrokerBlocked(this.brokers[ai])) this.brokerIndex = ai;
    } catch {}
    this.url = brokerWsUrl(this.brokers[this.brokerIndex]);

    /* Strict E2E: every MQTT payload is encrypted (no plaintext fallback). */
    this._rxQueue = Promise.resolve();
    this._e2eWarned = '';
    this._sync = new BrokerSyncState();
    this._syncTimer = null;
    /* A trimmed QR pauses broker_sync until the user changes the list: the
       phone must never overwrite the HU's full list with its prefix/defaults. */
    this.noBrokerSync = cfg?.car?.noBrokerSync === true || cfg?.noBrokerSync === true;
    /* Rolling code is attached by app wiring later; hooks are optional. */
    this.rollingCode = { code: null, attach: null, check: null };
    this.appHooks = { rollingGate: null, confirmGate: null, onSecurityAlert: null };
    this._rollingProvisionReqId = '';
    this._rollingProvisionTimer = null;
    /* HU-generated provision unsupported (ACK unknown cmd): legacy renew. */
    this._rollingHuNoProvision = false;
    /* Reliable set_security toggle intent (persisted until a matching ACK). */
    this._securityIntent = null;
    this._securityIntentTimer = null;
    this._securityIntentTimerAt = 0;
    this._securityIntentAt = 0;
    this._securityIntentBackoffMs = SECURITY_INTENT_MIN_MS;
    this._securityIntentReqId = '';
    this._securityIntentSending = false;
    this._securityIntentWaiters = [];
    this._securityModeKnown = 0;
    this._securityModeConfirmedAt = 0;
    try {
      const saved = JSON.parse(localStorage.getItem(SECURITY_INTENT_KEY) || 'null');
      if (saved && typeof saved === 'object'
        && (typeof saved.rolling_enabled === 'boolean' || typeof saved.confirm_mode_enabled === 'boolean')) {
        this._securityIntent = saved;
      }
    } catch {}
    if (!this._wakeOnly) _currentMqttTransport = this;
    try {
      if (typeof window !== 'undefined' && window.__changanRollingHooks) this.setRollingCodeHooks(window.__changanRollingHooks);
    } catch {}
    this.autoRetry = {
      attempts: Math.max(0, Math.min(3, Number(cfg.mqtt?.autoRetryAttempts ?? 1))),
      delayMs: Math.max(0, Math.min(10000, Number(cfg.mqtt?.autoRetryDelayMs ?? 1200))),
    };
    this._sentPayloads = new Map();
    this._ackCache = new Map(); // reqId -> {ack,state,at}: final ACK that arrived before _waitAck
    this._earlyAcks = new Map(); // reqId -> [{ack,state,at}]: chunk/summary ACKs that arrived before _waitAck
    this._maxCmdAgeMs = Math.max(5000, Number(cfg.mqtt?.maxCmdAgeMs) || MAX_CMD_AGE_MS);
    this._maxCmdWaitMs = Math.max(5000, Number(cfg.mqtt?.maxCmdWaitMs) || MAX_CMD_WAIT_MS);
    this._syncWaiters = []; // resolvers waiting for the next broker_sync ACK
    this._lastAutoResetAt = 0; // rolling-off reset_security throttle
    this._pendingResetSecurity = null; // persisted reset/unblock request (offline / awaiting ACK)
    this._resetRetryTimer = null;
    this._resetRetryAt = 0;
    this._resetRetryBackoffMs = RESET_RETRY_MIN_MS;
    this._resetSending = false;
    try {
      const savedReset = JSON.parse(localStorage.getItem(RESET_INTENT_KEY) || 'null');
      if (savedReset && typeof savedReset === 'object' && savedReset.at) {
        this._pendingResetSecurity = {
          at: Number(savedReset.at) || Date.now(),
          needUnblock: savedReset.needUnblock === true,
          device: savedReset.device != null ? String(savedReset.device).trim().toLowerCase() : '',
          attempts: Math.max(0, Number(savedReset.attempts) || 0),
        };
      }
    } catch {}
    this._brokerSyncAt = 0;
    this._lastSyncAckAt = 0;
    this._lastSyncAckBrokerKey = '';
    this._syncMisses = 0;
    this._appHooksSet = false;
    /* Quarantine of an untrusted broker + emergency pause state. */
    this._quarantine = { broker: null, reason: '', reqIds: new Set(), acked: true, lastSentAt: 0 };
    this._quarantineTimer = null;
    this._emergencyPaused = false;
    /* Signed broker-feed wiring: boot trigger runs once, retry timer is 60 s. */
    this._brokerFeedStarted = false;
    this._brokerFeedRetryTimer = null;
    // Foreground fixed-interval presence timer starts with the transport; it
    // stays silent until connected and stops on background/disconnect.
    if (!this._wakeOnly) {
      try { this._startPresenceTimer(); } catch { /* logging only */ }
    }
  }

  _brokerFromConfiguredUrl(raw) {
    if (!raw) return null;
    try {
      const u = new URL(normalizeWsUrl(raw));
      if (u.protocol !== 'wss:') return null;
      // Never keep a raw url override: host/port/path are validated fields.
      return {
        id: 'custom', name: u.hostname, host: u.hostname, tls_port: 8883,
        ws_port: Number(u.port) || 443, ws_path: u.pathname || '/mqtt',
      };
    } catch { return null; }
  }

  /** v4 topics: <prefix>/v4/<cid>/<suffix>. */
  topic(suffix) {
    return v4Topic(this.id || 'unpaired', suffix, this.prefix);
  }

  _isFresh(ts) { return !!ts && Date.now() - ts <= this.stateMaxAgeMs; }

  /** HU broker from state/status if not older than 24 h (R4 P2-4). */
  _freshHuBroker() {
    const hu = this.huBroker;
    if (!hu || !hu.host) return null;
    const at = Number(hu.at) || 0;
    if (!(at > 0) || Date.now() - at >= HU_BROKER_MAX_AGE_MS) return null;
    return hu;
  }

  _isForeground() {
    if (!this._foreground) return false;
    if (typeof document !== 'undefined' && document.hidden === true) return false;
    return true;
  }

  /** Foreground/background switch: fixed 15 s presence timer while foreground. */
  setAppForeground(on) {
    const __prev = this._foreground;
    this._foreground = on !== false;
    if (!this._foreground) {
      this._stopPresenceTimer();
      this._stopFreshCheck();
      this._stopBrokerScanPool();
      this._clearSilentProbe();
      this._clearFastWakeRetry();
      this._fastWakeTries = 0;
      // No hidden timers/retries in background.
      if (this._failoverTimer) { clearTimeout(this._failoverTimer); this._failoverTimer = null; }
      if (this._lwtTimer) { clearTimeout(this._lwtTimer); this._lwtTimer = null; }
      this._clearBrokerSyncTimer();
      this._clearQuarantineTimer();
      this._clearRollingProvisionTimer();
      this._clearSecurityIntentTimer();
      this._clearResetRetryTimer();
      this._clearBrokerFeedRetry();
      // Explicit leave starts the HU's 5-minute grace immediately (QoS0, light).
      if (__prev && this.connected && this.client?.connected) {
        try { this._publishPresence(false, 'leave', { qos: 0, wake: false }); } catch { /* logging only */ }
      }
    } else {
      this._startPresenceTimer();
      if (__prev === false && this.connected) this._startFreshCheck();
      // Entering foreground: one immediate presence (QoS0 when online, otherwise
      // a rate-limited QoS1 wake). The gap guards dedupe visibility/focus bursts.
      if (!__prev) { this._lastPresenceAt = 0; this._fastWakeTries = 0; }
      try { this._sendPresenceTick('foreground'); } catch { /* logging only */ }
      if (__prev === false && this.connected) {
        this._maybeBrokerSync();
        this._maybeSendQuarantine();
        this._maybeSendResetSecurity();
        this._maybeSendSecurityIntent();
        // Resume provisioning if an enable/toggle was confirmed while hidden
        // (background clears timers; the persisted seed/epoch/block must not stick).
        try { this._maybeProvisionRolling(); } catch {}
        // 4.99: auto mode always listens to the other brokers while foreground.
        this._maybeStartBrokerScanPool();
      }
    }
    try { if (__prev !== this._foreground) __ccLogTr('presence', 'foreground', { foreground: this._foreground, connected: !!this.connected, online: !!this.online, broker: __ccBrokerTr(this.activeBroker) }); } catch { /* logging only */ }
    return this._foreground;
  }

  /** A wake_hu (or app wake intent) owns the wake: suppress parallel wake
      presence packets and fast retries for a short bounded window. */
  suppressWakeBurst(ms = WAKE_HU_DEDUPE_MS) {
    const now = Date.now();
    const until = now + Math.max(0, Number(ms) || 0);
    if (until > (this._wakePresenceSuppressUntil || 0)) this._wakePresenceSuppressUntil = until;
    this._fastWakeTries = 0;
    this._clearFastWakeRetry();
    try { __ccLogTr('presence', 'wake_suppressed', { until_ms: Math.max(0, this._wakePresenceSuppressUntil - now), wake_only: !!this._wakeOnly }); } catch { /* logging only */ }
    return this._wakePresenceSuppressUntil;
  }

  _wakePresenceSuppressed(now = Date.now()) {
    if (now < (this._wakePresenceSuppressUntil || 0)) return true;
    return this._lastWakeHuAt > 0 && now - this._lastWakeHuAt < WAKE_HU_DEDUPE_MS;
  }

  _startPresenceTimer() {
    if (this._presenceTimer) return;
    if (typeof setInterval !== 'function') return;
    this._presenceTimer = setInterval(() => {
      try { this._sendPresenceTick('interval'); } catch { /* logging only */ }
    }, PRESENCE_INTERVAL_MS);
  }

  _stopPresenceTimer() {
    if (this._presenceTimer) {
      try { clearInterval(this._presenceTimer); } catch { /* ignore */ }
      this._presenceTimer = null;
    }
  }

  _clearFastWakeRetry() {
    if (this._fastWakeTimer) {
      try { clearTimeout(this._fastWakeTimer); } catch { /* ignore */ }
      this._fastWakeTimer = null;
    }
  }

  /** 4.87 fast wake-presence follow-ups. 4.97: disabled (FAST_WAKE_RETRY_MAX=0)
      to keep one QoS1 wake presence per event and avoid QoS1 bursts. */
  _scheduleFastWakeRetry() {
    if (FAST_WAKE_RETRY_MAX <= 0) return;
    if (this._fastWakeTimer || this._fastWakeTries >= FAST_WAKE_RETRY_MAX) return;
    if (typeof setTimeout !== 'function') return;
    this._fastWakeTimer = setTimeout(() => {
      this._fastWakeTimer = null;
      if (!this._isForeground() || this._userClosed) return;
      if (!this.connected || !this.client?.connected) return;
      if (this.onlineNow() || this._wakePresenceSuppressed()) { this._fastWakeTries = 0; return; }
      this._fastWakeTries++;
      if (this._sendPresenceTick('wake_retry') && this._fastWakeTries < FAST_WAKE_RETRY_MAX) {
        this._scheduleFastWakeRetry();
      }
    }, FAST_WAKE_RETRY_MS);
    if (this._fastWakeTimer && typeof this._fastWakeTimer.unref === 'function') this._fastWakeTimer.unref();
  }

  _sendPresenceTick(reason = 'interval') {
    if (!this._foreground || this._userClosed) return false;
    if (typeof document !== 'undefined' && document.hidden === true) return false;
    if (!this.connected || !this.client?.connected) return false;
    const now = Date.now();
    if (this.onlineNow()) {
      // HU is live: fixed 15 s QoS0 presence, no PUBACK wait, no queue entry.
      this._fastWakeTries = 0;
      this._clearFastWakeRetry();
      if (now - (this._lastPresenceAt || 0) < PRESENCE_MIN_GAP_MS) return false;
      this._lastPresenceAt = now;
      this._publishPresence(true, reason, { qos: 0, wake: false });
      return true;
    }
    // Do not send a parallel wake presence when wake_hu/wake intent already
    // owns the wake (single wake mechanism, no 3-packet duplicate burst).
    if (this._wakePresenceSuppressed(now)) {
      this._clearFastWakeRetry();
      return false;
    }
    // Offline/asleep/silent: one QoS1 wake presence with a 90 s expiry. The
    // periodic timer retries no more often than ~45 s; event wakes (app_open /
    // foreground) go out after a 5 s anti-duplicate gap, without fast retries
    // (4.82 behavior restored in 4.97).
    const gap = reason === 'interval' ? PRESENCE_WAKE_RETRY_MS : PRESENCE_WAKE_EVENT_GAP_MS;
    if (now - (this._lastWakePresenceAt || 0) < gap) return false;
    this._lastWakePresenceAt = now;
    this._lastPresenceAt = now;
    this._publishPresence(true, reason, { qos: 1, wake: true });
    if (reason !== 'interval') {
      if (reason !== 'wake_retry') this._fastWakeTries = 0;
      this._scheduleFastWakeRetry();
    }
    return true;
  }

  _publishPresence(fg, reason = 'foreground', opts = {}) {
    if (!this.client?.connected) return Promise.resolve(false);
    const now = Date.now();
    const wake = fg === true && opts.wake === true;
    const qos = opts.qos === 1 ? 1 : 0;
    if (fg) this._lastPresenceAt = now;
    const lease = wake ? PRESENCE_WAKE_LEASE_MS : PRESENCE_LEASE_MS;
    const expiry = wake ? PRESENCE_WAKE_LEASE_MS : 30000;
    try {
      __ccLogTr('presence', 'send', {
        reason, fg: !!fg, wake, qos, broker: __ccBrokerTr(this.activeBroker),
        last_seen_age_ms: this.lastSeenAt ? now - this.lastSeenAt : null,
      });
    } catch { /* logging only */ }
    try {
      if (typeof this._publishObject !== 'function') return Promise.resolve(false);
      return this._publishObject({
        req_id: uid(), cmd: 'presence', action: 'presence', ts: now,
        expires_at: now + expiry,
        params: { presence: fg ? 'fg' : 'leave', fg: !!fg, lease_ms: lease },
      }, { qos, once: wake, noRemember: true }).then(() => true).catch(() => false);
    } catch { return Promise.resolve(false); }
  }

  presencePing(reason = 'foreground') {
    // Never from background: hidden app sends a single leave presence and stops.
    if (!this._foreground) return false;
    if (typeof document !== 'undefined' && document.hidden === true) return false;
    if (this._userClosed) return false;
    if (!this.connected || !this.client?.connected) return false;
    this._startPresenceTimer();
    return this._sendPresenceTick(reason || 'foreground');
  }

  /** Online truth: the car itself answered within the stale window. The
      cached `online` flag alone can be stale after app/WebView resume. */
  onlineNow() {
    if (!this.online || !this.lastSeenAt) return false;
    const now = Date.now();
    if (now - this.lastSeenAt > this.stateMaxAgeMs) return false;
    if (this.lastVehicleTs > 0 && now - this.lastVehicleTs > this.stateMaxAgeMs) return false;
    return true;
  }

  /** Ask the HU for state over the live broker connection (E2E, tokenless).
      Throttled QoS0: ordinary polls only while the car is really online, while
      a forced poll (ping/command/resume) may ask a silent HU over the live
      socket. The periodic stale check passes a longer gap (STALE_POLL_GAP_MS)
      so the 5 s freshness timer cannot spam/wake a silent HU. Never a
      persistent-queue get_state storm (noRemember + min gap). */
  _autoPollState(force = false, gapMs = 0) {
    // Background: no polling/presence at all; the HU goes to sleep by activity.
    if (!this._foreground) return false;
    // Never auto-poll an HU known to be sleeping/IPO: a get_state command would
    // wake it and start a fresh 5-minute hold.
    if (this.carAsleep || this.lastKnownSleeping === true) return false;
    if (!this.connected || this._userClosed) return false;
    if (!this.client?.connected) return false;
    if (!force && !this.onlineNow()) return false;
    const now = Date.now();
    const minGap = STATE_POLL_MIN_GAP_MS;
    const forceGap = gapMs > 0 ? gapMs : 3000;
    if (!force && now - (this._lastStatePollAt || 0) < minGap) return false;
    if (force && now - (this._lastStatePollAt || 0) < forceGap) return false;
    this._lastStatePollAt = now;
    this._publish('get_state', {}, uid(), { qos: 0, noRemember: true }).catch(() => {});
    return true;
  }

  _touchVehicle(ts, opts = {}) {
    this.lastVehicleTs = ts || 0;
    this.lastSeenAt = Date.now();
    // keepAsleep: check-in state спящей машины обновляет данные, но не рисует «на связи»
    // (sleep_solve/agent_12 PH-2). Сон снимают только online:true / ignition ON / ACK команды.
    if (opts.keepAsleep) {
      this.online = false;
      this._lost = true;
    } else {
      this.online = true;
      this.lastKnownSleeping = false;
      if (this.carAsleep) {
        this.carAsleep = false;
        try { this._rollingGate()?.setCarAsleep?.(false); } catch {}
      }
      this._staleEmitted = false;
      if (this._lwtTimer) { clearTimeout(this._lwtTimer); this._lwtTimer = null; }
    }
    this._markVehicle();
    this._maybeBrokerSync();
    this._maybeSendQuarantine();
    this._maybeSendSecurityIntent();
  }

  /** Сохранить контекст сна для вывода после перезапуска WebView (PH-3). */
  _persistSleepCtx() {
    try {
      localStorage.setItem('changan.vehicle.sleepctx', JSON.stringify({
        ign: this.lastStateIgnition, ts: this.lastVehicleTs || 0, asleep: !!this.carAsleep,
      }));
    } catch {}
  }

  /** Freshness/bookkeeping reset when a new broker connection is opened. */
  _resetVehicleTracking() {
    this.online = false;
    this._lost = true;
    this.vehicleSeen = false;
    this.lastSeenAt = 0;
    this._staleEmitted = false;
    // PH9-4: keep the last known vehicle timestamp (and restore a valid sleep
    // context when RAM was cleared) so an old retained sleeping marker cannot
    // override fresher known state after a reconnect/broker hop.
    if (!(Number(this.lastVehicleTs) > 0)) {
      try {
        const saved = JSON.parse(localStorage.getItem('changan.vehicle.sleepctx') || 'null');
        if (saved && typeof saved === 'object') {
          const savedTs = Number(saved.ts) || 0;
          const age = savedTs > 0 ? Date.now() - savedTs : Infinity;
          if (savedTs > 0 && age >= -60000 && age <= SLEEPCTX_MAX_AGE_MS) {
            this.lastVehicleTs = savedTs;
            if (typeof saved.ign === 'boolean' && this.lastStateIgnition == null) this.lastStateIgnition = saved.ign;
            if (saved.asleep === true) { this.carAsleep = true; this.lastKnownSleeping = true; }
          }
        }
      } catch {}
    }
    // carAsleep НЕ сбрасываем: спящая машина не «просыпается» от смены брокера.
    // Сон снимет свежий online:true / ignition ON. seq-трекер тоже переживает реконнект.
    if (this._lwtTimer) { clearTimeout(this._lwtTimer); this._lwtTimer = null; }
  }

  /** Monotonic seq/boot_id tracker shared by state+status, bounded by age. */
  _noteSeq(bootId, seq) {
    if (!bootId || seq == null) return true;
    const n = Number(seq);
    if (!Number.isFinite(n)) return true; // malformed seq never poisons the guard
    const key = String(bootId);
    const prev = this._lastSeqByBoot[key];
    const lastNum = prev && typeof prev === 'object' ? Number(prev.seq) : (prev != null ? Number(prev) : null);
    if (lastNum != null && Number.isFinite(lastNum) && n <= lastNum) return false;
    // Re-insert at the end so eviction removes the least recently used boot.
    if (Object.prototype.hasOwnProperty.call(this._lastSeqByBoot, key)) delete this._lastSeqByBoot[key];
    this._lastSeqByBoot[key] = { seq: n, at: Date.now() };
    const keys = Object.keys(this._lastSeqByBoot);
    if (keys.length > 8) {
      const oldest = keys.sort((a, b) => {
        const av = this._lastSeqByBoot[a], bv = this._lastSeqByBoot[b];
        return ((av && av.at) || 0) - ((bv && bv.at) || 0);
      })[0];
      delete this._lastSeqByBoot[oldest];
    }
    return true;
  }

  /**
   * 5.01 audit: symmetric emitted-state dedupe for main link, secondary
   * listeners and ACK snapshots. States with boot_id+seq are keyed by that
   * (distinct seq in the same second stays valid); states without seq are
   * deduped by payload ts (<= last emitted is the same/older snapshot).
   */
  _acceptStateEmission(j, ts) {
    const ntsRaw = Number(ts);
    const nts = Number.isFinite(ntsRaw) && ntsRaw > 0 ? ntsRaw : 0;
    const boot = j && j.boot_id ? String(j.boot_id) : '';
    const seq = j && j.seq != null ? String(j.seq) : '';
    const lastTs = Number(this._lastEmittedStateTs) || 0;
    let key = '';
    if (boot && seq) key = 's|' + boot + '|' + seq;
    else if (nts > 0) {
      if (lastTs > 0 && nts <= lastTs) return false;
      key = 't|' + nts;
    }
    if (key) {
      if (!this._emittedStateKeys) this._emittedStateKeys = new Set();
      if (this._emittedStateKeys.has(key)) return false;
      this._emittedStateKeys.add(key);
      while (this._emittedStateKeys.size > 128) {
        const oldest = this._emittedStateKeys.values().next().value;
        this._emittedStateKeys.delete(oldest);
      }
    }
    if (nts > lastTs) this._lastEmittedStateTs = nts;
    return true;
  }

  /** 5.75: secondary listener dedupe (separate from main trackers). */
  _acceptSecondaryState(j, ts) {
    const ntsRaw = Number(ts);
    const nts = Number.isFinite(ntsRaw) && ntsRaw > 0 ? ntsRaw : 0;
    const boot = j && j.boot_id ? String(j.boot_id) : '';
    const seq = j && j.seq != null ? String(j.seq) : '';
    const key = 'sec|' + (boot && seq ? 's|' + boot + '|' + seq : 't|' + nts);
    if (!this._secondaryEmittedKeys) this._secondaryEmittedKeys = new Set();
    if (this._secondaryEmittedKeys.has(key)) return false;
    this._secondaryEmittedKeys.add(key);
    while (this._secondaryEmittedKeys.size > 128) {
      this._secondaryEmittedKeys.delete(this._secondaryEmittedKeys.values().next().value);
    }
    return true;
  }

  /** 5.75: per-broker secondary seq tracker (never touches main _lastSeqByBoot). */
  _noteSecondarySeq(brokerKey, bootId, seq) {
    if (!bootId || seq == null) return true;
    const n = Number(seq);
    if (!Number.isFinite(n)) return true;
    if (!this._secondarySeqByBoot) this._secondarySeqByBoot = new Map();
    const key = String(brokerKey || 'secondary') + '|' + String(bootId);
    const prev = this._secondarySeqByBoot.get(key);
    if (prev != null && n <= prev) return false;
    this._secondarySeqByBoot.set(key, n);
    while (this._secondarySeqByBoot.size > 24) {
      this._secondarySeqByBoot.delete(this._secondarySeqByBoot.keys().next().value);
    }
    return true;
  }

  /** Дедупликация одинаковых подряд статусов (connected/stale и т.п.). */
  _emitStatus(status, detail = '') {
    const key = status + '|' + detail;
    if (key === this._lastStatusKey) return;
    this._lastStatusKey = key;
    this.emitStatus(status, detail);
  }

  _emitStale(ts) {
    this._staleEmitted = true;
    const age = ts ? Math.max(0, Math.round((Date.now() - ts) / 1000)) : null;
    this._emitStatus('stale', age != null
      ? `Данные автомобиля устарели (${age} с назад)`
      : 'Данные автомобиля устарели (нет метки времени)');
  }

  /** Старый retained-снимок не должен помечать машину «на связи» (E6). */
  _markStale(ts) {
    if (this.online) return; // более свежие данные уже приняты
    this.online = false;
    this._lost = true;
    if (this._staleEmitted) return;
    this._emitStale(ts);
  }

  _wakePresenceOnLoss() {
    try {
      if (!this._foreground || !this.connected || !this.client?.connected || this._userClosed) return;
      this._sendPresenceTick('online_lost');
    } catch { /* logging only */ }
  }

  /** LWT/offline: не дублируем stale, если уже показали его без возврата online. */
  _applyOffline(reason = 'Автомобиль недоступен (возможно, спит)') {
    if (this._lwtTimer) { clearTimeout(this._lwtTimer); this._lwtTimer = null; }
    // Уже установленный честный сон LWT не затирает (sleep_solve/agent_12).
    if (this.carAsleep) return;
    const wasOnline = this.online;
    this.online = false;
    this._lost = true;
    try { __ccLogTr('transport', 'offline', { reason, was_online: wasOnline, last_seen_age_ms: this.lastSeenAt ? Date.now() - this.lastSeenAt : null, broker: __ccBrokerTr(this.activeBroker) }); } catch { /* logging only */ }
    if (wasOnline) this._wakePresenceOnLoss();
    if (this._staleEmitted && !wasOnline) return;
    this._staleEmitted = true;
    this._emitStatus('offline', reason);
  }

  /** HU is powered down on purpose (IPO/ignition off), not a broker failure:
      show one honest sleeping status, stop probing fast and never alarm. */
  _applyAsleep(ts = 0) {
    if (this._lwtTimer) { clearTimeout(this._lwtTimer); this._lwtTimer = null; }
    const wasOnline = this.online;
    this.carAsleep = true;
    this.lastKnownSleeping = true;
    this.online = false;
    this._lost = true;
    if (ts) this.lastVehicleTs = this.lastVehicleTs || ts;
    this._staleEmitted = true; // the sleeping status replaces a generic stale
    this._clearSilentProbe();
    if (this._failoverTimer) { clearTimeout(this._failoverTimer); this._failoverTimer = null; }
    // 4.99: auto mode keeps listening to the other brokers even while the car sleeps.
    if (!this.autoBrokerSelect) this._stopBrokerScanPool();
    try { this._rollingGate()?.setCarAsleep?.(true); } catch {}
    this._persistSleepCtx();
    try { __ccLogTr('transport', 'asleep', { ts: ts || 0, was_online: wasOnline, last_vehicle_ts: this.lastVehicleTs || 0, broker: __ccBrokerTr(this.activeBroker) }); } catch { /* logging only */ }
    this._emitStatus('asleep', 'Машина спит: зажигание выключено');
    if (wasOnline) this._wakePresenceOnLoss();
  }

  /** Retained will может прийти сразу после свежего state: ждём тишину. */
  _scheduleOfflineCheck() {
    if (this._lwtTimer) return;
    this._lwtTimer = setTimeout(() => {
      this._lwtTimer = null;
      // A retained will without a timestamp is an old session's last word,
      // not proof that the car is offline: recent live state/status wins, and
      // the freshness check owns the eventual offline transition.
      if (this.onlineNow() || Date.now() - this.lastSeenAt < LWT_GRACE_MS) return;
      this._applyOffline();
    }, LWT_GRACE_MS);
  }

  _startFreshCheck() {
    this._stopFreshCheck();
    this.freshTimer = setInterval(() => this._checkFresh(), FRESH_CHECK_MS);
  }

  _stopFreshCheck() { if (this.freshTimer) clearInterval(this.freshTimer); this.freshTimer = null; }

  _checkFresh() {
    if (!this.connected) return;
    // A freshly opened link gets a full stale window before it is declared
    // silent: after a restart the saved broker must be tried first instead of
    // being abandoned a few seconds after the socket opened.
    const silentMs = Date.now() - Math.max(this.lastSeenAt || 0, this._linkStartedAt || 0);
    const lostVehicle = silentMs > this.stateMaxAgeMs;
    const wasOnline = this.online;
    // 4.99: auto mode keeps the listener pool on the other brokers regardless
    // of live/stale state; the main client itself never hops on a hint.
    if (this.autoBrokerSelect && this._isForeground()) this._maybeStartBrokerScanPool();
    if (lostVehicle || (wasOnline && !this.onlineNow())) {
      // PH-3: тишина ≥120 с при явно виденном ignition OFF = машина спит.
      // engine_on/rpm>10 приоритетнее (lastStateIgnition=true); неизвестное
      // состояние (null, холодный старт) сон не выводит (R4 P2-1).
      const SLEEP_INFER_MS = Math.max(2 * this.stateMaxAgeMs, 120000);
      if (lostVehicle && !this.carAsleep && silentMs >= SLEEP_INFER_MS && this.lastStateIgnition === false) {
        this._applyAsleep(this.lastVehicleTs);
        // Do NOT return: the probe/scan pool must still run below.
      } else if (this.online) {
        this.online = false;
        this._lost = true;
        this._emitStale(this.lastVehicleTs);
        if (wasOnline) this._wakePresenceOnLoss();
      }
      // The car may be silent/asleep or moved to another broker. With
      // "Автовыбор брокера" off the phone stays on the chosen broker; in auto
      // mode the listener pool keeps watching the other brokers (hint only).
      if (this.autoBrokerSelect) {
        this.vehicleSeen = false;
        this._maybeStartBrokerScanPool();
      }
    }
    // Broker is alive but the car is silent: refresh over the SAME connection.
    // The stale flag is a UI hint, never a reason to disconnect/reconnect.
    if (!this.carAsleep && this.lastKnownSleeping !== true
        && silentMs > Math.min(STATE_POLL_MS, Math.max(8000, Math.floor(this.stateMaxAgeMs / 2)))) {
      // Periodic stale check: force-ask a silent HU, but no more often than
      // STALE_POLL_GAP_MS (45 s, aligned with the wake-presence retry).
      this._autoPollState(lostVehicle, lostVehicle ? STALE_POLL_GAP_MS : 0);
    }
  }

  _markVehicle() {
    this.vehicleSeen = true;
    this._silentProbeTries = 0;
    this._clearSilentProbe();
    // 4.99: in auto mode the listener pool stays on the other brokers; it is
    // stopped here only in manual mode (where it is already off).
    if (!this.autoBrokerSelect) this._stopBrokerScanPool();
    // Remember where the car really answered. A manual pin is kept for a
    // later retry, but the working broker is still what the HU must use.
    try {
      if (isBrokerPinned()) {
        const pref = getPreferredBroker();
        if (pref && this.activeBroker && pref.id !== this.activeBroker.id) {
          this.emitLog({
            ts: Date.now(), action: 'broker', ok: null, direction: 'in',
            message: `Автомобиль отвечает на ${this.activeBroker.host}; ручной выбор ${pref.host || pref.id} сохранён для повтора`,
          });
        }
      } else {
        commitLiveBroker();
      }
    } catch {}
    const waiters = this.vehicleWaiters.splice(0);
    for (const fn of waiters) { try { fn(); } catch {} }
    this._lost = false;
    // Always re-assert the live status, not only on a _lost transition: a raw
    // resume can leave _lost=false while the UI is still in "connecting"
    // (half-open socket). _emitStatus dedups identical consecutive statuses,
    // so state messages every 5 s do not spam.
    // Спящая машина: check-in state не должен рисовать «Подключено».
    if (this.carAsleep) this._emitStatus('asleep', 'Машина спит: зажигание выключено');
    else this._emitStatus('connected', this.url);
  }

  /** Resolve true as soon as the car answers on the current broker, else false. */
  _waitVehicleOnce(ms = 7000) {
    if (this.vehicleSeen) return Promise.resolve(true);
    if (this.carAsleep || this.lastKnownSleeping === true) return Promise.resolve(false);
    return new Promise(resolve => {
      let done = false;
      let timer = null;
      const finish = ok => {
        if (done) return;
        done = true;
        if (timer) clearTimeout(timer);
        const i = this.vehicleWaiters.indexOf(waiter);
        if (i >= 0) this.vehicleWaiters.splice(i, 1);
        resolve(ok);
      };
      const waiter = () => finish(true);
      timer = setTimeout(() => finish(false), ms);
      this.vehicleWaiters.push(waiter);
      this._publish('get_state', {}, uid(), { qos: 0, noRemember: true }).catch(e => {
        this._warnE2E('Не удалось отправить get_state', e);
        finish(false);
      });
    });
  }

  _clearSilentProbe() {
    if (this._silentProbeTimer) clearTimeout(this._silentProbeTimer);
    this._silentProbeTimer = null;
  }

  /**
   * FIX-AUTO-BROKER: automatic broker discovery is owned by the parallel scan
   * pool. The old round-robin silent probe (reopening the main MQTT client on
   * the next broker every few seconds while the HU is offline/asleep) is
   * disabled: the main link stays on its current broker and only the pool
   * listens on every unblocked broker. This entry point is kept for existing
   * call sites and never arms a main-switch timer: it only clears a leftover
   * probe timer and ensures the scan pool is running while the HU is absent.
   */
  _scheduleSilentProbe(delay = 1500) {
    this._clearSilentProbe();
    this._silentProbeActive = false;
    if (!this.autoBrokerSelect) return; // UI checkbox off: stay on the chosen broker
    if (!this._isForeground()) return; // background: no discovery traffic
    if (this._userClosed || this._emergencyPaused) return;
    if (this.onlineNow()) return;
    this._maybeStartBrokerScanPool();
  }

  /* ---------------- Parallel broker scan (HU discovery) ---------------- */

  /**
   * 4.99: listeners always watch ALL OTHER unblocked brokers (main is excluded).
   * In auto mode they only hint where the HU is; they never move the main link.
   */
  _scanPoolBrokers() {
    const list = Array.isArray(this.brokers) ? this.brokers : [];
    const main = this.activeBroker || null;
    return list.filter(b => b && b.id && !isBrokerBlocked(b)
      && !(main && (String(b.id) === String(main.id)
        || (String(b.host || '').toLowerCase() === String(main.host || '').toLowerCase()
          && Number(b.ws_port) === Number(main.ws_port)))));
  }

  _scanPoolActive() { return !!this._scanPool; }

  _scanPoolStatusDetail() {
    const n = this._scanPool ? this._scanPool.openCount : 0;
    return n > 0 ? `слушаю ${n} брокеров` : 'поиск брокеров…';
  }

  _emitScanPoolStatus() {
    if (!this._scanPool || this._userClosed) return;
    // A live main socket must not flicker into «слушаю N брокеров»; show the
    // scan status only when the main link is actually down/absent.
    if (this.connected && this.client?.connected) return;
    this._emitStatus('scanning', this._scanPoolStatusDetail());
  }

  _notifyBrokerStatusChanged() {
    try {
      if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
        const list = this.brokerConnectionsStatus();
        window.dispatchEvent(new CustomEvent('changan-broker-status', {
          detail: { connected: list.filter(x => x.status === 'connected').length, total: list.length },
        }));
      }
    } catch { /* ignore */ }
  }

  _onScanPoolChanged() {
    this._notifyBrokerStatusChanged();
    if (!this._scanPool || this._userClosed) return;
    this._emitScanPoolStatus();
  }

  /** 5.75: per-broker connection status (main + all parallel listeners) for UI. */
  brokerConnectionsStatus() {
    const list = Array.isArray(this.brokers) ? this.brokers : [];
    const poolMap = new Map();
    try {
      const st = this._scanPool && typeof this._scanPool.statusList === 'function' ? this._scanPool.statusList() : [];
      for (const x of st) poolMap.set(String(x.id), x);
    } catch { /* ignore */ }
    const mainId = this.activeBroker ? String(this.activeBroker.id)
      : (list[this.brokerIndex] ? String(list[this.brokerIndex].id) : '');
    const mainConnected = !!(this.connected && this.client && this.client.connected);
    const openingId = this._openingBrokerId ? String(this._openingBrokerId) : '';
    const fail = this._lastBrokerFailure;
    const out = [];
    for (const b of list) {
      if (!b || !b.id) continue;
      const id = String(b.id);
      const isMain = id === mainId;
      let status = 'disconnected', detail = '';
      if (isMain) {
        if (mainConnected) { status = 'connected'; detail = 'primary'; }
        else if (Number(this._openingBroker) > 0 && (!openingId || openingId === id)) status = 'connecting';
        else if (fail && String(fail.id) === id && Date.now() - Number(fail.at || 0) < 15000) { status = 'error'; detail = fail.message || ''; }
        else status = 'disconnected';
      } else if (poolMap.has(id)) {
        const ps = poolMap.get(id);
        status = ps.status; detail = ps.detail || '';
      }
      out.push({ id: b.id, name: b.name || b.id, host: b.host || '', status, connected: status === 'connected', primary: isMain && mainConnected, detail });
    }
    return out;
  }

  /** Start/refresh the all-broker listener pool. Returns true when it runs. */
  _startBrokerScanPool() {
    if (!this.autoBrokerSelect || this._userClosed || this._emergencyPaused || !this._isForeground()) {
      this._stopBrokerScanPool();
      return false;
    }
    const usable = this._scanPoolBrokers();
    // Single remaining broker (the main one) or fewer: nothing to listen to.
    if (usable.length < 1) { this._stopBrokerScanPool(); return false; }
    if (this._scanPool) {
      const entries = Array.from(this._scanPool.entries.values());
      const same = entries.length === usable.length && usable.every(b => {
        const e = this._scanPool.entries.get(String(b.id));
        return e && !e.closed && String(e.broker.host) === String(b.host)
          && Number(e.broker.ws_port) === Number(b.ws_port);
      });
      if (same) { this._scanPool.ensureHealthy?.(); this._emitScanPoolStatus(); return true; } // same set: watchdog only, no churn/log spam
    }
    if (!this._scanPool) {
      this._scanPool = new BrokerScanPool(this);
      this._scanPool.start(usable);
    } else {
      this._scanPool.refresh(usable);
    }
    const n = this._scanPool.size;
    if (n < 1) { this._stopBrokerScanPool(); return false; }
    this._clearSilentProbe();
    try { __ccLogTr('broker', 'scan_pool_start', { open: n, active: __ccBrokerTr(this.activeBroker), auto_broker_select: !!this.autoBrokerSelect }); } catch { /* logging only */ }
    this._emitScanPoolStatus();
    return true;
  }

  _stopBrokerScanPool() {
    const wasScanning = String(this._lastStatusKey || '').startsWith('scanning|');
    if (this._scanPool) {
      try { this._scanPool.stop(); } catch {}
      this._scanPool = null;
    }
    if (this._scanSwitchTimer) { clearTimeout(this._scanSwitchTimer); this._scanSwitchTimer = null; }
    this._pendingScanFound = null;
    // PH1-3/PH2-06: never leave the UI stuck in «слушаю N брокеров» after the
    // pool was stopped (auto-select off, list trimmed, sleep, disconnect...).
    if (wasScanning && !this._userClosed) {
      if (this.carAsleep) this._emitStatus('asleep', 'Машина спит: зажигание выключено');
      else if (this.onlineNow()) this._emitStatus('connected', this.url);
      else if (this.connected && this.client?.connected) this._emitStatus('stale', 'Брокер доступен, автомобиль не отвечает');
      else this._emitStatus('idle', '');
    }
  }

  /** 4.99: in auto mode the listener pool always runs while foreground. */
  _maybeStartBrokerScanPool() {
    if (!this.autoBrokerSelect || this._userClosed || this._emergencyPaused) return false;
    if (!this._isForeground()) return false;
    return this._startBrokerScanPool();
  }

  /**
   * 27.12: auto mode moves the main link to another broker ONLY on a live,
   * fresh vehicle signal (state or status) received by the passive listener
   * pool. Retained snapshots, stale payloads, LWT online:false without a fresh
   * sleeping marker, manual mode, background, a recent switch (<5 s) and an
   * in-flight open never move main. On failure the pool is restored and the
   * saved preference is not changed (rememberBroker runs only on CONNACK).
   */
  async _switchMainToScanBroker(broker, topic, suffix, payload, meta = {}, parsed = null, guard = null) {
    if (!broker || this._userClosed || this._emergencyPaused) return false;
    if (meta && meta.retain === true) return false;
    if (!this.autoBrokerSelect || !this._isForeground()) return false;
    if (Number(this._openingBroker) > 0) return false;
    if (isBrokerBlocked(broker)) return false;
    // 5.76 (red-team S1): a live/fresh main link is never moved by another broker's
    // state (replay-relay cannot cause ping-pong or disrupt pending commands).
    if (this.connected && this.onlineNow()) return false;
    const cur = this.activeBroker;
    if (cur && (String(cur.id) === String(broker.id)
        || (String(cur.host || '').toLowerCase() === String(broker.host || '').toLowerCase()
          && Number(cur.ws_port) === Number(broker.ws_port)))) return false;
    if (Date.now() - (Number(this._lastBrokerSwitchAt) || 0) < SCAN_POOL_SWITCH_MIN_MS) return false;
    // Only a live fresh state/status counts as a signal.
    let j = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
    if (!j) {
      try {
        const text = typeof payload === 'string' ? payload : String(payload ?? '');
        const cls = classifyPayload(text);
        if (cls.kind === 'envelope') j = JSON.parse(await this.decryptPayload(text, suffix, 'h2p'));
        else j = null;
      } catch { j = null; }
    }
    if (!j || typeof j !== 'object' || Array.isArray(j)) return false;
    const shape = this._validateTopicPayload(topic, suffix, j);
    if (!shape.ok) return false;
    const s = j.state && typeof j.state === 'object' && !Array.isArray(j.state) ? j.state : null;
    const ts = payloadTs(j, s);
    // 5.76: switch only on a genuinely fresh snapshot (<=10 s), never on an old
    // copied state from another broker, and never twice for the same snapshot.
    if (!this._scanSwitchAllowed(j, ts, broker)) return false;
    if (suffix === 'status') {
      if (j.online === false) {
        const reason = String(j.reason || '').toLowerCase();
        const sleeping = j.sleeping === true || j.ipo === true
          || reason === 'ipo' || reason === 'sleep' || reason === 'will_sleep'
          || reason === 'hold_pause' || reason === 'ign_off';
        if (!sleeping) return false;
      }
    } else if (suffix !== 'state') {
      return false;
    }
    // Re-check guard/state after async decrypt.
    if (guard) {
      if (!guard.pool || this._scanPool !== guard.pool) return false;
      if (!guard.entry || guard.entry.closed) return false;
      if (guard.client && guard.entry.client !== guard.client) return false;
    }
    if (this._userClosed || this._emergencyPaused || !this.autoBrokerSelect || !this._isForeground()) return false;
    if (Number(this._openingBroker) > 0) return false;
    if (this.connected && this.onlineNow()) return false;
    if (!this._scanSwitchAllowed(j, ts, broker)) return false;
    const idx = this.brokers.findIndex(b => b && (String(b.id) === String(broker.id)
      || (String(b.host || '').toLowerCase() === String(broker.host || '').toLowerCase()
        && Number(b.ws_port) === Number(broker.ws_port))));
    const target = idx >= 0 ? this.brokers[idx] : broker;
    if (isBrokerBlocked(target)) return false;
    if (Date.now() - (Number(this._lastBrokerSwitchAt) || 0) < SCAN_POOL_SWITCH_MIN_MS) return false;
    const prevIndex = this.brokerIndex;
    const prevPool = this._scanPool;
    if (idx >= 0) this.brokerIndex = idx;
    this._lastBrokerSwitchAt = Date.now();
    if (this._failoverTimer) { clearTimeout(this._failoverTimer); this._failoverTimer = null; }
    this._resetMainFailover();
    this._stopBrokerScanPool();
    try { __ccLogTr('broker', 'scan_switch', { from: __ccBrokerTr(cur), to: __ccBrokerTr(target), suffix }); } catch { /* logging only */ }
    this.emitLog({
      ts: Date.now(), action: 'broker', ok: true, direction: 'in',
      message: `Сигнал автомобиля с ${target.name || target.host}: переключаюсь на этот брокер`,
    });
    try {
      await this._openBroker(target);
      if (this.connected && this.client?.connected) {
        this._rememberScanSwitch(j, ts);
        this._resetMainFailover();
        this._maybeStartBrokerScanPool();
        return true;
      }
    } catch (e) {
      this._noteBrokerFailure(target);
    }
    // Failed: restore the previous index and the listener pool; preferred is
    // not changed (rememberBroker only runs on a successful CONNACK).
    this.brokerIndex = prevIndex;
    if (!this._scanPool && prevPool && !this._userClosed && !this._emergencyPaused) {
      this._maybeStartBrokerScanPool();
    }
    if (!this.connected) this._planFailover(cur || this.brokers[this.brokerIndex]);
    return false;
  }

  /**
   * 5.01/27.12: a listener really receives HU traffic from another broker.
   * In auto mode a live fresh state/status from another broker moves main
   * there (rate-limited, guarded); ACKs and non-switching messages are handled
   * read-only (secondary:true; no _noteHuBroker, no rolling/security hooks, no
   * outbound publications). Status/LWT without a fresh signal stays a hint.
   */
  /** 5.75: retry a pending scan-pool switch after the 5 s rate-limit / opening guard. */
  _armPendingScanSwitch(delay) {
    if (this._scanSwitchTimer) return;
    this._scanSwitchTimer = setTimeout(async () => {
      this._scanSwitchTimer = null;
      const p = this._pendingScanFound;
      this._pendingScanFound = null;
      if (!p || this._userClosed || this._emergencyPaused || !this.autoBrokerSelect || !this._isForeground()) return;
      let ok = false;
      try { ok = await this._switchMainToScanBroker(p.broker, p.topic, p.suffix, p.payload, p.meta, p.parsed, p.guard); } catch { ok = false; }
      if (!ok && (Number(p.tries) || 0) < 2 && !this._userClosed && !this._emergencyPaused && this.autoBrokerSelect && this._isForeground()) {
        p.tries = (Number(p.tries) || 0) + 1;
        p.guard = null;
        this._pendingScanFound = p;
        this._armPendingScanSwitch(1000);
      }
    }, Math.max(50, Number(delay) || 0));
  }

  /** 5.76: snapshot fingerprint for primary-switch replay protection. */
  _scanSwitchFingerprint(j, ts) {
    const boot = j && j.boot_id ? String(j.boot_id) : '';
    const seq = j && j.seq != null ? String(j.seq) : '';
    const nts = Number(ts) || 0;
    if (boot && seq) return 's|' + boot + '|' + seq;
    if (nts > 0) return 't|' + nts;
    return '';
  }

  _rememberScanSwitch(j, ts) {
    const fp = this._scanSwitchFingerprint(j, ts);
    if (!fp) return;
    if (!this._switchedStateKeys) this._switchedStateKeys = new Set();
    this._switchedStateKeys.add(fp);
    while (this._switchedStateKeys.size > 128) {
      this._switchedStateKeys.delete(this._switchedStateKeys.values().next().value);
    }
  }

  /** True when the snapshot was already applied on main or from another listener. */
  _scanSwitchIsReplay(j, ts, broker) {
    const fp = this._scanSwitchFingerprint(j, ts);
    if (!fp) return false;
    if (this._switchedStateKeys && this._switchedStateKeys.has(fp)) return true;
    if (this._emittedStateKeys && this._emittedStateKeys.has(fp)) return true;
    const src = String((broker && (broker.id || broker.host)) || '');
    if (this._secondaryFpBroker && this._secondaryFpBroker.has(fp)) {
      const prev = this._secondaryFpBroker.get(fp);
      if (!src || prev !== src) return true;
    }
    return false;
  }

  /** 5.76: candidate is allowed to move primary only when main is not live/fresh,
   *  the snapshot is fresh (<=10 s) and was not already applied/relayed elsewhere. */
  _scanSwitchAllowed(j, ts, broker, opts = {}) {
    const nts = Number(ts) || 0;
    if (!(nts > 0)) return false;
    const age = Date.now() - nts;
    if (age < -5000 || age > SCAN_POOL_SWITCH_FRESH_MS) return false;
    if (!opts.ignoreMainOnline && this.connected && this.onlineNow()) return false;
    if (this._scanSwitchIsReplay(j, nts, broker)) return false;
    return true;
  }

  _scheduleScanSwitchRetry(broker, topic, suffix, payload, meta = {}, parsed = null, guard = null) {
    if (!broker || this._userClosed || this._emergencyPaused || !this.autoBrokerSelect || !this._isForeground()) return false;
    if (isBrokerBlocked(broker)) return false;
    // 5.76: never schedule a retry for a replay/old snapshot or while main is live.
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return false;
    const ps = parsed.state && typeof parsed.state === 'object' && !Array.isArray(parsed.state) ? parsed.state : null;
    const pts = payloadTs(parsed, ps);
    if (!this._scanSwitchAllowed(parsed, pts, broker)) return false;
    const cur = this.activeBroker;
    if (cur && (String(cur.id) === String(broker.id)
      || (String(cur.host || '').toLowerCase() === String(broker.host || '').toLowerCase()
        && Number(cur.ws_port) === Number(broker.ws_port)))) return false;
    if (this._pendingScanFound && String(this._pendingScanFound.broker && this._pendingScanFound.broker.id) === String(broker.id) && this._scanSwitchTimer) return true;
    this._pendingScanFound = { broker, topic, suffix, payload, meta, parsed, guard, tries: 0 };
    const wait = Math.max(250, SCAN_POOL_SWITCH_MIN_MS - (Date.now() - (Number(this._lastBrokerSwitchAt) || 0)) + 100);
    this._armPendingScanSwitch(wait);
    return true;
  }

  async _onScanPoolFound(broker, topic, payload, meta = {}, parsed = null, guard = null) {
    if (!broker || this._userClosed || this._emergencyPaused) return false;
    if (meta && meta.retain === true) return false;
    if (!this.autoBrokerSelect || !this._isForeground()) return false;
    // 5.01 audit: only the CURRENT active pool entry/client may deliver a
    // message (async decrypt can finish after stop/reconnect/replacement).
    if (guard) {
      if (!guard.pool || this._scanPool !== guard.pool) return false;
      if (!guard.entry || guard.entry.closed) return false;
      if (guard.client && guard.entry.client !== guard.client) return false;
    }
    const at = Date.now();
    const key = String(broker.id || broker.host || '');
    const prev = this._scanHint;
    if (!prev || prev.brokerId !== key || at - (Number(prev.at) || 0) > 30000) {
      try { __ccLogTr('broker', 'scan_hint', { broker: __ccBrokerTr(broker), current: __ccBrokerTr(this.activeBroker), topic, suffix: String(topic || '').split('/').pop() }); } catch { /* logging only */ }
      this._scanHint = { brokerId: key, at };
    }
    const suffix = String(topic || '').split('/').pop();
    const isState = suffix === 'state' || String(topic || '').endsWith('/state');
    const isAck = suffix === 'ack' || String(topic || '').endsWith('/cmd/res');
    const isStatus = suffix === 'status' || String(topic || '').endsWith('/status');
    if (!isState && !isAck && !isStatus) return false;
    if (isState || isStatus) {
      const switched = await this._switchMainToScanBroker(broker, topic, suffix, payload, meta, parsed, guard);
      if (switched) return true;
      // 5.75: rate-limit/opening must only postpone the primary switch, never drop it.
      if (isState && parsed && typeof parsed === 'object') {
        this._scheduleScanSwitchRetry(broker, topic, suffix, payload, meta, parsed, guard);
      }
    }
    if (!isState && !isAck) return false;
    try {
      await this._handleMessage(topic, payload, {
        ...(meta && typeof meta === 'object' ? meta : {}),
        secondary: true,
        ...(parsed && typeof parsed === 'object' ? { parsed } : {}),
      });
    } catch { /* listener errors must never break the main link */ }
    return false;
  }

  async connect(opts = {}) {
    if (!this.id) throw new Error('Не задан ID автомобиля');
    try { __ccLogTr('broker', 'connect_begin', { brokers: this.brokers.length, first: __ccBrokerTr(this.brokers[this.brokerIndex]), wait_vehicle: opts.waitVehicle !== false, auto_broker_select: !!this.autoBrokerSelect }); } catch { /* logging only */ }
    this._userClosed = false;
    if (this._failoverTimer) { clearTimeout(this._failoverTimer); this._failoverTimer = null; }
    this._failoverTries = 0;
    this._failoverSince = 0;
    this._failoverBrokerId = '';
    this._clearSilentProbe();
    this._silentProbeTries = 0;
    // An explicit connect starts a fresh discovery cycle; the pool restarts
    // below if no broker/vehicle is found.
    this._stopBrokerScanPool();
    this._scanFound = null;
    this._scanHoldUntil = 0;
    // Honour the persisted active broker (manual choice / last connected car broker).
    try {
      const saved = getPreferredBroker() || getActiveBroker();
      const ai = saved && saved.id ? this.brokers.findIndex(b => b.id === saved.id) : -1;
      if (ai >= 0 && !isBrokerBlocked(this.brokers[ai])) this.brokerIndex = ai;
    } catch {}
    this._resetVehicleTracking();
    this._lastStatusKey = '';
    this._subscribedAt = 0;
    // Drain fix: a wake-only temp client must only open TLS, publish wake_hu
    // and close: no feed/listeners/subscriptions/sync/presence/failover timers.
    if (!this._wakeOnly) {
      this._attachBrokerListener();
      this._bootBrokerFeed();
      this._autoWireAppGates();
    }
    // Restore a quarantine that survived a reload: keep alerting/resending
    // broker_quarantine until the HU confirms.
    if (!this._quarantine.broker && !this._wakeOnly) {
      const saved = getSecurityAlert();
      if (saved?.broker) {
        this._quarantine = {
          broker: saved.broker, reason: saved.reason || 'untrusted',
          reqIds: new Set(), acked: false, lastSentAt: 0,
        };
      }
    }
    this._emergencyPaused = false;
    this.emitStatus('connecting', this.url);
    let lastErr = null;
    const n = this.brokers.length;
    const now0 = Date.now();
    const order = [];
    for (let i = 0; i < n; i++) {
      const idx = (this.brokerIndex + i) % n;
      const b = this.brokers[idx];
      // FIX-AUTO-BROKER: with auto-select OFF only the chosen broker may be
      // opened: a manual choice is never replaced by another broker.
      if (!isBrokerBlocked(b) && (this.autoBrokerSelect || idx === this.brokerIndex)) {
        order.push({ broker: b, index: idx });
      }
    }
    if (!order.length) {
      this._onAllBrokersFailed('Все брокеры заблокированы');
      this._emergencyPause('Все брокеры заблокированы');
      throw new Error('Все брокеры заблокированы: соединение приостановлено');
    }
    // Respect per-broker backoff; do not hammer every broker on each attempt.
    // FIX-AUTO-BROKER: manual mode (auto-select OFF) always tries the single
    // chosen broker even if its old backoff has not expired yet.
    const pool = this.autoBrokerSelect
      ? order.filter(({ broker }) => (this.brokerFailures.get(broker.id)?.nextAt || 0) <= now0)
      : order.slice();
    // The saved/manual broker is always attempted first: a restart (or a
    // reconnect after an in-session failure) must return to it, not skip it
    // because of an old backoff or list order.
    const pref = getPreferredBroker();
    const savedTarget = pref || getActiveBroker();
    if (this.autoBrokerSelect && savedTarget) {
      // 27.12: auto mode never blindly hops to another broker when the saved
      // one fails to open: try only the saved/current broker (ignoring its old
      // backoff); the listener pool watches the others and moves main only on
      // a live fresh vehicle signal. Full iteration stays for the first launch
      // without any saved broker.
      const se = order.find(({ broker }) => broker.id === savedTarget.id
        || (broker.host === savedTarget.host && Number(broker.ws_port) === Number(savedTarget.ws_port)));
      if (se) {
        pool.length = 0;
        pool.push(se);
      }
    } else if (pref) {
      const pe = pool.find(({ broker }) => broker.id === pref.id || broker.host === pref.host)
        || order.find(({ broker }) => broker.id === pref.id || broker.host === pref.host);
      const at = pe ? pool.indexOf(pe) : -1;
      if (pe && at > 0) { pool.splice(at, 1); pool.unshift(pe); }
      else if (pe && at < 0) pool.unshift(pe);
    }
    if (!pool.length) {
      this._onAllBrokersFailed('Все брокеры на паузе');
      const next = pickNextBroker(this.brokers, this.brokerIndex, this.brokerFailures, now0, getBlockedBrokers());
      this._planFailover(this.activeBroker);
      throw new Error('Все брокеры на паузе' + (next ? `, повтор через ${Math.ceil((next.wait || 0) / 1000)} с` : ''));
    }
    const startedAt = Date.now();
    for (const { broker, index } of pool) {
      if (this._userClosed) break;
      const elapsed = Date.now() - startedAt;
      // First broker always gets a chance; afterwards stop at the budget.
      if (lastErr && elapsed >= BROKER_CONNECT_BUDGET_MS) break;
      this.brokerIndex = index;
      try {
        await this._openBroker(broker, Math.max(3000, BROKER_CONNECT_BUDGET_MS - elapsed));
        lastErr = null;
        break;
      } catch (e) {
        lastErr = e;
        this._noteBrokerFailure(broker);
      }
    }
    if (lastErr) {
      try { __ccLogTr('broker', 'connect_failed', { error: lastErr?.message || String(lastErr), broker: __ccBrokerTr(this.brokers[this.brokerIndex]), elapsed_ms: Date.now() - startedAt }); } catch { /* logging only */ }
      // Keep trying other brokers in the background, but report the failure
      // to the caller now (same contract as the old auto-reconnect client).
      if (!this._wakeOnly) {
        this._planFailover(this.brokers[this.brokerIndex]);
        // No main link at all: also listen on every unblocked broker in parallel.
        this._maybeStartBrokerScanPool();
      }
      throw lastErr;
    }
    // The broker accepts anyone. "Connected" only counts when the car itself
    // answers with fresh data. Ask for state and wait for a real vehicle message.
    // waitVehicle:false is for wake: it must publish even when the HU is asleep.
    let seen = true;
    if (opts.waitVehicle !== false) {
      seen = this.vehicleSeen || await this._waitVehicleOnce(7000);
    }
    if (!this._wakeOnly) this._startFreshCheck();
    if (this._wakeOnly) return this;
    if (seen) {
      if (this.carAsleep) this._emitStatus('asleep', 'Машина спит: зажигание выключено');
      else this._emitStatus('connected', this.url);
      // 5.01: auto mode really listens on every other configured broker too.
      this._maybeStartBrokerScanPool();
    } else {
      // Keep the current client connected (the HU may resume later), but also
      // probe the next broker: all public brokers accept us, and only the one
      // the car is attached to will answer get_state.
      this._emitStatus('stale', 'Брокер доступен, автомобиль не отвечает');
      if (opts.waitVehicle !== false) {
        this._scheduleSilentProbe(1500);
        this._maybeStartBrokerScanPool();
      }
    }
    return this;
  }

  _attachBrokerListener() {
    if (this._brokersChangedBound) return;
    this._brokersChangedBound = detail => {
      const reason = detail?.reason || 'list';
      // active/HU updates must not trigger an immediate broker_sync resend.
      if (reason === 'active' || reason === 'hu') return;
      const list = normalizeBrokers(detail?.brokers || getBrokers());
      if (list.length) {
        this.brokers = list;
        const idx = this.activeBroker ? list.findIndex(b => b.id === this.activeBroker.id) : -1;
        this.brokerIndex = idx >= 0 ? idx : Math.min(this.brokerIndex, list.length - 1);
      }
      // A quarantine/removal must drop that broker from the scan pool at once.
      if (this._scanPool) this._startBrokerScanPool();
      if (reason === 'quarantine') {
        // A UI/another module may have quarantined via BrokerManager directly.
        if (!this._quarantine.broker) {
          const b = (detail?.blocked && detail.blocked[0]) || this.activeBroker || this.brokers[this.brokerIndex];
          if (b) {
            this._quarantine = {
              broker: b, reason: detail?.securityAlert?.reason || 'untrusted',
              reqIds: new Set(), acked: false, lastSentAt: 0,
            };
          }
        }
        this._cycleAfterQuarantine().catch(() => {});
        return;
      }
      if (reason === 'list' && this.activeBroker && getBrokers().every(b => b.id !== this.activeBroker.id)) {
        // QA-02: active broker removed from the new list -> connect to the new
        // first working broker immediately and sync there.
        this.activeBroker = null;
        this._cycleAfterQuarantine(true).catch(() => {});
        return;
      }
      if (reason === 'list' || reason === 'unblocked' || reason === 'rearm' || reason === 'reset') {
        this._quarantine = { broker: null, reason: '', reqIds: new Set(), acked: true, lastSentAt: 0 };
        this._clearQuarantineTimer();
        if (this._emergencyPaused && getUsableBrokers().length) {
          this._emergencyPaused = false;
          this._planFailover(this.activeBroker);
        }
      }
      if (reason === 'select') {
        // Manual broker choice: follow the selected active broker and push the
        // new preferred_active_id to the HU (the list hash may be unchanged).
        const picked = detail?.active || getActiveBroker();
        const pickedIdx = picked ? this.brokers.findIndex(b => b.id === picked.id) : -1;
        if (pickedIdx >= 0) this.brokerIndex = pickedIdx;
      }
      // A replaced list invalidates the ACK bookkeeping: resend under a new req_id.
      // A rearm/reset/select also changes the payload: forget the old ACK hash.
      if (reason === 'list' || reason === 'preset' || reason === 'rearm' || reason === 'reset' || reason === 'select') {
        this._sync.reset();
        this._brokerSyncAt = 0;
      }
      if (reason === 'quarantine') {
        try { this.appHooks.onSecurityAlert?.(detail?.securityAlert || { active: true }); } catch {}
      }
      this._maybeBrokerSync(true);
    };
    addListener(this._brokersChangedBound);
  }

  _detachBrokerListener() {
    if (!this._brokersChangedBound) return;
    removeListener(this._brokersChangedBound);
    this._brokersChangedBound = null;
  }

  /* ---------------- Signed broker-preset feed ---------------- */

  /** Boot trigger: non-blocking, throttled 24 h by broker_feed.js. */
  _bootBrokerFeed() {
    if (this._brokerFeedStarted) return;
    this._brokerFeedStarted = true;
    if (!brokerFeedAvailable()) return;
    requestBrokerFeedRefresh({ force: false, onResult: res => this._onBrokerFeedResult(res) });
  }

  /** A verified preset was applied: drop stale backoff/ACK state and recover. */
  _onBrokerFeedResult(res) {
    if (!res || res.applied !== true) return;
    this.brokerFailures.clear();
    this._syncMisses = 0;
    this._clearBrokerFeedRetry();
    if (!this.connected) this._sync.reset(); // reconnect path resets it too; list hash covers resend
    if (this._emergencyPaused && getUsableBrokers().length) {
      this._emergencyPaused = false;
      this._planFailover(this.activeBroker);
    }
    this.emitLog({
      ts: Date.now(), action: 'broker_feed', ok: true, direction: 'in',
      message: `Фид брокеров: список обновлён (v${Number(res.version) || '?'})`,
    });
  }

  /** Every broker failed or none is usable: try the signed feed (60 s cooldown). */
  _onAllBrokersFailed(reason = '') {
    try { __ccLogTr('broker', 'all_failed', { reason: String(reason || ''), brokers: this.brokers.length, failed: this.brokerFailures.size }); } catch { /* logging only */ }
    const mayRefresh = shouldRefreshOnAllFailed();
    // Start the cooldown only for a new attempt: repeated failover ticks inside
    // the cooldown must not push the retry timestamp forward forever.
    if (mayRefresh) markAllBrokersFailed();
    this._brokerFeedStarted = true;
    if (!mayRefresh || !brokerFeedAvailable()) { this._scheduleBrokerFeedRetry(); return; }
    this.emitLog({
      ts: Date.now(), action: 'broker_feed', ok: null, direction: 'in',
      message: 'Все брокеры недоступны: проверяю подписанный фид' + (reason ? ' (' + reason + ')' : ''),
    });
    requestBrokerFeedRefresh({
      force: true,
      onResult: res => {
        this._onBrokerFeedResult(res);
        if (!res || res.applied !== true) this._scheduleBrokerFeedRetry();
      },
    });
  }

  /** One retry timer; stops as soon as a connection or another failover wins. */
  _scheduleBrokerFeedRetry() {
    if (this._brokerFeedRetryTimer || this._userClosed) return;
    this._brokerFeedRetryTimer = setTimeout(() => {
      this._brokerFeedRetryTimer = null;
      if (this._userClosed || this.connected) return;
      if (!this._emergencyPaused && getUsableBrokers().length) return; // failover recovered
      this._onAllBrokersFailed('повтор');
    }, BROKER_FEED_RETRY_MS);
  }

  _clearBrokerFeedRetry() {
    if (this._brokerFeedRetryTimer) clearTimeout(this._brokerFeedRetryTimer);
    this._brokerFeedRetryTimer = null;
  }

  /** True when every non-quarantined broker is in backoff (total outage). */
  _allBrokersDown() {
    const usable = this.brokers.filter(b => !isBrokerBlocked(b));
    if (!usable.length) return true;
    const now = Date.now();
    return usable.every(b => (this.brokerFailures.get(b.id)?.nextAt || 0) > now);
  }

  _noteBrokerFailure(broker) {
    if (!broker) return;
    const prev = this.brokerFailures.get(broker.id) || { count: 0, nextAt: 0 };
    const count = prev.count + 1;
    // Contract (work_broker_20261218/agent_12_qa_checklist.md B): exponential
    // backoff 1.5 s base doubling, capped at 15 s (same as mqtt-ws.js), with
    // jitter so every client doesn't hammer the same broker in lockstep.
    const base = Math.min(15000, 1500 * Math.pow(2, Math.min(4, count - 1)));
    const delay = Math.max(250, Math.min(15000, Math.round(base * (0.8 + Math.random() * 0.4))));
    this.brokerFailures.set(broker.id, { count, nextAt: Date.now() + delay });
  }

  /** 4.99: reset sticky-main failure counters (success / mode change / close). */
  _resetMainFailover() {
    this._failoverTries = 0;
    this._failoverSince = 0;
    this._failoverBrokerId = '';
    if (this._failoverTimer) { clearTimeout(this._failoverTimer); this._failoverTimer = null; }
  }

  /**
   * 4.99/27.12: main socket failure recovery. The main broker stays sticky
   * while its socket is alive; a really dead main link is retried on the SAME
   * broker in both AUTO and MANUAL mode — never switched blindly to another
   * broker (no ping-pong). In auto mode the listener pool watches the other
   * brokers and moves main only on a live fresh vehicle signal. A scan hint or
   * broker_sync ACK never triggers this.
   */
  _planFailover(fromBroker) {
    if (this._userClosed || this._failoverTimer || this._emergencyPaused) return;
    if (!this._isForeground()) return;
    try {
      __ccLogTr('broker', 'failover_plan', {
        from: __ccBrokerTr(fromBroker || this.activeBroker),
        auto_broker_select: !!this.autoBrokerSelect, pool: !!this._scanPool,
      });
    } catch { /* logging only */ }
    if (this.autoBrokerSelect) this._maybeStartBrokerScanPool();
    if (this.connected && this.client?.connected) return; // live socket: never hop
    // Manual mode honors the chosen/saved server (preferred is persisted even
    // when pinned=false after restart or after unchecking auto).
    const failed = this.autoBrokerSelect
      ? (fromBroker || this.activeBroker || getPreferredBroker() || this.brokers[this.brokerIndex])
      : (getPreferredBroker() || fromBroker || this.activeBroker || this.brokers[this.brokerIndex]);
    if (!failed) return;
    this._scheduleMainFailover(failed);
  }

  _scheduleMainFailover(failed) {
    if (this._userClosed || this._emergencyPaused) return;
    if (!this._isForeground() || this._failoverTimer) return;
    if (this.connected && this.client?.connected) return;
    const failedId = String(failed?.id || failed?.host || '');
    if (!this._failoverSince || this._failoverBrokerId !== failedId) {
      this._failoverSince = Date.now();
      this._failoverBrokerId = failedId;
      this._failoverTries = 0;
    }
    this._failoverTimer = setTimeout(() => {
      this._failoverTimer = null;
      this._runMainFailover().catch(() => {});
    }, MAIN_FAILOVER_RETRY_MS);
    if (this._failoverTimer && typeof this._failoverTimer.unref === 'function') this._failoverTimer.unref();
  }

  async _runMainFailover() {
    if (this._userClosed || this._emergencyPaused || !this._isForeground()) return;
    if (this.connected && this.client?.connected) { this._resetMainFailover(); return; }
    this._failoverTries = (Number(this._failoverTries) || 0) + 1;
    // 27.12: never switch blindly on socket errors; retry the same broker.
    const preferred = this.autoBrokerSelect ? null : getPreferredBroker();
    const failed = preferred
      || this.brokers.find(b => String(b.id || b.host || '') === this._failoverBrokerId)
      || getPreferredBroker() || this.brokers[this.brokerIndex];
    if (!failed) return;
    try {
      await this._openBroker(failed);
      if (this.connected && this.client?.connected) this._resetMainFailover();
    } catch (e) {
      this._noteBrokerFailure(failed);
      this._scheduleMainFailover(failed);
    }
  }

  async _switchToNextBrokerForFailover() {
    if (!this.autoBrokerSelect || this._userClosed || this._emergencyPaused) return;
    const usable = this.brokers.filter(b => b && b.id && !isBrokerBlocked(b));
    if (!usable.length) {
      this._resetMainFailover();
      this._onAllBrokersFailed('Все брокеры заблокированы');
      this._emergencyPause('Все брокеры заблокированы');
      return;
    }
    const curId = this._failoverBrokerId || String(this.activeBroker?.id || '');
    const curIdx = usable.findIndex(b => String(b.id || b.host || '') === curId);
    let next = null;
    for (let i = 1; i <= usable.length; i++) {
      const cand = usable[(curIdx >= 0 ? curIdx + i : i) % usable.length];
      if (cand && (usable.length === 1 || String(cand.id || cand.host || '') !== curId)) { next = cand; break; }
    }
    if (!next) { this._resetMainFailover(); return; }
    const failed = this.brokers.find(b => String(b.id || b.host || '') === curId) || next;
    try {
      __ccLogTr('broker', 'failover_switch', {
        from: __ccBrokerTr(failed), to: __ccBrokerTr(next), tries: Number(this._failoverTries) || 0,
        elapsed_ms: Date.now() - (this._failoverSince || 0),
      });
    } catch { /* logging only */ }
    this.emitLog({
      ts: Date.now(), action: 'broker', ok: true, direction: 'in',
      message: `Основной брокер ${failed.name || failed.host} недоступен: перехожу на ${next.name || next.host}`,
    });
    this.brokerIndex = Math.max(0, this.brokers.findIndex(b => b.id === next.id));
    this._resetMainFailover();
    try {
      await this._openBroker(next);
      if (this.connected && this.client?.connected) {
        this._resetMainFailover();
        this._maybeStartBrokerScanPool();
      }
    } catch (e) {
      this._noteBrokerFailure(next);
      this._scheduleMainFailover(next);
    }
  }

  /** UI "Автовыбор брокера": if OFF, manual choice is enabled. */
  setAutoBrokerSelect(enabled) {
    this.autoBrokerSelect = enabled !== false;
    this._resetMainFailover();
    if (!this.autoBrokerSelect) {
      this._clearSilentProbe();
      this._silentProbeActive = false;
      this._stopBrokerScanPool();
      this._silentProbeTries = 0;
    } else {
      // 4.99: entering auto mode = sticky last server, not a manual pin.
      try { unpinBroker(); } catch {}
      try {
        const saved = getPreferredBroker() || getActiveBroker();
        const ai = saved && saved.id ? this.brokers.findIndex(b => b.id === saved.id) : -1;
        if (ai >= 0 && !isBrokerBlocked(this.brokers[ai])) this.brokerIndex = ai;
      } catch {}
      // A stale vehicleSeen flag (kept while auto was off) must not block listeners.
      if (this.vehicleSeen && Date.now() - (this.lastSeenAt || 0) > this.stateMaxAgeMs) this.vehicleSeen = false;
      if (this.connected) this._maybeStartBrokerScanPool();
    }
    return this.autoBrokerSelect;
  }

  /** No trusted backup left: stop reconnecting until the list is replaced. */
  _emergencyPause(reason = 'нет доступных брокеров') {
    try { __ccLogTr('broker', 'emergency_pause', { reason, active: __ccBrokerTr(this.activeBroker), brokers: this.brokers.length }); } catch { /* logging only */ }
    this._emergencyPaused = true;
    this._clearSilentProbe();
    this._stopBrokerScanPool();
    if (this._failoverTimer) { clearTimeout(this._failoverTimer); this._failoverTimer = null; }
    this._failoverTries = 0;
    this._failoverSince = 0;
    this._failoverBrokerId = '';
    this._clearBrokerSyncTimer();
    this._clearQuarantineTimer();
    this._clearRollingProvisionTimer();
    this._clearSecurityIntentTimer();
    this._attemptSeq++;
    this._closeCurrentClient();
    this._failPending('Аварийная пауза: ' + reason);
    this.connected = false;
    this.online = false;
    this._lost = true;
    this.activeBroker = null;
    try { setLiveBroker(null); } catch {}
    this._emitStatus('lost', 'Аварийная пауза: ' + reason);
  }

  /** Immediately leave a quarantined (or removed) broker for the next trusted one. */
  async _cycleAfterQuarantine(force = false) {
    if (this._userClosed || this._emergencyPaused) return;
    const usable = getUsableBrokers();
    if (!usable.length) {
      this._onAllBrokersFailed('Все брокеры заблокированы');
      this._emergencyPause('Все брокеры заблокированы');
      return;
    }
    const currentBlocked = this.activeBroker && isBrokerBlocked(this.activeBroker);
    if (!force && this.activeBroker && !currentBlocked && this.connected) {
      this._maybeBrokerSync(true);
      return;
    }
    if (this._failoverTimer) { clearTimeout(this._failoverTimer); this._failoverTimer = null; }
    // Always advance from the broker we are actually on: with force=true the
    // old `-1` restarted at index 0, so a split-brain guard reconnected to the
    // same broker forever and never reached the one the HU moved to.
    const from = this.activeBroker
      ? this.brokers.findIndex(b => b.id === this.activeBroker.id)
      : this.brokerIndex;
    const choice = pickNextBroker(this.brokers, from, this.brokerFailures, Date.now(), getBlockedBrokers());
    if (!choice) {
      this._onAllBrokersFailed('Все брокеры заблокированы');
      this._emergencyPause('Все брокеры заблокированы');
      return;
    }
    this.brokerIndex = choice.index;
    this._attemptSeq++;
    this._closeCurrentClient();
    this._failPending('Смена брокера: команда не подтверждена');
    try {
      await this._openBroker(choice.broker);
    } catch {
      this._noteBrokerFailure(choice.broker);
      this._planFailover(choice.broker);
    }
  }

  /**
   * forceBroker(brokerOrId[, opts]) - manual broker choice for this MQTT leg:
   * switch the live WebSocket to the selected broker (without marking the
   * transport user-closed) and force broker_sync with preferred_active_id so
   * the HU follows. opts: {waitAck (default true), timeoutMs (8000)}.
   * Returns {ok, confirmed, pending, message, broker}.
   */
  async forceBroker(brokerOrId, opts = {}) {
    const o = opts && typeof opts === 'object' ? opts : {};
    this.brokers = getBrokers();
    let target = null;
    if (brokerOrId && typeof brokerOrId === 'object') {
      const b = normalizeBrokers([brokerOrId])[0];
      if (b) target = this.brokers.find(x => x.id === b.id || (x.host === b.host && Number(x.ws_port) === Number(b.ws_port))) || null;
    } else {
      const key = String(brokerOrId || '').trim().toLowerCase();
      if (key) target = this.brokers.find(x => String(x.id).toLowerCase() === key || String(x.host).toLowerCase() === key) || null;
    }
    if (!target) return { ok: false, confirmed: false, pending: false, error: 'not_found', message: 'Брокер не найден', broker: null };
    if (isBrokerBlocked(target)) return { ok: false, confirmed: false, pending: false, error: 'blocked', message: 'Брокер в карантине', broker: target };
    // A manual choice wins over a search that is already probing other brokers.
    this._manualBrokerAt = Date.now();
    // Cancel any pending failover/search switch so it cannot overwrite the
    // broker the user just picked after connect() awaits the socket.
    if (this._failoverTimer) { clearTimeout(this._failoverTimer); this._failoverTimer = null; }
    if (this._scanSwitchTimer) { clearTimeout(this._scanSwitchTimer); this._scanSwitchTimer = null; }
    this._pendingScanFound = null;
    this._clearSilentProbe();
    this._silentProbeTries = 0;
    // Do not race the explicit open with a pool-triggered switch; the pool is
    // re-armed by the normal stale/disconnect hooks if the car is not found.
    this._stopBrokerScanPool();
    this._scanFound = null;
    this._scanHoldUntil = 0;
    // Pin before touching the socket: a close/failed attempt must not drop the
    // user's choice, and a probe round must retry this broker first.
    try { pinBroker(target); } catch {}
    this.brokerIndex = Math.max(0, this.brokers.findIndex(b => b.id === target.id));
    this._emergencyPaused = false;
    this._userClosed = false;
    this._sync.reset();
    this._brokerSyncAt = 0;
    const already = this.connected && this.activeBroker && this.activeBroker.id === target.id;
    try { __ccLogTr('broker', 'force_begin', { target: __ccBrokerTr(target), already, wait_ack: o.waitAck !== false, timeout_ms: Number(o.timeoutMs) || 8000 }); } catch { /* logging only */ }
    try {
      if (!already) await this._openBroker(target);
      else this._maybeBrokerSync(true);
    } catch (e) {
      try { __ccLogTr('broker', 'force_failed', { target: __ccBrokerTr(target), error: e?.message || String(e) }); } catch { /* logging only */ }
      this._noteBrokerFailure(target);
      this._planFailover(target);
      // Keep the manual selection visible even though the connect failed.
      try { pinBroker(target); } catch {}
      return { ok: false, confirmed: false, pending: false, error: 'connect_failed', message: e?.message || String(e), broker: target };
    }
    if (this.noBrokerSync) {
      return { ok: true, confirmed: false, pending: false, message: 'Брокер выбран (синхронизация списка отключена)', broker: target };
    }
    const ack = o.waitAck === false ? null : await this._waitBrokerSyncAck(Number(o.timeoutMs) || 8000);
    const hu = String(this._lastHuActiveKey || '').trim();
    const huNote = ack === true || !hu ? '' : ` (ГУ: ${hu})`;
    return {
      ok: true,
      confirmed: ack === true,
      pending: ack !== true,
      message: ack === true
        ? `Брокер ${target.name || target.host} выбран и подтверждён ГУ`
        : `Брокер ${target.name || target.host} выбран; ГУ не подтвердил переключение${huNote} — синхронизация ожидается`,
      broker: target,
    };
  }

  /** Public: quarantine the current broker and fail over at once. */
  quarantineActiveBroker(reason = 'untrusted') {
    return this.quarantineBrokerAndNotify(this.activeBroker || this.brokers[this.brokerIndex] || null, reason);
  }

  /** Public: quarantine a specific broker (object or id/host), send the
      encrypted `broker_quarantine` to the HU over the working broker and fail
      over. Returns true when the quarantine was queued. */
  quarantineBrokerAndNotify(brokerOrId = null, reason = 'untrusted') {
    const wanted = brokerOrId && typeof brokerOrId === 'object'
      ? normalizeBrokers([brokerOrId])[0] || null
      : null;
    const key = brokerOrId && typeof brokerOrId !== 'object' ? String(brokerOrId) : '';
    const target = wanted
      || (key ? this.brokers.find(b => b.id === key || b.host === key) : null)
      || this.activeBroker || this.brokers[this.brokerIndex] || null;
    if (!target) return false;
    this._quarantine = {
      broker: target, reason: String(reason || 'untrusted'),
      reqIds: new Set(), acked: false, lastSentAt: 0,
    };
    // Dispatch -> _attachBrokerListener cycles off the blocked broker and
    // schedules broker_sync; _maybeSendQuarantine publishes broker_quarantine
    // on the working broker until the HU ACKs it.
    quarantineBroker(target, reason);
    return true;
  }

  _closeCurrentClient() {
    this._clearSilentProbe();
    const c = this.client;
    this.client = null;
    this._brokerReady = false;
    // The old client is gone (switch/failure/pause): never leave a stale
    // connected=true behind after a failed _openBroker (broker_sync would
    // publish into a dead client).
    this.connected = false;
    // Deliberate close (switch / failure / pause): the old broker is no longer
    // live, but the saved selection stays for the next connect/restart.
    this.activeBroker = null;
    try { setLiveBroker(null); } catch {}
    if (c) { try { c.close(); } catch {} }
  }

  _onClientStatus(attempt, broker, s, d) {
    // Connection generation: callbacks from a socket superseded by a newer
    // _openBroker/_close attempt must never touch the current state.
    if (attempt !== this._attemptSeq) {
      try { __ccLogTr('broker', 'client_status_stale', { broker: __ccBrokerTr(broker), status: s, detail: String(d == null ? '' : d).slice(0, 200), attempt, current_attempt: this._attemptSeq }); } catch { /* logging only */ }
      return;
    }
    try {
      __ccLogTr('broker', 'client_status', {
        broker: __ccBrokerTr(broker), status: s, detail: String(d == null ? '' : d).slice(0, 200),
        attempt, ready: !!this._brokerReady, connected: !!this.connected, online: !!this.online,
      });
    } catch { /* logging only */ }
    if (s === 'connected') {
      this.connected = true;
      this._brokerReady = true;
      this._subscribedAt = Date.now();
      this.brokerFailures.delete(broker.id);
      this.activeBroker = broker;
      try { setLiveBroker(broker); } catch {}
      this._emitStatus('connecting', `Брокер ${broker.name || broker.host} доступен, ждём автомобиль`);
      return;
    }
    if (s === 'closed' || s === 'error') {
      if (!this._brokerReady) return; // initial attempt is handled by connect()
      this.connected = false;
      this.online = false;
      this._lost = true;
      this.activeBroker = null;
      this._lastBrokerFailure = { id: broker && broker.id ? String(broker.id) : '', at: Date.now(), message: String(d || s || '') };
      try { setLiveBroker(null); } catch {} // keep the saved preference
      this._notifyBrokerStatusChanged();
      this._callConfirmHook('handleDisconnect', d || 'mqtt_close');
      this._failPending('MQTT-соединение потеряно: команда не подтверждена');
      this._emitStatus(s === 'error' ? 'lost' : 'closed', d);
      this._noteBrokerFailure(broker);
      this._planFailover(broker);
      // The main link is gone: listen on every broker again in parallel.
      this._scanHoldUntil = 0;
      this._maybeStartBrokerScanPool();
      return;
    }
    this._emitStatus('connecting', d || s);
  }

  async _openBroker(broker, budgetMs = 0) {
    // Re-entrancy guard: post-open hooks publish commands synchronously while
    // this open is still finishing; they must never hop/close the new client.
    this._openingBroker = (Number(this._openingBroker) || 0) + 1;
    this._openingBrokerId = broker && broker.id ? String(broker.id) : '';
    this._notifyBrokerStatusChanged();
    try {
      return await this._openBrokerImpl(broker, budgetMs);
    } catch (e) {
      this._lastBrokerFailure = { id: broker && broker.id ? String(broker.id) : '', at: Date.now(), message: String((e && e.message) || e || '') };
      throw e;
    } finally {
      this._openingBroker = Math.max(0, (Number(this._openingBroker) || 1) - 1);
      if (this._openingBroker === 0) this._openingBrokerId = '';
      this._notifyBrokerStatusChanged();
    }
  }

  async _openBrokerImpl(broker, budgetMs = 0) {
    if (this._userClosed) {
      try { __ccLogTr('broker', 'open_aborted', { reason: 'user_closed', broker: __ccBrokerTr(broker) }); } catch { /* logging only */ }
      throw new Error('MQTT отключён пользователем');
    }
    if (isBrokerBlocked(broker)) {
      try { __ccLogTr('broker', 'open_aborted', { reason: 'blocked', broker: __ccBrokerTr(broker) }); } catch { /* logging only */ }
      throw new Error('Брокер заблокирован: ' + (broker?.host || ''));
    }
    // 5.71 (audit P0-3): fail closed instead of connecting with an empty or
    // raw-secret password. The HU derives its password the same way.
    if (!this.password || !this.ks) {
      try { __ccLogTr('broker', 'open_aborted', { reason: 'no_v4_keys', broker: __ccBrokerTr(broker) }); } catch { /* logging only */ }
      throw new Error('MQTT v4: канал не готов — привяжите телефон заново (нет ключа канала)');
    }
    // Invalidate handlers of the previous client before closing it.
    const attempt = ++this._attemptSeq;
    const __openAt = Date.now();
    try { __ccLogTr('broker', 'open_begin', { from: __ccBrokerTr(this.activeBroker), to: __ccBrokerTr(broker), attempt, budget_ms: budgetMs || 0 }); } catch { /* logging only */ }
    this._closeCurrentClient();
    this._failPending('Смена брокера: команда не подтверждена');
    const bi = this.brokers.findIndex(b => b.id === broker.id);
    if (bi >= 0) this.brokerIndex = bi;
    this.url = brokerWsUrl(broker);
    this._emitStatus('connecting', `${broker.name || broker.host}: ${this.url}`);
    const openMs = brokerWsTimeoutMs(broker, 'open');
    const connackMs = brokerWsTimeoutMs(broker, 'connack');
    const client = new MqttWsClient({
      url: this.url,
      clientId: 'cc-web-' + uid().slice(0, 8),
      username: this.username,
      password: this.password,
      wsOpenTimeoutMs: budgetMs > 0 ? Math.max(3000, Math.min(openMs, budgetMs)) : openMs,
      connackTimeoutMs: budgetMs > 0 ? Math.max(3000, Math.min(connackMs, budgetMs)) : connackMs,
      // Failover is owned here, not by the MQTT client.
      autoReconnect: false,
      onStatus: (s, d) => this._onClientStatus(attempt, broker, s, d),
      onMessage: (topic, payload, meta) => this._onMessage(topic, payload, meta),
      onError: () => {},
    });
    this.client = client;
    await client.connect();
    if (!client.connected || attempt !== this._attemptSeq || this._userClosed) throw new Error('MQTT: попытка подключения отменена');
    this._brokerReady = true;
    this.connected = true;
    this.brokerFailures.delete(broker.id);
    this._subscribedAt = Date.now();
    // 4.99: the main broker is sticky and persisted on every successful open
    // (CONNACK), not only after the car answers; pinned flag is untouched.
    this.activeBroker = broker;
    this._lastBrokerFailure = null;
    try { setLiveBroker(broker); } catch {}
    try { rememberBroker(broker); } catch {}
    this._notifyBrokerStatusChanged();
    this._resetMainFailover();
    // Rate limit for the scan pool: at most one main switch per 5 s.
    this._lastBrokerSwitchAt = Date.now();
    this._clearBrokerFeedRetry();
    // Retained data from another broker must not be shown as this broker's
    // fresh state: reset online tracking and let the freshness check decide.
    this._resetVehicleTracking();
    // The silent-probe grace is measured from this moment, not from an old
    // lastSeenAt: a fresh socket deserves a full stale window first.
    this._linkStartedAt = Date.now();
    if (!this._wakeOnly) {
      // 4.87: quick resume with the same list & recent ACK keeps the acked state;
      // first connect / list change / pending / long absence resets and resends.
      if (!this._shouldKeepSyncAck()) this._sync.reset(); // new connection: broker_sync will be sent again
      // ACKs are published QoS1 by the HU: subscribing at QoS0 silently
      // downgraded delivery to at-most-once and lost confirmations on a flaky link.
      ['state', 'ack', 'status', 'cmd/res'].forEach(t => client.subscribe(this.topic(t), (t === 'state' || t === 'ack' || t === 'cmd/res') ? 1 : 0));
      this._startFreshCheck();
      this._callConfirmHook('handleReconnect');
      try { this.appHooks.rollingGate?.onReconnect?.(); } catch {}
      this._maybeProvisionRolling();
      // Send immediately on every connect (not gated on HU state), retry until ACK.
      this._maybeBrokerSync();
      this._maybeSendQuarantine();
      this._maybeSendResetSecurity();
      this._maybeSendSecurityIntent();
      if (this._foreground) {
        this._startPresenceTimer();
        try { this._sendPresenceTick('connected'); } catch { /* logging only */ }
      }
      // 4.99: auto mode always listens to all OTHER brokers (sticky main stays).
      this._maybeStartBrokerScanPool();
    }
    try { __ccLogTr('broker', 'open_ok', { broker: __ccBrokerTr(broker), attempt, elapsed_ms: Date.now() - __openAt }); } catch { /* logging only */ }
    return client;
  }

  /* ---------------- E2E payloads ---------------- */

  _canE2E() { return !!this.ks; }

  _warnE2E(message, err) {
    const text = message + (err?.message ? ': ' + err.message : '');
    if (this._e2eWarned === text) return;
    this._e2eWarned = text;
    try { __ccLogTr('mqtt', 'decode_error', { message: String(message || ''), error: err?.message || (err ? String(err) : ''), broker: __ccBrokerTr(this.activeBroker) }); } catch { /* logging only */ }
    this.emitLog({ ts: Date.now(), action: 'e2e', ok: false, message: text, direction: 'in' });
  }

  /** v4 E2E encrypt (phone -> HU = "cmd" / p2h by default). */
  async encryptPayload(plaintext, suffix = 'cmd', direction = 'p2h') {
    if (!this._canE2E()) throw v4Error('BAD_KEYSET', 'E2E v4: канал не готов (нужна привязка v4)');
    return e2eEncryptV4(this.ks, suffix, direction, String(plaintext));
  }

  /** v4 E2E decrypt with AAD bound to topic suffix + direction (h2p). */
  async decryptPayload(payload, suffix = 'state', direction = 'h2p') {
    const text = typeof payload === 'string' ? payload : JSON.stringify(payload);
    const cls = classifyPayload(text);
    if (cls.kind === 'envelope') {
      if (!this._canE2E()) throw v4Error('BAD_KEYSET', 'E2E v4: канал не готов');
      return e2eDecryptV4(this.ks, suffix, direction, cls.json);
    }
    if (cls.kind === 'plaintext') return text; // helper only: MQTT handler is strict
    if (cls.kind === 'v2-envelope') throw v4Error('V2_REJECTED', 'E2E v2 не поддерживается — нужна привязка v4');
    throw new Error(cls.kind === 'invalid-envelope' ? 'E2E: некорректный конверт' : 'E2E: payload не JSON');
  }

  /* ---------------- Broker sync to HU ---------------- */

  /**
   * Broker advertised as preferred_active_id in broker_sync. While a silent
   * probe is running nothing is advertised: the HU must not chase the phone
   * from broker to broker before the car is found. Once the car answered, the
   * broker it answered on wins - even over a manual pin, otherwise the HU
   * would be sent back and the working link lost.
   */
  _syncTargetBroker() {
    if (this.vehicleSeen && this.activeBroker) return this.activeBroker;
    if (this._silentProbeActive) return null;
    // FIX-BROKER-HOP (4.89): advertise the broker the phone is actually on,
    // not the stale saved preference. After an auto-switch the main link is
    // already on the new broker while vehicleSeen is still false; sending the
    // old preference made the HU move away to the old broker while the phone
    // stayed on the new one (endless broker ping-pong until both coincided).
    return this.activeBroker || getPreferredBroker() || getActiveBroker();
  }

  /**
   * 4.87: true only when the current broker list already equals a recent ACK
   * and no sync is pending - a quick background/resume reconnect then skips the
   * redundant broker_sync. Cold start, list change, unacked sync and absence
   * longer than RESUME_SYNC_MAX_AGE_MS keep the old reset+send behavior.
   * 4.89: also require the same target broker as the ACKed sync; a reconnect
   * on another broker (auto-switch / pin) must always resend broker_sync so
   * the HU is told where the phone is listening now.
   */
  _hydrateSyncAck() {
    if (this._sync.ackedHash || this._lastSyncAckAt) return;
    try {
      const a = getBrokerAck();
      if (!a || typeof a !== 'object') return;
      const at = Number(a.at) || 0;
      const hash = String(a.hash || '');
      if (!(at > 0) || !hash) return;
      this._sync.ackedHash = hash;
      this._sync.ackedEpoch = Number(a.epoch) || 0;
      this._lastSyncAckAt = at;
      this._lastSyncAckBrokerKey = String(a.target || '');
    } catch { /* ignore */ }
  }

  _shouldKeepSyncAck() {
    try {
      this._hydrateSyncAck();
      // Drain fix: an unchanged broker list + unchanged target broker does not
      // resend the 2 KB broker_sync on a quick reconnect (persisted across
      // clients). 4.97: restore the 10-minute age bound — an old ACK must not
      // suppress broker_sync forever.
      if (!this._lastSyncAckAt) return false;
      if (Date.now() - this._lastSyncAckAt > RESUME_SYNC_MAX_AGE_MS) return false;
      if (this._sync.pending) return false;
      const usableNow = getUsableBrokers();
      if (!usableNow.length) return false;
      const chkNow = validateBrokers(usableNow.map(({ url, ...b }) => b), { min: 1, max: 8 });
      const hashNow = chkNow && chkNow.ok ? brokersHash(chkNow.brokers) : '';
      if (!(hashNow && this._sync.ackedHash === hashNow)) return false;
      const target = this._syncTargetBroker();
      const targetKey = target ? String(target.id || target.host || '') : '';
      if (this._lastSyncAckBrokerKey) return targetKey === this._lastSyncAckBrokerKey;
      return !targetKey; // no ACKed target recorded: skip only when no broker is active
    } catch { return false; }
  }

  _maybeBrokerSync(force = false) {
    // Paused after a trimmed QR: skip both the automatic and the retry send.
    if (this.noBrokerSync) { this._clearBrokerSyncTimer(); return; }
    // Not gated on HU state: sync immediately after connect and periodically
    // until an encrypted ACK arrives.
    if (!this.connected || this._userClosed) return;
    const usable = getUsableBrokers();
    if (!usable.length) return;
    // `url` overrides are a local connection detail and are never synced.
    const check = validateBrokers(usable.map(({ url, ...b }) => b), { min: 1, max: 8 });
    if (!check.ok) {
      this._warnE2E('Список брокеров не отправлен: ' + (check.errors[0] || 'некорректный список'));
      return;
    }
    const hash = brokersHash(check.brokers);
    const now = Date.now();
    const epoch = getBrokersEpoch();
    const live = this.onlineNow();
    // Keep updated_at >= epoch (HU parseEpoch prefers updated_at).
    const sendAt = this._brokerSyncAt || Math.max(epoch, now);
    // Offline HU: one pending broker_sync per connection/list, never a 30 s
    // resend loop into the persistent session queue. Once the car is online
    // again the normal period applies.
    if (force && !live && this._sync.pending && this._sync.pendingHash === hash) return;
    if (!force && !this._sync.shouldSend(hash, now, live ? BROKER_SYNC_INTERVAL_MS : Infinity)) return;
    if (force && hash === this._sync.ackedHash) return;
    // One req_id per pending list: resends are deduped by the HU.
    if (!this._sync.lastReqId || this._sync.pendingHash !== hash) this._sync.lastReqId = uid();
    const reqId = this._sync.lastReqId;
    this._sync.onSent(hash, reqId, now, epoch);
    const syncPayload = brokerSyncPayload(check.brokers, sendAt, epoch);
    const syncTarget = this._syncTargetBroker();
    if (syncTarget) {
      syncPayload.preferred_active_id = String(syncTarget.id || '');
      syncPayload.preferred_host = String(syncTarget.host || '');
    } else {
      delete syncPayload.preferred_active_id;
      delete syncPayload.preferred_host;
    }
    this._publish('broker_sync', syncPayload, reqId)
      .then(() => {
        this.emitLog({ ts: Date.now(), action: 'broker_sync', ok: null, message: `Список брокеров отправлен на ГУ (${check.brokers.length}, epoch ${epoch})`, direction: 'out', reqId });
      })
      .catch(e => {
        this.emitLog({ ts: Date.now(), action: 'broker_sync', ok: false, message: 'Не отправлен список брокеров: ' + e.message, direction: 'out', reqId });
      });
    this._scheduleBrokerSync();
  }

  _scheduleBrokerSync() {
    if (this._syncTimer || this._userClosed || this.noBrokerSync) return;
    this._syncTimer = setTimeout(() => {
      this._syncTimer = null;
      if (!this.connected || this.noBrokerSync) return;
      // An unacked list after several rounds: keep resending, never hop main.
      if (this._sync.pending) {
        this._syncMisses = (this._syncMisses || 0) + 1;
        // FIX-AUTO-BROKER: an unacked broker_sync never moves the main client.
        // Auto-select ON: the parallel scan pool finds the HU and moves main
        // once to the broker with a live signal. Auto-select OFF: the manually
        // chosen broker stays (no automatic reset to another broker).
        // Quarantine and list replacement still cycle via _cycleAfterQuarantine().
        if (this._syncMisses >= 3) this._syncMisses = 0;
      } else {
        this._syncMisses = 0;
      }
      this._maybeBrokerSync(true);
    }, BROKER_SYNC_INTERVAL_MS);
  }

  _clearBrokerSyncTimer() {
    if (this._syncTimer) clearTimeout(this._syncTimer);
    this._syncTimer = null;
  }

  /** Wait (bounded) for the next broker_sync ACK after a forced sync. */
  _waitBrokerSyncAck(timeoutMs = 8000) {
    if (this._sync.ackedHash && this._sync.ackedHash === brokersHash(getUsableBrokers())) {
      return Promise.resolve(true);
    }
    return new Promise(resolve => {
      let timer = null;
      const waiter = ok => {
        if (timer) clearTimeout(timer);
        const i = this._syncWaiters.indexOf(waiter);
        if (i >= 0) this._syncWaiters.splice(i, 1);
        resolve(ok === true);
      };
      timer = setTimeout(() => waiter(false), Math.max(1000, Number(timeoutMs) || 8000));
      if (timer && typeof timer.unref === 'function') timer.unref();
      this._syncWaiters.push(waiter);
    });
  }

  _resolveSyncWaiters(ok) {
    const waiters = this._syncWaiters.splice(0);
    for (const fn of waiters) { try { fn(ok === true); } catch {} }
  }

  _onBrokerSyncAck(j, reqId) {
    const epoch = j?.epoch != null ? Number(j.epoch) : null;
    const ok = j?.ok !== false && j?.ack !== false;
    if (!this._sync.onAck(reqId, ok, epoch)) return;
    if (!ok) {
      this._resolveSyncWaiters(false);
      // HU rejection may carry the epoch it actually knows (epoch reconciliation).
      if (Number.isFinite(epoch) && epoch > 0) {
        this._brokerSyncAt = epoch;
        reconcileBrokersEpoch(epoch);
      }
      this._sync.lastReqId = ''; // next attempt must not hit HU dedup cache
      this._scheduleBrokerSync();
      this.emitLog({ ts: Date.now(), action: 'broker_sync', ok: false, message: 'ГУ отклонил список брокеров' + (j?.error ? ': ' + j.error : ''), direction: 'in', reqId });
      return;
    }
    // An ok ACK is not proof that the preferred broker was applied: the HU
    // also reports its active/quarantined brokers in the same ACK.
    const huBlocked = Array.isArray(j?.blocked)
      ? j.blocked.map(x => String(x ?? '').trim()).filter(Boolean) : [];
    const huActiveObj = j?.active && typeof j.active === 'object' ? j.active
      : (typeof j?.active === 'string' ? { id: j.active } : null);
    const huActiveKey = huActiveObj ? String(huActiveObj.id || huActiveObj.host || '').trim() : '';
    const huTarget = String(j?.switch_to || '').trim() || huActiveKey;
    this._lastHuActiveKey = huActiveKey;
    this._lastHuBlocked = huBlocked;
    const mine = this._syncTargetBroker();
    const mineKey = mine ? String(mine.id || mine.host || '').trim() : '';
    const targetIsMine = !huTarget || !mineKey
      || huTarget.toLowerCase() === mineKey.toLowerCase()
      || (huActiveObj && mine
        && String(huActiveObj.host || '').toLowerCase() === String(mine.host || '').toLowerCase());
    if (huBlocked.length) {
      // The HU still quarantines brokers: this ACK must not lift the local alert.
      this._resolveSyncWaiters(false);
      this.emitLog({
        ts: Date.now(), action: 'broker_sync', ok: false, direction: 'in', reqId,
        message: `ГУ держит карантин: ${huBlocked.join(', ')} — нажмите «Сбросить безопасность»`,
      });
      return;
    }
    if (!targetIsMine) {
      // The list was accepted, but the HU kept another active broker.
      this._resolveSyncWaiters(false);
      this.emitLog({
        ts: Date.now(), action: 'broker_sync', ok: false, direction: 'in', reqId,
        message: `ГУ остался на брокере ${huActiveKey || '?'}: выбор не применён`,
      });
      return;
    }
    this._resolveSyncWaiters(true);
    this._brokerSyncAt = 0;
    this._clearBrokerSyncTimer();
    this._lastSyncAckAt = Date.now();
    const ackTarget = mine || this.activeBroker;
    this._lastSyncAckBrokerKey = ackTarget ? String(ackTarget.id || ackTarget.host || '') : '';
    persistBrokerAck(this._sync.ackedEpoch, this._sync.ackedHash, this._lastSyncAckBrokerKey);
    // The alert clears only when the replacement version is synced and the
    // active broker is trusted (markBrokerSyncAck enforces both).
    if (this._sync.ackedHash === brokersHash(getUsableBrokers())) {
      markBrokerSyncAck(this._sync.ackedEpoch, epoch || 0);
    }
    this.emitLog({ ts: Date.now(), action: 'broker_sync', ok: true, message: 'ГУ подтвердил список брокеров', direction: 'in', reqId });
  }

  _maybeSendQuarantine(force = false) {
    const q = this._quarantine;
    if (!q.broker || q.acked || !this.connected || this._userClosed) return;
    const now = Date.now();
    if (!force && q.reqIds.size && now - q.lastSentAt < BROKER_SYNC_INTERVAL_MS) return;
    // Reuse one req_id across retries: the HU dedups and the request stays
    // idempotent (same rate-limit bucket for this broker).
    let reqId = q.reqId || '';
    if (!reqId) { reqId = uid(); q.reqId = reqId; }
    q.reqIds.add(reqId);
    q.lastSentAt = now;
    this._publish('broker_quarantine', {
      broker_id: q.broker.id,
      host: q.broker.host,
      reason: q.reason || 'untrusted',
      ts: now,
    }, reqId)
      .then(() => this.emitLog({ ts: Date.now(), action: 'broker_quarantine', ok: null, message: `Карантин ${q.broker.host} отправлен на ГУ`, direction: 'out', reqId }))
      .catch(e => this.emitLog({ ts: Date.now(), action: 'broker_quarantine', ok: false, message: 'Карантин не отправлен: ' + e.message, direction: 'out', reqId }));
    this._scheduleQuarantineRetry();
  }

  _scheduleQuarantineRetry() {
    if (this._quarantineTimer || this._userClosed || this._quarantine.acked) return;
    this._quarantineTimer = setTimeout(() => {
      this._quarantineTimer = null;
      this._maybeSendQuarantine(true);
    }, BROKER_SYNC_INTERVAL_MS);
  }

  _clearQuarantineTimer() {
    if (this._quarantineTimer) clearTimeout(this._quarantineTimer);
    this._quarantineTimer = null;
  }

  _onBrokerQuarantineAck(j, reqId) {
    const q = this._quarantine;
    if (!q.broker || !q.reqIds.has(String(reqId))) return false;
    const ok = j?.ok !== false && j?.ack !== false;
    if (!ok) {
      q.reqIds.delete(String(reqId));
      this.emitLog({ ts: Date.now(), action: 'broker_quarantine', ok: false, message: 'ГУ отклонил карантин брокера' + (j?.error ? ': ' + j.error : ''), direction: 'in', reqId });
      return true;
    }
    q.acked = true;
    q.reqIds.clear();
    this._clearQuarantineTimer();
    // A quarantine ACK alone does NOT clear the security alert (QA-06):
    // the replacement list version must be confirmed by broker_sync/state.
    this.emitLog({ ts: Date.now(), action: 'broker_quarantine', ok: true, message: 'ГУ подтвердил карантин брокера', direction: 'in', reqId });
    return true;
  }

  /** Clear the alert when the HU confirms a new brokers_version or reports an
      active broker different from the quarantined one. */
  _noteHuSecurity(src, live) {
    if (!live || !src || typeof src !== 'object') return;
    // HU state is an envelope {ts, state:{...}}: security_alert /
    // quarantined_brokers / broker live inside `state`. Unwrap it here so every
    // caller (state, ACK with nested state, status) sees the same flat view;
    // a flat object (tests, status) is used as is.
    const nested = src.state && typeof src.state === 'object' && !Array.isArray(src.state) ? src.state : null;
    const m = nested ? { ...src, ...nested } : src;
    // The version the HU merely *reports* is not proof: adopting it here (and
    // marking it as synced) used to self-fulfill the alert-clear check. Only a
    // real broker_sync ACK with a matching list hash clears the alert.
    const ab = m.active_broker ?? m.broker;
    const obj = ab && typeof ab === 'object' ? ab : {};
    // HU state carries broker:{name,host,index,total} without an id: fall back
    // to host, otherwise the active-changed comparison below never fires.
    let huActive = String(m.broker_id ?? obj.id ?? '').trim();
    if (!huActive) huActive = String(m.broker_host ?? obj.host ?? (typeof ab === 'string' ? ab : '')).trim();
    if (huActive && this._quarantine.broker && huActive !== this._quarantine.broker.id) {
      // Active changed, but clearing still requires the synced version above.
      this.huBroker = { ...(this.huBroker || {}), active: huActive };
    }
    const alert = m.security_alert && typeof m.security_alert === 'object' ? m.security_alert : null;
    const huReason = String(alert?.reason || m.reason || m.error || '').trim();
    // Only an explicit "rolling is off" gate suppresses; a missing gate is
    // fail-closed (the alert may be real tamper evidence).
    const gate = this._rollingGate();
    const rollingOff = !!gate && !this._rollingEnabled(gate);
    const rollingReason = /rolling|epoch|rollback|renew|tamper|stale_(mode_)?rev/i.test(
      huReason + ' ' + String(alert?.code || alert?.error || alert?.message || alert?.detail || ''));
    if (rollingOff && rollingReason) {
      // Rolling is off on the phone: a rolling/epoch/rollback alert is a
      // leftover desync, not tamper evidence. Never quarantine the broker for
      // it; ask the HU once (throttled) to reset its security state instead.
      this.emitLog({
        ts: Date.now(), action: 'security_alert', ok: null, direction: 'in',
        message: 'Rolling отключён: rolling-алерт ГУ проигнорирован (' + (huReason || 'rolling') + ')',
      });
      if (alert && alert.active === true) this._maybeAutoResetSecurity(huReason);
      return;
    }
    const suspects = [];
    const addSuspect = value => {
      if (Array.isArray(value)) { for (const x of value) if (x) suspects.push(x); }
      else if (value) suspects.push(value);
    };
    addSuspect(m.untrusted_broker);
    addSuspect(m.broker_quarantine);
    addSuspect(alert?.broker);
    addSuspect(m.quarantined_brokers);
    for (const suspect of suspects) {
      const raw = typeof suspect === 'string' ? { id: suspect } : suspect;
      if (!raw || typeof raw !== 'object' || (!raw.id && !raw.host)) continue;
      const b = normalizeBrokers([{
        id: raw.id || raw.host,
        name: raw.name || '',
        host: raw.host || raw.id,
        ws_port: raw.ws_port || 443,
        ws_path: raw.ws_path || '/mqtt',
      }])[0];
      if (b && !isBrokerBlocked(b)) quarantineBroker(b, huReason || 'hu_reported');
    }
  }

  /** Rolling disabled + HU still alerts: one throttled tokenless reset_security
      so the HU can drop the stale rolling/quarantine state. Never loops faster
      than ROLLING_RESET_THROTTLE_MS. */
  _maybeAutoResetSecurity(reason) {
    const now = Date.now();
    if (this._lastAutoResetAt && now - this._lastAutoResetAt < ROLLING_RESET_THROTTLE_MS) return false;
    this._lastAutoResetAt = now;
    this._publish('reset_security', { ts: now, reason: String(reason || 'rolling_alert').slice(0, 80) })
      .then(() => this.emitLog({
        ts: Date.now(), action: 'reset_security', ok: null, direction: 'out',
        message: 'Rolling отключён: отправлен reset_security для очистки состояния ГУ',
      }))
      .catch(e => this.emitLog({
        ts: Date.now(), action: 'reset_security', ok: false, direction: 'out',
        message: 'reset_security не отправлен: ' + e.message,
      }));
    return true;
  }

  /** HU-reported broker hint from a live state/status message. */
  _noteHuBroker(j, s, suffix) {
    const src = { ...(j && typeof j === 'object' ? j : {}), ...(s && typeof s === 'object' ? s : {}) };
    const ab = src.active_broker ?? src.broker;
    const obj = ab && typeof ab === 'object' ? ab : {};
    const id = String(src.broker_id ?? obj.id ?? (typeof ab === 'string' ? ab : '') ?? '').trim();
    const host = String(src.broker_host ?? obj.host ?? src.mqtt_host ?? '').trim();
    const url = String(src.broker_url ?? obj.url ?? src.mqtt_url ?? '').trim();
    const name = String(src.broker_name ?? obj.name ?? '').trim();
    if (!id && !host && !url) return;
    const prev = this.huBroker && typeof this.huBroker === 'object' ? this.huBroker : {};
    // Merge non-empty fields only: a later id-only hint must not blank the
    // known host/url (which would disable HU-broker command routing).
    const next = {
      id: id || prev.id || '',
      host: host || prev.host || '',
      url: url || prev.url || '',
      name: name || prev.name || '',
      source: suffix || prev.source || '',
      at: Date.now(),
    };
    const changed = next.id !== (prev.id || '') || next.host !== (prev.host || '') || next.url !== (prev.url || '');
    this.huBroker = next;
    if (changed) {
      try { setHuActiveBroker(next); } catch {}
    }
    // Персист: после рестарта телефона при спящей ГУ адрес брокера ГУ неизвестен,
    // и cmd уходил на автовыбранный брокер мимо ГУ (sleep_solve/agent_21b).
    // Write throttle: live state arrives every 5 s; only persist on change or
    // once per 30 s instead of hammering localStorage.
    const now = next.at;
    if (changed || now - (Number(this._lastHuBrokerPersistAt) || 0) > 30000) {
      this._lastHuBrokerPersistAt = now;
      try { localStorage.setItem('changan.huBroker.v1', JSON.stringify(next)); } catch {}
    }
  }

  /** Ordered broker list + current/HU broker, for UI status exposure. */
  brokerStatus() {
    const status = getBrokerStatus('transport');
    return {
      ...status,
      active: this.activeBroker ? { ...this.activeBroker } : status.active,
      activeIndex: this.activeBroker ? this.brokerIndex : status.activeIndex,
      failures: Array.from(this.brokerFailures.entries()).map(([id, f]) => ({ id, ...f })),
      hu: this.huBroker || status.hu,
      scan: this._scanPool ? { active: true, brokers: this._scanPool.openCount } : { active: false, brokers: 0 },
    };
  }

  _onMessage(topic, payload, meta = {}) {
    // Decryption is async; a queue keeps state/ack messages in arrival order.
    this._rxQueue = this._rxQueue
      .then(() => this._handleMessage(topic, payload, meta))
      .catch(e => this._warnE2E('Ошибка обработки MQTT-сообщения', e));
  }

  async _handleMessage(topic, payload, meta = {}) {
    const secondary = meta.secondary === true;
    const text = typeof payload === 'string' ? payload : String(payload ?? '');
    const suffix = v4TopicSuffix(topic);
    // Strict E2E v4: every MQTT payload must be a valid v4 envelope with AAD
    // bound to this topic/direction/epoch. Plaintext and v2 envelopes are rejected.
    // Listener pool already decrypted/validated its message: accept parsed.
    const hasParsed = secondary && meta.parsed && typeof meta.parsed === 'object';
    const strict = !hasParsed;
    const cls = classifyPayload(text);
    let j = hasParsed ? meta.parsed : (cls.json || null);
    if (hasParsed) {
      // already decrypted and shape-checked by BrokerScanPool
    } else if (cls.kind === 'envelope') {
      try {
        j = JSON.parse(await this.decryptPayload(text, suffix, 'h2p'));
      } catch (e) {
        try { __ccLogTr('mqtt', 'decrypt_fail', { topic, suffix, chars: text.length, error: e?.message || String(e), broker: __ccBrokerTr(this.activeBroker) }); } catch { /* logging only */ }
        this._warnE2E('Не удалось расшифровать MQTT-сообщение', e);
        return;
      }
    } else if (strict) {
      try { __ccLogTr('mqtt', 'payload_rejected', { topic, suffix, kind: cls.kind, reason: cls.kind === 'plaintext' ? 'plaintext_not_allowed' : 'invalid_envelope', chars: text.length }); } catch { /* logging only */ }
      if (cls.kind === 'plaintext') this._warnE2E('Отклонено незашифрованное MQTT-сообщение (v4 требует E2E)');
      else if (cls.kind === 'v2-envelope') this._warnE2E('Отклонён конверт v2: нужна привязка v4');
      else if (cls.kind === 'invalid-envelope') this._warnE2E('Отклонён некорректный E2E-конверт v4');
      return;
    } else if (!j) {
      return;
    }
    if (!j || typeof j !== 'object' || Array.isArray(j)) {
      try { __ccLogTr('mqtt', 'payload_rejected', { topic, suffix, reason: 'not_an_object', chars: text.length }); } catch { /* logging only */ }
      return;
    }
    // Topic binding: a captured envelope re-published on another topic must
    // not be dispatched as that topic's payload (no AAD, so check the shape).
    const shape = this._validateTopicPayload(topic, suffix, j);
    if (!shape.ok) {
      try { __ccLogTr('mqtt', 'shape_rejected', { topic, suffix, reason: shape.reason }); } catch { /* logging only */ }
      this._warnE2E('MQTT payload отклонён: ' + shape.reason); return;
    }
    // v4 ACK signature (if present) must verify with k_ack: wrong sig is rejected.
    if ((suffix === 'ack' || suffix === 'cmd/res') && j && typeof j.sig === 'string' && j.sig && this.ks) {
      const rid = j.req_id || j.requestId || '';
      const status = j.status != null ? j.status : (j.result != null ? j.result : '');
      if (!verifyAckSig(this.ks, rid, status, j.ts, j.sig)) {
        try { __ccLogTr('mqtt', 'ack_sig_rejected', { topic, req_id: rid }); } catch { /* logging only */ }
        return;
      }
    }
    // A retained snapshot is delivered with retain=1 on SUBSCRIBE; live
    // publications have retain=0 even if the HU published them with retain.
    // Fall back to the burst heuristic when the broker does not provide it.
    // Secondary pool messages are only delivered after its live/retained check.
    const live = secondary ? true
      : meta.retain === true ? false
      : meta.retain === false ? true
      : Date.now() - (this._subscribedAt || 0) > RETAINED_BURST_MS;
    // P3-1: "live" relaxes only the 40 s freshness window, never accepts an
    // old payload: ts must still be present and not older than 60 s.
    const fresh = ts => this._isFresh(ts)
      || (live && Number(ts) > 0 && Date.now() - Number(ts) <= LIVE_MSG_MAX_AGE_MS);
    if (suffix === 'state' || topic.endsWith('/state')) {
      const s = j.state && typeof j.state === 'object' && !Array.isArray(j.state) ? j.state : j;
      if (!s || typeof s !== 'object' || Array.isArray(s)) return;
      const ts = payloadTs(j, s);
      if (secondary) {
        // 5.75: secondary listener state uses its own per-broker seq/dedupe
        // trackers and NEVER writes main _lastSeqByBoot/_emittedStateKeys/
        // _lastEmittedStateTs (the main link must accept live snapshots even
        // if a pool listener already saw the same boot_id/seq).
        const secBroker = String((this._scanHint && this._scanHint.brokerId) || meta.brokerId || meta.brokerHost || 'secondary');
        if (j.boot_id && j.seq != null && !this._noteSecondarySeq(secBroker, j.boot_id, j.seq)) {
          try { __ccLogTr('state', 'discarded', { reason: 'secondary_seq_stale', topic, boot_id: j.boot_id, seq: j.seq, ts: ts || 0, listener: secBroker }); } catch { /* logging only */ }
          return;
        }
        try {
          __ccLogTr('mqtt', 'state_rx', {
            topic, suffix, live, ts: ts || 0, age_ms: ts ? Date.now() - ts : null,
            boot_id: j.boot_id || '', seq: j.seq ?? null, sleeping: j.sleeping === true,
            keys: Object.keys(s).slice(0, 70), state: s, broker: __ccBrokerTr(this.activeBroker), secondary: true,
          });
        } catch { /* logging only */ }
        if (!fresh(ts)) {
          try { __ccLogTr('state', 'discarded', { reason: 'stale_ts', topic, ts: ts || 0, age_ms: ts ? Date.now() - ts : null, live, secondary: true }); } catch { /* logging only */ }
          return;
        }
        if (!this._acceptSecondaryState(j, ts)) {
          try { __ccLogTr('state', 'discarded', { reason: 'secondary_duplicate', topic, ts: ts || 0, boot_id: j.boot_id || '', seq: j.seq ?? null, listener: secBroker }); } catch { /* logging only */ }
          return;
        }
        const secFp = this._scanSwitchFingerprint(j, ts);
        if (secFp) {
          if (!this._secondaryFpBroker) this._secondaryFpBroker = new Map();
          this._secondaryFpBroker.set(secFp, secBroker);
          while (this._secondaryFpBroker.size > 128) this._secondaryFpBroker.delete(this._secondaryFpBroker.keys().next().value);
        }
        // 5.01: live state from a parallel listener on another broker is merged
        // into the app state ONLY (read-only): no sticky-main switch, no wake
        // target, no rolling/security hooks, no outbound publications, no main
        // offline/sleep bookkeeping.
        this.emitState(s, { secondary: true });
        return;
      }
      // seq/boot_id: main link tracker (secondary listeners never touch it).
      if (j.boot_id && j.seq != null) {
        if (!this._noteSeq(j.boot_id, j.seq)) {
          try { __ccLogTr('state', 'discarded', { reason: 'seq_stale', topic, boot_id: j.boot_id, seq: j.seq, ts: payloadTs(j, s) || 0, live }); } catch { /* logging only */ }
          return;
        }
      }
      try {
        __ccLogTr('mqtt', 'state_rx', {
          topic, suffix, live, ts: ts || 0, age_ms: ts ? Date.now() - ts : null,
          boot_id: j.boot_id || '', seq: j.seq ?? null, sleeping: j.sleeping === true,
          keys: Object.keys(s).slice(0, 70), state: s, broker: __ccBrokerTr(this.activeBroker),
        });
      } catch { /* logging only */ }
      if (!fresh(ts)) {
        try { __ccLogTr('state', 'discarded', { reason: 'stale_ts', topic, ts: ts || 0, age_ms: ts ? Date.now() - ts : null, live, broker: __ccBrokerTr(this.activeBroker) }); } catch { /* logging only */ }
        if (!secondary) this._markStale(ts);
        return;
      }
      // 5.01 audit: symmetric dedupe for main link and ACK snapshots.
      if (!this._acceptStateEmission(j, ts)) {
        try { __ccLogTr('state', 'discarded', { reason: 'duplicate', topic, ts: ts || 0, boot_id: j.boot_id || '', seq: j.seq ?? null, live }); } catch { /* logging only */ }
        return;
      }
      // Зажигание из state: сон не снимаем от check-in state спящей машины (PH-2).
      // HU: ignition_on/engine_on boolean, engine.ignition = 1..5 (3/4/5 = ACC/ON/START).
      const ignCode = s.engine ? Number(s.engine.ignition) : NaN;
      const rpmVal = s.engine && s.engine.rpm != null ? Number(s.engine.rpm) : Number(s.rpm);
      const rpmKnown = Number.isFinite(rpmVal);
      const ignOn = s.ignition_on === true || s.engine_on === true
        || (Number.isFinite(ignCode) && ignCode >= 3 && ignCode <= 5)
        || (rpmKnown && rpmVal > 10);
      // P2-1: engine_on/rpm>10 are full-fledged run evidence (no ignition field
      // needed) and take priority over an OFF/unknown ignition.
      const hasRunField = typeof s.ignition_on === 'boolean' || Number.isFinite(ignCode)
        || typeof s.engine_on === 'boolean' || rpmKnown;
      if (hasRunField) this.lastStateIgnition = ignOn;
      const sleepingNow = j.sleeping === true || s.sleeping === true;
      const stateOfflineNow = j.online === false || s.online === false;
      const keepAsleep = (this.carAsleep || sleepingNow) && !ignOn;
      const blockOnline = stateOfflineNow || keepAsleep;
      // HU 1.53+: state несёт sleeping-флаг — спящая машина не «просыпается» от данных.
      if (sleepingNow && !ignOn) {
        const wasAsleep = this.carAsleep;
        const wasOnline = this.online;
        this.carAsleep = true;
        this.lastKnownSleeping = true;
        this.online = false;
        this._lost = true;
        try { this._rollingGate()?.setCarAsleep?.(true); } catch {}
        if (!wasAsleep || wasOnline) this._emitStatus('asleep', 'Машина спит: зажигание выключено');
        this._persistSleepCtx();
        if (wasOnline) this._wakePresenceOnLoss();
      } else if (stateOfflineNow) {
        const wasOnline = this.online;
        this.online = false;
        this._lost = true;
        this._emitStatus('offline', 'Автомобиль не в сети');
        if (wasOnline) this._wakePresenceOnLoss();
      }
      // Only live messages may update the HU-reported broker: retained
      // snapshots on another broker must not override the current one.
      // Update it BEFORE _touchVehicle so broker_sync uses the fresh address.
      if (live) this._noteHuBroker(j, s, suffix);
      this._touchVehicle(ts, { keepAsleep: blockOnline });
      this._persistSleepCtx();
      this.emitState(s);
      this._noteHuSecurity(j, live);
      this._noteRollingState(s, live);
      this._noteSecurityModeRev(this._ackModeRev(s));
      try { this._maybeSendResetSecurity(); } catch {}
    } else if (suffix === 'ack' || topic.endsWith('/cmd/res')) {
      const s = j.state && typeof j.state === 'object' && !Array.isArray(j.state) ? j.state : null;
      const ts = payloadTs(j, s);
      const freshState = s && fresh(ts) ? s : null;
      const rid = j.req_id || j.requestId || j.id;
      const correlatedNow = !!(rid && (this.pending.has(rid) || this._sentPayloads.has(String(rid))));
      if (fresh(ts)) {
        if (!secondary) this._touchVehicle(ts);
        // ACK wake must also clear the persisted asleep flag (R4 P2-2).
        if (!secondary) this._persistSleepCtx();
      } else if (correlatedNow) {
        // PH2-10: a correlated ACK without a fresh ts is still proof that the
        // HU is awake and executed the command: clear sleep/offline now.
        if (!secondary) { this._touchVehicle(ts || Date.now()); this._persistSleepCtx(); }
      }
      // 5.01 audit: secondary listener ACK is read-only: resolve the pending
      // request + merge its state, but NEVER run broker/rolling/security/
      // confirm hooks that can publish/reset/schedule anything on main.
      if (!secondary) {
        if (rid) this._onBrokerSyncAck(j, rid);
        if (rid) this._onBrokerQuarantineAck(j, rid);
        this._handleRollingAck(j, rid || '');
        this._noteSecurityModeRev(this._ackModeRev(j));
        try { const hc = this._ackConfirmModeEnabled(j); if (hc != null) this._reconcileHuConfirmMode(hc, 'ack'); } catch {}
        this._onSecurityIntentAck(j, rid || '', live);
        this._callConfirmHook('handleIncomingAck', j);
      }
      const correlated = !!(rid && this.pending.has(rid));
      try {
        __ccLogTr('cmd', 'ack_rx', {
          topic, suffix, req_id: rid || '', cmd: j.cmd || j.action || '',
          ok: j.ok, confirmed: j.confirmed, pending: j.pending, error: j.error || j.code || '',
          result: j.result || '', correlated, correlated_sent: correlatedNow, fresh_state: !!freshState,
          live, ts: ts || 0, mode_rev: j.mode_rev ?? null, broker: __ccBrokerTr(this.activeBroker),
        });
      } catch { /* logging only */ }
      if (!correlated && rid && this._sentPayloads.has(String(rid))) {
        try { __ccLogTr('cmd', 'ack_after_timeout', { req_id: rid, action: j.cmd || j.action || '', ok: j.ok, confirmed: j.confirmed, pending: j.pending, error: j.error || j.code || '' }); } catch { /* logging only */ }
        // Late/cached final ACK after timeout: keep it bounded for the retry.
        const r = ackResult(j, freshState);
        if (r.confirmed === true || r.ok === false) {
          this._cacheAck(rid, j, freshState);
        } else if (j && (j.camera_quad === true || j.chunk_idx != null || j.chunk != null)) {
          // Chunk/summary raced ahead of the waiter (_waitAck replays it).
          this._bufferEarlyAck(rid, j, freshState);
        }
      }
      if (correlated) {
        const p = this.pending.get(rid);
        // camera_quad: summary/chunk/final ACK reassembly (MQTT E2E only).
        if (p && CAM_ACTIONS.has(p.action)) {
          const chunkState = this._acceptChunk(p, j);
          if (chunkState === 'wait') {
            try { __ccLogTr('cmd', 'cam_chunk_wait', { req_id: rid, action: p.action, chunk_idx: j.chunk_idx ?? j.chunk ?? null, total: p.chunkTotal || 0, got: p.chunks?.size || 0, bytes: p.chunkBytes || 0 }); } catch { /* logging only */ }
            clearTimeout(p.timer);
            if (typeof p.onTimeout === 'function') p.timer = setTimeout(p.onTimeout, CAM_TIMEOUT_MS);
            return;
          }
          if (chunkState === 'aborted') {
            try { __ccLogTr('cmd', 'cam_chunk_abort', { req_id: rid, action: p.action, error: j.error || j.code || '', chunk_idx: j.chunk_idx ?? j.chunk ?? null }); } catch { /* logging only */ }
            return;
          }
        }
        if (!secondary && rid && typeof this.rollingCode.check === 'function') {
          try {
            const next = this.rollingCode.check(j, { reqId: rid, action: p.action });
            // Only a real token string may go to rolling_code (never an index).
            if (next && typeof next === 'object' && typeof next.next === 'string') this.rollingCode.code = next.next;
            else if (typeof next === 'string') this.rollingCode.code = next;
          } catch {}
        }
        // Never report success without this matching (encrypted) ACK.
        let result = ackResult(j, freshState);
        // camera_quad_get ACKs are normal responses: confirmed:true without an
        // explicit ok is still a completed request, not a pending command.
        if (p.action === 'camera_quad_get' || j.camera_quad_get === true) result = this._camGetResult(j, freshState);
        // need_renew/out_of_window rejections set the gate's early-renew flag:
        // start renewal now instead of waiting for the next reconnect.
        // Secondary listener ACKs never trigger rolling renew/publications.
        if (!secondary && result.ok === false) { try { this._maybeTriggerRollingRenew(); } catch {} }
        if (result.ok === false) {
          clearTimeout(p.timer);
          this.pending.delete(rid);
          this._clearChunks(p);
          const ackErr = new Error(result.message || 'ГУ отклонил команду');
          ackErr.code = String(j.error || j.code || 'ack_error');
          if (result.retryable === true) ackErr.retryable = true;
          if (j.mode_rev != null) ackErr.mode_rev = j.mode_rev;
          const raMs = Number(j.retry_after_ms ?? j.retryAfterMs ?? j.retry_after);
          if (Number.isFinite(raMs) && raMs > 0) ackErr.retryAfterMs = Math.floor(raMs);
          try { __ccLogTr('cmd', 'ack_error', { req_id: rid, action: p.action, code: ackErr.code, message: ackErr.message, retry_after_ms: ackErr.retryAfterMs || null, elapsed_ms: Date.now() - (this._sentPayloads.get(String(rid))?.at || Date.now()) }); } catch { /* logging only */ }
          p.reject(ackErr);
        } else if (result.confirmed === true) {
          clearTimeout(p.timer);
          this.pending.delete(rid);
          this._clearChunks(p);
          try { __ccLogTr('cmd', 'ack_ok', { req_id: rid, action: p.action, message: result.message || '', has_state: !!result.state, elapsed_ms: Date.now() - (this._sentPayloads.get(String(rid))?.at || Date.now()) }); } catch { /* logging only */ }
          p.resolve(result);
        } else if (result.pending === true) {
          // Keep the request alive; UI is told it is pending, never success.
          // The rearm is deadline-bounded: a HU that answers pending forever
          // cannot extend the wait past MAX_CMD_WAIT_MS.
          if (typeof p.onTimeout === 'function') {
            this._armAckTimer(p, p.ackTimeoutMs || ackTimeoutMsFor(p.action, p.params));
          }
          try { __ccLogTr('cmd', 'ack_pending', { req_id: rid, action: p.action, message: result.message || '', ack_timeout_ms: p.ackTimeoutMs || 0, deadline_in_ms: p.deadline ? Math.max(0, p.deadline - Date.now()) : null }); } catch { /* logging only */ }
          this.emitLog({ ts: Date.now(), action: p.action || 'ack', ok: null, pending: true, message: result.message || 'Ожидание подтверждения ГУ', direction: 'in', reqId: rid });
        } else if (result.delivered === true) {
          // 4.95: local ok:true ACK without confirmed: delivered; do not reject
          // as retryable and do not resend. State is emitted below as usual.
          clearTimeout(p.timer);
          this.pending.delete(rid);
          this._clearChunks(p);
          try { __ccLogTr('cmd', 'ack_delivered', { req_id: rid, action: p.action, message: result.message || '', has_state: !!result.state, local: result.local === true, elapsed_ms: Date.now() - (this._sentPayloads.get(String(rid))?.at || Date.now()) }); } catch { /* logging only */ }
          p.resolve(result);
        } else if (p.assembledB64 && j.image_b64) {
          // Final ACK without confirmed:true but with the fully reassembled
          // image: the validated image is the success criterion in the UI.
          clearTimeout(p.timer);
          this.pending.delete(rid);
          const out = { ...result, ok: true, pending: false, raw: j, image_b64: j.image_b64 };
          this._clearChunks(p);
          try { __ccLogTr('cmd', 'ack_ok', { req_id: rid, action: p.action, message: result.message || '', has_state: !!result.state, assembled_image: true, elapsed_ms: Date.now() - (this._sentPayloads.get(String(rid))?.at || Date.now()) }); } catch { /* logging only */ }
          p.resolve(out);
        } else {
          clearTimeout(p.timer);
          this.pending.delete(rid);
          this._clearChunks(p);
          try { __ccLogTr('cmd', 'ack_unconfirmed', { req_id: rid, action: p.action, message: result.message || '', result: result.result || '', ok: result.ok }); } catch { /* logging only */ }
          p.reject(this._retryableError(result.message || 'ГУ не подтвердил выполнение', rid, p.action, p.params, 'unconfirmed'));
        }
      }
      // Ignore acks for other req_ids (and stale retained ones) instead of
      // applying their state as current.
      if (freshState && (correlated || j.cmd === 'get_state' || j.action === 'get_state')) {
        const __fts = payloadTs(j, freshState);
        // 5.75: secondary ACK snapshots use their own dedupe tracker and never
        // poison the main link's seq/state trackers.
        if (secondary) {
          if (this._acceptSecondaryState({ ...j, ...freshState }, __fts)) {
            this.emitState(freshState, { secondary: true });
          }
        } else if (this._acceptStateEmission({ ...j, ...freshState }, __fts)) {
          this.emitState(freshState, null);
        }
      }
      if (!secondary && live) this._noteHuBroker(j, freshState, suffix);
      // ACK carries its snapshot in `state`: merge it so security fields are seen
      // (main only: secondary ACK must never trigger security/quarantine work).
      if (!secondary) this._noteHuSecurity(freshState ? { ...j, ...freshState } : j, live);
    } else if (suffix === 'status') {
      const ts = payloadTs(j);
      try {
        __ccLogTr('mqtt', 'status_rx', {
          topic, ts: ts || 0, age_ms: ts ? Date.now() - ts : null, online: j.online,
          sleeping: j.sleeping === true, reason: j.reason || '', live, seq: j.seq ?? null,
          boot_id: j.boot_id || '', e2e: j.e2e || null, broker: __ccBrokerTr(this.activeBroker),
        });
      } catch { /* logging only */ }
      if (j.boot_id && j.seq != null) {
        if (!this._noteSeq(j.boot_id, j.seq)) {
          try { __ccLogTr('state', 'discarded', { reason: 'seq_stale', kind: 'status', topic, boot_id: j.boot_id, seq: j.seq, ts: ts || 0 }); } catch { /* logging only */ }
          return;
        }
      }
      // P3-2: E2E status is updated only after the seq/boot replay check.
      this.lastStatusE2e = (j.e2e && typeof j.e2e === 'object') ? j.e2e : (j.e2e === true ? { active: true } : null);
      this.lastStatusAt = Date.now();
      if (j.online === false || j.sleeping === true) {
        // Retained will (no ts) or an old session's will can arrive right
        // after a fresh state. Recent live state/status wins; never flip
        // offline solely because of a retained stale will.
        const recentLive = this.onlineNow();
        if ((!ts || !this._isFresh(ts)) && recentLive) {
          try { __ccLogTr('state', 'discarded', { reason: 'retained_will_recent_live', kind: 'status', ts: ts || 0, live }); } catch { /* logging only */ }
          return;
        }
        const reason = String(j.reason || '').toLowerCase();
        if (j.sleeping === true || j.ipo === true || reason === 'ipo' || reason === 'sleep'
            || reason === 'will_sleep' || reason === 'hold_pause' || reason === 'ign_off') {
          // P2-2: a sleeping marker is accepted only if its ts is fresh and
          // NEWER than the last known vehicle state (or sleepctx restored ts).
          // An old retained marker from a past boot must never put the phone
          // to sleep over fresher known data.
          const lastTs = Number(this.lastVehicleTs) || 0;
          if (!ts) {
            if (lastTs > 0 || recentLive) return; // untimestamped old will cannot override known data
          } else {
            if (!this._isFresh(ts)) return;
            if (lastTs > 0 && Number(ts) <= lastTs) return;
          }
          // HU is powered down on purpose (ignition off / IPO): honest sleeping
          // state, not a broker failure, alarm or endless offline error.
          // will_sleep — подсказка: верим только если последнее зажигание не ON.
          if (reason === 'will_sleep' && this.lastStateIgnition === true) {
            this._applyOffline('Автомобиль недоступен (возможно, спит)');
            return;
          }
          if (live) this._noteHuBroker(j, null, suffix);
          this._applyAsleep(ts);
          return;
        }
        if (this.online && Date.now() - this.lastSeenAt < LWT_GRACE_MS) {
          this._scheduleOfflineCheck();
          return;
        }
        this._applyOffline('Автомобиль недоступен (возможно, спит)');
        return;
      }
      if (!fresh(ts)) {
        try { __ccLogTr('state', 'discarded', { reason: 'stale_ts', kind: 'status', ts: ts || 0, age_ms: ts ? Date.now() - ts : null, live }); } catch { /* logging only */ }
        this._markStale(ts); return;
      }
      // No extra 'connected' here: _touchVehicle -> _markVehicle already emits
      // it once on the lost -> online transition.
      if (live) this._noteHuBroker(j, null, suffix);
      this._touchVehicle(ts);
      this._persistSleepCtx();
      this._noteHuSecurity(j, live);
    } else if (suffix === 'license') {
      this.emitLog({ ts: Date.now(), action: 'license', ok: true, message: 'Лицензия обновлена', direction: 'in' });
    }
  }

  /** Reject cross-topic replays: each topic has its own expected payload shape. */
  _validateTopicPayload(topic, suffix, j) {
    if (suffix === 'license') return { ok: true };
    if (j && j.v != null && Number(j.v) !== 4) return { ok: false, reason: 'чужой протокол (не v4)' };
    if (j && j.cid != null && this.ks && String(j.cid).toLowerCase() !== this.ks.cid) return { ok: false, reason: 'чужой cid' };
    if (j && j.e != null && this.ks && Number(j.e) !== this.ks.epoch) return { ok: false, reason: 'чужой epoch' };
    const isState = suffix === 'state' || topic.endsWith('/state');
    const isAck = suffix === 'ack' || suffix === 'cmd/res' || topic.endsWith('/cmd/res');
    const isStatus = suffix === 'status';
    const ACKISH = ['req_id', 'requestId', 'cmd', 'action', 'ok', 'ack', 'confirmed', 'pending', 'success', 'result', 'error'];
    if (isState) {
      const s = j?.state;
      if (!s || typeof s !== 'object' || Array.isArray(s)) return { ok: false, reason: 'state без объекта state' };
      if (j.id != null || ACKISH.some(k => j[k] != null)) return { ok: false, reason: 'ACK-подобный payload на state' };
      if (!payloadTs(j, s)) return { ok: false, reason: 'state без ts' };
      return { ok: true };
    }
    if (isAck) {
      const rid = j?.req_id || j?.requestId; // no generic id fallback
      if (!rid) return { ok: false, reason: 'ack без req_id' };
      if (['cmd', 'result', 'error', 'ok', 'ack', 'confirmed', 'pending', 'success'].every(k => j[k] == null)) {
        return { ok: false, reason: 'ack без cmd/result/error' };
      }
      return { ok: true };
    }
    if (isStatus) {
      if (typeof j?.online !== 'boolean') return { ok: false, reason: 'status без boolean online' };
      if (j.req_id != null || j.cmd != null || j.result != null || j.ok != null) return { ok: false, reason: 'ACK-подобный payload на status' };
      return { ok: true };
    }
    return { ok: false, reason: 'неизвестный topic: ' + suffix };
  }

  async disconnect() {
    this._userClosed = true;
    this._stopPresenceTimer();
    this._attemptSeq++;
    this._clearSilentProbe();
    this._stopBrokerScanPool();
    this._detachBrokerListener();
    this._clearBrokerSyncTimer();
    this._clearQuarantineTimer();
    this._clearRollingProvisionTimer();
    this._clearSecurityIntentTimer();
    this._clearBrokerFeedRetry();
    if (this._failoverTimer) { clearTimeout(this._failoverTimer); this._failoverTimer = null; }
    this._stopFreshCheck();
    if (this._lwtTimer) { clearTimeout(this._lwtTimer); this._lwtTimer = null; }
    this._failPending('MQTT отключён: команда не подтверждена');
    try { this._callConfirmHook('handleDisconnect', 'user_disconnect'); } catch {}
    this._closeCurrentClient();
    this.connected = false;
    this.online = false;
    this.activeBroker = null;
    try { setLiveBroker(null); } catch {} // disconnect keeps the saved choice
    this.emitStatus('closed', 'by user');
  }

  /**
   * Resume after background/doze/lock screen: the WebView froze JS timers and
   * the socket may be half-open. Reuse the link only when it is genuinely
   * alive; otherwise reopen the broker the car used through the normal
   * _openBroker path (fresh tracking, no failover/probe race, no stale
   * pending command). Never resends an old command by itself.
   */
  async resume() {
    if (this._userClosed || this._emergencyPaused) return false;
    if (this._failoverTimer) { clearTimeout(this._failoverTimer); this._failoverTimer = null; }
    const rxFresh = this.client?.lastRxAt && Date.now() - this.client.lastRxAt < 20000;
    if (this.client?.connected && rxFresh) {
      this._startFreshCheck();
      if (this.onlineNow()) this._emitStatus('connected', this.url);
      else {
        // Socket is up but the car is silent: keep it, remember we are lost so
        // the next real state re-asserts 'connected', and search other brokers
        // only after a full stale window on this resumed link.
        this._lost = true;
        this._linkStartedAt = Date.now();
        this._scheduleSilentProbe(1500);
      }
      // 4.99: auto mode listens to all other brokers even while main is live.
      this._maybeStartBrokerScanPool();
      // Live link: ordinary poll (presence keeps the HU awake). Silent link:
      // one-shot presence instead of a periodic storm.
      if (this.onlineNow()) this._autoPollState(true);
      else this.presencePing('resume');
      this._maybeSendSecurityIntent();
      return true;
    }
    this._clearSilentProbe();
    this._silentProbeTries = 0;
    this._failPending('Возобновление после сна: команда не подтверждена');
    // The saved selection is the first candidate (manual choice or the broker
    // the car last answered on). 4.99: never jump to the HU-reported broker in
    // auto mode: the last main server is sticky.
    const saved = getPreferredBroker();
    const savedB = saved
      ? this.brokers.find(b => (b.id === saved.id || b.host === saved.host) && !isBrokerBlocked(b))
      : null;
    // FIX-AUTO-BROKER: with auto-select OFF resume only the saved/chosen broker.
    const chosen = savedB || this.brokers[this.brokerIndex];
    const target = savedB || this.activeBroker || chosen;
    if (!target) return false;
    this._attemptSeq++;
    this._closeCurrentClient();
    this._resetVehicleTracking();
    this._lastStatusKey = '';
    this._subscribedAt = 0;
    try {
      await this._openBroker(target);
    } catch (e) {
      try { __ccLogTr('broker', 'failover_open_failed', { broker: __ccBrokerTr(target), error: e?.message || String(e), auto_broker_select: !!this.autoBrokerSelect }); } catch { /* logging only */ }
      this._planFailover(target);
      return false;
    }
    // Foreground/resume presence: one get_state waits for the HU check-in.
    if (!this.onlineNow()) this.presencePing('resume');
    this._maybeStartBrokerScanPool();
    return true;
  }

  async ping() {
    if (!this.connected || !this.client?.connected) throw new Error('MQTT не подключён');
    // `online` is only a cached flag; after app/WebView resume it may still be
    // true while the last vehicle message is minutes old. Check receipt time.
    if (!this.onlineNow()) {
      // Do not just fail: ask the HU over the live connection first.
      this._autoPollState(true);
      throw new Error('Автомобиль не в сети: данные устарели');
    }
    // Half-open socket: no inbound bytes for longer than two keepalives.
    const idle = this.client.lastRxAt ? Date.now() - this.client.lastRxAt : 0;
    if (idle > 20000) throw new Error('MQTT-соединение не отвечает');
    return { ok: true, message: 'MQTT подключён' };
  }

  async getState() {
    await this._publish('get_state', {});
    // Do not hand the last known snapshot to the UI as if it were current.
    return this.onlineNow() ? this.state : {};
  }

  async _publish(action, params = {}, reqId = uid(), opts = {}) {
    // 5.40: internal publishes (rolling_provision/rolling_renew/set_security)
    // must pass the same license gate as user commands.
    if (!licenseAllows(action)) {
      const err = new Error('Требуется активация лицензии');
      err.code = 'license_required';
      throw err;
    }
    const cmd = cmdName(action);
    // Адресация cmd на брокер ГУ (sleep_solve/agent_21b): если машина молчит здесь,
    // а её брокер известен — переходим туда сразу, не дожидаясь silent probe.
    if (!this._wakeOnly) {
      try { await this._ensureHuBrokerForCmd(cmd); } catch {}
    }
    const ts = Date.now();
    const payload = {
      ...params,
      req_id: reqId,
      cmd,
      action,
      params,
      token: this.token,
      vehicle_id: this.vehicleId,
      channel_id: this.id,
      ts,
    };
    const rid = await this._publishObject(payload, opts);
    // Renewal must start when the rolling index crosses 800, not only on a
    // reconnect/HU-ahead/retry timer. Guarded by pendingRenew (no recursion:
    // the nested rolling_renew publish sees pendingRenew set).
    try { this._maybeTriggerRollingRenew(); } catch {}
    return rid;
  }

  /** Start rolling renewal once the gate needs it (index >= 800 / resync). */
  _maybeTriggerRollingRenew() {
    if (this._wakeOnly) return false;
    const gate = this._rollingGate();
    if (!gate || !this._rollingEnabled(gate)) return false;
    if (this._rollingRevoked(gate)) return false; // revocation: no renewal retries
    if (gate.pendingRenew) return false; // already in flight: no recursion
    if (!this.connected || this._userClosed) return false;
    let need = false;
    try { need = !!gate.needsRenew?.(); } catch { need = false; }
    if (!need) return false;
    return this._maybeProvisionRolling(true);
  }

  /**
   * 4.99-fix: NEVER move the main link to the HU-reported broker.
   * Auto mode is sticky to the last server; manual mode must honor the
   * selected/chosen broker even after a restart (pinned is not persisted) or
   * after unchecking auto. Manual connect goes through forceBroker(), and a
   * dead main link is retried on the same chosen broker by _planFailover().
   */
  async _ensureHuBrokerForCmd(cmd) {
    return false;
  }

  /** Command envelope lifetime: 10 min for read-only/informational commands,
      35 s for control/actuator commands (30 s presence). */
  _cmdExpiryMs(cmd) {
    const cname = cmdName(cmd);
    if (LONG_EXPIRY_COMMANDS.includes(cname)) return 600000;
    return cname === 'presence' ? 30000 : 35000;
  }

  /** Sign + encrypt + publish one already-built command object.
      opts.qos=0: fire-and-forget QoS0 (no PUBACK wait, no queue, no sent cache);
      opts.once=true: one QoS1 publish without retry. */
  async _publishObject(payloadIn = {}, opts = {}) {
    if (!this.client?.connected) throw new Error('MQTT не подключён');
    const reqId = String(payloadIn.req_id || payloadIn.requestId || uid());
    const cmd = String(payloadIn.cmd || payloadIn.action || '');
    // 5.40: last-line license gate for every MQTT publish (including internal
    // rolling/security packets and confirm-gate sends).
    if (!licenseAllows(cmd)) {
      const err = new Error('Требуется активация лицензии');
      err.code = 'license_required';
      throw err;
    }
    const cname0 = cmdName(cmd);
    const qos = opts.qos === 0 ? 0
      : opts.qos === 1 ? 1
        : (cname0 === 'presence' ? 0 : 1);
    const isWakeHu = cmdName(cmd) === 'wake_hu';
    if (isWakeHu) {
      // wake_hu owns the wake: suppress parallel wake presence bursts/retries.
      const wakeAt = Date.now();
      this._lastWakeHuAt = wakeAt;
      this._wakePresenceSuppressUntil = Math.max(this._wakePresenceSuppressUntil || 0, wakeAt + WAKE_HU_DEDUPE_MS);
      this._fastWakeTries = 0;
      this._clearFastWakeRetry();
    }
    const isPresence = cname0 === 'presence';
    const once = opts.once === true || isPresence;
    const noRemember = opts.noRemember === true || isPresence;
    const ts = Number(payloadIn.ts) || Date.now();
    if (!this.ks) throw v4Error('BAD_KEYSET', 'MQTT v4: канал не готов (нужна привязка v4)');
    const payload = {
      ...payloadIn,
      v: 4,
      cid: this.ks.cid,
      e: this.ks.epoch,
      req_id: reqId,
      cmd,
      ts,
      channel_id: this.ks.cid,
    };
    delete payload.token; // v3 pairing token is never sent in v4
    if (!payload.params || typeof payload.params !== 'object') payload.params = {};
    if (isPresence || isWakeHu || cname0 === 'get_state') {
      const bctx = __ccBatteryWakeCtx();
      if (bctx) payload.params = { ...payload.params, ...bctx };
    }
    // expires_at для persistent-очереди ГУ (clean=0): 10 мин для
    // read-only/информационных команд (LONG_EXPIRY_COMMANDS: get_state/ping/
    // sim_status/diag/ota_status/broker_sync/rolling_state). Опасные E2E-only
    // (rolling_provision/ota_update/sh_exec/file_*), управляющие и
    // set_brokers — короткий срок, чтобы отложенная доставка не исполнила
    // команду без свежего подтверждения (R3 P1-2, FIX-PH).
    if (payload.expires_at == null) {
      // Control/actuator commands: one QoS1 publish into the HU persistent
      // session, valid up to 35 s so the next 30 s check-in can deliver it.
      // No retries are sent by the phone; if it is not delivered/ACKed in
      // time, the HU rejects it as expired and never executes it later.
      payload.expires_at = ts + this._cmdExpiryMs(cmd);
    }
    const e2eOnly = E2E_ONLY_COMMANDS.includes(cmdName(cmd));
    if (!e2eOnly && this.rollingCode.code != null && payload.rolling_tok == null && payload.params.rolling_tok == null) {
      payload.rolling_code = this.rollingCode.code;
    }
    if (!e2eOnly && typeof this.rollingCode.attach === 'function') {
      this.rollingCode.attach(payload, { reqId, cmd, ts });
    }
    // The HU gate reads the token from params; mirror root-level attaches.
    for (const k of ['rolling_epoch', 'rolling_idx', 'rolling_tok']) {
      if (payload[k] != null && payload.params[k] == null) payload.params[k] = payload[k];
    }
    // v4 command signature = HMAC-SHA256(k_cmd, ChanONE-v4|cmd|cid|epoch|req_id|cmd|ts).
    payload.sig = cmdSig(this.ks, reqId, cmd, ts);
    // Strict E2E v4: always encrypt with AAD bound to cmd/p2h/cid/epoch.
    const out = await this.encryptPayload(JSON.stringify(payload), 'cmd', 'p2h');
    if (!noRemember) this._rememberSent(reqId, out, payload.action || cmd, payload.params, payload);
    try {
      __ccLogTr('cmd', 'publish', {
        req_id: reqId, cmd, action: payload.action || cmd, params: payload.params, ts, qos, once,
        expires_at: payload.expires_at, e2e_only: e2eOnly, rolling: payload.rolling_code != null || payload.rolling_idx != null,
        topic: this.topic('cmd'), bytes: typeof out === 'string' ? out.length : 0,
        broker: __ccBrokerTr(this.activeBroker), connected: !!this.connected, online: !!this.online,
      });
    } catch { /* logging only */ }
    try {
      if (qos === 0) {
        // QoS0: never wait for PUBACK, never enter the persistent session queue.
        if (typeof this.client?.publish === 'function') this.client.publish(this.topic('cmd'), out, 0);
        else throw new Error('MQTT: publish недоступен');
      } else if (once) {
        if (typeof this.client?.publishWait === 'function') await this.client.publishWait(this.topic('cmd'), out, 1, 3500);
        else this.client.publish(this.topic('cmd'), out, 1);
      } else if (typeof this.client?.publishWait === 'function') await this._publishWithPuback(this.topic('cmd'), out);
      else this.client.publish(this.topic('cmd'), out, 1);
    } catch (e) {
      try { __ccLogTr('cmd', 'publish_error', { req_id: reqId, cmd, action: payload.action || cmd, error: e?.message || String(e), elapsed_ms: Date.now() - ts }); } catch { /* logging only */ }
      throw e;
    }
    try { __ccLogTr('cmd', 'published', { req_id: reqId, cmd, action: payload.action || cmd, qos, bytes: typeof out === 'string' ? out.length : 0, elapsed_ms: Date.now() - ts }); } catch { /* logging only */ }
    return reqId;
  }

  _rememberSent(reqId, payload, action, params, plain = null) {
    const now = Date.now();
    const key = String(reqId);
    // Re-insert a re-sent req_id at the END of the Map: set() on an existing
    // key keeps its old insertion order, so the hard cap could otherwise
    // evict the entry that was just remembered (r10_03 F4 / r10_11 F11).
    if (this._sentPayloads.has(key)) this._sentPayloads.delete(key);
    this._sentPayloads.set(key, { payload, plain, action, params, at: now });
    // Rolling commands stay replayable for the 60 s TTL (phone_rolling
    // commandTtlMs), and one camera recovery can issue 64 camera_quad_get
    // sends. The old 32-entry FIFO dropped still-pending packets while the
    // gate kept saying reusePayload, so retryCommand threw.
    const CAP = 256;
    const TTL = 60000;
    const HARD = 512;
    // Protected: inside the retry TTL and either an ACK waiter is still
    // pending or the rolling gate still advertises the exact-payload retry.
    // A timed-out waiter is not terminal for phone_rolling, so waiter
    // deletion alone must not make the retry payload evictable (r9_18 F1).
    // Resolve the gate once: protectedEntry used to call it up to 512 times.
    let gate = null;
    try { gate = typeof this._rollingGate === 'function' ? this._rollingGate() : null; } catch { gate = null; }
    const protectedEntry = k => {
      const v = this._sentPayloads.get(k);
      if (!v || (now - (v.at || 0)) >= TTL) return false;
      if (this.pending && this.pending.has(k)) return true;
      try {
        const o = gate && typeof gate.commandOutcome === 'function' ? gate.commandOutcome(k) : null;
        return !!(o && (o.retryable === true || o.timedOut === true));
      } catch { return false; }
    };
    // Never evict the entry just inserted: its waiter is registered later,
    // so at the cap it used to be the first unprotected victim of its own
    // insertion (r9_03 F3).
    for (const k of this._sentPayloads.keys()) {
      if (this._sentPayloads.size <= CAP) break;
      if (k === key || protectedEntry(k)) continue;
      this._sentPayloads.delete(k);
    }
    // Absolute memory bound, even in the pathological all-protected case:
    // unprotected entries go first, then the oldest protected one.
    for (const k of this._sentPayloads.keys()) {
      if (this._sentPayloads.size <= HARD) break;
      if (k === key || protectedEntry(k)) continue;
      this._sentPayloads.delete(k);
    }
    // Absolute memory bound, even in the pathological all-protected case:
    // unprotected entries go first, then the oldest protected one. Never the
    // entry just remembered: it is the newest, so it can only be the victim
    // when it is the sole entry (impossible while size > HARD).
    while (this._sentPayloads.size > HARD) {
      let victim = null;
      for (const k of this._sentPayloads.keys()) {
        if (k !== key) { victim = k; break; }
      }
      if (victim == null) victim = this._sentPayloads.keys().next().value;
      this._sentPayloads.delete(victim);
    }
  }

  /** Rebuild a saved command envelope with a fresh ts/sig/expires_at.
      The HU answers rebooted to a command with an old ts (isOldProcessCommand)
      and asks the phone to rebuild the envelope; busy retries also need a
      fresh ts. Keeps req_id, params and rolling token. Returns false when the
      plaintext envelope was not saved. */
  async _refreshSentPayload(reqId) {
    const key = String(reqId);
    const sent = this._sentPayloads.get(key);
    if (!sent || !sent.plain || typeof sent.plain !== 'object') return false;
    if (!this.ks) return false;
    const plain = { ...sent.plain };
    const ts = Date.now();
    const cmd = String(plain.cmd || plain.action || sent.action || '');
    plain.v = 4;
    plain.cid = this.ks.cid;
    plain.e = this.ks.epoch;
    delete plain.token;
    plain.ts = ts;
    plain.expires_at = ts + this._cmdExpiryMs(cmd);
    plain.sig = cmdSig(this.ks, key, cmd, ts);
    const out = await this.encryptPayload(JSON.stringify(plain), 'cmd', 'p2h');
    sent.payload = out;
    sent.plain = plain;
    // The rebuilt envelope is fresh: age (_commandTooOld) counts from its ts,
    // not from the original send, so a retry near the 30 s TTL is not expired.
    sent.at = ts;
    sent.rebuildCount = (Number(sent.rebuildCount) || 0) + 1;
    // The old envelope's cached ACK must not be replayed for the new one.
    this._ackCache.delete(key);
    try {
      __ccLogTr('cmd', 'payload_refreshed', {
        req_id: key, cmd, action: plain.action || cmd, ts, expires_at: plain.expires_at,
        rebuild_count: sent.rebuildCount,
      });
    } catch { /* logging only */ }
    return true;
  }

  /** Publish a saved command again. After a busy/rebooted ACK the envelope is
      rebuilt with a fresh ts/sig/expires_at (bounded by MAX_BUSY_REBUILDS) and
      the HU-requested retry_after_ms delay is honored; other retries resend the
      exact same payload. */
  async _resendSavedPayload(reqId, action, params) {
    const key = String(reqId);
    const sent = this._sentPayloads.get(key);
    if (!sent) throw new Error('Нет сохранённого запроса для повтора: ' + reqId);
    const busyCode = String(sent.lastBusyCode || '').toLowerCase();
    if (busyCode === 'busy' || busyCode === 'rebooted') {
      const rebuilds = Number(sent.rebuildCount) || 0;
      if (rebuilds >= MAX_BUSY_REBUILDS) {
        this._sentPayloads.delete(key);
        try { this.appHooks.rollingGate?.failCommand?.(key, 'retry limit after ' + busyCode); } catch {}
        const err = new Error('ГУ несколько раз ответила «' + busyCode + '»: повторите команду заново');
        err.code = 'retry_limit';
        err.retryable = false;
        err.expired = true;
        err.reqId = key;
        err.action = action || sent.action;
        try { __ccLogTr('cmd', 'retry_limit', { req_id: key, action: err.action, code: busyCode, rebuilds }); } catch { /* logging only */ }
        throw err;
      }
      const waitMs = Math.min(MAX_RETRY_AFTER_MS, Math.max(0, (Number(sent.retryAt) || 0) - Date.now()));
      if (waitMs > 0) await sleep(waitMs);
      const refreshed = await this._refreshSentPayload(key);
      if (refreshed) {
        sent.lastBusyCode = '';
        sent.retryAt = 0;
        await this._publishWithPuback(this.topic('cmd'), sent.payload);
        return;
      }
    }
    await this._publishWithPuback(this.topic('cmd'), sent.payload);
  }

  /** QoS1 publish with a bounded PUBACK wait (short retry, no fixed sleep). */
  async _publishWithPuback(topic, out, tries = 2) {
    let lastErr = null;
    for (let i = 0; i < tries; i++) {
      if (!this.client?.connected) throw new Error('MQTT не подключён');
      try {
        if (typeof this.client.publishWait === 'function') await this.client.publishWait(topic, out, 1, 3500);
        else { this.client.publish(topic, out, 1); return; }
        return;
      } catch (e) {
        lastErr = e;
        try { __ccLogTr('cmd', 'puback_error', { topic, attempt: i + 1, tries, error: e?.message || String(e) }); } catch { /* logging only */ }
      }
    }
    throw lastErr || new Error('MQTT: PUBACK не получен');
  }

  _retryableError(message, reqId, action, params, code = 'not_confirmed') {
    const e = new Error(message);
    e.code = code;
    e.retryable = true;
    e.reqId = reqId;
    e.action = action;
    e.params = params;
    return e;
  }

  /** Non-retryable "too old to resend" error: the UI must stop showing pending. */
  _expiredCommandError(reqId, action, message) {
    const e = new Error(message || 'Команда устарела (тайм-аут) — повтор не отправлен');
    e.code = 'command_expired';
    e.retryable = false;
    e.expired = true;
    e.reqId = reqId;
    e.action = action;
    return e;
  }

  /** Returns an expired error (and forgets the payload) when a saved command
      is older than _maxCmdAgeMs. The HU rejects signed ts > ~30 s as stale_ts,
      so resending an old payload can only fail - never keep it pending. */
  _commandTooOld(reqId, action) {
    const key = String(reqId);
    const sent = this._sentPayloads.get(key);
    if (!sent) return null;
    const maxAge = Number(this._maxCmdAgeMs) || MAX_CMD_AGE_MS;
    const age = Date.now() - (Number(sent.at) || 0);
    if (age <= maxAge) return null;
    this._sentPayloads.delete(key);
    try { this.appHooks.rollingGate?.failCommand?.(key, 'not confirmed (команда устарела)'); } catch {}
    return this._expiredCommandError(key, action || sent.action);
  }

  /** Deadline-aware ACK timer: pending ACKs can never extend past p.deadline. */
  _armAckTimer(p, ms) {
    if (!p || typeof p.onTimeout !== 'function') return null;
    if (p.timer) clearTimeout(p.timer);
    let wait = Math.max(0, Number(ms) || 0);
    if (p.deadline) wait = Math.max(0, Math.min(wait, p.deadline - Date.now()));
    p.timer = setTimeout(p.onTimeout, wait);
    return p.timer;
  }

  /** camera_quad_get ACK: confirmed:true/pending:false is success even without ok. */
  _camGetResult(j, state) {
    const r = ackResult(j, state);
    if (j && j.camera_quad_get === true && r.ok !== false && r.confirmed !== true
        && (j.confirmed === true || (j.pending === false && (j.chunk_data != null || j.image_b64 != null || j.final === true)))) {
      return { ...r, ok: true, confirmed: true, pending: false };
    }
    return r;
  }

  /* ---------------- camera_quad chunk reassembly (MQTT E2E only) ---------------- */
  _clearChunks(p) {
    if (!p) return;
    try { p.chunks?.clear?.(); } catch {}
    p.chunkBytes = 0;
    p.chunkTotal = 0;
    p.chunkMeta = null;
    p.chunkMime = '';
    p.assembledB64 = '';
  }

  _joinChunks(p) {
    const total = Number(p?.chunkTotal) || 0;
    if (!total) return '';
    let out = '';
    for (let i = 0; i < total; i++) {
      const part = p.chunks.get(i);
      if (typeof part !== 'string') return '';
      out += part;
    }
    return out;
  }

  _mergeChunkMeta(p, j) {
    const meta = p?.chunkMeta;
    if (!meta) return;
    for (const k of ['mime', 'views', 'missing', 'partial', 'width', 'height', 'sha256', 'ts', 'message']) {
      if (j[k] == null && meta[k] != null) j[k] = meta[k];
    }
    if (j.bytes == null && meta.bytes_total != null) j.bytes = meta.bytes_total;
    if (j.bytes_total == null && j.bytes != null) j.bytes_total = j.bytes;
  }

  _abortChunks(p, message) {
    if (!p) return 'aborted';
    try { clearTimeout(p.timer); } catch {}
    try { this.pending.delete(p.reqId); } catch {}
    const total = Number(p.chunkTotal) || 0;
    const missing = [];
    for (let i = 0; i < total; i++) if (typeof p.chunks?.get?.(i) !== 'string') missing.push(i);
    const err = this._retryableError(message, p.reqId, p.action, p.params, 'bad_chunks');
    // Recovery data for camera_quad_get: the caller knows which cached
    // chunks are still missing and can fetch exactly those.
    err.chunkTotal = total;
    err.chunkMissing = missing;
    err.chunkParts = p.chunks instanceof Map ? Array.from(p.chunks.entries()) : [];
    err.chunkMime = p.chunkMime || '';
    this._clearChunks(p);
    try { p.reject(err); } catch {}
    return 'aborted';
  }

  /** Reassemble camera_quad chunk ACKs. Returns 'wait' | 'final' | 'aborted' | 'none'. */
  _acceptChunk(p, j) {
    if (!p || !j || typeof j !== 'object') return 'none';
    // camera_quad_get returns one cached chunk (or the whole image) per
    // request: it is a normal request/ACK, never a chunk stream to reassemble.
    if (p.action === 'camera_quad_get' || j.camera_quad_get === true) return 'none';
    p.chunks = p.chunks instanceof Map ? p.chunks : new Map();
    const c = j.chunk && typeof j.chunk === 'object' ? j.chunk : null;
    // Canonical HU wire shape is flat {chunk_idx, chunks, data, bytes_total, mime}
    // (CameraQuad.chunkAck); the nested/aliased forms stay accepted.
    const idxRaw = c ? (c.idx ?? c.index ?? j.chunk_idx) : (j.chunk_idx ?? j.chunk_index);
    const totalRaw = c ? (c.total ?? c.chunks ?? j.chunks ?? j.chunk_total) : (j.chunks ?? j.chunk_total ?? j.total);
    const dataRaw = c ? (c.data_b64 ?? c.data ?? j.chunk_data ?? j.data_b64) : (j.data ?? j.chunk_data ?? j.data_b64);
    const data = typeof dataRaw === 'string' ? dataRaw : '';
    const mime = String(j.mime || c?.mime || j.chunk?.mime || '').toLowerCase();
    const pendingFlag = j.pending === true || j.more === true;
    const finalFlag = j.confirmed === true || j.final === true || j.done === true;

    if (data) {
      const idx = Number(idxRaw);
      const total = Number(totalRaw);
      if (!Number.isInteger(idx) || !Number.isInteger(total)
          || idx < 0 || total <= 0 || total > CAM_MAX_CHUNKS || idx >= total) {
        return this._abortChunks(p, 'Некорректный чанк снимка');
      }
      if (!/^[A-Za-z0-9+/]+={0,2}$/.test(data)) return this._abortChunks(p, 'Повреждённые данные снимка');
      if (p.chunkTotal && p.chunkTotal !== total) return this._abortChunks(p, 'Конфликт числа чанков');
      if (p.chunkMime && mime && p.chunkMime !== mime) return this._abortChunks(p, 'Конфликт формата снимка');
      p.chunkTotal = total;
      if (mime) p.chunkMime = mime;
      const prev = p.chunks.get(idx);
      if (prev != null) {
        if (prev !== data) return this._abortChunks(p, 'Чанк снимка повторён с другими данными');
      } else {
        p.chunks.set(idx, data);
        p.chunkBytes = (p.chunkBytes || 0) + data.length;
        if (p.chunkBytes > CAM_MAX_CHUNK_B64) return this._abortChunks(p, 'Снимок слишком большой');
      }
      try {
        this.h?.onAckProgress?.({ reqId: p.reqId, idx, total, receivedB64: p.chunkBytes, bytesTotal: Number(j.bytes_total ?? j.bytes) || 0 });
      } catch {}
      if (p.chunks.size >= total) p.assembledB64 = this._joinChunks(p);
      if (finalFlag && p.assembledB64) {
        j.image_b64 = p.assembledB64;
        j.pending = false;
        this._mergeChunkMeta(p, j);
        return 'final';
      }
      return 'wait';
    }

    if (pendingFlag && totalRaw != null) {
      const total = Number(totalRaw);
      if (!Number.isInteger(total) || total <= 0 || total > CAM_MAX_CHUNKS) {
        return this._abortChunks(p, 'Некорректное число чанков');
      }
      if (p.chunkTotal && p.chunkTotal !== total) return this._abortChunks(p, 'Конфликт числа чанков');
      if (mime && p.chunkMime && p.chunkMime !== mime) return this._abortChunks(p, 'Конфликт формата снимка');
      p.chunkTotal = total;
      if (mime) p.chunkMime = mime;
      p.chunkMeta = { ...(p.chunkMeta || {}), ...j };
      try {
        this.h?.onAckProgress?.({ reqId: p.reqId, idx: -1, total, receivedB64: p.chunkBytes || 0, bytesTotal: Number(j.bytes_total ?? j.bytes) || 0 });
      } catch {}
      return 'wait';
    }

    if (finalFlag) {
      if (typeof j.image_b64 === 'string' && j.image_b64) { this._clearChunks(p); return 'none'; }
      const total = Number(j.chunks ?? j.chunk_total ?? j.total ?? p.chunkTotal ?? 0);
      // A final ACK with no image and no stored chunks can never assemble:
      // fail honestly (retryable) instead of resolving a picture-less success
      // or hanging until the 28 s timeout.
      if (!p.assembledB64 && !(p.chunks.size)) {
        // Keep the announced total for camera_quad_get recovery.
        if (Number.isInteger(total) && total > 0 && total <= CAM_MAX_CHUNKS) p.chunkTotal = total;
        if (mime && !p.chunkMime) p.chunkMime = mime;
        return this._abortChunks(p, 'Финальный ACK без данных снимка');
      }
      if (total > 0 && (p.chunks.size || 0) < total) {
        return this._abortChunks(p, total > CAM_MAX_CHUNKS ? 'Некорректное число чанков' : 'Финальный ACK пришёл до всех чанков');
      }
      if (!p.assembledB64 && p.chunks.size) p.assembledB64 = this._joinChunks(p);
      if (p.assembledB64) {
        j.image_b64 = p.assembledB64;
        j.pending = false;
        this._mergeChunkMeta(p, j);
        return 'final';
      }
    }
    return 'none';
  }

  _failPending(message) {
    try {
      if (this.pending.size) {
        __ccLogTr('cmd', 'pending_failed', {
          count: this.pending.size, message: String(message == null ? '' : message),
          pending: Array.from(this.pending.values()).slice(0, 12).map(p => ({ req_id: p.reqId || '', action: p.action || '', age_ms: p.startedAt ? Date.now() - p.startedAt : null })),
        });
      }
    } catch { /* logging only */ }
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      this._clearChunks(p);
      // Keep the request retryable: the exact payload is stored by req_id.
      try { p.reject(this._retryableError(message, p.reqId, p.action, p.params, 'disconnected')); } catch {}
    }
    this.pending.clear();
  }

  async command(action, params = {}, reqId = uid()) {
    // 5.39/5.40: license gate (defense-in-depth; doSend/TransportManager block earlier).
    if (!licenseAllows(action)) {
      return { ok: false, confirmed: false, pending: false, code: 'license_required', error: 'license_required', message: 'Требуется активация лицензии' };
    }
    params = __ccMergeBatteryCtx(action, params);
    // Broker may be connected while the car is silent. Informational/E2E-only
    // actions stay allowed (get_state refreshes the truth); actuators need a
    // car heard within the stale window.
    const infoOnly = this._isRollingReadOnly(this._rollingGate(), action)
      || action === 'wake_hu' || action === 'get_state' || action === 'ping';
    if (!this.onlineNow() && !infoOnly) {
      // Do not block a user press because the HU publishes in short windows:
      // send anyway. The HU itself enforces freshness (ts <= 30 s, expires_at
      // 10 s for control commands), so an undeliverable command fails honestly
      // and can never execute later on wake.
      this._autoPollState(true);
      this.emitLog({
        ts: Date.now(), action: cmdName(action), ok: null, direction: 'out',
        message: 'Данные устарели: команда отправлена напрямую',
      });
    }
    this._autoWireAppGates();
    // Until rolling is established, do not send rolling-protected controls.
    // Disabled rolling never blocks; a pending (unconfirmed) enable must not
    // block either - the command goes tokenless (P1-1 / P2-6).
    const rolling = this._rollingGate();
    const pendingReenable = !!(rolling && rolling._blocked && rolling._blocked.code === 'ROLLING_REENABLE_PENDING');
    if (rolling && this._rollingEnabled(rolling) && !rolling.initialized && !pendingReenable && !this._isRollingReadOnly(rolling, action)) {
      this._maybeProvisionRolling(true);
      throw this._retryableError('Rolling-коды не установлены: команда не отправлена', reqId, action, params, 'rolling_not_ready');
    }
    const gate = this.appHooks.confirmGate;
    if (gate && this._gateEnabled(gate)) {
      // 5.52: keep the caller's req_id (camera cache key / rolling dedup).
      const prepared = gate.prepare(cmdName(action), params, { reqId });
      if (prepared && prepared.req_id) {
        const rid = prepared.req_id;
        const mapGateError = e => {
          const code = e?.reason === 'disconnected' ? 'disconnected' : (e?.code || e?.reason || 'not_confirmed');
          const te = this._retryableError(
            e?.message || 'Команда не подтверждена',
            rid, action, prepared.params, code
          );
          // camera_busy is a short refusal (like ackResult's busy): keep the
          // code/retry_after_ms and let the camera controller retry once with
          // a fresh req_id/token instead of hanging in pending.
          if (String(code) === 'camera_busy') te.retryable = false;
          else if (e?.retryable === true) te.retryable = true;
          if (e?.expired === true || code === 'command_expired') { te.expired = true; te.retryable = false; }
          if (Number(e?.retryAfterMs) > 0) te.retryAfterMs = Math.floor(Number(e.retryAfterMs));
          if (Number(e?.chunkTotal) > 0) {
            te.chunkTotal = Number(e.chunkTotal);
            te.chunkMissing = Array.isArray(e.chunkMissing) ? e.chunkMissing : [];
            te.chunkParts = Array.isArray(e.chunkParts) ? e.chunkParts : [];
            te.chunkMime = e.chunkMime || '';
          }
          return te;
        };
        const wire = { ...prepared, action, params: prepared.params };
        delete wire.promise;
        const camCapture = isCameraCaptureAction(action);
        if (camCapture && prepared.promise) {
          // Heavy camera in confirm mode: after cmd_confirm the HU streams
          // summary + chunks + final ACK by the ORIGINAL req_id. Reassemble
          // them through the normal transport waiter (_acceptChunk) and use the
          // gate promise only for refusals (confirm_declined / camera_busy / TTL).
          const waiter = this._waitAck(rid, action, prepared.params);
          waiter.catch(() => {});
          prepared.promise.catch(() => {});
          try {
            await this._publishObject(wire);
          } catch (e) {
            try { const p = this.pending.get(rid); if (p) { clearTimeout(p.timer); this.pending.delete(rid); this._clearChunks(p); } } catch {}
            try { gate.release?.(rid, 'publish_failed'); } catch {}
            throw mapGateError(e);
          }
          try {
            const gateRejectOnly = prepared.promise.then(() => new Promise(() => {}));
            gateRejectOnly.catch(() => {});
            const res = await Promise.race([waiter, gateRejectOnly]);
            try { gate.release?.(rid, 'camera_waiter_done'); } catch {}
            try { if (res && res.raw) this.rollingCode.check?.({ ...res.raw, req_id: rid }, { reqId: rid, action }); } catch {}
            return res;
          } catch (e) {
            try { const p = this.pending.get(rid); if (p) { clearTimeout(p.timer); this.pending.delete(rid); this._clearChunks(p); } } catch {}
            try { gate.release?.(rid, 'camera_failed'); } catch {}
            throw mapGateError(e);
          }
        }
        if (prepared.promise) {
          prepared.promise.catch(() => {});
          try {
            await this._publishObject(wire);
          } catch (e) {
            try { gate.release?.(rid, 'publish_failed'); } catch {}
            throw mapGateError(e);
          }
          return prepared.promise.then(ack => {
            try {
              const norm = ack && typeof ack === 'object' ? { ...ack, req_id: rid } : ack;
              if (norm && typeof norm === 'object') this.rollingCode.check?.(norm, { reqId: rid, action });
            } catch {}
            return ackResult(ack, ack?.state);
          }, e => { throw mapGateError(e); });
        }
        const ridPub = await this._publishObject(wire);
        return this._awaitAckWithRetries(ridPub, action, prepared.params);
      }
    }
    // Manual retry: resend the saved payload (same req_id and rolling token);
    // after a busy/rebooted ACK the envelope is rebuilt with a fresh ts/sig.
    if (this._sentPayloads.has(String(reqId))) {
      const expired = this._commandTooOld(reqId, action);
      if (expired) throw expired;
      await this._resendSavedPayload(String(reqId), action, params);
      return this._awaitAckWithRetries(String(reqId), action, params);
    }
    const rid = await this._publish(action, params, reqId);
    return this._awaitAckWithRetries(rid, action, params);
  }

  /** Retry a not-confirmed request with its original encrypted payload. */
  async retryCommand(reqId) {
    const sent = this._sentPayloads.get(String(reqId));
    if (!sent) {
      try { __ccLogTr('cmd', 'retry_command', { req_id: reqId, ok: false, reason: 'no_saved_payload' }); } catch { /* logging only */ }
      throw new Error('Нет сохранённого запроса для повтора: ' + reqId);
    }
    const expired = this._commandTooOld(reqId, sent.action);
    if (expired) {
      try { __ccLogTr('cmd', 'retry_command', { req_id: reqId, action: sent.action, ok: false, reason: 'expired', code: expired.code }); } catch { /* logging only */ }
      throw expired;
    }
    try { __ccLogTr('cmd', 'retry_command', { req_id: reqId, action: sent.action, ok: true, age_ms: Date.now() - (Number(sent.at) || 0), max_age_ms: this._maxCmdAgeMs }); } catch { /* logging only */ }
    await this._resendSavedPayload(String(reqId), sent.action, sent.params);
    return this._awaitAckWithRetries(String(reqId), sent.action, sent.params);
  }

  async _awaitAckWithRetries(rid, action, params) {
    let lastErr = null;
    // NEVER auto-resend a command: a duplicate could start/unlock/open twice.
    // One publish only; the UI blocks the button and waits for the real ACK or
    // an honest timeout. Manual retry is a separate explicit user action.
    const maxAttempts = 0;
    try { __ccLogTr('cmd', 'ack_wait', { req_id: rid, action, retries_allowed: maxAttempts, timeout_ms: ackTimeoutMsFor(action, params), slow: isSlowCommand(action, params), auto_retry: this.autoRetry }); } catch { /* logging only */ }
    for (let attempt = 0; attempt <= maxAttempts; attempt++) {
      // Never resend a payload the HU would reject as stale_ts: stop with a
      // terminal command_expired instead of leaving the UI pending.
      const expired = this._commandTooOld(rid, action);
      if (expired) {
        try { __ccLogTr('cmd', 'expired', { req_id: rid, action, code: expired.code, reason: 'too_old_before_attempt', attempt, max_age_ms: this._maxCmdAgeMs }); } catch { /* logging only */ }
        throw expired;
      }
      try {
        return await this._waitAck(rid, action, params);
      } catch (e) {
        lastErr = e;
        // Remember a busy/rebooted refusal on the saved command: the next
        // manual retry must rebuild the envelope with a fresh ts/sig and wait
        // retry_after_ms. Any other outcome clears it (same-payload retry).
        const sentEntry = this._sentPayloads.get(String(rid));
        if (sentEntry) {
          const errCode = String(e?.code || '').toLowerCase();
          if (e?.retryable === true && (errCode === 'busy' || errCode === 'rebooted')) {
            sentEntry.lastBusyCode = errCode;
            sentEntry.retryAt = Date.now() + Math.max(0, Number(e?.retryAfterMs) || 0);
          } else {
            sentEntry.lastBusyCode = '';
            sentEntry.retryAt = 0;
          }
        }
        try {
          __ccLogTr('cmd', 'ack_failed', {
            req_id: rid, action, attempt, max_attempts: maxAttempts, code: e?.code || '', message: e?.message || '',
            retryable: !!e?.retryable, expired: !!e?.expired, elapsed_ms: this._sentPayloads.get(String(rid))?.at ? Date.now() - this._sentPayloads.get(String(rid)).at : null,
          });
        } catch { /* logging only */ }
        if (!e || e.retryable !== true || attempt >= maxAttempts) break;
        // A broken/changed link is not a missing ACK: the HU may have restarted
        // (IPO) and lost its req_id cache, so a blind resend could execute the
        // command twice. Only a silent ACK timeout is retried automatically.
        if (e.code === 'disconnected') {
          try { __ccLogTr('cmd', 'retry_skipped', { req_id: rid, action, reason: 'disconnected' }); } catch { /* logging only */ }
          break;
        }
        const sent = this._sentPayloads.get(String(rid));
        if (!sent) {
          try { __ccLogTr('cmd', 'retry_skipped', { req_id: rid, action, reason: 'no_saved_payload' }); } catch { /* logging only */ }
          break;
        }
        const expiredNow = this._commandTooOld(rid, action);
        if (expiredNow) {
          try { __ccLogTr('cmd', 'expired', { req_id: rid, action, code: expiredNow.code, reason: 'too_old_before_retry', attempt }); } catch { /* logging only */ }
          lastErr = expiredNow; break;
        }
        try {
          try { __ccLogTr('cmd', 'retry', { req_id: rid, action, next_attempt: attempt + 1, max_attempts: maxAttempts, delay_ms: this.autoRetry.delayMs || 0, age_ms: Date.now() - (Number(sent.at) || 0) }); } catch { /* logging only */ }
          await this._publishWithPuback(this.topic('cmd'), sent.payload);
        } catch (e2) {
          try { __ccLogTr('cmd', 'retry_publish_failed', { req_id: rid, action, next_attempt: attempt + 1, error: e2?.message || String(e2) }); } catch { /* logging only */ }
          lastErr = e2; break;
        }
        if (this.autoRetry.delayMs) await sleep(this.autoRetry.delayMs);
      }
    }
    throw lastErr;
  }

  _waitAck(rid, action, params) {
    // A fast/cached final ACK may have arrived before the waiter was registered.
    const key = String(rid);
    const cached = this._ackCache.get(key);
    const isCam = CAM_ACTIONS.has(action);
    const ackMs = ackTimeoutMsFor(action, params);
    try { __ccLogTr('cmd', 'ack_wait_start', { req_id: rid, action, timeout_ms: ackMs, is_cam: isCam, has_cached_ack: !!(cached && Date.now() - cached.at < 120000), pending_count: this.pending.size }); } catch { /* logging only */ }
    if (!isCam && cached && Date.now() - cached.at < 120000) {
      this._ackCache.delete(key);
      const r = ackResult(cached.ack, cached.state);
      try { __ccLogTr('cmd', 'ack_cache_hit', { req_id: rid, action, confirmed: r.confirmed === true, ok: r.ok, pending: r.pending === true, age_ms: Date.now() - cached.at }); } catch { /* logging only */ }
      if (r.confirmed === true) return Promise.resolve(r);
      if (r.ok === false) {
        // Same error shape as the live/replay paths: keep code and
        // retry_after_ms so TransportManager.send can surface them.
        const ackErr = new Error(r.message || 'ГУ отклонил команду');
        ackErr.code = String(cached.ack.error || cached.ack.code || 'ack_error');
        if (r.retryable === true) ackErr.retryable = true;
        if (cached.ack.mode_rev != null) ackErr.mode_rev = cached.ack.mode_rev;
        const raMs = Number(cached.ack.retry_after_ms ?? cached.ack.retryAfterMs ?? cached.ack.retry_after);
        if (Number.isFinite(raMs) && raMs > 0) ackErr.retryAfterMs = Math.floor(raMs);
        return Promise.reject(ackErr);
      }
      if (r.delivered === true) return Promise.resolve(r);
    }
    return new Promise((resolve, reject) => {
      const onTimeout = () => {
        this.pending.delete(rid);
        const total = Number(p.chunkTotal) || 0;
        const missing = [];
        for (let i = 0; i < total; i++) if (typeof p.chunks?.get?.(i) !== 'string') missing.push(i);
        const deadlineHit = !!(p.deadline && Date.now() >= p.deadline);
        const err = deadlineHit
          ? this._expiredCommandError(rid, action, 'Команда истекла: подтверждение не получено')
          : this._retryableError('Команда не подтверждена ГУ: ACK по req_id не получен. ГУ не ответил: машина спит или не в сети. Повторите, когда машина на связи', rid, action, params);
        err.chunkTotal = total;
        err.chunkMissing = missing;
        err.chunkParts = p.chunks instanceof Map ? Array.from(p.chunks.entries()) : [];
        err.chunkMime = p.chunkMime || '';
        try {
          __ccLogTr('cmd', 'ack_timeout', {
            req_id: rid, action, deadline_hit: deadlineHit, code: err.code, retryable: !!err.retryable,
            chunk_total: total, chunk_missing: missing.slice(0, 16), chunk_got: p.chunks instanceof Map ? p.chunks.size : 0,
            chunk_bytes: p.chunkBytes || 0, ack_timeout_ms: p.ackTimeoutMs || ackMs,
            elapsed_ms: this._sentPayloads.get(String(rid))?.at ? Date.now() - this._sentPayloads.get(String(rid)).at : null,
          });
        } catch { /* logging only */ }
        this._clearChunks(p);
        try { this.appHooks.rollingGate?.timeoutCommand?.(rid); } catch {}
        reject(err);
      };
      const p = {
        resolve, reject, onTimeout, timer: null, reqId: rid, action, params, ackTimeoutMs: ackMs,
        chunks: new Map(), chunkBytes: 0, chunkTotal: 0, chunkMeta: null, chunkMime: '', assembledB64: '',
        // Absolute deadline (non-camera): repeated HU pending ACKs rearm the
        // 12 s timer but can never extend past this (slow commands get their
        // full HU timeout + guard).
        deadline: isCam ? 0 : Date.now() + Math.max(Number(this._maxCmdWaitMs) || MAX_CMD_WAIT_MS, ackMs > 12000 ? ackMs + 5000 : 0),
      };
      this._armAckTimer(p, ackMs);
      // Per-chunk/per-pending timeout: any progress restarts the ACK window,
      // bounded by the absolute deadline above.
      const rearm = () => { this._armAckTimer(p, ackMs); };
      this.pending.set(rid, p);
      if (!isCam) return;
      // Replay chunk/summary ACKs that raced ahead of this waiter.
      const early = this._earlyAcks.get(key);
      if (early) {
        this._earlyAcks.delete(key);
        for (const e of early) {
          if (e.at && Date.now() - e.at > EARLY_ACK_TTL_MS) continue;
          const st = this._acceptChunk(p, e.ack);
          if (st === 'wait') { rearm(); continue; }
          if (st === 'aborted') return;
          const r = (action === 'camera_quad_get' || e.ack.camera_quad_get === true)
            ? this._camGetResult(e.ack, e.state) : ackResult(e.ack, e.state);
          clearTimeout(p.timer);
          this.pending.delete(rid);
          // Capture before _clearChunks(): it wipes assembledB64, and a final
          // image-only ACK must still see the fully reassembled image.
          const assembledEarly = p.assembledB64;
          this._clearChunks(p);
          if (r.ok === false) {
            const ackErr = new Error(r.message || 'ГУ отклонил команду');
            ackErr.code = String(e.ack.error || e.ack.code || 'ack_error');
            if (r.retryable === true) ackErr.retryable = true;
            const raMs = Number(e.ack.retry_after_ms ?? e.ack.retryAfterMs ?? e.ack.retry_after);
            if (Number.isFinite(raMs) && raMs > 0) ackErr.retryAfterMs = Math.floor(raMs);
            p.reject(ackErr); return;
          }
          if (r.confirmed === true) { p.resolve(r); return; }
          if (r.delivered === true) { p.resolve(r); return; }
          if (assembledEarly && e.ack.image_b64) {
            // Same success criterion as the live waiter branch: the fully
            // reassembled image is the confirmation, even without confirmed:true.
            p.resolve({ ...r, ok: true, pending: false, raw: e.ack, image_b64: e.ack.image_b64 });
            return;
          }
          // Single-message image ACK (no chunk stream): the image confirms it.
          if (typeof e.ack.image_b64 === 'string' && e.ack.image_b64) {
            p.resolve({ ...r, ok: true, pending: false, raw: e.ack, image_b64: e.ack.image_b64 });
            return;
          }
          p.reject(this._retryableError(r.message || 'ГУ не подтвердил выполнение', rid, action, params, 'unconfirmed'));
          return;
        }
      }
      const late = this._ackCache.get(key);
      if (late && Date.now() - late.at < 120000) {
        this._ackCache.delete(key);
        const st = this._acceptChunk(p, late.ack);
        if (st === 'wait') { rearm(); return; }
        if (st === 'aborted') return;
        const r = (action === 'camera_quad_get' || late.ack.camera_quad_get === true)
          ? this._camGetResult(late.ack, late.state) : ackResult(late.ack, late.state);
        clearTimeout(p.timer);
        this.pending.delete(rid);
        // Capture before _clearChunks() (same reason as the early replay).
        const assembledLate = p.assembledB64;
        this._clearChunks(p);
        if (r.ok === false) {
          const ackErr = new Error(r.message || 'ГУ отклонил команду');
          ackErr.code = String(late.ack.error || late.ack.code || 'ack_error');
          if (r.retryable === true) ackErr.retryable = true;
          const raMs = Number(late.ack.retry_after_ms ?? late.ack.retryAfterMs ?? late.ack.retry_after);
          if (Number.isFinite(raMs) && raMs > 0) ackErr.retryAfterMs = Math.floor(raMs);
          p.reject(ackErr); return;
        }
        if (r.confirmed === true) { p.resolve(r); return; }
        if (r.delivered === true) { p.resolve(r); return; }
        if (assembledLate && late.ack.image_b64) {
          p.resolve({ ...r, ok: true, pending: false, raw: late.ack, image_b64: late.ack.image_b64 });
          return;
        }
        // A single-message ACK may carry the whole image with no chunk stream:
        // the image itself is the confirmation (same rule as the live branch).
        if (typeof late.ack.image_b64 === 'string' && late.ack.image_b64) {
          p.resolve({ ...r, ok: true, pending: false, raw: late.ack, image_b64: late.ack.image_b64 });
          return;
        }
      }
    });
  }

  /** Approximate stored size of one final-ACK cache entry, in chars/bytes. */
  _ackEntryBytes(entry) {
    const ack = entry?.ack && typeof entry.ack === 'object' ? { ...entry.ack } : {};
    let bytes = 0;
    for (const k of ACK_CACHE_HEAVY_FIELDS) {
      const v = ack[k];
      if (typeof v === 'string') { bytes += v.length; ack[k] = ''; }
    }
    try { bytes += JSON.stringify(ack).length; } catch { bytes += 256; }
    try { bytes += JSON.stringify(entry?.state || null).length; } catch { bytes += 16; }
    return bytes;
  }

  /** Drop expired final ACKs (the cache used to be cleaned only on read). */
  _purgeAckCache(now = Date.now()) {
    for (const [k, e] of this._ackCache) {
      if (!e || now - (Number(e.at) || 0) > ACK_CACHE_TTL_MS) this._ackCache.delete(k);
    }
  }

  /** Bounded insert for a final ACK that arrived before/without its waiter. */
  _cacheAck(rid, ack, state) {
    const key = String(rid);
    const now = Date.now();
    this._purgeAckCache(now);
    let entry = { ack, state, at: now };
    entry.bytes = this._ackEntryBytes(entry);
    if (entry.bytes > ACK_CACHE_MAX_BYTES) {
      // One giant image must not pin the whole budget: keep the envelope
      // fields (confirmed/error/code/retry_after) and drop the payload.
      const slim = { ...(ack && typeof ack === 'object' ? ack : {}) };
      for (const k of ACK_CACHE_HEAVY_FIELDS) if (typeof slim[k] === 'string') slim[k] = '';
      entry = { ack: slim, state, at: now, trimmed: true };
      entry.bytes = this._ackEntryBytes(entry);
    }
    if (entry.bytes > ACK_CACHE_MAX_BYTES) return;
    this._ackCache.delete(key);
    this._ackCache.set(key, entry);
    while (this._ackCache.size > ACK_CACHE_MAX_ENTRIES) {
      this._ackCache.delete(this._ackCache.keys().next().value);
    }
    let total = 0;
    for (const e of this._ackCache.values()) total += Number(e?.bytes) || 0;
    while (total > ACK_CACHE_MAX_BYTES && this._ackCache.size > 1) {
      const oldest = this._ackCache.keys().next().value;
      if (oldest === key) break; // the newest entry is the one just stored
      total -= Number(this._ackCache.get(oldest)?.bytes) || 0;
      this._ackCache.delete(oldest);
    }
  }

  /** Keep a chunk/summary ACK that arrived before its waiter was registered. */
  _bufferEarlyAck(rid, ack, state) {
    const key = String(rid);
    const now = Date.now();
    const isFinal = e => !!(e && e.ack && (e.ack.final === true || e.ack.image_b64 != null));
    let list = this._earlyAcks.get(key);
    if (!list) { list = []; this._earlyAcks.set(key, list); }
    for (let i = list.length - 1; i >= 0; i--) {
      if (now - (list[i].at || 0) > EARLY_ACK_TTL_MS) list.splice(i, 1);
    }
    // QoS1 duplicates must not consume buffer slots: an identical ACK (same
    // chunk/summary bytes) is ignored. Without this, 64 chunks + final + 2
    // duplicates evicted the unique chunk 0 and forced a recovery cycle.
    // Non-identical duplicates are kept on purpose: replay must still detect
    // a conflicting chunk and abort.
    let ackJson = '';
    try { ackJson = JSON.stringify(ack); } catch { ackJson = ''; }
    if (ackJson) {
      const same = e => {
        try { return JSON.stringify(e.ack) === ackJson; } catch { return false; }
      };
      if (list.some(same)) return;
    }
    list.push({ ack, state, at: now });
    // Hard per-req bound: drop the oldest non-final entries first. If every
    // entry is final, keep only the newest final: older finals for the same
    // req id can no longer resolve anything, the newest one must survive.
    const perReqMax = CAM_MAX_CHUNKS + 2;
    while (list.length > perReqMax) {
      const idx = list.findIndex(e => !isFinal(e));
      if (idx < 0) { list.splice(0, list.length - 1); break; }
      list.splice(idx, 1);
    }
    // Global bound on req ids. Never evict a final ACK while a non-final
    // victim exists (r4_12), but the map itself stays hard-bounded: purge
    // expired keys first (TTL covers every req id, not just the current one),
    // then evict the oldest key - finals included - if all that is left is
    // final-bearing. The old code broke out when every key held a final, so
    // final entries for other req ids accumulated for the whole session.
    for (const [k, l] of this._earlyAcks) {
      if (k === key) continue;
      const fresh = (l || []).some(e => e && e.at && now - e.at <= EARLY_ACK_TTL_MS);
      if (!fresh) this._earlyAcks.delete(k);
    }
    while (this._earlyAcks.size > EARLY_ACK_MAX_KEYS) {
      let victim = null;
      let victimAt = Infinity;
      let victimFinal = null;
      let victimFinalAt = Infinity;
      for (const [k, l] of this._earlyAcks) {
        if (k === key) continue;
        const entries = l || [];
        const at = entries.length ? (Number(entries[entries.length - 1].at) || 0) : 0;
        if (entries.some(isFinal)) {
          if (at < victimFinalAt) { victimFinalAt = at; victimFinal = k; }
        } else if (at < victimAt) { victimAt = at; victim = k; }
      }
      const chosen = victim != null ? victim : victimFinal;
      if (chosen == null) break;
      this._earlyAcks.delete(chosen);
    }
  }

  /** Wake via the normal ACK-tracked command path (no optimistic success). */
  wake(params = {}) {
    return this.command('wake_hu', { reason: 'app_open', wake: true, ...params });
  }

  /* ---------------- Security settings / rolling code hooks ---------------- */

  setAppHooks(hooks = {}) {
    if ('rollingGate' in hooks) this.appHooks.rollingGate = hooks.rollingGate || null;
    if ('confirmGate' in hooks) this.appHooks.confirmGate = hooks.confirmGate || null;
    if ('onSecurityAlert' in hooks) {
      this.appHooks.onSecurityAlert = typeof hooks.onSecurityAlert === 'function' ? hooks.onSecurityAlert : null;
    }
    this._appHooksSet = true;
    // P2-2: sync a restored sleep context with the rolling gate.
    if (this.carAsleep) { try { this.appHooks.rollingGate?.setCarAsleep?.(true); } catch {} }
    return { ...this.appHooks };
  }

  _gateEnabled(gate) {
    if (!gate) return false;
    try { if (typeof gate.isEnabled === 'function') return !!gate.isEnabled(); } catch {}
    if (gate.confirmGate === true || gate.confirmMode === true) return true;
    // CommandConfirmGate (phone_gate.js) has no isEnabled(): opt in by API.
    if (typeof gate.prepare === 'function' && typeof gate.handleIncomingAck === 'function') {
      try { if (typeof gate.isLocked === 'function' && gate.isLocked()) return false; } catch {}
      return true;
    }
    return false;
  }

  _callConfirmHook(name, ...args) {
    const gate = this.appHooks.confirmGate;
    if (!gate || typeof gate[name] !== 'function') return;
    try { gate[name](...args); } catch {}
  }

  /** Connect window.RollingCodeGate / CommandConfirmGate when present. */
  _autoWireAppGates() {
    if (typeof window === 'undefined') return;
    const rolling = this.appHooks.rollingGate || window.RollingCodeGate || null;
    // Two-phase stays opt-in: once app.js supplied hooks explicitly, never
    // re-enable the gate from the auto-detected window object.
    const confirm = this._appHooksSet
      ? this.appHooks.confirmGate
      : (this.appHooks.confirmGate || window.CommandConfirmGate || window.TwoPhaseConfirm || null);
    if (rolling) {
      this.appHooks.rollingGate = rolling;
      if (this.carAsleep) { try { rolling.setCarAsleep?.(true); } catch {} }
      if (!this.rollingCode.attach) {
        this.setRollingCodeHooks({
          attach: (payload, ctx) => {
            const inner = payload.params && typeof payload.params === 'object' ? payload.params : payload;
            try { rolling.attachToken?.(ctx.cmd, inner); } catch (e) {
              // Exhausted/blocked must block the send and start renewal.
              if (e && /ROLLING_(EXHAUSTED|BLOCKED|NEED_RENEW)/.test(String(e.code || ''))) throw e;
            }
            // The HU gate reads the token from params; mirror for compatibility.
            for (const k of ['rolling_epoch', 'rolling_idx', 'rolling_tok', 'rolling_device']) {
              if (inner[k] != null) payload[k] = inner[k];
            }
          },
          check: ack => {
            try {
              rolling.onRenewAck?.(ack);
              if (ack?.state) rolling.onState?.(ack.state);
              rolling.handleAck?.(ack);
            } catch {}
            return null; // never put nextIndex into the rolling_code token field
          },
        });
      }
    }
    if (confirm) {
      this.appHooks.confirmGate = confirm;
      try { confirm.setSender?.(cmd => this._publishObject(cmd)); } catch {}
      try {
        confirm.onSecurityAlert?.(alert => this._emitSecurityAlert({ ...alert, source: 'CommandConfirmGate' }));
      } catch {}
      // Gate-settled ACKs (pending / delivered cancellation) must reach the
      // transport log and UI just like the non-gate ACK path.
      try {
        confirm.onFinalAck?.(ack => {
          if (!ack || typeof ack !== 'object') return;
          const rid = ack.req_id || ack.requestId || ack.id || '';
          const r = ackResult(ack, ack.state);
          if (r.pending === true) {
            try { __ccLogTr('cmd', 'ack_pending', { req_id: rid, action: ack.cmd || ack.action || '', message: r.message || '', source: 'gate' }); } catch { /* logging only */ }
            this.emitLog({ ts: Date.now(), action: ack.cmd || ack.action || 'ack', ok: null, pending: true, message: r.message || 'Ожидание подтверждения ГУ', direction: 'in', reqId: rid });
          } else if (r.delivered === true) {
            try { __ccLogTr('cmd', 'ack_delivered', { req_id: rid, action: ack.cmd || ack.action || '', message: r.message || '', local: r.local === true, cancelled: r.cancelled === true, source: 'gate' }); } catch { /* logging only */ }
          }
        });
      } catch {}
    }
    try { setSecurityModeHandler(mode => this.syncSecuritySettings(mode)); } catch {}
  }

  _emitSecurityAlert(alert) {
    const detail = alert && typeof alert === 'object'
      ? { active: true, ...alert }
      : { active: true, message: String(alert || '') };
    try { this.appHooks.onSecurityAlert?.(detail); } catch {}
    try { this.h.onSecurityAlert?.(detail); } catch {}
    try {
      if (typeof window !== 'undefined' && typeof CustomEvent === 'function') {
        window.dispatchEvent(new CustomEvent('changan-security-alert', { detail }));
        window.dispatchEvent(new CustomEvent('changan-broker-quarantine', { detail }));
      }
    } catch {}
  }

  /** Attach or check rolling code; wired by the app when the HU supports it. */
  setRollingCodeHooks({ attach = null, check = null } = {}) {
    this.rollingCode.attach = typeof attach === 'function' ? attach : null;
    this.rollingCode.check = typeof check === 'function' ? check : null;
    return this.rollingCode;
  }

  /* ---------------- Initial rolling-code provisioning ---------------- */

  _rollingGate() {
    return this.appHooks.rollingGate
      || (typeof window !== 'undefined' ? window.RollingCodeGate : null)
      || null;
  }

  _rollingEnabled(gate) {
    if (!gate) return false;
    try { if (typeof gate.isRollingEnabled === 'function') return !!gate.isRollingEnabled(); } catch {}
    return gate.enabled !== false;
  }

  /** Revoked device: no renew/provision retries until unblocked on the HU. */
  _rollingRevoked(gate) {
    if (!gate) return false;
    try { if (gate._blocked?.code === 'ROLLING_DEVICE_REVOKED') return true; } catch {}
    try { const st = gate.status?.(); if (st && st.revoked === true) return true; } catch {}
    return false;
  }

  _isRollingReadOnly(gate, action) {
    const cmd = cmdName(action);
    if (E2E_ONLY_COMMANDS.includes(cmd)) return true;
    if (['set_security', 'reset_security', 'rolling_renew'].includes(cmd)) return true;
    const ro = Array.isArray(gate?.READ_ONLY_COMMANDS) ? gate.READ_ONLY_COMMANDS : [];
    const tokenless = Array.isArray(gate?.TOKENLESS_CONTROL_COMMANDS) ? gate.TOKENLESS_CONTROL_COMMANDS : [];
    return ro.includes(cmd) || tokenless.includes(cmd);
  }

  /** Generate/send the tokenless initial rolling_renew until an encrypted
      confirmed ACK switches the seed. Retries reuse seed/epoch/req_id. */
  _maybeProvisionRolling(force = false, huEpoch = 0, manual = false, forceProvision = false) {
    const gate = this._rollingGate();
    if (!gate || !this._rollingEnabled(gate)) return false;
    // 5.40: rolling provisioning/renewal requires the ROLLING_ADMIN feature.
    if (!licenseAllows('rolling_provision') || !licenseAllows('rolling_renew')) {
      this._clearRollingProvisionTimer();
      return false;
    }
    if (this._rollingRevoked(gate)) {
      this._clearRollingProvisionTimer();
      return false;
    }
    // Explicit rotation owns its own req_id; automatic provisioning must not
    // publish a second rolling_provision during the rotation window.
    if (this._rotateRollingPending && !manual) return false;
    // Enabling was requested but not yet confirmed by set_security ACK: do not
    // send rolling_provision into an HU that still has rolling disabled (P1-1).
    // After the ACK the intent is cleared and provisioning is allowed.
    const waitingEnableAck = !!(this._securityIntent && this._securityIntent.rolling_enabled === true);
    if (waitingEnableAck && gate._blocked && gate._blocked.code === 'ROLLING_REENABLE_PENDING') {
      this._clearRollingProvisionTimer();
      return false;
    }
    // Машина спит: renew/ACK всё равно не дойдут, а пачка below-floor после
    // пробуждения карантинила брокер (sleep_solve/agent_22). Замораживаем до wake.
    if (this.carAsleep && !manual) {
      this._scheduleRollingProvision(60000);
      return false;
    }
    // After the floor cap only an explicit user retry may reset the series.
    // Automatic paths (15 s timer, HU state ahead, ACK retry) must not clear
    // floorBumps/floorCapped or restart the doomed renew loop.
    if (!manual && gate._floorStuck && gate._floorStuck()) {
      this._clearRollingProvisionTimer();
      return false;
    }
    if (!this.connected || this._userClosed) return false;
    const now = Date.now();
    // A confirmed enable ACK triggers provisioning and the app await may call
    // the manual path right after: do not publish the same request twice.
    if (manual && this._rollingProvisionReqId && this._lastRollingProvisionAt
      && now - this._lastRollingProvisionAt < 3000) return true;
    // One automatic provisioning attempt per cooldown. Manual user retries
    // bypass it. The pending renew keeps its req_id/seed until an ACK switches it.
    if (!manual) {
      const wait = this._rollingProvisionWait();
      if (now - (this._lastRollingProvisionAt || 0) < wait) {
        this._scheduleRollingProvision(wait - (now - (this._lastRollingProvisionAt || 0)));
        return false;
      }
    }
    // HU-generated double-buffer provisioning (RollingCodeGate.adoptProvision).
    // Preferred over the phone-generated renew; the legacy path below stays as
    // the fallback for an HU that answers error:'unknown cmd'.
    if (!this._rollingHuNoProvision && typeof gate.adoptProvision === 'function') {
      let need = forceProvision || !gate.initialized || !gate.seed;
      if (!need) { try { need = !!gate.needsRenew?.(); } catch { need = false; } }
      if (!need && gate.nextIndex != null && gate.TOTAL_TOKENS != null) {
        need = Number(gate.nextIndex) >= Number(gate.TOTAL_TOKENS);
      }
      // Nothing to publish: a manual caller must get false so it can send the
      // packet it prepared instead of reporting a false "sent".
      if (!need) return manual ? false : gate.initialized === true;
      const reqId = this._rollingProvisionReqId || uid();
      this._rollingProvisionReqId = reqId;
      this._lastRollingProvisionAt = now;
      this._rollingProvisionBackoffMs = Math.min(
        ROLLING_PROVISION_BACKOFF_MAX_MS,
        Math.max(ROLLING_PROVISION_MIN_MS, (Number(this._rollingProvisionBackoffMs) || ROLLING_PROVISION_MIN_MS) * 2)
      );
      // Off->on must request the initial list (rotate:false): after disable the
      // gate has no active seed and the HU has no standby to rotate.
      const rotate = !!(gate.initialized && gate.seed && !this._rollingProvisionNoRotate);
      const provParams = {
        rolling_device: gate.deviceId || '',
        rotate,
        ts: now,
      };
      if (gate.deviceLabel) provParams.rolling_label = String(gate.deviceLabel).slice(0, 40);
      this._publish('rolling_provision', provParams, reqId)
        .then(() => this.emitLog({
          ts: Date.now(), action: 'rolling_provision', ok: null, direction: 'out', reqId,
          message: `Запрос rolling-кодов у ГУ отправлен (${rotate ? 'ротация резерва' : 'первичная выдача'})`,
        }))
        .catch(e => this.emitLog({
          ts: Date.now(), action: 'rolling_provision', ok: false, direction: 'out', reqId,
          message: 'rolling_provision не отправлен: ' + e.message,
        }));
      this._scheduleRollingProvision();
      return true;
    }
    let pkt = null;
    try {
      if (!gate.initialized) pkt = gate.prepareInitialRenew?.({ huEpoch, force });
      else if (force && (gate.needsRenew?.() || gate._blocked?.code === 'ROLLING_UNKNOWN_EPOCH')) {
        pkt = gate.prepareRenew?.({ force: true });
      }
    } catch (e) {
      this._warnE2E('Rolling: не удалось подготовить renew', e);
      return false;
    }
    // A manual retry that produced no packet must report "not sent" so the
    // caller can publish the packet it already prepared.
    if (!pkt) return manual ? false : gate.initialized === true;
    if (!gate.pendingRenew?.reqId) this._rollingProvisionReqId = ''; // floor bump: new correlation id
    const reqId = gate.pendingRenew?.reqId || this._rollingProvisionReqId || uid();
    this._rollingProvisionReqId = reqId;
    this._lastRollingProvisionAt = now;
    // Back off the next automatic retry (15 s min, doubles up to 2 min).
    this._rollingProvisionBackoffMs = Math.min(
      ROLLING_PROVISION_BACKOFF_MAX_MS,
      Math.max(ROLLING_PROVISION_MIN_MS, (Number(this._rollingProvisionBackoffMs) || ROLLING_PROVISION_MIN_MS) * 2)
    );
    try { gate.markRenewSent?.(reqId); } catch {}
    this._publish(pkt.cmd || 'rolling_renew', pkt.params || {}, reqId)
      .then(() => this.emitLog({ ts: Date.now(), action: 'rolling_renew', ok: null, message: `Инициализация rolling-кодов отправлена (эпоха ${gate.pendingRenew?.epoch ?? '?'})`, direction: 'out', reqId }))
      .catch(e => this.emitLog({ ts: Date.now(), action: 'rolling_renew', ok: false, message: 'rolling_renew не отправлен: ' + e.message, direction: 'out', reqId }));
    this._scheduleRollingProvision();
    return true;
  }

  /**
   * Explicit «Переключить коды на другие»: ask the HU to promote the standby
   * 1000-token list and generate a new reserve (rolling_provision rotate:true).
   * The ACK goes through the same _handleProvisionAck/adoptProvision path as an
   * automatic provision. Resolves {ok, active_epoch, standby_epoch} on ACK or
   * an honest error - never a silent success.
   */
  rotateRollingNow() {
    const gate = this._rollingGate();
    if (!gate || !this._rollingEnabled(gate)) {
      return Promise.resolve({ ok: false, disabled: true, message: 'Включите rolling-коды' });
    }
    if (!gate.initialized) {
      return Promise.resolve({ ok: false, notInitialized: true, message: 'Коды ещё не получены от ГУ' });
    }
    if (!this.connected || this._userClosed) {
      return Promise.resolve({ ok: false, message: 'Нет связи с ГУ' });
    }
    if (this._rotateRollingPending) return this._rotateRollingPending;
    const reqId = uid();
    this._rotateRollingReqId = reqId;
    // Rotation has its OWN req_id: never share _rollingProvisionReqId with the
    // automatic provisioning retry timer, and drop any pending auto-provision
    // correlation so a parallel ACK is ignored as stale.
    this._rollingProvisionReqId = '';
    this._clearRollingProvisionTimer();
    // Suppress the automatic provision path for one cooldown: this request is
    // the provision, a parallel renew would fight the rotation on the HU.
    this._lastRollingProvisionAt = Date.now();
    this._rotateRollingPending = new Promise(resolve => { this._rotateRollingResolve = resolve; });
    this._rotateRollingTimer = setTimeout(() => {
      this._finishRollingRotate({ ok: false, timeout: true, message: 'ГУ не подтвердил смену кодов за 20 с' });
    }, ROLLING_ROTATE_TIMEOUT_MS);
    const rotParams = {
      rolling_device: gate.deviceId || '',
      rotate: !this._rollingProvisionNoRotate,
      ts: Date.now(),
    };
    if (gate.deviceLabel) rotParams.rolling_label = String(gate.deviceLabel).slice(0, 40);
    this._publish('rolling_provision', rotParams, reqId)
      .then(() => this.emitLog({
        ts: Date.now(), action: 'rolling_provision', ok: null, direction: 'out', reqId,
        message: 'Запрошена смена rolling-кодов (ротация резерва)',
      }))
      .catch(e => this._finishRollingRotate({
        ok: false, message: 'rolling_provision не отправлен: ' + e.message,
      }));
    return this._rotateRollingPending;
  }

  /** Resolve the one in-flight rotation promise (ACK, rejection, timeout). */
  _finishRollingRotate(result) {
    if (this._rotateRollingTimer) { clearTimeout(this._rotateRollingTimer); this._rotateRollingTimer = null; }
    this._rotateRollingReqId = '';
    const resolve = this._rotateRollingResolve;
    this._rotateRollingResolve = null;
    this._rotateRollingPending = null;
    try { if (typeof resolve === 'function') resolve(result || { ok: false }); } catch {}
  }

  /** How long an automatic renew must wait (cooldown, backoff, retry_after). */
  _rollingProvisionWait() {
    const retryAfter = Math.max(0, (Number(this._rollingRetryAfterAt) || 0) - Date.now());
    return Math.max(
      ROLLING_PROVISION_MIN_MS,
      Number(this._rollingProvisionBackoffMs) || ROLLING_PROVISION_MIN_MS,
      retryAfter
    );
  }

  _scheduleRollingProvision(delay = 0) {
    if (this._userClosed) return;
    const wait = Math.max(0, Number(delay) || this._rollingProvisionWait());
    const at = Date.now() + wait;
    // A later deadline must not replace an earlier pending retry; an earlier
    // one (retry_after) replaces it.
    if (this._rollingProvisionTimer && (this._rollingProvisionAt || 0) <= at) return;
    this._clearRollingProvisionTimer();
    this._rollingProvisionAt = at;
    this._rollingProvisionTimer = setTimeout(() => {
      this._rollingProvisionTimer = null;
      this._rollingProvisionAt = 0;
      this._maybeProvisionRolling(true);
    }, wait);
  }

  _clearRollingProvisionTimer() {
    if (this._rollingProvisionTimer) clearTimeout(this._rollingProvisionTimer);
    this._rollingProvisionTimer = null;
    this._rollingProvisionAt = 0;
  }

  /** ACK of rolling_provision: adopt active+standby, or fall back to renew. */
  _handleProvisionAck(j, rid) {
    const gate = this._rollingGate();
    if (!gate || typeof gate.adoptProvision !== 'function') return false;
    if (!this._rollingEnabled(gate)) {
      // A provision ACK saying rolling is disabled is authoritative too.
      if (j?.ok === false || j?.rolling_enabled === false) {
        if (gate._disablePending) {
          try { gate.confirmRollingDisabled?.('provision_disabled'); } catch {}
          this._notifySecurityConfirmed(false, { source: 'provision_ack' });
        }
      }
      return false;
    }
    const rotateReq = !!this._rotateRollingReqId && String(rid) === String(this._rotateRollingReqId);
    const provisionReq = !!this._rollingProvisionReqId && String(rid) === String(this._rollingProvisionReqId);
    const ackDev = j?.rolling_device != null ? String(j.rolling_device).trim().toLowerCase() : '';
    const ownDev = String(gate.deviceId || '').trim().toLowerCase();
    if (ackDev && ownDev && ackDev !== ownDev) {
      this.emitLog({ ts: Date.now(), action: 'rolling_provision', ok: false, message: 'ACK rolling_provision относится к другому устройству', direction: 'in', reqId: rid });
      if (rotateReq) this._finishRollingRotate({ ok: false, message: 'ACK относится к другому устройству' });
      return true;
    }
    const err = String(j?.error || j?.reason || j?.result || '').toLowerCase();
    const failed = j?.ok === false || j?.ack === false || j?.success === false || j?.confirmed === false
      || ['error', 'fail', 'failed', 'rejected', 'denied'].includes(err);
    if (!failed) {
      // Positive ACK must correlate to OUR pending request (own req_id): an
      // unsolicited/foreign/retained ACK must never adopt or downgrade the list.
      const correlated = provisionReq || rotateReq;
      if (!correlated) {
        this.emitLog({ ts: Date.now(), action: 'rolling_provision', ok: null, message: 'ACK rolling_provision без нашего запроса проигнорирован', direction: 'in', reqId: rid });
        return true;
      }
    }
    if (failed) {
      const text = (err + ' ' + String(j?.error || '') + ' ' + String(j?.code || '') + ' ' + String(j?.message || '') + ' ' + String(j?.detail || '')).toLowerCase();
      const raMs = Number(j?.retry_after_ms ?? j?.retryAfterMs ?? j?.retry_after);
      if (Number.isFinite(raMs) && raMs > 0) this._rollingRetryAfterAt = Date.now() + Math.floor(raMs);
      if (/device_revoked|revoked/.test(text)) {
        this._rollingProvisionReqId = '';
        this._clearRollingProvisionTimer();
        try { gate._blockDeviceRevoked?.({ source: 'provision_ack' }); } catch {}
        this.emitLog({ ts: Date.now(), action: 'rolling_provision', ok: false, message: 'Устройство отозвано на ГУ: выдача кодов остановлена', direction: 'in', reqId: rid });
        if (rotateReq) this._finishRollingRotate({ ok: false, revoked: true, message: 'Устройство отозвано на ГУ' });
        return true;
      }
      if (/rolling[_ ]?disabled|\bdisabled\b/.test(text) || j?.rolling_enabled === false) {
        this._rollingProvisionReqId = '';
        this._clearRollingProvisionTimer();
        try {
          if (this._rollingEnabled(gate) && typeof gate.setRollingEnabled === 'function') gate.setRollingEnabled(false);
          if (typeof gate.confirmRollingDisabled === 'function') gate.confirmRollingDisabled();
          else if (typeof gate.setRollingEnabled === 'function' && gate.enabled) gate.setRollingEnabled(false);
        } catch {}
        this._notifySecurityConfirmed(false, { source: 'provision_ack' });
        this.emitLog({ ts: Date.now(), action: 'rolling_provision', ok: false, message: 'ГУ сообщил, что rolling-коды отключены: выдача остановлена', direction: 'in', reqId: rid });
        if (rotateReq) this._finishRollingRotate({ ok: false, disabled: true, message: 'Rolling-коды отключены на ГУ' });
        return true;
      }
      // rate_limited is a back-off hint, not an epoch mismatch: honor
      // retry_after_ms (apply epoch_floor only if actually ahead of pending).
      // Always mint a FRESH req_id: the HU dedup caches error ACKs, so a retry
      // with the same req_id would only get the cached refusal back.
      if (/rate[_ ]?limited/.test(text)) {
        const floorRaw = j?.epoch_floor ?? j?.floor ?? j?.min_epoch;
        const floor = Number(floorRaw);
        if (floorRaw != null && Number.isFinite(floor) && floor >= 0) {
          try { gate.noteEpochFloor?.(floor, 'provision_ack'); } catch {}
        }
        if (gate.pendingRenew) { gate.pendingRenew.reqId = null; try { gate._persist?.(); } catch {} }
        this._rollingProvisionReqId = '';
        this._rollingProvisionBackoffMs = Math.max(
          Number(this._rollingProvisionBackoffMs) || ROLLING_PROVISION_MIN_MS,
          ROLLING_PROVISION_MIN_MS
        );
        this.emitLog({ ts: Date.now(), action: 'rolling_provision', ok: false, message: `ГУ ограничил частоту выдачи кодов: пауза ${Math.max(1000, Math.floor(raMs || 0))} мс`, direction: 'in', reqId: rid });
        if (rotateReq) this._finishRollingRotate({ ok: false, rate_limited: true, retry_after_ms: Math.max(1000, Math.floor(raMs || 0)), message: 'ГУ ограничил частоту выдачи кодов' });
        this._scheduleRollingProvision();
        return true;
      }
      const floorRaw = j?.epoch_floor ?? j?.floor ?? j?.min_epoch;
      const floor = Number(floorRaw);
      if (floorRaw != null && Number.isFinite(floor) && floor >= 0) {
        try { gate.noteEpochFloor?.(floor, 'provision_ack'); } catch {}
        if (gate.pendingRenew) { gate.pendingRenew.reqId = null; try { gate._persist?.(); } catch {} }
        this._rollingProvisionReqId = '';
        this._lastRollingProvisionAt = 0;
        this._rollingProvisionBackoffMs = ROLLING_PROVISION_MIN_MS;
        this.emitLog({ ts: Date.now(), action: 'rolling_provision', ok: null, message: `ГУ требует эпоху выше ${floor}: запрос с новой эпохой`, direction: 'in', reqId: rid });
        if (rotateReq) this._finishRollingRotate({ ok: false, epoch_floor: floor, message: 'ГУ требует эпоху выше ' + floor });
        if (gate._floorStuck?.()) this._clearRollingProvisionTimer();
        else this._scheduleRollingProvision();
        return true;
      }
      if (/unknown[_ ]?cmd|unsupported|not[_ ]?supported/.test(text)) {
        // Old HU: keep the phone-generated renew as the only working path.
        this._rollingHuNoProvision = true;
        this._rollingProvisionNoRotate = false;
        this._rollingProvisionReqId = '';
        this._lastRollingProvisionAt = 0;
        this._rollingProvisionBackoffMs = ROLLING_PROVISION_MIN_MS;
        this._clearRollingProvisionTimer();
        this.emitLog({ ts: Date.now(), action: 'rolling_provision', ok: null, message: 'ГУ не знает rolling_provision: переход на старый rolling_renew', direction: 'in', reqId: rid });
        if (rotateReq) this._finishRollingRotate({ ok: false, unsupported: true, message: 'ГУ не поддерживает смену кодов (rolling_provision)' });
        this._maybeProvisionRolling(true, 0, true);
      } else if (/no_standby|need_provision/.test(text) || j?.need_provision === true) {
        // HU has no standby to rotate: retry as the initial provision with a
        // fresh req_id (the old req_id is cached by the HU dedup). An explicit
        // rotate falls back to the initial provision automatically.
        this._rollingProvisionNoRotate = true;
        this._rollingProvisionReqId = '';
        this._rollingProvisionBackoffMs = ROLLING_PROVISION_MIN_MS;
        this._lastRollingProvisionAt = 0;
        if (gate.pendingRenew) { gate.pendingRenew.reqId = null; try { gate._persist?.(); } catch {} }
        this.emitLog({ ts: Date.now(), action: 'rolling_provision', ok: null, message: 'Резерв на ГУ отсутствует: запрашиваю первичную выдачу кодов', direction: 'in', reqId: rid });
        if (rotateReq) {
          this._finishRollingRotate({ ok: false, need_provision: true, message: 'Резерв кодов на ГУ отсутствует: запрошена первичная выдача' });
          this._clearRollingProvisionTimer();
          this._maybeProvisionRolling(true, 0, true, true);
        } else {
          this._clearRollingProvisionTimer();
          this._scheduleRollingProvision();
        }
      } else {
        if (gate.pendingRenew) { gate.pendingRenew.reqId = null; try { gate._persist?.(); } catch {} }
        this._rollingProvisionReqId = '';
        this.emitLog({ ts: Date.now(), action: 'rolling_provision', ok: false, message: 'ГУ отклонил rolling_provision' + (j?.message ? ': ' + j.message : ''), direction: 'in', reqId: rid });
        if (rotateReq) this._finishRollingRotate({ ok: false, message: 'ГУ отклонил смену кодов' + (j?.message ? ': ' + j.message : '') });
        this._scheduleRollingProvision();
      }
      return true;
    }
    const positive = j?.ok === true || j?.confirmed === true || j?.ack === true || j?.success === true
      || (j?.active_seed != null && j?.ok !== false);
    if (!positive) { this._scheduleRollingProvision(); return true; }
    if (this._rollingRevoked(gate)) {
      this._rollingProvisionReqId = '';
      this._clearRollingProvisionTimer();
      if (rotateReq) this._finishRollingRotate({ ok: false, revoked: true, message: 'Устройство отозвано на ГУ' });
      return true;
    }
    // Correlated provision/rotate ACK is authoritative: accept its epoch even
    // when lower than ours (revoke->unblock / slot reset restarts at epoch 1).
    const adopted = gate.adoptProvision(j, { authoritative: true });
    if (adopted && adopted.ok !== false) {
      this._rollingProvisionReqId = '';
      this._rollingProvisionNoRotate = false;
      this._clearRollingProvisionTimer();
      this._rollingProvisionBackoffMs = ROLLING_PROVISION_MIN_MS;
      this._rollingRetryAfterAt = 0;
      this._lastRollingProvisionAt = 0;
      this.emitLog({
        ts: Date.now(), action: 'rolling_provision', ok: true, direction: 'in', reqId: rid,
        message: `Rolling-коды получены от ГУ (активная эпоха ${j?.active_epoch ?? adopted.epoch}, резерв ${j?.standby_epoch ?? '—'})`,
      });
      if (rotateReq) this._finishRollingRotate({
        ok: true,
        active_epoch: Number(j?.active_epoch ?? adopted.epoch),
        standby_epoch: j?.standby_epoch != null ? Number(j.standby_epoch) : adopted.standby,
      });
    } else {
      this._scheduleRollingProvision();
    }
    return true;
  }

  _handleRollingAck(j, rid) {
    const ackCmd = String(j?.cmd || j?.action || '').toLowerCase();
    const provisionReq = this._rollingProvisionReqId && String(rid) === String(this._rollingProvisionReqId);
    const rotateReq = this._rotateRollingReqId && String(rid) === String(this._rotateRollingReqId);
    if ((ackCmd === 'rolling_provision' || ((!ackCmd && (provisionReq || rotateReq))))
      && this._handleProvisionAck(j, rid)) return true;
    const gate = this._rollingGate();
    if (!gate || !this._rollingProvisionReqId || String(rid) !== String(this._rollingProvisionReqId)) return false;
    // Rolling disabled: no renew retry scheduling from a stale ACK.
    if (!this._rollingEnabled(gate)) return false;
    const ackDev = j?.rolling_device != null ? String(j.rolling_device).trim().toLowerCase() : '';
    const ownDev = String(gate.deviceId || '').trim().toLowerCase();
    if (ackDev && ownDev && ackDev !== ownDev) {
      this.emitLog({ ts: Date.now(), action: 'rolling_renew', ok: false, message: 'ACK rolling_renew относится к другому устройству', direction: 'in', reqId: rid });
      return true;
    }
    const ackErr = String(j?.error || j?.reason || '').toLowerCase();
    const ackRes = String(j?.result != null ? j.result : (j?.status != null ? j.status : '')).toLowerCase();
    if (ackErr === 'device_revoked' || ackRes === 'device_revoked') {
      this._rollingProvisionReqId = '';
      this._clearRollingProvisionTimer();
      try { gate._blockDeviceRevoked?.({ source: 'renew_ack' }); } catch {}
      this.emitLog({ ts: Date.now(), action: 'rolling_renew', ok: false, message: 'Устройство отозвано на ГУ: обновление кодов остановлено', direction: 'in', reqId: rid });
      return true;
    }
    const result = ackResult(j, j?.state);
    if (result.ok === false) {
      const failText = String(j?.error || j?.reason || j?.code || j?.result || '') + ' ' + String(j?.message || '') + ' ' + String(j?.detail || '');
      const raMs = Number(j?.retry_after_ms ?? j?.retryAfterMs ?? j?.retry_after);
      if (Number.isFinite(raMs) && raMs > 0) this._rollingRetryAfterAt = Date.now() + Math.floor(raMs);
      if (/rolling[_ ]?disabled|\bdisabled\b/i.test(failText)) {
        this._rollingProvisionReqId = '';
        this._clearRollingProvisionTimer();
        try {
          if (this._rollingEnabled(gate) && typeof gate.setRollingEnabled === 'function') gate.setRollingEnabled(false);
          if (typeof gate.confirmRollingDisabled === 'function') gate.confirmRollingDisabled();
          else if (typeof gate.setRollingEnabled === 'function' && gate.enabled) gate.setRollingEnabled(false);
        } catch {}
        this._notifySecurityConfirmed(false, { source: 'renew_ack' });
        this.emitLog({ ts: Date.now(), action: 'rolling_renew', ok: false, message: 'ГУ сообщил, что rolling-коды отключены: обновление остановлено', direction: 'in', reqId: rid });
        return true;
      }
      // rate_limited is a back-off hint, not an epoch mismatch: honor
      // retry_after_ms. Always mint a FRESH req_id: the HU dedup caches error
      // ACKs, so reusing the req_id would only replay the cached refusal.
      if (/rate[_ ]?limited/.test(failText)) {
        const floorRaw = j?.epoch_floor ?? j?.floor ?? j?.min_epoch;
        const floor = Number(floorRaw);
        if (floorRaw != null && Number.isFinite(floor) && floor >= 0) {
          try { gate.noteEpochFloor?.(floor, 'renew_ack'); } catch {}
        }
        if (gate.pendingRenew) { gate.pendingRenew.reqId = null; try { gate._persist?.(); } catch {} }
        this._rollingProvisionReqId = '';
        this._rollingProvisionBackoffMs = Math.max(
          Number(this._rollingProvisionBackoffMs) || ROLLING_PROVISION_MIN_MS,
          ROLLING_PROVISION_MIN_MS
        );
        this.emitLog({ ts: Date.now(), action: 'rolling_renew', ok: false, message: `ГУ ограничил частоту renew: пауза ${Math.max(1000, Math.floor(raMs || 0))} мс`, direction: 'in', reqId: rid });
        if (gate._floorStuck?.()) this._clearRollingProvisionTimer();
        else this._scheduleRollingProvision();
        return true;
      }
      const floorRaw = j?.epoch_floor ?? j?.floor ?? j?.min_epoch;
      const floor = Number(floorRaw);
      if (floorRaw != null && Number.isFinite(floor) && floor >= 0) {
        try { gate.noteEpochFloor?.(floor, 'renew_ack'); } catch {}
        if (gate.pendingRenew) { gate.pendingRenew.reqId = null; try { gate._persist?.(); } catch {} }
        this._rollingProvisionReqId = '';
        this._lastRollingProvisionAt = 0;
        this._rollingProvisionBackoffMs = ROLLING_PROVISION_MIN_MS;
        if (gate._floorStuck?.()) this._clearRollingProvisionTimer();
        else this._scheduleRollingProvision();
        return true;
      }
      // Internal renew publishes have no waiter, so onRenewAck() is not driven
      // by the ACK hook here: route bad_epoch through it to count attempts and
      // enforce the same cap as the waiter path.
      if (/bad_epoch/.test(failText.toLowerCase()) && typeof gate.onRenewAck === 'function') {
        try { gate.onRenewAck(j); } catch {}
      }
      if (gate.pendingRenew) { gate.pendingRenew.reqId = null; try { gate._persist?.(); } catch {} }
      this._rollingProvisionReqId = '';
      this.emitLog({ ts: Date.now(), action: 'rolling_renew', ok: false, message: 'ГУ отклонил rolling_renew' + (result.message ? ': ' + result.message : ''), direction: 'in', reqId: rid });
      // Keep retrying the same pending seed/epoch until an ACK switches it.
      if (gate.pendingRenew && !this._rollingRevoked(gate) && !(gate._floorStuck && gate._floorStuck())) this._scheduleRollingProvision();
      return true;
    }
    const want = Number(gate.pendingRenew?.epoch);
    const explicitNewEpoch = j?.new_epoch != null;
    const ackEpochRaw = explicitNewEpoch ? j.new_epoch : (j?.rolling_epoch != null ? j.rolling_epoch : j?.epoch);
    const ackEpoch = ackEpochRaw != null ? Number(ackEpochRaw) : null;
    const epochMatches = Number.isFinite(want) && ackEpoch != null && Number.isFinite(ackEpoch) && ackEpoch === want;
    const activated = j?.activated === true || j?.already === true || j?.confirmed === true;
    const confirmed = result.confirmed === true
      || (explicitNewEpoch && j?.ok !== false && j?.pending !== true && j?.result !== 'error')
      // HU canonical renew ACK: {ok, new_epoch == pending, activated/already}
      || (epochMatches && activated && j?.ok !== false && j?.pending !== true && j?.result !== 'error');
    if (!confirmed) {
      if (gate.pendingRenew && !this._rollingRevoked(gate)) this._scheduleRollingProvision();
      return true;
    }
    if (explicitNewEpoch && Number.isFinite(want) && Number(j.new_epoch) !== want) return true;
    let switched = false;
    try { switched = gate.onRenewAck(j) === true; } catch (e) { this._warnE2E('Rolling ACK не применён', e); }
    if (switched) {
      this._rollingProvisionReqId = '';
      this._clearRollingProvisionTimer();
      this._rollingProvisionBackoffMs = ROLLING_PROVISION_MIN_MS;
      this._rollingRetryAfterAt = 0;
      this._lastRollingProvisionAt = 0;
      this.emitLog({ ts: Date.now(), action: 'rolling_renew', ok: true, message: `Rolling-коды установлены (эпоха ${j?.new_epoch ?? gate.epoch})`, direction: 'in', reqId: rid });
    } else if (gate.pendingRenew && !this._rollingRevoked(gate)) {
      this._scheduleRollingProvision();
    }
    return true;
  }

  _noteRollingState(s, live) {
    if (!live || !s || typeof s !== 'object') return;
    // 5.52: reconcile two-phase confirm with cmd_guard.confirm_mode_enabled even
    // when no rolling gate is available (confirm is independent of rolling).
    {
      const cg0 = s.cmd_guard && typeof s.cmd_guard === 'object' ? s.cmd_guard : null;
      const rs0 = (s.rolling_state && typeof s.rolling_state === 'object') ? s.rolling_state
        : (s.rolling && typeof s.rolling === 'object') ? s.rolling : null;
      const huRev0 = cg0?.mode_rev ?? rs0?.mode_rev ?? s.mode_rev ?? null;
      const huRevNum0 = huRev0 != null ? Number(huRev0) : NaN;
      const knownBefore0 = Number(this._securityModeKnown) || 0;
      const staleMode0 = Number.isFinite(huRevNum0) && huRevNum0 >= 0 && huRevNum0 < knownBefore0;
      if (Number.isFinite(huRevNum0) && huRevNum0 >= 0) this._noteSecurityModeRev(huRevNum0);
      let huConfirm0 = null;
      if (cg0 && typeof cg0.confirm_mode_enabled === 'boolean') huConfirm0 = cg0.confirm_mode_enabled;
      else if (cg0 && typeof cg0.confirm_mode === 'boolean') huConfirm0 = cg0.confirm_mode;
      else if (rs0 && typeof rs0.confirm_mode_enabled === 'boolean') huConfirm0 = rs0.confirm_mode_enabled;
      else if (typeof s.confirm_mode_enabled === 'boolean') huConfirm0 = s.confirm_mode_enabled;
      if (huConfirm0 != null && !staleMode0) this._reconcileHuConfirmMode(huConfirm0, 'state');
    }
    const gate = this._rollingGate();
    if (!gate) return;
    const cg = s.cmd_guard && typeof s.cmd_guard === 'object' ? s.cmd_guard : null;
    const rs = (s.rolling_state && typeof s.rolling_state === 'object') ? s.rolling_state
      : (s.rolling && typeof s.rolling === 'object') ? s.rolling : null;
    // Authoritative mode from cmd_guard / rolling_state: confirms a lost ACK or
    // detects a desync (e.g. HU still ON while the phone toggle is OFF).
    let huRolling = null;
    if (cg && typeof cg.rolling_enabled === 'boolean') huRolling = cg.rolling_enabled;
    else if (rs && typeof rs.rolling_enabled === 'boolean') huRolling = rs.rolling_enabled;
    else if (rs && typeof rs.enabled === 'boolean') huRolling = rs.enabled;
    else if (typeof s.rolling_enabled === 'boolean') huRolling = s.rolling_enabled;
    const huRev = cg?.mode_rev ?? rs?.mode_rev ?? s.mode_rev ?? null;
    const huRevNum = huRev != null ? Number(huRev) : NaN;
    const knownBefore = Number(this._securityModeKnown) || 0;
    // A live state snapshot published before the latest set_security ACK/state
    // carries an older mode_rev: never let it undo the just-confirmed mode.
    const staleMode = Number.isFinite(huRevNum) && huRevNum >= 0 && huRevNum < knownBefore;
    if (Number.isFinite(huRevNum) && huRevNum >= 0) this._noteSecurityModeRev(huRevNum);
    if (huRolling != null && !staleMode) this._reconcileHuRollingMode(gate, huRolling, 'state');
    // 5.54: lift a stale local ROLLING_DEVICE_REVOKED from the authoritative
    // HU blocked_devices even while rolling is disabled locally: the HU may have
    // already unblocked/reset the slot (blocked_devices no longer lists our id).
    // Fail-closed: a list that still contains our id (or no list at all) keeps
    // the block; the comparison is lowercase, entries may be strings or {device_id}.
    try {
      if (gate._blocked && gate._blocked.code === 'ROLLING_DEVICE_REVOKED') {
        const blocked = (cg && Array.isArray(cg.blocked_devices)) ? cg.blocked_devices
          : (rs && Array.isArray(rs.blocked_devices) ? rs.blocked_devices : null);
        if (blocked) {
          let own = '';
          try { own = String(gate.deviceId || (typeof gate._ensureDeviceId === 'function' ? gate._ensureDeviceId() : '') || '').trim().toLowerCase(); } catch {}
          let listed = false;
          if (own) {
            for (const bl of blocked) {
              const bid = bl && typeof bl === 'object' ? (bl.device_id != null ? bl.device_id : bl.deviceId) : bl;
              if (String(bid != null ? bid : '').trim().toLowerCase() === own) { listed = true; break; }
            }
          }
          if (own && !listed) {
            let cleared = false;
            try { cleared = gate._clearDeviceRevoked?.('state_unblocked') === true; } catch {}
            if (cleared) {
              this.emitLog({ ts: Date.now(), action: 'rolling_unblock', ok: true, direction: 'in', message: 'ГУ больше не блокирует устройство: локальная блокировка снята' });
            }
          }
        }
      }
    } catch {}
    // Rolling disabled: never provision/renew from HU state (no token drain,
    // no rolling_renew while the user turned it off).
    if (!this._rollingEnabled(gate)) return;
    // Pending enable waits for the set_security ACK/state, not for a provision timer.
    if (gate._blocked && gate._blocked.code === 'ROLLING_REENABLE_PENDING') return;
    let res = null;
    try { res = gate.onState?.(s) ?? null; } catch {}
    if (this._rollingRevoked(gate)) return; // state/ACK revoked the device
    // Unblocked after revoke: the local list was dropped; start a fresh
    // initial provision immediately (bypass cooldown/stale request ids).
    if (res && res.unblocked) {
      this._rollingProvisionReqId = '';
      this._lastRollingProvisionAt = 0;
      this._rollingProvisionBackoffMs = ROLLING_PROVISION_MIN_MS;
      this._clearRollingProvisionTimer();
    }
    // Floor-aware recovery: the gate raised the pending epoch from the HU
    // floor and cleared req_id; force a fresh provisioning request now.
    if (res && res.floorBumped) { this._maybeProvisionRolling(true); return; }
    // Device mode: the gate selected its own entry; top-level epoch belongs to
    // the legacy slot and must not drive provisioning.
    const deviceMode = !!(res && res.device);
    const huEpoch = Number(rs?.epoch ?? s.rolling_epoch);
    const unseeded = !deviceMode && !!(rs && (rs.unseeded === true || rs.initialized === false));
    // While a renew is pending, ordinary state never republishes it: one
    // throttled retry timer owns the retry (cooldown/backoff/retry_after).
    if (!gate.initialized || unseeded) {
      if (gate.pendingRenew) this._scheduleRollingProvision();
      else this._maybeProvisionRolling(true, Number.isFinite(huEpoch) ? huEpoch : 0);
    } else if (deviceMode) {
      if (gate.pendingRenew) this._scheduleRollingProvision();
      else this._maybeTriggerRollingRenew();
    } else if ((Number.isFinite(huEpoch) && huEpoch !== Number(gate.epoch || 0))
      || (res && res.resync === true)) {
      if (gate.pendingRenew) this._scheduleRollingProvision();
      else this._maybeProvisionRolling(true, Number.isFinite(huEpoch) && huEpoch > 0 ? huEpoch : 0);
    }
  }

  /** Notify the app (if loaded) that the HU confirmed/rolled back a mode. */
  _notifySecurityConfirmed(want, info = {}) {
    try {
      if (typeof window !== 'undefined' && typeof window.__ccOnSecurityModeConfirmed === 'function') {
        window.__ccOnSecurityModeConfirmed(!!want, info || {});
      }
    } catch {}
  }

  /** Reconcile authoritative cmd_guard.rolling_enabled with intent + gate. */
  _reconcileHuRollingMode(gate, huRolling, source = 'state') {
    if (!gate || typeof huRolling !== 'boolean') return false;
    const it = this._securityIntent;
    const want = it && typeof it.rolling_enabled === 'boolean' ? it.rolling_enabled : undefined;
    if (want !== undefined) {
      if (want === huRolling) {
        this._confirmSecurityIntent(want, source, {
          rolling_enabled: huRolling,
          message: want ? 'ГУ подтвердил включение rolling-кодов (по состоянию)' : 'ГУ подтвердил отключение rolling-кодов (по состоянию)',
        });
        return true;
      }
      // HU still reports the opposite mode: keep retrying with backoff.
      if (this.connected && !this._securityIntentTimer) this._scheduleSecurityIntent();
      return false;
    }
    if (!this._rollingEnabled(gate)) {
      if (gate._disablePending && huRolling === false) {
        try { gate.confirmRollingDisabled?.('state'); } catch {}
        this._notifySecurityConfirmed(false, { source });
        this.emitLog({ ts: Date.now(), action: 'set_security', ok: true, direction: 'in', message: 'ГУ подтвердил отключение rolling-кодов (по состоянию)' });
        return true;
      }
      return false;
    }
    if (huRolling === false) {
      // Ignore a just-after-switch stale snapshot (state published before the
      // confirm ACK, usually without mode_rev) for a short settle window.
      const sinceConfirm = Date.now() - (Number(this._securityModeConfirmedAt) || 0);
      if (sinceConfirm >= 0 && sinceConfirm < 12000) return false;
      // HU is authoritative: another phone disabled rolling or an old disable
      // landed. Drop local seeds instead of keeping a mode the HU rejects.
      try { gate.confirmRollingDisabled?.('state_authoritative'); } catch {}
      this._clearRollingProvisionTimer();
      this._rollingProvisionReqId = '';
      this._notifySecurityConfirmed(false, { source: 'state_authoritative' });
      this.emitLog({ ts: Date.now(), action: 'set_security', ok: null, direction: 'in', message: 'ГУ сообщает: rolling-коды выключены; локальные коды сброшены' });
      return true;
    }
    return false;
  }

  /** Reconcile the phone two-phase confirm with the HU cmd_guard state/ACK.
      HU is authoritative: when confirm is ON on the HU the phone must also
      add nonce + ask confirmation (otherwise every control command is rejected). */
  _reconcileHuConfirmMode(huConfirm, source = 'state') {
    if (typeof huConfirm !== 'boolean') return false;
    const it = this._securityIntent;
    if (it && typeof it.confirm_mode_enabled === 'boolean' && it.confirm_mode_enabled !== huConfirm) {
      if (this.connected && !this._securityIntentTimer) this._scheduleSecurityIntent();
      return false;
    }
    let gate = null;
    try { gate = this.appHooks?.confirmGate || (typeof window !== 'undefined' ? (window.CommandConfirmGate || window.TwoPhaseConfirm) : null); } catch {}
    let localOn = null;
    try {
      if (typeof window !== 'undefined' && typeof window.__ccTwoPhaseEnabled === 'function') localOn = !!window.__ccTwoPhaseEnabled();
      else if (gate && typeof gate.isEnabled === 'function') localOn = !!gate.isEnabled();
    } catch {}
    let changed = false;
    if (localOn === null || localOn !== huConfirm) {
      try {
        if (typeof window !== 'undefined' && typeof window.__ccOnConfirmModeFromHu === 'function') {
          changed = window.__ccOnConfirmModeFromHu(huConfirm, { source }) !== false;
        }
      } catch {}
    }
    if (gate) {
      try {
        if (typeof gate.setEnabled === 'function' && typeof gate.isEnabled === 'function'
            && !!gate.isEnabled() !== huConfirm) gate.setEnabled(huConfirm);
      } catch {}
      if (huConfirm && !this.appHooks.confirmGate) {
        this.appHooks.confirmGate = gate;
        try { this._autoWireAppGates(); } catch {}
      }
    }
    if (changed) {
      this.emitLog({ ts: Date.now(), action: 'set_security', ok: true, direction: 'in',
        message: huConfirm
          ? 'ГУ сообщает: двухфазное подтверждение включено; включено на телефоне'
          : 'ГУ сообщает: двухфазное подтверждение выключено; выключено на телефоне' });
    }
    return changed;
  }

  /** Alias used by app.js security-mode flow. */
  setSecurityMode(mode = {}) {
    return this.syncSecuritySettings(mode);
  }

  setRollingCode(code) {
    this.rollingCode.code = code == null ? null : code;
    return this.rollingCode.code;
  }

  /** Send reset_security now (E2E, tokenless) and wait for its ACK. On a lost
      ACK/timeout the request is persisted and retried on connect/resume/state. */
  async sendResetSecurity(opts = {}) {
    const o = opts && typeof opts === 'object' ? opts : {};
    const reqId = o.reqId || uid();
    let res = null;
    try {
      res = await this.command('reset_security', { ts: Date.now() }, reqId);
    } catch (e) {
      const out = { ok: false, confirmed: false, reqId, code: e?.code || '', message: e?.message || String(e) };
      this.queueResetSecurity({ needUnblock: o.needUnblock === true, device: o.device || '' }, false);
      this._scheduleResetRetry();
      return out;
    }
    const confirmed = res?.ok !== false && res?.confirmed === true;
    if (confirmed) {
      if (this._pendingResetSecurity) this._clearPendingResetSecurity();
    } else {
      // Unconfirmed (pending/timeout/error): keep the durable request for retry.
      this.queueResetSecurity({ needUnblock: o.needUnblock === true, device: o.device || '' }, false);
      this._scheduleResetRetry();
    }
    return {
      ok: res?.ok !== false,
      confirmed,
      reqId,
      state: res?.state,
      message: res?.message || '',
    };
  }

  /** No live link / unconfirmed: persist reset_security (and optional self-unblock). */
  queueResetSecurity(opts = {}, autoSend = true) {
    const o = opts && typeof opts === 'object' ? opts : {};
    const prev = this._pendingResetSecurity && typeof this._pendingResetSecurity === 'object'
      ? this._pendingResetSecurity : null;
    const needUnblock = o.needUnblock !== undefined ? o.needUnblock === true : !!(prev && prev.needUnblock);
    const device = o.device != null && String(o.device).trim()
      ? String(o.device).trim().toLowerCase()
      : (prev && prev.device ? prev.device : '');
    this._pendingResetSecurity = {
      at: prev && prev.at ? prev.at : Date.now(),
      needUnblock: needUnblock,
      device: device,
      attempts: prev ? Math.max(0, Number(prev.attempts) || 0) : 0,
    };
    this._persistPendingResetSecurity();
    if (autoSend && this.connected) this._maybeSendResetSecurity();
    return true;
  }

  _persistPendingResetSecurity() {
    try {
      if (this._pendingResetSecurity) localStorage.setItem(RESET_INTENT_KEY, JSON.stringify(this._pendingResetSecurity));
      else localStorage.removeItem(RESET_INTENT_KEY);
    } catch {}
  }

  _clearPendingResetSecurity() {
    this._pendingResetSecurity = null;
    this._resetSending = false;
    this._resetRetryAt = 0;
    this._resetRetryBackoffMs = RESET_RETRY_MIN_MS;
    this._clearResetRetryTimer();
    this._persistPendingResetSecurity();
  }

  _clearResetRetryTimer() {
    if (this._resetRetryTimer) clearTimeout(this._resetRetryTimer);
    this._resetRetryTimer = null;
  }

  _scheduleResetRetry(delay = 0) {
    if (!this._pendingResetSecurity || this._userClosed) return;
    const wait = Math.max(0, Number(delay) || Number(this._resetRetryBackoffMs) || RESET_RETRY_MIN_MS);
    const at = Date.now() + wait;
    if (this._resetRetryTimer && (this._resetRetryAt || 0) <= at) return;
    this._clearResetRetryTimer();
    this._resetRetryAt = at;
    this._resetRetryTimer = setTimeout(() => {
      this._resetRetryTimer = null;
      this._resetRetryAt = 0;
      this._maybeSendResetSecurity();
    }, wait);
  }

  _maybeSendResetSecurity() {
    const pending = this._pendingResetSecurity;
    if (!pending || !this.connected || this._userClosed) return false;
    if (this._resetSending) return false;
    const now = Date.now();
    if (this._resetRetryAt && now < this._resetRetryAt) {
      this._scheduleResetRetry(this._resetRetryAt - now);
      return false;
    }
    this._resetRetryBackoffMs = Math.min(
      RESET_RETRY_MAX_MS,
      Math.max(RESET_RETRY_MIN_MS, (Number(this._resetRetryBackoffMs) || RESET_RETRY_MIN_MS) * 2)
    );
    // Self-unblock first when the device was revoked/blocked.
    if (pending.needUnblock && pending.device) {
      this._resetSending = true;
      const reqId = uid();
      this.command('rolling_unblock', { rolling_device: pending.device, ts: now }, reqId)
        .then(res => {
          this._resetSending = false;
          if (this._pendingResetSecurity !== pending) return;
          const okUnblock = !!res && res.ok !== false;
          if (okUnblock) {
            pending.needUnblock = false;
            pending.attempts = Math.max(0, Number(pending.attempts) || 0) + 1;
            this._persistPendingResetSecurity();
            this.emitLog({ ts: Date.now(), action: 'rolling_unblock', ok: true, message: 'Устройство разблокировано на ГУ; отправляю reset_security', direction: 'out', reqId });
            this._maybeSendResetSecurity();
          } else {
            this._scheduleResetRetry();
            this.emitLog({ ts: Date.now(), action: 'rolling_unblock', ok: false, message: 'ГУ не подтвердил разблокировку устройства; повтор позже', direction: 'out', reqId });
          }
        })
        .catch(e => {
          this._resetSending = false;
          if (this._pendingResetSecurity !== pending) return;
          this._scheduleResetRetry();
          this.emitLog({ ts: Date.now(), action: 'rolling_unblock', ok: false, message: 'rolling_unblock не отправлен: ' + (e?.message || e), direction: 'out', reqId });
        });
      return true;
    }
    this._resetSending = true;
    pending.attempts = Math.max(0, Number(pending.attempts) || 0) + 1;
    this._persistPendingResetSecurity();
    const reqId = uid();
    this.command('reset_security', { ts: now }, reqId)
      .then(res => {
        this._resetSending = false;
        if (this._pendingResetSecurity !== pending) return;
        const ok = !!res && res.ok !== false && (res.confirmed === true || res.ok === true);
        if (ok) {
          this._clearPendingResetSecurity();
          this.emitLog({ ts: Date.now(), action: 'reset_security', ok: true, message: 'reset_security подтверждён ГУ', direction: 'out', reqId });
        } else {
          this._scheduleResetRetry();
          this.emitLog({ ts: Date.now(), action: 'reset_security', ok: null, message: 'ГУ не подтвердил reset_security; повтор позже', direction: 'out', reqId });
        }
      })
      .catch(e => {
        this._resetSending = false;
        if (this._pendingResetSecurity !== pending) return;
        this._scheduleResetRetry();
        this.emitLog({ ts: Date.now(), action: 'reset_security', ok: false, message: 'reset_security не отправлен: ' + (e?.message || e), direction: 'out', reqId });
      });
    return true;
  }

  /** Lift this phone's revocation on the HU (tokenless E2E rolling_unblock). */
  async sendRollingUnblock(deviceId, opts = {}) {
    const gate = this._rollingGate();
    const dev = String(deviceId || (gate && gate.deviceId) || '').trim().toLowerCase();
    if (!/^[0-9a-f]{16}$/.test(dev)) {
      return { ok: false, confirmed: false, error: 'bad_device', message: 'Нет идентификатора устройства' };
    }
    const reqId = (opts && opts.reqId) || uid();
    try {
      const res = await this.command('rolling_unblock', { rolling_device: dev, ts: Date.now() }, reqId);
      return {
        ok: res?.ok !== false,
        confirmed: res?.confirmed === true,
        reqId,
        state: res?.state,
        message: res?.message || '',
      };
    } catch (e) {
      return { ok: false, confirmed: false, reqId, code: e?.code || '', message: e?.message || String(e) };
    }
  }

  /* ---------------- reliable set_security toggle ---------------- */

  _persistSecurityIntent() {
    try {
      if (this._securityIntent) localStorage.setItem(SECURITY_INTENT_KEY, JSON.stringify(this._securityIntent));
      else localStorage.removeItem(SECURITY_INTENT_KEY);
    } catch {}
  }

  /** Highest known mode revision (gate + fresh HU ACK), never Date.now(). */
  _securityRevBase() {
    let rev = Number(this._securityModeKnown) || 0;
    try { rev = Math.max(rev, Number(this._rollingGate()?.modeRev) || 0); } catch {}
    return Math.max(0, Math.floor(rev));
  }

  /** Monotonic mode_rev from a fresh cmd_guard/rolling_state/security ACK. */
  _noteSecurityModeRev(value) {
    const n = Number(value);
    if (!Number.isFinite(n) || n < 0) return this._securityRevBase();
    this._securityModeKnown = Math.max(Number(this._securityModeKnown) || 0, Math.floor(n));
    try { this._rollingGate()?.noteHuModeRev?.(this._securityModeKnown); } catch {}
    return this._securityModeKnown;
  }

  _ackModeRev(j) {
    return j?.mode_rev ?? j?.modeRev ?? j?.cmd_guard?.mode_rev
      ?? j?.state?.mode_rev ?? j?.state?.cmd_guard?.mode_rev
      ?? j?.state?.rolling_state?.mode_rev
      ?? j?.rolling_state?.mode_rev ?? null;
  }

  _staleModeRevAck(j) {
    const text = String(j?.error || j?.message || j?.detail || j?.result || '').toLowerCase();
    return /stale_(mode_)?rev/.test(text);
  }

  /** rolling_enabled reported by an ACK (root, state, cmd_guard, rolling_state). */
  _ackRollingEnabled(j) {
    const pick = v => typeof v === 'boolean' ? v
      : (v === 1 || v === '1' || v === 'true' ? true
        : (v === 0 || v === '0' || v === 'false' ? false : null));
    let v = pick(j?.rolling_enabled);
    const st = j?.state && typeof j.state === 'object' ? j.state : null;
    if (v == null && st) {
      v = pick(st.rolling_enabled);
      if (v == null && st.cmd_guard && typeof st.cmd_guard === 'object') v = pick(st.cmd_guard.rolling_enabled);
      if (v == null && st.rolling_state && typeof st.rolling_state === 'object') {
        v = pick(st.rolling_state.rolling_enabled ?? st.rolling_state.enabled);
      }
    }
    if (v == null && j?.cmd_guard && typeof j.cmd_guard === 'object') v = pick(j.cmd_guard.rolling_enabled);
    return v;
  }

  /** confirm_mode_enabled reported by an ACK (root, state/cmd_guard/rolling_state). */
  _ackConfirmModeEnabled(j) {
    const pick = v => typeof v === 'boolean' ? v
      : (v === 1 || v === '1' || v === 'true' ? true
        : (v === 0 || v === '0' || v === 'false' ? false : null));
    let v = pick(j?.confirm_mode_enabled);
    const st = j?.state && typeof j.state === 'object' ? j.state : null;
    if (v == null && st) {
      v = pick(st.confirm_mode_enabled);
      if (v == null && st.cmd_guard && typeof st.cmd_guard === 'object') v = pick(st.cmd_guard.confirm_mode_enabled);
    }
    if (v == null && j?.cmd_guard && typeof j.cmd_guard === 'object') v = pick(j.cmd_guard.confirm_mode_enabled);
    return v;
  }

  _resolveSecurityIntentWaiters(res) {
    const waiters = this._securityIntentWaiters.splice(0);
    for (const fn of waiters) { try { fn(res); } catch {} }
  }

  /**
   * setSecurityIntent(want[, opts]) - reliable set_security toggle.
   * Persists {rolling_enabled, confirm_mode_enabled} until the HU ACKs the
   * requested value; retries with backoff and resends on reconnect/resume/wake.
   * Returns {ok, confirmed, pending, message} (pending while the HU is away).
   */
  setSecurityIntent(want = {}, opts = {}) {
    const w = want && typeof want === 'object' ? want : {};
    const rolling = typeof w.rolling_enabled === 'boolean' ? w.rolling_enabled : undefined;
    const confirm = typeof w.confirm_mode_enabled === 'boolean' ? w.confirm_mode_enabled : undefined;
    if (rolling === undefined && confirm === undefined) {
      return Promise.resolve({ ok: false, confirmed: false, pending: false, message: 'Нет режима для отправки' });
    }
    this._securityIntent = {
      rolling_enabled: rolling,
      confirm_mode_enabled: confirm,
      createdAt: Date.now(),
      attempts: 0,
      mode_rev: Number.isFinite(Number(opts.modeRev)) ? Math.max(0, Math.floor(Number(opts.modeRev))) : null,
    };
    this._persistSecurityIntent();
    this._securityIntentBackoffMs = SECURITY_INTENT_MIN_MS;
    this._securityIntentAt = 0;
    this._securityIntentReqId = '';
    let done = null;
    if (opts.wait !== false) {
      done = new Promise(resolve => {
        this._securityIntentWaiters.push(resolve);
        const timer = setTimeout(() => {
          this._resolveSecurityIntentWaiters({
            ok: true, confirmed: false, pending: true,
            message: this.connected
              ? 'ГУ не подтвердил режим: повтор при следующем ответе автомобиля'
              : 'Сохранено: ГУ получит режим при подключении',
          });
        }, SECURITY_INTENT_WAIT_MS);
        if (timer && typeof timer.unref === 'function') timer.unref();
      });
    }
    this._maybeSendSecurityIntent(true);
    return done || Promise.resolve({
      ok: true, confirmed: false, pending: true,
      message: this.connected ? 'Режим отправлен: ждём ACK ГУ' : 'Сохранено: ГУ получит режим при подключении',
    });
  }

  _maybeSendSecurityIntent(force = false) {
    const it = this._securityIntent;
    if (!it || this._userClosed) return false;
    // 5.40: set_security requires the SETTINGS feature bit.
    if (!licenseAllows('set_security')) {
      this._clearSecurityIntentTimer();
      return false;
    }
    // No hard attempt cap: a sleeping/offline HU must still get the mode change
    // when it wakes. Attempts are only logged; retry frequency is bounded by
    // the 5 s -> 60 s backoff and by connectivity (no timer without a link).
    if (!this.connected || !this.client?.connected) {
      // No link: do not spin a 10 s timer. connect/resume/state re-trigger it.
      this._clearSecurityIntentTimer();
      return false;
    }
    if (this._securityIntentSending) { this._scheduleSecurityIntent(500); return false; }
    const now = Date.now();
    const backoff = Number(this._securityIntentBackoffMs) || SECURITY_INTENT_MIN_MS;
    if (!force && now - (this._securityIntentAt || 0) < backoff) {
      this._scheduleSecurityIntent(backoff - (now - (this._securityIntentAt || 0)));
      return false;
    }
    this._securityIntentAt = now;
    it.attempts = (Number(it.attempts) || 0) + 1;
    this._securityIntentBackoffMs = Math.min(
      SECURITY_INTENT_BACKOFF_MAX_MS,
      Math.max(SECURITY_INTENT_MIN_MS, backoff * 2)
    );
    const modeReqId = uid();
    this._securityIntentReqId = modeReqId;
    // Never below the last known HU revision + 1: stale_mode_rev is avoided.
    const rev = Math.max(this._securityRevBase(), Number(it.mode_rev) || 0) + 1;
    it.mode_rev = rev;
    this._persistSecurityIntent();
    const params = { rolling_cmd: 'set_security', mode_rev: rev, ts: now };
    if (typeof it.rolling_enabled === 'boolean') params.rolling_enabled = it.rolling_enabled;
    if (typeof it.confirm_mode_enabled === 'boolean') params.confirm_mode_enabled = it.confirm_mode_enabled;
    this._securityIntentSending = true;
    this._publish('set_security', params, modeReqId)
      .then(() => this.emitLog({
        ts: Date.now(), action: 'set_security', ok: null, direction: 'out', reqId: modeReqId,
        message: `Режим защиты отправлен на ГУ (rolling ${params.rolling_enabled ? 'вкл' : 'выкл'}, rev ${rev})`,
      }))
      .catch(e => {
        this.emitLog({ ts: Date.now(), action: 'set_security', ok: false, direction: 'out', reqId: modeReqId, message: 'set_security не отправлен: ' + e.message });
        this._scheduleSecurityIntent();
      })
      .finally(() => { this._securityIntentSending = false; });
    this._scheduleSecurityIntent();
    return true;
  }

  /** Result ACK of the persisted toggle intent (set_security). */
  /** Terminal set_security refusal: retries would loop forever (R4 P2-6). */
  _securityIntentFailText(j) {
    return String(j?.error || j?.reason || j?.code || j?.result || j?.status || '')
      .toLowerCase() + ' ' + String(j?.message || j?.detail || '').toLowerCase();
  }

  _securityIntentTerminal(j) {
    const text = this._securityIntentFailText(j);
    if (/stale_(mode_)?rev|stale_ts|rate_limited|retry_after|timeout|pending|need_renew/.test(text)) return '';
    if (/unknown[_ ]?cmd|unsupported|not[_ ]?supported|bad_request|invalid|bad_mode_?rev|mode_rev_required|device_revoked|revoked|disabled|denied|rejected|forbidden|too_many_devices|bad_device/.test(text)) {
      return String(j?.error || j?.reason || j?.code || j?.result || 'rejected').toLowerCase();
    }
    return '';
  }

  _failSecurityIntentTerminal(reason, rid, message) {
    const failed = this._securityIntent;
    const want = failed && typeof failed.rolling_enabled === 'boolean' ? failed.rolling_enabled : undefined;
    this._securityIntent = null;
    this._securityIntentReqId = '';
    this._persistSecurityIntent();
    this._clearSecurityIntentTimer();
    this._securityIntentBackoffMs = SECURITY_INTENT_MIN_MS;
    // Terminal refusal: roll the local gate back to the opposite (authoritative)
    // state and stop every background provision/renew retry for this toggle.
    this._clearRollingProvisionTimer();
    this._rollingProvisionReqId = '';
    let actual = false;
    try {
      const gate = this._rollingGate();
      if (gate && typeof gate.setRollingEnabled === 'function') {
        let cur = false;
        try {
          cur = typeof gate.isRollingEnabled === 'function' ? !!gate.isRollingEnabled() : gate.enabled === true;
        } catch { cur = false; }
        if (want === false) {
          // Disable refused: HU still requires rolling; restore the preserved list.
          try { if (typeof gate.rollbackDisablePending === 'function') gate.rollbackDisablePending(); } catch {}
          try { actual = typeof gate.isRollingEnabled === 'function' ? !!gate.isRollingEnabled() : cur; } catch { actual = cur; }
        } else if (want === true) {
          // Enable refused: roll the local gate back to disabled and wipe seeds.
          if (cur) gate.setRollingEnabled(false);
          else if (gate._blocked && gate._blocked.code === 'ROLLING_REENABLE_PENDING') {
            gate._blocked = null;
            gate.pendingRenew = null;
          }
          try { if (typeof gate.confirmRollingDisabled === 'function') gate.confirmRollingDisabled(); } catch {}
          if (gate._blocked && gate._blocked.code === 'ROLLING_REENABLE_PENDING') {
            gate._blocked = null;
            gate.pendingRenew = null;
            try { gate._persist?.(); } catch {}
          }
          actual = false;
        } else {
          actual = cur;
        }
      }
    } catch {}
    if (typeof want === 'boolean') {
      this._securityModeConfirmedAt = Date.now();
      this._notifySecurityConfirmed(actual, { rollback: true, terminal: true, error: String(reason || '') });
    }
    const text = message || ('ГУ отказал в смене режима защиты (' + (reason || 'rejected') + '); повторы остановлены');
    this.emitLog({ ts: Date.now(), action: 'set_security', ok: false, direction: 'in', reqId: rid, message: text });
    this._resolveSecurityIntentWaiters({
      ok: false, confirmed: false, pending: false, terminal: true,
      error: reason || 'rejected', rolling_enabled: actual, failed_intent: failed || null, message: text,
    });
  }

  /** Finish a set_security intent as confirmed (ACK or authoritative state). */
  _confirmSecurityIntent(want, source, extra = {}) {
    this._securityIntent = null;
    this._securityIntentReqId = '';
    this._persistSecurityIntent();
    this._clearSecurityIntentTimer();
    this._securityIntentBackoffMs = SECURITY_INTENT_MIN_MS;
    let gate = null;
    try { gate = this._rollingGate(); } catch {}
    if (want === true) {
      // Clear ROLLING_REENABLE_PENDING so state/provisioning works after a lost ACK.
      try { if (gate && typeof gate.confirmRollingEnabled === 'function') gate.confirmRollingEnabled(); } catch {}
    } else if (want === false) {
      // HU confirmed OFF: now safe to wipe the preserved seed/standby.
      try { if (gate && typeof gate.confirmRollingDisabled === 'function') gate.confirmRollingDisabled(); } catch {}
    }
    if (typeof want === 'boolean') {
      this._securityModeConfirmedAt = Date.now();
      this._notifySecurityConfirmed(want, { source: source || 'ack', mode_rev: this._securityRevBase() });
    }
    this._resolveSecurityIntentWaiters({
      ok: true, confirmed: true, pending: false,
      rolling_enabled: want, mode_rev: this._securityRevBase(),
      message: extra.message || (want === undefined ? 'ГУ подтвердил режим'
        : (want ? 'ГУ подтвердил режим: rolling-коды включены' : 'ГУ подтвердил режим: rolling-коды выключены')),
    });
    const src = source === 'state' ? ' (по состоянию ГУ)' : '';
    this.emitLog({
      ts: Date.now(), action: 'set_security', ok: true, direction: 'in', reqId: extra.reqId || '',
      message: `ГУ подтвердил режим защиты${src} (${want === undefined ? 'режим' : (want ? 'rolling включены' : 'rolling выключены')})`,
    });
    if (want === true) {
      try {
        if (gate && this._rollingEnabled(gate)) this._maybeProvisionRolling(true, 0, false);
      } catch {}
    }
    return true;
  }

  /** Result ACK of the persisted toggle intent (set_security). */
  _onSecurityIntentAck(j, rid, live = true) {
    const it = this._securityIntent;
    if (!it) return false;
    const mine = this._securityIntentReqId && String(rid) === String(this._securityIntentReqId);
    // Only an ACK correlated with our own request may confirm/rollback the
    // toggle; foreign/live set_security ACKs (another req_id) must not close it.
    if (!mine) return false;
    this._noteSecurityModeRev(this._ackModeRev(j));
    if (this._staleModeRevAck(j)) {
      this.emitLog({ ts: Date.now(), action: 'set_security', ok: null, direction: 'in', reqId: rid, message: 'ГУ: устаревший mode_rev, повтор с новым' });
      this._securityIntentBackoffMs = SECURITY_INTENT_MIN_MS;
      this._securityIntentAt = 0;
      this._maybeSendSecurityIntent(true);
      return true;
    }
    const explicitFail = j?.ok === false || j?.ack === false || j?.success === false
      || ['error', 'fail', 'failed', 'rejected', 'denied'].includes(String(j?.result ?? j?.status ?? '').toLowerCase());
    // stale_ts: the packet waited in the HU persistent queue > 30 s. Resend
    // at once with a fresh ts instead of sitting on the max backoff (P2-6).
    if (explicitFail && /stale_ts/.test(this._securityIntentFailText(j))) {
      this.emitLog({ ts: Date.now(), action: 'set_security', ok: null, direction: 'in', reqId: rid, message: 'ГУ: устаревший ts, повтор сразу' });
      this._securityIntentBackoffMs = SECURITY_INTENT_MIN_MS;
      this._securityIntentAt = 0;
      this._maybeSendSecurityIntent(true);
      return true;
    }
    const want = it.rolling_enabled;
    const got = this._ackRollingEnabled(j);
    const wantConfirm = it.confirm_mode_enabled;
    const gotConfirm = this._ackConfirmModeEnabled(j);
    const confirmMismatch = wantConfirm !== undefined && gotConfirm !== null && gotConfirm !== wantConfirm;
    // Success only when the HU explicitly reports the requested rolling mode
    // (and, when echoed, the requested confirm_mode_enabled).
    if (!explicitFail && !confirmMismatch && (want === undefined || got === want)) {
      this._confirmSecurityIntent(want, 'ack', { rolling_enabled: got, reqId: rid });
      return true;
    }
    if (!explicitFail) {
      // Accepted, but the HU reports the opposite mode (or confirm mismatch):
      // count as a failed attempt and resend with backoff (never a storm).
      this._scheduleSecurityIntent();
      return true;
    }
    if (explicitFail) {
      const terminal = this._securityIntentTerminal(j);
      if (terminal) {
        this._failSecurityIntentTerminal(terminal, rid,
          'ГУ отклонил режим защиты (' + terminal + '); повторы остановлены');
        return true;
      }
    }
    this._scheduleSecurityIntent();
    return true;
  }

  _scheduleSecurityIntent(delay = 0) {
    if (!this._securityIntent || this._userClosed) return;
    const wait = Math.max(0, Number(delay) || Number(this._securityIntentBackoffMs) || SECURITY_INTENT_MIN_MS);
    const at = Date.now() + wait;
    if (this._securityIntentTimer && (this._securityIntentTimerAt || 0) <= at) return;
    this._clearSecurityIntentTimer();
    this._securityIntentTimerAt = at;
    this._securityIntentTimer = setTimeout(() => {
      this._securityIntentTimer = null;
      this._securityIntentTimerAt = 0;
      this._maybeSendSecurityIntent(true);
    }, wait);
  }

  _clearSecurityIntentTimer() {
    if (this._securityIntentTimer) clearTimeout(this._securityIntentTimer);
    this._securityIntentTimer = null;
    this._securityIntentTimerAt = 0;
  }

  /** Security settings sync via the supported set_security command.
      The legacy security_sync is not handled by the HU (unknown cmd), so
      rolling/confirm toggles go through the reliable set_security intent. */
  syncSecuritySettings(settings = {}, reqId = uid()) {
    const s = settings && typeof settings === 'object' ? settings : {};
    const want = {};
    if (typeof s.rolling_enabled === 'boolean') want.rolling_enabled = s.rolling_enabled;
    if (typeof s.confirm_mode_enabled === 'boolean') want.confirm_mode_enabled = s.confirm_mode_enabled;
    if (Object.keys(want).length && typeof this.setSecurityIntent === 'function') {
      return this.setSecurityIntent(want, { modeRev: s.mode_rev });
    }
    return this.command('set_security', {
      rolling_cmd: 'set_security',
      ...s,
      ts: Number(s.ts) > 0 ? Number(s.ts) : Date.now(),
    }, reqId);
  }
}

/* ================= BLE adapter layer =================
   One command path for three transports:
   - window.ChangBLE   native async bridge (op ids + events)
   - window.AndroidBLE legacy synchronous bridge (poll)
   - Web Bluetooth     Chrome fallback
   HMAC envelope, sequence numbers and frame layout stay in BleTransport. */

const BLE_SCAN_TIMEOUT_MS = 5000;
const BLE_CONNECT_TIMEOUT_MS = 20000;
const BLE_NONCE_TIMEOUT_MS = 8000;
const BLE_WRITE_TIMEOUT_MS = 12000;
const BLE_FRAME_TTL_MS = 15000;
const BLE_RECONNECT_DELAYS = [1000, 3000, 7000];
/* A connected-but-silent BLE link is not usable: after this many ms without a
   frame the watchdog probes once and demotes the link if the probe fails.
   The HU publishes state every ~5 s, so 30 s of silence is already abnormal. */
const BLE_STALE_MAX_MS = 30000;
const BLE_WATCHDOG_TICK_MS = 5000;

function bleB64ToBytes(text) {
  const bin = atob(String(text || ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bleBytesToB64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function bleParseNonce(raw) {
  const text = String(raw ?? '').trim();
  if (!text) return '';
  try {
    const j = JSON.parse(text);
    if (j && typeof j.n === 'string') return j.n;
  } catch { /* not JSON */ }
  // Some bridges return base64 of the UTF-8 nonce.
  if (/^[A-Za-z0-9+/=]+$/.test(text) && text.length % 4 === 0) {
    try {
      const decoded = new TextDecoder().decode(bleB64ToBytes(text)).trim();
      if (decoded && decoded !== text) return bleParseNonce(decoded);
    } catch { /* not base64 */ }
  }
  return text.replace(/[^\x20-\x7e]/g, '').trim();
}

/** Auth/trust rejection from the HU: the GATT link is up but commands are not
    allowed (wrong BLE key, blocked device). Returns '' for ordinary errors. */
function bleAuthErrorCode(j) {
  if (!j || typeof j !== 'object') return '';
  const code = String(j.code || '').toLowerCase();
  if (['auth_failed', 'auth_rejected', 'auth_locked', 'device_blocked', 'device_not_trusted'].includes(code)) return code;
  const err = String(j.error || j.message || '').toLowerCase();
  if (/ble_auth_|device_not_trusted|device_blocked|auth_locked/.test(err)) return err.slice(0, 60);
  return '';
}

function bleBridgeAvailable(bridge) {
  if (!bridge) return false;
  try {
    if (typeof bridge.isAvailable === 'function') return !!bridge.isAvailable();
    if (typeof bridge.available === 'function') return !!bridge.available();
    return true;
  } catch { return false; }
}

function getChangBle() {
  if (typeof window === 'undefined') return null;
  const bridge = window.ChangBLE;
  return bleBridgeAvailable(bridge) ? bridge : null;
}

function getLegacyBle() {
  if (typeof window === 'undefined') return null;
  const bridge = window.AndroidBLE;
  return bleBridgeAvailable(bridge) ? bridge : null;
}

/** true if any BLE path is usable: native bridge or Web Bluetooth. */
export function bleAvailable() {
  if (getChangBle() || getLegacyBle()) return true;
  return typeof navigator !== 'undefined' && !!navigator.bluetooth;
}

if (typeof window !== 'undefined') {
  // app.js calls this instead of navigator.bluetooth (WebView has no Web Bluetooth).
  window.bleAvailable = () => bleAvailable();
}

function pickBleDevice(list, savedAddress) {
  const devices = (list || []).filter(Boolean);
  if (!devices.length) return null;
  const addr = d => String(d.address || d.id || '');
  if (savedAddress) {
    const saved = devices.find(d => addr(d).toLowerCase() === String(savedAddress).toLowerCase());
    if (saved) return saved;
  }
  const named = devices.find(d => /changan|extra/i.test(String(d.name || '')));
  if (named) return named;
  return devices.slice().sort((a, b) => (Number(b.rssi) || -999) - (Number(a.rssi) || -999))[0];
}

/* Only the newest ChangBleAdapter receives bridge events; the dispatcher is
   installed once per bridge so reconnect cycles do not chain handlers. */
const _changBleDispatch = new WeakMap();
let _activeChangBleAdapter = null;

class BaseBleAdapter {
  constructor() {
    this.kind = 'base';
    this.framing = 'js';     // 'js' = BleTransport chunks, 'native' = bridge chunks
    this.assembled = false;  // true = bridge delivers reassembled JSON text
  }
  async scan() { return []; }
  async connect() { return {}; }
  async getNonce() { return ''; }
  async subscribe() {}
  async writeChunk() { throw new Error('BLE: запись не поддерживается'); }
  async writeEnvelope() { throw new Error('BLE: запись не поддерживается'); }
  async disconnect() {}
}

/** window.ChangBLE: BleBridgeV2 (ops) or a simple event bridge. */
class ChangBleAdapter extends BaseBleAdapter {
  constructor(bridge) {
    super();
    this.kind = 'changble';
    this.bridge = bridge;
    // BleBridgeV2 exposes generic GATT ops; a simple wrapper exposes
    // getNonce()/listDevices()/write(base64) instead.
    this.ops = typeof bridge.discoverServices === 'function' && typeof bridge.read === 'function';
    // BleBridge (the APK bridge) frames envelopes itself and reassembles RESP
    // indications into JSON text, so we must not double-frame or re-parse it.
    // writeChar() exists only on that bridge; legacy wrappers expose write(base64).
    this.nativeEnvelope = !this.ops && typeof bridge.write === 'function'
      && typeof bridge.writeChar === 'function';
    this.framing = this.nativeEnvelope ? 'native' : 'js';
    this.assembled = this.nativeEnvelope;
    this._pending = new Map();
    this._devices = [];
    this._seen = new Set();
    this._scanDone = null;
    this._onData = null;
    this._onDisc = null;
    this._connected = false;
    this._installEvents();
  }

  _installEvents() {
    _activeChangBleAdapter = this;
    if (!_changBleDispatch.has(this.bridge)) {
      const dispatch = ev => { if (_activeChangBleAdapter) _activeChangBleAdapter._onEvent(ev); };
      _changBleDispatch.set(this.bridge, dispatch);
      try {
        const prev = this.bridge.onEvent;
        this.bridge.onEvent = ev => {
          try { prev?.(ev); } catch {}
          dispatch(ev);
        };
      } catch { /* read-only bridge object */ }
    }
    if (typeof window !== 'undefined' && !window.__changanBleEvent) {
      window.__changanBleEvent = payload => {
        let ev = payload;
        if (typeof payload === 'string') {
          try { ev = JSON.parse(payload); } catch { return; }
        }
        if (_activeChangBleAdapter) _activeChangBleAdapter._onEvent(ev);
      };
    }
  }

  _onEvent(ev) {
    if (!ev || typeof ev !== 'object') return;
    const type = ev.type;
    const data = ev.data && typeof ev.data === 'object' ? ev.data : (ev.data ?? ev);
    if (type === 'op') {
      const p = this._pending.get(data.id);
      if (!p) return;
      this._pending.delete(data.id);
      clearTimeout(p.timer);
      if (data.ok) p.resolve(data.result || {});
      else p.reject(new Error(data.error || `${data.kind || 'BLE'} failed`));
      return;
    }
    if (type === 'scan') {
      const d = data.device || data;
      const address = String(d.address || d.id || '');
      if (!address) return;
      const i = this._devices.findIndex(x => String(x.address || x.id) === address);
      if (i >= 0) this._devices[i] = d;
      else if (!this._seen.has(address)) { this._seen.add(address); this._devices.push(d); }
      return;
    }
    if (type === 'scan_finished' || type === 'scan_stopped') { this._finishScan(); return; }
    if (type === 'connection') {
      const state = String(data.state || '');
      if (state === 'connected') this._connected = true;
      else if (state === 'disconnected') {
        this._connected = false;
        this._onDisc?.(data.status ? `BLE отключён (${data.status})` : 'BLE отключён');
      }
      return;
    }
    if (type === 'connected') { this._connected = true; return; }
    if (type === 'disconnected') {
      this._connected = false;
      this._onDisc?.(data.reason || 'BLE отключён');
      return;
    }
    if (type === 'response') {
      // BleBridge already reassembled the [stream][idx][total] frames.
      if (data.text) this._onData?.(new TextEncoder().encode(String(data.text)), true);
      return;
    }
    if (type === 'notification') {
      const bytes = data.value ? bleB64ToBytes(data.value) : new TextEncoder().encode(data.text || '');
      this._onData?.(bytes, false);
      return;
    }
    if (type === 'data') {
      // Simple bridge: raw frame in base64 or already assembled text.
      if (typeof ev.data === 'string') this._onData?.(bleB64ToBytes(ev.data), false);
      else if (data.data || data.value) this._onData?.(bleB64ToBytes(data.data || data.value), false);
      else if (data.text) this._onData?.(new TextEncoder().encode(data.text), true);
      return;
    }
    if (type === 'error') {
      const msg = data.message || ev.message || 'BLE error';
      for (const [, p] of this._pending) { clearTimeout(p.timer); p.reject(new Error(msg)); }
      this._pending.clear();
    }
  }

  _finishScan() {
    const fn = this._scanDone;
    this._scanDone = null;
    if (fn) fn();
  }

  _ensurePermissions() {
    let ok = true;
    try { if (typeof this.bridge.hasPermissions === 'function') ok = !!this.bridge.hasPermissions(); } catch {}
    if (ok) return;
    try { this.bridge.requestPermissions(); } catch {}
    throw new Error('BLE: разрешите Bluetooth и поиск устройств');
  }

  _waitOp(id, timeoutMs, label = 'operation') {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this._pending.delete(id)) reject(new Error(`BLE ${label}: таймаут`));
      }, timeoutMs || BLE_WRITE_TIMEOUT_MS);
      this._pending.set(id, { resolve, reject, timer });
    });
  }

  _op(method, args, timeoutMs) {
    let id;
    try { id = this.bridge[method](...args); } catch (e) { return Promise.reject(e); }
    if (id === -1 || id === false) return Promise.reject(new Error(`BLE ${method}: отклонено`));
    if (id === true || id === undefined || id === null) return Promise.resolve({});
    return this._waitOp(id, timeoutMs, method);
  }

  async scan(opts = {}) {
    this._ensurePermissions();
    const timeoutMs = opts.timeoutMs || BLE_SCAN_TIMEOUT_MS;
    this._devices = [];
    this._seen.clear();
    if (typeof this.bridge.listDevices === 'function' && !this.ops) {
      await this.bridge.startScan();
      await sleep(Math.min(timeoutMs, 3000));
      try { await this.bridge.stopScan(); } catch {}
      try {
        const list = JSON.parse(this.bridge.listDevices() || '[]');
        return Array.isArray(list) ? list : [];
      } catch { return []; }
    }
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._scanDone = null;
        try { this.bridge.stopScan(); } catch {}
        resolve();
      }, timeoutMs + 1500);
      this._scanDone = () => { clearTimeout(timer); resolve(); };
      try {
        const id = this.bridge.startScan(JSON.stringify([opts.serviceUuid || BLE_SERVICE]), timeoutMs);
        if (id === -1) throw new Error('BLE: скан отклонён');
      } catch (e) {
        clearTimeout(timer);
        this._scanDone = null;
        reject(e);
      }
    });
    return this._devices.slice();
  }

  _isConnected() {
    try { if (typeof this.bridge.isConnected === 'function') return !!this.bridge.isConnected(); } catch {}
    try {
      if (typeof this.bridge.getState === 'function') {
        const st = JSON.parse(this.bridge.getState() || '{}');
        if (st && 'connected' in st) return !!st.connected;
      }
    } catch {}
    return this._connected;
  }

  _waitConnected(timeoutMs) {
    return new Promise((resolve, reject) => {
      const started = Date.now();
      const check = () => {
        if (this._connected || this._isConnected()) { this._connected = true; resolve(); return true; }
        if (Date.now() - started > timeoutMs) { reject(new Error('BLE: таймаут подключения')); return true; }
        return false;
      };
      if (check()) return;
      const timer = setInterval(() => { if (check()) clearInterval(timer); }, 150);
    });
  }

  async connect(device) {
    this._ensurePermissions();
    const address = String(device?.address || device?.id || '');
    if (!address) throw new Error('BLE: неизвестный адрес устройства');
    if (this.ops) {
      await this._op('connect', [address], BLE_CONNECT_TIMEOUT_MS);
      await this._op('discoverServices', [], 15000);
    } else {
      const r = await this.bridge.connect(address);
      if (r === false || r === -1) throw new Error('BLE: не удалось подключиться');
      // BleBridge finishes the connect op only after services, CCCD indication
      // and the nonce read; waiting for it surfaces failures instead of hanging.
      if (typeof r === 'number' && r > 0 && typeof this.bridge.getState === 'function') {
        await this._waitOp(r, BLE_CONNECT_TIMEOUT_MS, 'connect');
        this._connected = true;
      } else {
        const observable = this._connected || typeof this.bridge.isConnected === 'function' || typeof this.bridge.getState === 'function';
        if (observable) await this._waitConnected(BLE_CONNECT_TIMEOUT_MS);
        else this._connected = true;
      }
    }
    return { name: device?.name || 'BLE' };
  }

  async getNonce() {
    if (typeof this.bridge.getNonce === 'function') {
      const until = Date.now() + BLE_NONCE_TIMEOUT_MS;
      do {
        let raw = '';
        try { raw = String(this.bridge.getNonce() || ''); } catch {}
        if (raw.trim()) {
          const nonce = bleParseNonce(raw);
          if (nonce) return nonce;
        }
        await sleep(150);
      } while (Date.now() < until);
      throw new Error('Не удалось прочитать BLE nonce');
    }
    if (this.ops) {
      const r = await this._op('read', [BLE_SERVICE, BLE_NONCE], BLE_NONCE_TIMEOUT_MS);
      const text = r?.value ? new TextDecoder().decode(bleB64ToBytes(r.value)) : (r?.text || '');
      const nonce = bleParseNonce(text);
      if (!nonce) throw new Error('Не удалось прочитать BLE nonce');
      return nonce;
    }
    throw new Error('BLE: nonce недоступен');
  }

  async subscribe(onData, onDisc) {
    this._onData = onData;
    this._onDisc = onDisc;
    if (this.ops) {
      await this._op('subscribe', [BLE_SERVICE, BLE_RESP, true], 15000);
    } else if (typeof this.bridge.subscribe === 'function') {
      const r = this.bridge.subscribe();
      if (r === false || r === -1) throw new Error('BLE: подписка отклонена');
      if (typeof r === 'number' && r > 0) await this._waitOp(r, 15000, 'subscribe');
    } else {
      throw new Error('BLE: подписка недоступна');
    }
  }

  async writeChunk(frame) {
    if (this.ops) {
      await this._op('write', [BLE_SERVICE, BLE_CMD, bleBytesToB64(frame), true], BLE_WRITE_TIMEOUT_MS);
    } else if (typeof this.bridge.write === 'function') {
      const r = await this.bridge.write(bleBytesToB64(frame));
      if (r === false) throw new Error('BLE: ошибка отправки');
    } else {
      throw new Error('BLE: запись недоступна');
    }
  }

  async writeEnvelope(text) {
    if (typeof this.bridge.write !== 'function') throw new Error('BLE: запись недоступна');
    const r = await this.bridge.write(text);
    if (r === false) throw new Error('BLE: ошибка отправки');
  }

  async disconnect() {
    if (_activeChangBleAdapter === this) _activeChangBleAdapter = null;
    for (const [, p] of this._pending) { clearTimeout(p.timer); p.reject(new Error('BLE отключён')); }
    this._pending.clear();
    this._onData = null;
    this._onDisc = null;
    try { this.bridge.disconnect(); } catch {}
  }
}

/** window.AndroidBLE: synchronous bridge, poll() for responses. */
class LegacyAndroidBleAdapter extends BaseBleAdapter {
  constructor(bridge) {
    super();
    this.kind = 'androidble';
    this.bridge = bridge;
    this.framing = 'native';
    this.assembled = true;
    this._timer = null;
    this._onData = null;
    this._onDisc = null;
  }

  async scan(opts = {}) {
    this.bridge.startScan();
    await sleep(Math.min(opts.timeoutMs || 2200, 3000));
    try { this.bridge.stopScan(); } catch {}
    try {
      const list = JSON.parse(this.bridge.listDevices() || '[]');
      return Array.isArray(list) ? list : [];
    } catch { return []; }
  }

  async connect(device) {
    const address = String(device?.address || device?.id || '');
    if (!address || this.bridge.connect(address) === false) throw new Error('BLE: не удалось подключиться');
    return { name: device?.name || 'BLE' };
  }

  async getNonce() {
    const nonce = bleParseNonce(this.bridge.getNonce());
    if (!nonce) throw new Error('Не удалось прочитать BLE nonce');
    return nonce;
  }

  async subscribe(onData, onDisc) {
    this._onData = onData;
    this._onDisc = onDisc;
    this._timer = setInterval(() => {
      let text = '';
      try { text = String(this.bridge.poll() || ''); } catch {}
      if (text) {
        try { this._onData?.(new TextEncoder().encode(text), true); } catch {}
        return;
      }
      // Legacy bridge has no disconnect event; trust isConnected only if present.
      let connected = true;
      try { if (typeof this.bridge.isConnected === 'function') connected = !!this.bridge.isConnected(); } catch {}
      if (!connected) {
        this._stopPoll();
        this._onDisc?.('BLE отключён');
      }
    }, 150);
  }

  _stopPoll() { if (this._timer) clearInterval(this._timer); this._timer = null; }

  async writeEnvelope(text) {
    const ok = this.bridge.send(text);
    if (!ok) throw new Error('BLE: ошибка отправки');
  }

  _isConnected() {
    try { return typeof this.bridge.isConnected === 'function' ? !!this.bridge.isConnected() : true; } catch { return false; }
  }

  async disconnect() {
    this._stopPoll();
    this._onData = null;
    this._onDisc = null;
    try { this.bridge.disconnect(); } catch {}
  }
}

/** Web Bluetooth (Chrome/Android over HTTPS or localhost). */
class WebBluetoothBleAdapter extends BaseBleAdapter {
  constructor() {
    super();
    this.kind = 'web-bluetooth';
    this.framing = 'js';
    this.assembled = false;
    this.device = null;
    this.server = null;
    this.service = null;
    this.nonceChar = null;
    this.cmdChar = null;
    this.respChar = null;
    this.nonce = '';
    this._onData = null;
    this._onDisc = null;
    this._valueHandler = null;
  }

  async scan() {
    const device = await navigator.bluetooth.requestDevice({
      filters: [{ services: [BLE_SERVICE] }],
      optionalServices: [BLE_SERVICE],
    });
    return [{ id: device.id, address: device.id, name: device.name || '', device }];
  }

  async connect(entry) {
    const device = entry.device;
    this.device = device;
    device.addEventListener('gattserverdisconnected', () => this._onDisc?.('BLE отключён'));
    this.server = await device.gatt.connect();
    this.service = await this.server.getPrimaryService(BLE_SERVICE);
    this.nonceChar = await this.service.getCharacteristic(BLE_NONCE);
    this.cmdChar = await this.service.getCharacteristic(BLE_CMD);
    this.respChar = await this.service.getCharacteristic(BLE_RESP);
    const text = new TextDecoder().decode(await this.nonceChar.readValue());
    this.nonce = bleParseNonce(text);
    if (!this.nonce) throw new Error('Не удалось прочитать BLE nonce');
    return { name: device.name || 'BLE' };
  }

  async getNonce() { return this.nonce; }

  async subscribe(onData, onDisc) {
    this._onData = onData;
    this._onDisc = onDisc;
    await this.respChar.startNotifications();
    this._valueHandler = ev => {
      const v = ev.target.value;
      this._onData?.(new Uint8Array(v.buffer, v.byteOffset, v.byteLength), false);
    };
    this.respChar.addEventListener('characteristicvaluechanged', this._valueHandler);
  }

  async writeChunk(frame) {
    if (!this.cmdChar) throw new Error('BLE характеристика не найдена');
    if (this.cmdChar.writeValueWithResponse) await this.cmdChar.writeValueWithResponse(frame);
    else await this.cmdChar.writeValue(frame);
  }

  /** A replaced/closed GATT client must not receive frames (checked by _writeFrames). */
  _isConnected() {
    try {
      if (!this.device || !this.server) return false;
      if (this.device.gatt && this.device.gatt.connected === false) return false;
      if (this.server.connected === false) return false;
      return true;
    } catch { return false; }
  }

  async disconnect() {
    try {
      if (this._valueHandler) this.respChar?.removeEventListener('characteristicvaluechanged', this._valueHandler);
    } catch {}
    try { await this.respChar?.stopNotifications(); } catch {}
    try { this.device?.gatt?.disconnect(); } catch {}
    this._onData = null;
    this._onDisc = null;
  }
}

function createBleAdapter() {
  const chang = getChangBle();
  if (chang) return new ChangBleAdapter(chang);
  const legacy = getLegacyBle();
  if (legacy) return new LegacyAndroidBleAdapter(legacy);
  if (typeof navigator !== 'undefined' && navigator.bluetooth) return new WebBluetoothBleAdapter();
  throw new Error('BLE недоступен: нет нативного моста и Web Bluetooth. Откройте Chrome/Android по HTTPS или установите APK с BLE-мостом.');
}

export class BleTransport extends BaseTransport {
  constructor(cfg, h) {
    super(cfg, h);
    // v4 BLE: separate HKDF subkeys k_ble_enc (AES-GCM) + k_ble_mac (HMAC).
    // No ble_password / raw channelKey / old HKDF label fallback.
    this.ks = keysetOfCar(cfg.car);
    this.cid = this.ks?.cid || '';
    this.id = this.cid;
    this.epoch = this.ks?.epoch || 0;
    this.key = this.ks ? this.ks.k_ble_mac : '';
    this.bleEncKey = this.ks ? this.ks.k_ble_enc : '';
    this.adapter = null;
    this.nonce = '';
    this.seq = 0;
    this.pending = new Map();
    this.frames = new Map();
    this.connected = false;
    this._manualDisconnect = false;
    this._connecting = false;
    // Generation token: disconnect()/a newer connect() invalidates every
    // in-flight await of the old attempt, so a late BLE 'connected' can never
    // resurrect the link with adapter=null.
    this._gen = 0;
    this._reconnectTimer = null;
    this._reconnectAttempt = 0;
    this._transportListeners = new Set();
    /* Liveness: the GATT "connected" latch alone is not proof that the link
       still works. The watchdog probes after silence and demotes BLE on a
       failed write/probe instead of keeping a dead channel preferred. */
    this.lastRxAt = 0;      // last notification/response from the HU
    this.lastOkAt = 0;      // last ACK that was not an explicit failure
    this._stale = false;    // silence was reported, link not yet demoted
    this._authorized = null; // null = unproven, true = ACK ok, false = auth/trust rejected
    this._watchdogTimer = null;
    this._probeInFlight = false;
    this._deviceLabel = '';
    this.staleMaxAgeMs = Math.max(15000,
      Number(cfg?.stateMaxAgeMs ?? cfg?.car?.stateMaxAgeMs ?? BLE_STALE_MAX_MS) || BLE_STALE_MAX_MS);
    // app.js reads window.BleTransport.isConnected()/connected for its indicator.
    if (typeof window !== 'undefined') window.BleTransport = this;
  }

  /** v4 BLE MAC key = HKDF(ck, "ble-mac"|cid|epoch); there is no fallback. */
  _deriveBleKey() { return this.ks ? this.ks.k_ble_mac : ''; }

  async _resolveBleKey() {
    if (!this.ks) throw new Error('BLE v4: канал не готов — привяжите телефон заново');
    this.key = this.ks.k_ble_mac;
    this.bleEncKey = this.ks.k_ble_enc;
    return this.key;
  }

  /** For the UI: true only while the link is fresh and not known-unauthorized.
      (The raw GATT latch stays available as the `connected` property.) */
  isConnected() { return this.isHealthy(); }

  /** Usable for the UI: a live link that is neither stale nor known-unauthorized. */
  isUsable() { return this.isHealthy(); }

  /** Recent evidence of life (a frame or the fresh connect itself). */
  isFresh(now = Date.now(), maxAgeMs = this.staleMaxAgeMs) {
    if (!this.connected || this._stale || !this.lastRxAt) return false;
    return now - this.lastRxAt <= maxAgeMs;
  }

  /** Fresh AND not rejected by the HU: only such a link may carry commands. */
  isHealthy(now = Date.now()) {
    return this.isFresh(now) && this._authorized !== false;
  }

  _startWatchdog() {
    this._stopWatchdog();
    if (typeof setInterval !== 'function') return;
    this._watchdogTimer = setInterval(() => { try { this._checkAlive(); } catch {} }, BLE_WATCHDOG_TICK_MS);
  }

  _stopWatchdog() {
    if (this._watchdogTimer && typeof clearInterval === 'function') clearInterval(this._watchdogTimer);
    this._watchdogTimer = null;
  }

  /** Silence is not proof of death: probe once, and only a failed probe demotes. */
  _checkAlive() {
    if (!this.connected || this._manualDisconnect) return;
    const silentMs = Date.now() - (this.lastRxAt || 0);
    if (silentMs <= this.staleMaxAgeMs) return;
    if (!this._stale) {
      this._stale = true;
      this.emitStatus('stale', `BLE: нет данных от ГУ ${Math.round(silentMs / 1000)} с`);
    }
    // Never hammer the HU with a key it already rejected (auth throttle would
    // lock the device): the link stays demoted until a reconnect.
    if (this._authorized === false) return;
    if (this._probeInFlight || this.pending.size) return;
    this._probeInFlight = true;
    // get_state is tokenless (E2E_ONLY_COMMANDS): the probe spends no rolling code.
    this.command('get_state', {}, uid())
      .then(r => {
        if (!this.connected) return;
        if (!r || r.ok === false || r.pending === true) this._markDead(r?.message || 'BLE не ответил на проверку');
      })
      .catch(e => this._markDead(e?.message || 'BLE: ошибка проверки'))
      .finally(() => { this._probeInFlight = false; });
  }

  /** The link is unusable but the native side never told us: drop it like a disconnect. */
  _markDead(reason) {
    if (!this.connected) return;
    this._stopWatchdog();
    this._stale = false;
    this._onDisconnected(reason || 'BLE: связь потеряна');
  }

  /** did/dn for the HU trust store: stable device identity, signed inside `p`. */
  _deviceIdentity() {
    const out = {};
    let did = String(this.cfg?.deviceDid || this.cfg?.car?.deviceDid || '');
    if (!did && typeof localStorage !== 'undefined') {
      try { did = String(localStorage.getItem('changan.rolling.device.v1') || ''); } catch {}
    }
    did = did.trim().toLowerCase();
    if (/^[0-9a-f]{16}$/.test(did)) out.did = did;
    const dn = String(this.cfg?.deviceName || this.cfg?.car?.deviceName || '').trim();
    if (dn) out.dn = dn.slice(0, 40);
    return out;
  }

  /** Subscribe to link state changes; returns an unsubscribe function. */
  onTransportChanged(fn) {
    if (typeof fn !== 'function') return () => {};
    this._transportListeners.add(fn);
    return () => this._transportListeners.delete(fn);
  }

  _announce(kind, detail = {}) {
    // "connected" here means usable as a command channel, not merely a GATT
    // latch: TransportManager and the UI use this event to pick/clear BLE.
    const usable = !!this.connected && !this._stale && this._authorized !== false;
    const payload = { kind, connected: usable, ...detail };
    for (const fn of this._transportListeners) { try { fn(payload); } catch {} }
    if (typeof window === 'undefined' || typeof window.dispatchEvent !== 'function') return;
    for (const name of ['changan-ble-status', 'changan-ble-connection', 'changan-ble-changed']) {
      try { window.dispatchEvent(new CustomEvent(name, { detail: payload })); } catch {}
    }
  }

  emitStatus(status, detail = '') {
    this._announce(status, { status, detail });
    super.emitStatus(status, detail);
  }

  async connect() {
    await this._resolveBleKey();
    if (!this.key || !this.bleEncKey) throw new Error('BLE v4: канал не готов — привяжите телефон заново');
    this._manualDisconnect = false;
    this._clearReconnect();
    if (this.adapter) {
      try { await this.adapter.disconnect(); } catch {}
      this.adapter = null;
    }
    const gen = ++this._gen;
    const cancelled = () => gen !== this._gen || this._manualDisconnect;
    const abortIfCancelled = () => { if (cancelled()) throw new Error('BLE подключение отменено'); };
    this._connecting = true;
    this._linkLost = null;
    this.emitStatus('connecting', 'BLE');
    let adapter = null;
    try {
      adapter = createBleAdapter();
      abortIfCancelled();
      this.adapter = adapter;
      const devices = await adapter.scan({
        serviceUuid: BLE_SERVICE,
        nameHint: /changan|extra/i,
        timeoutMs: BLE_SCAN_TIMEOUT_MS,
      });
      abortIfCancelled();
      const dev = pickBleDevice(devices, this.cfg.car?.bleDeviceAddress);
      if (!dev) throw new Error('Устройство BLE не найдено (Changan Extra)');
      const info = await adapter.connect(dev);
      abortIfCancelled();
      const nonce = await adapter.getNonce();
      abortIfCancelled();
      if (!nonce) throw new Error('Не удалось прочитать BLE nonce');
      this.nonce = nonce;
      this.seq = 0;
      await adapter.subscribe(
        (data, assembled) => { if (!cancelled()) this._onNotify(data, assembled); },
        reason => { if (!cancelled()) this._onDisconnected(reason); },
      );
      abortIfCancelled();
      if (this._linkLost) throw new Error('BLE отключён: ' + this._linkLost);
      this.connected = true;
      this._reconnectAttempt = 0;
      this._stale = false;
      this._authorized = null;
      this.lastRxAt = Date.now();
      this._deviceLabel = info?.name || dev.name || 'BLE';
      this._startWatchdog();
      const name = this._deviceLabel;
      this.emitStatus('connected', name);
      this.emitLog({ ts: Date.now(), action: 'ble', ok: true, message: `BLE подключён: ${name} (${adapter.kind})`, direction: 'in' });
      return this;
    } catch (e) {
      try { await adapter?.disconnect(); } catch {}
      if (this.adapter === adapter) this.adapter = null;
      this.connected = false;
      throw e;
    } finally {
      // A newer attempt owns the flag: never clear it from the old generation.
      if (gen === this._gen) this._connecting = false;
    }
  }

  _clearReconnect() {
    if (this._reconnectTimer) { clearTimeout(this._reconnectTimer); this._reconnectTimer = null; }
  }

  _failPending(message) {
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      // Honest not-success: the link died before an ACK (timeout uses ok:null too).
      p.resolve({ ok: null, confirmed: false, pending: true, message });
    }
    this.pending.clear();
    this.frames.clear();
  }

  _onDisconnected(reason = 'BLE отключён') {
    if (this._connecting && !this.connected) { this._linkLost = reason; return; }
    const wasConnected = this.connected;
    this._stopWatchdog();
    this._stale = false;
    this._authorized = null;
    this._probeInFlight = false;
    this.connected = false;
    this._failPending(`${reason}, ответ не получен`);
    if (!wasConnected && this._manualDisconnect) return;
    this.emitStatus('lost', reason);
    this._scheduleReconnect();
  }

  _scheduleReconnect() {
    if (this._manualDisconnect || this._connecting || this._reconnectTimer) return;
    if (this._reconnectAttempt >= BLE_RECONNECT_DELAYS.length) return;
    const delay = BLE_RECONNECT_DELAYS[this._reconnectAttempt++];
    this.emitStatus('connecting', `BLE: переподключение ${this._reconnectAttempt}/${BLE_RECONNECT_DELAYS.length}`);
    this._reconnectTimer = setTimeout(async () => {
      this._reconnectTimer = null;
      if (this._manualDisconnect) return;
      try {
        await this.connect();
      } catch (e) {
        this.emitStatus('lost', e.message || 'BLE отключён');
        this._scheduleReconnect();
      }
    }, delay);
  }

  async disconnect() {
    this._manualDisconnect = true;
    // Invalidate an in-flight connect: its late awaits must not set
    // connected=true / emit 'connected' after this point.
    this._gen++;
    this._connecting = false;
    this._clearReconnect();
    this._stopWatchdog();
    this._stale = false;
    this._authorized = null;
    this._probeInFlight = false;
    const adapter = this.adapter;
    this.adapter = null;
    this.connected = false;
    this._failPending('BLE отключён');
    try { await adapter?.disconnect(); } catch {}
    this.emitStatus('closed', 'by user');
  }

  async ping() {
    if (!this.connected) throw new Error('BLE не подключён');
    // The companion /cmd has no 'ping' handler; link liveness is the bridge state.
    if (this.adapter?._isConnected?.() === false) throw new Error('BLE не подключён');
    return { ok: true, message: 'BLE подключён' };
  }

  async getState() {
    await this.command('get_state', {}, uid()).catch(() => {});
    return this.state;
  }

  async _writeFrames(bytes, seq) {
    const adapter = this.adapter;
    if (!adapter || !this.connected) throw new Error('BLE не подключён');
    // A drop/reconnect can happen during any await below: never write the
    // next frame to a retired adapter or an inactive client.
    const alive = () => this.connected && this.adapter === adapter && adapter._isConnected?.() !== false;
    if (adapter.framing === 'native') {
      if (!alive()) throw new Error('BLE отключён');
      await adapter.writeEnvelope(new TextDecoder().decode(bytes));
      if (!alive()) throw new Error('BLE отключён');
      return;
    }
    // The HU expects frames: [seq][chunkIdx][total][payload...].
    // 17 bytes keeps us inside the default ATT MTU 23 (3 bytes header + 17 = 20).
    const chunk = 17;
    const total = Math.max(1, Math.min(64, Math.ceil(bytes.length / chunk)));
    if (total * chunk < bytes.length) throw new Error('BLE-команда слишком велика');
    const frameSeq = seq & 0xff;
    for (let i = 0; i < total; i++) {
      if (!alive()) throw new Error('BLE отключён');
      const part = bytes.slice(i * chunk, Math.min(bytes.length, (i + 1) * chunk));
      const frame = new Uint8Array(3 + part.length);
      frame[0] = frameSeq;
      frame[1] = i;
      frame[2] = total;
      frame.set(part, 3);
      await adapter.writeChunk(frame);
      if (!alive()) throw new Error('BLE отключён');
      await sleep(18);
    }
  }

  async command(action, params = {}, reqId = uid()) {
    // 5.39/5.40: license gate (defense-in-depth; doSend/TransportManager block earlier).
    if (!licenseAllows(action)) {
      return { ok: false, confirmed: false, pending: false, code: 'license_required', error: 'license_required', message: 'Требуется активация лицензии' };
    }
    if (!this.connected) throw new Error('BLE не подключён');
    if (this._authorized === false) {
      throw Object.assign(new Error('BLE: доступ отклонён (ключ не принят)'), { code: 'auth_failed' });
    }
    params = __ccMergeBatteryCtx(action, params);
    // Companion /cmd expects the action name in `cmd` and its arguments in
    // `params` (the same payload HTTP/MQTT send). `state` is the companion's
    // get_state handler; there is no get_state case on the HU.
    const cmd = action === 'get_state' || action === 'refresh' ? 'state' : cmdName(action);
    if (!this.ks) throw v4Error('BAD_KEYSET', 'BLE v4: канал не готов (нужна привязка v4)');
    const p = JSON.stringify({
      v: 4, cid: this.ks.cid, e: this.ks.epoch,
      ...params, req_id: reqId, cmd, action, params, ...this._deviceIdentity(),
    });
    const seq = ++this.seq;
    // v4 BLE frame: {v:4,sid,seq,e,iv,ct,mac} — AES-GCM(k_ble_enc) + HMAC(k_ble_mac).
    const envObj = await bleEncryptFrameV4(this.ks, 'cmd', this.nonce, seq, p);
    const env = JSON.stringify(envObj);
    const promise = new Promise(resolve => {
      const timer = setTimeout(() => {
        this.pending.delete(reqId);
        // Honest timeout: no ACK means no success (`ok:null`, not true).
        resolve({ ok: null, confirmed: false, pending: true, message: 'BLE-команда отправлена, ответ не получен' });
      }, ackTimeoutMsFor(action, params));
      this.pending.set(reqId, { resolve, timer });
    });
    try {
      await this._writeFrames(new TextEncoder().encode(env), seq);
    } catch (e) {
      const waiter = this.pending.get(reqId);
      if (waiter) { clearTimeout(waiter.timer); this.pending.delete(reqId); }
      // A write that cannot reach the characteristic (closed GATT,
      // InvocationTargetException) means the link is unusable: demote it now
      // instead of pretending connected until the next command times out.
      this._markDead('BLE: ошибка записи: ' + (e?.message || e));
      throw e;
    }
    return promise;
  }

  _onNotify(value, assembled = false) {
    if (!value) return;
    const bytes = value instanceof Uint8Array
      ? value
      : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    if (!bytes.length) return;
    this.lastRxAt = Date.now();
    if (this.connected && this._stale) {
      this._stale = false;
      this.emitStatus('connected', this._deviceLabel || 'BLE');
    }
    const dec = new TextDecoder();
    // Legacy bridges (and simple native wrappers) deliver reassembled JSON.
    if (assembled) { this._onPayload(dec.decode(bytes)).catch(() => {}); return; }
    // A raw JSON payload on RESP: tolerate it, but only if the whole buffer
    // parses as JSON. A real frame whose stream byte is 0x7b cannot parse as
    // JSON because of the binary [idx][total] header that follows it.
    if (bytes.length >= 3 && bytes[0] === 0x7b) {
      const text = dec.decode(bytes);
      try { JSON.parse(text); this._onPayload(text).catch(() => {}); return; } catch { /* framed */ }
    }
    if (bytes.length < 3) { this._onPayload(dec.decode(bytes)).catch(() => {}); return; }
    const stream = bytes[0];
    const idx = bytes[1];
    const total = bytes[2];
    if (!total || idx >= total) { this._onPayload(dec.decode(bytes)).catch(() => {}); return; }
    const payload = bytes.slice(3);
    let f = this.frames.get(stream);
    if (!f || idx === 0) { f = { total, parts: new Array(total), count: 0, at: Date.now() }; this.frames.set(stream, f); }
    if (!f.parts[idx]) { f.parts[idx] = payload; f.count++; }
    if (f.count < f.total) {
      if (Date.now() - f.at > BLE_FRAME_TTL_MS) this.frames.delete(stream);
      return;
    }
    this.frames.delete(stream);
    const len = f.parts.reduce((n, p) => n + (p?.length || 0), 0);
    const all = new Uint8Array(len);
    let off = 0;
    for (const p of f.parts) { if (p) { all.set(p, off); off += p.length; } }
    this._onPayload(dec.decode(all)).catch(() => {});
  }

  async _onPayload(text) {
    let j;
    try { j = JSON.parse(text); } catch { return; }
    if (!j || typeof j !== 'object' || Array.isArray(j)) return;
    // v4: RESP must be an encrypted+MACed v4 frame; plaintext/v3 responses are rejected.
    if (!this.ks || Number(j.v) !== 4 || typeof j.ct !== 'string' || typeof j.iv !== 'string' || typeof j.mac !== 'string') {
      this.emitLog({ ts: Date.now(), action: 'ble', ok: false, message: 'BLE v4: ответ без v4-конверта отклонён', direction: 'in' });
      return;
    }
    try {
      const ptText = await bleDecryptFrameV4(this.ks, 'resp', j);
      const inner = JSON.parse(ptText);
      if (!inner || typeof inner !== 'object' || Array.isArray(inner)) return;
      j = inner;
    } catch (e) {
      this.emitLog({ ts: Date.now(), action: 'ble', ok: false, message: 'BLE v4: ' + (e?.message || 'не удалось расшифровать ответ'), direction: 'in' });
      return;
    }
    // A rejected key/blocked device is not a dead link, but it must never be
    // treated as usable for commands again until a reconnect proves otherwise.
    const authErr = bleAuthErrorCode(j);
    if (authErr) {
      this._authorized = false;
      this.emitStatus('unauthorized', `BLE: доступ отклонён (${authErr})`);
    }
    // ACKs from the MQTT relay nest state; the BLE companion returns either a
    // plain state snapshot (cmd=state) or a flat ACK without req_id.
    const nested = j.state && typeof j.state === 'object' ? j.state : null;
    const looksLikeState = !nested && (j.doors_locked != null || j.online != null
      || j.engine_on != null || (j.engine && typeof j.engine === 'object')
      || (j.doors && typeof j.doors === 'object'));
    const state = nested || (looksLikeState ? j : null);
    if (state) this.emitState(state);
    const rid = j.req_id || j.requestId || j.id;
    let key = rid != null && this.pending.has(rid) ? rid : null;
    // The BLE companion ACK carries no req_id. BleBridge serializes writes, so
    // responses arrive in request order: the oldest pending entry owns it.
    // An error without req_id is ambiguous, though: it must not fail an
    // arbitrary command (r4_11 F2). Ignore it unless exactly one is pending.
    if (key == null && rid == null && this.pending.size) {
      // Use the same failure classification as the ACK result itself: it also
      // covers ack:false and result values like denied/rejected/timeout, which
      // the old narrow check missed and thereby failed an arbitrary command.
      const isErr = ackResult(j, state).ok === false;
      if (!isErr || this.pending.size === 1) {
        key = this.pending.keys().next().value;
      } else {
        this.emitLog({ ts: Date.now(), action: 'ack', ok: null, message: 'Ответ без req_id при нескольких ожидающих командах: проигнорирован', direction: 'in' });
        return;
      }
    }
    if (key != null && this.pending.has(key)) {
      const p = this.pending.get(key);
      clearTimeout(p.timer);
      this.pending.delete(key);
      const result = ackResult(j, state);
      if (result.ok !== false) {
        const wasRejected = this._authorized === false;
        this._authorized = true;
        this.lastOkAt = Date.now();
        if (wasRejected) this.emitStatus('connected', this._deviceLabel || 'BLE');
      }
      p.resolve(result);
    }
  }
}

export class TransportManager {
  constructor(cfg, handlers = {}) {
    this.cfg = cfg;
    this.h = handlers;
    this.current = null;
    this.mode = cfg.mode || 'auto';
    this.status = 'idle';
    this.detail = '';
    this.state = {};
    this.logs = [];
    /* BLE is preferred for control when it is up; the network transport stays
       open as the fallback (auto mode connects both). */
    this.ble = null;
    this.net = null;
    this.netMode = '';
    /* Secondary network leg (auto mode keeps BLE + HTTP + MQTT open together):
       primary = this.net, extra connected transport = this.netAlt. */
    this.netAlt = null;
    this.netAltMode = '';
    this._connectSeq = 0;
    this.activeMode = null;
    this._transportListeners = new Set();
    this._appForeground = true;
    this._wakeSuppressUntil = 0;
  }

  /** Suppress parallel wake-presence bursts on every MQTT leg (wake_hu owns wake). */
  suppressWakeBurst(ms = 10000) {
    const now = Date.now();
    const until = now + Math.max(0, Number(ms) || 0);
    if (until > (this._wakeSuppressUntil || 0)) this._wakeSuppressUntil = until;
    const seen = new Set();
    for (const t of [this.current, this.ble, this.net, this.netAlt]) {
      if (!t || seen.has(t)) continue;
      seen.add(t);
      if (typeof t.suppressWakeBurst === 'function') {
        try { t.suppressWakeBurst(Math.max(0, this._wakeSuppressUntil - Date.now())); } catch {}
      }
    }
    return this._wakeSuppressUntil;
  }

  _applyWakeSuppression(t) {
    if (!t || typeof t.suppressWakeBurst !== 'function') return;
    const remaining = (this._wakeSuppressUntil || 0) - Date.now();
    if (remaining > 0) {
      try { t.suppressWakeBurst(remaining); } catch {}
    }
  }

  /** Foreground/background switch for every leg (background: no polling/presence). */
  setAppForeground(on) {
    this._appForeground = on !== false;
    const seen = new Set();
    for (const t of [this.current, this.ble, this.net, this.netAlt]) {
      if (!t || seen.has(t)) continue;
      seen.add(t);
      if (typeof t.setAppForeground === 'function') {
        try { t.setAppForeground(this._appForeground); } catch {}
      }
    }
    return this._appForeground;
  }

  /** One-shot presence get_state while the HU sleeps/silent (foreground only). */
  presencePing(reason = 'foreground') {
    if (!this._appForeground) return false;
    if (typeof document !== 'undefined' && document.hidden === true) return false;
    const seen = new Set();
    let sent = false;
    for (const t of [this.net, this.netAlt, this.current]) {
      if (!t || seen.has(t)) continue;
      seen.add(t);
      if (typeof t.presencePing !== 'function') continue;
      try { if (t.presencePing(reason)) sent = true; } catch {}
    }
    if (!sent) {
      // HTTP/BLE have no MQTT presence channel: one read-only get_state carries
      // the same calibration/threshold context (also initial phone value sync).
      const t = this._bleForCommands() || this._netForFallback() || this.current;
      if (t && typeof t.command === 'function' && t.connected !== false) {
        try {
          const p = __ccMergeBatteryCtx('get_state', { reason });
          Promise.resolve(t.command('get_state', p)).catch(() => {});
          sent = true;
        } catch {}
      }
    }
    return sent;
  }

  /** 'ble' while the local BLE link is up and usable, otherwise the network mode. */
  activeTransport() {
    if (this._bleForCommands()) return 'ble';
    // An unhealthy BLE may still be `current` for a moment: do not report it.
    if (this.current?.connected && this.current !== this.ble) return this.activeMode || this.mode || 'none';
    if (this._netForFallback()) return this.netMode || 'mqtt';
    return this.activeMode || this.mode || 'none';
  }

  /** Subscribe to active-transport changes; returns an unsubscribe function. */
  onTransportChanged(fn) {
    if (typeof fn !== 'function') return () => {};
    this._transportListeners.add(fn);
    return () => this._transportListeners.delete(fn);
  }

  _notifyTransportChanged() {
    const mode = this.activeTransport();
    for (const fn of this._transportListeners) { try { fn(mode); } catch {} }
    if (typeof window === 'undefined' || typeof window.dispatchEvent !== 'function') return;
    try {
      window.dispatchEvent(new CustomEvent('changan-transport-changed', {
        detail: { mode, ble: mode === 'ble' },
      }));
    } catch {}
  }

  _bleForCommands() {
    const b = this.ble;
    if (!b || !b.connected || typeof b.command !== 'function') return null;
    // A GATT latch is not enough: require recent life and no known auth
    // rejection, otherwise BLE must not be preferred over MQTT/HTTP.
    if (typeof b.isHealthy === 'function' && !b.isHealthy()) return null;
    return b;
  }

  _netForFallback() {
    const n = this.net;
    if (n && n.connected && typeof n.command === 'function') return n;
    const alt = this.netAlt;
    if (alt && alt.connected && typeof alt.command === 'function') return alt;
    return null;
  }

  _modeOf(t) {
    if (t === this.ble) return 'ble';
    if (t === this.net) return this.netMode || 'mqtt';
    if (t === this.netAlt) return this.netAltMode || 'mqtt';
    return this.activeMode || this.mode || 'transport';
  }

  /** Keep current/activeMode consistent with the live legs (BLE > primary net > alt net). */
  _refreshCurrent() {
    const ble = this._bleForCommands();
    if (ble) { this.current = ble; this.activeMode = 'ble'; return; }
    const net = this._netForFallback();
    if (net) { this.current = net; this.activeMode = this._modeOf(net); return; }
    // No live leg: do not keep pointing at a dropped transport (activeTransport
    // would report a dead BLE/MQTT as current).
    this.current = null;
    this.activeMode = null;
  }

  /**
   * Resume every MQTT leg after background/doze (visibilitychange/pageshow/
   * online). Each leg reuses a live socket or reopens its broker through the
   * normal transport path; BLE/HTTP/demo legs are a no-op.
   */
  async resumeNetwork() {
    const seen = new Set();
    let resumed = false;
    try { __ccLogTr('transport', 'resume_network_begin', { status: this.status || '', active_mode: this.activeMode || this.mode || '', online: !!this.online, has_net: !!this.net, has_net_alt: !!this.netAlt }); } catch { /* logging only */ }
    for (const t of [this.net, this.netAlt, this.current]) {
      if (!t || seen.has(t)) continue;
      seen.add(t);
      if (typeof t.resume !== 'function') continue;
      try { if (await t.resume()) resumed = true; } catch { /* keep the other legs */ }
    }
    if (resumed) {
      this._refreshCurrent();
      this._notifyTransportChanged();
    }
    try { __ccLogTr('transport', 'resume_network_end', { resumed, status: this.status || '', online: !!this.online }); } catch { /* logging only */ }
    return resumed;
  }

  /**
   * Lift the trimmed-QR broker_sync pause on every live MQTT leg. With BLE as
   * `current` the paused MQTT transport lives in net/netAlt, so updating only
   * `current` would leave the stale list blocked until a full reconnect.
   * Also retries the sync immediately (force) on each resumed leg.
   */
  resumeBrokerSync(force = true) {
    const seen = new Set();
    let resumed = false;
    for (const t of [this.current, this.net, this.netAlt, this.ble]) {
      if (!t || seen.has(t)) continue;
      seen.add(t);
      if (typeof t._maybeBrokerSync !== 'function') continue;
      t.noBrokerSync = false;
      resumed = true;
      try { t._maybeBrokerSync(force); } catch {}
    }
    return resumed;
  }

  /** Honest status for the live network legs: HTTP is a real round trip, MQTT
      is only "connected" when the car itself answered (online), otherwise the
      broker is reachable but the car is asleep/silent. */
  _liveNetStatus() {
    const legs = [this.net, this.netAlt].filter(t => t && t.connected);
    if (!legs.length) return null;
    const http = legs.find(t => t instanceof HttpTransport);
    if (http) return { s: 'connected', d: this._modeOf(http) };
    const mqtt = legs.find(t => t instanceof MqttTransport && t.online)
      || legs.find(t => t instanceof MqttTransport);
    if (mqtt) {
      return mqtt.online
        ? { s: 'connected', d: this._modeOf(mqtt) }
        : { s: 'stale', d: 'Брокер доступен, автомобиль не отвечает' };
    }
    return { s: 'connected', d: this._modeOf(legs[0]) };
  }

  _setStatus(s, d = '', source = '') {
    const __oldStatus = this.status;
    const __oldDetail = this.detail;
    const __rawStatus = s;
    const __rawDetail = d;
    // A BLE drop (or its reconnect attempts) must not mark the whole manager
    // disconnected while the network transport is still alive: app.js treats
    // 'lost' as S.connected=false and reconnects everything before the next
    // command. The BLE indicator itself is driven by BleTransport events.
    const netAlive = !!((this.net && this.net.connected) || (this.netAlt && this.netAlt.connected));
    const bleAlive = this._bleForCommands();
    if (s === 'unauthorized') {
      // BLE rejected our key/identity: never show it as connected.
      const live = this._liveNetStatus();
      s = live ? live.s : 'stale';
      d = live ? live.d : (d || 'Bluetooth: нет доступа');
    } else if ((s === 'lost' || s === 'closed' || s === 'connecting')
        && netAlive && this.ble && !bleAlive) {
      const live = this._liveNetStatus();
      if (live) { s = live.s; d = live.d; }
    } else if ((s === 'lost' || s === 'closed' || s === 'connecting')
        && bleAlive && this.current === this.ble) {
      // Mirror case: MQTT/HTTP dropped while BLE is alive and is the current
      // transport - commands still work, so do not report disconnected.
      s = 'connected';
      d = 'ble';
    } else if ((s === 'stale' || s === 'offline') && source === 'ble' && netAlive) {
      // A silent BLE must not hide the network's own status (MQTT reports
      // stale/offline honestly on its own).
      const live = this._liveNetStatus();
      if (live) { s = live.s; d = live.d; }
    } else if ((s === 'stale' || s === 'offline') && bleAlive) {
      // A network leg going stale (LWT offline / broker-only) must not hide a
      // live BLE link: that is a false offline and triggers a needless reconnect.
      s = 'connected';
      d = 'ble';
    } else if (s === 'scanning') {
      // PH1-2: a scan pool hint must never overwrite a genuinely live link
      // (connected network leg or healthy BLE). A broker-only/stale MQTT leg
      // still shows «слушаю N брокеров».
      if (bleAlive) {
        s = 'connected';
        d = 'ble';
      } else {
        const live = this._liveNetStatus();
        if (live && live.s === 'connected') { s = live.s; d = live.d; }
      }
    }
    // A demoted BLE must not stay `current` while a network leg can take over.
    if (this.ble && !bleAlive && (this.net?.connected || this.netAlt?.connected)
        && this.current === this.ble) {
      this._refreshCurrent();
    }
    if (s === this.status && d === this.detail) return;
    this.status = s;
    this.detail = d;
    try {
      __ccLogTr('transport', 'manager_status', {
        old: { status: __oldStatus, detail: __oldDetail }, new: { status: s, detail: d },
        raw: { status: __rawStatus, detail: __rawDetail }, source: source || '',
        active_mode: this.activeMode || this.mode || '',
        net: this.net ? this._modeOf(this.net) : '', net_alt: this.netAlt ? this._modeOf(this.netAlt) : '',
        ble_alive: !!this._bleForCommands(), online: !!this.online,
      });
    } catch { /* logging only */ }
    try { this.h.onStatus?.(s, d); } catch {}
  }

  _log(entry) {
    const e = { ts: Date.now(), ...entry };
    // Deduplicate repeated transitions (sleep/wake cycles) so the message list
    // and unread counter do not grow every 90 s.
    const last = this.logs[this.logs.length - 1];
    if (last && last.action === e.action && last.message === e.message && e.ts - last.ts < 60000) {
      try { __ccLogTr('cmd', 'entry_dedup', { action: e.action, req_id: e.reqId || '', message: e.message || '', ok: e.ok, pending: e.pending }); } catch { /* logging only */ }
      return;
    }
    try {
      __ccLogTr('cmd', 'entry', {
        action: e.action || '', ok: e.ok, pending: e.pending, retryable: e.retryable, direction: e.direction || '',
        req_id: e.reqId || e.req_id || '', message: e.message || '', ts: e.ts,
      });
    } catch { /* logging only */ }
    this.logs.push(e);
    if (this.logs.length > 200) this.logs.shift();
    try { this.h.onLog?.(e); } catch {}
  }

  _handlers() {
    return {
      onState: (s, meta) => {
        this.state = { ...this.state, ...s, updatedAt: Date.now() };
        try { this.h.onState?.(this.state, meta); } catch {}
      },
      onStatus: (s, d) => this._setStatus(s, d),
      onLog: e => this._log(e),
      onAckProgress: e => { try { this.h.onAckProgress?.(e); } catch {} },
    };
  }

  /** Handlers for a network leg in auto mode; ref.t is assigned to the transport. */
  _netHandlers(ref, mode) {
    const base = this._handlers();
    return {
      onState: (s, meta) => base.onState(s, meta),
      onLog: e => base.onLog(e),
      onAckProgress: e => base.onAckProgress(e),
      onStatus: (s, d) => this._onNetStatus(ref.t, mode, s, d),
    };
  }

  /** Status routing for HTTP/MQTT legs: a secondary leg must never mark the
      whole manager lost/stale while the primary leg (or BLE) is alive. */
  _onNetStatus(t, mode, s, d) {
    if (!t) return;
    if (t === this.netAlt) {
      if (s === 'connected') {
        if (!this.net || !this.net.connected) {
          this._promoteAlt(t);
        } else if (!this._bleForCommands() && this.status !== 'connected') {
          this._setStatus('connected', mode);
          this._notifyTransportChanged();
        }
      }
      return;
    }
    if (t !== this.net) return; // stale callbacks from a replaced transport
    if ((s === 'lost' || s === 'closed') && this.netAlt && this.netAlt.connected) {
      const oldMode = this.netMode;
      this._promoteAlt(this.netAlt);
      this._log({
        action: 'connect', ok: null,
        message: `Канал ${this._modeLabel(oldMode)} потерян — переключение на ${this._modeLabel(this.netMode)}`,
        direction: 'in',
      });
      return;
    }
    if (s === 'connecting' && (this._bleForCommands() || (this.netAlt && this.netAlt.connected))) return;
    this._setStatus(s, d);
  }

  _promoteAlt(alt) {
    if (!alt || alt !== this.netAlt) return;
    const oldNet = this.net;
    const oldMode = this.netMode;
    const altMode = this.netAltMode || 'mqtt';
    try { __ccLogTr('transport', 'promote_alt', { from_mode: oldMode || '', to_mode: altMode, connected: !!this.connected, online: !!this.online }); } catch { /* logging only */ }
    this.net = alt;
    this.netMode = altMode;
    this.netAlt = oldNet && oldNet !== alt ? oldNet : null;
    this.netAltMode = oldNet && oldNet !== alt ? oldMode : '';
    this._refreshCurrent();
    this._notifyTransportChanged();
    if (this._bleForCommands()) return; // BLE keeps the aggregate status connected
    const live = this._liveNetStatus();
    if (live) this._setStatus(live.s, live.d);
  }

  _modeLabel(mode) {
    if (mode === 'ble') return 'Bluetooth';
    if (mode === 'http') return 'Wi-Fi';
    if (mode === 'mqtt') return '4G / MQTT';
    return 'Авто';
  }

  async connect(mode = this.mode, opts = {}) {
    const __connectAt = Date.now();
    try { __ccLogTr('transport', 'manager_connect_begin', { mode, demo: !!this.cfg?.demo, has_car: !!this.cfg?.car, v4_keys: !!keysetOfCar(this.cfg?.car), auto_broker_select: this.cfg?.autoBrokerSelect !== false }); } catch { /* logging only */ }
    await this.disconnect();
    // window.BrokerManager.resetSecurity() routes to the live manager.
    try { setResetSecurityHandler(opts => this.resetSecurity(opts)); } catch {}
    const seq = ++this._connectSeq;
    this.mode = mode;
    const car = this.cfg.car || {};
    const h = this._handlers();
    this.ble = null;
    this.net = null;
    this.netMode = '';
    this.netAlt = null;
    this.netAltMode = '';
    let t;
    if (mode === 'demo' || this.cfg.demo) {
      t = new DemoTransport(this.cfg, h);
      await t.connect();
    } else if (mode === 'ble') {
      t = new BleTransport(this.cfg, h);
      this.ble = t;
      t.onTransportChanged(() => this._notifyTransportChanged());
      await t.connect();
      if (seq !== this._connectSeq) { try { await t.disconnect(); } catch {} return this.current; }
    } else if (mode === 'http') {
      t = new HttpTransport(this.cfg, h);
      this.net = t;
      this.netMode = 'http';
      await t.connect();
      if (seq !== this._connectSeq) { try { await t.disconnect(); } catch {} return this.current; }
    } else if (mode === 'mqtt') {
      t = new MqttTransport(this.cfg, h);
      this.net = t;
      this.netMode = 'mqtt';
      this._applyWakeSuppression(t);
      await t.connect({ waitVehicle: opts.waitVehicle });
      if (seq !== this._connectSeq) { try { await t.disconnect(); } catch {} return this.current; }
    } else {
      // auto: BLE (when available) + HTTP + MQTT start together. Return as soon
      // as BLE or the first network leg connects; the remaining legs keep
      // connecting and attach later behind generation checks. BLE stays the
      // preferred command channel while it is up.
      const legs = [];
      let bleT = null;
      let httpT = null;
      let mqttT = null;
      if (bleAvailable() && keysetOfCar(car)) {
        const b = new BleTransport(this.cfg, {
          ...h,
          onStatus: (s, d) => { if (this.ble === b && seq === this._connectSeq) this._setStatus(s, d, 'ble'); },
        });
        this.ble = b;
        bleT = b;
        // Keep activeMode/current honest when the BLE link drops or returns.
        b.onTransportChanged(ev => {
          if (this.ble !== b || seq !== this._connectSeq) return;
          if (ev.connected) { this.current = b; this.activeMode = 'ble'; }
          else { this._refreshCurrent(); }
          this._notifyTransportChanged();
        });
        legs.push(['ble', b.connect().then(() => b, e => { throw e; })]);
      }
      const wantHttp = !!(car.host && isLocalHost(car.host));
      const hasMqttCreds = !!keysetOfCar(car);
      const wantMqtt = hasMqttCreds || !wantHttp;
      const mk = (Cls, m) => {
        const ref = {};
        const hh = this._netHandlers(ref, m);
        const tr = new Cls(this.cfg, hh);
        this._applyWakeSuppression(tr);
        ref.t = tr;
        return tr;
      };
      if (wantHttp) {
        httpT = mk(HttpTransport, 'http');
        legs.push(['http', httpT.connect().then(() => httpT, e => { try { httpT.disconnect?.(); } catch {} throw e; })]);
      }
      if (wantMqtt) {
        mqttT = mk(MqttTransport, 'mqtt');
        legs.push(['mqtt', mqttT.connect({ waitVehicle: opts.waitVehicle }).then(() => mqttT, e => { try { mqttT.disconnect?.(); } catch {} throw e; })]);
      }
      const first = await new Promise(resolve => {
        let pending = legs.length;
        const errors = [];
        if (!pending) { resolve({ ok: false, errors: ['Нет доступного транспорта'] }); return; }
        for (const [name, p] of legs) {
          p.then(tr => resolve({ ok: true, name, tr }), e => {
            errors.push(`${name === 'ble' ? 'Bluetooth' : name === 'http' ? 'Wi-Fi/HTTP' : 'MQTT'}: ${e?.message || e}`);
            pending--;
            if (pending === 0) resolve({ ok: false, errors });
          });
        }
      });
      if (seq !== this._connectSeq) {
        try { await httpT?.disconnect?.(); } catch {}
        try { await mqttT?.disconnect?.(); } catch {}
        try { await bleT?.disconnect?.(); } catch {}
        return this.current || this.ble || this.net;
      }
      if (!first.ok) {
        // Every leg failed (BLE included, when it was tried).
        if (this.ble) { const b = this.ble; this.ble = null; try { await b.disconnect(); } catch {} }
        throw new Error(first.errors.join('; ') || 'Нет доступного транспорта');
      }
      for (const [name, p] of legs) {
        if (name === first.name) continue;
        p.then(tr => {
          if (seq !== this._connectSeq) { try { tr.disconnect?.(); } catch {} return; }
          if (name === 'ble') {
            // BLE connected after a network leg won: commands prefer BLE.
            this._refreshCurrent();
            this._notifyTransportChanged();
            this._log({ action: 'connect', ok: true, message: 'BLE подключён (локальный приоритет)', direction: 'in' });
            this._setStatus('connected', 'ble');
            return;
          }
          if (tr === this.net || tr === this.netAlt) return;
          if (!this.net) { this.net = tr; this.netMode = name; }
          else { this.netAlt = tr; this.netAltMode = name; }
          this._log({ action: 'connect', ok: null, message: `Дополнительный канал подключён: ${this._modeLabel(name)}`, direction: 'in' });
          this._refreshCurrent();
          this._notifyTransportChanged();
          // A late leg may now be the only live one (BLE won first and then
          // dropped): recompute the aggregate status instead of staying at
          // 'lost'. A broker-only (sleeping car) MQTT maps to stale, never
          // connected. BLE, when still alive, keeps the status as-is.
          if (!this._bleForCommands()) {
            const live = this._liveNetStatus();
            if (live) this._setStatus(live.s, live.d);
          }
        }, e => {
          if (seq !== this._connectSeq) return;
          if (name === 'ble' && this.ble === bleT) this.ble = null;
          this._log({ action: 'connect', ok: false, message: `Канал ${this._modeLabel(name)} недоступен: ${e?.message || e}`, direction: 'out' });
        });
      }
      if (first.name === 'ble') {
        t = first.tr;
      } else {
        this.net = first.tr;
        this.netMode = first.name;
        t = this._bleForCommands() || first.tr;
      }
    }
    this.current = t;
    this.activeMode = t instanceof DemoTransport ? 'demo'
      : t instanceof HttpTransport ? 'http'
      : t instanceof MqttTransport ? 'mqtt'
      : t instanceof BleTransport ? 'ble' : mode;
    this.state = t.state || {};
    // MQTT connect() resolves even when the broker is up but the car is silent
    // (subscription kept open) - keep the stale status instead of faking online.
    const waiting = t instanceof MqttTransport && !t.online;
    // Propagate the current foreground/background state to the fresh legs:
    // a transport created while the app is hidden must not poll either.
    this.setAppForeground(this._appForeground !== false);
    this._setStatus(waiting ? 'stale' : 'connected', this.activeMode);
    this._log({
      action: 'connect',
      ok: waiting ? null : true,
      message: (waiting ? 'Ожидание автомобиля: ' : 'Подключено: ') + this.modeLabel(),
      direction: 'in',
    });
    this._notifyTransportChanged();
    try { __ccLogTr('transport', 'manager_connect_end', { ok: true, active_mode: this.activeMode, waiting_vehicle: waiting, status: this.status, elapsed_ms: Date.now() - __connectAt }); } catch { /* logging only */ }
    return t;
  }

  async disconnect() {
    this._connectSeq++;
    const all = [...new Set([this.current, this.ble, this.net, this.netAlt].filter(Boolean))];
    try { __ccLogTr('transport', 'manager_disconnect_begin', { legs: all.length, active_mode: this.activeMode || '', status: this.status || '' }); } catch { /* logging only */ }
    for (const t of all) { try { await t.disconnect(); } catch {} }
    this.current = null;
    this.ble = null;
    this.net = null;
    this.netMode = '';
    this.netAlt = null;
    this.netAltMode = '';
    this.activeMode = null;
    this._setStatus('idle', '');
    this._notifyTransportChanged();
  }

  async ping() {
    const t = this._bleForCommands() || this._netForFallback() || this.current;
    if (!t) throw new Error('Нет соединения');
    return t.ping();
  }

  async refresh() {
    const t = this._bleForCommands() || this._netForFallback() || this.current;
    if (!t) throw new Error('Нет соединения');
    const s = await t.getState();
    if (s && Object.keys(s).length) {
      this.state = { ...this.state, ...s, updatedAt: Date.now() };
      this._handlers().onState(this.state);
    }
    return this.state;
  }

  _rollingGateForLeg() {
    try {
      if (this.rollingGate) return this.rollingGate;
      if (typeof window !== 'undefined' && window.RollingCodeGate) return window.RollingCodeGate;
    } catch {}
    return null;
  }

  /** Two-phase confirm gate for BLE/HTTP legs (same singleton as MQTT). */
  _confirmGateForLeg() {
    let g = null;
    try {
      g = this.confirmGate || (typeof window !== 'undefined'
        ? (window.CommandConfirmGate || window.TwoPhaseConfirm) : null);
    } catch {}
    if (!g) return null;
    try { if (typeof g.isEnabled === 'function' && !g.isEnabled()) return null; } catch {}
    try { if (typeof g.isLocked === 'function' && g.isLocked()) return null; } catch {}
    if (typeof g.prepare !== 'function' || typeof g.handleIncomingAck !== 'function') return null;
    return g;
  }

  /** Attach the rolling token to BLE/HTTP command params (HU 1.67.59 verifies
      rolling_tok for every control command on BLE/HTTP just like MQTT). */
  _applyLegRolling(cmd, p, id) {
    const gate = this._rollingGateForLeg();
    if (!gate || typeof gate.attachToken !== 'function') return p;
    if (p.rolling_tok == null) gate.attachToken(cmd, p);
    if (typeof gate.beginCommand === 'function') {
      let known = false;
      try {
        const o = typeof gate.commandOutcome === 'function' ? gate.commandOutcome(id) : null;
        known = !!(o && o.state && o.state !== 'unknown') || !!(gate.inflight && gate.inflight[String(id)]);
      } catch {}
      if (!known) { try { gate.beginCommand(id, cmd, p); } catch {} }
    }
    return p;
  }

  /** BLE/HTTP command with rolling + confirm gates (HU 1.67.59 transportExec).
      Echo ACK -> dialog -> cmd_confirm over the SAME leg; result ACK settles
      the confirm gate and is mapped to the normal ACK result. */
  async _sendGatedLeg(leg, action, params, id) {
    const cmd = cmdName(action);
    const p = { ...(params || {}) };
    this._applyLegRolling(cmd, p, id);
    const confirm = this._confirmGateForLeg();
    if (!confirm) return leg.command(action, p, id);
    let prepared;
    try {
      prepared = confirm.prepare(cmd, p, { reqId: id });
    } catch (e) {
      throw e;
    }
    if (!prepared || !prepared.req_id) return leg.command(action, p, id);
    const rid = prepared.req_id;
    const wireParams = prepared.params || p;
    if (prepared.exempt || !prepared.promise) {
      return leg.command(action, wireParams, rid);
    }
    const gatePromise = prepared.promise;
    gatePromise.catch(() => {});
    const camCapture = isCameraCaptureAction(action);
    let prevSender = null;
    let havePrev = false;
    let resolveDirect = null;
    const directDone = new Promise(resolve => { resolveDirect = resolve; });
    let confirmResult = null;
    const gateSender = async confirmCmd => {
      const r = await leg.command(confirmCmd.cmd, confirmCmd.params, confirmCmd.req_id);
      confirmResult = r;
      const raw = r && typeof r === 'object' && r.raw && typeof r.raw === 'object' ? r.raw : r;
      const ack = { ...(raw && typeof raw === 'object' ? raw : {}) };
      if (ack.req_id == null) ack.req_id = confirmCmd.req_id;
      try { confirm.handleIncomingAck(ack); } catch {}
      if (camCapture && r && (r.confirmed === true
          || r.image_b64 || raw?.image_b64 || raw?.chunk_data)) {
        try { resolveDirect({ kind: 'direct', res: r, ack }); } catch {}
      }
      return r;
    };
    try {
      try { prevSender = confirm._sender || null; havePrev = true; } catch {}
      try { confirm.setSender?.(gateSender); } catch {}
      let res;
      try {
        res = await leg.command(action, wireParams, rid);
      } catch (e) {
        try { confirm.release?.(rid, 'leg_error'); } catch {}
        throw e;
      }
      const raw = res && typeof res === 'object' && res.raw && typeof res.raw === 'object' ? res.raw : res;
      if (!isConfirmEchoAck(raw)) {
        // HU confirm mode is off: executed directly; drop the local gate entry.
        try { confirm.release?.(rid, 'direct_result'); } catch {}
        return res;
      }
      try { confirm.handleIncomingAck(raw); } catch {}
      let win;
      try {
        win = await Promise.race([
          gatePromise.then(ack => ({ kind: 'gate', ack })),
          ...(camCapture ? [directDone] : []),
        ]);
      } catch (e) {
        const code = e?.reason === 'disconnected' ? 'disconnected' : (e?.code || e?.reason || 'not_confirmed');
        const err = new Error(e?.message || 'Команда не подтверждена');
        err.code = code;
        if (e?.retryable === true) err.retryable = true;
        if (Number(e?.retryAfterMs) > 0) err.retryAfterMs = Math.floor(Number(e.retryAfterMs));
        err.reqId = id;
        err.action = action;
        throw err;
      }
      try { confirm.release?.(rid, 'leg_done'); } catch {}
      if (win && win.kind === 'direct' && win.res) return win.res;
      const ackObj = win && win.ack && typeof win.ack === 'object' ? win.ack : {};
      let out = ackResult(ackObj, ackObj.state || res.state);
      if (confirmResult && typeof confirmResult === 'object') {
        const cr = confirmResult;
        if ((cr.confirmed === true || cr.ok === false) && out.confirmed !== true && out.ok !== false) {
          out = { ...cr, raw: ackObj, state: cr.state || ackObj.state || res.state };
        }
      }
      return out;
    } finally {
      try { if (havePrev) confirm.setSender?.(prevSender); } catch {}
      try { if (typeof confirm.isPending === 'function' && confirm.isPending(rid)) confirm.release?.(rid, 'leg_done'); } catch {}
    }
  }

  /** BLE/HTTP legs do not pass through MqttTransport hooks: feed their ACK
      and state into the rolling gate so token consumption stays in sync with
      the HU (HU verifies BLE/HTTP commands through the same rolling gate). */
  _noteRollingFromLeg(action, reqId, res, leg) {
    if (!res || typeof res !== 'object' || !leg) return;
    if (leg instanceof MqttTransport) return;
    const gate = this._rollingGateForLeg();
    try {
      if (gate && res.raw && typeof res.raw === 'object' && typeof gate.handleAck === 'function') {
        const ack = { ...res.raw };
        // Confirm-mode BLE result ACKs carry the cmd_confirm req_id: the rolling
        // gate tracks the ORIGINAL command req_id.
        ack.req_id = reqId;
        if (ack.cmd == null && ack.action == null) { ack.cmd = action; ack.action = action; }
        gate.handleAck(ack);
      }
    } catch {}
    if (res.state) {
      const mqttLeg = [this.net, this.netAlt].find(t => t && typeof t._noteRollingState === 'function');
      if (mqttLeg) { try { mqttLeg._noteRollingState(res.state, true); } catch {} }
      else if (gate && typeof gate.onState === 'function') { try { gate.onState(res.state); } catch {} }
    }
    if (res.ok === false) {
      const mqttLeg = [this.net, this.netAlt].find(t => t && typeof t._maybeTriggerRollingRenew === 'function');
      if (mqttLeg) { try { mqttLeg._maybeTriggerRollingRenew(); } catch {} }
    }
  }

  async send(action, params = {}, reqId = null, opts = {}) {
    // 5.39/5.40: license gate (demo mode is a local simulation and stays open).
    if (!(this.activeMode === 'demo' || this.mode === 'demo' || this.cfg?.demo)
        && !licenseAllows(action)) {
      return { ok: false, confirmed: false, pending: false, code: 'license_required', error: 'license_required', message: 'Требуется активация лицензии' };
    }
    const __sendAt = Date.now();
    params = __ccMergeBatteryCtx(action, params);
    if (!this.current) await this.connect();
    // Reuse the caller's req_id for manual retries (HU dedup/cached ACK).
    const id = reqId || uid();
    try {
      __ccLogTr('cmd', 'manager_send', {
        req_id: id, action, params, reused_req_id: !!reqId, skip_ble: !!opts.skipBle,
        connected: !!this.connected, online: !!this.online, status: this.status || '', mode: this.mode || '',
        active_mode: this.activeMode || '', net: this.net ? this._modeOf(this.net) : '',
        net_alt: this.netAlt ? this._modeOf(this.netAlt) : '', ble_alive: !!this._bleForCommands(), pending_total: this.logs.length,
      });
    } catch { /* logging only */ }
    this._log({ action, ok: null, message: 'Отправка…', direction: 'out', reqId: id });
    let fellBackFrom = null;
    try {
      const bleForCmd = this._bleForCommands();
      const netPrimary = this.net && this.net.connected && typeof this.net.command === 'function' ? this.net : null;
      const netSecondary = this.netAlt && this.netAlt.connected && typeof this.netAlt.command === 'function' ? this.netAlt : null;
      const net = netPrimary || netSecondary;
      let target = null;
      if (opts.skipBle) {
        // Camera payloads never fit into BLE frames: always route to a live
        // network transport, even when BLE is the current transport.
        if (net) target = net;
        else if (bleForCmd) {
          const res = {
            ok: false, confirmed: false, pending: false, code: 'ble_unsupported',
            message: 'Камера недоступна через Bluetooth. Нужен MQTT или Wi-Fi.',
          };
          this._log({ action, ok: false, message: res.message, direction: 'in', reqId: id, pending: false });
          return res;
        } else {
          target = this.current && this.current.connected !== false ? this.current : null;
        }
      } else {
        // A BLE that is not healthy (stale/unauthorized) must not be used just
        // because it is still `current`: prefer the network leg.
        const cur = this.current && this.current.connected !== false
          && (this.current !== this.ble || bleForCmd) ? this.current : null;
        target = bleForCmd || cur || net;
      }
      if (!target) throw new Error('Нет соединения');
      // Fallback chain: BLE -> primary net -> secondary net; or one net leg -> the other.
      const chain = [];
      if (!opts.skipBle && target === bleForCmd) {
        if (netPrimary && netPrimary !== target) chain.push(netPrimary);
        if (netSecondary && netSecondary !== target && netSecondary !== netPrimary) chain.push(netSecondary);
      } else {
        if (target === netPrimary && netSecondary && netSecondary !== target) chain.push(netSecondary);
        else if (target === netSecondary && netPrimary && netPrimary !== target) chain.push(netPrimary);
      }
      let res;
      // Only read-only/service commands may fall back to another leg. Any
      // actuator/security command is sent ONCE on the chosen leg: no automatic
      // repeat over BLE/net/alt-net, so it can never execute twice.
      const allowFallback = isRetrySafeAction(action) || opts.allowFallback === true;
      for (let i = 0; i <= chain.length; i++) {
        const cur = i === 0 ? target : chain[i - 1];
        try {
          // 5.52: BLE/HTTP pass the same rolling + confirm gates as MQTT
          // (HU 1.67.59 transportExec). MQTT gates live in MqttTransport.command.
          if (cur instanceof BleTransport || cur instanceof HttpTransport) {
            res = await this._sendGatedLeg(cur, action, params, id);
          } else {
            res = await cur.command(action, params, id);
          }
          try { this._noteRollingFromLeg(action, id, res, cur); } catch {}
        } catch (e) {
          if (!allowFallback || i >= chain.length) throw e;
          fellBackFrom = this._modeOf(cur);
          const nextLabel = this._modeOf(chain[i]);
          this._log({
            action, ok: null,
            message: cur === bleForCmd
              ? `BLE ошибка (${e.message}), повтор по ${nextLabel}`
              : `Канал ${this._modeOf(cur)} ошибка (${e.message}), повтор по ${nextLabel}`,
            direction: 'in', reqId: id,
          });
          continue;
        }
        // A pending/timeout command is not a success: retry only read-only over
        // the next leg. Actuators wait for the real ACK / honest timeout.
        if (res && res.pending === true && allowFallback && i < chain.length && !isSlowCommand(action, params)) {
          fellBackFrom = this._modeOf(cur);
          const nextLabel = this._modeOf(chain[i]);
          this._log({
            action, ok: null,
            message: cur === bleForCmd
              ? `BLE не подтвердил команду, повтор по ${nextLabel}`
              : `Канал ${this._modeOf(cur)} не подтвердил команду, повтор по ${nextLabel}`,
            direction: 'in', reqId: id,
          });
          continue;
        }
        // A BLE auth/trust rejection is terminal for this link: retry over the
        // network only for read-only/service commands.
        if (res && res.ok === false && allowFallback && cur === bleForCmd && i < chain.length) {
          const reason = String(res.code || res.error || res.raw?.code || res.raw?.error || res.message || '');
          if (/auth|trust|blocked|locked/i.test(reason)) {
            fellBackFrom = this._modeOf(cur);
            const nextLabel = this._modeOf(chain[i]);
            this._log({
              action, ok: null,
              message: `BLE отклонил доступ (${reason}), повтор по ${nextLabel}`,
              direction: 'in', reqId: id,
            });
            continue;
          }
        }
        break;
      }
      const confirmed = res.confirmed === true;
      const delivered = res.delivered === true && res.ok !== false;
      const pending = res.pending === true || (res.ok !== false && !confirmed && !delivered);
      this._log({
        action,
        ok: res.ok === false ? false : (confirmed || delivered) ? true : null,
        message: res.message,
        direction: 'in',
        reqId: id,
        pending,
      });
      try {
        __ccLogTr('cmd', 'manager_result', {
          req_id: id, action, ok: res.ok, confirmed, delivered, pending, code: res.code || res.error || '', message: res.message || '',
          retryable: !!res.retryable, fell_back_from: fellBackFrom || '', elapsed_ms: Date.now() - __sendAt,
          target: this._modeOf(target), has_state: !!res.state,
        });
      } catch { /* logging only */ }
      if (res.state) this._handlers().onState(res.state);
      return { ...res, confirmed, pending, ...(fellBackFrom ? { fellBack: true, fellBackFrom } : {}) };
    } catch (e) {
      const retryable = e?.retryable === true;
      const rid = e?.reqId || id;
      try {
        __ccLogTr('cmd', 'manager_error', {
          req_id: rid, action, error: e?.message || String(e), code: e?.code || '', retryable,
          expired: !!e?.expired, elapsed_ms: Date.now() - __sendAt, status: this.status || '',
        });
      } catch { /* logging only */ }
      this._log({
        action,
        ok: retryable ? null : false,
        message: e.message,
        direction: 'in',
        reqId: rid,
        pending: retryable,
        retryable,
      });
      // Not a success: pending/unconfirmed when the request can be retried.
      // Keep the ACK error code (image_too_large, bad_chunks...) so callers do
      // not have to match a localized message text.
      return {
        ok: retryable ? null : false,
        confirmed: false,
        pending: retryable,
        retryable,
        reqId: rid,
        code: e?.code || '',
        error: e?.code || '',
        message: e.message,
        // HU rate limit: keep the delay so the UI can wait instead of failing.
        ...(Number(e?.retryAfterMs) > 0 ? { retry_after_ms: Math.floor(Number(e.retryAfterMs)) } : {}),
        // Terminal retry limit after repeated busy/rebooted ACKs: the UI must
        // stop offering the same-payload retry.
        ...(e?.expired === true ? { expired: true } : {}),
        // Mode revision from a stale_mode_rev error: the app must be able to
        // adopt it and retry with mode_rev+1.
        ...(e?.mode_rev != null ? { mode_rev: Number(e.mode_rev) } : {}),
        ...(Number(e?.chunkTotal) > 0 ? {
          chunkTotal: Number(e.chunkTotal),
          chunkMissing: Array.isArray(e.chunkMissing) ? e.chunkMissing : [],
          chunkParts: Array.isArray(e.chunkParts) ? e.chunkParts : [],
          chunkMime: e.chunkMime || '',
        } : {}),
      };
    }
  }

  /** Manual retry: resends the identical signed+encrypted payload when possible.
      An expired payload is never resent: command_expired is terminal. */
  async retry(reqId) {
    try { __ccLogTr('cmd', 'manager_retry', { req_id: reqId, has_current: !!this.current, status: this.status || '' }); } catch { /* logging only */ }
    if (!this.current) throw new Error('Нет соединения');
    if (typeof this.current.retryCommand === 'function') {
      try {
        const res = await this.current.retryCommand(reqId);
        try { __ccLogTr('cmd', 'manager_retry_result', { req_id: reqId, ok: res.ok, confirmed: res.confirmed === true, pending: res.pending === true, code: res.code || '', message: res.message || '' }); } catch { /* logging only */ }
        return { ...res, confirmed: res.confirmed === true, pending: res.pending === true };
      } catch (e) {
        const expired = e?.code === 'command_expired' || e?.expired === true;
        try { __ccLogTr('cmd', 'manager_retry_error', { req_id: reqId, code: e?.code || '', error: e?.message || String(e), expired, retryable: !!e?.retryable }); } catch { /* logging only */ }
        return {
          ok: expired ? false : null,
          confirmed: false,
          pending: expired ? false : true,
          retryable: expired ? false : e?.retryable === true,
          code: e?.code || '',
          reqId,
          message: e.message,
          ...(Number(e?.retryAfterMs) > 0 ? { retry_after_ms: Math.floor(Number(e.retryAfterMs)) } : {}),
          ...(expired ? { expired: true } : {}),
          ...(e?.mode_rev != null ? { mode_rev: Number(e.mode_rev) } : {}),
        };
      }
    }
    return { ok: false, confirmed: false, pending: false, retryable: false, reqId, message: 'Повтор недоступен для этого транспорта' };
  }

  /** Public: quarantine a broker (default: active MQTT one) and notify the HU
      through the working broker. Returns true when queued. */
  quarantineBroker(brokerOrId = null, reason = 'untrusted') {
    const net = this.net instanceof MqttTransport ? this.net
      : this.netAlt instanceof MqttTransport ? this.netAlt
      : (this.current instanceof MqttTransport ? this.current : null);
    if (!net || typeof net.quarantineBrokerAndNotify !== 'function') return false;
    return net.quarantineBrokerAndNotify(brokerOrId, reason);
  }

  /** 5.75: per-broker connection statuses for settings/status UI. */
  brokerStatuses() {
    const t = this._mqttTransport();
    if (!t || typeof t.brokerConnectionsStatus !== 'function') return [];
    try { return t.brokerConnectionsStatus(); } catch { return []; }
  }

  /** First MQTT leg (primary, secondary or current). */
  _mqttTransport() {
    for (const t of [this.net, this.netAlt, this.current]) {
      if (t instanceof MqttTransport) return t;
    }
    return null;
  }

  /** UI "Автовыбор брокера": applies to every live MQTT leg. */
  setAutoBrokerSelect(enabled) {
    const on = enabled !== false;
    try { if (this.cfg) this.cfg.autoBrokerSelect = on; } catch {}
    if (on) { try { unpinBroker(); } catch {} }
    for (const t of [this.net, this.netAlt, this.current]) {
      if (t instanceof MqttTransport && typeof t.setAutoBrokerSelect === 'function') {
        try { t.setAutoBrokerSelect(on); } catch {}
      }
    }
    return on;
  }

  /**
   * selectBroker(brokerOrId[, opts]) - manual broker choice.
   * Updates the BrokerManager state (selectBroker in brokers.js; opts.force /
   * opts.resetSecurity lifts this broker's quarantine), switches the live MQTT
   * leg to it and forces broker_sync with preferred_active_id.
   * Returns {ok, confirmed, pending, message, broker}.
   */
  async selectBroker(brokerOrId, opts = {}) {
    const o = opts && typeof opts === 'object' ? opts : {};
    // Selecting a quarantined broker must also lift the quarantine on the HU:
    // broker_sync.preferred_active_id alone cannot unblock a broker there
    // (blocked_ids are merge-only), so send tokenless reset_security first.
    const wantReset = (o.force === true || o.resetSecurity === true) && o._skipResetSend !== true;
    let resetResult = null;
    if (wantReset) {
      this._resetSecurityLocal();
      const net0 = this._mqttTransport();
      if (net0 && net0.connected) {
        try { resetResult = await net0.sendResetSecurity(); } catch (e) {
          resetResult = { ok: false, confirmed: false, message: e?.message || String(e) };
        }
      } else if (net0 && typeof net0.queueResetSecurity === 'function') {
        try { net0.queueResetSecurity(); } catch {}
      }
    }
    const picked = selectBroker(brokerOrId, wantReset ? { ...o, force: true } : o);
    if (!picked.ok) return { ...picked, confirmed: false, pending: false };
    const net = this._mqttTransport();
    if (!net) {
      return { ...picked, confirmed: false, pending: false, message: 'Брокер выбран локально: MQTT-транспорт не подключён' };
    }
    try {
      const out = await net.forceBroker(picked.broker, o);
      return { ...picked, ...out, broker: out.broker || picked.broker, ...(resetResult ? { reset: resetResult } : {}) };
    } catch (e) {
      return { ...picked, ok: false, confirmed: false, pending: false, message: e?.message || String(e) };
    }
  }

  /**
   * resetSecurity([opts]) - local full security reset (BrokerManager blocked/
   * alert, transport quarantine, rolling/confirm gate alerts) plus a HU
   * notification: E2E reset_security (tokenless exempt) when connected, else
   * queued for the next connect. opts.broker selects a broker afterwards.
   * Returns {ok, confirmed, sent, local, message, state, broker}.
   */
  async resetSecurity(opts = {}) {
    const o = opts && typeof opts === 'object' ? opts : {};
    this._resetSecurityLocal();
    const net = this._mqttTransport();
    let sent = false;
    let confirmed = false;
    let state;
    let message = '';
    if (net && net.connected) {
      sent = true;
      const r = await net.sendResetSecurity();
      confirmed = r?.confirmed === true;
      state = r?.state;
      message = confirmed
        ? 'Безопасность сброшена локально и подтверждена ГУ'
        : 'Безопасность сброшена локально; ГУ не подтвердил сброс' + (r?.message ? ': ' + r.message : '');
    } else {
      if (net && typeof net.queueResetSecurity === 'function') net.queueResetSecurity();
      message = 'Локально сброшено; ГУ сбросит при подключении';
    }
    let selected = null;
    if (o.broker != null) {
      selected = await this.selectBroker(o.broker, { force: true, resetSecurity: true, _skipResetSend: true, waitAck: o.waitAck, timeoutMs: o.timeoutMs });
    } else if (net && net.connected && confirmed) {
      // Confirmed reset: force a fresh broker_sync (new epoch / preferred id).
      net._sync.reset();
      net._brokerSyncAt = 0;
      net._maybeBrokerSync(true);
    }
    return {
      ok: true,
      confirmed: confirmed === true || selected?.confirmed === true,
      sent,
      local: true,
      message: selected?.message || message,
      state,
      broker: selected?.broker || null,
    };
  }

  /** Local half of resetSecurity(): broker manager + transport + gates. */
  _resetSecurityLocal() {
    let brokerReset = null;
    try { brokerReset = resetSecurityState({ bumpEpoch: true, dispatch: 'rearm' }); } catch {}
    const seen = new Set();
    for (const t of [this.current, this.net, this.netAlt]) {
      if (!t || seen.has(t)) continue;
      seen.add(t);
      if (!(t instanceof MqttTransport)) continue;
      t._quarantine = { broker: null, reason: '', reqIds: new Set(), acked: true, lastSentAt: 0 };
      t._clearQuarantineTimer();
      t._emergencyPaused = false;
      t._sync.reset();
      t._brokerSyncAt = 0;
      try { t.appHooks.rollingGate?.clearSecurityState?.(); } catch {}
      try { t.appHooks.confirmGate?.resetSecurityAlert?.('reset_security'); } catch {}
    }
    // Gates may not be attached to a transport: use the window singletons.
    try { if (typeof window !== 'undefined') window.RollingCodeGate?.clearSecurityState?.(); } catch {}
    try { if (typeof window !== 'undefined') window.TwoPhaseConfirm?.resetSecurityAlert?.('reset_security'); } catch {}
    return { brokers: brokerReset };
  }

  modeLabel() {
    const m = this.activeMode || this.mode;
    if (this.cfg.demo || m === 'demo') return 'Демо';
    if (m === 'ble') return 'Bluetooth';
    if (m === 'http') return 'Wi-Fi';
    if (m === 'mqtt') return '4G / MQTT';
    return 'Авто';
  }
}

/* ================= v4 pairing client (phone side, 5.72) =================
 * QR flow: ticket already carries A -> pair_hello -> pair_challenge (SAS) ->
 *          pair_confirm -> (owner presses "Connect" on HU) -> pair_transfer
 *          (encrypted ck/cid/epoch) -> pair_ack -> pair_done.
 * Manual code CH4-...: first pair_probe -> pair_announce (A, exp, no verifier).
 * Runs in parallel on all usable MQTT brokers; the first complete handshake wins.
 */
export class V4PairingClient {
  constructor(cfg = {}) {
    this.prefix = String(cfg.prefix || 'changan').replace(/\/+$/, '') || 'changan';
    this.host = String(cfg.host || '').trim();
    this.port = Number(cfg.port) || 8765;
    this.brokers = Array.isArray(cfg.brokers) && cfg.brokers.length
      ? normalizeBrokers(cfg.brokers)
      : getBrokers();
  }

  _makeQueue() {
    const queue = [];
    let waiter = null;
    const push = (text) => {
      let j;
      try { j = JSON.parse(text); } catch { return; }
      if (!j || typeof j !== 'object') return;
      if (waiter) { const w = waiter; waiter = null; w(j); }
      else queue.push(j);
    };
    const next = (timeoutMs) => new Promise((resolve, reject) => {
      if (queue.length) { resolve(queue.shift()); return; }
      const timer = setTimeout(() => { waiter = null; reject(new Error('timeout')); }, Math.max(50, timeoutMs));
      waiter = (j) => { clearTimeout(timer); resolve(j); };
    });
    const waitMatch = async (pred, timeoutMs, untilMs = 0) => {
      const end = Date.now() + Math.max(50, timeoutMs);
      for (;;) {
        const remain = end - Date.now();
        if (remain <= 0) throw new Error('timeout');
        if (untilMs && Date.now() > untilMs) throw new Error('окно привязки истекло');
        const j = await next(untilMs ? Math.min(remain, Math.max(100, untilMs - Date.now())) : remain);
        const r = pred(j);
        if (r) return { msg: j, val: r };
      }
    };
    return { push, waitMatch };
  }

  async _mqttAttempt(broker, info, clients, ctl) {
    const topic = v4PairTopic(info.routeHex, this.prefix);
    const q = this._makeQueue();
    const client = new MqttWsClient({
      url: brokerWsUrl(broker),
      clientId: 'cc-pair-' + uid().slice(0, 8),
      username: 'pair-' + info.routeHex,
      password: randomHex(16),
      wsOpenTimeoutMs: 6000,
      connackTimeoutMs: 6000,
      autoReconnect: false,
      onMessage: (t, payload) => { if (String(t) === topic) q.push(String(payload ?? '')); },
      onError: () => {},
    });
    clients.add(client);
    try {
      await client.connect();
      if (ctl.aborted) throw new Error('aborted');
      try { client.subscribe(topic, 1); } catch { /* publish still possible */ }
      await sleep(150);
      if (ctl.aborted) throw new Error('aborted');
      const publish = (msg) => {
        if (ctl.aborted) throw new Error('aborted');
        client.publish(topic, JSON.stringify(msg), 1);
      };
      return await this._exchange(info, q, publish, ctl, 'mqtt');
    } finally {
      try { client.close(); } catch {}
      clients.delete(client);
    }
  }

  /** Shared pairing state machine for one transport (MQTT or HTTP). */
  async _exchange(info, q, publish, ctl, via) {
    const route = info.route;
    const code = info.code;
    let a = info.a;
    let expMs = info.expMs;
    let huName = info.huName || '';
    const checkAbort = () => { if (ctl.aborted) throw new Error('aborted'); };
    if (info.manual || !a) {
      checkAbort();
      publish(buildPairProbe(info.routeHex, Date.now()));
      info.onProgress?.('probe', {});
      let ann;
      try {
        const announceMs = Math.max(200, Number(info.announceTimeoutMs) || 12000);
        ann = await q.waitMatch(
          (j) => (Number(j.v) === 4 && j.t === 'pair_announce' && String(j.route || '').toLowerCase() === info.routeHex) ? j : null,
          Math.min(announceMs, Math.max(250, expMs ? expMs - Date.now() : announceMs)));
      } catch (e) {
        throw v4Error('PAIR_ANNOUNCE_TIMEOUT', 'ГУ не ответил на pair_probe (pair_announce). Ручной код требует обновлённого ГУ (1.67.73+); если ГУ старее — используйте QR');
      }
      const va = validatePairAnnounce(ann.msg, info.routeHex, Date.now());
      a = va.a;
      expMs = va.expMs;
      huName = va.huName || huName;
      info.onProgress?.('announce', { huName });
      if (expMs && Date.now() > expMs) throw new Error('окно привязки истекло');
    }
    checkAbort();
    const session = await phonePairStart(
      { route, code, a, expMs },
      { name: info.phoneName, nowMs: Date.now() });
    checkAbort();
    publish(session.hello);
    info.onProgress?.('hello', {});
    const ch = await q.waitMatch(
      (j) => (Number(j.v) === 4 && j.t === 'pair_challenge' && String(j.route || '').toLowerCase() === info.routeHex) ? j : null,
      15000);
    const chInfo = await session.onChallenge(ch.msg);
    checkAbort();
    info.onProgress?.('challenge', { sas: chInfo.sas, phoneName: chInfo.phoneName, huName });
    const confirm = session.confirm();
    checkAbort();
    publish(confirm);
    info.onProgress?.('confirmed', { sas: chInfo.sas });
    const timeoutTransfer = Math.min(150000, Math.max(6000, (expMs || Date.now() + 30000) - Date.now() + 10000));
    const tr = await q.waitMatch(
      (j) => (Number(j.v) === 4 && j.t === 'pair_transfer' && (!j.route || String(j.route).toLowerCase() === info.routeHex)) ? j : null,
      timeoutTransfer);
    const ack = await session.onTransfer(tr.msg);
    if (via === 'http') checkAbort();
    publish(ack);
    info.onProgress?.('transfer', {});
    // pair_done: verify when received. If it is lost (QoS1/public broker), the
    // contract (§4.4.4) allows the phone to keep the ck from transfer and connect:
    // HU commits on pair_ack; a non-committed HU will simply reject the new keys
    // and the user re-pairs. An INVALID done MAC is still a hard error.
    let doneOk = false;
    try {
      const dn = await q.waitMatch(
        (j) => (Number(j.v) === 4 && j.t === 'pair_done' && (!j.route || String(j.route).toLowerCase() === info.routeHex)) ? j : null,
        via === 'http' ? 4000 : 6000);
      session.onDone(dn.msg);
      doneOk = true;
    } catch (e) {
      if (e && e.code) throw e; // BAD_DONE_MAC / BAD_TRANSFER_REF -> reject
      // timeout: keep verified transfer result, marker done:false
    }
    const res = session.result;
    if (!res) throw new Error('привязка не завершена (нет transfer)');
    info.onProgress?.('done', { done: doneOk });
    return { ok: true, ...res, huName: res.huName || huName, sas: session.sas, done: doneOk, via };
  }

  async _postJson(base, path, body, timeoutMs = 8000) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(base + path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: ctrl.signal,
        cache: 'no-store',
        credentials: 'omit',
      });
      const text = await res.text();
      let json = null;
      try { json = text ? JSON.parse(text) : null; } catch { json = null; }
      if (!res.ok) {
        const err = new Error(`HTTP ${res.status}: ${json?.error || json?.code || String(text).slice(0, 100)}`);
        err.status = res.status;
        err.code = String(json?.error || json?.code || '');
        throw err;
      }
      if (!json || typeof json !== 'object') {
        const err = new Error('HTTP: не JSON');
        err.status = res.status;
        throw err;
      }
      return json;
    } finally { clearTimeout(timer); }
  }

  async _getJson(base, path, timeoutMs = 8000) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(base + path, {
        method: 'GET', signal: ctrl.signal, cache: 'no-store', credentials: 'omit',
      });
      const text = await res.text();
      let json = null;
      try { json = text ? JSON.parse(text) : null; } catch { json = null; }
      if (!res.ok) {
        const err = new Error(`HTTP ${res.status}: ${json?.error || json?.code || String(text).slice(0, 100)}`);
        err.status = res.status;
        err.code = String(json?.error || json?.code || '');
        throw err;
      }
      if (!json || typeof json !== 'object') {
        const err = new Error('HTTP: не JSON');
        err.status = res.status;
        throw err;
      }
      return json;
    } finally { clearTimeout(timer); }
  }

  /** Poll a pairing message (pair_transfer / pair_done) from updated HU. /
   *  Fails fast with HTTP_PAIR_POLL_UNSUPPORTED if HU has no /v4/pair/poll
   *  (older 1.67.72), so pairing never hangs for 2 minutes. */
  async _pollPair(base, info, q, ctl, timeoutMs, wantType) {
    const until = Date.now() + Math.max(500, timeoutMs);
    let lastErr = null;
    for (;;) {
      if (ctl.aborted) throw new Error('aborted');
      if (Date.now() >= until) {
        throw v4Error('PAIR_POLL_TIMEOUT', 'HTTP-привязка: ГУ не прислал ' + wantType + (lastErr ? ' (' + lastErr + ')' : ''));
      }
      let poll = null;
      try {
        poll = await this._postJson(base, '/v4/pair/poll', {
          v: 4, t: 'pair_poll', route: info.routeHex, ts_ms: Date.now(),
        }, 6000);
      } catch (e) {
        const st = Number(e?.status || 0);
        const code = String(e?.code || '').toLowerCase();
        const msg = String(e?.message || '').toLowerCase();
        if (st === 404 || st === 405 || st === 403 || code === 'not_found' || code === 'unsupported'
          || /not_found|not found|unsupported|not supported/.test(msg)) {
          // Fallback GET ?route=... once; if unsupported too -> fail fast.
          try {
            poll = await this._getJson(base, '/v4/pair/poll?route=' + encodeURIComponent(info.routeHex) + '&ts=' + Date.now(), 6000);
          } catch (e2) {
            throw v4Error('HTTP_PAIR_POLL_UNSUPPORTED',
              'HTTP-привязка: ГУ не поддерживает /v4/pair/poll (' + (e?.message || e2?.message || '404') + '). Используйте QR+MQTT');
          }
        } else {
          lastErr = e?.message || String(e);
          await sleep(800);
          continue;
        }
      }
      if (poll) {
        const msgs = [];
        if (poll.transfer) msgs.push(poll.transfer);
        if (poll.done) msgs.push(poll.done);
        if (poll.challenge) msgs.push(poll.challenge);
        if (Array.isArray(poll.messages)) msgs.push(...poll.messages);
        if (Number(poll.v) === 4 && typeof poll.t === 'string') msgs.push(poll);
        for (const m of msgs) q.push(JSON.stringify(m));
        const hit = msgs.some(m => Number(m.v) === 4 && m.t === wantType);
        if (hit) return;
        if (poll.ok === false && !poll.pending) {
          throw v4Error('PAIR_REJECTED', 'ГУ отклонил привязку: ' + String(poll.error || poll.message || 'error'));
        }
      }
      await sleep(800);
    }
  }

  /** Local HTTP pairing (POST /v4/pair/hello|confirm|ack, poll /v4/pair/poll). */
  async _httpAttempt(info, ctl) {
    if (!info.a || info.manual) throw v4Error('HTTP_PAIR_NEEDS_QR', 'HTTP-привязка v4: нужен QR (ручной код — через MQTT)');
    const base = normBase(this.host, this.port);
    const q = this._makeQueue();
    const post = async (path, msg) => {
      const j = await this._postJson(base, path, msg, 8000);
      q.push(JSON.stringify(j));
      return j;
    };
    const session = await phonePairStart(
      { route: info.route, code: info.code, a: info.a, expMs: info.expMs },
      { name: info.phoneName, nowMs: Date.now() });
    if (ctl.aborted) throw new Error('aborted');
    try {
      await post('/v4/pair/hello', session.hello);
    } catch (e) {
      const st = Number(e?.status || 0);
      if (st === 404 || st === 405) throw v4Error('HTTP_PAIR_UNSUPPORTED', 'HTTP-привязка: ГУ не поддерживает /v4/pair/hello (' + (e?.message || st) + ')');
      throw e;
    }
    info.onProgress?.('hello', {});
    const ch = await q.waitMatch(
      (j) => (Number(j.v) === 4 && j.t === 'pair_challenge') ? j : null, 15000);
    const chInfo = await session.onChallenge(ch.msg);
    if (ctl.aborted) throw new Error('aborted');
    info.onProgress?.('challenge', { sas: chInfo.sas, phoneName: chInfo.phoneName });
    const confirm = session.confirm();
    try {
      await post('/v4/pair/confirm', confirm);
    } catch (e) {
      const st = Number(e?.status || 0);
      if (st === 404 || st === 405) throw v4Error('HTTP_PAIR_UNSUPPORTED', 'HTTP-привязка: ГУ не поддерживает /v4/pair/confirm (' + (e?.message || st) + ')');
      throw e;
    }
    info.onProgress?.('confirmed', { sas: chInfo.sas });
    const until = Math.min(Date.now() + 150000, (info.expMs || Date.now() + 120000) + 10000);
    let trMsg = null;
    const takeTransfer = async (timeoutMs) => {
      try {
        const t = await q.waitMatch(
          (j) => (Number(j.v) === 4 && j.t === 'pair_transfer' && (!j.route || String(j.route).toLowerCase() === info.routeHex)) ? j : null,
          timeoutMs);
        return t.msg;
      } catch { return null; }
    };
    trMsg = await takeTransfer(1200);
    while (!trMsg) {
      if (ctl.aborted) throw new Error('aborted');
      const remain = until - Date.now();
      if (remain <= 0) throw v4Error('OFFER_EXPIRED', 'Окно привязки истекло');
      await this._pollPair(base, info, q, ctl, Math.min(7000, remain), 'pair_transfer');
      trMsg = await takeTransfer(400);
    }
    const ack = await session.onTransfer(trMsg);
    if (ctl.aborted) throw new Error('aborted');
    try {
      await post('/v4/pair/ack', ack);
    } catch (e) {
      const st = Number(e?.status || 0);
      if (st === 404 || st === 405) throw v4Error('HTTP_PAIR_UNSUPPORTED', 'HTTP-привязка: ГУ не поддерживает /v4/pair/ack (' + (e?.message || st) + ')');
      throw e;
    }
    info.onProgress?.('transfer', {});
    // Optional pair_done: direct in ack response or via short poll. Missing done
    // is tolerated (ck already verified in transfer; see contract §4.4.4).
    let doneOk = false;
    const takeDone = async (timeoutMs) => {
      try {
        const d = await q.waitMatch(
          (j) => (Number(j.v) === 4 && j.t === 'pair_done' && (!j.route || String(j.route).toLowerCase() === info.routeHex)) ? j : null,
          timeoutMs);
        return d.msg;
      } catch { return null; }
    };
    let doneMsg = await takeDone(600);
    if (!doneMsg) {
      try {
        await this._pollPair(base, info, q, ctl, 3500, 'pair_done');
        doneMsg = await takeDone(400);
      } catch (e) {
        if (e && e.code === 'HTTP_PAIR_POLL_UNSUPPORTED') doneMsg = null;
        else if (e && e.code && e.code !== 'PAIR_POLL_TIMEOUT') throw e;
      }
    }
    if (doneMsg) { session.onDone(doneMsg); doneOk = true; }
    const res = session.result;
    if (!res) throw new Error('привязка не завершена (нет transfer)');
    info.onProgress?.('done', { done: doneOk });
    return { ok: true, ...res, sas: session.sas, done: doneOk, via: 'http' };
  }

  /**
   * Run the v4 pairing. No HTTP/MQTT race: MQTT brokers are tried first (in
   * parallel across brokers, one client per broker); HTTP (QR only) is a
   * sequential fallback started only if MQTT is unavailable/failed. The first
   * complete handshake aborts/closes all other attempts.
   * params: ticket { routeHex, route?, codeText/code?, aBytes/a?, expMs, manual? },
   *         phoneName, onProgress(stage, data), preferHttp?
   */
  async pair(params = {}) {
    const t = params.ticket || {};
    let route, code;
    if (t.route instanceof Uint8Array && t.code instanceof Uint8Array) {
      route = t.route; code = t.code;
    } else {
      const parsed = parsePairCode(t.codeText || (typeof t.code === 'string' ? t.code : ''));
      route = parsed.route; code = parsed.code;
    }
    if (route.length !== 4 || code.length !== 12) throw v4Error('BAD_TICKET', 'Некорректный код/route привязки');
    const routeHex = bytesToHex(route);
    let a = t.aBytes instanceof Uint8Array ? t.aBytes : null;
    if (!a && typeof t.a === 'string' && t.a) a = b64uDec(t.a);
    const info = {
      route, code, routeHex, a,
      expMs: Number(t.expMs || t.exp_ms || 0),
      manual: t.manual === true || !a,
      phoneName: String(params.phoneName || 'ChanONE phone').slice(0, 64),
      huName: String(t.huName || t.name || '').slice(0, 64),
      announceTimeoutMs: Number(params.announceTimeoutMs) || 12000,
      onProgress: typeof params.onProgress === 'function' ? params.onProgress : null,
    };
    if (!info.manual && info.expMs && Date.now() > info.expMs) {
      throw v4Error('OFFER_EXPIRED', 'Окно привязки истекло — обновите QR/код на ГУ');
    }
    const errors = [];
    const seenBrokers = new Set();
    const mqttBrokers = [];
    for (const b of (this.brokers || [])) {
      if (!b || (typeof isBrokerBlocked === 'function' && isBrokerBlocked(b))) continue;
      const key = String(b.host || '').toLowerCase() + ':' + String(b.ws_port || b.tls_port || '');
      if (seenBrokers.has(key)) continue;
      seenBrokers.add(key);
      mqttBrokers.push(b);
    }
    // Phase 1: MQTT only (parallel across brokers, never HTTP at the same time).
    if (mqttBrokers.length) {
      const ctl = { aborted: false };
      const clients = new Set();
      const attempts = mqttBrokers.map(b => this._mqttAttempt(b, info, clients, ctl));
      try {
        const res = await Promise.any(attempts);
        ctl.aborted = true;
        for (const c of clients) { try { c.close(); } catch {} }
        return res;
      } catch (e) {
        ctl.aborted = true;
        for (const c of clients) { try { c.close(); } catch {} }
        const errs = (e && Array.isArray(e.errors)) ? e.errors.map(x => x?.message || String(x)) : [e?.message || String(e)];
        errors.push(...errs);
      }
    }
    // Phase 2: HTTP fallback (QR only, host known) — strictly after MQTT phase ended.
    if (this.host && info.a && !info.manual) {
      const ctl2 = { aborted: false };
      try {
        return await this._httpAttempt(info, ctl2);
      } catch (e2) {
        ctl2.aborted = true;
        errors.push(e2?.message || String(e2));
      }
    }
    const uniq = [...new Set(errors.filter(Boolean))].slice(0, 4);
    if (!uniq.length) uniq.push('нет доступных брокеров/ГУ для привязки v4');
    throw new Error('Привязка v4 не завершена: ' + uniq.join('; '));
  }
}
