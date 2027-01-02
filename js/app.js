import { icon } from './icons.js';
import {
  $, $$, esc, uid, fmtTime, fmtDateTime, relTime, storeGet, storeSet, storeDel,
  haptic, clamp, dayName, featureEnabled, normBase, isLocalHost, sleep
} from './util.js';
import { sha256Hex, hmacSha256Hex, hmacSha256Bytes, randomHex, pbkdf2Hex, pinHash, constantTimeEqual } from './crypto.js';
import { parsePairing, buildPairingUri, maskKey, isV4CarMeta, isV4ChannelKey, parseProvisionFromUrlParts, parseProvisionUri, stripProvisionFromHref } from './pairing.js';
import { TransportManager, MqttTransport, brokerFeedCheckMessage, requestBrokerFeedRefresh, nativeFetch, httpEnvelopeHeaders, V4PairingClient } from './transport.js';
import { getBrokerFeedState, setBrokerFeedUrlsFromQr, discoverAndApplyBrokers, maybeAutoDiscoverBrokers } from './broker_feed.js';
import { demoInitialState, demoResetState } from './demo.js';
import { createCameraQuad } from './camera.js';
import { brokersHash, importQrBrokers } from './brokers.js';

/* Diagnostics logger (js/logger.js classic script -> globalThis.CCLog).
   Every call is a guarded no-op when the logger is absent or throws. */
function __ccLogApp(category, event, data) {
  try {
    const L = (typeof globalThis !== 'undefined' && globalThis.CCLog) || null;
    if (L && typeof L.log === 'function') L.log(category, event, data);
  } catch { /* logging must never break the app */ }
}

const APP_KEY = 'changan_connect_web_v1';
// 5.48: saved cars for the topbar switcher (array of Car objects, same shape as S.car).
const CARS_KEY = 'changan_cars_v1';

/* ================= 5.71 SecretVault (audit P0-1 / P1-2) =================
   In the APK secrets live in the Android Keystore SecretVault (js/vault.js
   -> window.ChanVault); in the PWA in an encrypted IndexedDB blob under a
   non-extractable CryptoKey (or session-only when WebCrypto/IDB is missing).
   localStorage holds only a sanitized copy of cars/settings: no pairing code,
   password, VIN, BLE/channel keys, PIN hash/salt. S.car/S.cars in memory keep
   the full shape so the rest of the UI/transports work unchanged. */
/* v4 (5.72): a car profile holds only { cid, epoch, channelKey } as its channel.
 * `channelKey` (= 32-byte ck, hex) is the ONLY secret and lives solely in the
 * Keystore/WebCrypto vault; cid/epoch/vin/name are non-secret metadata.
 * The v3 fields below are never written and are stripped/rejected on load. */
const VAULT_CAR_FIELDS = ['channelKey'];
const LEGACY_CAR_FIELDS = ['secret', 'password', 'key', 'bleKey', 'deviceSecret', 'pairingCode', 'ck', 'ble_admin'];
const VAULT_PIN_SALT = 'pin.salt';
const VAULT_PIN_HASH = 'pin.hash';

function secretVault() {
  try { return (typeof window !== 'undefined' && window.SecretVault) || null; } catch { return null; }
}

function initSecretVaultSync() {
  try {
    const v = secretVault();
    if (v && typeof v.initSync === 'function') v.initSync();
  } catch {}
}

const __vaultCache = Object.create(null);

function vaultSetRecords(rec) {
  const v = secretVault();
  if (!v || !rec) return false;
  const diff = {};
  for (const k of Object.keys(rec)) {
    const s = String(rec[k]);
    if (__vaultCache[k] !== s) diff[k] = s;
  }
  if (!Object.keys(diff).length) return true;
  const ok = v.setMany(diff) !== false;
  if (ok) for (const k of Object.keys(diff)) __vaultCache[k] = diff[k];
  return ok;
}

function vaultRemoveKeys(keys) {
  const list = (Array.isArray(keys) ? keys : []).filter(Boolean);
  const v = secretVault();
  if (!v || !list.length) return;
  v.removeMany(list);
  for (const k of list) delete __vaultCache[k];
}

function carVaultId(car) {
  if (!car || typeof car !== 'object') return '';
  if (!car.id) {
    const basis = String(car.cid || car.channelId || car.host || '').trim();
    car.id = 'CAR-' + (basis ? basis.slice(-6).toUpperCase().replace(/[^A-Z0-9]/g, '') : uid().slice(0, 6).toUpperCase());
  }
  return String(car.id);
}

function carVaultKey(car) {
  const id = carVaultId(car);
  return id ? 'car:' + id : '';
}

function carVaultRecord(car) {
  const rec = {};
  if (!car || typeof car !== 'object' || car.demo) return rec;
  for (const f of VAULT_CAR_FIELDS) {
    if (car[f] != null && String(car[f]) !== '') rec[f] = String(car[f]);
  }
  return rec;
}

function stripCarSecrets(car) {
  if (!car || typeof car !== 'object') return car;
  const copy = safeClone(car);
  if (copy && typeof copy === 'object' && !copy.demo) {
    for (const f of [...VAULT_CAR_FIELDS, ...LEGACY_CAR_FIELDS]) {
      try { delete copy[f]; } catch {}
    }
  }
  return copy;
}

function vaultAdoptPin(legacySalt, legacyHash) {
  const v = secretVault();
  if (!v) return false;
  const rec = {};
  if (legacySalt) rec[VAULT_PIN_SALT] = String(legacySalt);
  if (legacyHash) rec[VAULT_PIN_HASH] = String(legacyHash);
  if (!Object.keys(rec).length) return false;
  return vaultSetRecords(rec);
}

function vaultMergeCar(car) {
  if (!car || typeof car !== 'object' || car.demo) return car;
  const v = secretVault();
  if (!v) return car;
  let rec = {};
  try { rec = JSON.parse(v.get(carVaultKey(car)) || '{}') || {}; } catch { rec = {}; }
  for (const f of VAULT_CAR_FIELDS) {
    if ((car[f] == null || String(car[f]) === '') && rec[f] != null && String(rec[f]) !== '') {
      car[f] = String(rec[f]);
    }
  }
  return car;
}

/* 5.72: remove leftover phone license codes (legacy v3 license screen/module
 * removed) from the vault and localStorage. Only the v4 channel remains. */
function purgeLegacyPhoneSecrets() {
  try { vaultRemoveKeys(['license.code', 'license.web.code']); } catch {}
  try {
    for (const k of ['chanone_license_web', 'chanone_license_web_car', 'chanone_license_web_seen',
      'chanone_license', 'changan_connect_web_license']) {
      try { localStorage.removeItem(k); } catch {}
    }
  } catch {}
}

// Legacy profile migration: move plaintext secrets already read from
// localStorage into the vault. Returns true when something was written.
function vaultAdoptCar(car) {
  const v = secretVault();
  if (!v || !car || typeof car !== 'object' || car.demo) return false;
  const rec = carVaultRecord(car);
  if (!Object.keys(rec).length) return false;
  const key = carVaultKey(car);
  return vaultSetRecords({ [key]: JSON.stringify(rec) });
}

// Store records for every known car and remove orphan car:* vault keys.
function vaultSyncCars(extraCars = []) {
  const v = secretVault();
  if (!v) return;
  const wanted = {};
  const addCar = (c) => {
    if (!c || typeof c !== 'object' || c.demo) return;
    const key = carVaultKey(c);
    if (!key) return;
    const rec = carVaultRecord(c);
    if (Object.keys(rec).length) wanted[key] = JSON.stringify(rec);
  };
  for (const c of (Array.isArray(S.cars) ? S.cars : [])) addCar(c);
  addCar(S.car);
  for (const c of (Array.isArray(extraCars) ? extraCars : [])) addCar(c);
  if (Object.keys(wanted).length) vaultSetRecords(wanted);
  // Before the async PWA vault is hydrated, mem lacks persisted cars of other
  // profiles: never prune car:* keys until hydration finished.
  let hydrated = true;
  try { hydrated = typeof v.hydrated !== 'function' || v.hydrated() === true; } catch { hydrated = true; }
  if (!hydrated) return;
  let have = [];
  try { have = v.keys() || []; } catch { have = []; }
  const stale = have.filter(k => String(k).indexOf('car:') === 0 && !(k in wanted));
  if (stale.length) vaultRemoveKeys(stale);
}

function carsForStorage(list) {
  return (Array.isArray(list) ? list : []).map(c => stripCarSecrets(c));
}

function persistCarsList() {
  vaultSyncCars();
  storeSet(CARS_KEY, carsForStorage(S.cars));
}

/* 5.44: structuredClone is missing on Safari/iOS < 15.4; safe JSON fallback
   for plain settings/car state objects so the module never fails to load. */
function safeClone(v) {
  if (typeof structuredClone === 'function') {
    try { return structuredClone(v); } catch (e) { /* fall through */ }
  }
  if (v === undefined) return undefined;
  try { return JSON.parse(JSON.stringify(v)); } catch (e) { return v; }
}

const DEFAULT_FEATURES = {
  sunroof: true,
  seatHeat: true,
  seatVent: true,
  steeringHeat: true,
  electricTrunk: true,
  engineStart: true,
  remoteClimate: true,
  climateTemp: true,
  climateFan: true,
  lock: true,
  windows: true,
  lights: true,
  horn: true,
  mirrors: false,
  wake: true,
  state: true,
  transfer: false,
};

// A manual retry of an unconfirmed command is only allowed while it is fresh:
// an expired req_id/rolling token would just hang in the HU outbox.
const COMMAND_RETRY_TTL_MS = 30 * 1000;
const ENGINE_MINUTE_OPTIONS = [5, 10, 15];
const ENGINE_MINUTES_DEFAULT = 10;
const ENGINE_MINUTES_MAX = 15;          // HU clamps remote engine time to 15
const ENGINE_FALSE_GRACE_MS = 60 * 1000; // legacy constant; never used as run proof
const ENGINE_PENDING_TTL_MS = 2 * 60 * 1000;
const ENGINE_BATT_CHARGING_V = 13.2;    // alternator charging proves remote run with ignition OFF
const ENGINE_RUN_PROOF_MIN_GAP_MS = 3000; // 2-frame confirmation must be sustained, not one crank ramp
const ENGINE_RUN_INERTIA_MS = 20 * 1000; // owner rule: hold remote-start state/icons 20 s on link/state loss
const SIGNAL_INERTIA_MS = 20 * 1000;     // owner rule: smooth connection/signal drops for 20 s
const TRUNK_ASSERT_TTL_MS = 10 * 1000;
// Live-freshness window for the UI is 20 s (aligned with transport.STATE_STALE_MS).

const DEFAULT_SETTINGS = {
  theme: 'auto',
  vibration: true,
  autoConnect: false,
  autoWake: true,
  // 4.92: hidden developer tools (terminal) in «Настройки»; off by default.
  remoteDebug: false,
  // Automatic broker search when the link to the car is lost. On by default;
  // off keeps the manually chosen broker (no silent probe/failover cycling).
  autoBrokerSelect: true,
  engineMinutes: 10,
  autoClimate: true,
  otaUrl: '',
  camHost: '',
  camPort: 8766,
  camToken: '',
  mode: 'auto',
  features: { ...DEFAULT_FEATURES },
  mqtt: {
    url: 'wss://broker.emqx.io:8084/mqtt',
    prefix: 'changan',
    username: '',
    password: '',
  },
  // 4.91: 12 V battery display calibration. mode 'raw' shows the T-Box input
  // voltage as before; 'terminals' adds the phone-only offset (terminal value
  // entered in Settings minus the raw T-Box reading). offset null = not set.
  battery: { mode: 'raw', offset: null },
  // T-Box wake/fresh-props low-voltage threshold (owner-editable in Settings → АКБ 12 В).
  // Compared with the main-screen displayed (calibrated, tenths) voltage; below blocks.
  tboxWakeMinV: 11.9,
  // True after an owner edit until HU/backend report the applied effective threshold.
  tboxWakeMinSyncPending: false,
  // Command protection preferences (UI state, applied to the gates when present).
  // Rolling ОБЯЗАТЕЛЬНО выключен по умолчанию: включается только явным
  // тумблером пользователя (R4 P1-1).
  security: {
    rollingCodes: false,
    twoPhaseConfirm: false,
  },
};

const S = {
  screen: 'home',
  account: { name: 'Владелец', email: '' },
  car: null,
  // 5.48: all saved cars (multi-car switcher); the current one is S.car.
  cars: [],
  pinSalt: '',
  pinHash: '',
  // App-entry PIN (parental lock). Off by default; a legacy pinHash alone
  // must never lock the app — pinLockEnabled() requires all three.
  pinLock: false,
  pinAfter: null,
  locked: false,
  lockEntry: '',
  lockError: '',
  lockAttempts: 0,
  lockCooldownUntil: 0,
  lockShake: false,
  lockForgot: false,
  lockForgotError: '',
  settings: safeClone(DEFAULT_SETTINGS),
  btKey: { unlock: true, drive: false },
  schedule: { enabled: false, time: '07:30', days: [0, 1, 2, 3, 4], temp: 22 },
  messages: [],
  carState: {},
  wake: { lastWakeAt: 0, lastAwakeAt: 0, lastSleepSeenAt: 0, awake: false, pending: false, awaiting: false, lastResult: '' },
  // Foreground/user one-shot presence window: «Будим машину…» until `until`.
  presence: { at: 0, until: 0, reason: '' },
  weather: null,
  location: null,
  autoClimate: { lastTemp: null, lastAt: 0, target: null, extras: [] },
  engineRun: null,
  // Remembered remote-start press (survives restart/re-entry): {pressedAt, minutes, endsAt}.
  remoteStartMemory: null,
  trunkAsserted: null,
  bleDevices: [],
  lastUpdate: 0,
  // Timestamp of the last REAL car payload (state/status ts), not receive time.
  lastPayloadTs: 0,
  connected: false,
  vehicleStale: false,
  transportStatus: 'idle',
  transportDetail: '',
  // Runtime-only signal/connection inertia (not persisted): last good link/state timestamps.
  lastSignalAt: 0,
  lastGoodStateAt: 0,
  stateLostAt: 0,
  linkLostAt: 0,
  lastEngineRunningAt: 0,
  _signalInertiaUi: false,
  demo: false,
  demoBackup: null,
  modal: null,
  regStep: null,
  regPending: null,
  pinStage: 'set',
  pinFirst: '',
  pinEntry: '',
  pendingAction: null,
  qrResult: null,
  transfer: null,
  // Latched broker-compromise alert: not persisted, not dismissible, cleared only by BrokerManager sync.
  securityAlert: null,
  // When the user explicitly reset security: older HU state must not re-raise
  // the alert before the HU confirms the reset (not persisted on purpose).
  securityResetAt: 0,
  // Last app-level command, for a manual retry with the SAME req_id / rolling token.
  lastCommand: null,
  // Runtime-only (not persisted): confirmed manual climate/comfort result while
  // the engine is OFF, so HU/state snapshots cannot roll the UI back.
  climateManualOverlay: null,
  // BLE link state for the header indicator / command-path priority.
  bleConnected: false,
  // HU authorization verdict for the BLE link: null = unproven, true = ACK, false = rejected.
  bleAuthorized: null,
};

let manager = null;
let lastToast = { text: '', type: '', at: 0 };
/* Stable-fields engine: candidate values from consecutive fresh snapshots.
   Single glitches/missing/null packets never change the displayed state. */
let stableCand = {};
/* Single-flight control command: while a command waits for its real ACK /
   timeout, all control buttons are disabled (grey) and re-sends are blocked. */
let cmdFlight = null;
const STABLE_BOOL_KEYS = new Set([
  'engine_on', 'ignition_on', 'remote_start', 'remote_start_active',
  'engine_session_active', 'engine_stopping', 'hvac_on', 'ac_on', 'auto_on',
  'defrost_on', 'recirc_on', 'doors_locked', 'trunk_open', 'trunk_known',
  'steering_heat_on', 'lights_on', 'mirrors_folded', 'sentry_mode_active',
]);
let renderQueued = false;
let modalResolve = null;
let lockPrevFocus = null;
// Element focused before a modal opened: restored by closeModal (r10_14 F2).
let modalPrevFocus = null;
let swipeResolve = null;
let pinModalValue = '';
let pinModalCtx = null;
let pinModalAttempts = 0;
let qrStream = null;
let qrDetector = null;
let qrStop = false;
let qrBusy = 0;
// Generation token: close/reopen invalidates an in-flight getUserMedia and any
// queued qrLoop frame, so a late stream is stopped instead of leaking.
let qrGen = 0;
// Monotonic token for QR application: two quick scans interleave on awaits,
// only the latest one may provision/apply/connect.
let qrApplyGen = 0;
// Monotonic token for connectCar: a newer connect/disconnect/pairing makes an
// older connect continuation stale, so it cannot overwrite the current
// manager, status pill or toast after its awaits.
let connectGen = 0;
let qrTimer = null;
// 5.79: QR scanner quality state (video track/capabilities/torch/focus + reusable canvas).
let qrTrack = null;
let qrCaps = {};
let qrTorchOn = false;
let qrFocusTimer = null;
let qrCanvas = null;
// 5.79 red-team R1/R2: camera lifecycle (stop on background/blur, restart on return)
// and native-detector health (never run jsQR on every empty frame when BarcodeDetector works).
let qrOpen = false;
let qrResumePending = false;
let qrDetectorBroken = false;
let qrEmptyStreak = 0;
let qrTorchBusy = false;
// Camera modal controller and the last validated photo (memory only, never
// persisted). camProgressSink receives chunk progress from the transport.
let camCtl = null;
let camProgressSink = null;
let camLast = null;
// 4.89: duration picked in the quick "Двигатель" modal (default 10 min).
let engineStartPick = ENGINE_MINUTES_DEFAULT;
// 4.90: open manual accordions (by MANUAL index). Kept in state, not only in the
// DOM, so live re-renders on the manual screen no longer collapse opened items.
let manualOpen = new Set([0]);
// Geolocation modal of the CAR (never the phone): live age ticker.
let geoModalTimer = null;
/* 5.00: режим удержания ГУ (auto/always/eco). Источник истины — поля state ГУ;
   локально храним только ход команды и ошибку до следующего действия. */
let holdModePending = null;
let holdModeError = '';
let holdModeNotice = null;

/* ================= storage ================= */
/* 5.48: saved cars list (multi-car switcher). Stored separately from APP_KEY
   in localStorage `changan_cars_v1` as an array of Car objects (same shape as
   S.car); the current car is S.car. A demo car is never saved. */
function savedCarValid(c) {
  return !!(c && typeof c === 'object' && !Array.isArray(c) && !c.demo && isV4CarMeta(c));
}

/** Same saved car = same v4 cid (or same local id). VIN is only metadata. */
function sameSavedCar(a, b) {
  if (!a || !b) return false;
  const ac = String(a.cid || a.channelId || '').toLowerCase();
  const bc = String(b.cid || b.channelId || '').toLowerCase();
  if (ac && bc) return ac === bc;
  const aid = String(a.id || '').trim();
  const bid = String(b.id || '').trim();
  return !!(aid && bid && aid === bid);
}

/** Stable key for a saved car row (id, then cid, then index). */
function savedCarId(c, i) {
  return String(c?.id || c?.cid || c?.channelId || (i != null ? 'idx:' + i : ''));
}

function dedupeCarsList(list) {
  const out = [];
  for (const c of Array.isArray(list) ? list : []) {
    if (!savedCarValid(c)) continue;
    const copy = safeClone(c);
    delete copy.demo;
    const i = out.findIndex(x => sameSavedCar(x, copy));
    if (i >= 0) out[i] = copy;
    else out.push(copy);
  }
  return out;
}

/** Add or update a car in S.cars (dedup by id / VIN / host+key); returns its index. */
function upsertSavedCar(car) {
  if (!savedCarValid(car)) return -1;
  if (!Array.isArray(S.cars)) S.cars = [];
  const copy = safeClone(car);
  delete copy.demo;
  const i = S.cars.findIndex(c => sameSavedCar(c, copy));
  if (i >= 0) {
    S.cars[i] = copy;
    for (let k = S.cars.length - 1; k > i; k--) {
      if (sameSavedCar(S.cars[k], copy)) S.cars.splice(k, 1);
    }
    return i;
  }
  S.cars.push(copy);
  return S.cars.length - 1;
}

/** Persist the list with the current real car kept up to date (called by save()). */
function syncSavedCars() {
  if (!Array.isArray(S.cars)) S.cars = [];
  if (S.car && savedCarValid(S.car)) upsertSavedCar(S.car);
  persistCarsList();
  return S.cars;
}

/** Remove vault car:* records that do not belong to a v4 profile (legacy v3). */
function purgeLegacyVaultCars() {
  const v = secretVault();
  if (!v) return;
  const allowed = new Set();
  for (const c of [...(Array.isArray(S.cars) ? S.cars : []), S.car]) {
    if (c && !c.demo && isV4CarMeta(c)) { const k = carVaultKey(c); if (k) allowed.add(k); }
  }
  try {
    const stale = (v.keys() || []).filter(k => String(k).indexOf('car:') === 0 && !allowed.has(k));
    if (stale.length) vaultRemoveKeys(stale);
  } catch {}
}

/** Load the saved list. v4 only: legacy v3 profiles are rejected, not migrated. */
function loadSavedCars() {
  const rawStored = storeGet(CARS_KEY, null);
  const rawArr = Array.isArray(rawStored) ? rawStored : [];
  const hadLegacy = rawArr.some(c => c && typeof c === 'object' && !c.demo && !isV4CarMeta(c));
  if (hadLegacy) S.legacyProfileV3 = true;
  const stored = dedupeCarsList(rawArr);
  // v4: cid/epoch live in localStorage metadata, ck comes from the vault
  // (async hydration in the PWA is re-applied in applyVaultToState).
  for (const c of stored) vaultMergeCar(c);
  S.cars = stored;
  if (S.car && savedCarValid(S.car)) upsertSavedCar(S.car);
  persistCarsList();
  purgeLegacyVaultCars();
  return S.cars;
}

/** Find a saved car index by id, VIN, key/secret, 'idx:N' or numeric index. */
function findSavedCarIndex(id) {
  const s = String(id ?? '').trim();
  if (!s || !Array.isArray(S.cars)) return -1;
  if (s.startsWith('idx:')) {
    const n = Number(s.slice(4));
    return Number.isInteger(n) && n >= 0 && n < S.cars.length ? n : -1;
  }
  let i = S.cars.findIndex(c => String(c?.id || '') === s);
  if (i >= 0) return i;
  const low = s.toLowerCase();
  i = S.cars.findIndex(c => String(c?.cid || c?.channelId || '').toLowerCase() === low);
  if (i >= 0) return i;
  const up = s.toUpperCase();
  i = S.cars.findIndex(c => String(c?.vin || '').trim().toUpperCase() === up);
  if (i >= 0) return i;
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    if (n >= 0 && n < S.cars.length) return n;
  }
  return -1;
}

/** Remove the current car from the saved list (reset connection / unbind). */
function removeCurrentCarFromList() {
  if (!Array.isArray(S.cars) || !S.car) return false;
  const i = S.cars.findIndex(c => sameSavedCar(c, S.car));
  if (i < 0) return false;
  S.cars.splice(i, 1);
  persistCarsList();
  return true;
}

function clearSavedCars() {
  S.cars = [];
  try {
    const v = secretVault();
    if (v) {
      const ks = (v.keys() || []).filter(k => String(k).indexOf('car:') === 0);
      if (ks.length) vaultRemoveKeys(ks);
    }
  } catch {}
  try { storeDel(CARS_KEY); } catch {}
}

function save() {
  syncSavedCars();
  const v = secretVault();
  if (v) {
    try {
      const extra = S.demoBackup && S.demoBackup.car ? [S.demoBackup.car] : [];
      vaultSyncCars(extra);
      const pinRec = {};
      if (S.pinSalt) pinRec[VAULT_PIN_SALT] = String(S.pinSalt);
      if (S.pinHash) pinRec[VAULT_PIN_HASH] = String(S.pinHash);
      if (Object.keys(pinRec).length) vaultSetRecords(pinRec);
      const rmPin = [];
      if (!S.pinSalt) rmPin.push(VAULT_PIN_SALT);
      if (!S.pinHash) rmPin.push(VAULT_PIN_HASH);
      if (rmPin.length) vaultRemoveKeys(rmPin);
    } catch {}
  }
  storeSet(APP_KEY, {
    account: S.account,
    car: stripCarSecrets(S.car),
    ...(v ? {} : { pinSalt: S.pinSalt, pinHash: S.pinHash }),
    pinLock: S.pinLock === true,
    settings: S.settings,
    btKey: S.btKey,
    schedule: S.schedule,
    messages: S.messages.slice(0, 120),
    lastMessagesRead: S.lastMessagesRead || 0,
    carState: S.carState,
    wake: S.wake,
    weather: S.weather,
    location: S.location,
    // autoRunning is a runtime flag: never persist it (it would stick after a kill).
    autoClimate: S.autoClimate ? (() => { const a = { ...S.autoClimate }; delete a.autoRunning; return a; })() : S.autoClimate,
    engineRun: S.engineRun,
    remoteStartMemory: S.remoteStartMemory || null,
    lastUpdate: S.lastUpdate,
    lastPayloadTs: S.lastPayloadTs || 0,
    transfer: S.transfer,
    demoBackup: (v && S.demoBackup && typeof S.demoBackup === 'object')
      ? { ...S.demoBackup, car: stripCarSecrets(S.demoBackup.car) }
      : S.demoBackup,
  });
}

function load() {
  initSecretVaultSync();
  const d = storeGet(APP_KEY, null) || {};
  // First launch has no preset car/credentials: pairing (VIN + channel password
  // or QR) is required. The default broker URL is public and carries no
  // identity; DEMO stays opt-in.
  S.account = d.account || { name: 'Владелец', email: '' };
  S.legacyProfileV3 = false;
  S.car = d.car || null;
  // v4 (5.72): a legacy v3 profile (VIN+code / no cid+epoch) is NOT migrated:
  // its secrets are dropped and the user must pair again with the v4 QR/code.
  if (S.car && !S.car.demo && !isV4CarMeta(S.car)) {
    S.legacyProfileV3 = true;
    S.car = null;
  }
  if (S.car) vaultMergeCar(S.car);
  // Multi-car list: load it, or migrate the current S.car into a new list.
  loadSavedCars();
  if (S.car) { S.car.cid = String(S.car.cid || S.car.channelId || '').toLowerCase(); S.car.channelId = S.car.cid; }
  const v = secretVault();
  const legacyPinSalt = d.pinSalt || '';
  const legacyPinHash = d.pinHash || '';
  if (v) {
    S.pinSalt = v.get(VAULT_PIN_SALT) || '';
    S.pinHash = v.get(VAULT_PIN_HASH) || '';
    if ((!S.pinSalt && legacyPinSalt) || (!S.pinHash && legacyPinHash)) {
      vaultAdoptPin(S.pinSalt ? '' : legacyPinSalt, S.pinHash ? '' : legacyPinHash);
      S.pinSalt = v.get(VAULT_PIN_SALT) || legacyPinSalt;
      S.pinHash = v.get(VAULT_PIN_HASH) || legacyPinHash;
    }
  } else {
    S.pinSalt = legacyPinSalt;
    S.pinHash = legacyPinHash;
  }
  if (d.demoBackup && d.demoBackup.car) {
    if (!isV4CarMeta(d.demoBackup.car)) S.demoBackup = null;
    else vaultMergeCar(d.demoBackup.car);
  }
  // Legacy builds stored only pinHash: default false, never lock on hash alone.
  S.pinLock = d.pinLock === true;
  S.settings = { ...safeClone(DEFAULT_SETTINGS), ...(d.settings || {}) };
  S.settings.features = { ...DEFAULT_FEATURES, ...(d.settings?.features || {}) };
  S.settings.mqtt = { ...DEFAULT_SETTINGS.mqtt, ...(d.settings?.mqtt || {}) };
  S.settings.security = { ...DEFAULT_SETTINGS.security, ...(d.settings?.security || {}) };
  S.settings.battery = batteryCalNormalize(d.settings?.battery);
  S.settings.tboxWakeMinV = tboxWakeMinNormalize(d.settings?.tboxWakeMinV);
  S.settings.tboxWakeMinSyncPending = d.settings?.tboxWakeMinSyncPending === true;
  S.settings.remoteDebug = d.settings?.remoteDebug === true;
  // Only an empty URL falls back to the built-in default: a saved HiveMQ (or
  // any other user-chosen) URL must survive load() unchanged (PH5-04).
  if (!S.settings.mqtt.url) {
    S.settings.mqtt.url = DEFAULT_SETTINGS.mqtt.url;
  }
  S.btKey = { ...S.btKey, ...(d.btKey || {}) };
  S.schedule = { ...S.schedule, ...(d.schedule || {}) };
  S.messages = pruneWakeMcuMessages(Array.isArray(d.messages) ? d.messages : []);
  S.lastMessagesRead = d.lastMessagesRead || 0;
  // Restore the remembered remote-start press (backwards-compatible: old saves have none).
  S.remoteStartMemory = normalizeRemoteStartMemory(d.remoteStartMemory);
  // Restore the run before normalizing state so a remote-start session is not treated as "engine off".
  S.engineRun = d.engineRun || null;
  if (S.engineRun && !(Number(S.engineRun.endsAt) > 0)) {
    S.engineRun.endsAt = Number(S.engineRun.startedAt || Date.now())
      + Number(S.engineRun.effectiveMinutes || S.engineRun.minutes || ENGINE_MINUTES_DEFAULT) * 60000;
  }
  if (S.engineRun && Number(S.engineRun.endsAt) > 0 && Number(S.engineRun.endsAt) < Date.now() - ENGINE_FALSE_GRACE_MS) {
    S.engineRun = null; // do not auto-stop yesterday's run on the first render
  }
  // A restored run/request is not live proof after a restart: pending starts
  // are dropped, a restored run is only a hint until a fresh state confirms it.
  resetEngineRunProof();
  if (S.engineRun && S.engineRun.pending) S.engineRun = null;
  if (S.engineRun) S.engineRun.restored = true;
  S.carState = normalizeState(d.carState || {});
  // Restored carState is last-known data, never "online" until a fresh state arrives.
  S.vehicleStale = Object.keys(S.carState || {}).length > 0 || !!S.engineRun;
  S.wake = { lastWakeAt: 0, lastAwakeAt: 0, lastSleepSeenAt: 0, awake: false, pending: false, awaiting: false, lastResult: '', ...(d.wake || {}) };
  if (isWakeMcuOnlyNotice(S.wake.lastResult)) S.wake.lastResult = '';
  // pending/awaiting/awake describe a live session: after a process kill they
  // must not leave "Пробуждение…" forever nor block the next connection attempt.
  S.wake.pending = false;
  S.wake.awaiting = false;
  S.wake.awake = false;
  S.weather = d.weather || null;
  S.location = d.location || null;
  S.autoClimate = d.autoClimate || { lastTemp: null, lastAt: 0, target: null, extras: [] };
  // Runtime-only guard: an interrupted autoclimate must not block forever.
  S.autoClimate.autoRunning = false;
  if (S.car?.demo) S.autoClimate = { lastTemp: null, lastAt: 0, target: null, extras: [] };
  S.lastUpdate = d.lastUpdate || 0;
  S.lastPayloadTs = d.lastPayloadTs || 0;
  if (typeof clearSignalInertia === 'function') clearSignalInertia();
  S.transfer = d.transfer || null;
  S.demoBackup = (d.demoBackup && d.demoBackup.car && !isV4CarMeta(d.demoBackup.car)) ? null : (d.demoBackup || null);
  if (S.car?.demo) S.demoPin = '123456';
  // No local accounts/login/register: an unpaired app goes straight to pairing.
  S.screen = S.car ? 'home' : 'pair';
  // 5.71: if the legacy profile still carried plaintext secrets/PIN fields,
  // they were migrated into the vault above: rewrite APP_KEY right now so the
  // old localStorage record no longer contains them (leveldb is cleaned on the
  // very first launch after the update, not only after the first save()).
  purgeLegacyPhoneSecrets();
  const vv = secretVault();
  const hadLegacyData = !!(d && (S.legacyProfileV3 || d.pinSalt || d.pinHash
    || (d.car && LEGACY_CAR_FIELDS.some(f => d.car[f] != null))
    || (d.car && Object.keys(carVaultRecord(d.car)).length > 0)));
  if (vv && hadLegacyData) {
    try { save(); } catch {}
  }
}

/* 5.71: async PWA vault hydration (no-op in the native APK: synchronous
   Keystore bridge). Called before the first connect and re-merges secrets
   into S.car/S.cars; if the vault lost a car's secrets the car is dropped and
   the app asks to pair again instead of showing a broken "paired" profile. */
let __secretVaultReady = null;

function applyVaultToState() {
  const v = secretVault();
  if (!v) return;
  try {
    if (S.car) vaultMergeCar(S.car);
    if (Array.isArray(S.cars)) for (const c of S.cars) vaultMergeCar(c);
    if (S.demoBackup && S.demoBackup.car) vaultMergeCar(S.demoBackup.car);
    const ps = v.get(VAULT_PIN_SALT) || '';
    const ph = v.get(VAULT_PIN_HASH) || '';
    if (ps) S.pinSalt = ps;
    if (ph) S.pinHash = ph;
  } catch {}
  pruneCarsWithoutCredentials();
  try { purgeLegacyVaultCars(); } catch {}
  try { purgeLegacyPhoneSecrets(); } catch {}
}

function pruneCarsWithoutCredentials() {
  // v4: a car is usable only with cid+epoch metadata AND the vault-held ck
  // (32 random bytes, 64 hex). No VIN/code/key fallback.
  const usable = (c) => !!(c && typeof c === 'object' && !c.demo
    && isV4CarMeta(c) && isV4ChannelKey(String(c.channelKey || '').toLowerCase()));
  let dropped = false;
  if (Array.isArray(S.cars)) {
    const before = S.cars.length;
    S.cars = S.cars.filter(usable);
    if (S.cars.length !== before) dropped = true;
  }
  if (S.car && !S.car.demo && !usable(S.car)) {
    S.car = null;
    dropped = true;
    S.legacyProfileV3 = true;
    try { if (S.screen !== 'pair') navigate('pair'); } catch {}
  }
  if (dropped) {
    try { persistCarsList(); } catch {}
    try { purgeLegacyVaultCars(); } catch {}
  }
}

function ensureSecretVaultReady() {
  if (__secretVaultReady) return __secretVaultReady;
  const v = secretVault();
  if (!v || typeof v.hydrate !== 'function') {
    __secretVaultReady = Promise.resolve(true);
    return __secretVaultReady;
  }
  __secretVaultReady = Promise.resolve()
    .then(() => v.hydrate())
    .then((res) => {
      try {
        if (res && res.ok === false) __ccLogApp('vault', 'hydrate_failed', { error: String(res.error || '') });
      } catch {}
      applyVaultToState();
      return true;
    })
    .catch(() => { applyVaultToState(); return true; });
  return __secretVaultReady;
}

function applyTheme() {
  const mode = S.settings.theme || 'auto';
  const dark = mode === 'dark' || (mode === 'auto' && matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.content = dark ? '#081120' : '#eef3fb';
}

/* ================= UI helpers ================= */
/** 4.93: the HU may answer wake_hu with "MCU разбужен, но экран ГУ не подтвердил
    включение". It is not useful on the phone (state already shows the car online),
    so it is never logged, toasted or kept as a wake status. */
function isWakeMcuOnlyNotice(text) {
  const s = String(text || '').toLowerCase();
  return s.includes('mcu разбужен') && s.includes('не подтвердил включение');
}

/** 4.94: clean old persisted wake-only notices and their paired pending wake_hu rows on load. */
function pruneWakeMcuMessages(list) {
  const arr = Array.isArray(list) ? list.filter(Boolean) : [];
  const hidden = arr.filter(m => isWakeMcuOnlyNotice(m.message));
  if (!hidden.length) return arr;
  const ids = new Set(hidden.map(m => m.reqId).filter(Boolean));
  return arr.filter(m => {
    if (isWakeMcuOnlyNotice(m.message)) return false;
    if (m.action === 'wake_hu' && m.direction === 'out' && String(m.message || '') === 'Отправка…') {
      // Remove the paired outgoing entry (legacy rows without reqId are orphans too).
      return !(!m.reqId || !ids.size || ids.has(m.reqId));
    }
    return true;
  });
}

function toast(text, type = '') {
  if (isWakeMcuOnlyNotice(text)) return;
  // Reconnect/wake cycles repeat the same message; show each distinct one once per 4 s.
  const now = Date.now();
  if (text === lastToast.text && type === lastToast.type && now - lastToast.at < 4000) return;
  lastToast = { text, type, at: now };
  try { __ccLogApp('ui', 'toast', { text, type, screen: S.screen }); } catch { /* logging only */ }
  const root = $('#toast-root');
  const el = document.createElement('div');
  el.className = 'toast ' + type;
  el.textContent = text;
  root.appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transform = 'translateY(6px)'; }, 2600);
  setTimeout(() => el.remove(), 3100);
}

// Camera snapshot save. In the APK a blob <a download> is silently dropped
// (WebView has no DownloadListener), so use the native bridge when present and
// never claim success otherwise. A browser keeps the blob-anchor fallback.
function saveCameraSnapshot(dataUrl, name) {
  const fileName = name || 'changan-camera.jpg';
  const notify = (typeof window !== 'undefined') ? window.AndroidNotify : null;
  const saveImage = notify && typeof notify.saveImage === 'function' ? notify.saveImage.bind(notify) : null;
  const mimeMatch = /^data:([^;,]+)/i.exec(String(dataUrl || ''));
  const mime = mimeMatch ? mimeMatch[1].toLowerCase() : '';
  if (saveImage) {
    // The native bridge only decodes base64 JPEG/PNG (magic-checked in
    // MainActivity). A demo SVG snapshot must fail honestly instead of being
    // reported as saved.
    if (mime && mime !== 'image/jpeg' && mime !== 'image/jpg' && mime !== 'image/png') {
      toast(`Не удалось сохранить: формат ${mime} не поддерживается`, 'bad');
      return false;
    }
    // AndroidNotify.saveImage returns a JSON string:
    // {"ok":true,"uri":"content://..."} or {"ok":false,"error":"too large"}.
    // A non-empty string is NOT success (r9_03 F1 / r9_13 F1 / r9_15 F1).
    const parseResult = res => {
      if (typeof res !== 'string' || !res.trim()) return null;
      try {
        const j = JSON.parse(res);
        return j && typeof j === 'object' ? j : null;
      } catch { return null; }
    };
    const done = res => {
      const j = parseResult(res);
      if (!j) { toast('Не удалось сохранить: некорректный ответ моста', 'bad'); return false; }
      if (j.ok !== true) {
        const why = String(j.error || j.message || 'ошибка').trim() || 'ошибка';
        toast('Не удалось сохранить: ' + why, 'bad');
        return false;
      }
      const where = String(j.uri || j.path || j.file || '').trim();
      if (!where) { toast('Не удалось сохранить: мост не вернул путь', 'bad'); return false; }
      // API<29 wrapper: the file is app-private, not in the gallery. Never
      // present an unreachable path as a normal gallery save (r10_16 F1).
      if (j.private === true) toast('Сохранено в приватную папку приложения: ' + where, 'ok');
      else toast('Сохранено: ' + where, 'ok');
      return true;
    };
    const fail = () => { toast('Не удалось сохранить снимок', 'bad'); return false; };
    try {
      const res = saveImage(dataUrl, fileName);
      if (res && typeof res.then === 'function') return res.then(done, fail);
      return done(res);
    } catch { return fail(); }
  }
  if (notify) {
    // APK build without the native save bridge: the download path cannot work.
    toast('Сохранение снимка недоступно в этой версии приложения', 'warn');
    return false;
  }
  try {
    const comma = dataUrl.indexOf(',');
    const mime = dataUrl.slice(5, comma).split(';')[0] || 'image/jpeg';
    const bin = atob(dataUrl.slice(comma + 1));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
    toast('Снимок сохранён в загрузки', 'ok');
    return true;
  } catch { return false; }
}

function hapticTap() {
  if (!S.settings.vibration) return;
  if (navigator.userActivation && !navigator.userActivation.isActive) return;
  haptic(8);
}

function releaseModalState() {
  try { if (typeof stopGeoModal === 'function') stopGeoModal(); } catch {}
  // A replaced/closed modal must settle its promise: otherwise confirmDialog()
  // waiters (e.g. logout) hang forever after Escape or a direct openModal.
  if (modalResolve) {
    const resolve = modalResolve;
    modalResolve = null;
    try { resolve(false); } catch {}
  }
  // A replaced swipe modal must settle too (openModal/openQrScanner can take
  // over #modal-root without going through closeModal).
  if (swipeResolve) {
    const resolve = swipeResolve;
    swipeResolve = null;
    try { resolve(false); } catch {}
  }
  pinModalCtx = null;
  pinModalValue = '';
}

/* ---------------- modal focus / inert layer ----------------
   #modal-root is a sibling of #app. While a dialog is open the background must
   not be reachable by Tab/Enter (r10_14 F2): #app is marked inert, the first
   control inside the dialog gets focus, Tab is trapped, and closeModal
   restores the previous focus. The lock overlay owns #app's inert state
   itself, so never fight it while locked. */
function deactivateModalLayer() {
  if (typeof document !== 'undefined' && typeof document.getElementById === 'function') {
    const app = document.getElementById('app');
    if (app && !S.locked) {
      app.removeAttribute('inert');
      app.setAttribute('aria-hidden', 'false');
    }
  }
  const prev = modalPrevFocus;
  modalPrevFocus = null;
  if (prev && prev.isConnected !== false && typeof prev.focus === 'function') {
    try { prev.focus(); } catch { /* ignore */ }
  }
}

function trapModalTab(e) {
  const root = typeof document !== 'undefined' ? $('#modal-root') : null;
  if (!root) { if (e && e.preventDefault) e.preventDefault(); return; }
  const items = Array.from(root.querySelectorAll('button, input, select, textarea, a[href], [tabindex]:not([tabindex="-1"])'))
    .filter(el => !el.disabled
      && el.getAttribute('aria-hidden') !== 'true'
      && el.hidden !== true
      && !(typeof el.closest === 'function' && el.closest('[hidden], [aria-hidden="true"]'))
      && el.offsetParent !== null);
  if (!items.length) { e.preventDefault(); return; }
  const first = items[0];
  const last = items[items.length - 1];
  const active = document.activeElement;
  const inside = root.contains(active);
  if (e.shiftKey && (!inside || active === first)) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && (!inside || active === last)) { e.preventDefault(); first.focus(); }
}

function openModal(html, wide = false) {
  releaseModalState();
  // A new modal replaces the old context: settle any stacked command confirm.
  try { closeCommandConfirmOverlay(); } catch { /* ignore */ }
  // A QR scanner writes into #modal-root directly; replacing it with any
  // other modal must stop its camera stream and 300 ms qrLoop (r9_13 residual).
  // closeQrScanner never calls openModal, so this cannot recurse.
  try { if (typeof closeQrScanner === 'function') closeQrScanner(); } catch {}
  // Only a PREVIOUS modal is settled above. Callers install their resolver
  // after this call (confirmDialog/openPinModal), so the incoming modal's
  // promise can never be released by its own open.
  const root = $('#modal-root');
  root.innerHTML = `<div class="modal-back" data-action="modal:back"><div class="modal ${wide ? 'wide' : ''}" role="dialog" aria-modal="true">${html}</div></div>`;
  // Focus/inert for real DOMs. Guarded so unit harnesses that evaluate a
  // single function without a document keep working.
  if (typeof document !== 'undefined' && typeof document.getElementById === 'function') {
    const app = document.getElementById('app');
    if (app && !S.locked) {
      app.setAttribute('inert', '');
      app.setAttribute('aria-hidden', 'true');
    }
    const active = document.activeElement;
    if (active && active !== document.body && !root.contains(active)) modalPrevFocus = active;
    const target = root.querySelector('input:not([disabled]):not([hidden]), button:not([disabled]):not([hidden]), [tabindex="0"]:not([hidden])');
    if (target && typeof target.focus === 'function') {
      try { target.focus(); } catch { /* ignore */ }
    } else {
      const dialog = root.querySelector('.modal');
      if (dialog) {
        dialog.setAttribute('tabindex', '-1');
        try { dialog.focus(); } catch { /* ignore */ }
      }
    }
  }
}

function closeModal() {
  try { closeCommandConfirmOverlay(); } catch { /* ignore */ }
  if (swipeResolve) {
    const r = swipeResolve;
    swipeResolve = null;
    r(false);
  }
  releaseModalState();
  // The QR scanner writes straight into #modal-root (it is not in S.modal):
  // closing by Escape/backdrop must also stop the camera stream and qrLoop.
  try { closeQrScanner(); } catch {}
  // Camera: stop watchdog/stage timers, drop the progress sink and the image
  // source; a late ACK is ignored by the controller generation token.
  try { camCtl?.close(); } catch {}
  camCtl = null;
  camProgressSink = null;
  $('#modal-root').innerHTML = '';
  S.modal = null;
  deactivateModalLayer();
}

function confirmDialog(title, text, okLabel = 'Подтвердить', danger = false) {
  return new Promise(resolve => {
    openModal(`
      <h3>${esc(title)}</h3>
      <p>${esc(text)}</p>
      <div class="modal-actions">
        <button class="btn ghost" data-action="modal:cancel">Отмена</button>
        <button class="btn ${danger ? 'danger' : 'primary'}" data-action="modal:confirm">${esc(okLabel)}</button>
      </div>`);
    // Install the resolver only after openModal settled the previous modal:
    // openModal's release must never cancel the dialog it just opened.
    modalResolve = resolve;
  });
}

function swipeConfirm(title, text) {
  return new Promise(resolve => {
    openModal(`
      <h3>${esc(title)}</h3>
      <p>${esc(text || 'Подтвердите действие.')}</p>
      <div class="swipe-track" id="swipe-track">
        <div class="swipe-fill" id="swipe-fill"></div>
        <span class="swipe-hint">Сдвиньте вправо</span>
        <div class="swipe-thumb" id="swipe-thumb">→</div>
      </div>
      <div class="modal-actions"><button class="btn ghost" data-action="modal:cancel">Отмена</button></div>
    `);
    // Install only after openModal settled any PREVIOUS swipe modal, so the
    // incoming confirmation can never resolve itself.
    swipeResolve = resolve;
    const track = $('#swipe-track');
    const thumb = $('#swipe-thumb');
    const fill = $('#swipe-fill');
    if (!track || !thumb || !fill) { resolve(false); return; }
    track.addEventListener('click', e => e.stopPropagation());
    let active = false, startX = 0, max = 0, progress = 0, finished = false;

    const finish = ok => {
      if (finished) return;
      finished = true;
      if (ok) suppressQuickClicksUntil = Date.now() + 650;
      const r = swipeResolve;
      swipeResolve = null;
      if (r) r(!! ok);
      closeModal();
    };
    const reset = () => {
      progress = 0;
      thumb.style.transition = 'transform .2s ease';
      fill.style.transition = 'width .2s ease';
      thumb.style.transform = 'translateX(0)';
      fill.style.width = '0';
    };
    const move = clientX => {
      if (!active) return;
      const dx = Math.max(0, Math.min(max, clientX - startX));
      progress = max > 0 ? dx / max : 0;
      thumb.style.transform = `translateX(${dx}px)`;
      fill.style.width = `${Math.round(progress * 100)}%`;
    };

    thumb.addEventListener('pointerdown', e => {
      if (finished) return;
      active = true;
      startX = e.clientX;
      max = Math.max(60, track.clientWidth - thumb.offsetWidth - 8);
      thumb.style.transition = 'none';
      fill.style.transition = 'none';
      try { thumb.setPointerCapture(e.pointerId); } catch {}
      e.preventDefault();
    });
    thumb.addEventListener('pointermove', e => { if (active) move(e.clientX); });
    thumb.addEventListener('pointerup', e => {
      if (!active) return;
      active = false;
      e.preventDefault();
      e.stopPropagation();
      if (progress >= 0.82) finish(true);
      else reset();
    });
    thumb.addEventListener('pointercancel', () => { active = false; reset(); });
    track.addEventListener('pointerdown', e => {
      if (e.target === track && !finished) {
        active = true;
        startX = e.clientX;
        max = Math.max(60, track.clientWidth - thumb.offsetWidth - 8);
        try { thumb.setPointerCapture(e.pointerId); } catch {}
        e.preventDefault();
      }
    });
  });
}

function pinDotsInner(value) {
  const n = String(value || '').length;
  return Array.from({ length: 6 }).map((_, i) => `<div class="pin-dot ${i < n ? 'filled' : ''}">${i < n ? '•' : ''}</div>`).join('');
}

function pinDots(value) {
  const n = String(value || '').length;
  return `<div class="pin-display" role="status" aria-live="polite" aria-label="Введено ${Math.min(6, n)} из 6">${pinDotsInner(value)}</div>`;
}

function pinKeypad(prefix) {
  return `<div class="keypad">
    ${[1, 2, 3, 4, 5, 6, 7, 8, 9].map(n => `<button data-action="${prefix}:key" data-key="${n}">${n}</button>`).join('')}
    <button data-action="${prefix}:clear" class="ghost">C</button>
    <button data-action="${prefix}:key" data-key="0">0</button>
    <button data-action="${prefix}:back" class="ghost">⌫</button>
  </div>`;
}

const PRESENCE_WAKE_WINDOW_MS = 35 * 1000;
let presenceRenderTimer = null;

/** True while a foreground/user presence get_state is waiting for HU check-in. */
function presenceWaking() {
  return Number(S.presence?.until) > Date.now();
}

function _clearPresenceRenderTimer() {
  try {
    if (typeof presenceRenderTimer !== 'undefined' && presenceRenderTimer && typeof clearTimeout === 'function') {
      clearTimeout(presenceRenderTimer);
      presenceRenderTimer = null;
    }
  } catch {}
}

function _schedulePresenceRender(until) {
  _clearPresenceRenderTimer();
  if (typeof setTimeout !== 'function') return;
  const wait = Math.max(0, Number(until) - Date.now()) + 50;
  try {
    const timer = setTimeout(() => {
      try { if (typeof presenceRenderTimer !== 'undefined') presenceRenderTimer = null; } catch {}
      if (typeof scheduleRender === 'function') scheduleRender();
    }, wait);
    try { if (typeof presenceRenderTimer !== 'undefined') presenceRenderTimer = timer; } catch {}
  } catch {}
}

function markPresenceWindow(reason = 'presence') {
  const now = Date.now();
  const until = now + PRESENCE_WAKE_WINDOW_MS;
  S.presence = { at: now, until, reason: String(reason || '') };
  // Redraw when the window expires even if no new transport event arrives.
  if (typeof _schedulePresenceRender === 'function') _schedulePresenceRender(until);
  try { __ccLogApp('presence', 'window_open', { reason: S.presence.reason, until, ttl_ms: PRESENCE_WAKE_WINDOW_MS }); } catch { /* logging only */ }
  return true;
}

/** Live HU evidence (a fresh state or an ACK) ends «Будим машину…» early. */
function clearPresenceWindow(reason = '') {
  if (typeof _clearPresenceRenderTimer === 'function') _clearPresenceRenderTimer();
  const p = S.presence;
  if (!p || !(Number(p.until) > 0)) return false;
  S.presence = { at: Number(p.at) || 0, until: 0, reason: reason ? String(reason) : String(p.reason || '') };
  try { __ccLogApp('presence', 'window_close', { reason: reason || '', prev_reason: p.reason || '', age_ms: Math.max(0, Date.now() - (Number(p.at) || 0)) }); } catch { /* logging only */ }
  return true;
}

/** True only when the page/WebView is visible: hidden starts send no wake/presence. */
function appVisibleNow() {
  return typeof document === 'undefined'
    || (document.hidden !== true && document.visibilityState !== 'hidden');
}

/** One foreground/user presence get_state while the HU sleeps/silent (never in background). */
function sendPresence(reason = 'foreground') {
  if (!appVisibleNow()) {
    try { __ccLogApp('presence', 'send_skipped', { reason, why: 'hidden' }); } catch { /* logging only */ }
    return false;
  }
  if (!manager || !S.car || isDemoMode()) {
    try { __ccLogApp('presence', 'send_skipped', { reason, why: !manager ? 'no_manager' : !S.car ? 'no_car' : 'demo' }); } catch { /* logging only */ }
    return false;
  }
  let sent = false;
  try { sent = !!(manager.presencePing && manager.presencePing(reason)); } catch { sent = false; }
  try { __ccLogApp('presence', 'send', { reason, sent, screen: S.screen, status: S.transportStatus, connected: S.connected }); } catch { /* logging only */ }
  if (sent) {
    markPresenceWindow(reason);
    updateStatusPill();
    scheduleRender();
  }
  return sent;
}

/* Anchor the exact moment signal/state was lost. 20 s inertia counts from
   this loss trigger (not from the last good sample): abrupt disconnect/lost at
   T anchors at T; regular transport stale after 20 s silence anchors at the
   stale event / freshness expiry, so UI holds a full extra 20 s. */
function ensureSignalLossAnchors(now = Date.now()) {
  const live = typeof liveOnline === 'function' && liveOnline(S.carState);
  if (live) return;
  const status = String(S.transportStatus || '');
  const explicitLoss = S.connected === false || S.vehicleStale === true
    || ['asleep', 'offline', 'stale', 'lost', 'closed', 'scanning', 'connecting', 'unauthorized', 'idle'].includes(status);
  const goodStateAt = Number(S.lastGoodStateAt || 0);
  const goodLinkAt = Number(S.lastSignalAt || 0);
  if (explicitLoss) {
    // Cap late observations (frozen WebView timers/background wake) by the
    // freshness expiry so old data cannot gain a fresh 20 s hold after wake.
    const stateCap = goodStateAt > 0 ? goodStateAt + SIGNAL_INERTIA_MS : now;
    const linkCap = goodLinkAt > 0 ? goodLinkAt + SIGNAL_INERTIA_MS : now;
    if (goodStateAt > 0 && !(Number(S.stateLostAt || 0) > 0)) S.stateLostAt = Math.min(now, stateCap);
    if (goodLinkAt > 0 && !(Number(S.linkLostAt || 0) > 0)) S.linkLostAt = Math.min(now, linkCap);
  } else {
    // Socket still labelled connected, but payload freshness expired: loss began at the 20 s threshold.
    const stateAuto = goodStateAt > 0 ? goodStateAt + SIGNAL_INERTIA_MS : 0;
    const linkAuto = goodLinkAt > 0 ? goodLinkAt + SIGNAL_INERTIA_MS : 0;
    if (!(Number(S.stateLostAt || 0) > 0) && stateAuto > 0 && now >= stateAuto) S.stateLostAt = stateAuto;
    if (!(Number(S.linkLostAt || 0) > 0) && linkAuto > 0 && now >= linkAuto) S.linkLostAt = linkAuto;
  }
}

function signalLinkInertiaHeld() {
  if (S && S.connected === true && S.transportStatus === 'connected') return false;
  ensureSignalLossAnchors();
  const lostAt = Number(S && S.linkLostAt || 0);
  return lostAt > 0 && Date.now() - lostAt < SIGNAL_INERTIA_MS;
}

function signalStateInertiaHeld() {
  if (typeof liveOnline === 'function' && liveOnline(S.carState)) return false;
  ensureSignalLossAnchors();
  const lostAt = Number(S && S.stateLostAt || 0);
  return lostAt > 0 && Date.now() - lostAt < SIGNAL_INERTIA_MS;
}

function signalInertiaHeld() {
  return signalStateInertiaHeld() || signalLinkInertiaHeld();
}

function noteSignalGood(kind = 'link') {
  const now = Date.now();
  S.lastSignalAt = now;
  S.linkLostAt = 0;
  if (kind === 'state') {
    S.lastGoodStateAt = now;
    S.stateLostAt = 0;
  }
}

function clearSignalInertia() {
  S.lastSignalAt = 0;
  S.lastGoodStateAt = 0;
  S.stateLostAt = 0;
  S.linkLostAt = 0;
  S.lastEngineRunningAt = 0;
  S._signalInertiaUi = false;
}

/** UI last-known link: real live state or 20 s signal inertia after a good signal. */
function uiLinkLive(st = S.carState) {
  if (typeof liveOnline === 'function' && liveOnline(st)) return true;
  return signalStateInertiaHeld() && Object.keys(st || {}).length > 0;
}

/** UI freshness for indicators: real fresh state or 20 s signal inertia. */
function uiStateFresh(st = S.carState) {
  if (typeof engineStateFresh === 'function' && engineStateFresh(st)) return true;
  return signalStateInertiaHeld() && Object.keys(st || {}).length > 0;
}

function recordEngineSignalState(st = S.carState) {
  const x = st || {};
  if (typeof engineRunConfirmed === 'function' && engineRunConfirmed(x)) {
    S.lastEngineRunningAt = Date.now();
    return;
  }
  if (typeof engineGenuineStopped === 'function' && engineGenuineStopped(x)) {
    S.lastEngineRunningAt = 0;
  }
}

/** 1 s tick: when 20 s inertia ends without signal, repaint real offline/reconnecting UI. */
function signalInertiaTick() {
  const held = signalInertiaHeld();
  if (S._signalInertiaUi && !held) {
    S._signalInertiaUi = false;
    try { if (typeof updateStatusPill === 'function') updateStatusPill(); } catch { /* ignore */ }
    try { if (typeof applyLiveControlUi === 'function') applyLiveControlUi(); } catch { /* ignore */ }
    try { if (typeof scheduleRender === 'function') scheduleRender(); } catch { /* ignore */ }
  } else if (held) {
    S._signalInertiaUi = true;
  }
}

function statusInfo() {
  if (S.car?.demo || S.demo) return { label: 'Демо', cls: 'warn' };
  const live = typeof uiLinkLive === 'function'
    ? uiLinkLive(S.carState)
    : (typeof liveOnline === 'function'
      ? liveOnline(S.carState)
      : !!(S.connected && !S.vehicleStale && typeof snapshotFresh === 'function' && snapshotFresh(S.carState)));
  if (live) return { label: 'Подключено', cls: 'on' };
  // Without a recent good signal: real sleeping/offline/stale states.
  if (S.transportStatus === 'asleep') return { label: 'Машина спит', cls: 'off' };
  if (S.transportStatus === 'offline' || S.transportStatus === 'stale') return { label: 'Не в сети', cls: 'off' };
  if (presenceWaking()) return { label: 'Будим машину…', cls: 'warn' };
  if (S.transportStatus === 'scanning') {
    // Calm neutral hint while the parallel listener pool searches for the HU.
    return { label: 'слушаю', cls: '' };
  }
  if (S.wake?.pending) return { label: 'Пробуждение…', cls: 'warn' };
  if (S.transportStatus === 'connecting') return { label: 'Соединение', cls: 'warn' };
  if (S.wake?.awaiting) return { label: 'Соединение', cls: 'warn' };
  if (S.transportStatus === 'unauthorized') return { label: 'Bluetooth: нет доступа', cls: 'warn' };
  if (S.transportStatus === 'lost' || S.transportStatus === 'closed') return { label: 'Не подключено', cls: 'off' };
  if (S.connected) return { label: 'Не в сети', cls: 'off' };
  return { label: 'Не подключено', cls: 'off' };
}

function navScreens() { return ['home', 'climate', 'state', 'more']; }

// Root screens of the bottom navigation. Everything else is a subscreen that
// hardware Back should return from before the app may exit.
const TAB_SCREENS = new Set(['home', 'climate', 'state', 'more']); // keep in sync with navScreens()/renderBottomNav()
const BACK_EXIT_WINDOW_MS = 2000;
const NAV_STACK_MAX = 50;
let navStack = [];
let lastExitBackAt = 0;

function isAuthScreen() {
  return false;
}

function guard() {
  if (!S.account) S.account = { name: 'Владелец', email: '' };
  const allowed = ['home', 'climate', 'state', 'more', 'appsettings', 'settings', 'profile', 'transfer', 'messages', 'manual', 'schedule', 'about', 'features', 'welcome', 'login', 'register', 'pair', 'blekey', 'pin'];
  if (!allowed.includes(S.screen)) S.screen = 'home';
}

function scheduleRender() {
  if (renderQueued) return;
  renderQueued = true;
  requestAnimationFrame(() => { renderQueued = false; render(); });
}

/* ================= manager ================= */
function isDemoMode() {
  return !!(S.car?.demo || S.demo || manager?.activeMode === 'demo');
}

function clampEngineMinutes(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return ENGINE_MINUTES_DEFAULT;
  return Math.max(1, Math.min(ENGINE_MINUTES_MAX, Math.round(n)));
}

function engineMinutesSetting() {
  const n = Number(S.settings?.engineMinutes);
  return Number.isFinite(n) ? clampEngineMinutes(n) : ENGINE_MINUTES_DEFAULT;
}

function ignitionActiveFlag(st) {
  if (st?.ignition_on === true) return true;
  const ign = Number(st?.engine?.ignition);
  return ign === 3 || ign === 4 || ign === 5;
}

function ignitionLabel(st) {
  const n = Number(st?.engine?.ignition);
  if (n === 1) return 'LOCK';
  if (n === 2) return 'OFF';
  if (n === 3) return 'ACC';
  if (n === 4) return 'ON';
  if (n === 5) return 'START';
  return st?.ignition_on === true ? 'Включено' : '—';
}

/** Raw T-Box/phone battery voltage (V) from a state snapshot; NaN when unknown. */
function engineBatteryVolts(st) {
  if (!st || typeof st !== 'object') return NaN;
  const vals = [st.battery_12v_raw];
  if (st.energy && typeof st.energy === 'object') {
    vals.push(st.energy.battery_tbox_raw, st.energy.battery_raw, st.energy.battery_v);
  }
  vals.push(st.battery_v);
  for (const raw of vals) {
    if (raw == null || raw === '') continue;
    const n = Number(raw);
    if (!Number.isFinite(n) || n <= 0) continue;
    return n > 100 ? n / 1000 : n;
  }
  return NaN;
}

function engineBatteryCharging(st) {
  const v = engineBatteryVolts(st);
  return Number.isFinite(v) && v >= ENGINE_BATT_CHARGING_V;
}

/** Hard OFF evidence from the engine_on/state/RPM fields alone. */
function engineHardStopped(st) {
  if (!st || typeof st !== 'object') return false;
  const e = st.engine && typeof st.engine === 'object' ? st.engine : {};
  const tbox = st.tbox && typeof st.tbox === 'object' ? st.tbox : {};
  const es = String(st.engine_state || e.state || '').toLowerCase();
  if (st.engine_on === false || Number(st.engine_on) === 0) return true;
  if (st.engine_on == null && Number(e.running) === 0) return true;
  if (es === 'stopped' || es === 'off') return true;
  // T-Box EMS engineStatus=0 is explicit "engine not running" evidence.
  for (const raw of [st.engine_status, st.engineStatus, e.engine_status, e.engineStatus,
    tbox.engine_status, tbox.engineStatus]) {
    if (raw == null || raw === '') continue;
    const n = Number(raw);
    if (Number.isFinite(n) && n === 0) return true;
    const sv = String(raw).toLowerCase();
    if (sv === 'off' || sv === 'stopped' || sv === 'stop') return true;
  }
  const rpmRaw = e.rpm;
  const rpm = Number(rpmRaw);
  const rpmAge = Number(e.rpm_age_ms);
  const rpmFresh = e.rpm_fresh !== false && (!Number.isFinite(rpmAge) || rpmAge <= 15000);
  // 1.71/owner rule: the engine runs only strictly above 550 rpm. A stale RPM
  // value (rpm_fresh=false/old) is not fresh stop evidence by itself.
  if (rpmRaw != null && rpmRaw !== '' && Number.isFinite(rpm) && rpm <= 550 && rpmFresh) return true;
  return false;
}

/** Strong fresh stop evidence (hard OFF + stop_failed/stopping/session stop flags). */
function engineExplicitStopped(st) {
  if (!st || typeof st !== 'object') return false;
  if (engineHardStopped(st)) return true;
  const e = st.engine && typeof st.engine === 'object' ? st.engine : {};
  const es = String(st.engine_state || e.state || '').toLowerCase();
  if (es === 'stop_failed' || es === 'stopping') return true;
  if (st.engine_stopping === true || st.engine_session_stopping === true || st.engine_stop_failed === true) return true;
  return false;
}

/** Confirmed genuine stop from a fresh snapshot (only this may clear a run early). */
function engineGenuineStopped(st) {
  const x = st || {};
  if (!engineStateFresh(x)) return false;
  const e = x.engine && typeof x.engine === 'object' ? x.engine : {};
  const es = String(x.engine_state || e.state || '').toLowerCase();
  // stopping/stop_failed are not a confirmed stop yet.
  if (x.engine_stopping === true || x.engine_session_stopping === true || x.engine_stop_failed === true) return false;
  if (es === 'stopping' || es === 'stop_failed') return false;
  if (x.engine_on === false) return true;
  if (es === 'stopped' || es === 'off') return true;
  return engineHardStopped(x);
}

/** One plausible fresh RPM/running frame. Rejects stale RPM and crank spikes
    (>1300 rpm with ignition OFF and no charging voltage). */
function rpmRunEvidence(st) {
  if (!st || typeof st !== 'object') return false;
  if (st.engine_on === false || Number(st.engine_on) === 0) return false;
  const e = st.engine && typeof st.engine === 'object' ? st.engine : {};
  const es = String(st.engine_state || e.state || '').toLowerCase();
  if (es === 'stopping' || es === 'stop_failed' || es === 'stopped' || es === 'off') return false;
  if (st.engine_stopping === true || st.engine_session_stopping === true || st.engine_stop_failed === true) return false;
  const rpmRaw = e.rpm;
  const rpm = Number(rpmRaw);
  if (rpmRaw == null || rpmRaw === '' || !Number.isFinite(rpm) || rpm <= 550) return false;
  if (e.rpm_fresh === false) return false;
  const age = Number(e.rpm_age_ms);
  if (Number.isFinite(age) && age > 15000) return false;
  const charging = engineBatteryCharging(st);
  // A high RPM spike with ignition OFF and no charging is a short starter
  // crank (field false values 1353 / 1359.75 / 1370.25), not a running engine.
  if (!ignitionActiveFlag(st) && !charging && rpm > 1300) return false;
  return true;
}

/** Raw running frame from an explicit engine_on:true snapshot (no latch yet). */
function engineRawRunEvidence(st) {
  if (!st || typeof st !== 'object') return false;
  if (st.engine_on !== true) return false;
  if (engineExplicitStopped(st)) return false;
  return rpmRunEvidence(st);
}

function engineFreshRpmFrame(st) {
  return engineRawRunEvidence(st);
}

let engineRunProof = { key: '', hits: 0, lastTs: 0, lastSnapshotTs: 0 };
function resetEngineRunProof() {
  engineRunProof = { key: '', hits: 0, lastTs: 0, lastSnapshotTs: 0 };
}

function engineRunProofKey(st = S.carState) {
  const x = st || {};
  return String(x.engine_stop_at || x.remote_start_started_at || S.engineRun?.startedAt || '');
}

/** Latch sustained fresh frames: a single false running snapshot never proves a run. */
function noteEngineRunProof(st = S.carState) {
  const x = st || {};
  if (!engineStateFresh(x)) {
    if (engineExplicitStopped(x)) resetEngineRunProof();
    return engineRunProof.hits;
  }
  if (!engineFreshRpmFrame(x)) {
    resetEngineRunProof();
    return 0;
  }
  const key = engineRunProofKey(x);
  if (engineRunProof.key !== key) engineRunProof = { key, hits: 0, lastTs: 0, lastSnapshotTs: 0 };
  const snapTs = Number(payloadTsOf(x)) || Number(snapshotTsOf(x)) || 0;
  const now = Date.now();
  const distinct = !(snapTs > 0) || snapTs !== engineRunProof.lastSnapshotTs;
  const sustained = engineRunProof.hits === 0 || (now - engineRunProof.lastTs) >= ENGINE_RUN_PROOF_MIN_GAP_MS;
  if (distinct && sustained) {
    engineRunProof.hits += 1;
    engineRunProof.lastSnapshotTs = snapTs;
    engineRunProof.lastTs = now;
  }
  return engineRunProof.hits;
}

/** Single confirmed-running predicate: fresh snapshot + plausible frames
    (charging >=13.2 V, ignition-active genuine run, or 2 sustained frames).
    Owner/HU rule: state engine_on=true/running with stale RPM (rpm_fresh=false
    / age>15 s) still keeps a confirmed remote run while charging, remote-start
    session is active, or ignition is active; fresh RPM <=550 is a genuine stop. */
function engineRunConfirmed(st = S.carState) {
  const x = st || {};
  if (!engineStateFresh(x)) return false;
  if (engineHardStopped(x)) return false;
  if (x.engine_on !== true) return false;
  const e = x.engine && typeof x.engine === 'object' ? x.engine : {};
  const es = String(x.engine_state || e.state || '').toLowerCase();
  const runState = es === 'running' || es === 'running_held' || es === '';
  const rpmRaw = e.rpm;
  const rpm = Number(rpmRaw);
  const rpmAge = Number(e.rpm_age_ms);
  const rpmFresh = e.rpm_fresh !== false && (!Number.isFinite(rpmAge) || rpmAge <= 15000);
  const rpmFreshPlausible = rpmRaw != null && rpmRaw !== '' && Number.isFinite(rpm) && rpm > 550 && rpmFresh;
  const charging = engineBatteryCharging(x);
  const on = v => v === true || Number(v) === 1;
  const remoteRun = on(x.remote_start_active) || on(x.remote_start) || x.engine_session_active === true
    || Number(x.engine_run_minutes) > 0;
  if (ignitionActiveFlag(x)) {
    // Driver takeover / ignition-active genuine run: charging or fresh RPM,
    // even if the HU payload still carries legacy remote stop_failed flags.
    if (charging) return true;
    if (rpmFreshPlausible) return true;
    return runState && !rpmFresh && (remoteRun || x.engine_session_active === true);
  }
  if (x.engine_stopping === true || x.engine_session_stopping === true || x.engine_stop_failed === true) return false;
  if (es === 'stopping' || es === 'stop_failed' || es === 'stopped' || es === 'off') return false;
  if (engineExplicitStopped(x)) return false;
  // 14V alternator charging + HU explicit running is confirmed even when RPM telemetry is stale.
  if (charging) return true;
  if (rpmFreshPlausible) {
    if (!engineFreshRpmFrame(x)) return false;
    const p = engineRunProof;
    return p.hits >= 2 && (Date.now() - p.lastTs) <= 30000
      && p.key === engineRunProofKey(x);
  }
  // Stale/missing RPM: do not drop a fresh remote-start running state.
  return runState && (remoteRun || ignitionActiveFlag(x));
}

function engineRunSnapshotNewer(st, run) {
  if (!st || !run || !engineStateFresh(st)) return false;
  const ts = Number(payloadTsOf(st)) || Number(snapshotTsOf(st)) || 0;
  return ts > 0 && ts >= Number(run.startedAt || 0) - 2000;
}

/** Payload timestamp (ms) inside a HU state/status object; 0 when absent or
    implausibly far in the future (HU clock ahead must not stay "fresh" forever). */
function payloadTsOf(st) {
  if (!st || typeof st !== 'object') return 0;
  const now = Date.now();
  for (const k of ['ts', 'timestamp', 'time', 'updated_at']) {
    const n = Number(st[k]);
    if (Number.isFinite(n) && n > 0) {
      const ms = n < 1e12 ? n * 1000 : n;
      if (ms > now + 60 * 1000) return 0;
      return ms;
    }
  }
  return 0;
}

/** Record the real payload ts of a state (falls back to the transport's own). */
function notePayloadTs(st) {
  let ts = 0;
  try { ts = Number(manager?.current?.lastVehicleTs) || 0; } catch {}
  if (!(ts > 0)) ts = payloadTsOf(st);
  if (ts > Date.now() + 60 * 1000) ts = 0;
  if (ts > 0) S.lastPayloadTs = ts;
  return ts;
}

/** Timestamp of the last REAL car payload, never the receive time.
    Same definition as snapshotTsOf(S.carState) so every label on a screen
    («Данные на …» and the fuel age) shows ONE time. */
function lastDataTs() {
  return snapshotTsOf(S.carState);
}

/** Payload ts of the exact snapshot `st` (own ts → transport → lastPayloadTs). */
function snapshotTsOf(st) {
  const now = Date.now();
  const okTs = v => {
    const n = Number(v) || 0;
    return n > 0 && n <= now + 60 * 1000 ? n : 0;
  };
  const own = payloadTsOf(st);
  if (own > 0) return own;
  try { const t = okTs(manager?.current?.lastVehicleTs); if (t > 0) return t; } catch {}
  const last = okTs(S.lastPayloadTs);
  return last > 0 ? last : 0;
}

/** True only for a genuinely live snapshot: not stale/asleep, payload ts fresh.
    A short transport reconnect (S.connected=false) does not invalidate a
    snapshot whose own payload ts is still fresh (PH1-6). */
function snapshotFresh(st = S.carState, maxAgeMs = 20 * 1000) {
  const s = st || {};
  if (S.connected === false) return false;
  if (S.vehicleStale || s.online === false) return false;
  if (S.transportStatus === 'asleep' || S.transportStatus === 'stale' || S.transportStatus === 'offline') return false;
  try { if (manager?.current?.carAsleep === true) return false; } catch {}
  const ts = snapshotTsOf(s);
  if (!(ts > 0)) return false;
  const now = Date.now();
  if (ts > now + 60 * 1000) return false;
  return now - ts <= maxAgeMs;
}

/** True only for a genuinely live car link: connected broker/transport AND a
    fresh, non-sleeping snapshot. A broker socket alone is never "online". */
function liveOnline(st = S.carState) {
  if (S.car?.demo || S.demo) return true;
  if (!S.connected) return false;
  if (typeof snapshotFresh === 'function') return snapshotFresh(st);
  const s = st || {};
  if (S.vehicleStale || s.online === false) return false;
  if (['asleep', 'stale', 'offline'].includes(String(S.transportStatus || ''))) return false;
  const ts = typeof snapshotTsOf === 'function' ? snapshotTsOf(s) : Number(s.ts) || 0;
  return ts > 0 && Date.now() - ts <= 20 * 1000;
}

/** One snapshot label for the whole home/state screen: «Данные на 14:23 · 39 мин назад». */
function snapshotLabel(ts) {
  const t = Number(ts != null ? ts : lastDataTs()) || 0;
  if (!(t > 0)) return 'Нет данных о состоянии';
  return 'Данные на ' + fmtTime(t) + ' · ' + relTime(t);
}

function dataAgeMs() {
  const ts = lastDataTs();
  return ts > 0 ? Math.max(0, Date.now() - ts) : null;
}

/** Compact age: «35 с», «4 мин», «2 ч». */
function ageShortText(ms) {
  const n = Number(ms);
  if (!Number.isFinite(n) || n < 0) return '';
  const s = Math.round(n / 1000);
  if (s < 60) return s + ' с';
  const m = Math.round(s / 60);
  if (m < 60) return m + ' мин';
  return Math.round(m / 60) + ' ч';
}

/** «Нет данных (устарело 4 мин)» for values without a fresh confirmation. */
function noFreshDataText(maxAgeMs = 20 * 1000) {
  const age = dataAgeMs();
  if (age == null) return 'Нет данных';
  return age > maxAgeMs ? 'Нет данных (устарело ' + ageShortText(age) + ')' : 'Нет данных';
}

/**
 * Fresh vehicle snapshot for engine indications: live link, not stale,
 * HU state not marked offline, and the PAYLOAD ts no older than the stale
 * window (120 s). Receive time is not proof: the HU may republish an old
 * snapshot.
 */
function engineStateFresh(st = S.carState, maxAgeMs = 20 * 1000) {
  const s = st || S.carState || {};
  if (S.connected === false) return false;
  if (S.vehicleStale || s.online === false) return false;
  if (['asleep', 'stale', 'offline'].includes(String(S.transportStatus || ''))) return false;
  try { if (manager?.current?.carAsleep === true) return false; } catch {}
  const ts = snapshotTsOf(s);
  if (!(ts > 0)) return false;
  const now = Date.now();
  if (ts > now + 60 * 1000) return false;
  return now - ts <= maxAgeMs;
}

/**
 * Confirmed running evidence only: fresh snapshot with plausible RPM/charging
 * (or ignition-active genuine run / 2 sustained fresh frames). A single false
 * running frame, ACK, session or restored local timer is never proof.
 */
function engineRunEvidence(st) {
  return engineRunConfirmed(st);
}

/** T-Box/PEPS request echoes. A request is NOT a running engine. */
function remoteStartRequested(st) {
  if (!st || typeof st !== 'object') return false;
  const t = st.tbox && typeof st.tbox === 'object' ? st.tbox : {};
  return Number(t.engine_req) > 0 || Number(t.peps_req) > 0
    || Number(st.engine_req) > 0 || Number(st.peps_req) > 0;
}

/** HU-reported remote-start session tied to confirmed running; session alone is not proof. */
function remoteStartActive(st) {
  if (!st || typeof st !== 'object') return false;
  const on = v => v === true || Number(v) === 1;
  return (on(st.remote_start_active) || on(st.remote_start)) && engineRunConfirmed(st);
}

function remoteClimateRequested(st) {
  if (!st || typeof st !== 'object') return false;
  const t = st.tbox && typeof st.tbox === 'object' ? st.tbox : {};
  return Number(t.ac_req) === 1 || Number(st.ac_req) === 1 || st.climate_requested === true;
}

function enginePowerActive(st) {
  // Shared confirmed truth; ignition is electrical power only, and a remote
  // session/request without confirmed running no longer keeps climate powered.
  if (engineRunEvidence(st)) return true;
  if (st?.ignition_on === true || ignitionActiveFlag(st)) return true;
  return false;
}

/** What the "engine" label/button should say: actual run evidence, not ACC or request echoes.
    During disconnect/reconnect/stale state a confirmed remote run keeps its
    last known indicator for 20 s (owner inertia rule). */
function engineRunningIndication(st) {
  const x = st || S.carState || {};
  if (engineRunConfirmed(x)) return true;
  if (typeof engineGenuineStopped === 'function' && engineGenuineStopped(x)) return false;
  // Pending start is shown as «ожидание», never as running/«Стоп».
  if (S.engineRun && S.engineRun.pending) return false;
  if (typeof engineRunInertiaHeld === 'function' && engineRunInertiaHeld(x)) return true;
  // General 20 s signal inertia for a last-known running engine (not remote timer).
  if (typeof signalStateInertiaHeld === 'function' && signalStateInertiaHeld()
      && !engineStateFresh(x)
      && Number(S.lastEngineRunningAt || 0) > 0
      && Date.now() - Number(S.lastEngineRunningAt) < SIGNAL_INERTIA_MS
      && !(typeof engineGenuineStopped === 'function' && engineGenuineStopped(x))) return true;
  return false;
}

/** Last-known running state for UI tiles (door-button pattern): raw last
    state stays displayed even after 20 s signal inertia/offline; only link/
    disabled styling changes. */
function engineLastKnownRunning(st = S.carState) {
  const x = st || {};
  if (engineRunningIndication(x)) return true;
  const es = String(x.engine_state || x.engine?.state || '').toLowerCase();
  return !engineStateFresh(x) && x.engine_on === true && (es === 'running' || es === 'running_held' || es === '');
}

/** An unconfirmed engine.start is shown separately ("ожидание"), never as ON. */
function engineStartPending(st) {
  const run = S.engineRun;
  if (!run || !run.pending || run.stopping) return false;
  if (Date.now() - (run.startedAt || 0) > ENGINE_PENDING_TTL_MS) return false;
  return !engineRunningIndication(st);
}

function remoteEngineSessionActive() {
  const run = S.engineRun;
  if (!run || run.stopping || Number(run.endsAt) <= Date.now()) return false;
  // Pending is not a session: climate must not become controllable from an
  // unconfirmed start request.
  if (run.pending) return false;
  return true;
}

/** Climate may be controlled while the engine runs, during a remote start, or with ignition on (ACC/ON). */
function climatePowerActive(st) {
  if (isDemoMode()) return true; // demo has no powered HVAC head unit to gate on
  // Same freshness window as the engine indication: an old/asleep/offline
  // snapshot (or a restored local session) must not keep climate unlocked.
  let fresh = true;
  if (typeof engineStateFresh === 'function') fresh = engineStateFresh(st);
  else {
    try {
      const s = st || S.carState || {};
      const ts = typeof snapshotTsOf === 'function' ? snapshotTsOf(s) : 0;
      const now = Date.now();
      fresh = S.connected !== false && ts > 0 && ts <= now + 60000 && now - ts <= 20 * 1000
        && !S.vehicleStale && s.online !== false
        && !['asleep', 'stale', 'offline'].includes(String(S.transportStatus || ''));
    } catch { fresh = false; }
  }
  if (!fresh) return false;
  return enginePowerActive(st) || remoteClimateRequested(st);
}

/** 4.99: during autostart/remote start the climate sets temperature itself;
    manual temperature change must not be sent (only temp controls are locked). */
function autostartClimateActive(st = S.carState) {
  const x = st && typeof st === 'object' ? st : {};
  if (ignitionActiveFlag(x)) return false; // driver in the car: manual climate
  if (remoteEngineSessionActive()) return true; // local autostart session
  if (remoteStartActive(x)) return true; // HU session + confirmed running
  if (engineStartSessionActivity(x)) return true; // session/request/run_minutes
  return climatePowerActive(x) && x.hvac_on === true; // remote climate without ignition
}

function climateManualPowerActive(st) {
  const x = st || {};
  if (x.engine_on === true || x.ignition_on === true) return true;
  const ign = Number(x.engine && x.engine.ignition);
  return ign === 3 || ign === 4 || ign === 5;
}

/** Phone-side UI patch for a confirmed manual climate/comfort command (engine OFF). */
function climateManualCommandPatch(action, params, st) {
  const p = params && typeof params === 'object' ? params : {};
  const x = st && typeof st === 'object' ? st : {};
  const patch = {};
  const lvl = v => Math.max(0, Math.min(3, Math.round(Number(v) || 0)));
  const isOn = (v, cur) => v != null ? !!v : !cur;
  if (action === 'seat_heat_fl' || action === 'seat_heat_fr' || action === 'seat_vent_fl' || action === 'seat_vent_fr') {
    patch[action] = lvl(p.level);
  } else if (action === 'steering_heat') {
    patch.steering_heat_on = isOn(p.on, x.steering_heat_on);
  } else if (action === 'climate_ac') {
    const on = isOn(p.on, x.ac_on);
    patch.ac_on = on;
    if (on) patch.hvac_on = true;
  } else if (action === 'climate_fan') {
    const n = Number(p.fan ?? p.level ?? p.speed ?? p.value);
    if (Number.isFinite(n)) {
      patch.hvac_fan = Math.max(1, Math.min(8, Math.round(n)));
      patch.hvac_on = true;
    }
  } else if (action === 'climate_set_temp') {
    const t = Number(p.temp ?? p.value);
    if (Number.isFinite(t)) {
      patch.hvac_temp = Math.max(17.5, Math.min(32.5, t));
      patch.hvac_on = true;
    }
  } else if (action === 'climate_defrost') {
    const on = isOn(p.defrost != null ? p.defrost : p.on, x.defrost_on);
    patch.defrost_on = on;
    if (on) patch.hvac_on = true;
  } else if (action === 'climate_recirc') {
    const on = isOn(p.recirc != null ? p.recirc : p.on, x.recirc_on);
    patch.recirc_on = on;
    if (on) patch.hvac_on = true;
  } else if (action === 'climate_preset') {
    // HU quick(): summer/cool -> temp 22, fan 4, driver vent 3;
    // otherwise winter/warm -> temp 26, fan 2, defrost ON, driver heat 2.
    const cool = String(p.mode || '').toLowerCase() === 'cool';
    patch.hvac_on = true;
    patch.hvac_temp = cool ? 22 : 26;
    patch.hvac_fan = cool ? 4 : 2;
    if (cool) {
      patch.seat_vent_fl = 3;
    } else {
      patch.defrost_on = true;
      patch.seat_heat_fl = 2;
    }
  } else if (action === 'climate_power') {
    const on = p.power != null ? p.power !== false : p.on !== false;
    if (!on) {
      patch.hvac_on = false; patch.ac_on = false; patch.auto_on = false;
      patch.defrost_on = false; patch.recirc_on = false; patch.hvac_fan = 0;
    }
  }
  return patch;
}

function applyClimateManualOverlay(st) {
  const x = st && typeof st === 'object' ? st : null;
  if (!x) return x;
  const overlay = S && S.climateManualOverlay;
  if (!overlay || typeof overlay !== 'object') return x;
  if (climateManualPowerActive(x)) { S.climateManualOverlay = null; return x; }
  for (const k of Object.keys(overlay)) x[k] = overlay[k];
  return x;
}

/** Keep confirmed engine-OFF manual climate/comfort result in S.carState/UI. */
function noteClimateManualResult(action, params) {
  const base = S.carState || {};
  if (climateManualPowerActive(base)) return false;
  const patch = climateManualCommandPatch(action, params, base);
  const keys = Object.keys(patch);
  if (!keys.length) return false;
  const prev = S.climateManualOverlay && typeof S.climateManualOverlay === 'object' ? S.climateManualOverlay : {};
  S.climateManualOverlay = { ...prev, ...patch };
  S.carState = { ...base, ...patch };
  return true;
}

/** 1 = open, 0 = closed, undefined = vendor code/unknown (101, 2, -1 ...). */
function normalizedDoor(raw) {
  const n = Number(raw);
  if (n === 1) return true;
  if (n === 0) return false;
  return undefined;
}

function deriveOpenDoors(st) {
  const src = st?.open_doors && typeof st.open_doors === 'object' ? st.open_doors : {};
  const d = st?.doors && typeof st.doors === 'object' ? st.doors : {};
  const pick = (k, ...doorKeys) => {
    if (typeof src[k] === 'boolean') return src[k];
    for (const dk of doorKeys) {
      const v = normalizedDoor(d[dk]);
      if (v !== undefined) return v;
    }
    return undefined;
  };
  let trunk;
  if (typeof src.trunk === 'boolean') trunk = src.trunk;
  else if (st?.trunk_known !== false && typeof st?.trunk_open === 'boolean') trunk = st.trunk_open;
  else {
    const d = Number(st?.doors?.trunk);
    if (d === 0 || d === 1) trunk = d === 1;
  }
  return {
    fl: pick('fl', 'driver'),
    fr: pick('fr', 'passenger'),
    rl: pick('rl', 'rear_left', 'rear'),
    rr: pick('rr', 'rear_right', 'rear'),
    trunk,
    hood: pick('hood', 'hood'),
  };
}

/**
 * Tri-state trunk: true/false only from a known source, undefined = unknown.
 * A recent successful command's intent wins over stale feedback for a short time.
 */
function trunkIsOpen(st = S.carState) {
  const now = Date.now();
  const a = S.trunkAsserted;
  const alive = !!(a && now - (Number(a.at) || 0) < TRUNK_ASSERT_TTL_MS);
  let real;
  if (st && typeof st === 'object') {
    const od = st.open_doors && typeof st.open_doors === 'object' ? st.open_doors : null;
    if (st.trunk_known !== false) {
      if (typeof st.trunk_open === 'boolean') real = st.trunk_open;
      else if (od && typeof od.trunk === 'boolean') real = od.trunk;
    }
  }
  if (real !== undefined) {
    // A snapshot published after the command intent wins immediately; an older
    // one is only overridden for the short TTL (10 s), never for minutes.
    const stateTs = Number(st?.ts) || 0;
    const staleState = (Number(st?.ts) || 0) > 0 && now - stateTs > 20 * 1000;
    if (alive && !staleState && (!(Number(a.ts) > 0) || stateTs <= Number(a.ts))) return a.open;
    if (alive) { try { S.trunkAsserted = null; } catch {} }
    return real;
  }
  if (alive) return a.open;
  return undefined;
}

function setTrunkAsserted(open) {
  S.trunkAsserted = { open: !!open, at: Date.now(), ts: (() => { try { return snapshotTsOf(S.carState) || 0; } catch { return 0; } })() };
}

function lightsInfo(st = S.carState) {
  const l = st?.lights && typeof st.lights === 'object' ? st.lights : null;
  const flat = st?.lights_on;
  const flatBool = flat == null ? undefined
    : typeof flat === 'boolean' ? flat
      : Number(flat) === 1 ? true : Number(flat) === 0 ? false : undefined;
  const hasLamp = !!(l && ['low_beam', 'high_beam', 'position', 'drl', 'fog'].some(k => l[k] != null));
  return {
    lowBeam: l && l.low_beam != null ? !!l.low_beam : flatBool === true,
    highBeam: !!l?.high_beam,
    fog: !!l?.fog,
    position: !!l?.position,
    drl: !!l?.drl,
    known: hasLamp || flatBool !== undefined,
  };
}

function lightsStatusText(st) {
  const l = lightsInfo(st);
  if (!l.known) return '—';
  const on = [];
  if (l.lowBeam) on.push('ближний');
  if (l.highBeam) on.push('дальний');
  if (l.fog) on.push('противотуманки');
  if (l.position) on.push('габариты');
  if (l.drl) on.push('ДХО');
  return on.length ? on.join(' + ') : 'Выключено';
}

function lightsStatusClass(st) {
  const l = lightsInfo(st);
  if (!l.known) return '';
  if (l.lowBeam) return 'warn';
  return (l.position || l.drl || l.fog || l.highBeam) ? '' : 'ok';
}

/** Companion отдаёт вложенное состояние; приводим его к плоской модели панели. */
function normalizeState(st) {
  if (!st || typeof st !== 'object') return {};
  const o = { ...st };
  if (st.doors && typeof st.doors === 'object') {
    if (o.doors_locked == null && st.doors.locked != null) o.doors_locked = !!st.doors.locked;
  }
  {
    const existingOd = o.open_doors && typeof o.open_doors === 'object' ? o.open_doors : {};
    const derived = deriveOpenDoors(o);
    const merged = {};
    for (const k of ['fl', 'fr', 'rl', 'rr', 'trunk', 'hood']) {
      if (typeof existingOd[k] === 'boolean') merged[k] = existingOd[k];
      else if (typeof derived[k] === 'boolean') merged[k] = derived[k];
    }
    if (Object.keys(merged).length) o.open_doors = { ...existingOd, ...merged };
  }
  if (o.trunk_open == null && st.trunk_known !== false) {
    const od = o.open_doors && typeof o.open_doors === 'object' ? o.open_doors : {};
    if (typeof od.trunk === 'boolean') o.trunk_open = od.trunk;
    else {
      const d = Number(st.doors?.trunk);
      // Only a normalized 1/0 is trusted; -1 and vendor codes stay unknown.
      if (d === 0 || d === 1) o.trunk_open = d === 1;
    }
  }
  if (o.trunk_known == null) {
    o.trunk_known = typeof o.trunk_open === 'boolean'
      || (o.open_doors && typeof o.open_doors.trunk === 'boolean') || false;
  }
  if (st.windows && typeof st.windows === 'object') {
    const w = {};
    for (const k of ['fl', 'fr', 'rl', 'rr']) {
      const n = Number(st.windows[k]);
      // -1 = «неизвестно»: не выдаём это за закрытое окно (0%).
      w[k] = Number.isFinite(n) && n < 0 ? -1 : Math.max(0, Math.min(100, n || 0));
    }
    o.windows = w;
  }
  if (st.climate && typeof st.climate === 'object') {
    const c = st.climate;
    if (o.hvac_on == null && Number(c.power) > 0) o.hvac_on = true;
    if (o.ac_on == null && c.ac != null && o.hvac_on !== false) {
      // Main HU/demo encoding: 2 = ON, 1 = OFF (0 = legacy OFF); unknown -1 stays null.
      const ac = Number(c.ac);
      if (ac === 2) o.ac_on = true;
      else if (ac === 1 || ac === 0) o.ac_on = false;
    }
    if (o.hvac_temp == null) { const t = Number(c.temp); if (t >= 10 && t <= 40) o.hvac_temp = t; }
    if (o.hvac_fan == null) { const f = Number(c.fan); if (f >= 1 && f <= 8) o.hvac_fan = f; }
    if (o.seat_heat_fl == null) o.seat_heat_fl = Math.max(0, Number(c.seat_heat_driver) || 0);
    if (o.seat_vent_fl == null) o.seat_vent_fl = Math.max(0, Number(c.seat_vent_driver) || 0);
    if (o.steering_heat_on == null) o.steering_heat_on = Number(c.steering_heat) > 0;
    if (o.auto_on == null && c.auto != null) o.auto_on = Number(c.auto) === 2;
    // Рециркуляция: raw 0 = ON, 1 = OFF (do not use > 0 here).
    if (o.recirc_on == null && c.recirc != null) o.recirc_on = Number(c.recirc) === 0;
  }
  // Demo used short capability names; app.js checks the per-seat ones.
  if (o.has_seat_heat_fl == null && st.has_seat_heat != null) o.has_seat_heat_fl = !!st.has_seat_heat;
  if (o.has_seat_heat_fr == null && st.has_seat_heat != null) o.has_seat_heat_fr = !!st.has_seat_heat;
  if (o.has_seat_vent_fl == null && st.has_seat_vent != null) o.has_seat_vent_fl = !!st.has_seat_vent;
  if (o.has_seat_vent_fr == null && st.has_seat_vent != null) o.has_seat_vent_fr = !!st.has_seat_vent;
  if (o.has_steering_heat == null && st.has_steering_heat != null) o.has_steering_heat = !!st.has_steering_heat;
  if (st.engine && typeof st.engine === 'object') {
    const e = st.engine;
    const running = Number(e.running);
    const rpm = Number(e.rpm);
    const ign = Number(e.ignition);
    const rpmKnown = Number.isFinite(rpm);
    const rpmAge = Number(e.rpm_age_ms);
    const rpmFreshFlag = e.rpm_fresh !== false && (!Number.isFinite(rpmAge) || rpmAge <= 15000);
    const rpmRunning = rpmRunEvidence(o);
    const rpmPositive = rpmKnown && rpm > 550;
    const esRaw = String(st.engine_state || e.state || '').toLowerCase();
    const ignKnown = Number.isFinite(ign) && ign >= 1 && ign <= 5;
    const ignOff = ign === 1 || ign === 2;
    if (o.engine_on == null) {
      if (rpmRunning) o.engine_on = true;
      else if (running === 0 || (rpmKnown && rpm <= 550 && rpmFreshFlag) || (ignKnown && ignOff)) o.engine_on = false;
    }
    // Request echoes (ENGINE_START_ON, engine_req/peps_req) are not run
    // evidence: with ignition OFF and no fresh RPM the engine is OFF.
    // Keep an explicit raw engine_on:true + running + rpm>550 as-is even when
    // the frame is implausible: confirmation/latch rejects it later without
    // turning a false running frame into fake "stopped" evidence.
    const stOn = v => v === true || Number(v) === 1;
    const staleRunKeep = o.engine_on === true && !rpmFreshFlag && (esRaw === 'running' || esRaw === 'running_held')
      && (engineBatteryCharging(o) || stOn(st.remote_start_active) || stOn(st.remote_start)
        || stOn(st.engine_session_active) || remoteStartRequested(st) || Number(st.engine_run_minutes) > 0);
    const rawRunCandidate = o.engine_on === true
      && ((rpmPositive && (esRaw === 'running' || esRaw === 'running_held')) || staleRunKeep);
    if (ignKnown && ignOff && !rpmRunning && !rawRunCandidate) o.engine_on = false;
    // Fresh low RPM (<=550, owner rule) means the engine is NOT running even
    // with ignition ON/ACC; stale RPM is not a stop by itself.
    if (rpmKnown && rpm <= 550 && rpmFreshFlag) o.engine_on = false;
    if (o.ignition_on == null && ignKnown) o.ignition_on = ign === 3 || ign === 4 || ign === 5;
    // remote_start comes only from the HU's session/run fields: engine_on alone
    // (e.g. ignition ON) must never fabricate an autostart.
    const onFlag = v => v === true || Number(v) === 1;
    o.remote_start = onFlag(st.remote_start_active) || onFlag(st.engine_session_active) || onFlag(st.remote_start);
    o.remote_start_requested = remoteStartRequested(st);
    if (o.climate_requested == null) o.climate_requested = remoteClimateRequested(st);
    if (o.odometer_km == null && Number(e.odometer) >= 0) o.odometer_km = Math.round(Number(e.odometer));
  }
  if (st.energy && typeof st.energy === 'object') {
    // Reject impossible fuel ratios (CAN garbage 15000, negatives) at the
    // source: a poisoned state must not overwrite the last valid value.
    // null/''/missing must not become 0 %.
    const rawFuel = st.energy.fuel;
    const ef = rawFuel == null || rawFuel === '' ? NaN : Number(rawFuel);
    if (o.fuel_level == null && Number.isFinite(ef) && ef >= 0 && ef <= 100) o.fuel_level = ef;
    if (o.battery_12v_raw == null && Number(st.energy.battery_v) > 0) o.battery_12v_raw = Number(st.energy.battery_v);
  }
  // GPS of the CAR (HU-supplied). Validated numbers only; last known
  // coordinates are kept - freshness is described by gps_valid/gps_status.
  {
    const num = v => { const n = Number(v); return Number.isFinite(n) ? n : null; };
    const lat = num(o.gps_lat);
    const lng = num(o.gps_lng);
    if (lat == null || lat < -90 || lat > 90) delete o.gps_lat; else o.gps_lat = lat;
    if (lng == null || lng < -180 || lng > 180) delete o.gps_lng; else o.gps_lng = lng;
    for (const k of ['gps_acc_m', 'gps_acc', 'gps_alt_m', 'gps_speed_kmh', 'gps_bearing', 'gps_updated_ms', 'gps_fix_age_ms']) {
      if (o[k] == null || o[k] === '') { delete o[k]; continue; }
      const n = num(o[k]);
      if (n == null || n < 0) delete o[k]; else o[k] = n;
    }
    if (o.gps_valid != null) o.gps_valid = o.gps_valid === true || Number(o.gps_valid) === 1;
    else if (o.gps_lat != null && o.gps_lng != null) o.gps_valid = true;
    if (o.gps_status == null && o.gps_lat != null) o.gps_status = 'fix';
  }
  // Connectivity is owned by the status/LWT path. An explicit payload flag is honoured,
  // but a partial state must not silently revive a stale connection.
  if (o.online == null && st.vehicle_available != null) o.online = !!st.vehicle_available;
  if (o.ok === false) o.online = false;
  // 4.96: do not zero climate/comfort fields when the engine is OFF: manual
  // commands work engine OFF too and HU state/ACK must not roll the UI back.
  try { if (typeof CCLog !== 'undefined' && CCLog && typeof CCLog.logNormalize === 'function') CCLog.logNormalize(st, o); } catch { /* logging only */ }
  return o;
}

/**
 * Merge one state payload into S.carState. `online` is stripped because it belongs
 * to the status/LWT path; an explicit false is still honoured immediately.
 */
function mergeCarState(payload, opts = {}) {
  const fast = !!(opts && opts.fast === true);
  const inc = normalizeState(payload);
  const explicitOnline = inc.online;
  delete inc.online;
  const prev = S.carState || {};
  const prevTs = Number(prev.ts) || 0;
  const incTs = Number(inc.ts) || 0;
  // Ignore an older snapshot than the one already displayed (never jump back),
  // including a pending/old ACK snapshot on the fast path.
  if (incTs > 0 && prevTs > 0 && incTs + 1000 < prevTs) return S.carState;
  let signalGoodNow = false;
  try {
    const rawSigTs = (typeof payloadTsOf === 'function' ? payloadTsOf(payload) : 0) || incTs || 0;
    const sigTs = rawSigTs > 0 ? (rawSigTs < 1e12 ? rawSigTs * 1000 : rawSigTs) : Date.now();
    const ageSig = Date.now() - sigTs;
    signalGoodNow = explicitOnline !== false && sigTs <= Date.now() + 60000 && ageSig >= -5000 && ageSig <= SIGNAL_INERTIA_MS;
  } catch { signalGoodNow = false; }
  const isObj = v => !!v && typeof v === 'object' && !Array.isArray(v);
  const mergeNested = (p, n) => {
    const out = isObj(p) ? { ...p } : {};
    if (!isObj(n)) return out;
    for (const k of Object.keys(n)) {
      const nv = n[k];
      if (nv === undefined || nv === null) continue;
      if (typeof nv === 'string' && nv === '' && out[k] != null && out[k] !== '') continue;
      if (isObj(nv)) out[k] = mergeNested(out[k], nv);
      else if (Array.isArray(nv)) out[k] = nv.slice();
      else out[k] = nv;
    }
    return out;
  };
  const next = { ...prev };
  // A clearly newer snapshot (or the first one) is trusted at once; short
  // sub-5 s debounce stays for flicker only, so a real engine/climate OFF is
  // not delayed for 2-3 rare check-in packets.
  const trustBools = fast || !(prevTs > 0) || (incTs > 0 && incTs - prevTs > 5000);
  const cand = trustBools ? {} : (stableCand || {});
  for (const k of Object.keys(inc)) {
    if (k === 'online') continue;
    const nv = inc[k];
    if (['ts', 'state_ts', 'state_seq', 'state_built_at', 'seq', 'boot_id', 'state_boot'].includes(k)) {
      next[k] = nv;
      continue;
    }
    if (isObj(nv)) { next[k] = mergeNested(prev[k], nv); continue; }
    if (Array.isArray(nv)) { next[k] = nv.slice(); continue; }
    if (nv === undefined || nv === null) continue;
    if (typeof nv === 'string' && nv === '' && prev[k] != null && prev[k] !== '') continue;
    if (typeof nv === 'number' && !Number.isFinite(nv)) continue;
    // Never let sentinel/unknown numbers erase a valid displayed reading.
    if (k === 'fuel_level' && !(nv >= 0 && nv <= 100)) continue;
    if (k === 'battery_12v_raw' && !(nv > 0)) continue;
    if (k === 'hvac_fan' && !(nv >= 0 && nv <= 8) && prev[k] != null) continue;
    // EF3/EF4: an explicit engine_on:false (fresh stopped snapshot) must clear
    // the running UI and countdown immediately — never debounce it.
    if (k === 'engine_on' && nv === false) {
      next[k] = false;
      delete cand['b:' + k];
      continue;
    }
    if (STABLE_BOOL_KEYS.has(k) && !trustBools && prev[k] !== undefined && nv !== prev[k]) {
      const ck = 'b:' + k;
      const c = cand[ck] || { v: nv, n: 0 };
      if (c.v === nv) c.n += 1; else { c.v = nv; c.n = 1; }
      cand[ck] = c;
      // Turning OFF needs one more fresh packet than turning ON (anti-flicker,
      // especially engine/climate); ACK fast-path is immediate.
      const need = (k === 'engine_on' && nv === false) ? 3 : 2;
      if (c.n >= need) { next[k] = nv; delete cand[ck]; }
      else next[k] = prev[k];
      continue;
    }
    if (STABLE_BOOL_KEYS.has(k) && !trustBools) delete cand['b:' + k];
    next[k] = nv;
  }
  stableCand = trustBools ? {} : cand;
  // Keep the nested engine block consistent with the confirmed engine_on:
  // one stale/zero/unknown packet must not replace a held running state with 0.
  if (isObj(next.engine)) {
    const eng = { ...next.engine };
    const es = String(eng.state || '').toLowerCase();
    if (next.engine_on === true) {
      eng.running = 1;
      if (!(es === 'running' || es === 'running_held')) {
        eng.state = (es === 'stopped' || es === 'unknown' || !es)
          ? (prev.engine?.state === 'running_held' ? 'running_held' : 'running') : es;
      }
      const nr = Number(eng.rpm);
      const pr = Number(prev.engine?.rpm);
      if (!trustBools && Number.isFinite(pr) && pr > 550 && (!Number.isFinite(nr) || nr <= 550)) eng.rpm = pr;
    } else if (next.engine_on === false) {
      eng.running = 0;
      if (!trustBools && (es === 'running' || es === 'running_held' || es === '')) eng.state = 'stopped';
    }
    next.engine = eng;
    if (next.engine_on === true) {
      const cur = String(next.engine_state || '').toLowerCase();
      if (!cur || cur === 'stopped' || cur === 'unknown') next.engine_state = eng.state || 'running';
      next.engine_state = next.engine_state === 'running_held' ? 'running_held' : 'running';
    } else if (next.engine_on === false) {
      if (!next.engine_state || next.engine_state === 'running' || next.engine_state === 'running_held') {
        next.engine_state = 'stopped';
      }
    }
  }
  // 4.96: keep confirmed engine-OFF manual climate/comfort result over HU snapshots.
  if (typeof applyClimateManualOverlay === 'function') {
    try { applyClimateManualOverlay(next); } catch { /* ignore */ }
  }
  const __prevState = prev;
  S.carState = next;
  // 5.00: свежий state ГУ с полями режима снимает устаревшую ошибку команды
  // (но не во время ожидания текущей команды и не при старом state без полей).
  try { if (typeof noteHoldModeStateUpdate === 'function') noteHoldModeStateUpdate(next); } catch { /* ignore */ }
  if (explicitOnline === false) S.carState.online = false;
  // A transport status alone is not proof of a fresh car state (BLE can mask a
  // stale MQTT leg): never revive online while the UI is stale/asleep/offline.
  else S.carState.online = isDemoMode() || (S.transportStatus === 'connected' && !S.vehicleStale);
  if (signalGoodNow && typeof noteSignalGood === 'function') noteSignalGood('state');
  // Owner rule: remember remote-start press/duration across restart/re-entry;
  // when a fresh HU state shows the remote-start flag, restore the timer row.
  if (typeof syncRemoteStartMemory === 'function') {
    try { syncRemoteStartMemory(S.carState); } catch { /* ignore */ }
  }
  // A genuinely live HU snapshot ends the presence wait at once. A retained or
  // sleeping check-in state does not: snapshotFresh() requires a fresh ts and a
  // non-sleeping link.
  if (presenceWaking() && snapshotFresh(S.carState)) {
    clearPresenceWindow('state');
  }
  const __engineBefore = __prevState && __prevState.engine_on;
  noteEngineRunProof(S.carState);
  updateEngineRunFromState(S.carState);
  try {
    if (typeof CCLog !== 'undefined' && CCLog && typeof CCLog.logStateMerge === 'function') CCLog.logStateMerge(__prevState, S.carState, payload);
    if (__engineBefore !== S.carState.engine_on) {
      __ccLogApp('state', 'engine_indication', { old: __engineBefore, new: S.carState.engine_on, reason: 'merge_state', ignition_on: S.carState.ignition_on, remote_start: S.carState.remote_start });
    }
  } catch { /* logging only */ }
  // Driver takeover: active ignition means manual driving; drop any remote-start
  // countdown/stopping state at once (also cleans auto-climate timer).
  if (S.engineRun && ignitionActiveFlag(S.carState)) {
    const cancelled = cancelRemoteRunOnTakeover(S.carState);
    if (cancelled) try { save(); } catch { /* ignore */ }
  } else if (S.engineRun && reconcileEngineRun(S.carState)) {
    // Fresh stopped/unconfirmed snapshot: drop the run/timer immediately.
    try { save(); } catch { /* ignore */ }
  }
  if (typeof recordEngineSignalState === 'function') recordEngineSignalState(S.carState);
  return S.carState;
}

/* ================= SIM-номер ГУ ================= */
function simNumberValue() {
  const st = S.carState || {};
  return String(st.sim_number || st.tbox?.sim_number || S.car?.simNumber || '').trim();
}

/** Single place for app-driven transport status changes: keeps the transport's
    dedup key in sync so a later identical/opposite emit is never swallowed. */
function setTransportStatus(status, detail) {
  const s = String(status || 'idle');
  const d = detail == null ? '' : String(detail);
  const __prev = { status: S.transportStatus, detail: S.transportDetail };
  S.transportStatus = s;
  if (detail !== undefined) S.transportDetail = d;
  try {
    if (__prev.status !== S.transportStatus || __prev.detail !== S.transportDetail) {
      __ccLogApp('transport', 'status', { old: __prev, new: { status: S.transportStatus, detail: S.transportDetail }, source: 'app' });
    }
  } catch { /* logging only */ }
  try {
    const seen = new Set();
    for (const t of [manager?.current, manager?.net, manager?.netAlt]) {
      if (!t || typeof t !== 'object' || seen.has(t)) continue;
      seen.add(t);
      if ('_lastStatusKey' in t) t._lastStatusKey = s + '|' + d;
    }
  } catch {}
  return s;
}

function makeManager(mode) {
  const cfg = {
    car: S.car,
    demo: !!S.car?.demo,
    mode: mode || S.car?.transport || S.settings.mode || 'auto',
    mqtt: { ...S.settings.mqtt },
    autoBrokerSelect: autoBrokerSelectEnabled(),
    // Device identity signed into the BLE envelope (did/dn): the HU trust store
    // then recognizes this phone instead of treating every reconnect as new.
    deviceDid: rollingDeviceId(),
    deviceName: 'CHANGAN CONNECT',
  };
  const __mgr = new TransportManager(cfg, {
    onState: (st, meta) => {
      const secondary = !!(meta && meta.secondary === true);
      const wasEngine = enginePowerActive(S.carState);
      mergeCarState(st);
      try { syncTboxWakeMinFromState(S.carState); } catch {}
      // Freshness for the UI comes from the payload ts, never from arrival.
      notePayloadTs(st);
      // 5.75: the car was seen on ANY broker (secondary listener state is a
      // read-only merge, but the UI must honestly show online/connected now).
      if (secondary && S.car && !S.car.demo) {
        try {
          const tsNow = typeof lastDataTs === 'function' ? lastDataTs() : 0;
          if (tsNow > 0 && Date.now() - tsNow <= 20 * 1000 && st && st.online !== false) {
            S.connected = true;
            S.vehicleStale = false;
            if (['stale', 'offline', 'scanning', 'connecting', 'idle', 'lost', 'closed'].includes(String(S.transportStatus || ''))) {
              setTransportStatus('connected', 'mqtt');
            }
            if (typeof noteSignalGood === 'function') noteSignalGood('link');
          }
        } catch { /* ignore */ }
      }
      // Cache the last valid fuel with the payload ts of THIS snapshot (render never writes).
      try { syncFuelCache(st); } catch {}
      // Keep an open geolocation modal live without re-rendering the app.
      try { updateGeoModal(); } catch {}
      // 5.01 audit: state from a secondary listener is read-only merge/UI.
      // It must never trigger rolling/security hooks or command automation
      // (auto-climate / climate-off-after-engine) that publish on main.
      if (!secondary) {
        // Adopt the HU's mode revision so a local data reset cannot leave the
        // rolling gate on a stale revision (HU would answer stale_mode_rev).
        try {
          const gate = rollingGate();
          const rev = st?.cmd_guard?.mode_rev ?? st?.mode_rev;
          if (gate && typeof gate.noteHuModeRev === 'function' && rev != null) gate.noteHuModeRev(rev);
        } catch { /* ignore */ }
      }
      S.lastUpdate = Date.now();
      // mergeCarState already noted the proof; re-check once the payload ts is known.
      noteEngineRunProof(S.carState);
      updateEngineRunFromState(S.carState);
      if ((engineRunConfirmed(S.carState) && !S.engineRun?.stopping)
          || (typeof engineGenuineStopped === 'function' && engineGenuineStopped(S.carState))) engineStopRequested = false;
      // Confirmed running engine closes a pending engine.start retry card.
      if (S.lastCommand && S.lastCommand.action === 'engine.start' && engineRunConfirmed(S.carState)) {
        S.lastCommand = null;
      }
      // Climate state is changed only by a confirmed climate ACK or fresh HU
      // state, never optimistically. A fresh stopped/unconfirmed snapshot drops
      // the countdown at once; never keep it alive by a 60 s grace period.
      if (S.engineRun && reconcileEngineRun(S.carState)) {
        try { save(); } catch { /* ignore */ }
      }
      if (!secondary) {
        if (wasEngine && !enginePowerActive(S.carState)) turnOffClimateAfterEngine();
      }
      syncEngineNotification();
      noteWakeState(S.carState);
      if (!secondary) {
        try { autoClimateTrackAndSchedule(); } catch { /* ignore */ }
      }
      save();
      const active = document.activeElement;
      const typing = active && ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName);
      const securityChanged = evaluateSecurityAlert();
      if (!typing || securityChanged) scheduleRender();
      else updateLiveHints();
    },
    onStatus: (status, detail) => {
      const __prev = { status: S.transportStatus, detail: S.transportDetail, connected: S.connected, ble: S.bleConnected };
      // Keep the BLE indicator in sync with the live link, not with the mode the
      // manager may have switched to first (auto falls back to mqtt on BLE loss).
      const activeMode = String(manager?.activeMode || manager?.mode || '');
      const bridgeBle = bleBridgeConnected();
      const bleHealth = bleTransportInfo();
      if (status === 'connected') {
        if (activeMode === 'ble' || bridgeBle === true) S.bleConnected = true;
        if (bleHealth.authorized === true) S.bleAuthorized = true;
      } else if (status === 'unauthorized') {
        // The HU rejected our key/trust: never show the BLE link as usable.
        S.bleConnected = false;
        S.bleAuthorized = false;
      } else if (status === 'stale') {
        // A silent BLE leg is not a connected one until the watchdog proves it.
        if (bleHealth.healthy !== true) S.bleConnected = false;
      } else if (status === 'lost' || status === 'closed' || status === 'idle') {
        if (bridgeBle !== true) S.bleConnected = false;
      }
      // transport.js reports LWT as 'stale' with an "offline" reason; keep the UI distinction.
      const shownStatus = status === 'stale' && /не в сети|offline/i.test(detail || '') ? 'offline' : status;
      // PH1-2: a parallel scan hint must not overwrite a genuinely live link
      // with fresh data (connected/asleep/stale are owned by real events).
      if (shownStatus === 'scanning') {
        let curTs = 0;
        try { curTs = snapshotTsOf(S.carState); } catch {}
        const liveFresh = S.connected && !S.vehicleStale && S.carState?.online !== false
          && !(manager?.current?.carAsleep === true)
          && curTs > 0 && curTs <= Date.now() + 60000 && Date.now() - curTs <= 20 * 1000;
        if (liveFresh || (S.connected && S.transportStatus === 'connected')) {
          try { __ccLogApp('transport', 'status_ignored', { raw_status: status, raw_detail: detail || '', reason: 'live_fresh', current: S.transportStatus }); } catch { /* logging only */ }
          return;
        }
      }
      // PH1-4: connected never paints over a sleeping car (carAsleep latched).
      const asleepNow = shownStatus === 'connected' && (() => {
        try { return manager?.current?.carAsleep === true; } catch { return false; }
      })();
      const effective = asleepNow ? 'asleep' : shownStatus;
      S.transportStatus = effective;
      S.transportDetail = detail || '';
      notePayloadTs(null);
      S.connected = effective === 'connected';
      if (effective === 'connected') {
        S.vehicleStale = false;
        if (typeof noteSignalGood === 'function') noteSignalGood('link');
        S.demo = !!S.car?.demo || (manager?.mode === 'demo');
        S.wake.awake = true;
        S.wake.pending = false;
        S.wake.awaiting = false;
        S.wake.lastAwakeAt = Date.now();
        S.wake.lastResult = 'ГУ на связи';
        // Connectivity is owned by the transport/status path, never by a retained state payload.
        S.carState = { ...S.carState, online: true };
        // Live HU link ends «Будим машину…» immediately (PH1-1).
        if (typeof clearPresenceWindow === 'function') clearPresenceWindow('status');
      } else if (effective === 'scanning') {
        // Parallel search: transport is not connected to the HU yet, but this
        // is a normal search state, not an error.
        S.vehicleStale = true;
        S.wake.awake = false;
        S.wake.pending = false;
        S.wake.awaiting = false;
        S.wake.lastResult = detail || 'Поиск автомобиля';
      } else if (effective === 'stale' || effective === 'offline' || effective === 'asleep') {
        S.vehicleStale = true;
        S.wake.awake = false;
        S.wake.pending = false;
        S.wake.awaiting = false;
        S.wake.lastResult = detail || (effective === 'offline' ? 'Автомобиль не в сети'
          : effective === 'asleep' ? 'Машина спит: зажигание выключено' : 'Данные автомобиля устарели');
        // Старые engine/climate/lock значения больше не выдаём за текущие.
        S.carState = { ...S.carState, online: false };
      } else if (status === 'lost' || status === 'closed') {
        S.vehicleStale = false;
        S.wake.awake = false;
        S.wake.pending = false;
        S.wake.awaiting = false; // PH1-5: awaiting must not stick after a lost link
        S.wake.lastResult = status === 'lost' ? 'Связь с ГУ потеряна' : 'Отключено';
      }
      updateStatusPill();
      try {
        if (__prev.status !== S.transportStatus || __prev.connected !== S.connected || __prev.ble !== S.bleConnected) {
          __ccLogApp('transport', 'status_change', {
            raw_status: status, raw_detail: detail || '', effective: effective, active_mode: activeMode,
            old: __prev, new: { status: S.transportStatus, detail: S.transportDetail, connected: S.connected, ble: S.bleConnected, vehicle_stale: S.vehicleStale },
          });
        }
      } catch { /* logging only */ }
      scheduleRender();
      save();
    },
    onLog: entry => {
      addMessage(entry);
    },
    onAckProgress: e => {
      try { camProgressSink?.(e); } catch {}
    },
  });
  try {
    __ccLogApp('transport', 'manager_create', {
      mode: cfg.mode, demo: cfg.demo, auto_broker_select: cfg.autoBrokerSelect,
      v4_channel: isV4CarMeta(S.car), mqtt_url: cfg.mqtt?.url || '', mqtt_prefix: cfg.mqtt?.prefix || '',
    });
  } catch { /* logging only */ }
  return __mgr;
}

async function connectCar(mode, opts = {}) {
  // Generation token: every newer connect/disconnect/pairing invalidates the
  // awaits of this call (a slow old connect must not overwrite the manager,
  // status or toast of a newer one).
  const gen = ++connectGen;
  const stale = () => gen !== connectGen;
  const startedConnectAt = Date.now();
  // 5.71: in the PWA secrets arrive asynchronously from the encrypted vault;
  // never connect (or derive keys) before they are merged into S.car.
  if (typeof ensureSecretVaultReady === 'function') await ensureSecretVaultReady();
  if (stale()) return false;
  try { __ccLogApp('transport', 'connect_begin', { mode: mode || S.settings.mode || 'auto', has_car: !!S.car, demo: !!S.car?.demo, auto_connect: !!S.settings.autoConnect, gen, quiet: !!opts.quiet }); } catch { /* logging only */ }
  if (!S.car) { navigate('settings'); toast('Сначала создайте подключение в настройках', 'warn'); return false; }
  if (S.car.demo || mode === 'demo') {
    S.demo = true;
  } else {
    S.demo = false;
  }
  setTransportStatus('connecting', '');
  updateStatusPill();
  try {
    // Close the previous manager FIRST: a missing v4 keyset must not leave
    // the old transport alive while the UI/car already points at the new one.
    if (manager) {
      const old = manager;
      try { await old.disconnect(); } catch {}
      if (stale()) return false;
      if (manager === old) manager = null;
    }
    if (!S.car.demo) {
      // v4: the channel is ready only with cid+epoch and the vault-held random
      // channelKey (ck). No VIN/code derivation, no fallback to old keys.
      S.car.cid = String(S.car.cid || S.car.channelId || '').toLowerCase();
      S.car.channelId = S.car.cid;
      S.car.channelKey = String(S.car.channelKey || '').toLowerCase();
      if (!isV4CarMeta(S.car) || !isV4ChannelKey(S.car.channelKey)) {
        throw new Error('Канал v4 не готов: привяжите телефон заново (QR или код CH4-…)');
      }
      save();
    }
    if (!S.car.demo && S.carState) {
      // Убираем демо-остатки, которых нет в реальном состоянии ГУ.
      // outside_temp is a real HU field (CAN area 2): never drop the last known
      // value on reconnect, or the «Улица» tile stays empty until a fresh state.
      for (const k of ['tpms', 'avg_fuel', 'lights_on', 'lights', 'mirrors_folded', 'sentry_mode_active', 'wifi_ip', 'cellular_ip',
        'physical_doors_locked', 'has_sunroof', 'has_seat_heat', 'has_seat_vent', 'lights_mode', 'last_cmd_result']) {
        delete S.carState[k];
      }
    }
    // BLE has priority when the bridge already has a live link.
    const useMode = effectiveTransportMode(mode);
    const mine = makeManager(useMode);
    manager = mine;
    // A wake-driven main connect must not emit its own parallel wake presence.
    if (opts.wake === true) {
      try { mine.suppressWakeBurst?.(WAKE_DEDUPE_MS); } catch { /* ignore */ }
    }
    await mine.connect(useMode, { waitVehicle: opts.waitVehicle });
    // A newer connect/disconnect may have replaced us while connect awaited:
    // return quietly, never touch S/status/toast on its behalf.
    if (stale() || manager !== mine) return false;
    // Wire rolling-code hooks onto the fresh transport instance before any command is sent.
    syncSecurityHooks();
    if (mine.activeMode !== 'demo' && mine.status !== 'connected') {
      if ((mine.status === 'stale' || mine.status === 'offline') && mine.current?.client) {
        // Broker subscription is alive, the HU is asleep. Keep it open: when
        // the car starts the HU publishes status+state and the panel goes
        // online automatically (no user action, <=5 s).
        S.connected = false;
        setTransportStatus(mine.status === 'offline' ? 'offline' : 'stale', 'Ждём автомобиль');
        updateStatusPill();
        scheduleRender();
        return false;
      }
      throw new Error('Автомобиль не подтвердил соединение');
    }
    S.connected = true;
    S.vehicleStale = false;
    if (typeof noteSignalGood === 'function') noteSignalGood('link');
    setTransportStatus('connected', mine.activeMode || '');
    S.demo = !!S.car?.demo || mine.mode === 'demo';
    mergeCarState(mine.state || {});
    S.lastUpdate = Date.now();
    save();
    updateStatusPill();
    scheduleRender();
    if (!S.car?.demo && (!S.weather || Date.now() - (S.weather.updatedAt || 0) > 30 * 60 * 1000)) {
      setTimeout(() => refreshWeather(false), 500);
    } else if (!S.car?.demo) {
      setTimeout(() => { try { autoClimateTrackAndSchedule(); } catch { /* ignore */ } }, 600);
    }
    try { __ccLogApp('transport', 'connect_ok', { mode: useMode, active_mode: mine.activeMode || '', status: mine.status, gen, elapsed_ms: Date.now() - (startedConnectAt || Date.now()) }); } catch { /* logging only */ }
    return true;
  } catch (e) {
    if (stale()) return false;
    try { __ccLogApp('transport', 'connect_failed', { mode, error: e?.message || String(e), gen, elapsed_ms: Date.now() - (startedConnectAt || Date.now()) }); } catch { /* logging only */ }
    S.connected = false;
    setTransportStatus('lost', e.message);
    S.wake.awake = false;
    S.wake.pending = false;
    S.wake.awaiting = false;
    updateStatusPill();
    if (!opts.quiet) toast(e.message, 'bad');
    addMessage({ ts: Date.now(), action: 'connect', ok: false, message: e.message, direction: 'in' });
    return false;
  }
}

async function disconnectCar() {
  // Invalidate an in-flight connect continuation, but remember our own token:
  // a newer connect/disconnect may finish while manager.disconnect() awaits
  // (closing a WS can hang), and this stale continuation must not wipe it.
  const gen = ++connectGen;
  const old = manager;
  const wasBle = String(old?.activeMode || old?.mode || '') === 'ble';
  try { __ccLogApp('transport', 'disconnect_begin', { had_manager: !!old, mode: old?.activeMode || old?.mode || '', gen }); } catch { /* logging only */ }
  if (old) {
    try { await old.disconnect(); } catch {}
  }
  if (gen !== connectGen || manager !== old) return; // a newer connection owns the UI now
  manager = null;
  try { __ccLogApp('transport', 'disconnect_done', { was_ble: wasBle, gen }); } catch { /* logging only */ }
  if (wasBle) S.bleConnected = false;
  S.connected = false;
  S.vehicleStale = false;
  setTransportStatus('idle', '');
  S.wake.awake = false;
  S.wake.pending = false;
  S.wake.awaiting = false;
  S.presence = { at: 0, until: 0, reason: '' };
  S.lastPayloadTs = 0;
  if (typeof clearSignalInertia === 'function') clearSignalInertia();
  try { if (typeof _clearPresenceRenderTimer === 'function') _clearPresenceRenderTimer(); } catch {}
  updateStatusPill();
  scheduleRender();
}

/* ================= wake / sleep ================= */
const WAKE_COOLDOWN_MS = 90 * 1000;
const WAKE_AWAKE_TTL_MS = 15 * 60 * 1000;
const WAKE_DEDUPE_MS = 8000;           // one wake event per visible open burst
const WAKE_LINK_BUDGET_MS = 2000;      // main-socket first, temp wake only as fallback
let wakeBusy = false;
/* 5.08: guards the async ping probe inside maybeAutoWake so two calls cannot
   both pass the early checks and send wake_hu in parallel. */
let wakeProbeInFlight = false;
/* 4.97 reconnect state. Module-level lets must be initialized before the
   synchronous startupConnectFlow()/maybeAutoWake call paths at the bottom of
   this file: typeof does NOT protect a let in TDZ (cold start with
   autoConnect:false used to throw "resumeInFlight is not initialized"). */
let resumeInFlight = 0;
let lastResumeWakeAt = 0;
let resumeWakeScheduled = false;

function noteWakeState(st = S.carState) {
  if (!st || typeof st !== 'object') return;
  const now = Date.now();
  const sleeping = st.sleep_mode === true || st.sleep_mode === 1 || st.online === false;
  if (sleeping) {
    S.wake.awake = false;
    S.wake.pending = false;
    S.wake.awaiting = false;
    S.wake.lastSleepSeenAt = now;
    save();
    return;
  }
  const hasData = st.online === true || st.doors_locked != null || st.hvac_on != null ||
    st.engine_on != null || st.timestamp != null || st.updatedAt != null;
  if (hasData) {
    S.wake.awake = true;
    S.wake.pending = false;
    S.wake.awaiting = false;
    S.wake.lastAwakeAt = now;
    save();
  }
}

function wakeStatusText() {
  if (S.wake.pending) return 'Пробуждение…';
  if (S.connected) return 'Подключено';
  if (S.wake.awaiting) return 'Соединение — ждём ГУ';
  if (S.wake.awake) return 'ГУ активно';
  if (S.wake.lastResult && !isWakeMcuOnlyNotice(S.wake.lastResult)) return S.wake.lastResult;
  return 'Не подключено';
}

function canAutoWake() {
  if (!S.car || S.car.demo || !S.settings.autoWake) return false;
  if (wakeBusy || wakeProbeInFlight || S.wake.pending) return false;
  const now = Date.now();
  // TTL/cooldown protect a live link from repeated wakes. When no MQTT leg is
  // alive (process restarted, car was off, WebView killed) they must not block
  // the first attempt: there is no other retry after them.
  const live = !!manager && (S.connected || manager.current?.client?.connected === true);
  if (live) {
    if (S.wake.awake && now - (S.wake.lastAwakeAt || 0) < WAKE_AWAKE_TTL_MS) return false;
    if (now - (S.wake.lastWakeAt || 0) < WAKE_COOLDOWN_MS) return false;
  }
  return true;
}

async function wakeViaHttp() {
  const car = S.car;
  if (!car?.host || car.host === 'demo') return { ok: false, message: 'HTTP-адрес не задан' };
  const base = normBase(car.host, car.port || 8765);
  // v4: HTTP :8765 uses the X-Chan-* AEAD envelope (HKDF keys from ck);
  // there is no VIN/password/signKey channel in v4.
  if (!isV4CarMeta(car) || !isV4ChannelKey(String(car.channelKey || '').toLowerCase())) {
    return { ok: false, confirmed: false, pending: false, message: 'Для HTTP-пробуждения нужна привязка v4' };
  }
  // 5.52: wake_hu is NOT exempt from rolling/confirm on HU 1.67.59. Attach the
  // rolling token and (when confirm is on) the nonce; an echo is confirmed via
  // cmd_confirm over the same HTTP /cmd transport.
  const reqId0 = uid();
  const wakeParams = { reason: 'app_open', wake: true, ...batteryWakeCtxParams() };
  const rGate = rollingGate();
  if (rGate && typeof rGate.attachToken === 'function') {
    try {
      if (wakeParams.rolling_tok == null) rGate.attachToken('wake_hu', wakeParams);
      if (typeof rGate.beginCommand === 'function') rGate.beginCommand(reqId0, 'wake_hu', wakeParams);
    } catch (e) {
      return { ok: false, confirmed: false, pending: false, message: 'Пробуждение: ' + (e?.message || e) };
    }
  }
  const cg = (typeof window !== 'undefined' && twoPhaseEnabled()) ? window.CommandConfirmGate : null;
  const confirmOn = !!(cg && typeof cg.prepare === 'function'
    && (typeof cg.isEnabled !== 'function' || cg.isEnabled())
    && !(typeof cg.isLocked === 'function' && cg.isLocked()));
  let reqId = reqId0;
  let wakeParamsOut = wakeParams;
  let gatePrepared = null;
  if (confirmOn) {
    try {
      gatePrepared = cg.prepare('wake_hu', wakeParams, { reqId: reqId0 });
      if (gatePrepared && gatePrepared.req_id) {
        reqId = gatePrepared.req_id;
        wakeParamsOut = gatePrepared.params || wakeParams;
      }
    } catch (e) {
      return { ok: false, confirmed: false, pending: false, message: 'Пробуждение: ' + (e?.message || e) };
    }
  }
  const useNative = typeof window !== 'undefined' && window.AndroidHttp && isLocalHost(car.host);
  // Short bound: a sleeping HU must not stall app open. nativeFetch itself has
  // a 13 s guard; this is the wake-specific budget.
  const withTimeout = (p, ms) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('HTTP timeout')), ms);
    p.then(v => { clearTimeout(timer); resolve(v); }, e => { clearTimeout(timer); reject(e); });
  });
  // HTTP canonical ts is SECONDS: HU Crypto.verify compares X-TS and the body
  // ts against System.currentTimeMillis()/1000 with a 30 s TTL.
  const buildPayload = (rid, cmd, action, params) => ({
    v: 4, cid: String(car.cid || '').toLowerCase(), e: Number(car.epoch),
    req_id: rid, cmd, action, params,
    ts: Math.floor(Date.now() / 1000),
  });
  const postCmd = async (payload, budgetMs) => {
    let lastStatus = 0;
    let lastError = '';
    for (const path of ['/v4/cmd']) {
      const url = base + path;
      let status = 0;
      let json = null;
      let headers, body;
      try {
        // Fresh nonce/ts/envelope per request: AAD binds method + exact path.
        headers = await httpEnvelopeHeaders(car, 'POST', path, payload);
      } catch (e) { lastError = String(e?.message || e); break; }
      body = '{}';
      if (useNative) {
        // APK: plain fetch() is dead here (mixed content + request intercept).
        // Use the same native HTTP bridge as the transport for a local HU.
        try {
          const r = await withTimeout(nativeFetch(url, 'POST', headers, body), budgetMs);
          status = Number(r?.status) || 0;
          if (status >= 200 && status < 300) {
            try { json = JSON.parse(String(r.body || '')); } catch { json = null; }
          }
        } catch { /* HU could be asleep — try the next path/wake */ }
      } else {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), Math.max(1500, budgetMs - 500));
        try {
          const res = await fetch(url, { method: 'POST', headers, body, signal: controller.signal, cache: 'no-store' });
          status = res.status;
          if (res.ok) json = await res.json().catch(() => null);
        } catch { /* HU could be asleep — try the next path/wake */ } finally {
          clearTimeout(timer);
        }
      }
      if (status) lastStatus = status;
      if (status >= 200 && status < 300) {
        if (!json || typeof json !== 'object') { lastError = 'некорректный ответ ГУ'; continue; }
        return { status, json };
      }
    }
    return { status: lastStatus, json: null, error: lastError };
  };
  const rr = await postCmd(buildPayload(reqId, 'wake_hu', 'wake_hu', wakeParamsOut), 4000);
  if (!rr.status || rr.status < 200 || rr.status >= 300 || !rr.json) {
    if (confirmOn && gatePrepared) { try { cg.release?.(reqId, 'http_wake_failed'); } catch { /* ignore */ } }
    return {
      ok: false, confirmed: false, pending: false,
      message: (rr.status === 403 || rr.status === 401)
        ? 'ГУ отклонил HTTP-пробуждение: проверьте привязку v4'
        : (rr.error ? 'HTTP-сервер ГУ: ' + rr.error : 'HTTP-сервер ГУ не отвечает'),
    };
  }
  const json = rr.json;
  if (json.ok === false) {
    if (confirmOn && gatePrepared) { try { cg.release?.(reqId, 'http_wake_refused'); } catch { /* ignore */ } }
    const why = String(json.error || json.message || 'команда отклонена').trim();
    return { ok: false, confirmed: false, pending: false, message: 'ГУ не выполнил пробуждение: ' + why };
  }
  // Confirm echo: user dialog -> cmd_confirm over HTTP /cmd -> result ACK.
  if (confirmOn && gatePrepared && gatePrepared.promise
      && (json.action === 'echo' || json.require_confirm === true || json.route === 'confirm')) {
    const gatePromise = gatePrepared.promise;
    gatePromise.catch(() => {});
    let prevSender = null;
    let havePrev = false;
    const gateSender = async confirmCmd => {
      const cp = buildPayload(confirmCmd.req_id, 'cmd_confirm', 'cmd_confirm', confirmCmd.params || {});
      const cr = await postCmd(cp, 4000);
      const ack = { ...(cr.json || {}) };
      if (ack.req_id == null) ack.req_id = confirmCmd.req_id;
      try { cg.handleIncomingAck(ack); } catch { /* ignore */ }
      return ack;
    };
    try {
      try { prevSender = cg._sender || null; havePrev = true; } catch { /* ignore */ }
      try { cg.setSender?.(gateSender); } catch { /* ignore */ }
      try { cg.handleIncomingAck(json); } catch { /* ignore */ }
      let ack = null;
      try {
        ack = await Promise.race([gatePromise, sleep(30000).then(() => null)]);
      } catch (e) {
        return { ok: false, confirmed: false, pending: false, message: 'ГУ не подтвердил пробуждение: ' + (e?.message || e?.reason || 'отказ') };
      }
      if (!ack) return { ok: true, confirmed: false, pending: true, message: 'Пробуждение отправлено по HTTP, подтверждение не получено' };
      if (ack.ok === false) {
        return { ok: false, confirmed: false, pending: false, message: 'ГУ не выполнил пробуждение: ' + String(ack.error || ack.message || 'отказ') };
      }
      const confirmed = ack.confirmed === true && ack.pending !== true;
      return {
        ok: true, confirmed, pending: !confirmed,
        message: confirmed ? 'ГУ подтвердил пробуждение' : 'Запрос пробуждения отправлен, ГУ не подтвердил',
      };
    } finally {
      try { if (havePrev) cg.setSender?.(prevSender); } catch { /* ignore */ }
      try { if (typeof cg.isPending === 'function' && cg.isPending(reqId)) cg.release?.(reqId, 'http_wake_done'); } catch { /* ignore */ }
    }
  }
  if (confirmOn && gatePrepared) { try { cg.release?.(reqId, 'http_direct'); } catch { /* ignore */ } }
  // wake_hu answers ok:true (and /cmd adds confirmed for plain clients).
  const confirmed = json.confirmed === true || json.ok === true;
  return {
    ok: true,
    confirmed,
    pending: !confirmed,
    message: confirmed ? 'ГУ подтвердил пробуждение' : 'Запрос пробуждения отправлен, ГУ не подтвердил',
  };
}

async function wakeViaMqtt() {
  const car = S.car;
  if (!isV4CarMeta(car) || !isV4ChannelKey(String(car.channelKey || '').toLowerCase())) {
    return { ok: false, message: 'Канал v4 не готов: привяжите телефон заново' };
  }
  let t = null;
  const reqId = uid();
  try {
    // Wake-only temp client: connect TLS, publish one wake_hu, disconnect.
    // No broker_sync/subscriptions/presence/timers on this throwaway socket.
    t = new MqttTransport({ car, demo: false, mqtt: { ...S.settings.mqtt }, wakeOnly: true }, {
      onState() {}, onStatus() {}, onLog() {},
    });
    await t.connect({ waitVehicle: false });
    const rGate = rollingGate();
    const cg = (typeof window !== 'undefined' && twoPhaseEnabled()) ? window.CommandConfirmGate : null;
    const confirmOn = !!(cg && typeof cg.prepare === 'function'
      && (typeof cg.isEnabled !== 'function' || cg.isEnabled())
      && !(typeof cg.isLocked === 'function' && cg.isLocked()));
    const wakeParams = { reason: 'app_open', wake: true };
    if (confirmOn) {
      // 5.52: wake_hu is NOT confirm-exempt on HU 1.67.59: subscribe only to
      // ACK on this temp client and run the normal confirm path (nonce, dialog,
      // cmd_confirm, rolling token).
      try { t.client?.subscribe?.(t.topic('ack'), 1); } catch { /* ignore */ }
      t.setAppHooks({ rollingGate: rGate, confirmGate: cg });
      t._autoWireAppGates();
      const r = await Promise.race([
        t.command('wake_hu', wakeParams, reqId).catch(e => ({ ok: false, confirmed: false, pending: false, message: e?.message || String(e) })),
        sleep(30000).then(() => ({ ok: true, confirmed: false, pending: true, timeout: true, message: 'Пробуждение отправлено по MQTT, подтверждение не получено' })),
      ]);
      if (r && r.timeout) { try { if (cg.isPending?.(reqId)) cg.release?.(reqId, 'wake_timeout'); } catch { /* ignore */ } }
      if (r && r.ok === false) return { ok: false, confirmed: false, pending: false, reqId, message: r.message || 'Пробуждение не отправлено' };
      const confirmed = !!(r && r.confirmed === true && r.pending !== true && r.ok !== false);
      return {
        ok: true, confirmed, pending: !confirmed, reqId,
        message: confirmed ? 'ГУ подтвердил пробуждение' : (r?.message || 'Пробуждение отправлено по MQTT, ждём ответа ГУ'),
      };
    }
    // Rolling mode: wake_hu carries a valid rolling token (HU 1.67.59).
    // The temp wake client is not auto-wired: give it only the rolling attach
    // hook so _publishObject adds the token to params before signing.
    if (rGate && typeof rGate.attachToken === 'function') {
      try {
        t.setRollingCodeHooks({
          attach: (payload, ctx) => {
            const inner = payload.params && typeof payload.params === 'object' ? payload.params : payload;
            try {
              rGate.attachToken(ctx.cmd, inner);
            } catch (e) {
              if (e && /ROLLING_(EXHAUSTED|BLOCKED|NEED_RENEW)/.test(String(e.code || ''))) throw e;
            }
            for (const k of ['rolling_epoch', 'rolling_idx', 'rolling_tok', 'rolling_device']) {
              if (inner[k] != null) payload[k] = inner[k];
            }
          },
        });
        if (typeof rGate.beginCommand === 'function') rGate.beginCommand(reqId, 'wake_hu', {});
      } catch (e) {
        return { ok: false, confirmed: false, pending: false, message: 'Пробуждение: ' + (e?.message || e) };
      }
    }
    // Wait for the publish itself before reporting success and disconnecting:
    // the HU confirms the wake by coming online, but a failed send is not "sent".
    await t._publish('wake_hu', { reason: 'app_open', wake: true }, reqId, { once: true, noRemember: true });
    await sleep(100);
    return { ok: true, confirmed: false, pending: true, reqId, message: 'Пробуждение отправлено по MQTT, ждём ответа ГУ' };
  } catch (e) {
    return { ok: false, confirmed: false, pending: false, message: 'MQTT: ' + (e?.message || e) };
  } finally {
    try { await t?.disconnect(); } catch {}
  }
}

/** True only when the main MQTT socket (or a non-MQTT live leg) can carry wake_hu now. */
function wakeMainLinkAlive() {
  if (!manager || S.demo || S.car?.demo) return false;
  try {
    const seen = new Set();
    for (const t of [manager.current, manager.net, manager.netAlt]) {
      if (!t || seen.has(t)) continue;
      seen.add(t);
      if (t.connected === true && t.client?.connected === true) return true;
    }
    // Non-MQTT live leg (BLE/HTTP) preserves the existing manager.send path.
    const cur = manager.current;
    if (cur && cur.connected === true && !cur.client && transportLinkAlive()) return true;
  } catch { /* ignore */ }
  return false;
}

/** Open/reuse the main connection before ever creating a temp wake client. */
async function ensureMainWakeLink(budgetMs = WAKE_LINK_BUDGET_MS) {
  if (wakeMainLinkAlive()) return true;
  if (!S.car || S.car.demo || S.demo || S.car.transport === 'ble') return false;
  // 4.97: never recreate the manager while a resume or connect/scan is already
  // in flight — that is the resume→manager_create race from the 4.94/4.95 logs.
  if ((typeof resumeInFlight === 'number' && resumeInFlight > 0)
      || ['connecting', 'scanning'].includes(String(S.transportStatus || manager?.status || ''))) return false;
  try { manager?.suppressWakeBurst?.(WAKE_DEDUPE_MS); } catch { /* ignore */ }
  try {
    await Promise.race([
      connectCar(undefined, { quiet: true, waitVehicle: false, wake: true }).catch(() => false),
      sleep(budgetMs),
    ]);
  } catch { /* ignore */ }
  return wakeMainLinkAlive();
}

async function sendWakeCommand() {
  const mainWake = async () => {
    // The main socket is alive: publish wake_hu on it, never a second TLS client.
    try { manager?.suppressWakeBurst?.(WAKE_DEDUPE_MS); } catch { /* ignore */ }
    const r = await manager.send('wake_hu', { reason: 'app_open' });
    const confirmed = r.confirmed === true && r.ok === true && r.pending !== true;
    const ok = confirmed || (r.ok === true && r.pending !== true);
    const rawMessage = confirmed ? (r.message || 'Пробуждение выполнено') : (r.message || 'Пробуждение отправлено, ждём ответа ГУ');
    const hiddenNotice = isWakeMcuOnlyNotice(rawMessage);
    return {
      ok,
      confirmed,
      pending: ok && !confirmed,
      reqId: r.reqId,
      message: hiddenNotice ? '' : rawMessage,
      wakeNoticeHidden: hiddenNotice,
    };
  };
  // The broker link may be alive while the car is silent (stale/asleep): use it
  // instead of opening a second MQTT session just to publish wake_hu.
  if (manager && wakeMainLinkAlive()) return mainWake();
  if (S.car?.transport === 'ble') {
    return { ok: false, confirmed: false, pending: false, message: 'Для BLE подключитесь вручную — автоматически разбудить нельзя' };
  }
  const http = await wakeViaHttp();
  if (http.ok) return http;
  // One connection: open the main MQTT leg and publish wake_hu over it first;
  // fall back to a wake-only temp client only if the main socket is unavailable.
  if (await ensureMainWakeLink()) {
    const viaMain = await mainWake();
    if (viaMain.ok) return viaMain;
  }
  const mqtt = await wakeViaMqtt();
  if (mqtt.ok) return mqtt;
  return { ok: false, confirmed: false, pending: false, message: 'Нет пути пробуждения: нужен MQTT-канал или TBOX/компаньон на ГУ' };
}

/** Wait on the already-open MQTT subscription instead of tearing it down and reconnecting. */
async function waitVehicleOnExisting(ms = 8000) {
  const t = manager?.activeMode === 'mqtt' ? manager.current : null;
  if (!t?.client) return connectCar(undefined, { quiet: true });
  // Do not poll a known sleeping HU: wake_hu owns the wake and the live state
  // stream reports when it comes online; a get_state into sleep restarts hold.
  if (t.carAsleep === true || t.lastKnownSleeping === true || t.client?.carAsleep === true) {
    return waitForVehicleOnline(t, ms);
  }
  try { t._publish('get_state', {}); } catch {}
  return waitForVehicleOnline(t, ms);
}

async function waitForVehicleOnline(t, ms = 8000) {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    // 4.97: the scan pool may move the main link while we wait; follow the
    // current MQTT transport instead of a stale one (no fixed 8 s wait after a
    // broker switch that already delivered the live state).
    let cur = t;
    try { if (manager?.activeMode === 'mqtt' && manager.current) cur = manager.current; } catch { /* ignore */ }
    if ((cur?.online && Date.now() - (cur.lastSeenAt || 0) <= 20000)
        || (cur !== t && t?.online && Date.now() - (t.lastSeenAt || 0) <= 20000)) {
      S.connected = true;
      S.vehicleStale = false;
      setTransportStatus('connected', '');
      S.lastUpdate = Date.now();
      S.wake.awaiting = false;
      if (typeof clearPresenceWindow === 'function') clearPresenceWindow('status');
      updateStatusPill();
      scheduleRender();
      return true;
    }
    await sleep(500);
  }
  const asleep = manager?.current?.carAsleep === true;
  S.connected = false;
  setTransportStatus(asleep ? 'asleep' : 'stale', asleep ? 'Машина спит: зажигание выключено' : 'Ждём автомобиль');
  S.wake.awaiting = false;
  updateStatusPill();
  scheduleRender();
  return false;
}

async function maybeAutoWake(reason = 'open', opts = {}) {
  // Hidden/background start never sends auto-wake or wake_hu.
  if (!appVisibleNow()) return false;
  if (!S.car || S.car.demo || !S.settings.autoWake || wakeBusy || wakeProbeInFlight || S.wake.pending || S.wake.awaiting) return false;
  const __wakeNow = Date.now();
  // Deduplicate repeated open/resume wake events (burst guard).
  if (__wakeNow - (S.wake.lastWakeAt || 0) < WAKE_DEDUPE_MS) return false;
  // On resume the old HTTP/MQTT connection may be dead. Probe it before skipping.
  if (S.connected && manager) {
    wakeProbeInFlight = true;
    try {
      await manager.ping();
      noteWakeState(S.carState);
      return false;
    } catch (e) {
      // Do not kill a live subscription just because the vehicle did not answer yet.
      if (manager.current?.client?.connected) {
        S.connected = false;
        setTransportStatus('stale', 'Данные устарели');
        S.wake.awake = false;
        S.wake.awaiting = false;
      } else {
        S.connected = false;
        setTransportStatus('lost', e.message || 'Связь потеряна');
        S.wake.awake = false;
        S.wake.awaiting = false;
      }
      save();
      updateStatusPill();
    } finally {
      wakeProbeInFlight = false;
    }
  }
  if (!canAutoWake()) return false;
  wakeBusy = true;
  S.wake.pending = true;
  S.wake.lastWakeAt = __wakeNow;
  S.wake.lastResult = 'Пробуждение…';
  try { manager?.suppressWakeBurst?.(WAKE_DEDUPE_MS); } catch { /* ignore */ }
  save();
  scheduleRender();
  // Auto-wake is silent: the status pill / S.wake.lastResult already show the wake state.
  try {
    // If HTTP/auto: the HU may have woken up by itself since the last run.
    // 4.97: never recreate the manager while resume/connect/scan is in flight
    // or while the main socket is alive but the car has not answered yet
    // (28/34 resumes in the 4.94/4.95 log created a second manager within 2 s
    // and tore down the connection resume had just opened). A live socket gets
    // wake_hu directly through sendWakeCommand() below; waitVehicleOnExisting
    // then waits on that same subscription.
    const linkBusy = (typeof resumeInFlight === 'number' && resumeInFlight > 0)
      || ['connecting', 'scanning'].includes(String(S.transportStatus || manager?.status || ''));
    if (!opts.skipProbe && !linkBusy && !wakeMainLinkAlive()
        && (S.car.transport === 'http' || S.car.transport === 'auto' || S.settings.mode === 'auto')) {
      const ok = await connectCar();
      if (ok) {
        S.wake.awake = true;
        S.wake.pending = false;
        S.wake.awaiting = false;
        S.wake.lastAwakeAt = Date.now();
        S.wake.lastResult = 'ГУ на связи';
        save();
        scheduleRender();
        return true;
      }
    }
    const sent = await sendWakeCommand();
    const hiddenNotice = sent.wakeNoticeHidden === true || isWakeMcuOnlyNotice(sent.message);
    S.wake.lastResult = sent.message || 'Пробуждение отправлено';
    if (!sent.ok) {
      S.wake.pending = false;
      S.wake.awaiting = false;
      save();
      scheduleRender();
      if (!hiddenNotice) toast(sent.message || 'Не удалось разбудить ГУ', 'bad');
      return false;
    }
    S.wake.pending = false;
    S.wake.awaiting = true;
    save();
    scheduleRender();
    await sleep(2500);
    const ok = await waitVehicleOnExisting(8000);
    if (ok) {
      S.wake.awake = true;
      S.wake.pending = false;
      S.wake.awaiting = false;
      S.wake.lastAwakeAt = Date.now();
      S.wake.lastResult = 'ГУ проснулось и на связи';
      save();
      scheduleRender();
      toast('ГУ проснулось и на связи', 'ok');
      return true;
    }
    S.wake.pending = false;
    S.wake.awaiting = false;
    S.wake.lastResult = 'Пробуждение отправлено, ГУ ещё не в сети';
    save();
    scheduleRender();
    return false;
  } catch (e) {
    S.wake.pending = false;
    S.wake.awaiting = false;
    S.wake.lastResult = isWakeMcuOnlyNotice(e.message) ? '' : e.message;
    save();
    scheduleRender();
    toast('Пробуждение: ' + e.message, 'bad');
    return false;
  } finally {
    wakeBusy = false;
  }
}

async function wakeHuManual() {
  if (!appVisibleNow()) return;
  if (S.car?.demo || S.demo || manager?.activeMode === 'demo') {
    try { if (manager && S.connected) await manager.send('wake_hu', { reason: 'manual' }); } catch {}
    S.wake.pending = false; S.wake.awaiting = false; S.wake.awake = true;
    S.wake.lastAwakeAt = Date.now(); S.wake.lastResult = 'ДЕМО: ГУ разбужено';
    save(); scheduleRender(); toast('ДЕМО: ГУ разбужено', 'ok');
    return;
  }
  if (wakeBusy) return;
  wakeBusy = true;
  S.wake.pending = true;
  S.wake.lastWakeAt = Date.now();
  S.wake.lastResult = 'Пробуждение…';
  save();
  scheduleRender();
  toast('Отправляю пробуждение ГУ', 'warn');
  try {
    const sent = await sendWakeCommand();
    const hiddenNotice = sent.wakeNoticeHidden === true || isWakeMcuOnlyNotice(sent.message);
    S.wake.lastResult = sent.message || 'Пробуждение отправлено';
    if (!sent.ok) {
      if (!hiddenNotice) toast(sent.message || 'Пробуждение не отправлено', 'bad');
      S.wake.pending = false;
      S.wake.awaiting = false;
      save();
      scheduleRender();
      return;
    }
    S.wake.pending = false;
    S.wake.awaiting = true;
    save();
    scheduleRender();
    // "Отправлено" is not success: green only after the HU answers (or an explicit ACK).
    if (!hiddenNotice) toast(sent.message || 'Пробуждение отправлено', sent.confirmed ? 'ok' : 'warn');
    await sleep(2500);
    const ok = await connectCar();
    S.wake.pending = false;
    if (ok) {
      S.wake.awake = true;
      S.wake.awaiting = false;
      S.wake.lastAwakeAt = Date.now();
      S.wake.lastResult = 'ГУ проснулось и на связи';
      toast('ГУ проснулось и на связи', 'ok');
    } else {
      S.wake.awaiting = false;
      S.wake.lastResult = 'Пробуждение отправлено, ГУ ещё не в сети';
      toast('Пробуждение отправлено, ГУ ещё не в сети', 'warn');
    }
    save();
    scheduleRender();
  } catch (e) {
    S.wake.pending = false;
    S.wake.awaiting = false;
    S.wake.lastResult = isWakeMcuOnlyNotice(e.message) ? '' : e.message;
    save();
    scheduleRender();
    toast('Пробуждение: ' + e.message, 'bad');
  } finally {
    wakeBusy = false;
  }
}

function updateStatusPill() {
  const el = $('#status-pill');
  if (!el) return;
  const __old = (String(el.textContent || '').replace(/\s+/g, ' ').trim()) + '|' + String(el.className || '');
  const s = statusInfo();
  el.className = 'status-pill ' + s.cls;
  el.innerHTML = `<span class="dot ${s.cls}"></span><span>${esc(s.label)}</span>`;
  try {
    const __new = s.label + '|status-pill ' + s.cls;
    if (__old !== __new) __ccLogApp('ui', 'status_pill', { old: __old, new: __new, reason: S.transportStatus, status: S.transportStatus, detail: S.transportDetail, connected: S.connected, vehicle_stale: S.vehicleStale });
  } catch { /* logging only */ }
}

function updateLiveHints() {
  const last = $('#last-update');
  const homeSnap = $('#home-snapshot');
  const temp = $('#home-temp');
  const tempK = $('#home-temp-k');
  const __old = {
    last: last ? last.textContent : null,
    snap: homeSnap ? homeSnap.textContent : null,
    temp: temp ? temp.textContent : null,
    tempK: tempK ? tempK.textContent : null,
  };
  if (last) last.textContent = snapshotLabel();
  if (homeSnap) homeSnap.textContent = snapshotLabel();
  if (temp) temp.textContent = S.car ? tempText(S.carState.cabin_temp) : '—';
  if (tempK) tempK.textContent = S.car ? cabinTempLabel(S.carState) : 'Салон';
  // 4.99: live age/status refresh for fluid temperature chips (no full render).
  for (const key of ['atf']) {
    const el = document.getElementById('hero-' + key);
    if (!el) continue;
    const info = S.car && typeof fluidTempInfo === 'function' ? fluidTempInfo(S.carState, key) : null;
    el.classList.toggle('hide', !info);
    if (!info) continue;
    const text = fluidTempChipText(key, info);
    if (el.textContent !== text) el.textContent = text;
    el.title = fluidTempTitle(key, info);
    el.classList.toggle('stale', !info.fresh);
    for (const c of ['blue', 'cyan', 'pale', 'green', 'orange', 'yellow', 'red']) {
      el.classList.toggle('hf-' + c, info.cls === c);
    }
  }
  try { if (typeof signalInertiaTick === 'function') signalInertiaTick(); } catch { /* ignore */ }
  try {
    const __ch = [];
    if (last && last.textContent !== __old.last) __ch.push({ id: '#last-update', old: __old.last, new: last.textContent });
    if (homeSnap && homeSnap.textContent !== __old.snap) __ch.push({ id: '#home-snapshot', old: __old.snap, new: homeSnap.textContent });
    if (temp && temp.textContent !== __old.temp) __ch.push({ id: '#home-temp', old: __old.temp, new: temp.textContent });
    if (tempK && tempK.textContent !== __old.tempK) __ch.push({ id: '#home-temp-k', old: __old.tempK, new: tempK.textContent });
    if (__ch.length) __ccLogApp('ui', 'live_hints', { changes: __ch, reason: 'snapshot_label', last_update: S.lastUpdate, last_payload_ts: S.lastPayloadTs });
  } catch { /* logging only */ }
}

function addMessage(entry) {
  if (S.autoClimate?.autoRunning && entry.action !== 'auto_climate') return;
  const e = { ts: entry.ts || Date.now(), ...entry };
  // 4.93: never log the wake_hu "MCU awake, screen not confirmed" notice.
  // Resolve its paired outgoing wake_hu «Отправка…» entry so it cannot stay orphaned.
  if (isWakeMcuOnlyNotice(e.message)) {
    let changed = false;
    if (Array.isArray(S.messages) && S.messages.length) {
      const before = S.messages.length;
      S.messages = S.messages.filter(m => !(
        m && m.action === 'wake_hu' && m.direction === 'out' && String(m.message || '') === 'Отправка…'
        && (!e.reqId || !m.reqId || m.reqId === e.reqId)
      ));
      changed = S.messages.length !== before;
    }
    if (changed) {
      save();
      if (S.screen === 'messages') scheduleRender();
    }
    return;
  }
  // Reconnect/wake loops repeat identical entries; keep one per minute.
  const last = S.messages[0];
  if (last && last.action === e.action && last.message === e.message && e.ts - last.ts < 60000) return;
  S.messages.unshift(e);
  if (S.messages.length > 120) S.messages.length = 120;
  save();
  if (S.screen === 'messages') scheduleRender();
}

/* ================= MQTT brokers (main + reserve) =================
   transport.js exposes window.BrokerManager. Older builds may not have it:
   the UI then falls back to the configured MQTT URL and stays usable. */
const BROKER_FALLBACK_NAME = 'EMQX';
let brokerUiSubscribedBm = null;
let brokerUiSecurityBm = null;
let brokerUiWindowBound = false;
let lastBrokerNoticeKey = '';
let brokerFeedBusy = false;

function brokerManager() {
  if (typeof window === 'undefined') return null;
  const bm = window.BrokerManager;
  return bm && typeof bm.getBrokers === 'function' ? bm : null;
}

function brokerKey(b) {
  const id = String(b?.id || b?.host || '');
  const name = String(b?.name || '');
  return id || name ? `${id}|${name}` : '';
}

function brokerUrlParts(url) {
  const text = String(url || '').trim();
  const m = text.match(/^(wss?|https?):\/\/([^/:]+)(?::(\d+))?(\/[^?#]*)?/i);
  if (!m) return { host: text, port: '', path: '', tls: false };
  return { tls: /^(wss|https)$/i.test(m[1]), host: m[2], port: m[3] || '', path: m[4] || '' };
}

function brokerEndpointText(b) {
  const host = String(b?.host || '').trim();
  if (!host) return 'адрес не задан';
  const raw = String(b?.ws_path || '/mqtt');
  const path = raw.startsWith('/') ? raw : '/' + raw;
  const tlsPort = Number(b?.tls_port) || 0;
  const wsPort = Number(b?.ws_port) || 0;
  const parts = [];
  if (wsPort) parts.push(`wss://${host}:${wsPort}${path}`);
  if (tlsPort) parts.push(`MQTT/TLS ${host}:${tlsPort}`);
  if (!parts.length) parts.push(`wss://${host}${path}`);
  return parts.join(' · ');
}

function fallbackBrokers() {
  const url = String(S.settings?.mqtt?.url || DEFAULT_SETTINGS.mqtt.url);
  const p = brokerUrlParts(url);
  if (!p.host) return [];
  return [{
    id: 'configured',
    // Never label an arbitrary configured host as EMQX.
    name: p.host || BROKER_FALLBACK_NAME,
    host: p.host,
    tls_port: p.tls ? p.port : '',
    ws_port: p.tls ? '' : p.port,
    ws_path: p.path || '/mqtt',
  }];
}

function brokerItems() {
  const bm = brokerManager();
  if (bm) {
    try {
      const list = bm.getBrokers();
      if (Array.isArray(list) && list.length) return list.filter(b => b && typeof b === 'object');
    } catch { /* fall back to the configured URL */ }
  }
  return fallbackBrokers();
}

/** 5.75: per-broker connection statuses from the live MQTT transport (main + listeners). */
function brokerConnectionStatuses() {
  try {
    const m = manager;
    if (m && typeof m.brokerStatuses === 'function') {
      const list = m.brokerStatuses();
      if (Array.isArray(list)) return list;
    }
  } catch { /* ignore */ }
  return [];
}

function brokerConnStatus(b) {
  const list = brokerConnectionStatuses();
  const id = String(b?.id || '').toLowerCase();
  const host = String(b?.host || '').toLowerCase();
  const hit = list.find(x => (id && String(x.id || '').toLowerCase() === id)
    || (host && String(x.host || '').toLowerCase() === host));
  return hit || { status: 'disconnected', connected: false, primary: false, detail: '' };
}

function brokerStatusLabel(st) {
  if (st === 'connected') return 'Подключён';
  if (st === 'connecting') return 'Подключается';
  if (st === 'error') return 'Ошибка';
  return 'Отключён';
}

function brokerConnectionSummary() {
  const list = brokerConnectionStatuses();
  const total = brokerItems().length || list.length || 0;
  const connected = list.filter(x => x && x.status === 'connected').length;
  return { list, total, connected };
}

function activeBrokerItem() {
  const bm = brokerManager();
  if (bm) {
    try {
      // The saved choice is shown while the socket is switching/closed: the
      // UI must never "reset" to the first broker or to "not selected".
      const b = bm.getActiveBroker() || bm.getPreferredBroker?.();
      if (b && typeof b === 'object') return b;
      if (typeof b === 'number') return brokerItems()[b] || null;
    } catch { /* ignore */ }
  }
  // No live active broker (switching/disconnected): never pretend the first
  // entry of the list is the active one - that made the UI "reset" to EMQX.
  return null;
}

/** Saved (manual or last working) broker, independent of the live socket. */
function preferredBrokerItem() {
  const bm = brokerManager();
  try {
    const b = bm?.getPreferredBroker?.();
    if (b && typeof b === 'object') return b;
  } catch { /* ignore */ }
  return null;
}

function brokerIsPinned() {
  const bm = brokerManager();
  try { return bm?.isBrokerPinned?.() === true; } catch { return false; }
}

/** Any live MQTT leg (current may be BLE while MQTT runs in net/netAlt). */
function mqttLegConnected() {
  try {
    return [manager?.current, manager?.net, manager?.netAlt]
      .some(t => t instanceof MqttTransport && t.connected === true);
  } catch { return false; }
}

/** Broker reported by the HU itself (st.broker = {name,host,index,total} or canonical ids). */
function huBrokerInfo() {
  const st = S.carState || {};
  const raw = st.broker ?? st.active_broker;
  const obj = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const name = String(st.broker_name ?? obj.name ?? '').trim();
  const host = String(st.broker_host ?? obj.host ?? '').trim();
  const id = String(st.active_broker_id ?? st.broker_id ?? obj.id ?? (typeof raw === 'string' ? raw : '')).trim();
  const index = Number(st.broker_index ?? obj.index);
  const total = Number(st.broker_total ?? obj.total);
  if (!name && !host && !id) return null;
  return { name: name || host || id, host, id, index, total };
}

function huBrokerText(hu) {
  if (!hu) return '';
  const pos = Number.isFinite(hu.index) && hu.total > 0 ? ` · ${clamp(hu.index + 1, 1, hu.total)}/${hu.total}` : '';
  return `${hu.name}${hu.host && hu.host !== hu.name ? ' · ' + hu.host : ''}${pos}`;
}

function brokerShortText() {
  const a = activeBrokerItem();
  if (!a) return S.connected ? 'переключение…' : 'не выбран';
  const name = String(a.name || a.host || BROKER_FALLBACK_NAME);
  const host = String(a.host || '');
  return host && host !== name ? `${name} · ${host}` : name;
}

/** UI "Автовыбор брокера" (default ON). */
function autoBrokerSelectEnabled() {
  return S.settings?.autoBrokerSelect !== false;
}

/** Persist the checkbox and apply it to the live MQTT transport(s). */
function setAutoBrokerSelectSetting(on) {
  const want = on !== false;
  if (!S.settings) S.settings = {};
  S.settings.autoBrokerSelect = want;
  save();
  try { manager?.setAutoBrokerSelect?.(want); } catch { /* ignore */ }
  render();
}

function currentMqttTransport() {
  try { return manager && manager.current instanceof MqttTransport ? manager.current : null; } catch { return null; }
}

/**
 * Pause/resume broker_sync after a trimmed QR. The flag is persisted on the
 * car profile, so a reload keeps the promise "список не изменён"; explicit
 * user changes (manual pairing, settings save, broker reset/feed update)
 * resume the sync.
 */
function setBrokerSyncPaused(paused, opts) {
  opts = opts || {};
  const want = paused === true;
  if (S.car && (S.car.noBrokerSync === true) !== want) {
    if (want) S.car.noBrokerSync = true;
    else delete S.car.noBrokerSync;
    if (opts.save !== false) save();
  }
  try {
    if (!want && manager && typeof manager.resumeBrokerSync === 'function') {
      // BLE may be `current` while MQTT is paused in net/netAlt: clear all legs.
      manager.resumeBrokerSync(opts.resume !== false);
    } else {
      const t = currentMqttTransport();
      if (t) {
        t.noBrokerSync = want;
        if (!want && opts.resume !== false && typeof t._maybeBrokerSync === 'function') t._maybeBrokerSync(true);
      }
    }
  } catch {}
  return want;
}

/** Actual E2E state: transport capability + HU-reported state, never optimistic. */
function e2eInfo() {
  const st = S.carState || {};
  let raw = st.e2e ?? st.e2e_enabled;
  if (raw && typeof raw === 'object') raw = raw.active === true;
  const rawState = String(st.e2e_state || '').toLowerCase();
  // HU 1.53+: честный e2e-объект в retained status важнее, чем unknown в state.
  try {
    const se = currentMqttTransport()?.lastStatusE2e;
    if ((raw == null || rawState === 'unknown' || rawState === '') && se && typeof se === 'object') {
      raw = se.active === true;
    }
  } catch {}
  const subtle = typeof crypto !== 'undefined' && !!crypto?.subtle;
  const t = currentMqttTransport();
  let transportCan = null;
  if (t) {
    try {
      transportCan = typeof t._canE2E === 'function' ? !!t._canE2E()
        : (t.e2eEnabled != null ? !!t.e2eEnabled : (t.e2e != null ? !!t.e2e : null));
    } catch { transportCan = null; }
  }
  let status;
  if (raw === false || rawState === 'off') status = 'inactive';
  else if (!subtle || transportCan === false) status = 'unsupported';
  else if (raw === true || rawState === 'on' || transportCan === true) status = 'active';
  else if (isDemoMode()) status = 'demo';
  else status = 'unknown';
  const views = {
    active: { on: true, short: 'AES-256-GCM', chip: 'ok', title: 'Сквозное шифрование: включено', note: 'Брокер видит только шифротекст' },
    inactive: { on: false, short: 'выключено', chip: 'warn', title: 'Сквозное шифрование: выключено', note: 'ГУ: E2E не активен, данные не шифруются' },
    unsupported: { on: false, short: 'не поддерживается', chip: 'bad', title: 'Сквозное шифрование: не поддерживается', note: 'Нужны WebCrypto и ключ канала' },
    unknown: { on: false, short: 'нет данных', chip: '', title: 'Сквозное шифрование: нет данных', note: 'Появится после связи с ГУ' },
    demo: { on: false, short: 'демо', chip: 'warn', title: 'Сквозное шифрование: в демо не требуется', note: 'В демо не требуется' },
  };
  return { status, ...views[status] };
}

function brokerRowHtml(b, i, isActive, isPinned = false) {
  const name = String(b?.name || `Брокер ${i + 1}`);
  const host = String(b?.host || '').trim();
  const blocked = brokerIsBlocked(b);
  const key = brokerKey(b);
  const marker = blocked ? 'карантин' : isPinned ? (isActive ? 'активный · выбран' : 'выбран') : isActive ? 'активный' : 'резерв';
  const chip = blocked ? 'bad' : isPinned ? 'warn' : isActive ? 'ok' : '';
  // 5.75: live connection status of every broker (as in the activator app).
  const bst = typeof brokerConnStatus === 'function' ? brokerConnStatus(b) : { status: 'disconnected' };
  const bstate = blocked ? 'disconnected' : String(bst.status || 'disconnected');
  const bstateLabel = typeof brokerStatusLabel === 'function' ? brokerStatusLabel(bstate) : bstate;
  const bstateChip = bstate === 'connected' ? 'ok' : bstate === 'connecting' ? 'warn' : bstate === 'error' ? 'bad' : '';
  const dot = blocked ? 'off' : bstate === 'connected' ? 'on' : bstate === 'connecting' ? 'warn' : bstate === 'error' ? 'off' : '';
  // data-key is brokerKey() (id|name); data-host is the fallback identifier the
  // core manager can match when the stored id changed.
  // 4.99: in auto mode the server is fixed to the last used one; manual switch
  // buttons are shown only when the user unchecks "Автовыбор брокера".
  const autoMode = typeof autoBrokerSelectEnabled === 'function' ? autoBrokerSelectEnabled() : true;
  const selectBtn = autoMode
    ? ''
    : blocked
      ? `<button class="btn danger sm" data-action="broker:select" data-key="${esc(key)}" data-host="${esc(host)}" style="margin-top:8px">Сбросить карантин и выбрать</button>`
      : !isActive
        ? `<button class="btn ghost sm" data-action="broker:select" data-key="${esc(key)}" data-host="${esc(host)}" style="margin-top:8px">Подключиться</button>`
        : '';
  return `<div class="row" style="align-items:flex-start;padding:10px 12px;border-radius:14px;background:var(--inset);border:1px solid ${isActive && !blocked ? 'var(--accent)' : 'transparent'}">
    <span class="dot ${dot}" style="margin-top:7px"></span>
    <div class="spacer" style="min-width:0">
      <div class="row" style="gap:6px;flex-wrap:wrap"><span class="bold small">${esc(name)}</span><span class="chip ${chip}">${marker}</span><span class="chip ${bstateChip}" data-broker-status="${esc(bstate)}">${esc(bstateLabel)}</span>${bst.primary ? '<span class="chip ok">основной</span>' : ''}</div>
      <div class="tiny muted" style="font-family:ui-monospace,Consolas,monospace;word-break:break-all;margin-top:2px">${esc(host || 'адрес не задан')}</div>
      <div class="tiny muted" style="font-family:ui-monospace,Consolas,monospace;word-break:break-all">${esc(brokerEndpointText(b))}</div>
      ${blocked ? `<div class="tiny" style="margin-top:4px;color:var(--danger)">Карантин · снятие в защите</div>` : ''}
      ${selectBtn}
    </div>
  </div>`;
}

/** Signed broker-feed snapshot for the settings card (never throws). */
function brokerFeedState() {
  try { return getBrokerFeedState(); } catch { return null; }
}

function brokerFeedStateLine() {
  const st = brokerFeedState();
  if (!st) return '';
  if (!Array.isArray(st.urls) || !st.urls.length) {
    return 'Автопоиск публичных брокеров';
  }
  const parts = [`Фид брокеров v${Number(st.presetVersion) || '?'}`];
  if (st.cachedVersion) parts.push(`получено v${st.cachedVersion}`);
  parts.push(st.lastCheckAt ? `проверен ${relTime(st.lastCheckAt)}` : 'не проверялся');
  return parts.join(' · ');
}

function brokerCardHtml() {
  const list = brokerItems();
  const active = activeBrokerItem();
  const activeKey = brokerKey(active);
  // No active broker (switching/disconnected): mark no row instead of row 0.
  const activeIdx = activeKey && list.length ? list.findIndex(b => brokerKey(b) === activeKey) : -1;
  const pinnedBroker = brokerIsPinned() ? preferredBrokerItem() : null;
  const pinnedKey = pinnedBroker ? brokerKey(pinnedBroker) : '';
  const hu = huBrokerInfo();
  const e2e = e2eInfo();
  const managed = !!brokerManager();
  const autoMode = typeof autoBrokerSelectEnabled === 'function' ? autoBrokerSelectEnabled() : true;
  const connSum = typeof brokerConnectionSummary === 'function' ? brokerConnectionSummary() : { connected: 0, total: list.length };
  const title = list.length === 4 ? 'Брокеры MQTT (основной + 3 резервных)' : `Брокеры MQTT (${list.length})`;
  return `<div class="card" style="margin-bottom:12px">
    <div class="row"><div class="spacer"><div class="card-title">${esc(title)}</div><div class="card-sub">${managed ? (autoMode ? 'Авто: последний сервер + резерв' : 'Ручной: кнопка «Подключиться»') : 'Только текущий адрес'}</div></div><span class="chip ${S.connected ? 'ok' : ''}">${S.connected ? 'активен' : 'нет связи'}</span></div>
    <div class="small muted" data-broker-summary style="margin-top:8px">Подключено ${connSum.connected}/${connSum.total}</div>
    <div style="display:grid;gap:8px;margin-top:10px">${list.map((b, i) => brokerRowHtml(b, i, i === activeIdx, !!pinnedKey && brokerKey(b) === pinnedKey)).join('')}</div>
    ${managed ? `<div class="row" style="gap:8px;margin-top:10px;flex-wrap:wrap">
      <button class="btn ghost sm" data-action="brokers:feed-check" ${brokerFeedBusy ? 'disabled' : ''}>Проверить обновление брокеров</button>
      <button class="btn ghost sm" data-action="broker:reset-presets">Сбросить список брокеров</button>
    </div>
    <div class="tiny muted" style="margin-top:6px">${esc(brokerFeedStateLine())}</div>
    <label class="row" style="gap:8px;margin-top:10px;align-items:flex-start;cursor:pointer">
      <input type="checkbox" data-action="broker:auto" ${autoBrokerSelectEnabled() ? 'checked' : ''} style="margin-top:3px">
      <span class="small" style="min-width:0"><b>Автовыбор брокера</b><br><span class="tiny muted">Слушать все брокеры; выкл — вручную</span></span>
    </label>` : ''}
    ${hu ? `<div class="small muted" style="margin-top:8px">ГУ сообщает активный брокер: <b>${esc(huBrokerText(hu))}</b></div>` : ''}
    <div class="hr"></div>
    <div class="row" style="align-items:flex-start">
      <span class="ico" style="width:38px;height:38px;border-radius:12px;background:var(--accent-soft);color:var(--accent-text);display:grid;place-items:center;flex:none">${icon('shield')}</span>
      <div class="spacer" style="min-width:0">
        <div class="bold small">${esc(e2e.title)}</div>
        <div class="tiny muted" style="margin-top:2px">${esc(e2e.note)}</div>
      </div>
      <span class="chip ${e2e.chip}">${esc(e2e.short)}</span>
    </div>
    <div class="small muted" style="margin-top:8px">${esc(protectionModeText())}</div>
  </div>`;
}

/** Resolve a broker row from data-key (brokerKey) or the data-host fallback. */
function brokerByKey(key, host = '') {
  const k = String(key || '');
  const h = String(host || '');
  const list = brokerItems();
  return list.find(b => brokerKey(b) === k)
    || (h ? list.find(b => String(b?.host || '') === h) : null)
    || list.find(b => String(b?.id || '') === k)
    || list.find(b => String(b?.host || '') === k)
    || null;
}

/**
 * Manual broker selection from the settings card. For a quarantined broker the
 * same click asks to reset the (possibly false) quarantine on the phone and HU.
 * The core API may be missing in older builds: every entry point is optional.
 */
async function selectBrokerManually(key, host = '') {
  if (isDemoMode()) { toast('В ДЕМО-режиме выбор брокера недоступен', 'warn'); return; }
  if (typeof autoBrokerSelectEnabled === 'function' && autoBrokerSelectEnabled()) {
    toast('Ручное подключение доступно при снятой галочке «Автовыбор брокера»', 'warn');
    return;
  }
  const b = brokerByKey(key, host);
  const blocked = !!b && brokerIsBlocked(b);
  if (blocked) {
    const ok = await confirmDialog('Сбросить карантин и выбрать брокера?',
      'Брокер в карантине. Снять карантин на телефоне и ГУ?',
      'Выбрать', false);
    if (!ok) return;
  }
  const bm = brokerManager();
  if (!manager && !bm) { toast('Управление брокерами недоступно в этой сборке', 'warn'); return; }
  const opts = { force: blocked, resetSecurity: blocked };
  const call = async (owner, id) => {
    try { return await owner.selectBroker(id, opts); }
    catch (e) { return { ok: false, message: e?.message || String(e) }; }
  };
  // Try brokerKey first (id|name), then the plain id/host: the core matches
  // whichever identifier survived the last broker-list sync.
  const ids = [];
  for (const v of [key, b?.id, b?.host]) {
    const s = String(v || '');
    if (s && !ids.includes(s)) ids.push(s);
  }
  let res = null;
  const owner = manager && typeof manager.selectBroker === 'function' ? manager
    : bm && typeof bm.selectBroker === 'function' ? bm : null;
  if (owner) {
    for (const id of ids) {
      res = await call(owner, id);
      if (res?.ok !== false) break;
    }
  } else {
    // Legacy fallback: clear the quarantine first, then point the manager at it.
    if (blocked && bm) {
      try {
        if (typeof bm.rearm === 'function') bm.rearm();
        else if (typeof bm.resetSecurityState === 'function') bm.resetSecurityState();
        res = { ok: true, pending: true, message: 'Карантин снят локально, выполняется переподключение' };
      } catch { /* ignore */ }
    }
    if (bm && typeof bm.setActiveBroker === 'function' && b) {
      try { bm.setActiveBroker(b); res = res || { ok: true, pending: true, message: 'Брокер выбран локально' }; }
      catch (e) { res = res || { ok: false, message: e?.message || String(e) }; }
    }
  }
  if (!res) res = { ok: false, message: 'Ручной выбор брокера недоступен в этой сборке' };
  const ok = res?.ok !== false;
  if (ok && blocked) {
    // Never hide an alert that points at a different broker.
    const alertBroker = String(S.securityAlert?.broker || '').toLowerCase();
    const related = !alertBroker || !b
      || [b.name, b.host, b.id].some(v => v && alertBroker.includes(String(v).toLowerCase()));
    if (related) S.securityAlert = null;
    S.securityResetAt = Date.now();
  }
  const msg = res?.message || (ok ? 'Брокер выбран' : 'Не удалось выбрать брокера');
  addMessage({ action: 'broker', ok, message: msg, direction: 'out' });
  toast(msg, !ok ? 'bad' : (res?.pending || res?.confirmed === false) ? 'warn' : 'ok');
  if (ok) {
    setBrokerSyncPaused(false);
    // The live MQTT leg already switched: do not tear the manager down and
    // rebuild it (that used to drop the selection). Reconnect only when no
    // MQTT leg is alive at all; the saved choice is restored by the transport.
    if (!mqttLegConnected() && S.car) {
      try { await connectCar(undefined, { quiet: true }); } catch { /* quiet */ }
    }
  }
  render();
}

function noteBrokerChange() {
  // FIX-AUTO-BROKER: only remember the active broker key. Do not log an
  // "automatic switch" chat message on every broker change/scan: the main
  // client stays pinned to its broker while the HU is absent or live, and
  // only moves once when the scan pool actually finds the HU. Manual
  // selection logs its own message in selectBrokerManually().
  let key = '';
  try { key = brokerKey(activeBrokerItem()); } catch { /* ignore */ }
  if (key) lastBrokerNoticeKey = key;
}

function onBrokerManagerChange() {
  noteBrokerChange();
  // Do not steal focus from a form field when the broker list changes.
  const active = typeof document !== 'undefined' ? document.activeElement : null;
  const typing = active && ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName);
  if (!typing) scheduleRender();
}

/** 5.75: live per-broker connection status changed (connecting/connected/error). */
function onBrokerStatusChange() {
  const active = typeof document !== 'undefined' ? document.activeElement : null;
  const typing = active && ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName);
  if (!typing) scheduleRender();
}

/** Subscribe once per BrokerManager instance + the window event from transport.js. */
function syncBrokerUi() {
  const bm = brokerManager();
  if (brokerUiSubscribedBm && brokerUiSubscribedBm !== bm && typeof brokerUiSubscribedBm.removeListener === 'function') {
    try { brokerUiSubscribedBm.removeListener(onBrokerManagerChange); } catch { /* ignore */ }
    brokerUiSubscribedBm = null;
  }
  if (bm && bm !== brokerUiSubscribedBm && typeof bm.addListener === 'function') {
    try { bm.addListener(onBrokerManagerChange); brokerUiSubscribedBm = bm; } catch { /* ignore */ }
  }
  // Optional dedicated security-alert subscription.
  if (brokerUiSecurityBm && brokerUiSecurityBm !== bm && typeof brokerUiSecurityBm.removeSecurityListener === 'function') {
    try { brokerUiSecurityBm.removeSecurityListener(onBrokerManagerChange); } catch { /* ignore */ }
    brokerUiSecurityBm = null;
  }
  if (bm && bm !== brokerUiSecurityBm && typeof bm.addSecurityListener === 'function') {
    try { bm.addSecurityListener(onBrokerManagerChange); brokerUiSecurityBm = bm; } catch { /* ignore */ }
  }
  if (!brokerUiWindowBound && typeof window !== 'undefined') {
    window.addEventListener('changan-brokers-changed', onBrokerManagerChange);
    window.addEventListener('changan-broker-status', onBrokerStatusChange);
    window.addEventListener('changan-security-alert', onSecurityAlertEvent);
    window.addEventListener('changan-broker-quarantine', onBrokerQuarantineEvent);
    window.addEventListener('changan-broker-quarantine-cleared', onBrokerManagerChange);
    window.addEventListener('changan-rolling-alert', onRollingAlertEvent);
    brokerUiWindowBound = true;
  }
  if (!lastBrokerNoticeKey) {
    try { lastBrokerNoticeKey = brokerKey(activeBrokerItem()); } catch { /* ignore */ }
  }
}

/* ================= quarantine wiring (gates -> production BrokerManager) =================
   phone_rolling/phone_gate detect tamper, but their result was discarded. Apply it to
   the real BrokerManager so transport.js fails over and re-syncs the list with the HU. */

/** Latch the non-dismissible banner even before the manager alert is persisted. */
function latchSecurityAlert(info = {}) {
  const name = String(info.broker || info.name || info.host || 'MQTT-брокер');
  if (!S.securityAlert) {
    S.securityAlert = {
      at: Date.now(),
      broker: name,
      key: '',
      list: brokerItems().map(brokerKey),
      epoch: brokerEpoch(),
      huVersion: huBrokerListVersion(),
      schema: false,
    };
    try { __ccLogApp('security', 'alert_latched', { broker_name: name, reason: info.reason || '', screen: S.screen }); } catch { /* logging only */ }
    scheduleRender();
  } else if (!S.securityAlert.broker) {
    S.securityAlert.broker = name;
  }
}

function onSecurityAlertEvent(ev) {
  const d = ev && ev.detail;
  // Only real alerts latch the banner; brokers.js also fires this event on
  // alert-clear and its detail is a broker status object (active is not `true`).
  if (d && d.active === true) {
    const b = d.broker;
    latchSecurityAlert({ broker: (b && (b.name || b.host || b.id)) || (typeof b === 'string' ? b : '') || d.untrusted_host || d.name || '' });
  }
  onBrokerManagerChange();
}

function brokerAlertTarget(raw) {
  if (typeof raw === 'string') return { id: raw, host: raw, name: raw };
  const b = raw && typeof raw === 'object' ? raw : {};
  return { id: String(b.id || b.broker_id || b.host || ''), host: String(b.host || ''), name: String(b.name || '') };
}

const rollingQuarantineAt = new Map();

/** Canonical broker identity for the throttle: id resolves to host, lowercased. */
function canonicalBrokerKey(broker) {
  const id = String(broker?.id || '').trim().toLowerCase();
  if (id) {
    try {
      const found = brokerItems().find(b => String(b?.id || '').trim().toLowerCase() === id);
      if (found && found.host) return 'h:' + String(found.host).trim().toLowerCase();
    } catch { /* ignore */ }
  }
  const host = String(broker?.host || '').trim().toLowerCase();
  if (host) return 'h:' + host;
  return id ? 'i:' + id : '';
}

/** phone_rolling auto-quarantine: mark the broker untrusted in the production manager. */
function handleRollingQuarantine(entry) {
  if (!entry || entry.type !== 'broker_quarantined') return;
  const broker = brokerAlertTarget(entry.detail && entry.detail.broker);
  if (!broker.id && !broker.host) return;
  const now = Date.now();
  // Per-broker throttle: a second broker quarantined within 1.5 s must not
  // be dropped (the old global timestamp did exactly that).
  const qkey = canonicalBrokerKey(broker);
  if (!qkey) return;
  const last = rollingQuarantineAt.get(qkey) || 0;
  if (now - last < 1500) return; // same alert re-dispatched
  rollingQuarantineAt.set(qkey, now);
  if (rollingQuarantineAt.size > 32) {
    for (const [k, v] of rollingQuarantineAt) if (now - v > 60000) rollingQuarantineAt.delete(k);
  }
  latchSecurityAlert({ broker: broker.name || broker.host });
  const reason = String(entry.message || 'rolling tamper');
  const bm = brokerManager();
  if (bm && typeof bm.quarantineBroker === 'function') {
    // Manager dispatch drives transport.js: failover to a trusted broker, then
    // broker_quarantine + broker_sync are re-sent through the working channel.
    try { bm.quarantineBroker(broker, reason); return; } catch { /* fall through */ }
  }
  const t = currentMqttTransport();
  if (t && typeof t.quarantineActiveBroker === 'function') {
    try { t.quarantineActiveBroker(reason); return; } catch { /* fall through */ }
  }
  if (manager && S.connected) {
    manager.send('broker_quarantine', {
      broker_id: broker.id || broker.host, host: broker.host, reason, detected_by: 'phone', ts: now,
    }, uid()).catch(() => {});
  }
}

function onBrokerQuarantineEvent(ev) {
  handleRollingQuarantine(ev && ev.detail);
  onBrokerManagerChange();
}

function onRollingAlertEvent(ev) {
  const entry = ev && ev.detail;
  handleRollingQuarantine(entry);
  onBrokerManagerChange();
}

/**
 * brokerOps contract for CommandConfirmGate (phone_gate.js docs): failover and
 * sync hooks so an unexpected echo only emergency-pauses without a usable backup.
 */
function securityBrokerOps() {
  const bm = brokerManager();
  if (!bm) return null;
  const listBrokers = () => {
    try {
      const list = typeof bm.getBrokers === 'function' ? bm.getBrokers() : brokerItems();
      return (Array.isArray(list) ? list : []).map(b => ({ ...b, blocked: brokerIsBlocked(b) }));
    } catch { return []; }
  };
  return {
    getActiveBroker: () => {
      try { return (typeof bm.getActiveBroker === 'function' && bm.getActiveBroker()) || activeBrokerItem(); }
      catch { return activeBrokerItem(); }
    },
    getBrokerListVersion: () => brokerEpoch(),
    listBrokers,
    failover: async excludeIds => {
      const ids = (Array.isArray(excludeIds) ? excludeIds : []).map(String);
      const untrusted = listBrokers().find(b => ids.includes(String(b.id || b.host || ''))) || null;
      if (untrusted && typeof bm.quarantineBroker === 'function') {
        try { bm.quarantineBroker(untrusted, 'unexpected_echo'); } catch { /* ignore */ }
      } else {
        const t = currentMqttTransport();
        if (t && typeof t.quarantineActiveBroker === 'function') {
          try { t.quarantineActiveBroker('unexpected_echo'); } catch { /* ignore */ }
        }
      }
      const usable = (typeof bm.getUsableBrokers === 'function' ? bm.getUsableBrokers() : listBrokers())
        .filter(b => !ids.includes(String(b && (b.id || b.host) || '')));
      return usable[0] || null;
    },
    // No saveBrokers: failover() already persisted the quarantined list. A
    // setBrokers() here would dispatch a 'list' event that resets transport's
    // pending quarantine before broker_quarantine is sent to the HU.
    syncBrokers: async (list, meta = {}) => {
      // Quarantine resolution is an explicit replacement confirmed by the HU:
      // lift the auto-sync pause (set by a trimmed QR) and retry on every leg,
      // otherwise the promised broker_sync ACK path can never clear the alert.
      setBrokerSyncPaused(false, { resume: false });
      let triggered = false;
      try {
        if (manager && typeof manager.resumeBrokerSync === 'function') triggered = manager.resumeBrokerSync(true);
        else {
          const t = currentMqttTransport();
          if (t) { t.noBrokerSync = false; triggered = true; t._maybeBrokerSync(true); }
        }
      } catch { /* ignore */ }
      if (!triggered || !S.connected) return { ok: false, pending: true, error: 'нет рабочего канала для broker_sync' };
      const deadline = Date.now() + 6000;
      while (Date.now() < deadline) {
        let synced = false;
        try { synced = typeof bm.isSyncedToHu === 'function' ? !!bm.isSyncedToHu() : false; } catch { synced = false; }
        const ack = huBrokerAck();
        const hashOk = !ack || !ack.hash || String(ack.hash) === brokerListHash(list);
        if (synced && hashOk) {
          const active = activeBrokerItem() || {};
          return { ok: true, applied: true, broker_list_version: brokerEpoch(), active_broker_id: String(active.id || active.host || '') };
        }
        await sleep(200);
      }
      return { ok: true, confirmed: false, pending: true, error: 'broker_sync ACK не получен' };
    },
  };
}

/* ================= command protection (rolling codes / two-phase) =================
   Optional gates from transport.js: window.RollingCodeGate, window.TwoPhaseConfirm.
   The UI keeps its own persisted state and calls a gate only when it exists. */
function rollingEnabled() {
  // По умолчанию ВЫКЛЮЧЕНО: коды включаются только явным тумблером пользователя.
  return S.settings?.security?.rollingCodes === true;
}

function twoPhaseEnabled() {
  return S.settings?.security?.twoPhaseConfirm === true;
}

function rollingGate() {
  return typeof window !== 'undefined' && window.RollingCodeGate ? window.RollingCodeGate : null;
}

/** Authoritative rolling_enabled reported by the HU state (cmd_guard / rolling_state). */
function huRollingEnabledFromState() {
  const st = S.carState || {};
  const cg = st.cmd_guard && typeof st.cmd_guard === 'object' ? st.cmd_guard : null;
  if (cg && typeof cg.rolling_enabled === 'boolean') return cg.rolling_enabled;
  const rs = st.rolling_state && typeof st.rolling_state === 'object' ? st.rolling_state : null;
  if (rs && typeof rs.rolling_enabled === 'boolean') return rs.rolling_enabled;
  if (rs && typeof rs.enabled === 'boolean') return rs.enabled;
  if (typeof st.rolling_enabled === 'boolean') return st.rolling_enabled;
  return null;
}

/** True when the gate still carries tokens while a phone-side disable awaits HU confirmation. */
function rollingAttachAllowed(gate) {
  if (rollingEnabled()) return true;
  try { return !!(gate && typeof gate.shouldAttachTokens === 'function' && gate.shouldAttachTokens()); } catch { return false; }
}

/** 5.52: HU cmd_guard.confirm_mode_enabled is authoritative. Adopt it locally
    (setting + gate flag) without sending set_security back to the HU. */
function onConfirmModeFromHu(enabled, info = {}) {
  if (typeof enabled !== 'boolean') return false;
  const cur = twoPhaseEnabled();
  let changed = false;
  if (cur !== enabled) {
    S.settings.security = { ...(S.settings.security || {}), twoPhaseConfirm: enabled };
    try { save(); } catch { /* ignore */ }
    changed = true;
    const msg = enabled
      ? 'ГУ сообщает: двухфазное подтверждение включено; включено на телефоне'
      : 'ГУ сообщает: двухфазное подтверждение выключено; выключено на телефоне';
    try { addMessage({ action: 'security', ok: true, message: msg, direction: 'in' }); } catch { /* ignore */ }
    try { toast(msg, enabled ? 'warn' : 'ok'); } catch { /* ignore */ }
  }
  try {
    const cg = typeof window !== 'undefined' ? window.CommandConfirmGate : null;
    if (cg && typeof cg.isEnabled === 'function' && !!cg.isEnabled() !== enabled) {
      if (typeof cg.setEnabled === 'function') cg.setEnabled(enabled);
      else if (typeof cg.setTwoPhaseEnabled === 'function') cg.setTwoPhaseEnabled(enabled);
    }
  } catch { /* ignore */ }
  try { syncSecurityHooks(); } catch { /* ignore */ }
  if (changed) { try { render(); } catch { /* ignore */ } }
  return changed;
}

/** Hook called by transport when the HU confirms/rolls back a mode (ACK or live state). */
function onSecurityModeConfirmedByHu(want, info = {}) {
  if (typeof want !== 'boolean') return;
  const cur = rollingEnabled();
  if (cur !== want) {
    S.settings.security = { ...(S.settings.security || {}), rollingCodes: want };
    save();
  }
  if (info && info.rollback) {
    const msg = want
      ? 'ГУ отклонил выключение rolling-кодов: режим оставлен включённым'
      : 'ГУ отклонил включение rolling-кодов: режим выключен';
    addMessage({ action: 'security', ok: false, message: msg, direction: 'in' });
    toast(msg, 'warn');
  }
  try { render(); } catch { /* ignore */ }
}

/** Stable phone identity (hex did) for the HU trust store, if already provisioned. */
function rollingDeviceId() {
  try {
    const id = String(rollingGate()?.deviceId || '').trim().toLowerCase();
    if (id) return id;
  } catch { /* ignore */ }
  try { return String(localStorage.getItem(ROLLING_DEVICE_KEY) || '').trim().toLowerCase(); } catch { return ''; }
}

/** Remaining one-time codes, if a gate or the HU state reports them. */
function rollingRemaining() {
  const numeric = v => {
    const n = Number(v);
    return Number.isFinite(n) && n >= 0 ? n : null;
  };
  const gate = rollingGate();
  if (gate) {
    try {
      if (typeof gate.status === 'function') {
        const s = gate.status();
        const n = numeric(s?.remaining);
        if (n != null) return n;
      }
      for (const k of ['getRemaining', 'getRemainingCodes', 'remaining', 'remainingCodes']) {
        const v = gate[k];
        const n = typeof v === 'function' ? numeric(v.call(gate)) : numeric(v);
        if (n != null) return n;
      }
    } catch { /* ignore */ }
  }
  const bm = brokerManager();
  if (bm) {
    try {
      for (const k of ['getRollingRemaining', 'getRemainingCodes']) {
        if (typeof bm[k] === 'function') {
          const n = numeric(bm[k]());
          if (n != null) return n;
        }
      }
    } catch { /* ignore */ }
  }
  const st = S.carState || {};
  if (Array.isArray(st.rolling_codes)) return st.rolling_codes.length;
  for (const k of ['rolling_remaining', 'rolling_codes_left', 'rolling_left']) {
    const n = numeric(st[k]);
    if (n != null) return n;
  }
  const r = st.rolling;
  if (Array.isArray(r)) return r.length;
  if (r && typeof r === 'object') {
    for (const k of ['remaining', 'left', 'count']) {
      const n = numeric(r[k]);
      if (n != null) return n;
    }
  }
  return null;
}

function setRollingEnabled(on) {
  const enabled = !!on;
  let called = false;
  const gate = rollingGate();
  if (gate && typeof gate.setRollingEnabled === 'function') {
    try {
      // setRollingEnabled(false) always mints a fresh mode_rev + set_security
      // packet; do not call it when the gate already matches the setting
      // (startup reconciliation would otherwise bump mode_rev and drop the packet).
      const cur = typeof gate.isRollingEnabled === 'function' ? !!gate.isRollingEnabled()
        : (typeof gate.enabled === 'boolean' ? gate.enabled : null);
      if (cur !== enabled) gate.setRollingEnabled(enabled);
      called = true;
    } catch { /* ignore */ }
  }
  const bm = brokerManager();
  if (!called && bm && typeof bm.setRollingEnabled === 'function') {
    try { bm.setRollingEnabled(enabled); called = true; } catch { /* ignore */ }
  }
  return called;
}

function setTwoPhaseEnabled(on) {
  const enabled = !!on;
  const targets = [];
  if (typeof window !== 'undefined') {
    if (window.TwoPhaseConfirm) targets.push(window.TwoPhaseConfirm);
    if (window.RollingCodeGate) targets.push(window.RollingCodeGate);
  }
  const bm = brokerManager();
  if (bm) targets.push(bm);
  let called = false;
  const seen = new Set();
  for (const t of targets) {
    if (!t || seen.has(t)) continue;
    seen.add(t);
    // Avoid a redundant setConfirmMode() that would bump mode_rev and emit a
    // discarded set_security packet (startup / after applySecurityMode).
    if (typeof t.confirmMode === 'boolean' && t.confirmMode === enabled) { called = true; continue; }
    for (const m of ['setTwoPhaseEnabled', 'setTwoPhaseConfirm', 'setConfirmMode', 'setConfirmGate']) {
      if (typeof t[m] === 'function') {
        try { t[m](enabled); called = true; } catch { /* ignore */ }
        break;
      }
    }
  }
  if (!called && typeof window !== 'undefined' && window.TwoPhaseConfirm && typeof window.TwoPhaseConfirm.setEnabled === 'function') {
    try { window.TwoPhaseConfirm.setEnabled(enabled); called = true; } catch { /* ignore */ }
  }
  return called;
}

let securityGatesApplied = false;
/** Push the persisted preferences into the gates once per app start. */
function syncSecurityGates() {
  if (securityGatesApplied) return;
  securityGatesApplied = true;
  const gate = rollingGate();
  const wantRolling = rollingEnabled();
  const gateOn = gate
    ? (typeof gate.isRollingEnabled === 'function' ? !!gate.isRollingEnabled()
      : (typeof gate.enabled === 'boolean' ? gate.enabled : null))
    : null;
  const mismatch = !!gate && gateOn !== null && gateOn !== wantRolling;
  if (mismatch) {
    // P1-1/P3-4: gate and settings disagree after the default flip/storage
    // reset. Apply through the durable intent path (set_security is really
    // sent to the HU) instead of dropping the packet locally.
    try { Promise.resolve(applySecurityMode('rolling')).catch(() => {}); } catch { /* ignore */ }
  }
  setRollingEnabled(wantRolling);
  setTwoPhaseEnabled(twoPhaseEnabled());
}

function rollingGateStatus() {
  const gate = rollingGate();
  if (!gate || typeof gate.status !== 'function') return null;
  try { const s = gate.status(); return s && typeof s === 'object' ? s : null; } catch { return null; }
}

function rollingGateStatusText() {
  const s = rollingGateStatus();
  if (!s) return '';
  return [s.uiText, s.warning].filter(Boolean).join(' · ');
}

/** Own rolling device identity for the security card (multi-device HU). */
function rollingDeviceInfo() {
  const s = rollingGateStatus();
  const id = s?.device_id ? String(s.device_id) : '';
  return {
    id,
    short: id ? id.slice(0, 8) : '',
    label: s?.device_label ? String(s.device_label) : '',
    revoked: s?.revoked === true || s?.blocked?.code === 'ROLLING_DEVICE_REVOKED',
    stuck: s?.floorStuck === true,
  };
}

/* 5.52: top-layer confirmation for an already open modal (camera/terminal).
   It does NOT replace #modal-root: closeModal() would stop the camera
   controller and drop the confirmed photo. Requests are queued one by one. */
let ccConfirmActive = null;
let ccConfirmQueue = Promise.resolve();
function _ccConfirmOverlayOpen(info) {
  return new Promise(resolve => {
    const host = (typeof document !== 'undefined') ? (document.body || document.querySelector('#modal-root')) : null;
    if (!host) { resolve(false); return; }
    const action = info?.action || info?.cmd || '';
    const text = info?.message || info?.detail || `Подтвердите выполнение${action ? ' команды «' + actionLabel(action) + '»' : ' команды'}.`;
    const overlay = document.createElement('div');
    overlay.className = 'modal-back cc-confirm-back';
    overlay.style.zIndex = '150';
    overlay.setAttribute('data-cc-confirm', '1');
    overlay.innerHTML = `<div class="modal" role="dialog" aria-modal="true"><h3>${esc('Подтверждение команды')}</h3><p>${esc(text)}</p><div class="modal-actions"><button class="btn ghost" type="button" data-action="ccconfirm:cancel">Отмена</button><button class="btn primary" type="button" data-action="ccconfirm:ok">Подтвердить</button></div></div>`;
    host.appendChild(overlay);
    const settle = ok => {
      if (!ccConfirmActive || ccConfirmActive.overlay !== overlay) return;
      ccConfirmActive = null;
      try { overlay.remove(); } catch { /* ignore */ }
      resolve(!!ok);
    };
    ccConfirmActive = { overlay, resolve: settle };
    overlay.addEventListener('click', e => { if (e.target === overlay) settle(false); });
    const btn = overlay.querySelector('[data-action="ccconfirm:ok"]');
    if (btn && typeof btn.focus === 'function') { try { btn.focus(); } catch { /* ignore */ } }
  });
}
function settleCommandConfirmOverlay(ok) {
  if (ccConfirmActive && typeof ccConfirmActive.resolve === 'function') {
    ccConfirmActive.resolve(!!ok);
    return true;
  }
  return false;
}
function closeCommandConfirmOverlay() { return settleCommandConfirmOverlay(false); }

function commandConfirmDialog(info) {
  const root = typeof document !== 'undefined' ? document.querySelector('#modal-root') : null;
  const action = info?.action || info?.cmd || '';
  const text = info?.message || info?.detail || `Подтвердите выполнение${action ? ' команды «' + actionLabel(action) + '»' : ' команды'}.`;
  // A camera/terminal modal is already open: stack the confirmation above it
  // instead of refusing (confirm_declined) or replacing the camera modal.
  if (root && root.children && root.children.length) {
    const run = () => _ccConfirmOverlayOpen(info);
    const p = ccConfirmQueue.then(run, run);
    ccConfirmQueue = p.then(() => {}, () => {});
    return p;
  }
  return confirmDialog('Подтверждение команды', text, 'Подтвердить');
}

/** True when the gate already tracks this req_id (a retry must not reset attempts). */
function rollingCommandRegistered(gate, reqId) {
  if (!gate || reqId == null) return false;
  try {
    if (typeof gate.commandOutcome === 'function') {
      const o = gate.commandOutcome(reqId);
      if (o && o.state && o.state !== 'unknown') return true;
    }
    if (gate.inflight && gate.inflight[String(reqId)]) return true;
  } catch { /* ignore */ }
  return false;
}

function buildSecurityHooks() {
  return {
    attach: (payload, meta = {}) => {
      const gate = rollingGate();
      if (!gate) return payload;
      const cmd = meta.cmd || payload?.cmd || payload?.action || '';
      // HU contract: rolling fields belong inside the E2E-encrypted params,
      // never on the envelope. attachToken is idempotent per object, so this
      // also prevents consuming a second code after prepareRollingParams().
      const target = payload && payload.params && typeof payload.params === 'object'
        ? payload.params : payload;
      // set_security is HU-exempt from the rolling token: a token-less mode
      // change must not consume a code (the disable path already carries one).
      // Revoke/unblock are exempt too (READ_ONLY_COMMANDS on the gate).
      const cmdName = String(cmd || '').replace(/\./g, '_').toLowerCase();
      const tokenlessCmd = ['rolling_revoke', 'rolling_unblock', 'rolling_device_remove'].includes(cmdName)
        || ['rolling_revoke', 'rolling_unblock', 'rolling_device_remove'].includes(String(target.rolling_cmd || '').toLowerCase());
      const tokenless = target.rolling_tok == null && (target.rolling_cmd === 'set_security' || tokenlessCmd);
      if (rollingAttachAllowed(gate) && !tokenless && target.rolling_tok == null && typeof gate.attachToken === 'function') {
        try { gate.attachToken(cmd, target); } catch { /* transport decides */ }
      }
      // A retry re-publishes the same req_id: never re-register it (would reset attempts).
      if (typeof gate.beginCommand === 'function' && meta.reqId && !rollingCommandRegistered(gate, meta.reqId)) {
        try { gate.beginCommand(meta.reqId, cmd, target); } catch { /* ignore */ }
      }
      return payload;
    },
    check: ack => {
      // Any correlated ACK proves the HU is awake: end «Будим машину…».
      clearPresenceWindow('ack');
      const gate = rollingGate();
      if (!gate || typeof gate.handleAck !== 'function') return null;
      try { gate.handleAck(ack); } catch { /* ignore */ }
      return null;
    },
    confirm: info => commandConfirmDialog(info),
  };
}

let rollingHooksGlobal = false;
let rollingHooksGate = null;
let confirmGateBound = null;
let brokerOpsBound = null;
let rollingTransportHooked = null;

/** Attach app hooks to every optional rolling/confirm gate that exists. */
function syncSecurityHooks() {
  if (typeof window === 'undefined') return;
  try { window.__ccOnSecurityModeConfirmed = onSecurityModeConfirmedByHu; } catch { /* ignore */ }
  try { window.__ccTwoPhaseEnabled = () => twoPhaseEnabled(); } catch { /* ignore */ }
  try { window.__ccOnConfirmModeFromHu = onConfirmModeFromHu; } catch { /* ignore */ }
  const hooks = buildSecurityHooks();
  if (typeof window.setRollingCodeHooks === 'function' && !rollingHooksGlobal) {
    try { window.setRollingCodeHooks(hooks); rollingHooksGlobal = true; } catch { /* ignore */ }
  }
  const gate = rollingGate();
  if (gate && gate !== rollingHooksGate && typeof gate.setRollingCodeHooks === 'function') {
    try { gate.setRollingCodeHooks(hooks); rollingHooksGate = gate; } catch { /* ignore */ }
  }
  if (gate && typeof gate.setBrokerContext === 'function') {
    try {
      const active = activeBrokerItem();
      const usable = typeof window.BrokerManager?.getUsableBrokers === 'function'
        ? window.BrokerManager.getUsableBrokers()
        : brokerItems().filter(b => !brokerIsBlocked(b));
      gate.setBrokerContext({
        brokers: brokerItems(),
        active,
        replacement: usable.find(b => brokerKey(b) !== brokerKey(active)) || null,
      });
    } catch { /* ignore */ }
  }
  const cg = window.CommandConfirmGate;
  if (cg && cg !== confirmGateBound) {
    let bound = false;
    // Prefer explicit confirm-handler aliases (B06 adds setConfirmHandler/onConfirm).
    for (const m of ['setConfirmHandler', 'onConfirm', 'setHandler', 'setConfirmer']) {
      if (typeof cg[m] === 'function') {
        try { cg[m](info => commandConfirmDialog(info)); confirmGateBound = cg; bound = true; } catch { /* ignore */ }
        break;
      }
    }
    // Security alerts go to the non-dismissible banner, never a confirm() dialog.
    if (typeof cg.onSecurityAlert === 'function') {
      try {
        cg.onSecurityAlert(info => {
          latchSecurityAlert({ broker: info?.broker?.name || info?.broker?.host || info?.broker || '' });
          onBrokerManagerChange();
        });
        confirmGateBound = cg;
        bound = true;
      } catch { /* ignore */ }
    }
    // Optional two-phase confirm stays OFF unless the user enabled it.
    if (bound && twoPhaseEnabled() === false) {
      for (const m of ['setConfirmRequired', 'setConfirmEnabled']) {
        if (typeof cg[m] === 'function') { try { cg[m](false); } catch { /* ignore */ } break; }
      }
    }
  }
  if (cg && brokerOpsBound !== cg) {
    // Failover/sync hooks: emergency pause only when no usable backup remains.
    const ops = securityBrokerOps();
    if (ops) {
      try { cg.init({ brokerOps: ops }); brokerOpsBound = cg; } catch { /* ignore */ }
    }
    try { cg.onAlertCleared?.(() => onBrokerManagerChange()); } catch { /* ignore */ }
    try {
      cg.onEmergencyPause?.(alert => {
        latchSecurityAlert({ broker: alert?.broker?.name || alert?.broker?.host || '' });
        onBrokerManagerChange();
      });
    } catch { /* ignore */ }
  }
  const t = currentMqttTransport();
  if (t && typeof t.setAppHooks === 'function') {
    try {
      t.setAppHooks({
        rollingGate: gate,
        // Optional two-phase confirm stays OFF unless the user enabled it.
        confirmGate: twoPhaseEnabled() ? (window.CommandConfirmGate || null) : null,
      });
    } catch { /* ignore */ }
  }
  if (t && t !== rollingTransportHooked && typeof t.setRollingCodeHooks === 'function') {
    try { t.setRollingCodeHooks(hooks); rollingTransportHooked = t; } catch { /* ignore */ }
  }
}

/** Attach the rolling token to a control command before it is sent. */
function prepareRollingParams(action, params, reqId) {
  // DEMO is a local simulated transport: it has no HU/rolling gate/seed and
  // must work standalone without throwing ROLLING_NOT_INIT.
  if (isDemoMode()) return params;
  const gate = rollingGate();
  if (!gate || !rollingAttachAllowed(gate) || typeof gate.attachToken !== 'function') return params;
  const p = { ...(params || {}) };
  if (p.rolling_tok == null) gate.attachToken(action, p);
  // Retry reuses req_id/nonce/token: do not create a second outbox entry.
  if (typeof gate.beginCommand === 'function' && !rollingCommandRegistered(gate, reqId)) {
    gate.beginCommand(reqId, action, p);
  }
  return p;
}

/** Manual retry reuses the req_id of the last unconfirmed attempt with the same action+params. */
function commandReqId(action, params, opts = {}) {
  const key = action + '|' + JSON.stringify(params || {});
  // Reuse the req_id only inside the retry/HU freshness window: after it the
  // HU would treat the press as a new command anyway (or reject it as stale).
  const reuseMs = Math.min(COMMAND_RETRY_TTL_MS, 30000);
  const prev = S.lastCommand && S.lastCommand.key === key && Date.now() - (S.lastCommand.at || 0) < reuseMs
    ? S.lastCommand : null;
  // Every new press gets a NEW req_id: an old (possibly already executed or
  // expired) request must never be replayed. Explicit manual retry passes
  // opts.reqId; there is no automatic re-send.
  return { key, prev, reqId: opts.reqId || uid() };
}

/**
 * Apply the two protection toggles to the real APIs:
 * RollingCodeGate -> set_security / rolling_renew packets, BrokerManager.setSecurityMode,
 * transport.setSecurityMode / syncSecuritySettings. Success only on a confirmed ACK.
 */
async function applySecurityMode(kind = '') {
  const gate = rollingGate();
  const wantRolling = rollingEnabled();
  const wantConfirm = twoPhaseEnabled();
  let gateOut = null;
  if (gate) {
    try {
      if (kind === 'rolling' && typeof gate.setRollingEnabled === 'function') {
        gateOut = gate.setRollingEnabled(wantRolling);
      } else if (kind === 'twophase' && typeof gate.setConfirmMode === 'function') {
        gateOut = gate.setConfirmMode(wantConfirm);
      } else {
        if (typeof gate.setRollingEnabled === 'function') {
          const r = gate.setRollingEnabled(wantRolling);
          if (r?.set_security) gateOut = r;
        }
        if (gate.confirmMode !== wantConfirm && typeof gate.setConfirmMode === 'function') gateOut = gate.setConfirmMode(wantConfirm);
      }
    } catch { /* ignore */ }
  }
  setTwoPhaseEnabled(wantConfirm);
  // mode_rev is an int on the HU (RollingCodeGate reads optInt): an epoch in
  // ms (1.79e12) overflows to a negative int and the toggle can never apply.
  const INT32_SAFE_REV = 2147483000;
  const clampRev = v => Math.max(0, Math.min(INT32_SAFE_REV, Math.floor(Number(v) || 0)));
  const nextRev = base => clampRev(Math.max(Number(base) || 0, 0) + 1);
  // 5.54: the fallback set_security packet is built BEFORE the offline branch,
  // so the durable intent is queued even when the gate returned no packet
  // (device revoked / rolling already enabled locally while the HU has it OFF).
  // mode_rev never goes below the known HU revision + 1 (stale_mode_rev).
  let huModeRev = NaN;
  try {
    const cg = S.carState?.cmd_guard && typeof S.carState.cmd_guard === 'object' ? S.carState.cmd_guard : null;
    const rs = S.carState?.rolling_state && typeof S.carState.rolling_state === 'object' ? S.carState.rolling_state : null;
    const rawRev = cg?.mode_rev ?? rs?.mode_rev;
    if (rawRev != null && Number.isFinite(Number(rawRev))) huModeRev = Number(rawRev);
  } catch { /* ignore */ }
  const revBaseOf = () => {
    let base = Number(gate?.modeRev) || 0;
    if (Number.isFinite(huModeRev) && huModeRev > base) base = huModeRev;
    try {
      const t0 = currentMqttTransport();
      const tr = t0 && typeof t0._securityRevBase === 'function' ? Number(t0._securityRevBase()) : NaN;
      if (Number.isFinite(tr) && tr > base) base = tr;
    } catch { /* ignore */ }
    return base;
  };
  // P0: after rolling was disabled the HU rejects rolling_renew with "disabled",
  // so enabling must apply set_security FIRST and only renew once it is confirmed.
  let renewPkt = gateOut?.rolling_renew || null;
  let setPkt = gateOut?.set_security || null;
  const buildFallbackSet = () => ({
    cmd: 'set_security', action: 'set_security',
    params: { rolling_cmd: 'set_security', rolling_enabled: true, confirm_mode_enabled: wantConfirm, mode_rev: nextRev(revBaseOf()), ts: Date.now() },
    skipToken: true,
  });
  if (kind === 'rolling' && wantRolling && gate) {
    if (!setPkt) setPkt = buildFallbackSet();
    if (!renewPkt && gate.pendingRenew && typeof gate.prepareRenew === 'function') {
      try { renewPkt = gate.prepareRenew({ force: false }); } catch { /* ignore */ }
    }
  }
  if (kind === 'rolling' && !wantRolling && gate && !setPkt) {
    // The gate already had rolling disabled (setRollingEnabled returns no
    // packet): still tell the HU, otherwise its bigger mode_rev silently keeps
    // the old mode. Tokenless on purpose - there is no valid token left.
    setPkt = {
      cmd: 'set_security', action: 'set_security',
      params: { rolling_cmd: 'set_security', rolling_enabled: false, confirm_mode_enabled: wantConfirm, mode_rev: nextRev(revBaseOf()), ts: Date.now() },
      skipToken: true,
    };
  }
  // Disabling rolling codes never rotates them: drop any renew packet.
  if (kind === 'rolling' && !wantRolling) renewPkt = null;
  const revokedNow = () => {
    try { return !!(gate && gate._blocked && gate._blocked.code === 'ROLLING_DEVICE_REVOKED'); } catch { return false; }
  };
  const revokedMsg = 'Устройство отозвано на ГУ: подключитесь к машине и нажмите «Переподключить устройство»';
  if (!manager || !S.connected) {
    // 5.54: an offline toggle while the device is revoked must not look like a
    // queued success: the HU still refuses our slot until rolling_unblock lands.
    if (kind === 'rolling' && wantRolling && gate && (revokedNow() || gateOut?.revoked === true)) {
      return { ok: false, confirmed: false, pending: false, revoked: true, message: revokedMsg };
    }
    // Durable toggle intent: unlike a control command, set_security may be
    // retried and must survive a sleeping HU (it is resent on reconnect/wake).
    let queued = false;
    const pp = setPkt?.params || gateOut?.set_security?.params;
    if (pp && (typeof pp.rolling_enabled === 'boolean' || typeof pp.confirm_mode_enabled === 'boolean')) {
      const want = {
        rolling_enabled: typeof pp.rolling_enabled === 'boolean' ? pp.rolling_enabled : undefined,
        confirm_mode_enabled: typeof pp.confirm_mode_enabled === 'boolean' ? pp.confirm_mode_enabled : undefined,
      };
      const t = currentMqttTransport();
      try {
        if (t && typeof t.setSecurityIntent === 'function') {
          Promise.resolve(t.setSecurityIntent(want, { modeRev: pp.mode_rev, wait: false })).catch(() => {});
          queued = true;
        } else {
          localStorage.setItem('changan.security.intent.v1', JSON.stringify({
            ...want, mode_rev: Number(pp.mode_rev) || null, createdAt: Date.now(), attempts: 0,
          }));
          queued = true;
        }
      } catch { /* storage unavailable: local state only */ }
    }
    return {
      ok: true, confirmed: false, pending: true, local: !!gateOut, queued,
      message: queued ? 'Сохранено: ГУ получит режим при подключении'
        : (gateOut ? 'Сохранено в приложении, ГУ не уведомлён (нет связи)' : 'Сохранено в приложении'),
    };
  }
  const sendGate = async (pkt, reqId = uid()) => {
    const cmd = pkt?.cmd || pkt?.action;
    if (!cmd || !manager) return null;
    try {
      const r = await manager.send(cmd, pkt.params || {}, reqId);
      return { ...r, cmd };
    } catch (e) {
      // A transport error (no live leg, BLE unsupported...) must reach the
      // toggle handler as a result, not as an unhandled rejection.
      return { ok: false, confirmed: false, pending: false, cmd, message: e?.message || String(e) };
    }
  };
  const noteModeRev = ack => {
    try {
      const v = ack?.mode_rev ?? ack?.raw?.mode_rev ?? ack?.state?.mode_rev;
      if (v != null && typeof gate?.noteHuModeRev === 'function') gate.noteHuModeRev(clampRev(v));
    } catch { /* ignore */ }
  };
  // stale_mode_rev / stale_rev: the HU knows a newer revision (app data was
  // reset, or the HU itself bumped mode_rev while offline). Adopt it and retry.
  const staleRevOf = r => {
    if (!r || r.ok !== false) return NaN;
    const text = String(r.error || r.message || r.raw?.error || r.raw?.message || '');
    if (!/stale_(mode_)?rev/i.test(text)) return NaN;
    const known = Number(r?.mode_rev ?? r?.raw?.mode_rev ?? r?.state?.mode_rev ?? r?.state?.cmd_guard?.mode_rev);
    return Number.isFinite(known) ? known : NaN;
  };
  const sendSetSecurity = async pkt => {
    // Prefer the transport's durable intent: it verifies the ACK reports the
    // requested rolling_enabled, bumps mode_rev on stale_mode_rev and keeps
    // retrying (reconnect/resume/wake) until confirmed.
    const t = currentMqttTransport();
    const pp = pkt?.params || {};
    if (t && typeof t.setSecurityIntent === 'function'
      && (typeof pp.rolling_enabled === 'boolean' || typeof pp.confirm_mode_enabled === 'boolean')) {
      try {
        const r = await t.setSecurityIntent({
          rolling_enabled: typeof pp.rolling_enabled === 'boolean' ? pp.rolling_enabled : undefined,
          confirm_mode_enabled: typeof pp.confirm_mode_enabled === 'boolean' ? pp.confirm_mode_enabled : undefined,
        }, { modeRev: pp.mode_rev });
        if (r) return { ...r, cmd: pkt?.cmd || pkt?.action || 'set_security' };
      } catch { /* fall back to the one-shot path */ }
    }
    let r = await sendGate(pkt);
    noteModeRev(r);
    const known = staleRevOf(r);
    if (Number.isFinite(known)) {
      r = await sendGate({ ...pkt, params: { ...(pkt.params || {}), mode_rev: nextRev(known), ts: Date.now() } });
      noteModeRev(r);
    }
    return r;
  };
  const resultOf = (r, pendingText) => ({
    ok: r?.ok !== false,
    confirmed: r?.confirmed === true,
    pending: r?.ok !== false && r?.confirmed !== true,
    terminal: r?.terminal === true,
    error: r?.error || '',
    message: r?.confirmed === true
      ? (r?.message || 'Режим защиты подтверждён ГУ')
      : (r?.message || pendingText || 'Режим защиты отправлен, ждём подтверждения ГУ'),
  });

  // 5.54: enabling on a device the HU still has revoked: lift the revocation
  // with rolling_unblock first (tokenless E2E), wait for the HU ACK, clear the
  // local block and only then enable locally -> set_security -> rolling_provision.
  if (kind === 'rolling' && wantRolling && gate && (revokedNow() || gateOut?.revoked === true)) {
    const t = currentMqttTransport();
    if (!t || typeof t.sendRollingUnblock !== 'function') {
      return { ok: false, confirmed: false, pending: false, revoked: true, message: revokedMsg };
    }
    let dev = '';
    try { dev = gate.deviceId || (typeof gate._ensureDeviceId === 'function' ? gate._ensureDeviceId() : ''); } catch { dev = ''; }
    let ur = null;
    try { ur = await t.sendRollingUnblock(dev); } catch (e) { ur = { ok: false, message: e?.message || String(e) }; }
    if (!ur || ur.ok === false) {
      return { ok: false, confirmed: false, pending: false, revoked: true, error: ur?.error || '', message: ur?.message || 'ГУ не снял блокировку устройства' };
    }
    if (ur.confirmed !== true) {
      return { ok: true, confirmed: false, pending: true, message: 'ГУ не подтвердил разблокировку устройства; повторите' };
    }
    try { gate._clearDeviceRevoked?.('unblock_ack'); } catch { /* ignore */ }
    // Adopt the HU mode_rev from the live state before minting the new one so
    // set_security carries rev >= HU+1 (no stale_mode_rev round-trip).
    try {
      if (Number.isFinite(huModeRev)) {
        if (typeof gate.noteHuModeRev === 'function') gate.noteHuModeRev(clampRev(huModeRev));
        if (typeof t._noteSecurityModeRev === 'function') t._noteSecurityModeRev(clampRev(huModeRev));
      }
    } catch { /* ignore */ }
    // Now enable locally for real (the first call was refused while revoked).
    try { const r = gate.setRollingEnabled(true); if (r) gateOut = r; } catch { /* ignore */ }
    setPkt = gateOut?.set_security || buildFallbackSet();
    renewPkt = gateOut?.rolling_renew || null;
    if (!renewPkt && gate.pendingRenew && typeof gate.prepareRenew === 'function') {
      try { renewPkt = gate.prepareRenew({ force: false }); } catch { /* ignore */ }
    }
  }
  if (setPkt && renewPkt) {
    const r = await sendSetSecurity(setPkt);
    if (!r) return { ok: false, confirmed: false, pending: false, message: 'set_security не отправлен' };
    if (r.ok === false) return { ok: false, confirmed: false, pending: false, terminal: r.terminal === true, error: r.error || '', message: r.message || r.raw?.error || 'ГУ отклонил режим защиты' };
    if (r.confirmed !== true) return { ok: true, confirmed: false, pending: true, terminal: r.terminal === true, message: r.message || 'Режим защиты отправлен, ждём ACK ГУ' };
    if (revokedNow()) return { ok: false, confirmed: false, pending: false, revoked: true, message: 'Устройство отозвано на ГУ: коды не выданы' };
    // set_security is confirmed: ask the HU for the double-buffer list when it
    // supports rolling_provision; only otherwise send the phone-generated renew.
    const t = currentMqttTransport();
    let provisioned = false;
    if (t && typeof t._maybeProvisionRolling === 'function') {
      try { provisioned = t._maybeProvisionRolling(true, 0, true) === true; } catch { provisioned = false; }
    }
    if (provisioned) {
      return { ok: true, confirmed: false, pending: true, message: 'Включение подтверждено ГУ: запрошены rolling-коды' };
    }
    if (revokedNow()) return { ok: false, confirmed: false, pending: false, revoked: true, message: 'Устройство отозвано на ГУ: коды не выданы' };
    const renewReqId = uid();
    try { gate?.markRenewSent?.(renewReqId); } catch { /* ignore */ }
    const rr = await sendGate(renewPkt, renewReqId);
    if (!rr) return { ok: false, confirmed: false, pending: false, message: 'Обновление кодов не отправлено' };
    if (rr.ok === false) {
      return { ok: false, confirmed: false, pending: false, message: rr.message || rr.raw?.error || 'ГУ отклонил обновление кодов' };
    }
    if (rr.confirmed !== true) return { ok: true, confirmed: false, pending: true, message: rr.message || 'Обновление кодов отправлено, ждём ACK ГУ' };
    // The transport ACK hook may have adopted the epoch already; only feed the
    // ACK to the gate while the renewal is still pending (avoid a false alert).
    try { if (gate?.pendingRenew) gate.onRenewAck(rr.raw || rr); } catch { /* ignore */ }
    return { ok: true, confirmed: true, message: 'Rolling-коды включены и подтверждены ГУ' };
  }
  if (renewPkt) {
    const r = await sendGate(renewPkt);
    if (!r || r.ok === false) return { ok: false, confirmed: false, pending: false, message: r?.message || 'Обновление кодов не отправлено' };
    if (r.confirmed !== true) return { ok: true, confirmed: false, pending: true, message: r.message || 'Обновление кодов отправлено, ждём ACK ГУ' };
    try { gate?.markRenewSent?.(r.reqId); } catch { /* ignore */ }
  }
  if (setPkt) {
    const r = await sendSetSecurity(setPkt);
    if (kind === 'rolling' && wantRolling && gate) {
      // 5.54: no false "confirmed: rolling enabled" without codes: the HU may
      // have confirmed the mode but no rolling_provision/rolling_renew was sent
      // (e.g. the device is still revoked or the provision request failed).
      if (r && r.ok !== false && r.confirmed === true) {
        const t = currentMqttTransport();
        let provisioned = false;
        if (t && typeof t._maybeProvisionRolling === 'function') {
          try { provisioned = t._maybeProvisionRolling(true, 0, true, true) === true; } catch { provisioned = false; }
        }
        if (provisioned) return { ok: true, confirmed: false, pending: true, message: 'Включение подтверждено ГУ: запрошены rolling-коды' };
        if (revokedNow()) return { ok: false, confirmed: false, pending: false, revoked: true, message: 'Устройство отозвано на ГУ: коды не выданы' };
        return { ok: true, confirmed: false, pending: true, message: 'Режим включён на ГУ, но rolling-коды не запрошены; повторите' };
      }
    }
    return resultOf(r);
  }
  const mode = { rolling_enabled: wantRolling, confirm_mode_enabled: wantConfirm, ts: Date.now() };
  const bm = brokerManager();
  if (bm && typeof bm.setSecurityMode === 'function') {
    try {
      const r = await bm.setSecurityMode(mode);
      return { ok: r?.ok !== false, confirmed: r?.confirmed === true, pending: r?.ok !== false && r?.confirmed !== true, message: r?.message || 'Режим защиты отправлен через BrokerManager' };
    } catch (e) { return { ok: false, confirmed: false, pending: false, message: e.message }; }
  }
  const t = currentMqttTransport();
  for (const m of ['setSecurityMode', 'syncSecuritySettings']) {
    if (t && typeof t[m] === 'function') {
      try {
        const r = await t[m](mode);
        return { ok: r?.ok !== false, confirmed: r?.confirmed === true, pending: r?.ok !== false && r?.confirmed !== true, message: r?.message || 'Режим защиты отправлен на ГУ' };
      } catch (e) { return { ok: false, confirmed: false, pending: false, message: e.message }; }
    }
  }
  // Last remote path: the HU's tokenless set_security control command.
  if (manager) {
    try {
      // HU requires the monotonic revision: gate.modeRev when known, else the
      // next safe int (never Date.now(): it overflows the HU's int mode_rev).
      const rev = Number(gate?.modeRev);
      const modeRev = Number.isFinite(rev) && rev >= 0 ? clampRev(rev) : nextRev(gate?.modeRev);
      const mkParams = rv => ({ rolling_cmd: 'set_security', rolling_enabled: wantRolling, confirm_mode_enabled: wantConfirm, mode_rev: rv, ts: Date.now() });
      let r = await manager.send('set_security', mkParams(modeRev), uid());
      noteModeRev(r);
      const known = staleRevOf(r);
      if (Number.isFinite(known)) {
        r = await manager.send('set_security', mkParams(nextRev(known)), uid());
        noteModeRev(r);
      }
      return { ok: r?.ok !== false, confirmed: r?.confirmed === true, pending: r?.ok !== false && r?.confirmed !== true, message: r?.message || 'Режим защиты отправлен на ГУ' };
    } catch (e) { return { ok: false, confirmed: false, pending: false, message: e.message }; }
  }
  return { ok: true, confirmed: false, pending: true, local: true, message: 'Сохранено в приложении: API ГУ недоступен' };
}

function toastSecurityMode(res) {
  if (!res || res.ok === false) { toast(res?.message || 'Не удалось применить режим защиты', 'bad'); return; }
  if (res.confirmed === true) { toast(res.message || 'Режим защиты подтверждён ГУ', 'ok'); return; }
  toast('Ожидание подтверждения: ' + (res.message || 'ГУ не ответил'), 'warn');
}

/** One line near the broker/E2E status: what protects commands right now. */
function protectionModeText() {
  const e2e = e2eInfo();
  const rolling = rollingEnabled();
  const twoPhase = twoPhaseEnabled();
  const rem = rolling ? rollingRemaining() : null;
  const e2eWord = e2e.on ? 'E2E'
    : e2e.status === 'inactive' ? 'без E2E'
      : e2e.status === 'unsupported' ? 'E2E недоступен'
        : 'E2E не подтверждён';
  let text;
  if (e2e.on && rolling) text = `E2E + rolling-коды${rem != null ? ` (осталось ${rem})` : ''}`;
  else if (e2e.on) text = 'E2E (rolling-коды отключены)';
  else if (rolling) text = `${e2eWord} + rolling-коды${rem != null ? ` (осталось ${rem})` : ''}`;
  else text = `${e2eWord}: только HMAC-подпись`;
  return `Защита команд: ${text}${twoPhase ? ' + двухфазное подтверждение' : ''}`;
}

/** «Переключить коды на другие»: one explicit rotation, hint while rolling is off. */
function rollingRotateButtonHtml(rolling, hasDevice) {
  if (!hasDevice) return '';
  const hint = rolling ? 'Сменить активный список кодов на резервный' : 'Включите rolling-коды';
  return `<div class="row" style="gap:8px;margin-top:10px;flex-wrap:wrap">
      <button class="btn ghost sm" data-action="security:rotate-codes" title="${hint}">Переключить коды на другие</button>
    </div>`;
}

function securityCardHtml() {
  const rolling = rollingEnabled();
  const twoPhase = twoPhaseEnabled();
  const rem = rolling ? rollingRemaining() : null;
  const gateText = rollingGateStatusText();
  const gateSt = rollingGateStatus();
  const disablePending = !!(gateSt && gateSt.disablePending);
  const huRolling = huRollingEnabledFromState();
  const dev = rollingDeviceInfo();
  return `<div class="card" style="margin-bottom:12px">
    <div class="card-title">Защита команд</div>
    <div class="card-sub">${esc(protectionModeText())}</div>
    ${gateText ? `<div class="tiny muted" style="margin-top:4px">${esc(gateText)}</div>` : ''}
    ${disablePending ? `<div class="small" style="margin-top:4px;color:#f0b429">Ждём подтверждения ГУ: коды ещё используются.</div>` : ''}
    ${(!rolling && huRolling === true) ? `<div class="small" style="margin-top:4px;color:#ff6b6b;font-weight:600">ГУ всё ещё требует rolling-коды. Выключите или сбросьте.</div>
      <div class="row" style="margin-top:8px"><button class="btn primary sm" data-action="security:hu-disable-rolling">Выключить rolling-коды на ГУ</button></div>` : ''}
    ${dev.id ? `<div class="small" style="margin-top:6px">Устройство: <b style="font-family:ui-monospace,Consolas,monospace">${esc(dev.short)}</b>${dev.label ? ` · ${esc(dev.label)}` : ''}</div>` : ''}
    ${(dev.revoked || dev.stuck) ? `<div class="small" style="margin-top:4px;color:#ff6b6b;font-weight:600">${dev.revoked ? 'Устройство отозвано на ГУ.' : 'ГУ не принимает эпоху кодов.'}</div>
    <div class="row" style="margin-top:8px"><button class="btn primary sm" data-action="security:reconnect-device">${dev.revoked ? 'Переподключить устройство' : 'Повторить обновление кодов'}</button></div>` : ''}
    <div class="switch-row">
      <div class="txt"><div class="t">Rolling-коды</div><div class="s">${rolling ? (rem != null ? `осталось ${rem}` : 'включены') : 'выключены'}</div></div>
      <div class="switch ${rolling ? 'on' : ''}" data-action="security:rolling" role="switch" aria-checked="${rolling}" tabindex="0" title="${rolling ? 'Отключить rolling-коды' : 'Включить rolling-коды'}"></div>
    </div>
    ${rollingRotateButtonHtml(rolling, !!dev.id)}
    <div class="hr"></div>
    <div class="switch-row">
      <div class="txt"><div class="t">Двухфазное подтверждение</div><div class="s">Экспериментально</div></div>
      <div class="switch ${twoPhase ? 'on' : ''}" data-action="security:twophase" role="switch" aria-checked="${twoPhase}" tabindex="0" title="${twoPhase ? 'Выключить двухфазное подтверждение' : 'Включить двухфазное подтверждение'}"></div>
    </div>
    <div class="hr"></div>
    <div class="bold small">Сброс безопасности</div>
    <button class="btn danger sm" data-action="security:reset" style="margin-top:8px">${icon('shield')} Сбросить безопасность</button>
    <div class="hr"></div>
    <div class="bold small">Сброс rolling-кодов</div>
    <button class="btn danger sm" data-action="security:reset-rolling" style="margin-top:8px">${icon('shield')} Сбросить rolling-коды</button>
  </div>`;
}

/**
 * «Сбросить rolling-коды»: self-unblock (if blocked), reliable reset_security,
 * reliable disable via set_security:false, local cleanup. Offline/asleep actions
 * are persisted and retried until the HU confirms; the preserved seed keeps
 * normal commands working until a disable is confirmed.
 */
async function resetRollingFromPhone() {
  const ok = await confirmDialog('Сбросить rolling-коды?',
    'Телефон и ГУ выключат rolling-коды и разблокируют устройство.',
    'Сбросить', true);
  if (!ok) return { ok: false, cancelled: true };
  const w = typeof window !== 'undefined' ? window : {};
  const gate = rollingGate();
  const t = currentMqttTransport();
  const dev = rollingDeviceId();
  const online = !!(manager && S.connected);
  let unblockConfirmed = false;
  if (online && dev && t && typeof t.sendRollingUnblock === 'function') {
    try {
      const ur = await t.sendRollingUnblock(dev);
      unblockConfirmed = ur?.confirmed === true || ur?.ok === true;
    } catch { /* queued below */ }
  }
  let resetRes = null;
  try {
    if (manager && typeof manager.resetSecurity === 'function') {
      resetRes = await manager.resetSecurity({ notifyHu: true });
    } else if (w.BrokerManager && typeof w.BrokerManager.resetSecurity === 'function') {
      resetRes = await w.BrokerManager.resetSecurity({ notifyHu: true });
    }
  } catch (e) { resetRes = { ok: false, message: e?.message || String(e) }; }
  if (t && typeof t.queueResetSecurity === 'function') {
    const pendingReset = resetRes?.confirmed !== true || (!!dev && !unblockConfirmed);
    if (pendingReset) t.queueResetSecurity({ needUnblock: !!dev && !unblockConfirmed, device: dev });
  }
  if (gate && dev) {
    // The reset request (persisted when offline) will unblock this device on the HU;
    // clear the local stale block so a later enable can provision again.
    try { gate._clearDeviceRevoked?.('reset_rolling_ui'); } catch { /* ignore */ }
  }
  S.settings.security = { ...(S.settings.security || {}), rollingCodes: false };
  save();
  const dis = await applySecurityMode('rolling');
  if (gate && dis && (dis.confirmed === true || dis.terminal === true)) {
    try { if (gate.isDisablePending?.()) gate.confirmRollingDisabled?.('reset_ui'); } catch { /* ignore */ }
  }
  try { gate?.clearSecurityState?.(); } catch { /* ignore */ }
  try { w.RollingCodeGate?.clearSecurityState?.(); } catch { /* ignore */ }
  const confirmed = dis?.confirmed === true || resetRes?.confirmed === true;
  const failed = dis?.ok === false || resetRes?.ok === false;
  const msg = confirmed
    ? 'Rolling-коды сброшены: ГУ подтвердил выключение и сброс'
    : failed
      ? ('Сброс rolling-кодов не применён: ' + (dis?.message || resetRes?.message || 'ГУ отклонил'))
      : 'Сброс rolling-кодов запрошен: ожидание подтверждения ГУ';
  addMessage({ action: 'security', ok: confirmed ? true : (failed ? false : null), message: msg, direction: 'out' });
  toast(msg, confirmed ? 'ok' : (failed ? 'bad' : 'warn'));
  render();
  return { ok: !failed, confirmed, disable: dis, reset: resetRes };
}

/** Turn rolling OFF on the HU when the phone toggle is already OFF (desync). */
async function disableRollingOnHuFromUi() {
  S.settings.security = { ...(S.settings.security || {}), rollingCodes: false };
  save();
  const result = await applySecurityMode('rolling');
  const okRes = result?.ok !== false;
  addMessage({
    action: 'security', ok: result?.confirmed === true ? true : (okRes ? null : false),
    message: `Выключение rolling-кодов на ГУ${result?.message ? ': ' + result.message : ''}`, direction: 'out',
  });
  toastSecurityMode(result);
  render();
  return result;
}

/**
 * «Переключить коды на другие»: explicit rotation through the transport
 * (rolling_provision rotate:true -> HU promotes the standby list and issues a
 * new reserve). Success only from the ACK with active/standby epoch.
 */
async function rotateRollingFromUi() {
  if (!rollingEnabled()) {
    toast('Включите rolling-коды', 'warn');
    return { ok: false, disabled: true };
  }
  const t = currentMqttTransport();
  if (!t || typeof t.rotateRollingNow !== 'function') {
    toast('Нет связи с ГУ: смена кодов недоступна', 'warn');
    return { ok: false, unavailable: true };
  }
  toast('Запрошена смена кодов', 'warn');
  let res;
  try { res = await t.rotateRollingNow(); }
  catch (e) {
    const msg = e && e.message ? e.message : String(e);
    toast('Не удалось сменить коды: ' + msg, 'bad');
    return { ok: false, message: msg };
  }
  if (res && res.ok) {
    const active = res.active_epoch != null ? res.active_epoch : '?';
    const standby = res.standby_epoch != null ? res.standby_epoch : '—';
    toast(`Коды сменены: активная эпоха ${active}, резерв ${standby}`, 'ok');
  } else if (res && res.disabled) {
    toast('Включите rolling-коды', 'warn');
  } else {
    toast('Смена кодов не подтверждена: ' + ((res && res.message) || 'ГУ не ответил'), 'warn');
  }
  render();
  return res;
}

/* ================= broker security alert (quarantine / spoof attempt) =================
   Latched, non-dismissible alert. Sources: st.security (HU), the BrokerManager
   securityAlert API and quarantine flags in the broker list. It clears only when the
   phone-side BrokerManager reports a trusted active broker on a list synced to the HU. */
function brokerTrusted(b) {
  if (!b || typeof b !== 'object') return false;
  if (b.quarantined === true || b.untrusted === true) return false;
  if (b.trusted === false) return false;
  const st = String(b.status || '').toLowerCase();
  return !['quarantined', 'untrusted', 'blocked', 'compromised'].includes(st);
}

function brokerManagerStatus() {
  const bm = brokerManager();
  if (!bm || typeof bm.getStatus !== 'function') return null;
  try { const s = bm.getStatus(); return s && typeof s === 'object' ? s : null; } catch { return null; }
}

function blockedBrokers() {
  const bm = brokerManager();
  if (bm) {
    try { const list = bm.getBlockedBrokers(); if (Array.isArray(list)) return list; } catch { /* ignore */ }
  }
  const status = brokerManagerStatus();
  return Array.isArray(status?.blocked) ? status.blocked : [];
}

function brokerIsBlocked(b) {
  if (!b) return false;
  if (!brokerTrusted(b)) return true;
  // Case-insensitive (like sameBroker in brokers.js): a blocked id/host in
  // another case must still be recognized by the UI (quarantine reset offer).
  const id = String(b.id || '').trim().toLowerCase();
  const host = String(b.host || '').trim().toLowerCase();
  return blockedBrokers().some(x => {
    const xid = String(x?.id || '').trim().toLowerCase();
    const xhost = String(x?.host || '').trim().toLowerCase();
    return (!!xid && (xid === id || xid === host)) || (!!xhost && xhost === host);
  });
}

function anyBrokerBlocked() {
  if (blockedBrokers().length) return true;
  if (brokerItems().some(b => !brokerTrusted(b))) return true;
  const active = activeBrokerItem();
  return !!active && !brokerTrusted(active);
}

function brokerEpoch() {
  const bm = brokerManager();
  if (!bm) return 0;
  try {
    const epoch = Number(brokerManagerStatus()?.epoch);
    if (Number.isFinite(epoch)) return epoch;
    if (typeof bm.getBrokersEpoch === 'function') return Number(bm.getBrokersEpoch()) || 0;
    if (bm.epoch != null) return Number(bm.epoch) || 0;
  } catch { /* ignore */ }
  return 0;
}

/** HU-reported broker list version (canonical: broker_list_version/brokers_version). */
function huBrokerListVersion() {
  const st = S.carState || {};
  for (const k of ['broker_list_version', 'brokers_version', 'broker_version', 'brokers_epoch']) {
    const n = Number(st[k]);
    if (Number.isFinite(n) && n > 0) return n;
  }
  const hb = st.broker;
  if (hb && typeof hb === 'object') {
    for (const k of ['list_version', 'version', 'epoch']) {
      const n = Number(hb[k]);
      if (Number.isFinite(n) && n > 0) return n;
    }
  }
  return 0;
}

function huBrokerAck() {
  try {
    const raw = localStorage.getItem('changan_brokers_acked_v1');
    if (!raw) return null;
    const j = JSON.parse(raw);
    return j && typeof j === 'object' ? j : null;
  } catch { return null; }
}

function brokerListHash(list) {
  // Must match brokersHash() in brokers.js byte for byte: the persisted ACK
  // hash is compared against it. Delegate instead of keeping a second copy:
  // the quarantine set (blocked_ids) is part of the synced identity.
  return brokersHash(list);
}

function huSecurityAlert() {
  const st = S.carState || {};
  // Canonical HU state: security_alert {active, broker, reason, emergency, ...}
  const sa = st.security_alert;
  if (sa && typeof sa === 'object' && !Array.isArray(sa)) {
    const active = sa.active === true || (sa.active !== false && (sa.broker || sa.brokers || sa.emergency === true));
    if (active) {
      const list = Array.isArray(sa.brokers) ? sa.brokers : (sa.broker ? [sa.broker] : []);
      const name = list.map(b => typeof b === 'string' ? b : (b?.name || b?.host || b?.id || '')).filter(Boolean).join(', ');
      return {
        active: true, broker: name || String(sa.broker || sa.name || ''),
        reason: String(sa.reason || sa.message || ''), schema: true, kind: 'alert',
        ts: Number(sa.ts ?? sa.at ?? sa.updated_at ?? 0) || 0,
      };
    }
  } else if (sa === true) {
    return { active: true, broker: String(st.security_alert_broker || ''), schema: true, kind: 'alert', ts: Number(st.security_alert_ts ?? 0) || 0 };
  } else if (typeof sa === 'string' && sa) {
    return { active: true, broker: sa, schema: true, kind: 'alert', ts: Number(st.security_alert_ts ?? 0) || 0 };
  }
  const quarantined = Array.isArray(st.quarantined_brokers) ? st.quarantined_brokers : [];
  if (quarantined.length) {
    const name = quarantined.map(b => typeof b === 'string' ? b : (b?.name || b?.host || b?.id || '')).filter(Boolean).join(', ');
    const qTs = quarantined.reduce((m, b) => Math.max(m, Number(b?.at ?? b?.ts ?? 0) || 0), 0);
    // Never use the whole-state timestamp here: state is rebuilt every few
    // seconds, so it is always "fresh" and an old quarantine list would never
    // be suppressed after an explicit reset. Use the event time: the newest
    // quarantine entry, else the alert timestamp. Without any timestamp the
    // list is not suppressed (a new alert must never be hidden).
    const alertTs = Number(st.security_alert_ts ?? st.security_alert?.ts ?? st.security_alert?.at ?? 0) || 0;
    return { active: true, broker: name, reason: 'quarantined', schema: true, kind: 'quarantined', ts: qTs || alertTs };
  }
  // Legacy shapes kept for older HU builds (no timestamp: never auto-suppressed).
  const sec = st.security;
  if (sec === true) return { active: true, broker: '', kind: 'legacy', ts: 0 };
  if (typeof sec === 'string' && sec) return { active: true, broker: '', kind: 'legacy', ts: 0 };
  if (sec && typeof sec === 'object') {
    const active = sec.alert === true || sec.quarantined === true || sec.untrusted === true;
    if (active) return { active: true, broker: String(sec.broker || sec.brokerName || sec.name || ''), kind: 'legacy', ts: 0 };
  }
  const b = st.broker;
  if (b && typeof b === 'object' && (b.quarantined === true || b.untrusted === true || b.trusted === false)) {
    return { active: true, broker: String(b.name || b.host || ''), kind: 'legacy', ts: 0 };
  }
  return { active: false, broker: '', kind: 'none', ts: 0 };
}

/**
 * An old HU state must not re-raise an alert the user just reset before the HU
 * confirms it. New alerts (ts >= reset time) are never suppressed; without a
 * timestamp an old copy is indistinguishable from a live alert, so keep it.
 */
function huSecurityAlertStale(info) {
  const resetAt = Number(S.securityResetAt || 0);
  if (!resetAt || !info || info.active !== true) return false;
  const ts = Number(info.ts || 0);
  if (!(ts > 0) || ts >= resetAt) return false;
  if (info.kind === 'quarantined') return true;
  if (info.kind === 'alert') return /rolling|epoch|rollback/i.test(String(info.reason || ''));
  return false;
}

function managerSecurityAlert() {
  const bm = brokerManager();
  if (!bm) return { active: false, broker: '' };
  try {
    const v = typeof bm.getSecurityAlert === 'function' ? bm.getSecurityAlert() : bm.securityAlert;
    if (v === true) return { active: true, broker: '' };
    if (typeof v === 'string' && v) return { active: true, broker: v };
    if (v && typeof v === 'object') {
      const b = v.broker;
      const name = (b && (b.name || b.host || b.id)) || (typeof b === 'string' ? b : '') || v.name || v.host || '';
      return { active: true, broker: String(name), reason: String(v.reason || '') };
    }
  } catch { /* ignore */ }
  const blocked = blockedBrokers();
  if (blocked.length) {
    const b = blocked[0];
    return { active: true, broker: String(b?.name || b?.host || b?.id || '') };
  }
  const active = activeBrokerItem();
  if (active && brokerIsBlocked(active)) return { active: true, broker: String(active.name || active.host || '') };
  return { active: false, broker: '' };
}

function securityAlertSource() {
  const hu = huSecurityAlert();
  if (hu.active && !huSecurityAlertStale(hu)) return { ...hu, source: 'hu' };
  const mgr = managerSecurityAlert();
  if (mgr.active) return { ...mgr, source: 'manager' };
  return { active: false, broker: '', source: '' };
}

/**
 * True only with explicit confirmation that the replaced list is synced to the HU:
 * BrokerManager sync API, an HU list version >= the phone epoch, or the persisted
 * broker_sync ACK for exactly the current list. No "looks quiet" fallback.
 */
function brokerListSyncedToHu() {
  const bm = brokerManager();
  if (bm) {
    try {
      for (const k of ['isSyncedToHu', 'isListSyncedToHu', 'isHuSynced']) {
        if (typeof bm[k] === 'function') return !!bm[k]();
      }
      for (const k of ['syncedToHu', 'huSynced', 'listSynced']) {
        if (bm[k] != null) return !!bm[k];
      }
      if (typeof bm.getSyncState === 'function') {
        const v = bm.getSyncState();
        if (v && typeof v === 'object') return !!(v.synced ?? v.syncedToHu ?? v.huSynced);
        if (v != null) return !!v;
      }
    } catch { /* ignore */ }
  }
  // HU broker version is a monotonic counter, the phone epoch is an ms
  // timestamp: comparing them directly can never succeed. Compare the HU
  // counter with the one captured when the alert was raised instead.
  const huVersion = huBrokerListVersion();
  const alertHuVersion = Number(S.securityAlert?.huVersion || 0);
  if (huVersion && alertHuVersion && huVersion > alertHuVersion) return true;
  const ack = huBrokerAck();
  if (ack && ack.hash) {
    const list = brokerItems().filter(b => !brokerIsBlocked(b));
    if (String(ack.hash) === brokerListHash(list)
        && Number(ack.at || 0) >= Number(S.securityAlert?.at || 0)) return true;
  }
  return false;
}

function securityAlertClearable() {
  // QA policy: never clear without the phone BrokerManager confirming the replacement.
  const bm = brokerManager();
  if (!bm) return false;
  // The active broker must be trusted and nothing may remain blocked.
  const active = activeBrokerItem();
  if (!active || brokerIsBlocked(active)) return false;
  if (anyBrokerBlocked()) return false;
  // The manager's own alert must be gone.
  try { if (typeof bm.getSecurityAlert === 'function' && bm.getSecurityAlert()) return false; } catch { /* ignore */ }
  // The confirm gate's own non-dismissible alert clears only after its
  // replacement list is acknowledged by the HU.
  try {
    const cg = typeof window !== 'undefined' ? window.CommandConfirmGate : null;
    if (cg && typeof cg.isAlertActive === 'function' && cg.isAlertActive()) return false;
  } catch { /* ignore */ }
  if (!brokerListSyncedToHu()) return false;
  // And the HU must no longer report a live alert/quarantine (an old state
  // predating an explicit reset is ignored by huSecurityAlertStale).
  const hu = huSecurityAlert();
  if (hu.active && !huSecurityAlertStale(hu)) return false;
  return true;
}

/** Latch/refresh/clear the alert. Returns true when the visible state changed. */
function evaluateSecurityAlert() {
  const src = securityAlertSource();
  if (src.active) {
    const active = activeBrokerItem();
    const name = src.broker || String(active?.name || active?.host || 'MQTT-брокер');
    if (!S.securityAlert) {
      S.securityAlert = {
        at: Date.now(),
        broker: name,
        key: brokerKey(active),
        list: brokerItems().map(brokerKey),
        epoch: brokerEpoch(),
        huVersion: huBrokerListVersion(),
        schema: src.schema === true,
      };
      addMessage({ ts: Date.now(), action: 'security', ok: false, message: `Попытка подлога: брокер ${name} помечен как ненадёжный`, direction: 'in' });
      return true;
    }
    if (!S.securityAlert.broker || S.securityAlert.broker === 'MQTT-брокер') S.securityAlert.broker = name;
    return false;
  }
  if (!S.securityAlert) return false;
  if (!securityAlertClearable()) return false;
  S.securityAlert = null;
  toast('Брокер заменён, связь восстановлена', 'ok');
  return true;
}

function securityAlertBlocked() {
  if (!S.securityAlert) return false;
  const bm = brokerManager();
  if (bm) {
    try {
      const usable = bm.getUsableBrokers();
      if (Array.isArray(usable)) return usable.length === 0;
    } catch { /* ignore */ }
    return !brokerItems().some(b => !brokerIsBlocked(b));
  }
  const st = S.carState || {};
  const quarantined = Array.isArray(st.quarantined_brokers) ? st.quarantined_brokers.length : 0;
  const total = brokerItems().length;
  return total > 0 && quarantined >= total;
}

function securityAlertBanner() {
  const a = S.securityAlert;
  if (!a) return '';
  const blocked = securityAlertBlocked();
  const name = esc(a.broker || 'MQTT-брокер');
  return `<div class="security-alert" role="alert" aria-live="assertive" style="margin:12px 16px 0;padding:14px 15px;border-radius:16px;border:1px solid var(--danger);background:var(--danger-soft);color:var(--danger)">
    <div class="row" style="align-items:flex-start;gap:10px">
      <span class="ico" style="width:38px;height:38px;border-radius:12px;background:var(--card);color:var(--danger);display:grid;place-items:center;flex:none">${icon('shield')}</span>
      <div class="spacer" style="min-width:0">
        <div class="bold" style="font-size:13.5px">${blocked ? 'Нет резервных брокеров — связь приостановлена' : `Подлог: брокер ${name} ненадёжный. Переключаемся на резервный…`}</div>
        <div class="small" style="margin-top:4px;color:var(--text-2)">${blocked ? 'Все брокеры в карантине.' : 'Исчезнет после замены брокера.'}</div>
      </div>
    </div>
    <button class="btn danger block" data-action="security:reset" style="margin-top:10px">${icon('shield')} Сбросить безопасность</button>
    ${blocked ? `<button class="btn ghost block" data-action="security:rearm" style="margin-top:8px">${icon('refresh')} Переподключиться</button>` : ''}
  </div>`;
}

/**
 * Explicit user reset of a (possibly false) quarantine/security alert.
 * Clears the phone-side state, asks the HU to clear its own and suppresses
 * older HU state copies until the HU confirms with a fresh timestamp.
 */
async function resetSecurityManually(brokerKeyArg = null) {
  const ok = await confirmDialog('Сбросить карантин и предупреждение?',
    'Телефон и ГУ очистят список ненадёжных брокеров и подключатся заново.',
    'Сбросить', true);
  if (!ok) return;
  const w = typeof window !== 'undefined' ? window : {};
  const broker = brokerKeyArg || null;
  let res = null;
  try {
    if (manager && typeof manager.resetSecurity === 'function') {
      res = await manager.resetSecurity({ notifyHu: true, broker });
    } else if (w.BrokerManager && typeof w.BrokerManager.resetSecurity === 'function') {
      res = await w.BrokerManager.resetSecurity({ notifyHu: true, broker });
    }
  } catch (e) { res = { ok: false, message: e?.message || String(e) }; }
  if (!res) {
    // Local fallback: clear every phone-side gate we can reach, then ask the HU.
    let local = false;
    try { if (w.BrokerManager && typeof w.BrokerManager.rearm === 'function') { w.BrokerManager.rearm(); local = true; } } catch { /* ignore */ }
    try { if (w.BrokerManager && typeof w.BrokerManager.resetSecurityState === 'function') { w.BrokerManager.resetSecurityState(); local = true; } } catch { /* ignore */ }
    try { w.RollingCodeGate?.clearSecurityState?.(); } catch { /* ignore */ }
    try { w.CommandConfirmGate?.clearSecurityState?.(); } catch { /* ignore */ }
    try {
      const cg = w.CommandConfirmGate;
      if (cg && typeof cg.isAlertActive === 'function' && cg.isAlertActive() && typeof cg.rearm === 'function') cg.rearm(true);
    } catch { /* ignore */ }
    let sent = false;
    try {
      if (manager && S.connected && typeof manager.send === 'function') {
        const r = await manager.send('reset_security', { ts: Date.now() }, uid());
        sent = r?.ok !== false;
      }
    } catch { /* no connection: local reset still counts */ }
    res = {
      ok: true, confirmed: false, sent, local,
      message: sent ? 'Карантин снят локально, запрос на сброс отправлен в ГУ'
        : local ? 'Карантин снят локально; ГУ не уведомлён (нет связи)'
          : 'Локальное предупреждение снято; ГУ не уведомлён',
    };
  }
  const okRes = res?.ok !== false;
  if (okRes) {
    S.securityAlert = null;
    S.securityResetAt = Date.now();
    if (S.carState && typeof S.carState === 'object') {
      S.carState = { ...S.carState, security_alert: { active: false }, quarantined_brokers: [] };
    }
  }
  const msg = res?.message || (okRes ? 'Карантин сброшен' : 'Не удалось сбросить карантин');
  addMessage({ action: 'security', ok: okRes, message: msg, direction: 'out' });
  toast(msg, !okRes ? 'bad' : res?.confirmed === true ? 'ok' : 'warn');
  if (okRes) {
    save();
    if (!S.connected && S.car) { try { await connectCar(undefined, { quiet: true }); } catch { /* quiet */ } }
  }
  render();
}

async function rearmBrokerConnection() {
  const bm = brokerManager();
  // Explicit re-arm: the pause from a trimmed QR no longer applies, and the
  // quarantine retry after reconnect needs broker_sync to be able to run.
  setBrokerSyncPaused(false);
  let api = '';
  if (bm) {
    // Only the explicit re-arm is allowed from the UI. The old loop also called
    // clearBrokerQuarantine/clearSecurityAlert, which wiped the non-dismissible
    // security alert unconditionally, bypassing the proof chain (HU sync ACK).
    for (const m of ['rearm']) {
      if (typeof bm[m] === 'function') {
        try { bm[m](); api = m; } catch { /* ignore */ }
      }
    }
  }
  toast(api ? `Локальная переподготовка: ${api}` : 'Локальная переподготовка: переподключение', 'warn');
  try { await connectCar(undefined, { quiet: true }); } catch { /* ignore */ }
  scheduleRender();
}


/* ================= navigation ================= */
function navigate(screen, opts = {}) {
  if (!screen) return;
  // 4.91: the «Управление» tab was removed; every control lives on Home
  // quick tiles/modals. Old links or stale state fall back to Home.
  if (screen === 'controls') screen = 'home';
  const same = S.screen === screen;
  if (!opts.replace && !same) {
    if (TAB_SCREENS.has(screen)) {
      // A bottom-nav tab is a root: going there resets the history.
      navStack = [];
    } else if (S.screen) {
      if (navStack[navStack.length - 1] !== S.screen) navStack.push(S.screen);
      if (navStack.length > NAV_STACK_MAX) navStack.splice(0, navStack.length - NAV_STACK_MAX);
    }
  } else if (same && TAB_SCREENS.has(screen)) {
    navStack = [];
  }
  lastExitBackAt = 0;
  if (S.screen === 'climate' && screen !== 'climate') {
    try {
      if (typeof climateTimer !== 'undefined' && climateTimer) { clearTimeout(climateTimer); climateTimer = null; }
      if (typeof climateOptimisticTemp !== 'undefined') climateOptimisticTemp = null;
    } catch {}
  }
  const __prevScreen = S.screen;
  S.screen = screen;
  S.pendingAction = null;
  guard();
  window.scrollTo({ top: 0, behavior: 'instant' });
  render();
  try { __ccLogApp('ui', 'navigate', { from: __prevScreen, to: screen, replace: !!opts.replace, same: same, reason: opts.reason || '' }); } catch { /* logging only */ }
  // Explicit user action: opening the «Состояние» tab while the HU is
  // asleep/silent sends ONE presence get_state (never a periodic poll).
  if (screen === 'state' && !same && S.car && manager) {
    try { if (!snapshotFresh(S.carState)) sendPresence('state_tab'); } catch { /* ignore */ }
  }
}

function modalIsOpen() {
  const root = $('#modal-root');
  return !!(root && root.innerHTML) || !!S.modal || !!pinModalCtx;
}

// Hardware/gesture Back entry point. Returns:
//   'handled'      - modal closed or previous screen restored
//   'confirm_exit' - first Back on a root screen (toast already shown)
//   'exit'         - second Back within BACK_EXIT_WINDOW_MS
//   'fallback'     - unexpected error, let the native side decide
function goBackInApp() {
  try {
    // 5.53: the 3D car overlay sits above the app; Back closes it first.
    if (typeof window !== 'undefined' && typeof window.__ccCar3dBack === 'function' && window.__ccCar3dBack()) {
      lastExitBackAt = 0;
      return 'handled';
    }
    if (S.locked) {
      // PIN lock overlay: no navigation underneath it, only the exit confirm.
      if (S.lockForgot) {
        S.lockForgot = false;
        S.lockForgotError = '';
        renderLockOverlay();
        return 'handled';
      }
      if (lastExitBackAt > 0 && Date.now() - lastExitBackAt <= BACK_EXIT_WINDOW_MS) {
        lastExitBackAt = 0;
        return 'exit';
      }
      lastExitBackAt = Date.now();
      if (typeof lastToast !== 'undefined') lastToast = { text: '', type: '', at: 0 };
      toast('Для выхода нажмите ещё раз', 'warn');
      return 'confirm_exit';
    }
    if (modalIsOpen()) {
      if (modalResolve) {
        const resolve = modalResolve;
        modalResolve = null;
        resolve(false);
      }
      try { closeQrScanner(); } catch {}
      closeModal();
      // A Back consumed by a modal must restart the exit confirmation.
      lastExitBackAt = 0;
      return 'handled';
    }
    if (navStack.length) {
      const prev = navStack.pop();
      lastExitBackAt = 0;
      S.screen = prev;
      S.pendingAction = null;
      guard();
      window.scrollTo({ top: 0, behavior: 'instant' });
      render();
      return 'handled';
    }
    if (lastExitBackAt > 0 && Date.now() - lastExitBackAt <= BACK_EXIT_WINDOW_MS) {
      lastExitBackAt = 0;
      return 'exit';
    }
    lastExitBackAt = Date.now();
    // Force the hint even if an identical toast was shown recently.
    if (typeof lastToast !== 'undefined') lastToast = { text: '', type: '', at: 0 };
    toast('Для выхода нажмите ещё раз', 'warn');
    return 'confirm_exit';
  } catch (e) {
    return 'fallback';
  }
}

try { window.__ccHandleBack = goBackInApp; } catch { /* non-browser context */ }

function screenTitle() {
  return ({
    home: 'Главная', climate: 'Климат', state: 'Состояние',
    more: 'Ещё', schedule: 'Расписание', messages: 'Сообщения',
    manual: 'Руководство', appsettings: 'Настройки', settings: 'Подключение', features: 'Функции по TBOX', profile: 'Профиль', transfer: 'Передача управления',
    pair: 'Привязка автомобиля', blekey: 'Bluetooth-ключ', pin: 'PIN входа',
    welcome: 'Добро пожаловать', login: 'Вход', register: 'Регистрация', about: 'О приложении',
  })[S.screen] || 'ChanONE';
}

/* ================= render ================= */
const SETTINGS_DRAFT_IDS = ['set-type', 'set-vin', 'set-secret', 'set-ble', 'set-sim-number',
  'set-mqtt-url', 'set-mqtt-prefix', 'set-host', 'set-port', 'set-pairkey', 'ota-url', 'ota-sha', 'term-cmd', 'set-batt-terminal'];
function captureSettingsDraft() {
  try {
    const out = {};
    for (const id of SETTINGS_DRAFT_IDS) {
      const el = (typeof document !== 'undefined' && document.getElementById)
        ? document.getElementById(id) : null;
      if (el && typeof el.value === 'string') out[id] = el.value;
    }
    return out;
  } catch { return null; }
}
function restoreSettingsDraft(draft) {
  if (!draft) return;
  try {
    for (const [id, value] of Object.entries(draft)) {
      const el = (typeof document !== 'undefined' && document.getElementById)
        ? document.getElementById(id) : null;
      if (el && !el.disabled && typeof el.value === 'string') el.value = value;
    }
  } catch {}
}

function hasBottomNav(screen = S.screen) {
  return !['welcome', 'login', 'register', 'pair', 'blekey', 'pin'].includes(screen);
}

/** 4.89: lock the document scroll only on the Home screen with bottom nav. */
function syncHomeLock() {
  if (typeof document === 'undefined' || !document.documentElement || !document.documentElement.classList) return false;
  const lock = S.screen === 'home' && hasBottomNav();
  document.documentElement.classList.toggle('home-lock', lock);
  if (document.body && document.body.classList) document.body.classList.toggle('home-lock', lock);
  return lock;
}

function render() {
  guard();
  syncHomeLock();
  syncBrokerUi();
  syncSecurityHooks();
  syncBleUi();
  evaluateSecurityAlert();
  applyTheme();
  const app = $('#app');
  // PH5-02: toggles/theme switches re-render the settings screen; keep any
  // unsaved VIN/password/host fields the user is typing.
  const draft = (S.screen === 'settings' || S.screen === 'appsettings') ? captureSettingsDraft() : null;
  let __uiBefore = null;
  try { if (typeof CCLog !== 'undefined' && CCLog && typeof CCLog.snapshotUi === 'function') __uiBefore = CCLog.snapshotUi(app); } catch { /* logging only */ }
  app.innerHTML = `
    ${renderTopbar()}
    <div class="topbar-spacer"></div>
    ${securityAlertBanner()}
    <main class="screen ${S.screen === 'home' ? 'home-screen' : ''}${S.screen === 'climate' ? ' climate-wrap' : ''}">${renderScreen()}</main>
    ${hasBottomNav() ? renderBottomNav() : ''}
  `;
  afterRender();
  try { applyCmdFlightUi(); } catch { /* logging only */ }
  try { if (typeof applyLiveControlUi === 'function') applyLiveControlUi(); } catch { /* logging only */ }
  if (draft) restoreSettingsDraft(draft);
  try {
    if (__uiBefore && typeof CCLog !== 'undefined' && CCLog && typeof CCLog.logUiDiff === 'function') {
      CCLog.logUiDiff('render', __uiBefore, app, { screen: S.screen, status: S.transportStatus, connected: S.connected });
    }
  } catch { /* logging only */ }
}

function renderTopbar() {
  const s = statusInfo();
  const car = S.car || {};
  const e2e = e2eInfo();
  const pillTitle = `Состояние соединения · Брокер: ${brokerShortText()} · E2E: ${e2e.short}`;
  return `<header class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <div class="brand-switch" role="button" tabindex="0" data-action="cars:open" aria-label="Мои автомобили" title="Мои автомобили">
          <img class="brand-logo" src="assets/icon-512.png" alt="">
          <div class="brand-text">
            <div class="brand-name">ChanONE</div>
            <div class="brand-car">${esc(car.name || 'Мой автомобиль')}</div>
            <div class="brand-updated"><span id="last-update"></span></div>
          </div>
          <span class="brand-caret" aria-hidden="true">${icon('chevron')}</span>
        </div>
      </div>
      <div class="top-actions">
        ${bleIndicatorHtml()}
        <button class="status-pill ${s.cls}" id="status-pill" data-action="connect" title="${esc(pillTitle)}">
          <span class="dot ${s.cls}"></span><span>${esc(s.label)}</span>
        </button>
        <button class="icon-btn" data-action="nav:messages" aria-label="Сообщения">
          ${icon('bell')}
        </button>
      </div>
    </div>
  </header>`;
}

function renderBottomNav() {
  const items = [
    ['home', 'home', 'Главная'],
    ['climate', 'climate', 'Климат'],
    ['state', 'gauge', 'Состояние'],
    ['more', 'more', 'Ещё'],
  ];
  const active = navScreens().includes(S.screen) ? S.screen : (S.screen === 'schedule' ? 'climate' : ['messages', 'settings', 'appsettings', 'profile', 'manual', 'transfer', 'features'].includes(S.screen) ? 'more' : 'home');
  return `<nav class="bottomnav">
    ${items.map(([id, ic, label]) => `<button class="nav-item ${active === id ? 'active' : ''}" data-action="nav:${id}">${icon(ic)}<span>${label}</span></button>`).join('')}
  </nav>`;
}

function renderScreen() {
  switch (S.screen) {
    // Legacy onboarding/auth screens were removed: never render the old menu.
    case 'welcome':
    case 'login':
    case 'register':
    case 'pair': return screenPair();
    case 'blekey': return screenBleKey();
    case 'pin': return screenPin();
    case 'home': return screenHome();
    case 'climate': return screenClimate();
    case 'state': return screenState();
    case 'more': return screenMore();
    case 'messages': return screenMessages();
    case 'manual': return screenManual();
    case 'appsettings': return screenAppSettings();
    case 'settings': return screenSettings();
    case 'features': return screenFeatures();
    case 'profile': return screenProfile();
    case 'transfer': return screenTransfer();
    case 'about': return screenAbout();
    default: return screenHome();
  }
}

let autoFieldId = 0;

function afterRender() {
  updateLiveHints();
  if (S.screen === 'home') updateEngineCountdown();
  syncCamThumbs();
  $$('[data-range]').forEach(inp => {
    if (inp.dataset.unknown === '1') return;
    const out = document.getElementById(inp.id + '-out');
    if (out) out.textContent = inp.value + '%';
  });
  // Keyboard/screen-reader support for switch controls that are rendered as divs.
  $$('.switch[data-action]').forEach(el => {
    if (!el.hasAttribute('role')) el.setAttribute('role', 'switch');
    if (!el.hasAttribute('tabindex')) el.setAttribute('tabindex', '0');
    el.setAttribute('aria-checked', el.classList.contains('on') ? 'true' : 'false');
    if (!el.dataset.kbdBound) {
      el.dataset.kbdBound = '1';
      el.addEventListener('keydown', ev => {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); el.click(); }
      });
    }
  });
  // Other div-buttons (manual accordion, connection card) must be reachable
  // and operable with Enter/Space too.
  $$('[role="button"][data-action]').forEach(el => {
    if (!el.hasAttribute('tabindex')) el.setAttribute('tabindex', '0');
    if (!el.dataset.kbdBound) {
      el.dataset.kbdBound = '1';
      el.addEventListener('keydown', ev => {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); el.click(); }
      });
    }
  });
  // Associate adjacent <label> and form fields that were rendered without ids.
  $$('label').forEach(label => {
    if (label.getAttribute('for')) return;
    const field = label.parentElement;
    const input = field && typeof field.querySelector === 'function'
      ? field.querySelector('input, select, textarea') : null;
    if (!input || input === label) return;
    if (!input.id) input.id = 'auto-field-' + (++autoFieldId);
    label.setAttribute('for', input.id);
  });
  // 5.54: 3D-модель авто в hero на Главной (ленивый import, canvas переподключается).
  try { if (S.screen === 'home') hero3dMount(); } catch { /* ignore */ }
  // 5.59: открытая вкладка «3D-авто» — окна/люк/зеркала/свет по state.
  try {
    if (car3dModule && typeof car3dModule.isCar3DOpen === 'function' && car3dModule.isCar3DOpen()
        && typeof car3dModule.syncCar3D === 'function') {
      car3dModule.syncCar3D(hero3dStateInfo(S.carState || {}));
    }
  } catch { /* ignore */ }
}

let engineNotifKey = '';

function normalizeRemoteStartMemory(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const pressedAt = Number(raw.pressedAt);
  if (!(pressedAt > 0)) return null;
  const rawMin = Number(raw.minutes);
  const minutes = clampEngineMinutes(Number.isFinite(rawMin) && rawMin > 0 ? rawMin : ENGINE_MINUTES_DEFAULT);
  const rawEnd = Number(raw.endsAt);
  return {
    pressedAt,
    minutes,
    endsAt: Number.isFinite(rawEnd) && rawEnd > 0 ? rawEnd : pressedAt + minutes * 60000,
  };
}

function rememberRemoteStartPress(minutes, pressedAt = Date.now()) {
  const raw = Number(minutes);
  const m = clampEngineMinutes(Number.isFinite(raw) && raw > 0 ? raw : engineMinutesSetting());
  const at = Number(pressedAt) > 0 ? Number(pressedAt) : Date.now();
  S.remoteStartMemory = { pressedAt: at, minutes: m, endsAt: at + m * 60000 };
  try { __ccLogApp('engine', 'press_remembered', { pressed_at: at, minutes: m, ends_at: S.remoteStartMemory.endsAt }); } catch { /* logging only */ }
  return S.remoteStartMemory;
}

function clearRemoteStartMemory() {
  if (!S.remoteStartMemory) return false;
  S.remoteStartMemory = null;
  return true;
}

/** HU remote-start flag(s) from state (engine section + top-level session fields). */
function remoteStartStateInfo(st = S.carState) {
  const x = st || {};
  const on = v => v === true || Number(v) === 1;
  let stopAt = 0;
  for (const raw of [x.engine_stop_at, x.engine_run_ends_at, x.engine_deadline]) {
    const d = Number(raw);
    if (raw != null && Number.isFinite(d) && d > 0) { stopAt = d > 1e12 ? d : d * 1000; break; }
  }
  const remRaw = x.engine_remaining_s ?? x.remote_start_remaining_s ?? x.engine_run_remaining_s;
  const remNum = Number(remRaw);
  const remainingS = remRaw != null && Number.isFinite(remNum) && remNum > 0 ? remNum : 0;
  const minRaw = Number(x.engine_run_minutes ?? x.remote_start_minutes);
  const minutes = Number.isFinite(minRaw) && minRaw > 0 ? minRaw : 0;
  const now = Date.now();
  const session = on(x.remote_start) || on(x.remote_start_active) || x.engine_session_active === true;
  const pendingReq = x.remote_start_requested === true || x.engine_start_req === true
    || (typeof remoteStartRequested === 'function' && remoteStartRequested(x));
  return {
    active: session || pendingReq || stopAt > now || remainingS > 0 || minutes > 0,
    session, pendingReq, stopAt, remainingS, minutes,
  };
}

/** Restore the remote-start row from remembered press+duration when HU state
    again reports the remote-start flag (after restart/re-entry/lost timer).
    Clear it when the flag is absent/expired or a fresh genuine stop arrives. */
function syncRemoteStartMemory(st = S.carState) {
  const mem = S.remoteStartMemory;
  if (!mem || typeof mem !== 'object') return false;
  const x = st || {};
  if (!engineStateFresh(x)) return false;
  const now = Date.now();
  const stateTs = Number(payloadTsOf(x)) || Number(snapshotTsOf(x)) || 0;
  // Only a snapshot generated after the remembered press may clear the memory.
  const afterPress = !(Number(mem.pressedAt) > 0) || !(stateTs > 0) || stateTs >= Number(mem.pressedAt);
  const genuineStopped = typeof engineGenuineStopped === 'function' ? engineGenuineStopped(x) : engineExplicitStopped(x);
  const info = remoteStartStateInfo(x);
  const startSessionActive = typeof engineStartSessionActivity === 'function'
    ? engineStartSessionActivity(x)
    : (info.session || info.pendingReq);
  const dropRun = reason => {
    if (S.engineRun && S.engineRun.fromRemoteMemory && !S.engineRun.stopping) {
      try { cancelEngineRunForStop(x, reason); } catch { /* ignore */ }
    }
  };
  // Genuine stop clears memory unless HU still reports the active start session
  // (pending ACK/crank: engine_on=false/stopped with remote_start/session flag).
  if (genuineStopped && afterPress && !startSessionActive) {
    clearRemoteStartMemory();
    dropRun('run_cancel_stopped');
    return true;
  }
  if (!info.active) {
    if (afterPress) {
      clearRemoteStartMemory();
      dropRun('run_cancel_remote_flag_absent');
      return true;
    }
    return false;
  }
  // Keep remembered deadline in sync with HU stop_at/remaining (pressedAt/minutes stay).
  if (info.stopAt > 0) mem.endsAt = info.stopAt;
  else if (info.remainingS > 0 && stateTs > 0) mem.endsAt = stateTs + info.remainingS * 1000;
  if (info.minutes > 0) mem.minutes = clampEngineMinutes(info.minutes);
  const confirmed = engineRunConfirmed(x);
  const endAt = Number(mem.endsAt || 0);
  const huActiveDeadline = info.stopAt > now || info.remainingS > 0;
  if (!confirmed && !huActiveDeadline && endAt > 0 && now >= endAt) {
    clearRemoteStartMemory();
    dropRun('run_cancel_inertia_timeout');
    return true;
  }
  // Rebuild only when the in-memory timer is absent or is a reloaded hint;
  // a live/reconstructed run is then updated by updateEngineRunFromState.
  const canRestore = !S.engineRun
    || (S.engineRun.restored === true && !S.engineRun.stopping);
  if (canRestore) {
    const minutes = clampEngineMinutes(info.minutes > 0 ? info.minutes : mem.minutes);
    let endsAt = info.stopAt > 0 ? info.stopAt : endAt;
    if (!(endsAt > 0) && info.remainingS > 0 && stateTs > 0) endsAt = stateTs + info.remainingS * 1000;
    if (!(endsAt > 0)) endsAt = now + minutes * 60000;
    S.engineRun = {
      startedAt: Number(mem.pressedAt) > 0 ? Number(mem.pressedAt) : now,
      minutes,
      effectiveMinutes: clampEngineMinutes(info.minutes > 0 ? info.minutes : mem.minutes),
      endsAt: Number(endsAt) > 0 ? Number(endsAt) : now + minutes * 60000,
      pending: !confirmed,
      stopping: false,
      autoStopSent: false,
      lastConfirmedAt: now,
      fromRemoteMemory: true,
    };
    try { __ccLogApp('engine', 'run_restored_from_memory', { pressed_at: mem.pressedAt, minutes, ends_at: S.engineRun.endsAt, active: info.active, confirmed }); } catch { /* logging only */ }
    return true;
  }
  return false;
}

/* Owner rule: remote-start state, timer and icons stay for 20 s of inertia
   during disconnect/reconnect/stale state (unless explicitly stopped or a fresh
   genuine engine-stopped snapshot confirms the end). */
function ensureEngineRunLossAnchor(run = S.engineRun, st = S.carState, now = Date.now()) {
  const r = run || S.engineRun;
  if (!r || r.stopping) return;
  if (engineRunConfirmed(st)) {
    r.lostAt = 0;
    r.lastConfirmedAt = now;
    return;
  }
  if (Number(r.lostAt || 0) > 0) return;
  const fresh = typeof engineStateFresh === 'function' && engineStateFresh(st);
  if (!fresh && typeof ensureSignalLossAnchors === 'function') {
    try { ensureSignalLossAnchors(now); } catch { /* ignore */ }
  }
  const sigLost = Number(S.stateLostAt || 0);
  if (!fresh && sigLost > 0) {
    // Use the shared loss anchor even if already expired (late wake after freeze).
    r.lostAt = sigLost;
  } else {
    const last = Number(r.lastConfirmedAt || 0);
    const cap = last > 0 ? last + ENGINE_RUN_INERTIA_MS : now;
    r.lostAt = Math.min(now, cap);
  }
}

function engineRunInertiaLeft(run = S.engineRun, st = S.carState) {
  const r = run || S.engineRun;
  if (!r) return 0;
  if (typeof ensureEngineRunLossAnchor === 'function') ensureEngineRunLossAnchor(r, st, Date.now());
  const lostAt = Number(r.lostAt || 0);
  if (lostAt > 0) return Math.max(0, ENGINE_RUN_INERTIA_MS - Math.max(0, Date.now() - lostAt));
  const at = Number(r.lastConfirmedAt || 0);
  if (!(at > 0)) return 0;
  return Math.max(0, ENGINE_RUN_INERTIA_MS - Math.max(0, Date.now() - at));
}

function engineRunInertiaHeld(st = S.carState, run = S.engineRun) {
  const r = run || S.engineRun;
  if (!r || r.stopping) return false;
  if (engineRunInertiaLeft(r, st) <= 0) return false;
  if (typeof engineGenuineStopped === 'function' && engineGenuineStopped(st)) return false;
  return true;
}

function engineStartSessionActivity(st) {
  const x = st || {};
  const on = v => v === true || Number(v) === 1;
  return on(x.remote_start) || on(x.remote_start_active) || x.engine_session_active === true
    || x.remote_start_requested === true || x.engine_start_req === true
    || Number(x.engine_run_minutes) > 0 || (typeof remoteStartRequested === 'function' && remoteStartRequested(x));
}

function expireEngineRunInertia(now = Date.now()) {
  const run = S.engineRun;
  if (!run || run.stopping) return false;
  if (engineRunConfirmed(S.carState)) {
    run.lastConfirmedAt = now;
    run.lostAt = 0;
    return false;
  }
  if (typeof ensureEngineRunLossAnchor === 'function') ensureEngineRunLossAnchor(run, S.carState, now);
  const lostAt = Number(run.lostAt || 0);
  if (lostAt > 0) {
    if (now - lostAt < ENGINE_RUN_INERTIA_MS) return false;
    return cancelEngineRunForStop(S.carState, 'run_cancel_inertia_timeout');
  }
  const at = Number(run.lastConfirmedAt || 0);
  if (!(at > 0)) return false;
  if (now - at < ENGINE_RUN_INERTIA_MS) return false;
  return cancelEngineRunForStop(S.carState, 'run_cancel_inertia_timeout');
}

/** Drop S.engineRun + timers after a fresh stopped/unconfirmed snapshot. */
function cancelEngineRunForStop(st, reason = 'run_cancel_stopped') {
  if (!S.engineRun) return false;
  const cur = st || S.carState || {};
  const wasPending = !!S.engineRun.pending;
  S.engineRun = null;
  engineStopRequested = false;
  autoClimateSeq++;
  clearTimeout(autoClimateTimer);
  autoClimateTimer = null;
  if (S.autoClimate) S.autoClimate = { ...S.autoClimate, autoRunning: false };
  resetEngineRunProof();
  try {
    __ccLogApp('engine', reason, {
      pending: wasPending, engine_on: cur?.engine_on, engine_state: cur?.engine_state,
      ignition_on: cur?.ignition_on, ignition: cur?.engine?.ignition, rpm: cur?.engine?.rpm,
    });
  } catch { /* logging only */ }
  return true;
}

/** Reconcile the local run with a fresh HU snapshot.
    - pending start: kept through ACK/crank while HU still reports the start
      session/PEPS request; clears on TTL/deadline or sessionless stopped state;
    - confirmed run: clears on a fresh genuine stopped snapshot, or after 20 s
      inertia without confirmation during link/state loss;
    - stale RPM (rpm_fresh=false/old) is not a stop and never cancels the run. */
function reconcileEngineRun(st = S.carState) {
  const run = S.engineRun;
  if (!run) return false;
  const x = st || S.carState || {};
  const age = Date.now() - (run.startedAt || 0);
  const genuineStopped = typeof engineGenuineStopped === 'function' ? engineGenuineStopped(x) : engineExplicitStopped(x);
  if (run.pending) {
    if (!(Number(run.endsAt) > Date.now()) || age > ENGINE_PENDING_TTL_MS) {
      return cancelEngineRunForStop(x, 'run_cancel_unconfirmed');
    }
    if (engineRunSnapshotNewer(x, run) && genuineStopped) {
      const startStillActive = typeof engineStartSessionActivity === 'function'
        ? engineStartSessionActivity(x)
        : ((x.remote_start === true || Number(x.remote_start) === 1)
          || (x.remote_start_active === true || Number(x.remote_start_active) === 1)
          || x.engine_session_active === true || Number(x.engine_run_minutes) > 0);
      if (!startStillActive) return cancelEngineRunForStop(x, 'run_cancel_unconfirmed');
    }
    return false;
  }
  if (run.stopping) {
    // No stale stopping lock: a fresh genuine stopped/sessionless snapshot
    // finishes the run even while a stop request was marked in flight.
    if (engineRunSnapshotNewer(x, run) && genuineStopped) {
      return cancelEngineRunForStop(x, 'run_cancel_stopped');
    }
    return false;
  }
  if (engineRunSnapshotNewer(x, run) && genuineStopped) {
    return cancelEngineRunForStop(x, 'run_cancel_stopped');
  }
  if (typeof expireEngineRunInertia === 'function' && expireEngineRunInertia()) return true;
  return false;
}

/** Driver takeover: ignition ON/ACC/START means the car is driven manually and
    any remote-start countdown/stopping session is over. */
function cancelRemoteRunOnTakeover(st) {
  if (!S.engineRun || !ignitionActiveFlag(st || S.carState)) return false;
  const cur = st || S.carState || {};
  S.engineRun = null;
  engineStopRequested = false;
  autoClimateSeq++;
  clearTimeout(autoClimateTimer);
  autoClimateTimer = null;
  if (S.autoClimate) S.autoClimate = { ...S.autoClimate, autoRunning: false };
  resetEngineRunProof();
  try {
    __ccLogApp('engine', 'run_cancel_takeover', {
      ignition_on: cur?.ignition_on, ignition: cur?.engine?.ignition, engine_on: cur?.engine_on,
    });
  } catch { /* logging only */ }
  return true;
}

function engineRunVisible(st = S.carState) {
  const run = S.engineRun;
  if (!run) return false;
  if (ignitionActiveFlag(st || S.carState)) return false;
  const x = st || S.carState || {};
  const fresh = engineStateFresh(x);
  if (run.stopping) {
    if (!fresh) return typeof engineRunInertiaHeld === 'function' && engineRunInertiaHeld(x, run);
    const stoppingFlag = x.engine_stopping === true || x.engine_session_stopping === true
      || String(x.engine_state || '').toLowerCase() === 'stopping';
    if (typeof engineGenuineStopped === 'function' && engineGenuineStopped(x) && !stoppingFlag) return false;
    return stoppingFlag || engineRunConfirmed(x);
  }
  if (run.pending) {
    if (!(Number(run.endsAt) > Date.now())) return false;
    if (Date.now() - (run.startedAt || 0) >= ENGINE_PENDING_TTL_MS) return false;
    if (fresh && engineRunSnapshotNewer(x, run)
        && typeof engineGenuineStopped === 'function' && engineGenuineStopped(x)) {
      const startStillActive = typeof engineStartSessionActivity === 'function'
        ? engineStartSessionActivity(x)
        : ((x.remote_start === true || Number(x.remote_start) === 1)
          || (x.remote_start_active === true || Number(x.remote_start_active) === 1)
          || x.engine_session_active === true || Number(x.engine_run_minutes) > 0);
      if (!startStillActive) return false;
    }
    if (fresh) return true;
    // Disconnect/reconnect/stale state: keep pending indicator for 20 s inertia.
    return typeof engineRunInertiaHeld === 'function' ? engineRunInertiaHeld(x, run) : true;
  }
  if (engineRunConfirmed(x)) return true;
  if (typeof engineGenuineStopped === 'function' && engineGenuineStopped(x)) return false;
  // Restored/old local run without a fresh confirmation is not shown; a
  // confirmed remote run is held for 20 s during disconnect/reconnect/stale state.
  return typeof engineRunInertiaHeld === 'function' && engineRunInertiaHeld(x, run);
}

function engineRunTotalMs(run = S.engineRun) {
  return Math.max(60000, Number(run?.effectiveMinutes || run?.minutes || ENGINE_MINUTES_DEFAULT) * 60000);
}

function beginEngineRun(minutes, opts = {}) {
  const requested = clampEngineMinutes(minutes);
  const effective = clampEngineMinutes(opts.effectiveMinutes || requested);
  const startedAt = Date.now();
  S.engineRun = {
    startedAt,
    minutes: requested,                 // requested by the user
    effectiveMinutes: effective,        // accepted by HU/ACK if it said so
    endsAt: Number(opts.endsAt) > 0 ? Number(opts.endsAt) : startedAt + effective * 60000,
    pending: !!opts.pending,
    stopping: false,
    autoStopSent: false,
    autoStopRetryAt: 0,
    lastConfirmedAt: startedAt,         // start of 20 s inertia hold
    lostAt: 0,                          // anchored at actual signal/confirmation loss
  };
  try { __ccLogApp('engine', 'run_begin', { minutes: requested, effective_minutes: effective, pending: !!opts.pending, ends_at: S.engineRun.endsAt, source: opts.source || 'ui' }); } catch { /* logging only */ }
  save();
}

/** Adopt HU-provided remaining time/deadline only for a confirmed fresh run. */
function updateEngineRunFromState(st) {
  if (!S.engineRun || !st) return;
  const run = S.engineRun;
  let snapTs = 0;
  try { if (typeof payloadTsOf === 'function') snapTs = payloadTsOf(st) || 0; } catch {}
  if (!(snapTs > 0)) { try { snapTs = Number(snapshotTsOf(st)) || 0; } catch {} }
  const newerThanStart = !(Number(run.startedAt) > 0) || snapTs <= 0
    || snapTs >= Number(run.startedAt) - 2000;
  const confirmed = newerThanStart && engineRunConfirmed(st);
  // Pending is cleared only by confirmed running evidence from a snapshot newer
  // than the start request; ACK/request/session alone never clears it.
  if (confirmed) {
    run.pending = false;
    run.lastConfirmedAt = Date.now(); // refresh 20 s inertia hold
    run.lostAt = 0;
  } else if (run.pending && newerThanStart && engineStateFresh(st)
      && typeof engineStartSessionActivity === 'function' && engineStartSessionActivity(st)) {
    // Fresh HU state still reports the start request/session (crank/pending):
    // keep pending alive, but never treat it as confirmed running.
    run.lastConfirmedAt = Date.now();
    run.lostAt = 0;
  }
  // Stopped/stale/session-only snapshots must not adopt or extend a deadline.
  if (!confirmed || run.stopping) return;
  // Absolute HU deadline first: engine_stop_at (EngineSession.stopAt) wins over
  // engine_run_ends_at/engine_deadline. Never recompute from Date.now().
  let absDeadline = 0;
  for (const raw of [st.engine_stop_at, st.engine_run_ends_at, st.engine_deadline]) {
    const d = Number(raw);
    if (raw != null && Number.isFinite(d) && d > 0) {
      absDeadline = d > 1e12 ? d : d * 1000;
      break;
    }
  }
  // 0/null is what the HU sends when there is NO session: it must never clear
  // a pending/confirmed run. Remaining time is only relative to the snapshot's
  // own payload ts and only while that snapshot is fresh.
  const remRaw = st.engine_remaining_s ?? st.remote_start_remaining_s ?? st.engine_run_remaining_s;
  const rem = Number(remRaw);
  const remValid = remRaw != null && Number.isFinite(rem) && rem > 0;
  if (absDeadline > 0) {
    run.endsAt = absDeadline;
    if (remValid) run.effectiveMinutes = Math.max(1, Math.ceil(rem / 60));
  } else if (remValid) {
    let ts = 0;
    try { if (typeof payloadTsOf === 'function') ts = payloadTsOf(st) || 0; } catch {}
    if (!(ts > 0)) { try { ts = Number(manager?.current?.lastVehicleTs) || 0; } catch {} }
    const now = Date.now();
    if (ts > 0 && ts <= now + 60 * 1000 && now - ts <= 20 * 1000) {
      run.endsAt = ts + rem * 1000;
      run.effectiveMinutes = Math.max(1, Math.ceil(rem / 60));
    }
  }
  const eff = Number(st.engine_run_minutes ?? st.remote_start_minutes);
  if (Number.isFinite(eff) && eff > 0) {
    run.effectiveMinutes = clampEngineMinutes(eff);
  }
}

function syncEngineNotification() {
  if (!window.AndroidNotify) return;
  // A pending start request (ACK only) is not a running countdown: never start
  // the native engine timer until running is confirmed.
  const run = engineRunVisible() && S.engineRun && !S.engineRun.pending ? S.engineRun : null;
  const key = run ? `${run.endsAt}|${run.effectiveMinutes || run.minutes}` : '';
  if (key === engineNotifKey) return;
  engineNotifKey = key;
  try {
    if (run) window.AndroidNotify.startEngineTimer(Number(run.effectiveMinutes || run.minutes), run.endsAt);
    else window.AndroidNotify.stopEngineTimer();
  } catch {}
}

function updateEngineCountdown() {
  // Owner inertia: after 20 s without fresh confirmation during disconnect /
  // stale state the remote-start run and its indicator expire.
  if (typeof expireEngineRunInertia === 'function' && expireEngineRunInertia()) {
    try { save(); } catch { /* ignore */ }
    try { scheduleRender(); } catch { /* ignore */ }
  }
  syncEngineNotification();
  let run = S.engineRun;
  // Deadline already over and a fresh HU snapshot says the run is finished:
  // engine_on=false/stopped, or no active remote-start session at all (the HU
  // watchdog stopped it while the WebView was frozen). A late duplicate
  // engine.stop must never be sent and the buttons must stay active.
  const deadlineEnded = st => {
    const x = st || {};
    if (typeof engineStateFresh === 'function' && !engineStateFresh(x)) return false;
    if (x.engine_on === false || (typeof engineGenuineStopped === 'function' && engineGenuineStopped(x))) return true;
    return typeof engineStartSessionActivity === 'function' && !engineStartSessionActivity(x);
  };
  // Safety net: once the selected/confirmed window is over, ask the HU to stop.
  // It must NOT depend on engineRunVisible()/fresh carState: with a sleeping
  // broker or stale state the deadline would silently pass with no stop.
  // autoStopSent guards against duplicates; a failed/timed-out send re-arms it
  // after autoStopRetryAt (5.06), a new run (new object) starts false.
  if (run && !run.pending && !run.stopping && !run.autoStopSent
      && !(Number(run.autoStopRetryAt) > Date.now())
      && !cmdFlight
      && Number(run.endsAt) > 0 && Date.now() >= Number(run.endsAt)
      && S.connected && !engineStopRequested && !S.demo && !S.car?.demo) {
    if (deadlineEnded(S.carState)) {
      try { __ccLogApp('engine', 'auto_stop_skipped', { reason: 'deadline_already_stopped', ends_at: run.endsAt, started_at: run.startedAt || 0, engine_on: S.carState?.engine_on, remote_start_active: S.carState?.remote_start_active, engine_session_active: S.carState?.engine_session_active }); } catch { /* logging only */ }
      try { cancelEngineRunForStop(S.carState, 'run_cancel_late_stopped'); } catch { S.engineRun = null; }
      if (typeof clearRemoteStartMemory === 'function') { try { clearRemoteStartMemory(); } catch { /* ignore */ } }
      try { save(); } catch { /* ignore */ }
      try { scheduleRender(); } catch { /* ignore */ }
      try { syncEngineNotification(); } catch { /* ignore */ }
      run = null;
    } else if (Date.now() - (run.startedAt || 0) < 2 * 60 * 60 * 1000
        && engineRunConfirmed(S.carState)
        && !ignitionActiveFlag(S.carState)) {
      run.autoStopSent = true;
      try { __ccLogApp('engine', 'auto_stop_trigger', { ends_at: run.endsAt, started_at: run.startedAt || 0, effective_minutes: run.effectiveMinutes || run.minutes || 0, connected: !!S.connected, engine_on: S.carState?.engine_on, ignition_on: S.carState?.ignition_on }); } catch { /* logging only */ }
      save();
      // Capture the run and the car: re-pairing/car switch resets S.engineRun and
      // the old timer must not send engine.stop into the new car's channel.
      const runRef = run;
      const carKey = String(S.car?.vin || S.car?.id || '');
      setTimeout(() => {
        if (S.engineRun !== runRef) return;
        if (carKey && String(S.car?.vin || S.car?.id || '') !== carKey) return;
        // Re-check before sending: a fresh stopped/no-session snapshot that
        // arrived in between makes the stop unnecessary (no late duplicate).
        if (deadlineEnded(S.carState)) {
          try { cancelEngineRunForStop(S.carState, 'run_cancel_late_stopped'); } catch { S.engineRun = null; }
          if (typeof clearRemoteStartMemory === 'function') { try { clearRemoteStartMemory(); } catch { /* ignore */ } }
          try { save(); scheduleRender(); syncEngineNotification(); } catch { /* ignore */ }
          return;
        }
        // 5.06: a failed/timed-out/pending auto-stop must not stay one-shot:
        // re-arm the guard after a short delay so the phone safety net retries.
        const retryAutoStop = () => {
          if (S.engineRun !== runRef) return;
          runRef.autoStopSent = false;
          runRef.autoStopRetryAt = Date.now() + 10000;
          try { __ccLogApp('engine', 'auto_stop_retry', { ends_at: runRef.endsAt, started_at: runRef.startedAt || 0, retry_at: runRef.autoStopRetryAt }); } catch { /* logging only */ }
          try { save(); } catch { /* ignore */ }
        };
        doSend('engine.stop', {}).then(res => {
          const ok = !!(res && res.ok !== false && res.pending !== true
            && (res.confirmed === true || res.delivered === true));
          if (!ok) retryAutoStop();
        }).catch(retryAutoStop);
      }, 0);
    }
  }
  const el = $('#engine-countdown');
  if (!el) return;
  if (!engineRunVisible()) {
    el.remove();
    return;
  }
  const left = Math.max(0, run.endsAt - Date.now());
  const total = engineRunTotalMs(run);
  const pct = Math.min(100, Math.max(0, ((total - left) / total) * 100));
  const text = $('#engine-countdown-text');
  const fill = $('#engine-countdown-fill');
  if (text) {
    if (run.stopping) text.textContent = 'Остановка…';
    else if (run.pending) text.textContent = 'Запуск: ожидание подтверждения';
    else if (left > 0) text.textContent = 'Автозапуск ' + Math.floor(left / 60000) + ':' + String(Math.floor((left % 60000) / 1000)).padStart(2, '0');
    else text.textContent = 'Ожидание остановки';
  }
  if (fill) fill.style.width = (run.stopping ? 100 : pct) + '%';
  el.classList.toggle('warn', !!run.stopping || left <= 0 || !!run.pending);
}

/* ================= auth ================= */
function screenWelcome() {
  return `<div class="auth-wrap">
    <div class="hero-welcome">
      <div class="row" style="justify-content:space-between;position:relative;z-index:1">
        <div>
          <div class="tiny" style="letter-spacing:.18em;font-weight:800;opacity:.7">ChanONE</div>
          <h2>Ваш Changan<br>в одном касании</h2>
        </div>
        <img src="assets/icon-512.png" alt="" width="58" height="58" style="border-radius:18px;box-shadow:0 10px 24px rgba(0,0,0,.25)">
      </div>
      <img src="assets/car_cs75.png" alt="Changan CS75 Plus">
      <p>Changan CS75 Plus 4gen · панель управления</p>
      <div class="chips">
        <span class="chip">${icon('lock')} Замки</span>
        <span class="chip">${icon('climate')} Климат</span>
        <span class="chip">${icon('gauge')} Диагностика</span>
        <span class="chip">${icon('bluetooth')} BLE</span>
      </div>
    </div>
    <div class="card auth-card" style="margin-top:14px">
      <button class="btn primary block" data-action="nav:pair" style="margin-top:9px">${icon('link')} Привязать автомобиль</button>
      <button class="btn block" data-action="nav:login" style="margin-top:9px">${icon('user')} Войти в аккаунт</button>
      <button class="btn soft block" data-action="nav:register" style="margin-top:9px">Создать аккаунт</button>
      <div class="auth-note">Данные хранятся только на этом устройстве. Официальное облако Changan не используется.</div>
    </div>
  </div>`;
}

function screenLogin() {
  return `<div class="auth-wrap">
    <div class="auth-logo">
      <img src="assets/icon-512.png" alt="">
      <div class="name">ChanONE</div>
      <h1>Вход</h1>
      <p>Локальный профиль</p>
    </div>
    <div class="card auth-card">
      <div class="grid" style="gap:12px">
        <div class="field"><label>E-mail</label><input class="input" id="login-email" type="email" autocomplete="email" placeholder="you@example.com"></div>
        <div class="field"><label>Пароль</label><input class="input" id="login-pass" type="password" autocomplete="current-password" placeholder="••••••••"></div>
      </div>
      <button class="btn primary block" data-action="auth:login">${icon('arrow')} Войти</button>
      <div class="auth-links"><button class="btn ghost sm" data-action="nav:register">Создать аккаунт</button><button class="btn ghost sm" data-action="nav:welcome">Назад</button></div>
    </div>
  </div>`;
}

function screenRegister() {
  if (S.regStep === 'code') {
    return `<div class="auth-wrap">
      <div class="auth-logo"><img src="assets/icon-512.png" alt=""><div class="name">ChanONE</div><h1>Подтверждение</h1><p class="small">Код из письма · демо-код <b>123456</b></p></div>
      <div class="card auth-card">
        <div class="field"><label>Код из письма</label><input class="input code-input" id="reg-code" inputmode="numeric" maxlength="6" placeholder="000000"></div>
        <button class="btn primary block" data-action="auth:verify">${icon('check')} Подтвердить</button>
        <button class="btn ghost block" data-action="auth:regback" style="margin-top:8px">Назад</button>
      </div>
    </div>`;
  }
  return `<div class="auth-wrap">
    <div class="auth-logo"><img src="assets/icon-512.png" alt=""><div class="name">ChanONE</div><h1>Регистрация</h1><p>Локальный профиль</p></div>
    <div class="card auth-card">
      <div class="grid" style="gap:12px">
        <div class="field"><label>Ваше имя</label><input class="input" id="reg-name" placeholder="Владелец"></div>
        <div class="field"><label>E-mail</label><input class="input" id="reg-email" type="email" placeholder="you@example.com"></div>
        <div class="field"><label>Пароль</label><input class="input" id="reg-pass" type="password" placeholder="Минимум 6 символов"></div>
        <div class="field"><label>Повторите пароль</label><input class="input" id="reg-pass2" type="password" placeholder="Ещё раз"></div>
      </div>
      <button class="btn primary block" data-action="auth:register">${icon('arrow')} Зарегистрироваться</button>
      <button class="btn ghost block" data-action="nav:login" style="margin-top:8px">Уже есть аккаунт</button>
      <div class="auth-note">Привязка — по QR с экрана ГУ. PIN задаётся в профиле.</div>
    </div>
  </div>`;
}

async function doLogin() {
  const email = ($('#login-email')?.value || '').trim().toLowerCase();
  const pass = $('#login-pass')?.value || '';
  if (!email || !pass) { toast('Введите e-mail и пароль', 'bad'); return; }
  const acc = S.account;
  if (!acc || acc.email !== email) { toast('Аккаунт не найден. Создайте локальный профиль.', 'bad'); return; }
  const h = await pbkdf2Hex(pass, acc.passSalt || 'local', 120000, 256);
  if (!constantTimeEqual(h, acc.passHash || '')) { toast('Неверный пароль', 'bad'); return; }
  save();
  navigate(S.car ? 'home' : 'pair');
  if (S.car) connectCar();
}

async function doRegister() {
  const name = ($('#reg-name')?.value || '').trim() || 'Владелец';
  const email = ($('#reg-email')?.value || '').trim().toLowerCase();
  const pass = $('#reg-pass')?.value || '';
  const pass2 = $('#reg-pass2')?.value || '';
  if (!email || !email.includes('@')) { toast('Введите корректный e-mail', 'bad'); return; }
  if (pass.length < 6) { toast('Пароль минимум 6 символов', 'bad'); return; }
  if (pass !== pass2) { toast('Пароли не совпадают', 'bad'); return; }
  const salt = randomHex(16);
  const hash = await pbkdf2Hex(pass, salt, 120000, 256);
  S.regPending = { name, email, passSalt: salt, passHash: hash };
  S.regStep = 'code';
  render();
  toast('Демо-код подтверждения: 123456', 'warn');
}

function doVerify() {
  const code = ($('#reg-code')?.value || '').trim();
  if (code !== '123456') { toast('Неверный код. Для демо: 123456', 'bad'); return; }
  if (!S.regPending) { navigate('register'); return; }
  S.account = { ...S.regPending, createdAt: Date.now() };
  S.regPending = null;
  S.regStep = null;
  S.pinHash = '';
  S.pinSalt = '';
  S.pinLock = false;
  save();
  navigate('pair');
}

async function startDemo(silent = false) {
  S.account = S.account || { name: 'Демо', email: 'demo@changan.local', createdAt: Date.now(), demo: true };
  if (S.car && !S.car.demo) {
    // Сохраняем реальное подключение, чтобы выйти из ДЕМО без потери настроек.
    S.demoBackup = { car: safeClone(S.car), carState: safeClone(S.carState || {}) };
  }
  S.settings.exitedDemo = false;
  S.car = {
    id: 'CS75PLUS-DEMO-0001',
    name: 'Changan CS75 Plus',
    model: 'CS75 Plus 4gen',
    vin: 'DEMOCS75PLUS00001',
    host: 'demo',
    port: 8765,
    key: 'DEMO-PAIR-2026',
    bleKey: 'DEMO-BLE-2026',
    demo: true,
    transport: 'demo',
  };
  S.demo = true;
  S.carState = demoInitialState();
  S.climateManualOverlay = null;
  S.remoteStartMemory = null;
  if (typeof clearSignalInertia === 'function') clearSignalInertia();
  S.autoClimate = { lastTemp: null, lastAt: 0, target: null, extras: [] };
  S.engineRun = null;
  resetEngineRunProof();
  S.messages = [];
  S.lastMessagesRead = Date.now();
  S.lastUpdate = Date.now();
  S.lastPayloadTs = 0;
  S.presence = { at: 0, until: 0, reason: '' };
  try { if (typeof _clearPresenceRenderTimer === 'function') _clearPresenceRenderTimer(); } catch {}
  save();
  navigate('home');
  await connectCar('demo');
  if (!silent) {
    refreshWeather(false);
    toast('ДЕМО включён: настройки сети заблокированы', 'ok');
  }
}

async function exitDemo() {
  const backup = S.demoBackup;
  S.demoBackup = null;
  S.demo = false;
  // Leaving demo: drop the persisted demo snapshot instead of letting it
  // linger for up to 24 h and leak into the next session.
  demoResetState();
  if (manager) { try { await manager.disconnect(); } catch {} }
  manager = null;
  S.connected = false;
  S.vehicleStale = false;
  setTransportStatus('idle', '');
  S.lastPayloadTs = 0;
  S.climateManualOverlay = null;
  S.remoteStartMemory = null;
  // 5.11: leaving demo must drop the demo remote-start run and every timer/flag
  // tied to it, otherwise a demo auto-stop/auto-climate could fire on the real car.
  S.engineRun = null;
  engineStopRequested = false;
  climateOffAfterStopAt = 0;
  autoClimateSeq++;
  clearTimeout(autoClimateTimer);
  autoClimateTimer = null;
  resetAutoClimateGuard();
  resetEngineRunProof();
  S.autoClimate = { lastTemp: null, lastAt: 0, target: null, extras: [] };
  syncEngineNotification();
  if (typeof clearSignalInertia === 'function') clearSignalInertia();
  S.presence = { at: 0, until: 0, reason: '' };
  try { if (typeof _clearPresenceRenderTimer === 'function') _clearPresenceRenderTimer(); } catch {}
  if (backup && backup.car) {
    S.car = backup.car;
    S.carState = backup.carState || {};
    // Tab root via navigate(): clears navStack so Back shows the exit hint
    // instead of replaying stale history.
    navigate('more');
    save();
    toast('ДЕМО выключен', 'ok');
    if (S.settings.autoConnect) await connectCar();
    else scheduleRender();
    return;
  }
  S.car = null;
  S.carState = {};
  S.settings.exitedDemo = true;
  save();
  navigate('pair');
  toast('ДЕМО выключен. Создайте подключение.', 'ok');
}

/* ================= 5.73: owner provisioning v4 (direct import) =================
 * changan://provision?v=4&cid=…&k=<b64url 32B>&e=<epoch> (or PWA hash
 * #provision=… / #prov=4&cid=…&k=…&e=…). Imports {v:4,cid,epoch,ck} into the
 * existing vault exactly like a completed pairing, updates the car record,
 * clears the URL, connects MQTT v4 and opens Home. The ck is never logged and
 * never written to localStorage (only to SecretVault via save()). */

function clearProvisionUrl() {
  try {
    if (typeof location === 'undefined' || typeof history === 'undefined'
      || typeof history.replaceState !== 'function') return;
    const clean = stripProvisionFromHref(location.href);
    if (clean && clean !== String(location.pathname || '') + String(location.search || '')) {
      history.replaceState(null, '', clean);
    } else if (location.hash) {
      history.replaceState(null, '', String(location.pathname || '/') + (location.search || ''));
    }
  } catch {
    try { history.replaceState(null, '', String(location.pathname || '/') + (location.search || '')); } catch {}
  }
}

function readProvisionFromLocation() {
  let hash = '', search = '';
  try {
    if (typeof location !== 'undefined') {
      hash = String(location.hash || '');
      search = String(location.search || '');
    }
  } catch { /* ignore */ }
  if (!hash && !search) return null;
  const looksHash = /^#?(?:provision(?:=|\?)|prov(?:=|&))/i.test(hash);
  const looksQuery = /[?&](?:provision|prov)=/i.test(search);
  if (!looksHash && !looksQuery) return null;
  try {
    const prov = parseProvisionFromUrlParts(hash, search);
    clearProvisionUrl();
    if (!prov) return null;
    return { ok: true, provision: prov };
  } catch (e) {
    clearProvisionUrl();
    return { ok: false, error: String(e?.message || 'Некорректная ссылка активации') };
  }
}

async function importProvision(prov, opts = {}) {
  try {
    // 5.75 (red-team 5): provisioning must never overwrite the phone binding silently.
    if (!opts || opts.confirmed !== true) {
      S.provisionError = 'Требуется подтверждение';
      try { toast('Активация: требуется подтверждение', 'warn'); } catch {}
      return false;
    }
    if (!prov || typeof prov !== 'object') throw new Error('Некорректная ссылка активации');
    const cid = String(prov.cid || '').toLowerCase();
    const channelKey = String(prov.channelKey || '').toLowerCase();
    const epoch = Number(prov.epoch);
    if (!/^c4[0-9a-f]{32}$/.test(cid) || !isV4ChannelKey(channelKey)
      || !Number.isInteger(epoch) || epoch < 1 || epoch > 0xFFFFFFFF) {
      throw new Error('Некорректные данные активации v4 (cid/ключ/epoch)');
    }
    if (typeof ensureSecretVaultReady === 'function') {
      try { await ensureSecretVaultReady(); } catch { /* fall through to applyPairing fail-closed */ }
    }
    const prev = S.car && !S.car.demo ? S.car : null;
    const same = !!(prev && String(prev.cid || prev.channelId || '').toLowerCase() === cid);
    const prevVin = same && prev ? prev.vin : '';
    const vin = String(opts.vin || prevVin || prov.vin || '').trim().toUpperCase();
    const ok = await applyPairing({
      v: 4,
      cid,
      epoch,
      channelKey,
      name: (same && prev.name) || 'Changan CS75 Plus',
      vin: validVin(vin) ? vin : '',
      host: (same && prev.host) || '',
      port: (same && prev.port) || 8765,
    });
    if (!ok) {
      S.provisionError = S.provisionError || 'Не удалось применить активацию v4';
      try { toast('Активация: ' + S.provisionError, 'bad'); } catch {}
      return false;
    }
    S.provisionError = '';
    S.pendingProvision = null;
    try { toast('Активация v4 применена: канал ' + cid.slice(0, 8) + '…', 'ok'); } catch {}
    return true;
  } catch (e) {
    S.provisionError = String(e?.message || 'Ошибка активации v4');
    try { toast('Активация: ' + S.provisionError, 'bad'); } catch {}
    return false;
  }
}

/* ================= pairing ================= */
function screenPair() {
  const car = S.car;
  const legacyNote = S.legacyProfileV3
    ? '<div class="auth-note" style="margin-bottom:12px;border-color:var(--warn,#f59e0b)">Профиль старого формата (v3) больше не поддерживается. Секреты удалены — привяжите телефон заново по QR или коду CH4-… с экрана ГУ.</div>'
    : '';
  const provErr = S.provisionError
    ? `<div class="auth-note" id="provision-error" style="margin-bottom:12px;border-color:var(--warn,#f59e0b)">Активация не выполнена: ${esc(S.provisionError)}</div>`
    : '';
  const pp = S.pendingProvision;
  const provConfirm = pp
    ? `<div class="card" id="provision-confirm" style="margin-bottom:12px;border-color:var(--warn,#f59e0b)">
        <div class="card-title">Найдена ссылка активации канала</div>
        <div class="card-sub">Канал ${esc(String(pp.cid || '').slice(0, 12))}… · epoch ${esc(String(pp.epoch || ''))}</div>
        <div class="small" style="margin-top:8px">${car && !car.demo && String(car.cid || car.channelId || '').toLowerCase() !== String(pp.cid || '').toLowerCase()
          ? 'Внимание: текущая привязка (' + esc(car.name || 'автомобиль') + (car.vin ? ' · VIN ' + esc(car.vin) : '') + ' · канал ' + esc(String(car.cid || car.channelId || '').slice(0, 10)) + '…) будет заменена новым каналом.'
          : 'Текущая привязка телефона будет обновлена этим каналом.'}</div>
        <div class="row wrap" style="margin-top:12px;gap:8px">
          <button class="btn primary" data-action="prov:apply">Применить</button>
          <button class="btn soft" data-action="prov:cancel">Отмена</button>
        </div>
      </div>`
    : '';
  return `<div class="auth-wrap" style="max-width:560px">
    <div class="auth-logo"><img src="assets/icon-512.png" alt=""><div class="name">ChanONE</div><h1>Привязка к автомобилю</h1><p>Протокол v4 · QR с экрана ГУ · Bluetooth, Wi-Fi и MQTT</p></div>
    ${provErr}${provConfirm}${legacyNote}
    ${car ? `<div class="card" style="margin-bottom:12px"><div class="row"><div class="ico" style="width:42px;height:42px;border-radius:14px;background:var(--accent-soft);color:var(--accent-text);display:grid;place-items:center">${icon('car')}</div><div class="spacer"><div class="bold">${esc(car.name)}</div><div class="small muted">${esc(car.cid ? ('канал ' + car.cid.slice(0, 10) + '…') : (car.id || ''))}</div></div><span class="chip ok">Привязан</span></div></div>` : ''}
    <div class="card" style="text-align:center">
      <div style="width:86px;height:86px;border-radius:26px;background:var(--accent-soft);color:var(--accent-text);display:grid;place-items:center;margin:0 auto 12px">${icon('qr')}</div>
      <div class="card-title">QR-код с экрана ГУ</div>
      <div class="card-sub">ГУ → «Привязать телефон» → QR. Код действует 120 секунд и только один раз.</div>
      <button class="btn primary block lg" data-action="pair:scan" style="margin-top:16px">${icon('camera')} Сканировать QR</button>
      <label class="btn block" style="margin-top:8px">${icon('download')} Из фото<input type="file" id="qr-file" accept="image/*" capture="environment" class="hide"></label>
    </div>
    <div class="card" style="margin-top:12px">
      <div class="card-title">Ввести код вручную</div>
      <div class="card-sub">Код CH4-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X с экрана ГУ (без VIN и пароля). Ручной код работает с обновлённым ГУ (pair_announce); если ГУ старее — сканируйте QR.</div>
      <div class="grid" style="gap:10px;margin-top:12px">
        <div class="field"><label>Код привязки или ссылка активации</label><input class="input" id="pair-code" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="CH4-XXXXX-… или changan://provision?v=4&amp;cid=…&amp;k=…&amp;e=…"></div>
        <div class="field"><label>Имя телефона (увидите на ГУ)</label><input class="input" id="pair-name" value="ChanONE" placeholder="Например, Pixel 9"></div>
        <div class="field"><label>VIN (необязательно, для лицензии)</label><input class="input" id="pair-vin" value="${esc(car?.vin || '')}" placeholder="17 символов A-Z 0-9"></div>
        <div class="field"><label>Хост / IP ГУ (необязательно, для Wi-Fi)</label><input class="input" id="pair-host" value="" placeholder="192.168.43.1"></div>
        <div class="field"><label>Порт HTTP</label><input class="input" id="pair-port" inputmode="numeric" value="8765"></div>
      </div>
      <button class="btn primary block" data-action="pair:manual" style="margin-top:14px">${icon('key')} Активировать</button>
      <button class="btn soft block" data-action="activate:hu" style="margin-top:8px">${icon('shield')} Активация ГУ через телефон</button>
      <div class="small muted" id="pair-v4-status" style="margin-top:10px"></div>
    </div>
    <div class="auth-note">После сканирования/ввода сверьте код SAS на телефоне и на экране ГУ и нажмите «Подключить» на ГУ. Ключ канала передаётся только в зашифрованном виде.</div>
  </div>`;
}

/** HU rule: VIN is empty (not set) or exactly 17 chars A-Z 0-9 after uppercase. */
function validVin(vin) {
  const v = String(vin || '').trim().toUpperCase();
  return !v || /^[A-Z0-9]{17}$/.test(v);
}

/* v4 manual code form: only the one-time CH4-... code (+ optional metadata). */
function pairingFromForm() {
  const code = ($('#pair-code')?.value || '').trim();
  const name = ($('#pair-name')?.value || '').trim() || 'ChanONE';
  const vin = ($('#pair-vin')?.value || '').trim().toUpperCase();
  const hostIn = ($('#pair-host')?.value || '').trim();
  const portIn = Number($('#pair-port')?.value || 8765);
  if (!code) { toast('Введите код CH4-… с экрана ГУ', 'bad'); return null; }
  if (vin && !validVin(vin)) { toast('VIN: 17 символов A-Z 0-9 или оставьте поле пустым', 'bad'); return null; }
  let p;
  try {
    p = parsePairing(code);
  } catch (e) {
    toast(e?.message || 'Некорректный код привязки', 'bad');
    return null;
  }
  const { host, port } = splitHostPort(hostIn, portIn);
  p.host = host;
  p.port = Number.isFinite(port) && port > 0 ? port : 8765;
  p.name = name;
  p.vin = vin;
  p.manual = true;
  return p;
}

/** Human-readable phone name shown on the HU owner screen (SAS/name confirm). */
function phoneDisplayName() {
  try {
    const ua = String(navigator.userAgent || '');
    if (/iPhone|iPad|iPod/i.test(ua)) return 'iPhone (ChanONE)';
    if (/Android/i.test(ua)) return 'Android (ChanONE)';
  } catch {}
  return 'Телефон ChanONE';
}

function setPairStatus(text) {
  const el = (typeof document !== 'undefined') ? document.getElementById('pair-v4-status') : null;
  if (el) el.textContent = String(text || '');
}

const ROLLING_STATE_KEY = 'changan.rolling.v1';
const ROLLING_DEVICE_KEY = 'changan.rolling.device.v1';

/** Split "host", "host:port", "[v6]" or "[v6]:port" without breaking bare IPv6. */
function splitHostPort(raw, fallbackPort) {
  let host = String(raw || '').trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
  let port = Number(fallbackPort || 8765);
  if (!host) return { host: '', port };
  if (host.startsWith('[')) {
    const m = host.match(/^\[([^\]]+)\](?::(\d{1,5}))?$/);
    if (m) {
      host = '[' + m[1] + ']';
      if (m[2]) port = Number(m[2]) || port;
    }
    return { host, port };
  }
  const colons = (host.match(/:/g) || []).length;
  if (colons === 1) {
    const i = host.indexOf(':');
    const maybePort = host.slice(i + 1);
    if (/^\d{1,5}$/.test(maybePort)) {
      host = host.slice(0, i);
      port = Number(maybePort) || port;
    }
  }
  // More than one colon is a bare IPv6 address: never treat its tail as a port.
  // A URL host must be bracketed (new URL('http://fe80::1') throws), so
  // normalize here once for every consumer (applyPairing/saveSettings/...).
  if (colons > 1) {
    // Zone ids must be percent-encoded inside a URL: fe80::1%wlan0 -> %25wlan0.
    host = '[' + host.replace(/%(?!25)/g, '%25') + ']';
  }
  return { host, port };
}

/** Same car = same VIN (or the same id when no VIN is known). */
function sameCarIdentity(a, b) {
  if (!a || !b) return false;
  const av = String(a.vin || '').trim().toUpperCase();
  const bv = String(b.vin || '').trim().toUpperCase();
  if (av && bv) return av === bv;
  return !!a.id && String(a.id) === String(b.id);
}

/** Per-car live state that must not leak into a different car/channel. */
function resetCarSessionState() {
  S.carState = {};
  S.climateManualOverlay = null;
  S.remoteStartMemory = null;
  if (typeof clearSignalInertia === 'function') clearSignalInertia();
  // Fuel belongs to the car: never show one car's last level for another.
  try { localStorage.removeItem('changan.fuel.last.v1'); } catch {}
  // A pending set_security intent belongs to the old car/channel too.
  try { localStorage.removeItem('changan.security.intent.v1'); } catch {}
  S.engineRun = null;
  resetEngineRunProof();
  S.wake = { lastWakeAt: 0, lastAwakeAt: 0, lastSleepSeenAt: 0, awake: false, pending: false, awaiting: false, lastResult: '' };
  S.lastCommand = null;
  clearTimeout(autoClimateTimer);
  autoClimateTimer = null;
  resetAutoClimateGuard();
  S.autoClimate = { lastTemp: null, lastAt: 0, target: null, extras: [] };
  S.transfer = null;
  S.vehicleStale = false;
  S.lastUpdate = 0;
  S.lastPayloadTs = 0;
  S.presence = { at: 0, until: 0, reason: '' };
  try { if (typeof _clearPresenceRenderTimer === 'function') _clearPresenceRenderTimer(); } catch {}
}

/** New car/channel: the old rolling epoch and device slot no longer apply.
    Same-VIN refresh keeps them so slots/revocation survive a code rotation. */
function resetRollingForNewCar() {
  // The old car/channel preference must not stay ON while its gate is reset.
  try {
    if (S.settings && S.settings.security) S.settings.security.rollingCodes = false;
  } catch {}
  try {
    const gate = typeof window !== 'undefined' ? window.RollingCodeGate : null;
    if (gate && typeof gate.reset === 'function') {
      gate.reset();
      // gate.reset() deliberately keeps the device identity (DESIGN D8), but a
      // new car/channel must not keep the old device id in RAM: the storage key
      // is deleted below and _ensureDeviceId() would otherwise return the old
      // RAM value for the rest of this session (and a different one after a
      // reload). Clearing it makes this session mint and persist the new id.
      gate.deviceId = '';
    }
  } catch {}
  try {
    if (typeof storeDel === 'function') { storeDel(ROLLING_STATE_KEY); storeDel(ROLLING_DEVICE_KEY); }
  } catch {}
  // 5.52: drop pending confirmations of the old car (no late cmd_confirm to the new HU).
  try {
    const cg = typeof window !== 'undefined' ? window.CommandConfirmGate : null;
    if (cg && typeof cg.handleDisconnect === 'function') cg.handleDisconnect('switch_car');
  } catch {}
}

/* ================= 5.48: multi-car switcher ================= */
function openCarsModal() {
  const cars = Array.isArray(S.cars) ? S.cars : [];
  const cur = S.car && !S.car.demo ? S.car : null;
  const rows = cars.map((c, i) => {
    const isCur = !!(cur && sameSavedCar(c, cur));
    const key = savedCarId(c, i);
    const name = c.name || 'Changan CS75 Plus';
    const vin = String(c.vin || '').trim();
    const sub = vin || (c.host ? String(c.host) : (c.key ? 'код привязки сохранён' : ('ID: ' + (c.id || '—'))));
    const chip = isCur
      ? `<span class="chip ${S.connected ? 'ok' : 'blue'}">${S.connected ? 'Подключён' : 'Текущий'}</span>`
      : '';
    return `<div class="car-row${isCur ? ' current' : ''}">
      <button type="button" class="car-pick" data-action="cars:pick" data-key="${esc(key)}"${isCur ? ' aria-current="true"' : ''}>
        <span class="ico">${icon('car')}</span>
        <span class="txt"><span class="t">${esc(name)}</span><span class="s">${esc(sub)}</span></span>
        ${chip}
      </button>
      ${!isCur ? `<button type="button" class="car-del icon-btn" data-action="cars:remove" data-key="${esc(key)}" aria-label="Удалить ${esc(name)}" title="Удалить">${icon('trash')}</button>` : ''}
    </div>`;
  }).join('');
  openModal(`
    <div class="row" style="align-items:flex-start;gap:10px">
      <div class="spacer"><h3>Мои автомобили</h3><p>Нажмите на автомобиль, чтобы переключиться</p></div>
      <button type="button" class="icon-btn" data-action="modal:cancel" aria-label="Закрыть">${icon('x')}</button>
    </div>
    <div class="car-list">${rows || '<div class="small muted" style="padding:6px 2px">Сохранённых автомобилей пока нет.</div>'}</div>
    <div class="modal-actions" style="margin-top:14px">
      <button type="button" class="btn primary block" data-action="cars:add">${icon('plus')} Добавить автомобиль</button>
    </div>`);
}

/**
 * Switch to another saved car: disconnect the old transport, replace S.car
 * wholly, drop the old car's live state (same cleanup as a channel change),
 * save, reconnect and toast «Переключено: <имя>».
 */
async function switchCar(id) {
  const idx = findSavedCarIndex(id);
  if (idx < 0) { toast('Автомобиль не найден', 'warn'); return false; }
  const next = safeClone(S.cars[idx]);
  if (!next) return false;
  if (S.car && sameSavedCar(next, S.car)) {
    // Already the current car: just close the switcher.
    try { if (typeof closeModal === 'function') closeModal(); } catch {}
    return false;
  }
  // A newer switch/pairing invalidates this continuation after the disconnect await.
  const gen = ++connectGen;
  const prev = S.car;
  const wasDemo = !!(prev?.demo || S.demo);
  const oldMgr = (typeof manager !== 'undefined') ? manager : null;
  if (oldMgr) {
    try {
      if (typeof oldMgr.disconnect === 'function') await oldMgr.disconnect();
      else if (typeof oldMgr.close === 'function') await oldMgr.close();
    } catch {}
    if (gen !== connectGen) return false;
    if (manager === oldMgr) manager = null;
  }
  if (wasDemo) {
    try { if (typeof demoResetState === 'function') demoResetState(); } catch {}
    S.demoBackup = null;
  }
  S.demo = false;
  S.connected = false;
  S.bleConnected = false;
  S.bleAuthorized = null;
  try { setTransportStatus('idle', ''); } catch {}
  resetCarSessionState();
  resetRollingForNewCar();
  // Runtime flags of the old car's remote start / auto-climate.
  try {
    if (typeof engineStopRequested !== 'undefined') engineStopRequested = false;
    if (typeof climateOffAfterStopAt !== 'undefined') climateOffAfterStopAt = 0;
    if (typeof autoClimateSeq !== 'undefined') autoClimateSeq++;
  } catch {}
  S.car = next;
  upsertSavedCar(S.car);
  save();
  try { if (typeof closeModal === 'function') closeModal(); } catch {}
  navigate('home');
  toast(`Переключено: ${S.car.name || 'Автомобиль'}`, 'ok');
  try {
    const pending = connectCar('auto', { forceAuto: true });
    if (pending && typeof pending.catch === 'function') pending.catch(() => {});
  } catch (e) {
    toast(e.message || 'Не удалось запустить подключение', 'warn');
  }
  return true;
}

async function removeSavedCar(key) {
  const idx = findSavedCarIndex(key);
  if (idx < 0) return false;
  const c = S.cars[idx];
  if (S.car && sameSavedCar(c, S.car)) {
    toast('Текущий автомобиль удалить нельзя', 'warn');
    return false;
  }
  const ok = await confirmDialog('Удалить автомобиль?', `${c.name || 'Автомобиль'}${c.vin ? ' · ' + c.vin : ''} будет удалён из списка на этом устройстве.`, 'Удалить', true);
  if (!ok) { openCarsModal(); return false; }
  const at = S.cars.findIndex(x => sameSavedCar(x, c));
  if (at >= 0) S.cars.splice(at, 1);
  persistCarsList();
  save();
  render();
  toast('Автомобиль удалён', 'ok');
  openCarsModal();
  return true;
}

/**
 * v4 pairing flow: pair_hello/challenge/confirm/transfer/ack/done over MQTT
 * (all usable brokers in parallel) or local HTTP when a HU host is given.
 * Shows the SAS on the phone; the owner confirms on the HU screen; the new
 * ck/cid/epoch arrive only inside the AEAD transfer and are stored in vault.
 */
async function runV4Pairing(p) {
  if (!p || p.v !== 4) { toast('Нужна привязка v4 (QR или код CH4-… с экрана ГУ)', 'bad'); return false; }
  const gen = ++qrApplyGen;
  if (p.manual) {
    setPairStatus('Поиск ГУ на брокерах (pair_probe)…');
    toast('Ищем ГУ…', 'info');
  } else {
    const remain = Number(p.expMs) - Date.now();
    if (!(remain > 0)) { toast('Срок действия QR истёк — обновите QR на ГУ', 'bad'); return false; }
    setPairStatus('Отправка pair_hello…');
  }
  let res;
  try {
    const client = new V4PairingClient({
      prefix: S.settings?.mqtt?.prefix || 'changan',
      host: p.host || '',
      port: p.port || 8765,
      brokers: Array.isArray(p.brokers) && p.brokers.length ? p.brokers : undefined,
    });
    res = await client.pair({
      ticket: p,
      phoneName: p.name || phoneDisplayName(),
      onProgress: (stage, data = {}) => {
        if (gen !== qrApplyGen) return;
        if (stage === 'probe') setPairStatus('Ждём ответ ГУ (pair_announce)…');
        else if (stage === 'announce') setPairStatus('ГУ найден (' + (data.huName || 'Changan') + '), отправляем hello…');
        else if (stage === 'hello') setPairStatus('Ожидание подтверждения ключа от ГУ…');
        else if (stage === 'challenge') {
          setPairStatus('Код сверки: ' + data.sas + '. Сверьте с экраном ГУ и нажмите «Подключить» на ГУ.');
          toast('Код сверки: ' + data.sas + ' — сверьте с экраном ГУ', 'ok');
        } else if (stage === 'confirmed') setPairStatus('Код ' + (data.sas || '') + ' подтверждён. Нажмите «Подключить» на экране ГУ (ожидание до 2 мин)…');
        else if (stage === 'transfer') setPairStatus('Ключ канала получен, сохраняем…');
        else if (stage === 'done') setPairStatus('Привязка завершена');
      },
    });
  } catch (e) {
    if (gen !== qrApplyGen) return false;
    setPairStatus('');
    toast(e?.message || 'Привязка v4 не завершена', 'bad');
    return false;
  }
  if (gen !== qrApplyGen) return false;
  if (!res || res.ok !== true || !res.cid || !res.channelKey || !res.epoch) {
    toast('Привязка v4 не завершена: нет ключа канала', 'bad');
    return false;
  }
  const prov = applyQrProvisioning(p);
  if (prov.noBrokerSync) p.noBrokerSync = true;
  else if (prov.brokers > 0) p.noBrokerSync = false;
  else p.keepBrokerSyncPause = true;
  for (const w of prov.warnings) toast(w, 'warn');
  return applyPairing({
    v: 4,
    cid: res.cid,
    epoch: res.epoch,
    channelKey: res.channelKey,
    name: res.huName || p.name || 'Changan CS75 Plus',
    vin: p.vin || '',
    host: p.host || '',
    port: p.port || 8765,
    noBrokerSync: p.noBrokerSync,
    keepBrokerSyncPause: p.keepBrokerSyncPause,
  }, gen);
}

/**
 * Applies a COMPLETED v4 pairing (cid/epoch/channelKey from pair_transfer)
 * atomically and starts connection over every available channel. No v3
 * QR/code/secret is accepted here: p.v must be 4.
 */
async function applyPairing(p, generation = null) {
  if (!p || Number(p.v) !== 4) { toast('Нужна привязка v4 (QR или код CH4-…)', 'bad'); return false; }
  const cid = String(p.cid || '').toLowerCase();
  const epoch = Number(p.epoch);
  const channelKey = String(p.channelKey || '').toLowerCase();
  if (!/^c4[0-9a-f]{32}$/.test(cid) || !Number.isInteger(epoch) || epoch < 1 || !isV4ChannelKey(channelKey)) {
    toast('Некорректные данные привязки v4', 'bad');
    return false;
  }
  const { host, port } = splitHostPort(p.host || '', p.port || 8765);
  const vin = String(p.vin || '').trim().toUpperCase();
  if (vin && !validVin(vin)) { toast('VIN: 17 символов A-Z 0-9 или оставьте поле пустым', 'bad'); return false; }
  connectGen++;
  const next = {
    v: 4,
    id: 'CAR-' + cid.slice(-6).toUpperCase(),
    name: p.name || 'Changan CS75 Plus',
    model: p.name || 'CS75 Plus 4gen',
    vin,
    cid,
    channelId: cid,
    epoch,
    channelKey,
    host: host || '',
    port: Number.isFinite(Number(port)) && Number(port) > 0 ? Number(port) : 8765,
    demo: false,
    transport: 'auto',
  };
  const prev = S.car && !S.car.demo ? S.car : null;
  const sameCar = sameCarIdentity(prev, next);
  const cidChanged = !prev || String(prev.cid || prev.channelId || '').toLowerCase() !== cid;
  if (cidChanged) {
    // 5.75: new channel/provisioning must not stick to the previous active broker;
    // reset the saved choice so the phone starts from the default (EMQX) and all brokers.
    try {
      const bm0 = brokerManager();
      if (bm0 && typeof bm0.resetActiveBroker === 'function') bm0.resetActiveBroker();
      else if (bm0 && typeof bm0.setActiveBroker === 'function') bm0.setActiveBroker(null);
    } catch { /* ignore */ }
  }
  if (typeof manager !== 'undefined' && manager) {
    try { await manager.disconnect(); } catch {}
    manager = null;
  }
  if (generation != null && generation !== qrApplyGen) return false;
  // New cid = new channel: old live state and rolling epoch belong to it.
  if (!prev || !sameCar) {
    resetCarSessionState();
    resetRollingForNewCar();
  }
  const keep = prev && sameCar ? { ...prev } : {};
  for (const f of LEGACY_CAR_FIELDS) { try { delete keep[f]; } catch {} }
  const pausedBefore = prev?.noBrokerSync === true;
  if (p.noBrokerSync === true) next.noBrokerSync = true;
  else if (p.noBrokerSync === false) delete keep.noBrokerSync;
  else if (p.keepBrokerSyncPause === true && pausedBefore && sameCar) next.noBrokerSync = true;
  else delete keep.noBrokerSync;
  S.car = { ...keep, ...next };
  S.demo = false;
  S.legacyProfileV3 = false;
  try { S.screen = 'pair'; if (typeof closeModal === 'function') closeModal(); } catch {}
  save();
  navigate('home');
  try {
    const pending = connectCar('auto', { forceAuto: true });
    if (pending && typeof pending.catch === 'function') pending.catch(() => {});
  } catch (e) {
    toast(e.message || 'Не удалось запустить подключение', 'warn');
  }
  return true;
}

/**
 * Imports QR-carried provisioning before the transport starts:
 * - broker list (strict schema, quarantine/alert preserved, broker_sync bumps)
 * - optional signed-feed HTTPS URLs (ES256 feed still verifies the payload)
 * Returns a compact summary for the toast/log; never throws.
 */
function applyQrProvisioning(p) {
  const res = { brokers: 0, feed: 0, warnings: [], noBrokerSync: false };
  if (!p || typeof p !== 'object') return res;
  if (p.brokersError) res.warnings.push('Брокеры из QR: ' + p.brokersError);
  const list = Array.isArray(p.brokers) ? p.brokers : [];
  const total = Number(p.brokersTotal) || 0;
  // `bt` present means the HU had to trim its broker list (or the marker is
  // broken). Without the marker the list is complete by definition.
  const btPresent = p.brokersTotalPresent === true
    || (p.brokersTotalPresent === undefined && total > 0);
  const importList = () => {
    try {
      const r = importQrBrokers(list);
      if (r && r.ok) res.brokers = r.brokers.length;
      else res.warnings.push('Брокеры из QR отклонены: ' + ((r && r.errors && r.errors[0]) || (r && r.reason) || 'некорректный список'));
    } catch (e) { res.warnings.push('Брокеры из QR не загружены: ' + (e?.message || e)); }
  };
  if (btPresent) {
    let why = '';
    if (!Number.isInteger(total) || total <= 0) why = 'маркер списка брокеров некорректен';
    else if (!list.length) why = `список брокеров не поместился/не включён (0 из ${total})`;
    else if (total < list.length) why = `маркер списка брокеров меньше списка (${list.length} из ${total})`;
    else if (total > list.length) why = `список брокеров усечён (${list.length} из ${total})`;
    if (why) {
      // Never import a prefix and never let broker_sync push the phone list
      // over the HU's full list: sync stays paused until a full QR or an
      // explicit user change clears the flag.
      res.noBrokerSync = true;
      res.warnings.push(`QR: ${why} — список не изменён, синхронизация с ГУ приостановлена`);
    } else {
      importList();
    }
  } else if (list.length) {
    importList();
  }
  if (Array.isArray(p.feedUrls) && p.feedUrls.length) {
    try {
      const fr = setBrokerFeedUrlsFromQr(p.feedUrls);
      if (fr && fr.ok) res.feed = fr.urls.length;
      else res.warnings.push(fr?.error || 'URL фида из QR отклонён');
    } catch (e) { res.warnings.push('URL фида из QR не загружен: ' + (e?.message || e)); }
  }
  return res;
}

async function scanImage(file) {
  if (!file) return;
  try {
    const bmp = await createImageBitmap(file);
    if ('BarcodeDetector' in window) {
      const detector = new BarcodeDetector({ formats: ['qr_code'] });
      const codes = await detector.detect(bmp);
      if (!codes.length) throw new Error('QR не найден на фото');
      await handleQrText(codes[0].rawValue);
      return;
    }
    if (window.jsQR) {
      const canvas = document.createElement('canvas');
      canvas.width = bmp.width; canvas.height = bmp.height;
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      ctx.drawImage(bmp, 0, 0);
      const data = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = window.jsQR(data.data, canvas.width, canvas.height);
      if (!code) throw new Error('QR не найден на фото');
      await handleQrText(code.data);
      return;
    }
    throw new Error('Декодер QR не поддерживается');
  } catch (e) { toast('Не удалось прочитать фото: ' + e.message, 'bad'); }
}

async function handleQrText(text) {
  let p;
  try {
    p = parsePairing(text);
  } catch (e) {
    toast(e.message || 'Некорректный QR привязки', 'bad');
    return;
  }
  if (!p || p.v !== 4) { toast('Нужен QR привязки v4 с экрана ГУ', 'bad'); return; }
  if (p.provision) {
    // 5.75: scanned provisioning QR/link only opens the explicit confirmation prompt.
    S.pendingProvision = p;
    S.provisionError = '';
    S.screen = 'pair';
    try { render(); } catch {}
    return;
  }
  if (p.manual) { handleManualPair(); return; }
  const qrPort = Number(p.port);
  if (!Number.isFinite(qrPort) || qrPort < 1 || qrPort > 65535) { toast('Порт ГУ: 1–65535', 'bad'); return; }
  if (p.host && /[\s\x00-\x1f]/.test(String(p.host))) { toast('Адрес ГУ содержит недопустимые символы', 'bad'); return; }
  if (!(Number(p.expMs) > Date.now())) { toast('Срок действия QR истёк — обновите QR на ГУ', 'bad'); return; }
  // Broken/inconsistent broker marker: reject BEFORE disconnecting/provisioning
  // so a live manager/state/broker list stays intact.
  if (p.brokersTotalInvalid
      || (p.brokersTotalPresent && Array.isArray(p.brokers) && p.brokers.length && p.brokersTotal < p.brokers.length)) {
    toast('Маркер списка брокеров в QR некорректен: список не применён', 'bad');
    return;
  }
  $('#pair-vin') && ($('#pair-vin').value = p.vin || '');
  $('#pair-name') && ($('#pair-name').value = p.name || 'ChanONE');
  // Old transport goes down BEFORE the handshake: broker_sync must never be
  // pushed to the previous HU while the new pairing is in progress.
  if (typeof manager !== 'undefined' && manager) {
    try { await manager.disconnect(); } catch {}
    manager = null;
  }
  setPairStatus('QR распознан, отправляем pair_hello…');
  const ok = await runV4Pairing(p);
  if (ok && Array.isArray(p.feedUrls) && p.feedUrls.length) {
    try {
      const pr = requestBrokerFeedRefresh({ force: true });
      if (pr && typeof pr.then === 'function') pr.then(r => {
        if (r && r.applied === true) toast('Брокеры обновлены из подписанного фида (v' + r.version + ')', 'ok');
      }).catch(() => {});
    } catch {}
  }
}

async function handleManualPair() {
  const raw = ($('#pair-code')?.value || '').trim();
  let prov = null;
  if (raw) {
    try {
      if (/^changan:\/\/provision/i.test(raw)) prov = parseProvisionUri(raw);
      else if (/^#?(?:provision(?:=|\?)|prov(?:=|&))/i.test(raw)) prov = parseProvisionFromUrlParts(raw, '');
    } catch (e) {
      toast('Активация: ' + (e?.message || 'некорректная ссылка активации'), 'bad');
      return false;
    }
  }
  if (prov) {
    S.pendingProvision = prov;
    S.provisionError = '';
    S.screen = 'pair';
    try { render(); } catch {}
    return true;
  }
  const p = pairingFromForm();
  if (!p) return false;
  if (typeof manager !== 'undefined' && manager) {
    try { await manager.disconnect(); } catch {}
    manager = null;
  }
  return runV4Pairing(p);
}

/* ================= bluetooth key ================= */
function bleUiAvailable() {
  return (typeof window.bleAvailable === 'function' ? window.bleAvailable() : !!(navigator.bluetooth && navigator.bluetooth.requestDevice));
}

const BLE_SERVICE_UUID = 'c4a90001-5105-4c48-9b7a-7105c4a90001';

function bleBridgeUsable(bridge) {
  if (!bridge) return false;
  try {
    if (typeof bridge.isAvailable === 'function') return !!bridge.isAvailable();
    if (typeof bridge.available === 'function') return !!bridge.available();
    return true;
  } catch { return false; }
}

function bleUiDetail() {
  if (typeof window.bleAvailable === 'function' && window.bleAvailable()) {
    if (bleBridgeUsable(window.ChangBLE)) return 'Нативный мост ChangBLE';
    if (bleBridgeUsable(window.AndroidBLE)) return 'Нативный мост AndroidBLE';
    return 'BLE доступен';
  }
  if (navigator.bluetooth && navigator.bluetooth.requestDevice) return 'Web Bluetooth';
  if (licenseWebMode()) return 'BLE доступен только в приложении Android';
  return 'Нет моста и Web Bluetooth';
}

/* ================= BLE indicator & command priority ================= */
let bleUiWindowBound = false;
let lastBleUiKey = null;

/** Live BLE link state from the bridge/transport when it exposes one. */
function bleBridgeConnected() {
  if (typeof window === 'undefined') return null;
  try {
    const bt = window.BleTransport;
    if (bt) {
      for (const k of ['isConnected', 'connected']) {
        const v = bt[k];
        const r = typeof v === 'function' ? v() : v;
        if (typeof r === 'boolean') return r;
      }
      if (typeof bt.getState === 'function') {
        const st = bt.getState();
        if (st && typeof st === 'object' && st.connected != null) return !!st.connected;
        if (typeof st === 'boolean') return st;
      }
    }
  } catch { /* ignore */ }
  for (const bridge of [window.ChangBLE, window.AndroidBLE]) {
    try {
      if (!bridge) continue;
      if (typeof bridge.isConnected === 'function') return !!bridge.isConnected();
      if (typeof bridge.getState === 'function') {
        const raw = bridge.getState();
        const st = typeof raw === 'string' ? JSON.parse(raw || '{}') : raw;
        if (st && typeof st === 'object' && st.connected != null) return !!st.connected;
      }
    } catch { /* ignore */ }
  }
  return null;
}

/** Live BLE transport health (watchdog freshness + HU authorization verdict). */
function bleTransportInfo() {
  let bt = null;
  try {
    const cur = manager?.current;
    if (cur && typeof cur.isHealthy === 'function') bt = cur;
    else if (typeof window !== 'undefined' && window.BleTransport && typeof window.BleTransport.isHealthy === 'function') bt = window.BleTransport;
  } catch { /* ignore */ }
  if (!bt) return { healthy: null, authorized: null };
  let healthy = null;
  try { healthy = bt.isHealthy() === true; } catch { healthy = null; }
  const auth = bt._authorized;
  return { healthy, authorized: auth === true ? true : auth === false ? false : null };
}

function bleConnectionState() {
  const bridge = bleBridgeConnected();
  const active = String(manager?.activeMode || manager?.mode || '');
  const health = bleTransportInfo();
  // Only a fresh, authorized link counts as connected: a silent BLE leg (no
  // watchdog answer) or an auth rejection must not keep the icon lit.
  const usable = !S.vehicleStale && health.healthy !== false && health.authorized !== false;
  const managerBle = active === 'ble' && !!S.connected && usable;
  // A stale S.bleConnected flag must never keep the icon lit after the bridge
  // reports the link down (bridge === false is authoritative).
  const flagBle = S.bleConnected === true && bridge !== false && usable;
  const connected = managerBle || (bridge === true && usable) || flagBle;
  return {
    connected, managerBle, bridge, available: bleUiAvailable(), active,
    healthy: health.healthy, authorized: health.authorized,
    denied: health.authorized === false,
    checking: connected && health.authorized !== true,
  };
}

/** Which channel carries control commands right now: BLE wins when connected. */
function commandPathInfo() {
  const ble = bleConnectionState();
  const active = ble.active;
  if (ble.managerBle) return { mode: 'ble', ble, label: 'Команды: Bluetooth (приоритет)', short: 'Bluetooth', cls: 'ok' };
  if (active === 'ble') return { mode: 'ble', ble, label: ble.denied ? 'Команды: Bluetooth (нет доступа)' : 'Команды: Bluetooth (подключение…)', short: 'Bluetooth', cls: 'warn' };
  if (active === 'mqtt') return { mode: 'mqtt', ble, label: ble.connected ? 'Команды: MQTT (BLE подключён)' : 'Команды: MQTT', short: 'MQTT', cls: '' };
  if (active === 'http') return { mode: 'http', ble, label: 'Команды: Wi-Fi', short: 'Wi-Fi', cls: '' };
  if (active === 'demo') return { mode: 'demo', ble, label: 'Команды: демо', short: 'Демо', cls: 'warn' };
  if (ble.connected) return { mode: 'ble', ble, label: 'Команды: Bluetooth (приоритет)', short: 'Bluetooth', cls: 'ok' };
  return { mode: 'none', ble, label: 'Команды: нет канала', short: 'нет канала', cls: 'warn' };
}

/** Header/status Bluetooth indicator: green only for a confirmed (ACK) BLE link. */
function bleIndicatorHtml() {
  const path = commandPathInfo();
  const ble = path.ble;
  const on = ble.connected && ble.authorized === true;
  const label = ble.denied ? 'Bluetooth: нет доступа'
    : on ? 'Bluetooth подключён'
      : ble.connected ? 'Bluetooth: проверка…'
        : 'Bluetooth не подключён';
  const color = on ? 'var(--accent)' : ble.connected ? 'var(--warn, #d9a441)' : 'var(--muted)';
  return `<span class="ble-indicator${on ? ' on' : ''}" role="img" aria-label="${esc(label)}" title="${esc(label + ' · ' + path.label)}" style="display:inline-flex;align-items:center;justify-content:center;width:30px;height:30px;border-radius:50%;flex:none;color:${color};background:${on ? 'var(--accent-soft)' : 'var(--inset)'};opacity:${on ? '1' : ble.connected ? '.85' : '.55'};box-shadow:${on ? '0 0 0 3px color-mix(in srgb, var(--accent) 14%, transparent)' : 'none'}">${icon('bluetooth')}</span>`;
}

function onBleUiChange(ev) {
  try {
    const d = ev && ev.detail;
    if (d && d.mode !== undefined) {
      if (d.ble === true) S.bleConnected = true;
      else if (bleBridgeConnected() !== true) S.bleConnected = false;
    }
  } catch { /* ignore */ }
  scheduleRender();
}

function syncBleUi() {
  if (typeof window !== 'undefined' && !bleUiWindowBound) {
    for (const ev of ['changan-ble-status', 'changan-ble-changed', 'changan-ble-connection', 'changan-transport-changed']) {
      try { window.addEventListener(ev, onBleUiChange); } catch { /* ignore */ }
    }
    bleUiWindowBound = true;
  }
}

/** Poll for bridge-level BLE changes (the native side may not emit a DOM event). */
function pollBleUi() {
  const path = commandPathInfo();
  const ble = path.ble;
  // Health/authorization are part of the key: a watchdog or auth change without
  // a DOM event must still repaint the indicator.
  const key = path.mode + '|' + ble.connected + '|' + ble.available + '|' + String(ble.healthy) + '|' + String(ble.authorized);
  if (lastBleUiKey === key) return;
  lastBleUiKey = key;
  scheduleRender();
}

/** Keep explicit modes intact; 'auto' always lets TransportManager connect BLE
    and network channels together (a live BLE bridge no longer hides MQTT/HTTP). */
function effectiveTransportMode(mode) {
  const m = mode || S.car?.transport || S.settings.mode || 'auto';
  if (m === 'demo' || m === 'ble' || m === 'http' || m === 'mqtt') return m;
  return 'auto';
}

async function scanBleDevices() {
  const bridge = bleBridgeUsable(window.ChangBLE) ? window.ChangBLE : bleBridgeUsable(window.AndroidBLE) ? window.AndroidBLE : null;
  if (!bridge) { toast('Нет нативного BLE-моста: используйте Chrome/HTTPS (Web Bluetooth)', 'bad'); return; }
  try {
    if (typeof bridge.startScan === 'function') {
      try { bridge.startScan(JSON.stringify([BLE_SERVICE_UUID]), 5000); }
      catch { bridge.startScan(); }
    }
    await sleep(2500);
    try { bridge.stopScan?.(); } catch {}
    let list = [];
    if (typeof bridge.listDevices === 'function') {
      try { list = JSON.parse(bridge.listDevices() || '[]'); } catch {}
    }
    S.bleDevices = Array.isArray(list) ? list : [];
    scheduleRender();
    if (!S.bleDevices.length) {
      toast(typeof bridge.listDevices === 'function'
        ? 'Устройства Changan Extra не найдены'
        : 'Мост не отдаёт список устройств: нажмите «Подключиться» для поиска', 'warn');
    }
  } catch (e) {
    toast('BLE-скан: ' + e.message, 'bad');
  }
}

function screenBleKey() {
  return `<div class="auth-wrap" style="max-width:560px">
    <div class="auth-logo"><img src="assets/icon-512.png" alt=""><div class="name">ChanONE</div><h1>Bluetooth-ключ</h1><p>Активируйте оба ползунка</p></div>
    <div class="card">
      <div class="row" style="margin-bottom:10px;gap:8px;align-items:center">${bleIndicatorHtml()}<div class="small ${bleConnectionState().connected ? 'bold' : 'muted'}">${esc(commandPathInfo().label)}</div></div>
      <div class="switch-row"><div class="txt"><div class="t">Открытие и закрытие</div><div class="s">Замки рядом с авто</div></div><div class="switch ${S.btKey.unlock ? 'on' : ''}" data-action="ble:toggle" data-key="unlock"></div></div>
      <div class="hr"></div>
      <div class="switch-row"><div class="txt"><div class="t">Запуск и поездка</div><div class="s">Запуск с телефона</div></div><div class="switch ${S.btKey.drive ? 'on' : ''}" data-action="ble:toggle" data-key="drive"></div></div>
      <div class="auth-note">Сначала нижний ползунок, затем верхний; на ключе дважды кнопка запирания. Детали — в «Руководстве».</div>
      <button class="btn primary block" data-action="ble:test" style="margin-top:14px">${icon('bluetooth')} Проверить Bluetooth</button>
      <button class="btn block" data-action="ble:skip" style="margin-top:8px">${icon('arrow')} Продолжить</button>
    </div>
  </div>`;
}

async function testBle() {
  if (!bleUiAvailable()) { toast('BLE недоступен: нужен нативный мост приложения или Chrome/Android и HTTPS.', 'bad'); return; }
  const native = bleBridgeUsable(window.ChangBLE) || bleBridgeUsable(window.AndroidBLE);
  toast(native ? 'Ищу Changan Extra через нативный мост…' : 'Выберите устройство Changan в списке Bluetooth…');
  try {
    if (manager) { try { await manager.disconnect(); } catch {} }
    manager = makeManager('ble');
    await manager.connect('ble');
    S.bleConnected = true;
    toast('Bluetooth подключён', 'ok');
    S.connected = true;
    setTransportStatus('connected', 'ble');
    scheduleRender();
  } catch (e) {
    toast(e.message, 'bad');
  }
}

/* ================= control PIN ================= */
function screenPin() {
  const stage = S.pinStage;
  const title = stage === 'confirm' ? 'Повторите PIN'
    : (pinLegacy() ? 'Задать новый PIN' : (S.pinHash ? 'Изменить PIN входа' : 'Задайте PIN входа'));
  return `<div class="auth-wrap" style="max-width:430px">
    <div class="auth-logo"><img src="assets/icon-512.png" alt=""><div class="name">ChanONE</div><h1>${title}</h1><p>6 цифр · защита входа</p></div>
    <div class="card">
      ${pinDots(S.pinEntry)}
      <div class="center small muted" style="margin-bottom:8px">${stage === 'confirm' ? 'Повторите 6 цифр' : '6 цифр, не из банка'}</div>
      ${pinKeypad('pin')}
      ${S.demo || S.car?.demo ? `<button class="btn ghost block" data-action="pin:demo" style="margin-top:10px">Использовать демо-PIN 123456</button>` : ''}
      <button class="btn ghost block" data-action="nav:profile" style="margin-top:8px">Отмена</button>
    </div>
  </div>`;
}

async function handlePinKey(key) {
  if (S.pinEntry.length >= 6) return;
  S.pinEntry += key;
  if (S.settings.vibration) haptic(5);
  if (S.pinEntry.length === 6) {
    if (S.pinStage === 'set') {
      S.pinFirst = S.pinEntry;
      S.pinEntry = '';
      S.pinStage = 'confirm';
      render();
      return;
    }
    if (S.pinStage === 'confirm') {
      if (S.pinEntry !== S.pinFirst) {
        toast('Коды не совпадают. Попробуйте ещё раз.', 'bad');
        S.pinEntry = '';
        S.pinFirst = '';
        S.pinStage = 'set';
        render();
        return;
      }
      S.pinSalt = randomHex(16);
      S.pinHash = await pinHash(S.pinEntry, S.pinSalt);
      S.pinEntry = '';
      S.pinFirst = '';
      S.pinStage = 'set';
      const after = S.pinAfter || 'change';
      S.pinAfter = null;
      // Enabling the lock is exactly this set flow; changing keeps the state.
      if (after === 'enable') S.pinLock = true;
      save();
      toast(after === 'enable' ? 'PIN установлен и включён' : 'PIN изменён', 'ok');
      leavePinFlow();
    }
  } else {
    render();
  }
}

function openPinModal(ctx) {
  // A live PIN modal owns the keypad: re-opening (e.g. Enter on the still
  // focused switch) would null its ctx and silently turn the visible modal
  // into a no-op. Ignore the duplicate request.
  if (pinModalCtx && $('#pin-modal-dots')) return;
  // Another modal is open: replace it safely. Stop a live QR scanner first
  // (camera stream + qrLoop would otherwise keep running with no UI), and
  // resolve the replaced dialog's promise so its waiting code does not hang.
  if (modalIsOpen()) {
    try { closeQrScanner(); } catch {}
    if (modalResolve) { const resolve = modalResolve; modalResolve = null; resolve(false); }
    closeModal();
  }
  // Never keep a context from a previous/refused modal: a hidden ctx would
  // intercept keys and could run the protected action without any UI.
  pinModalCtx = null;
  pinModalValue = '';
  loadPinModalGuard();
  if (pinModalCooldownUntil > Date.now()) {
    const sec = Math.max(1, Math.ceil((pinModalCooldownUntil - Date.now()) / 1000));
    toast(`Слишком много попыток: повторите через ${sec} с`, 'bad');
    return;
  }
  openModal(`
    <h3>${esc(ctx.title || 'PIN входа')}</h3>
    <p>${esc(ctx.subtitle || 'Введите текущий 6-значный PIN')}</p>
    <div id="pin-modal-dots">${pinDots('')}</div>
    <div id="pin-modal-keypad">${pinKeypad('pinmodal')}</div>
    <div class="modal-actions"><button class="btn ghost" data-action="pinmodal:forgot">Забыли PIN?</button><button class="btn ghost" data-action="modal:cancel">Отмена</button></div>
  `);
  // Set after openModal: openModal releases any stale modal state.
  pinModalCtx = ctx;
}

function updatePinModal() {
  const d = $('#pin-modal-dots');
  if (!d) return;
  const n = String(pinModalValue || '').length;
  const live = d.querySelector('.pin-display');
  if (!live) { d.innerHTML = pinDots(pinModalValue); return; }
  // Update inside the existing live region: replacing the node itself makes
  // screen readers miss the change.
  live.setAttribute('aria-label', `Введено ${Math.min(6, n)} из 6`);
  live.innerHTML = pinDotsInner(pinModalValue);
}

// PIN modal has the same guard as the lock screen: attempts and cooldown are
// persisted so reopening the modal neither resets the series nor the penalty.
const PIN_MODAL_GUARD_KEY = 'changan_pin_modal_guard';
let pinModalCooldownUntil = 0;
function loadPinModalGuard() {
  try {
    const st = pinGuardStorage();
    const g = st ? JSON.parse(st.getItem(PIN_MODAL_GUARD_KEY) || 'null') : null;
    const until = g && typeof g === 'object' ? Number(g.until) || 0 : 0;
    pinModalCooldownUntil = until > Date.now() ? until : 0;
    const att = g && typeof g === 'object' ? Number(g.attempts) || 0 : 0;
    // An expired cooldown starts a fresh series, exactly like the lock screen.
    pinModalAttempts = pinModalCooldownUntil ? 0 : Math.max(0, Math.min(LOCK_MAX_ATTEMPTS - 1, att));
  } catch { pinModalCooldownUntil = 0; pinModalAttempts = 0; }
}
function savePinModalGuard() {
  try {
    const st = pinGuardStorage();
    if (st) st.setItem(PIN_MODAL_GUARD_KEY, JSON.stringify({ until: pinModalCooldownUntil || 0, attempts: pinModalAttempts || 0 }));
  } catch {}
}
function clearPinModalGuard() {
  pinModalCooldownUntil = 0;
  try { pinGuardStorage()?.removeItem(PIN_MODAL_GUARD_KEY); } catch {}
}

async function handlePinModalKey(key) {
  if (pinModalValue.length >= 6) return;
  if (pinModalCooldownUntil > Date.now()) return; // enforced during cooldown
  pinModalValue += key;
  updatePinModal();
  if (pinModalValue.length === 6) {
    const ok = await verifyPin(pinModalValue);
    if (!ok) {
      pinModalAttempts += 1;
      pinModalValue = '';
      updatePinModal();
      if (pinModalAttempts >= LOCK_MAX_ATTEMPTS) {
        pinModalAttempts = 0;
        pinModalCooldownUntil = Date.now() + LOCK_COOLDOWN_MS;
        savePinModalGuard();
        toast('Слишком много попыток: повторите позже', 'bad');
        closeModal();
      } else {
        savePinModalGuard();
        toast(`Неверный PIN (попытка ${pinModalAttempts} из ${LOCK_MAX_ATTEMPTS})`, 'bad');
      }
      return;
    }
    pinModalAttempts = 0;
    clearPinModalGuard();
    const ctx = pinModalCtx;
    closeModal();
    if (ctx?.run) await ctx.run();
  }
}

async function verifyPin(pin) {
  if (!S.pinHash || !S.pinSalt) return false;
  const h = await pinHash(pin, S.pinSalt);
  return constantTimeEqual(h, S.pinHash);
}

function startPinSetup(after) {
  S.pinAfter = after;
  S.pinStage = 'set';
  S.pinEntry = '';
  S.pinFirst = '';
  navigate('pin');
}

// Finishing/cancelling the PIN wizard must not leave 'pin' as the previous
// screen: Back from profile would reopen the wizard.
function leavePinFlow() {
  S.pinEntry = '';
  S.pinFirst = '';
  S.pinStage = 'set';
  S.pinAfter = null;
  navStack = navStack.filter(s => s !== 'pin');
  // Entering the wizard pushed the screen we came from (usually 'profile').
  // A replace navigation keeps that entry, so Back would reopen profile and do
  // nothing visible. Drop the duplicate before replacing.
  if (navStack[navStack.length - 1] === 'profile') navStack.pop();
  navigate('profile', { replace: true });
}

async function togglePinLock() {
  // Same "enabled" test as the switch/status UI (pinLockEnabled), not the raw
  // persisted flag: a pinLock without salt/hash protects nothing.
  if (pinLockEnabled()) {
    // Disabling requires the current PIN.
    openPinModal({
      title: 'Отключить PIN',
      subtitle: 'Введите текущий PIN, чтобы отключить защиту входа',
      run: async () => {
        S.pinLock = false;
        S.pinHash = '';
        S.pinSalt = '';
        save();
        render();
        toast('PIN отключён', 'ok');
      },
    });
    return;
  }
  // A legacy salt-less hash cannot be verified: allow disabling it so the
  // user is not trapped in a modal where every PIN is wrong.
  if (pinLegacy()) {
    S.pinLock = false;
    S.pinHash = '';
    S.pinSalt = '';
    save();
    render();
    toast('Устаревший PIN отключён. Задайте новый PIN.', 'ok');
    return;
  }
  // Protection is off (or the stored hash is invalid): the set flow
  // (after='enable') turns the lock on at the end.
  startPinSetup('enable');
}

async function changePin() {
  // The old PIN is only a gate while the lock is active. With protection off
  // (or a legacy salt-less hash) the stored hash protects nothing: allow a
  // fresh PIN instead of looping back into the old-PIN prompt.
  if (pinLockEnabled()) {
    openPinModal({
      title: 'Изменить PIN',
      subtitle: 'Сначала введите текущий PIN',
      run: async () => { startPinSetup('change'); },
    });
    return;
  }
  // No effective protection: setting a PIN enables it (the old 'change'
  // flow saved a PIN but left the lock off, while the toast said "PIN изменён").
  startPinSetup('enable');
}

async function runWithPin(action, params, label) {
  // PIN is an app-entry lock only: commands never ask for it.
  return doSend(action, params);
}

/* ================= app-entry PIN lock (parental lock) ================= */
const LOCK_COOLDOWN_MS = 30 * 1000;
const LOCK_MAX_ATTEMPTS = 5;
const PIN_GUARD_KEY = 'changan_pin_guard';
let lockCooldownTimer = null;
let lockRelockPending = false;

// Attempts/cooldown survive a reload: otherwise 5 fresh tries are free.
function pinGuardStorage() {
  try { return typeof localStorage !== 'undefined' ? localStorage : null; } catch { return null; }
}
function loadPinGuard() {
  const st = pinGuardStorage();
  if (!st) return;
  try {
    const g = JSON.parse(st.getItem(PIN_GUARD_KEY) || 'null');
    if (!g || typeof g !== 'object') return;
    const until = Number(g.until) || 0;
    S.lockCooldownUntil = until > Date.now() ? until : 0;
    S.lockAttempts = Math.max(0, Math.min(LOCK_MAX_ATTEMPTS - 1, Number(g.attempts) || 0));
  } catch {}
}
function savePinGuard() {
  const st = pinGuardStorage();
  if (!st) return;
  try { st.setItem(PIN_GUARD_KEY, JSON.stringify({ until: S.lockCooldownUntil || 0, attempts: S.lockAttempts || 0 })); } catch {}
}
function clearPinGuard() {
  const st = pinGuardStorage();
  if (!st) return;
  try { st.removeItem(PIN_GUARD_KEY); } catch {}
}

// The ONLY condition that may lock the app. Legacy builds stored pinHash
// alone; that must not lock anyone.
function pinLockEnabled() {
  return S.pinLock === true && !!S.pinSalt && !!S.pinHash;
}

// Legacy hash without salt can never be verified (verifyPin is false): treat it
// as invalid and ask for a re-setup instead of pretending the lock works.
function pinLegacy() {
  return !!S.pinHash && !S.pinSalt;
}

function ensureLockRoot() {
  if (typeof document === 'undefined') return null;
  let root = document.getElementById('lock-root');
  if (!root) {
    root = document.createElement('div');
    root.id = 'lock-root';
    document.body.appendChild(root);
  }
  return root;
}

function lockOverlayHtml() {
  const cooling = Math.max(0, Math.ceil(((S.lockCooldownUntil || 0) - Date.now()) / 1000));
  const err = S.lockError || '';
  const forgot = S.lockForgot
    ? `<div class="card lock-forgot">
        <div class="bold">Забыли PIN?</div>
        <div class="small muted" style="margin-top:4px">Введите пароль канала, чтобы отключить PIN.</div>
        <input class="input" id="lock-secret" type="password" aria-label="Пароль канала" placeholder="Пароль канала" style="margin-top:10px" ${S.lockForgotError ? 'aria-invalid="true"' : ''}>
        ${S.lockForgotError ? `<div class="lock-error">${esc(S.lockForgotError)}</div>` : ''}
        <div class="row" style="margin-top:10px;gap:8px">
          <button class="btn ghost" data-action="lock:forgot-cancel">Отмена</button>
          <button class="btn primary" data-action="lock:forgot-submit">Отключить PIN</button>
        </div>
      </div>`
    : `<div class="${S.lockShake ? 'shake' : ''}">${pinDots(S.lockEntry)}</div>
      <div class="lock-error" role="alert">${esc(err)}${cooling > 0 ? `<span id="lock-cooldown">${err ? ' · ' : ''}Попробуйте через ${cooling} с</span>` : ''}</div>
      ${pinKeypad('lock')}
      <button class="btn ghost block" data-action="lock:forgot" style="margin-top:12px">Забыли PIN?</button>`;
  return `<div class="lock-overlay" role="dialog" aria-modal="true" aria-label="Введите PIN">
    <div class="lock-panel">
      <img src="assets/icon-512.png" alt="" width="64" height="64" class="lock-logo">
      <h2>Введите PIN</h2>
      <p class="small muted">PIN защищает вход</p>
      ${forgot}
    </div>
  </div>`;
}

function renderLockOverlay() {
  if (typeof document === 'undefined') return;
  const root = ensureLockRoot();
  if (!root) return;
  // Preserve focus/value across the full re-render: every keypad digit used to
  // destroy the focused button, and a 450 ms shake re-render could wipe the
  // forgot-PIN input.
  const prev = document.activeElement;
  const inside = prev && prev !== root && root.contains(prev);
  const prevId = inside && prev.id ? prev.id : '';
  const prevAction = inside && !prevId ? (prev.getAttribute('data-action') || '') : '';
  const prevKey = inside && prevAction ? (prev.getAttribute('data-key') || '') : '';
  const prevValue = inside && 'value' in prev ? prev.value : null;
  root.innerHTML = S.locked ? lockOverlayHtml() : '';
  // Keep the live app running but not clickable/focusable under the overlay.
  const app = document.getElementById('app');
  if (app) {
    app.setAttribute('aria-hidden', S.locked ? 'true' : 'false');
    if (S.locked) app.setAttribute('inert', '');
    else app.removeAttribute('inert');
  }
  // #modal-root is a sibling of #app: it must be inert too, otherwise a hidden
  // modal button can be activated from under the lock.
  const modal = document.getElementById('modal-root');
  if (modal) {
    modal.setAttribute('aria-hidden', S.locked ? 'true' : 'false');
    if (S.locked) modal.setAttribute('inert', '');
    else modal.removeAttribute('inert');
  }
  if (!S.locked || !inside) return;
  const sel = prevId ? '#' + prevId
    : prevAction ? `[data-action="${prevAction}"]${prevKey ? `[data-key="${prevKey}"]` : ''}` : '';
  const el = sel ? root.querySelector(sel) : null;
  if (!el) return;
  if (prevValue != null && 'value' in el) el.value = prevValue;
  try { el.focus(); } catch { /* ignore */ }
}

function updateLockCooldownText() {
  if (typeof document === 'undefined') return;
  const el = document.getElementById('lock-cooldown');
  if (!el) return;
  const cooling = Math.max(0, Math.ceil(((S.lockCooldownUntil || 0) - Date.now()) / 1000));
  el.textContent = cooling > 0 ? `${S.lockError ? ' · ' : ''}Попробуйте через ${cooling} с` : '';
}

function trapLockTab(e) {
  const root = typeof document !== 'undefined' ? document.getElementById('lock-root') : null;
  if (!root) { if (e && e.preventDefault) e.preventDefault(); return; }
  const items = Array.from(root.querySelectorAll('button, input, [tabindex="0"]'))
    .filter(el => !el.disabled && el.getAttribute('aria-hidden') !== 'true');
  if (!items.length) { e.preventDefault(); return; }
  const first = items[0];
  const last = items[items.length - 1];
  const active = document.activeElement;
  const inside = root.contains(active);
  if (e.shiftKey && (!inside || active === first)) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && (!inside || active === last)) { e.preventDefault(); first.focus(); }
}

function startLockCooldownTimer() {
  if (lockCooldownTimer || typeof setInterval === 'undefined') return;
  lockCooldownTimer = setInterval(() => {
    if (!S.locked) { stopLockCooldownTimer(); return; }
    if (!S.lockCooldownUntil) return;
    if (Date.now() >= S.lockCooldownUntil) {
      S.lockCooldownUntil = 0;
      S.lockError = '';
      savePinGuard();
      stopLockCooldownTimer();
      // Re-render so the stale «Неверный PIN» / «Слишком много попыток»
      // text disappears together with the countdown.
      renderLockOverlay();
      return;
    }
    // Update only the countdown node: a full re-render would wipe the
    // forgot-PIN input and its focus every second.
    updateLockCooldownText();
  }, 1000);
}

function stopLockCooldownTimer() {
  if (lockCooldownTimer && typeof clearInterval !== 'undefined') clearInterval(lockCooldownTimer);
  lockCooldownTimer = null;
}

function showLock() {
  if (!pinLockEnabled()) return;
  // A lock is a security boundary: never leave an actionable modal under it.
  if (typeof modalIsOpen === 'function' && modalIsOpen()) {
    if (typeof modalResolve !== 'undefined' && modalResolve) { const resolve = modalResolve; modalResolve = null; resolve(false); }
    try { if (typeof closeQrScanner === 'function') closeQrScanner(); } catch {}
    if (typeof closeModal === 'function') closeModal();
  }
  S.locked = true;
  S.lockEntry = '';
  S.lockError = '';
  S.lockShake = false;
  S.lockForgot = false;
  S.lockForgotError = '';
  S.lockDemoResetArmed = false;
  loadPinGuard();
  if (S.lockCooldownUntil && Date.now() >= S.lockCooldownUntil) S.lockCooldownUntil = 0;
  // Capture BEFORE renderLockOverlay(): setting inert on #app blurs the
  // focused element to body, so a later capture would restore nothing.
  lockPrevFocus = (typeof document !== 'undefined' ? document.activeElement : null);
  renderLockOverlay();
  if (S.lockCooldownUntil) startLockCooldownTimer();
  if (typeof setTimeout !== 'undefined') setTimeout(() => {
    const root = document.getElementById('lock-root');
    const el = root && root.querySelector('button, input, [tabindex="0"]');
    if (el && typeof el.focus === 'function') el.focus();
  }, 30);
}

function hideLock() {
  // A Back pressed on the lock screen must not survive the unlock: otherwise
  // the next Back on a root screen exits within the 2 s window.
  lastExitBackAt = 0;
  S.locked = false;
  S.lockEntry = '';
  S.lockError = '';
  S.lockShake = false;
  S.lockForgot = false;
  S.lockForgotError = '';
  S.lockDemoResetArmed = false;
  S.lockAttempts = 0;
  S.lockCooldownUntil = 0;
  clearPinGuard();
  stopLockCooldownTimer();
  renderLockOverlay();
  // Return focus to where it was before the lock (after the caller's render).
  const prevFocus = lockPrevFocus;
  lockPrevFocus = null;
  if (prevFocus && typeof setTimeout !== 'undefined') setTimeout(() => {
    try {
      if (prevFocus.isConnected && typeof prevFocus.focus === 'function') prevFocus.focus();
    } catch {}
  }, 0);
}

// Cold boot and returning from background: lock again whenever enabled.
function maybeLockApp() {
  if (pinLockEnabled()) showLock();
}

async function handleLockKey(key) {
  if (!S.locked || S.lockForgot) return;
  if (S.lockCooldownUntil && Date.now() < S.lockCooldownUntil) return;
  if (S.lockEntry.length >= 6) return;
  S.lockEntry += String(key);
  S.lockError = '';
  if (S.lockEntry.length < 6) { renderLockOverlay(); return; }
  const pin = S.lockEntry;
  const ok = await verifyPin(pin);
  if (ok) {
    hideLock();
    toast('PIN принят', 'ok');
    return;
  }
  S.lockEntry = '';
  S.lockAttempts = (S.lockAttempts || 0) + 1;
  S.lockShake = true;
  if (S.lockAttempts >= LOCK_MAX_ATTEMPTS) {
    S.lockAttempts = 0;
    S.lockCooldownUntil = Date.now() + LOCK_COOLDOWN_MS;
    S.lockError = 'Слишком много попыток';
    startLockCooldownTimer();
  } else {
    S.lockError = 'Неверный PIN';
  }
  savePinGuard();
  renderLockOverlay();
  if (typeof setTimeout !== 'undefined') {
    setTimeout(() => {
      // Clear the flag even while the forgot panel is open, otherwise the
      // dots render with the shake class again after «Отмена».
      S.lockShake = false;
      // Never wipe a forgot-PIN panel opened during the 450 ms shake window.
      if (!S.lockForgot) renderLockOverlay();
    }, 450);
  }
}

async function unlockWithChannelSecret(pass) {
  const secret = String(S.car?.secret || '');
  const demo = !!(S.demo || S.car?.demo);
  const weak = ['test123', 'changan-lab', 'changan'];
  const weakSecret = !secret || weak.includes(secret.trim().toLowerCase());
  // DEMO has no real channel secret (startDemo creates a car without one), so
  // the two-step confirmation must run BEFORE the empty-secret rejection.
  if (demo && weakSecret) {
    if (!S.lockDemoResetArmed) {
      S.lockDemoResetArmed = true;
      S.lockForgotError = 'ДЕМО: нажмите «Отключить PIN» ещё раз, чтобы сбросить PIN без пароля.';
      renderLockOverlay();
      return false;
    }
    S.pinLock = false;
    S.pinHash = '';
    S.pinSalt = '';
    S.lockDemoResetArmed = false;
    save();
    hideLock();
    toast('PIN сброшен (ДЕМО)', 'ok');
    render();
    return true;
  }
  // The forgot-PIN panel must obey the same persisted guard as PIN entry:
  // otherwise it is an unlimited oracle for the channel secret.
  if (S.lockCooldownUntil && Date.now() < S.lockCooldownUntil) {
    const sec = Math.max(1, Math.ceil((S.lockCooldownUntil - Date.now()) / 1000));
    S.lockForgotError = `Слишком много попыток: повторите через ${sec} с`;
    renderLockOverlay();
    return false;
  }
  if (!secret) {
    S.lockForgotError = 'В протоколе v4 пароль канала не хранится на телефоне. Забыли PIN — очистите данные приложения ChanONE и привяжите телефон заново.';
    renderLockOverlay();
    return false;
  }
  if (weak.includes(secret.trim().toLowerCase())) {
    S.lockForgotError = 'Стандартный пароль канала не может отключить PIN. Сбросьте данные приложения: Android → Настройки → Приложения → ChanONE → Память → Очистить данные, затем настройте канал и PIN заново.';
    renderLockOverlay();
    return false;
  }
  if (!constantTimeEqual(String(pass || ''), secret)) {
    // Wrong secret counts exactly like a wrong PIN digit sequence.
    S.lockAttempts = (S.lockAttempts || 0) + 1;
    if (S.lockAttempts >= LOCK_MAX_ATTEMPTS) {
      S.lockAttempts = 0;
      S.lockCooldownUntil = Date.now() + LOCK_COOLDOWN_MS;
      S.lockForgotError = 'Слишком много попыток';
      startLockCooldownTimer();
    } else {
      S.lockForgotError = `Неверный пароль канала (попытка ${S.lockAttempts} из ${LOCK_MAX_ATTEMPTS})`;
    }
    savePinGuard();
    renderLockOverlay();
    return false;
  }
  S.pinLock = false;
  S.pinHash = '';
  S.pinSalt = '';
  save();
  hideLock();
  toast('PIN отключён', 'ok');
  render();
  return true;
}

/* ================= home ================= */
/** Маленький силуэт сверху: виден только если что-то открыто. */
function doorSilhouette(st) {
  const od = deriveOpenDoors(st || {});
  const seg = {
    hood: !!od.hood,
    fl: !!od.fl,
    fr: !!od.fr,
    rl: !!od.rl,
    rr: !!od.rr,
    trunk: trunkIsOpen(st) === true,
  };
  if (!Object.values(seg).some(Boolean)) return '';
  const fill = on => on ? '#ff5347' : 'rgba(255,255,255,.14)';
  const stroke = on => on ? '#ffb3ab' : 'rgba(255,255,255,.55)';
  const rect = (x, y, w, h, r, on) =>
    `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${r}" fill="${fill(on)}" stroke="${stroke(on)}" stroke-width="1.4"/>`;
  return `<div class="door-silhouette" title="Открыто: ${Object.entries(seg).filter(([, v]) => v).map(([k]) => ({ hood: 'капот', fl: 'передняя левая', fr: 'передняя правая', rl: 'задняя левая', rr: 'задняя правая', trunk: 'багажник' })[k]).join(', ')}">
    <svg viewBox="0 0 64 112" role="img" aria-label="Открытые двери">
      <rect x="9" y="4" width="46" height="104" rx="17" fill="rgba(255,255,255,.07)" stroke="rgba(255,255,255,.7)" stroke-width="1.6"/>
      ${rect(15, 7, 34, 17, 8, seg.hood)}
      ${rect(1, 30, 8, 21, 3, seg.fl)}
      ${rect(55, 30, 8, 21, 3, seg.fr)}
      ${rect(1, 55, 8, 21, 3, seg.rl)}
      ${rect(55, 55, 8, 21, 3, seg.rr)}
      <rect x="17" y="29" width="30" height="47" rx="7" fill="rgba(255,255,255,.05)" stroke="rgba(255,255,255,.25)"/>
      ${rect(15, 90, 34, 14, 7, seg.trunk)}
    </svg>
  </div>`;
}

function screenHome() {
  const st = S.car ? (S.carState || {}) : {};
  const locked = st.doors_locked === true;
  const signalHeld = typeof signalStateInertiaHeld === 'function' && signalStateInertiaHeld() && Object.keys(st).length > 0;
  // Last-known state is always displayed (like the door button); signals only smooth link labels/controls.
  const climate = !!st.hvac_on;
  const hvacShown = saneHvacTemp(st.hvac_temp);
  const trunkOpen = trunkIsOpen(st);
  const lights = lightsInfo(st);
  const range = rangeValue(st);
  const snapTs = lastDataTs();
  const fuelInfo = fuelDisplayInfo(st);
  const fuel = fuelInfo ? fuelInfo.value : null;
  const fuelSub = fuelInfo ? fuelSourceText(fuelInfo, snapTs) : 'нет данных';
  const windows = st.windows || { fl: 0, fr: 0, rl: 0, rr: 0 };
  const windowsOpen = Object.values(windows).some(v => Number(v) > 0);
  const out = weatherTemp(st);
  const city = S.location?.city || S.weather?.city || '';
  const fuelLabel = st.fuel_level != null || (fuelInfo && fuelInfo.source !== 'soc') ? 'Топливо' : 'Заряд';
  const engineAvailable = featureEnabled(S.settings, 'engineStart');
  const lockAvailable = featureEnabled(S.settings, 'lock');
  const trunkAvailable = featureEnabled(S.settings, 'electricTrunk');
  const windowsAvailable = featureEnabled(S.settings, 'windows');
  const climateAvailable = featureEnabled(S.settings, 'remoteClimate');
  const findAvailable = featureEnabled(S.settings, 'horn') || featureEnabled(S.settings, 'lights');
  const sunroofAvailable = featureEnabled(S.settings, 'sunroof');
  const sunroofOpen = Number(st.sunroof) > 0;
  // Давление в шинах: серый информационный квадратик без нажатия (2×2, бар).
  const tpms = (st.tpms && typeof st.tpms === 'object') ? st.tpms : {};
  const tpNames = { fl: 'переднее левое', fr: 'переднее правое', rl: 'заднее левое', rr: 'заднее правое' };
  const tpmsCells = ['fl', 'fr', 'rl', 'rr'].map(k => {
    const raw = tpms[k + '_bar'];
    const n = raw == null || raw === '' ? NaN : Number(raw);
    return Number.isFinite(n) && n > 0 ? n.toFixed(1) : '—';
  });
  const tpmsLabel = 'Давление в шинах, бар: '
    + ['fl', 'fr', 'rl', 'rr'].map((k, i) => `${tpNames[k]} ${tpmsCells[i] === '—' ? 'нет данных' : tpmsCells[i]}`).join(', ')
    + (tpms.pressure_stale === true ? ' · данные устарели' : '');
  // Control buttons are available only with a live fresh car link; old data
  // stays visible as last-known with its real age (20 s signal inertia keeps it smooth).
  const live = liveOnline(st) || signalHeld;
  const engineFresh = engineStateFresh(st) || signalHeld;
  const engineStopAllowed = live && engineFresh;
  const engineRunningUi = typeof engineLastKnownRunning === 'function' ? engineLastKnownRunning(st) : engineRunningIndication(st);
  const showEngineRun = engineRunVisible(st);
  const battState = batteryStatus(st);
  const battSoc = batterySocPercent(batteryVoltsPrecise(st));
  const battSocCls = batterySocClass(battSoc);
  const battLine = batteryText(st);
  const battAge = typeof batteryAgeText === 'function' ? batteryAgeText(st) : '';
  // 4.99: fluid temperature under the connection block (ATF sensor displayed as ОЖ).
  const atf = typeof fluidTempInfo === 'function' ? fluidTempInfo(st, 'atf') : null;
  // Two independent links: the server/channel socket (green even while the car
  // is silent) and the car itself (green only with a fresh HU state).
  const server = serverLinkInfo();
  const machine = vehicleLinkInfo(st);
  const cabinLabel = cabinTempLabel(st);
  const outsideSub = out != null ? (city || 'датчик авто') : 'нет данных';
  return `<div class="home-one">
    <section class="card hero-car home-hero${showEngineRun ? ' has-run' : ''}">
      <div class="hero-top">
        <div>
          <div class="name">${esc(S.car?.name || st.model || 'Changan CS75 Plus')}</div>
          <div class="vin" title="${esc(S.car?.vin || st.vin || '')}">VIN ${esc(S.car?.vin || st.vin || 'не указан')}</div>
          ${doorSilhouette(st)}
        </div>
        <div class="hero-status">
          <div class="hero-conn">
            <div class="hc-row"><span class="dot ${server.cls}"></span>Сервер: <b>${esc(server.text)}</b></div>
            <div class="hc-row"><span class="dot ${machine.cls}"></span>Машина: <b>${esc(machine.text)}</b></div>
            <div class="hc-row muted" id="home-snapshot">${esc(snapshotLabel(snapTs))}</div>
          </div>
          ${atf ? `<div class="hero-fluids">
            ${atf ? `<span class="hf-chip hf-${atf.cls}${atf.fresh ? '' : ' stale'}" id="hero-atf" title="${esc(fluidTempTitle('atf', atf))}">${esc(fluidTempChipText('atf', atf))}</span>` : ''}
          </div>` : ''}
        </div>
      </div>
      <div class="hero-3d-host" id="hero-3d" data-hero-3d><div class="hero-3d-placeholder" aria-hidden="true"></div><div class="hero-3d-fallback">3D-модель недоступна</div></div>
      <div class="hero-shade"></div>
      ${showEngineRun ? `<div class="engine-countdown" id="engine-countdown"><span class="ec-label">${icon('engine')}<span id="engine-countdown-text">Автозапуск</span></span><span class="ec-bar"><i id="engine-countdown-fill"></i></span></div>` : ''}
      <div class="hero-voltage${battSocCls ? ' ' + battSocCls : ''}" title="${esc(`АКБ 12 В${batteryVoltsPrecise(st) != null ? ' · ' + batteryText(st) : ''}${battSoc != null ? ' · ' + battSoc + '%' : ''}${battState.label ? ' · ' + battState.label : ''}${battState.hint ? ' · ' + battState.hint : ''}${battAge ? ' · ' + battAge : ''}`)}"><span class="hv-volts">${esc(battLine)}</span>${battSoc != null ? `<span class="hv-soc">${battSoc}%</span>` : ''}${battAge ? `<span class="hv-age" style="font-size:9px;opacity:.8;margin-left:3px">${esc(battAge)}</span>` : ''}</div>
      <div class="hero-stats">
        <div class="hstat" title="Запас хода"><span class="k">Запас</span><span class="v">${range == null || !Number.isFinite(Number(range)) ? '—' : Math.round(range)}<small>км</small></span><span class="sub">${st.avg_fuel ? esc(String(st.avg_fuel)) + ' л/100' : 'по топливу'}</span></div>
        <div class="hstat" title="${esc(fuelLabel + ' ' + (fuel == null ? '—' : fuelText(fuel)) + '%' + (fuelInfo ? ' · ' + fuelSub : ''))}"><span class="k">${fuelLabel}</span><span class="v">${fuel == null || !Number.isFinite(Number(fuel)) ? '—' : fuelText(fuel)}<small>%</small></span><span class="sub">${S.car ? esc(fuelSub) : 'нет данных'}</span></div>
        <div class="hstat" title="Температура в салоне"><span class="k" id="home-temp-k">${cabinLabel}</span><span class="v" id="home-temp">${S.car ? tempText(st.cabin_temp) : '—'}</span><span class="sub">${S.car ? (climate ? 'климат ' + (hvacShown != null ? Math.round(hvacShown) + '°' : '—') : 'климат выкл') : 'нет данных'}</span></div>
        <div class="hstat" title="${esc('Уличная температура' + (city ? ' · ' + city : ''))}"><span class="k">Улица</span><span class="v">${tempText(out)}</span><span class="sub">${esc(outsideSub)}</span></div>
      </div>
    </section>

    <div class="home-quick">
      ${lockAvailable ? `<button class="quick ${locked ? 'on' : ''}" data-action="quick:lock" ${live ? '' : 'disabled title="Машина не в сети"'}><span class="ico">${icon(locked ? 'lock' : 'unlock')}</span><span class="lbl">${locked ? 'Открыть' : 'Закрыть'}</span></button>` : ''}
      ${trunkAvailable ? `<button class="quick ${trunkOpen === true ? 'on' : ''}" data-action="quick:trunk" ${live ? '' : 'disabled title="Машина не в сети"'}><span class="ico">${icon('trunk')}</span><span class="lbl">${trunkOpen === true ? 'Закрыть багажник' : 'Багажник'}</span></button>` : ''}
      ${windowsAvailable ? `<button class="quick ${windowsOpen ? 'on' : ''}" data-action="quick:windows" ${live ? '' : 'disabled title="Машина не в сети"'}><span class="ico">${icon('window')}</span><span class="lbl">${windowsOpen ? 'Закрыть окна' : 'Окна'}</span></button>` : ''}
      ${climateAvailable ? `<button class="quick ${climate ? 'on' : ''}" data-action="quick:climate" ${live ? '' : 'disabled title="Машина не в сети"'}><span class="ico">${icon('climate')}</span><span class="lbl">Климат</span></button>` : ''}
      ${engineAvailable ? `<button class="quick ${engineRunningUi ? 'on' : ''}" data-action="quick:engine" ${engineStopAllowed ? '' : 'disabled'} title="${live ? (engineFresh ? '' : 'Нет свежих данных о двигателе') : 'Машина не в сети'}"><span class="ico">${icon('engine')}</span><span class="lbl">${engineRunningUi ? 'Стоп' : 'Двигатель'}</span></button>` : ''}
      ${findAvailable ? `<button class="quick" data-action="quick:find" ${live ? '' : 'disabled title="Машина не в сети"'}><span class="ico">${icon('search')}</span><span class="lbl">Найти</span></button>` : ''}
      <button class="quick" data-action="cam:open" ${live ? '' : 'disabled title="Машина не в сети"'}><span class="ico">${icon('camera')}</span><span class="lbl">Камера</span></button>
      <div class="quick quick-info quick-tpms" role="note" aria-label="${esc(tpmsLabel)}" title="${esc(tpmsLabel)}"><span class="tpms-mini" aria-hidden="true">${tpmsCells.map(v => `<span>${esc(v)}</span>`).join('')}</span><span class="lbl">Давление</span></div>
      ${sunroofAvailable ? `<button class="quick ${sunroofOpen ? 'on' : ''}" data-action="quick:sunroof" ${live ? '' : 'disabled title="Машина не в сети"'}><span class="ico">${icon('sunroof')}</span><span class="lbl">${sunroofOpen ? 'Закрыть люк' : 'Люк'}</span></button>` : ''}
    </div>
  </div>`;
}

function fuelText(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return '—';
  return Number.isInteger(n) ? String(n) : n.toFixed(1);
}

function fuelPctValue(st) {
  const s = st || {};
  const raw = s.fuel_level ?? s.energy?.fuel ?? s.soc;
  if (raw == null || raw === '') return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0 || n > 100) return null;
  // A capacity that merely echoes the level (15000/15000) is not a ratio.
  const cap = Number(s.fuel_capacity_l ?? s.energy?.fuel_capacity);
  const level = Number(s.fuel_level_l ?? s.energy?.fuel_level);
  if (Number.isFinite(cap) && cap > 0 && Number.isFinite(level) && level >= cap - 0.001) return null;
  // 100% next to a small plausible range (296 km) is bogus: show "—" until
  // the HU supplies a validated percentage. Range stays independent.
  if (n >= 99.95) {
    const range = rangeValue(s);
    if (range != null && range > 0 && range < 400) return null;
  }
  return Math.round(n * 10) / 10;
}

function fuelPctText(st) {
  const info = fuelDisplayInfo(st);
  return info == null ? '—' : fuelText(info.value);
}

const FUEL_CACHE_KEY = 'changan.fuel.last.v1';

function fuelSourceOf(st) {
  const s = st || {};
  return s.fuel_level != null ? 'hu' : (s.energy?.fuel != null ? 'energy' : 'soc');
}

/** Last valid fuel % from localStorage (never CAN 15000/15000 or >100). */
function fuelCacheRead() {
  try {
    const j = JSON.parse(localStorage.getItem(FUEL_CACHE_KEY) || 'null');
    if (!j || typeof j !== 'object') return null;
    const v = Number(j.value);
    if (!Number.isFinite(v) || v < 0 || v > 100) return null;
    const ts = Number(j.ts);
    return {
      value: Math.round(v * 10) / 10,
      ts: Number.isFinite(ts) && ts > 0 ? ts : 0,
      source: String(j.source || ''),
    };
  } catch { return null; }
}

/**
 * Persist the last valid fuel value with the PAYLOAD ts of the snapshot it
 * came from (never Date.now() at render). Garbage (>100, 15000, negative) and
 * a missing timestamp are rejected (R4 P2-3).
 */
function fuelCacheWrite(value, ts, source) {
  const v = Number(value);
  const t = Number(ts);
  if (!Number.isFinite(v) || v < 0 || v > 100) return false;
  if (!Number.isFinite(t) || !(t > 0)) return false;
  try {
    localStorage.setItem(FUEL_CACHE_KEY, JSON.stringify({
      value: Math.round(v * 10) / 10,
      ts: t,
      source: String(source || 'hu'),
    }));
    return true;
  } catch { return false; }
}

/** Update the cache from a fresh snapshot only (called on state ingest, not render).
    The stored ts is the snapshot's OWN payload ts: a transport/ACK time or the
    receive time must never be attributed to a fuel value (R4 P2-3). */
function syncFuelCache(st = S.carState) {
  const s = st || S.carState || {};
  if (!snapshotFresh(s)) return false;
  const live = fuelPctValue(s);
  if (live == null) return false;
  let ts = payloadTsOf(s);
  // Real per-field timestamp when the HU provides it; never Date.now().
  for (const raw of [s.fuel_level_updated_ms, s.energy?.fuel_updated_ms]) {
    const n = Number(raw);
    if (Number.isFinite(n) && n > 0) { ts = n < 1e12 ? n * 1000 : n; break; }
  }
  if (!(ts > 0)) return false;
  const prev = fuelCacheRead();
  if (prev && prev.ts > ts) return false;
  if (prev && prev.value === live && prev.ts === ts) return false;
  return fuelCacheWrite(live, ts, fuelSourceOf(s));
}

/**
 * {value, ts, source, cached} for the fuel tile. PURE (never writes storage and
 * never stamps Date.now()):
 *  - a valid value from the CURRENT snapshot carries the snapshot ts, so the
 *    fuel label and «Данные на …» show one time - even when the link is stale
 *    or the app is offline (the value is still shown);
 *  - without fuel in the snapshot the cached value keeps the payload ts of the
 *    snapshot it arrived from;
 *  - a cache ts LATER than the current snapshot cannot be a payload ts (legacy
 *    render stamp / clock skew): the value is kept, the bogus time is dropped.
 * Garbage (15000, >100) falls back to the cache.
 */
function fuelDisplayInfo(st) {
  const s = st || S.carState || {};
  const live = fuelPctValue(s);
  // The snapshot ts is the fallback when the HU does not send a per-field one.
  const ownTs = payloadTsOf(s);
  const source = fuelSourceOf(s);
  if (live != null) {
    // Real fuel timestamp: fuel_level_updated_ms / energy.fuel_updated_ms
    // (ms, legacy seconds normalised); fuel_age_s is only a fallback for
    // T-Box-sourced values without updated_ms.
    let fieldTs = 0;
    for (const raw of [s.fuel_level_updated_ms, s.energy?.fuel_updated_ms]) {
      const n = Number(raw);
      if (Number.isFinite(n) && n > 0) { fieldTs = n < 1e12 ? n * 1000 : n; break; }
    }
    const src = String(s.fuel_level_source ?? s.energy?.fuel_source ?? '').toLowerCase();
    const stale = s.fuel_level_stale === true || s.energy?.fuel_stale === true
      || s.energy?.fuel_tbox_stale === true || /stale/i.test(src);
    if (!(fieldTs > 0)) {
      const ageS = Number(s.fuel_age_s ?? s.energy?.fuel_age_s ?? s.tbox?.fuel_age_s);
      if (Number.isFinite(ageS) && ageS >= 0 && ownTs > 0 && (!src || src === 'tbox' || src === 'tbox_stale')) {
        fieldTs = ownTs - ageS * 1000;
      }
    }
    if (fieldTs > 0 && ownTs > 0 && fieldTs > ownTs + 5 * 60 * 1000) fieldTs = 0;
    const ts = fieldTs > 0 ? fieldTs : ownTs;
    return { value: live, ts, source, cached: !snapshotFresh(s), stale, fieldTs: fieldTs > 0 ? fieldTs : 0 };
  }
  const cached = fuelCacheRead();
  if (!cached) return null;
  if (ownTs > 0 && cached.ts > ownTs) return { ...cached, ts: 0, cached: true };
  return { ...cached, cached: true };
}

/**
 * «на 14:23» for the same snapshot, «на 14:23 · 39 мин назад» only when the
 * fuel source is older than the screen snapshot (R4 P2-2b/P2-3).
 */
function fuelSourceText(info, snapTs) {
  if (!info) return '';
  const ts = Number(info.ts) || 0;
  if (!(ts > 0)) return info.cached ? 'время источника неизвестно' : '';
  const snap = Number(snapTs != null ? snapTs : lastDataTs()) || 0;
  const older = snap > 0 ? ts < snap - 1500 : true;
  return 'на ' + fmtTime(ts) + (older ? ' · ' + relTime(ts) : '')
    + (info.stale === true && older ? ' · устарело' : '');
}

/** Fuel source age line for the state card / tile; empty only without data. */
function fuelAgeText(st) {
  const info = fuelDisplayInfo(st);
  return info ? fuelSourceText(info, snapshotTsOf(st)) : '';
}

function fuelAgeHtml(st) {
  const t = fuelAgeText(st);
  return t ? `<div class="tiny muted">${esc(t)}</div>` : '';
}

function rangeValue(st) {
  const s = st || {};
  const raw = s.total_range_km ?? s.ev_range_km ?? s.energy?.range_km;
  if (raw == null || raw === '') return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0 || n > 3000) return null;
  return Math.round(n);
}

/* Пороговые значения 12 В АКБ (В). */
const BATT = {
  LOW: 12.0,      // ниже — сильный разряд/сульфатация
  WEAK: 12.2,     // 12.0–12.19 ниже нормы; 12.2–12.5 частичный разряд
  GOOD: 12.6,     // 12.6–12.9 заряжен; 12.5–12.59 ещё частичный разряд
  OFF_HIGH: 13.2, // при выключенном двигателе выше — остаточный заряд/сбой датчика
  CHARGE: 13.0,   // на заведённом от 13.0 идёт заряд
  OVER: 14.7,     // на заведённом выше 14.7 — возможен перезаряд
};

/**
 * One validated 12 V reading from any HU scale:
 *   mV 8000..18000, 0.1 V 80..180, 0.01 V 800..1800, V 6..20.
 * Only a unique plausible value is accepted; 2/0/null and 3700000 -> null.
 */
function batteryReading(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return null;
  const found = [];
  if (n >= 8000 && n <= 18000) found.push({ volts: n / 1000, precise: true });   // mV
  if (n >= 80 && n <= 180) found.push({ volts: n / 10, precise: false });        // 0.1 V
  if (n >= 800 && n <= 1800) found.push({ volts: n / 100, precise: true });      // 0.01 V
  if (n >= 6 && n <= 20) found.push({ volts: n, precise: !Number.isInteger(Math.round(n * 100) / 10) }); // V
  const valid = found.filter(x => x.volts >= 6 && x.volts <= 20);
  if (!valid.length) return null;
  // Ranges do not overlap in practice; prefer the most precise interpretation.
  valid.sort((a, b) => (b.precise ? 1 : 0) - (a.precise ? 1 : 0));
  return valid[0];
}

/** Raw voltage from energy.battery_raw (mV / 0.1 V / 0.01 V / V). */
function batteryRawReading(st) {
  return batteryReading(st?.energy?.battery_raw);
}

/** All user-visible battery values/calibration are rounded to tenths (0.1 V). */
function batteryRoundTenths(v) {
  if (v == null || v === '') return null;
  const n = Number(v);
  if (!Number.isFinite(n)) return null;
  return Math.round((n + (n >= 0 ? 1e-9 : -1e-9)) * 10) / 10;
}

function batteryTenthsText(v) {
  const n = batteryRoundTenths(v);
  return n == null ? '—' : n.toFixed(1) + ' В';
}

/* 4.91: phone-only battery display calibration. The offset is never written to
   the car state or the HU; raw mode returns the unmodified T-Box reading.
   Terminal input range: 6–20 V with 0.1 V steps; offset is clamped to ±3 V
   and stored/displayed to tenths only. */
function batteryCalNormalize(v) {
  const b = v && typeof v === 'object' ? v : {};
  const mode = b.mode === 'terminals' ? 'terminals' : 'raw';
  let offset = null;
  if (b.offset != null && b.offset !== '') {
    const n = Number(b.offset);
    if (Number.isFinite(n)) offset = Math.max(-3, Math.min(3, batteryRoundTenths(n)));
  }
  return { mode, offset };
}

function batteryCalSettings() {
  const b = (typeof S !== 'undefined' && S && S.settings && S.settings.battery) || null;
  return batteryCalNormalize(b);
}

/** Raw T-Box source (never calibrated): energy.battery_raw, battery_12v_raw, energy.battery_v. */
function batteryRawSource(st) {
  const s = st || {};
  const raw = batteryRawReading(s);
  if (raw) return raw;
  for (const v of [s.battery_12v_raw, s.energy?.battery_tbox_raw, s.energy?.battery_v, s.battery_v]) {
    const r = batteryReading(v);
    if (r) return r;
  }
  return null;
}

/** Best validated source; in «+ Клеммы» mode adds the saved phone-only offset. */
function batterySource(st) {
  const raw = batteryRawSource(st);
  if (!raw) return null;
  const cal = batteryCalSettings();
  if (cal.mode !== 'terminals' || cal.offset == null) return raw;
  return { volts: batteryRoundTenths(raw.volts + cal.offset), precise: false };
}

/** Main-screen 12 V value: calibrated and rounded to tenths (exactly what batteryText shows). */
function batteryDisplayedVolts(st = S.carState) {
  return batteryRoundTenths(batterySource(st)?.volts);
}

/** Raw T-Box voltage text (reference value shown in Settings), tenths only. */
function batteryRawText(st) {
  const src = batteryRawSource(st);
  if (!src) return '—';
  return batteryTenthsText(src.volts);
}

/** Corrected voltage with the saved offset; '—' when raw or offset is missing. */
function batteryCorrectedText(st) {
  const raw = batteryRawSource(st);
  const cal = batteryCalSettings();
  if (!raw || cal.offset == null) return '—';
  return batteryTenthsText(raw.volts + cal.offset);
}

/** Compute offset = entered terminal voltage − raw T-Box voltage (6–20 V, 0.1 V steps). */
function batteryCalibrate(input, st) {
  const text = String(input == null ? '' : input).trim().replace(',', '.');
  if (!/^\d{1,2}(?:\.\d)?$/.test(text)) return { ok: false, reason: 'format' };
  const terminal = batteryRoundTenths(Number(text));
  if (!Number.isFinite(terminal) || terminal < 6 || terminal > 20) return { ok: false, reason: 'range' };
  const raw = batteryRawSource(st);
  if (!raw) return { ok: false, reason: 'no_raw' };
  const offset = Math.max(-3, Math.min(3, batteryRoundTenths(terminal - raw.volts)));
  return { ok: true, mode: 'terminals', offset };
}

/* 23.12: owner-editable T-Box wake/fresh-props threshold (default 11.9 V).
   The gate compares the MAIN-SCREEN displayed voltage (calibrated + tenths)
   on phone/HU/backend; strictly below the threshold blocks the HTTP request.
   Reconfigurable from Settings → АКБ 12 В without rebuilding; persisted in
   S.settings.tboxWakeMinV and pushed to HU/backend with presence/wake/get_state. */
function tboxWakeMinNormalize(v) {
  const n = Number(v);
  if (v == null || v === '' || !Number.isFinite(n)) return 11.9;
  return Math.max(6, Math.min(20, batteryRoundTenths(n)));
}
function tboxWakeMinV() {
  const raw = (typeof S !== 'undefined' && S && S.settings) ? S.settings.tboxWakeMinV : null;
  return tboxWakeMinNormalize(raw);
}
function tboxWakeMinParse(input) {
  const text = String(input == null ? '' : input).trim().replace(',', '.');
  if (!/^\d{1,2}(?:\.\d)?$/.test(text)) return { ok: false, reason: 'format' };
  const value = batteryRoundTenths(Number(text));
  if (!Number.isFinite(value) || value < 6 || value > 20) return { ok: false, reason: 'range' };
  return { ok: true, value };
}
/** Displayed voltage when strictly below the wake threshold, else null. */
function tboxWakeBlocked(st = S.carState, minV = tboxWakeMinV()) {
  const v = batteryDisplayedVolts(st);
  return v != null && v < tboxWakeMinNormalize(minV) ? v : null;
}
/**
 * Reconcile the owner threshold with the effective threshold reported by HU state.
 * Pending owner edit clears only when HU/backend confirm the same value; otherwise a
 * backend live edit becomes the effective setting (used by Settings and next context).
 */
function syncTboxWakeMinFromState(st) {
  const raw = st?.tbox?.wake_min_v ?? st?.tbox_wake_min_v;
  if (raw == null || raw === '' || !Number.isFinite(Number(raw))) return false;
  const eff = tboxWakeMinNormalize(raw);
  const local = tboxWakeMinV();
  if (S.settings.tboxWakeMinSyncPending === true) {
    if (Math.abs(eff - local) <= 0.001) {
      S.settings.tboxWakeMinSyncPending = false;
      try { save(); } catch {}
      return true;
    }
    return false;
  }
  if (Math.abs(eff - local) > 0.001) {
    S.settings.tboxWakeMinV = eff;
    try { save(); } catch {}
    return true;
  }
  return false;
}

/** Push threshold/calibration context to HU now (presence is rate-limited ~1 s;
 *  HTTP/BLE have no presencePing -> read-only get_state carries the same context). */
function pushBatteryCtxNow(reason = 'battery_settings') {
  try {
    if (manager?.presencePing?.(reason)) return true;
    if (manager && S.connected) {
      Promise.resolve(manager.send?.('get_state', { reason })).catch(() => {});
      return true;
    }
    setTimeout(() => {
      try {
        if (!manager?.presencePing?.(reason)) {
          Promise.resolve(manager?.send?.('get_state', { reason })).catch(() => {});
        }
      } catch {}
    }, 1200);
  } catch {}
  return false;
}

/** Phone→HU/backend battery context: threshold + main-screen calibration/displayed value. */
function batteryWakeCtxParams(st = S.carState) {
  const cal = batteryCalSettings();
  const disp = batteryDisplayedVolts(st);
  return {
    tbox_wake_min_v: tboxWakeMinV(),
    tbox_wake_min_edit: S.settings.tboxWakeMinSyncPending === true,
    batt_cal_mode: cal.mode,
    batt_cal_offset: (cal.mode === 'terminals' && cal.offset != null) ? cal.offset : 0,
    battery_display_v: disp == null ? null : disp,
  };
}
if (typeof globalThis !== 'undefined') {
  globalThis.__ccBatteryWakeCtx = () => {
    try { return batteryWakeCtxParams(); } catch { return null; }
  };
}

/* 4.95: phone-only low-voltage guard for remote commands. Always uses raw
   T-Box voltage (never the optional terminal calibration). Safety exceptions
   (engine stop, unlock) remain allowed. */
const LOW_BATTERY_COMMAND_V = 11.9;
const LOW_BATTERY_EXEMPT = new Set(['engine.stop', 'engine_stop', 'unlock', 'doors_unlock']);

function lowBatteryRawVolts(st = S.carState) {
  const s = st || {};
  if (typeof isDemoMode === 'function' && isDemoMode()) return null;
  if (typeof S !== 'undefined' && S) {
    if (S.vehicleStale === true) return null;
    if (['asleep', 'stale', 'offline'].includes(String(S.transportStatus || ''))) return null;
  }
  if (s.battery_12v_stale === true || s.energy?.battery_stale === true || s.energy?.battery_tbox_stale === true) return null;
  const hasTs = Number(s.ts || s.timestamp) > 0;
  if (hasTs && typeof snapshotFresh === 'function' && !snapshotFresh(s)) return null;
  const raw = batteryRawSource(s);
  const v = raw && Number.isFinite(raw.volts) ? raw.volts : null;
  return v != null && v < LOW_BATTERY_COMMAND_V ? v : null;
}

function lowBatteryVoltsText(v) {
  const n = batteryRoundTenths(v);
  return n == null ? '' : n.toFixed(1);
}

function lowVoltageBlocksAction(action) {
  if (!action || LOW_BATTERY_EXEMPT.has(String(action))) return null;
  return lowBatteryRawVolts(S.carState || {});
}

/** Точное (неокруглённое) напряжение АКБ. */
function batteryVolts(st) {
  return batterySource(st)?.volts ?? null;
}

/** Предпочитает energy.battery_raw (mV/0.1 В/0.01 В), затем battery_12v_raw/energy.battery_v. */
function batteryVoltsPrecise(st) {
  return batterySource(st)?.volts ?? null;
}

/** Источниковая точность (для совместимости); отображение всегда до десятых. */
function batteryPrecise(st) {
  return batterySource(st)?.precise === true;
}

/** Напряжение на дисплее всегда с точностью до десятых (0,1 В). */
function batteryText(st) {
  const v = batteryDisplayedVolts(st);
  if (v == null) return '—';
  return v.toFixed(1) + ' В';
}

/** Per-field 12 V age: battery_12v_updated_ms / battery_12v_age_s / stale. */
function batteryAgeInfo(st) {
  const s = st || {};
  let updated = 0;
  for (const raw of [s.battery_12v_updated_ms, s.energy?.battery_updated_ms]) {
    const n = Number(raw);
    if (Number.isFinite(n) && n > 0) { updated = n < 1e12 ? n * 1000 : n; break; }
  }
  const ageRaw = s.battery_12v_age_s ?? s.battery_age_s ?? s.energy?.battery_age_s ?? s.tbox?.battery_age_s;
  const ageS = Number(ageRaw);
  let ageMs = null;
  if (updated > 0) ageMs = Math.max(0, Date.now() - updated);
  else if (Number.isFinite(ageS) && ageS >= 0) ageMs = ageS * 1000;
  const src = String(s.battery_12v_source ?? s.energy?.battery_source ?? '').toLowerCase();
  const stale = s.battery_12v_stale === true || s.energy?.battery_stale === true
    || s.energy?.battery_tbox_stale === true || /stale/i.test(src);
  if (ageMs == null) return null;
  let snapTs = 0;
  if (typeof snapshotTsOf === 'function') snapTs = snapshotTsOf(s) || 0;
  else if (typeof payloadTsOf === 'function') snapTs = payloadTsOf(s) || 0;
  const snapAge = snapTs > 0 ? Math.max(0, Date.now() - snapTs) : null;
  // Owner rule: same age as the snapshot -> only the common «Данные на HH:MM»;
  // a different (older) per-field age -> an explicit label at the value.
  const differs = snapAge == null || Math.abs(ageMs - snapAge) > 60 * 1000;
  if (!differs) return null;
  return { ageMs, stale, snapAge };
}

function batteryAgeText(st) {
  const info = batteryAgeInfo(st);
  if (!info) return '';
  const age = typeof ageShortText === 'function' ? ageShortText(info.ageMs) : '';
  return 'устарело ' + (age || '');
}

/* Кривая разряда 12 В АКБ: [минимальное напряжение, SoC %]. */
const BATT_SOC_TABLE = [
  [12.60, 100], [12.50, 90], [12.42, 80], [12.32, 70], [12.20, 60],
  [12.06, 50], [11.90, 40], [11.75, 30], [11.58, 20], [11.31, 10], [10.50, 0],
];

/** Заряд 12 В АКБ в процентах по напряжению; null, если напряжения нет. */
function batterySocPercent(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return null;
  for (const [min, pct] of BATT_SOC_TABLE) {
    if (n >= min) return pct;
  }
  return 0;
}

/** Цвет SoC: >=40% зелёный, 20-30% жёлтый, <20% красный, нет данных — нейтральный. */
function batterySocClass(pct) {
  if (pct == null) return '';
  if (pct >= 40) return 'ok';
  if (pct >= 20) return 'warn';
  return 'bad';
}

/* engineRunningIndication() включает remote-start запрос; для заряда нужен факт работы. */
function batteryEngineRunning(st) {
  return st?.engine_on === true || Number(st?.engine?.rpm) > 550;
}

function batteryStatus(st) {
  const v = batteryVoltsPrecise(st);
  if (v == null) return { cls: '', label: '', hint: 'нет данных' };
  if (batteryEngineRunning(st)) {
    if (v > BATT.OVER) return { cls: 'bad', label: 'перезаряд', hint: 'проверьте регулятор напряжения' };
    if (v >= BATT.CHARGE) return { cls: 'blue', label: 'заряд идёт', hint: '' };
    if (v >= BATT.WEAK) return { cls: 'warn', label: 'слабый заряд', hint: 'генератор не заряжает' };
    return { cls: 'bad', label: 'сильный разряд', hint: 'проверьте генератор и АКБ' };
  }
  if (v > BATT.OFF_HIGH) return { cls: 'warn', label: 'завышено', hint: 'остаточный заряд или сбой датчика' };
  if (v >= BATT.GOOD) return { cls: 'ok', label: 'заряжен', hint: '90–100%' };
  if (v >= BATT.WEAK) return { cls: 'warn', label: 'частичный разряд', hint: 'лучше подзарядить' };
  if (v >= BATT.LOW) return { cls: 'warn', label: 'ниже нормы', hint: 'риск глубокого разряда' };
  return { cls: 'bad', label: 'сильный разряд', hint: 'риск сульфатации' };
}

function tempText(v) {
  if (v == null || v === '' || !Number.isFinite(Number(v))) return '—';
  const n = Math.round(Number(v));
  // -999 and other sentinels are "unknown", not weather.
  if (n < -60 || n > 100) return '—';
  return (n > 0 ? '+' : '') + n + '°';
}

/* 4.99: fluid temperatures from the HU (flat state fields).
   coolant: CAN 0x2D6 byte2-40; ATF: CAN 0x338 byte2-40 (scale not confirmed by DBC). */
const FLUID_TEMP_CFG = {
  coolant: { label: 'ОЖ', name: 'Охлаждающая жидкость', can: '0x2D6', min: -40, max: 130, freshS: 10, keepS: 30 * 60, approxByDefault: false },
  atf: { label: 'ОЖ', name: 'Охлаждающая жидкость', can: '0x338', min: -40, max: 150, freshS: 120, keepS: 60 * 60, approxByDefault: true },
};

/** Coolant color zones: <50 blue, 50-59 cyan, 60-84 pale, 85-103 green, 104-111 orange, >=112 red. */
function coolantTempClass(v) {
  if (v < 50) return 'blue';
  if (v < 60) return 'cyan';
  if (v < 85) return 'pale';
  if (v < 104) return 'green';
  if (v < 112) return 'orange';
  return 'red';
}

/** ATF color zones: <35 blue, 35-<60 cyan, 60-<75 pale, 75-95 green, >95-110 yellow, >110-<125 orange, >=125 red. */
function atfTempClass(v) {
  if (v < 35) return 'blue';
  if (v < 60) return 'cyan';
  if (v < 75) return 'pale';
  if (v <= 95) return 'green';
  if (v <= 110) return 'yellow';
  if (v < 125) return 'orange';
  return 'red';
}

function fluidTempInfo(st, key) {
  const s = st || {};
  const cfg = FLUID_TEMP_CFG[key];
  if (!cfg) return null;
  const raw = s[key + '_temp'];
  if (raw == null || raw === '') return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < cfg.min || n > cfg.max) return null;
  const status = String(s[key + '_temp_status'] || '').toLowerCase();
  if (status === 'unavailable') return null;
  const ageS = Number(s[key + '_temp_age_s']);
  const snapTs = typeof snapshotTsOf === 'function' ? snapshotTsOf(s) : 0;
  const extraMs = snapTs > 0 ? Math.max(0, Date.now() - snapTs) : 0;
  const ageMs = Number.isFinite(ageS) && ageS >= 0 ? ageS * 1000 + extraMs : extraMs;
  const fresh = status !== 'stale' && status !== 'last_known' && ageMs <= cfg.freshS * 1000;
  if (!fresh && ageMs > cfg.keepS * 1000) return null;
  const conf = String(s[key + '_temp_confidence'] || '').toLowerCase();
  const approx = cfg.approxByDefault ? conf !== 'high' : (conf === 'medium' || conf === 'low');
  const value = Math.round(n);
  const cls = key === 'coolant' ? coolantTempClass(value) : atfTempClass(value);
  return { value, ageMs, fresh, approx, status, cls };
}

function fluidTempChipText(key, info) {
  if (!info) return '';
  const cfg = FLUID_TEMP_CFG[key];
  const text = `${cfg.label} ${info.approx ? '≈' : ''}${info.value}°C`;
  return info.fresh ? text : `${text} · ${ageShortText(info.ageMs)}`;
}

function fluidTempTitle(key, info) {
  if (!info) return '';
  const cfg = FLUID_TEMP_CFG[key];
  const parts = [`${cfg.name} ${info.approx ? '≈' : ''}${info.value} °C`, `CAN ${cfg.can}`];
  if (info.approx) parts.push('шкала не подтверждена');
  if (info.fresh) parts.push('данные свежие');
  else parts.push(`устарело ${ageShortText(info.ageMs)}${info.status ? ' (' + info.status + ')' : ''}`);
  return parts.join(' · ');
}

/**
 * Home temperature tile label. Both the CAN value and the ambient sensor are
 * cabin temperature for the user; the old «Воздух климата» distinction was
 * confusing, so CAN is labelled «В салоне» too.
 */
/** Valid HVAC setpoint (10..40 °C); sentinels 0/-1/255/null are unknown. */
function saneHvacTemp(v) {
  if (v == null || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) && n >= 10 && n <= 40 ? n : null;
}

function cabinTempLabel(st) {
  const src = String(st?.cabin_temp_src || '').toLowerCase();
  const has = st?.cabin_temp != null && Number.isFinite(Number(st.cabin_temp));
  return has && (src === 'can' || src === 'can_float') ? 'В салоне' : 'Салон';
}

function weatherTemp(st) {
  const raw = st?.outside_temp;
  if (raw == null || raw === '') return undefined;
  const hu = Number(raw);
  return Number.isFinite(hu) && hu >= -60 && hu <= 100 ? hu : undefined;
}

let weatherBusy = false;

async function refreshWeather(manual = false) {
  if (weatherBusy) return;
  if (manual) S.autoClimate = { ...(S.autoClimate || {}), lastAt: 0 };
  weatherBusy = true;
  try {
    // Уличная температура — только с ГУ (outside_temp), без интернета.
    const rawTemp = S.carState?.outside_temp;
    const huTemp = rawTemp == null || rawTemp === '' ? NaN : Number(rawTemp);
    if (Number.isFinite(huTemp) && huTemp >= -60 && huTemp <= 100) {
      S.weather = { temp: huTemp, city: S.weather?.city || '', source: 'датчик автомобиля', updatedAt: Date.now() };
      save();
      maybeAutoClimate();
      scheduleRender();
      return;
    }
    if (manual) toast('Датчик уличной температуры ГУ ещё не ответил', 'warn');
  } finally {
    weatherBusy = false;
  }
}

async function getBestLocation() {
  const st = S.carState || {};
  if (st.gps_valid && Number.isFinite(Number(st.gps_lat)) && Number.isFinite(Number(st.gps_lng))) {
    return {
      lat: Number(st.gps_lat),
      lng: Number(st.gps_lng),
      city: S.location?.city || S.weather?.city || '',
      source: 'GPS автомобиля',
    };
  }
  const browser = await getBrowserLocation();
  if (browser) return browser;
  const ip = await getIpLocation();
  if (ip) return ip;
  if (S.location && Date.now() - (S.weather?.updatedAt || 0) < 24 * 3600 * 1000) return S.location;
  return null;
}

function getBrowserLocation() {
  return new Promise(resolve => {
    if (!navigator.geolocation) { resolve(null); return; }
    let done = false;
    const finish = value => { if (!done) { done = true; resolve(value); } };
    try {
      navigator.geolocation.getCurrentPosition(
        pos => finish({
          lat: pos.coords.latitude,
          lng: pos.coords.longitude,
          city: '',
          source: 'телефон',
        }),
        () => finish(null),
        { enableHighAccuracy: true, timeout: 6500, maximumAge: 300000 }
      );
      setTimeout(() => finish(null), 7000);
    } catch { finish(null); }
  });
}

async function getIpLocation() {
  try {
    const res = await fetch('https://ipwho.is/', { cache: 'no-store' });
    if (!res.ok) return null;
    const j = await res.json();
    if (!j.success || !Number.isFinite(Number(j.latitude)) || !Number.isFinite(Number(j.longitude))) return null;
    return {
      lat: Number(j.latitude),
      lng: Number(j.longitude),
      city: j.city || '',
      source: 'IP-геолокация',
    };
  } catch {
    return null;
  }
}

let autoClimateSeq = 0;
/* 4.95: safe phone-only auto-climate (E3/E3b). Send once only after the engine
   is confirmed running and stable; on 1024/timeout allow at most one retry after
   >=15 s if the engine is still running. Never tied to engine start duration. */
const AUTO_CLIMATE_STABLE_MS = 7000;
const AUTO_CLIMATE_RETRY_MS = 15000;
let autoClimateStableKey = '';
let autoClimateStableSince = 0;
let autoClimateAttemptKey = '';
let autoClimateAttempts = 0;
let autoClimateLastAttemptAt = 0;

function autoClimateRunKey(st = S.carState) {
  const x = st || {};
  return String(S.engineRun?.startedAt || x.engine_stop_at || x.remote_start_started_at
    || x.engine_session_started_at || 'run');
}

function autoClimateEngineConfirmed(st = S.carState) {
  const x = st || {};
  if (typeof isDemoMode === 'function' && isDemoMode()) return true;
  if (!S.connected || S.vehicleStale) return false;
  if (typeof engineStateFresh === 'function' && !engineStateFresh(x)) return false;
  if (x.online === false) return false;
  if (x.engine_on !== true) return false;
  const es = String(x.engine_state || x.engine?.state || '');
  if (es !== 'running') return false;
  const rpmRaw = x.engine?.rpm;
  if (rpmRaw != null && rpmRaw !== '' && Number.isFinite(Number(rpmRaw)) && Number(rpmRaw) <= 550) return false;
  if (x.engine_session_stopping === true || x.engine_stopping === true || x.engine_stop_failed === true) return false;
  if (x.ignition_on === true || ignitionActiveFlag(x)) return false;
  if (x.engine_session_active !== true && !remoteEngineSessionActive()) return false;
  // EF3/EF4: a single false running frame must never trigger auto-climate.
  if (typeof engineRunConfirmed === 'function' && !engineRunConfirmed(x)) return false;
  return true;
}

function autoClimateTrackState(st = S.carState) {
  const key = autoClimateRunKey(st);
  if (st && autoClimateEngineConfirmed(st)) {
    if (autoClimateStableKey !== key || !autoClimateStableSince) { autoClimateStableKey = key; autoClimateStableSince = Date.now(); }
    if (autoClimateAttemptKey !== key) { autoClimateAttemptKey = key; autoClimateAttempts = 0; autoClimateLastAttemptAt = 0; }
  } else if (autoClimateStableKey === key) {
    // 5.07: an unconfirmed frame must release the key too, otherwise the 7 s
    // stability countdown can never restart for the same remote-start session.
    autoClimateStableKey = '';
    autoClimateStableSince = 0;
  }
  return key;
}

function autoClimateStableRemaining(st = S.carState) {
  const key = autoClimateTrackState(st);
  if (typeof isDemoMode === 'function' && isDemoMode()) return 0;
  if (autoClimateStableKey !== key || !autoClimateStableSince) return -1;
  if (!autoClimateEngineConfirmed(st)) { autoClimateStableSince = 0; return -1; }
  const elapsed = Date.now() - autoClimateStableSince;
  return elapsed >= AUTO_CLIMATE_STABLE_MS ? 0 : AUTO_CLIMATE_STABLE_MS - elapsed;
}

function scheduleAutoClimateCheck(delayMs) {
  if (autoClimateTimer) return;
  const delay = Math.max(0, Number(delayMs) || 0);
  autoClimateTimer = setTimeout(() => {
    autoClimateTimer = null;
    try { maybeAutoClimate(true); } catch { /* ignore */ }
  }, delay);
}

function autoClimateTrackAndSchedule() {
  if (!S.settings?.autoClimate || !S.connected || !manager || cmdFlight || engineStopRequested) return;
  if (lowBatteryRawVolts(S.carState || {}) != null) return;
  const st = S.carState || {};
  const key = autoClimateRunKey(st);
  if (S.autoClimate?.autoRunning) return;
  if (S.autoClimate?.runKey && S.autoClimate.runKey === key) return;
  if (autoClimateAttemptKey === key && autoClimateAttempts >= 2) return;
  if (autoClimateAttemptKey === key && autoClimateAttempts > 0) {
    const wait = AUTO_CLIMATE_RETRY_MS - (Date.now() - autoClimateLastAttemptAt);
    if (wait > 0) { scheduleAutoClimateCheck(wait); return; }
  }
  const rem = autoClimateStableRemaining(st);
  if (rem < 0) return;
  scheduleAutoClimateCheck(rem);
}

function resetAutoClimateGuard() {
  autoClimateStableKey = ''; autoClimateStableSince = 0;
  autoClimateAttemptKey = ''; autoClimateAttempts = 0; autoClimateLastAttemptAt = 0;
}

function toggleAutoClimateSetting() {
  S.settings.autoClimate = !S.settings.autoClimate;
  if (!S.settings.autoClimate) {
    // Unchecking Auto cancels any in-flight auto sequence, retry timer and guard.
    autoClimateSeq++;
    clearTimeout(autoClimateTimer);
    autoClimateTimer = null;
    if (S.autoClimate) S.autoClimate = { ...S.autoClimate, autoRunning: false };
    resetAutoClimateGuard();
  }
  save();
  if (S.settings.autoClimate) setTimeout(() => maybeAutoClimate(true), 150);
  render();
  return S.settings.autoClimate;
}

/* Auto (weather checkbox / «Авто») controls comfort only: seat heating, steering
   heating and seat ventilation. HVAC climate is never changed by Auto. */
function autoComfortPlan(st = S.carState, settings = S.settings) {
  const x = st || {};
  // Авторежим берёт температуру САЛОНА (не улицы): так точнее для прогрева/вентиляции.
  // null/'' mean "no data", not 0 °C.
  const saneTemp = v => v != null && v !== '' && Number.isFinite(Number(v)) && Number(v) >= -60 && Number(v) <= 100 ? Number(v) : null;
  const t = saneTemp(x.cabin_temp) ?? saneTemp(x.outside_temp);
  if (t == null) return null;
  // Подогрев сидений: <= +5 °C → 2-е положение, <= +10 °C → 1-е, выше +10 °C — не греть.
  // Обогрев руля — старая логика (холод < 15 °C); вентиляция сидений — выше +20 °C, уровень 2.
  const cold = t < 15;
  const seatHeatLevel = t <= 5 ? 2 : t <= 10 ? 1 : 0;
  const hot = t > 20;
  const target = cold ? 26 : hot ? 20 : 22;
  const canSeatHeatFl = featureEnabled(settings, 'seatHeat') && x.has_seat_heat_fl !== false;
  const canSeatHeatFr = featureEnabled(settings, 'seatHeat') && x.has_seat_heat_fr !== false;
  const canSeatVentFl = featureEnabled(settings, 'seatVent') && x.has_seat_vent_fl !== false;
  const canSeatVentFr = featureEnabled(settings, 'seatVent') && x.has_seat_vent_fr !== false;
  const canSteer = featureEnabled(settings, 'steeringHeat') && x.has_steering_heat !== false;
  const commands = [];
  const extras = [];
  if (cold) {
    if (seatHeatLevel > 0) {
      if (canSeatHeatFl) commands.push({ action: 'seat_heat_fl', params: { level: seatHeatLevel } });
      if (canSeatHeatFr) commands.push({ action: 'seat_heat_fr', params: { level: seatHeatLevel } });
      if (canSeatHeatFl || canSeatHeatFr) extras.push('подогрев сидений ' + seatHeatLevel);
    }
    if (canSteer) {
      commands.push({ action: 'steering_heat', params: { on: true } });
      extras.push('обогрев руля');
    }
  } else if (hot) {
    if (canSeatVentFl) commands.push({ action: 'seat_vent_fl', params: { level: 2 } });
    if (canSeatVentFr) commands.push({ action: 'seat_vent_fr', params: { level: 2 } });
    if (canSeatVentFl || canSeatVentFr) extras.push('вентиляция сидений');
  }
  return { t, cold, seatHeatLevel, hot, target, commands, extras };
}

async function maybeAutoClimate(force = false) {
  if (!S.settings.autoClimate || !S.connected || !manager) return;
  if (cmdFlight) return;
  if (engineStopRequested) return;
  if (S.screen === 'home' && !force) return;
  const st = S.carState || {};
  if (lowBatteryRawVolts(st) != null) {
    try { __ccLogApp('climate', 'auto_blocked', { reason: 'low_battery_voltage', voltage: lowBatteryRawVolts(st), threshold: LOW_BATTERY_COMMAND_V }); } catch { /* logging only */ }
    return;
  }
  // Автоклимат/подогрев/вентиляция работают при запущенном двигателе, автозапуске или включённом зажигании.
  if (!climatePowerActive(st)) return;
  // 4.95: wait for confirmed engine running stable for >=7 s; never send in parallel with start.
  const stableRemaining = autoClimateStableRemaining(st);
  if (stableRemaining > 0) { scheduleAutoClimateCheck(stableRemaining); return; }
  if (stableRemaining < 0) return;
  const runKey = autoClimateRunKey(st);
  if (autoClimateAttemptKey !== runKey) {
    autoClimateAttemptKey = runKey; autoClimateAttempts = 0; autoClimateLastAttemptAt = 0;
  }
  if (autoClimateAttempts >= 2) return;
  const now = Date.now();
  if (autoClimateAttempts > 0) {
    const elapsed = now - autoClimateLastAttemptAt;
    if (elapsed < AUTO_CLIMATE_RETRY_MS) {
      scheduleAutoClimateCheck(AUTO_CLIMATE_RETRY_MS - elapsed);
      return;
    }
    if (!autoClimateEngineConfirmed(st)) return;
  }
  const seq = ++autoClimateSeq;
  const profile = autoComfortPlan(st, S.settings);
  if (!profile) return;
  const t = profile.t;
  const last = S.autoClimate || {};
  if (last.autoRunning) return;
  // One auto-comfort run per remote-start session: a spark on engine_on or a
  // duplicated ACK must never resend seat/steering commands.
  if (last.runKey === runKey) return;
  if (!force && last.lastTemp != null && Math.abs(t - Number(last.lastTemp)) < 1.5 && now - Number(last.lastAt || 0) < 6 * 3600 * 1000) return;
  if (!force && last.lastAt && now - Number(last.lastAt) < 60000) return;

  const target = profile.target;
  const commands = profile.commands;
  const extras = profile.extras;
  S.autoClimate = { ...last, autoRunning: true };
  autoClimateAttempts = Math.min(2, autoClimateAttempts + 1);
  autoClimateLastAttemptAt = Date.now();

  let firstOk = false;
  let firstFailure = null;
  const send = async (cmd, params) => {
    try {
      if (!S.settings.autoClimate || seq !== autoClimateSeq || !climatePowerActive(S.carState) || cmdFlight) return { ok: false, cancelled: true, message: 'autostart cancelled' };
      if (lowBatteryRawVolts(S.carState || {}) != null) return { ok: false, code: 'low_battery', message: 'Низкое напряжение АКБ' };
      const res = await manager.send(cmd, params);
      if (!S.settings.autoClimate || seq !== autoClimateSeq || !climatePowerActive(S.carState)) return { ok: false, cancelled: true, message: 'autostart cancelled' };
      // Confirmed or delivered local ACK (ok:true without confirmed) counts; pending/refusal/timeout fails.
      const accepted = res && res.ok !== false && res.pending !== true
        && (res.confirmed === true || res.delivered === true);
      if (!accepted) {
        return {
          ok: false, res,
          message: res?.message || (res?.pending ? 'Ожидание подтверждения ГУ' : 'ГУ не подтвердило команды климата'),
          code: res?.code || res?.error || '',
        };
      }
      if (res.state) mergeCarState(res.state, { fast: true });
      return { ok: true, res };
    } catch (e) {
      return { ok: false, error: e, message: e?.message || String(e), code: e?.code || '' };
    }
  };

  try {
    if (commands.length) {
      firstFailure = await send(commands[0].action, commands[0].params);
      if (!firstFailure.ok) throw new Error(firstFailure.message || 'ГУ не подтвердило команды комфорта');
      firstOk = true;
      for (let i = 1; i < commands.length; i++) {
        if (!S.settings.autoClimate) throw new Error('Авто отключён');
        const r = await send(commands[i].action, commands[i].params);
        if (!r.ok) { autoClimateAttempts = 2; throw new Error(r.message || 'ГУ не подтвердило команды комфорта'); }
      }
    }
    S.autoClimate = { lastTemp: t, lastAt: now, target, extras, autoRunning: false, runKey };
    save();
    const text = `Автоклимат: ${tempText(t)}${extras.length ? ' · ' + extras.join(', ') : ''}`;
    addMessage({ action: 'auto_climate', ok: true, message: text, direction: 'out' });
    toast(text, 'ok');
    scheduleRender();
  } catch (e) {
    // Failed/unconfirmed run: never record lastTemp/runKey as if it succeeded.
    S.autoClimate = { ...S.autoClimate, autoRunning: false, lastAt: now };
    let retryScheduled = false;
    if (!firstOk && autoClimateAttempts === 1 && firstFailure && !firstFailure.cancelled) {
      const r = firstFailure.res || {};
      const errText = String([r.code, r.error, r.message, firstFailure.code, firstFailure.message].filter(Boolean).join(' '));
      const ambiguous = r.pending === true || r.retryable === true
        || /1024|timeout|тайм-?аут|not_confirmed|не подтвержд|не ответил|не получен/i.test(errText);
      if (ambiguous) {
        // On T-Box 1024/timeout: never retry immediately; one retry only after
        // >=15 s and only if the engine is still confirmed running.
        scheduleAutoClimateCheck(AUTO_CLIMATE_RETRY_MS);
        retryScheduled = true;
      } else {
        autoClimateAttempts = 2;
      }
    } else if (firstOk || autoClimateAttempts >= 2) {
      autoClimateAttempts = 2;
    } else if (!firstFailure || firstFailure.cancelled) {
      autoClimateAttempts = 2;
    }
    save();
    addMessage({ action: 'auto_climate', ok: false, message: e.message + (retryScheduled ? ' · повтор через 15 с, если двигатель работает' : ''), direction: 'out' });
    scheduleRender();
  }
}
function statusMini(k, v, cls = '') {
  return `<div class="status-mini"><div class="k">${esc(k)}</div><div class="v ${cls}">${esc(v)}</div></div>`;
}

/* ================= camera: one press = one 2×2 photo ================= */
function camRouteText(demo) {
  if (demo) return 'ДЕМО · 4 вида';
  let rawMode = '';
  try { rawMode = String(manager?.activeTransport?.() || ''); } catch { rawMode = ''; }
  rawMode = rawMode.toLowerCase();
  if (rawMode === 'none') return 'Нет канала';
  let mode = rawMode;
  if (!mode) {
    // No reported transport: without a live connection do not promise MQTT.
    let connected = false;
    try { connected = !!S.connected; } catch { connected = false; }
    if (!connected) return 'Нет канала';
    mode = String(manager?.activeMode || S.settings?.mode || 'mqtt');
  }
  mode = mode.toLowerCase();
  if (mode === 'ble') return 'Bluetooth · нужен MQTT или Wi-Fi';
  if (mode === 'demo') return 'ДЕМО · 4 вида';
  const label = mode === 'http' ? 'Wi-Fi' : 'MQTT';
  return label + ' · 4 вида';
}

function camLastCardHtml() {
  if (!camLast) return '';
  return `<button class="cam-last" data-action="cam:last" type="button">
    <img class="cam-thumb" data-cam-thumb alt="">
    <span>Последний снимок · ${esc(fmtTime(camLast.ts))}</span>
  </button>`;
}

/** Thumbnails are mounted via img.src, never through innerHTML. */
function syncCamThumbs() {
  if (!camLast?.dataUrl) return;
  $$('[data-cam-thumb]').forEach(img => { if (img.src !== camLast.dataUrl) img.src = camLast.dataUrl; });
}

function cameraChooserHtml() {
  return `<h3>Камера автомобиля</h3>
    <div class="card-sub" id="cam-route">${esc(camRouteText(isDemoMode()))}</div>
    ${camLast
      ? `<div class="small muted" style="margin-top:10px">Старый снимок:</div>${camLastCardHtml()}`
      : `<div class="card-sub" style="margin-top:10px">Старых снимков нет</div>`}
    <div class="modal-actions">
      <button class="btn ghost" type="button" data-action="modal:cancel">Закрыть</button>
      <button class="btn primary" type="button" data-action="cam:new">${icon('camera')} Новое</button>
    </div>`;
}

/** 4.89: quick camera tap opens a chooser (old photo / new capture), never captures at once. */
function openCameraChooser() {
  openModal(cameraChooserHtml());
  syncCamThumbs();
}

function camPhotoMeta(p) {
  const bits = [];
  if (p.bytes) bits.push(Math.max(1, Math.round(p.bytes / 1024)) + ' КБ');
  if (p.width && p.height) bits.push(p.width + '×' + p.height);
  if (p.views?.length) bits.push(p.views.filter(v => v.ok).length + '/' + p.views.length + ' видов');
  if (p.partial) bits.push('частично');
  if (p.demo) bits.push('ДЕМО');
  return bits.join(' · ');
}

function camRenderViewChips(views) {
  const el = $('#cam-views');
  if (!el) return;
  el.innerHTML = (views || [])
    .map(v => `<span class="cam-chip ${v.ok ? '' : 'bad'}">${esc(v.label || v.id)}</span>`)
    .join('');
}

function cameraModalHtml(demo) {
  return `<h3>Камера автомобиля</h3>
    <div class="card-sub" id="cam-route">${esc(camRouteText(demo))}</div>
    <div class="cam-viewer" id="cam-viewer">
      <span id="cam-badge" class="cam-badge" hidden>ДЕМО</span>
      <img id="cam-photo" class="cam-photo" alt="" hidden>
      <div id="cam-loading">
        <span class="spin"></span>
        <div id="cam-stage">Снимаем 4 вида…</div>
        <div class="cam-bar"><i id="cam-bar"></i></div>
      </div>
      <div id="cam-error" class="cam-error" hidden></div>
    </div>
    <div class="cam-meta small muted" id="cam-meta"></div>
    <div class="cam-views" id="cam-views"></div>
    <div class="modal-actions">
      <button class="btn soft" type="button" data-action="cam:retry" id="cam-retry" hidden>Повторить</button>
      <button class="btn soft" type="button" data-action="cam:save" id="cam-save" hidden>Сохранить</button>
      <button class="btn soft" type="button" data-action="cam:full" id="cam-full" hidden>1×</button>
      <button class="btn primary" type="button" data-action="modal:cancel">Закрыть</button>
    </div>`;
}

/** Retry must look like a fresh capture: drop the old error, show loading and reset progress. */
function camRetryReset() {
  const loading = $('#cam-loading');
  const errEl = $('#cam-error');
  const stage = $('#cam-stage');
  const bar = $('#cam-bar');
  if (loading) loading.hidden = false;
  if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
  if (stage) stage.textContent = 'Снимаем 4 вида…';
  if (bar) bar.style.width = '0%';
}

function openCameraViewer(opts = {}) {
  if (camCtl?.busy) return; // single-flight: a second press is ignored
  const demo = isDemoMode();
  const lastMode = !!opts.last;
  openModal(cameraModalHtml(demo), true);
  const img = $('#cam-photo');
  const loading = $('#cam-loading');
  const errEl = $('#cam-error');
  const retryBtn = $('#cam-retry');
  const saveBtn = $('#cam-save');
  const fullBtn = $('#cam-full');
  const badge = $('#cam-badge');
  const meta = $('#cam-meta');

  const view = {
    stage: text => { const el = $('#cam-stage'); if (el) el.textContent = String(text || ''); },
    progress: pct => { const el = $('#cam-bar'); if (el) el.style.width = Math.max(0, Math.min(100, Number(pct) || 0)) + '%'; },
    show: photo => {
      if (loading) loading.hidden = true;
      if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
      if (badge) badge.hidden = !photo.demo;
      if (img) {
        img.hidden = false;
        img.alt = photo.demo ? 'Демонстрационный снимок' : 'Снимок с камеры автомобиля';
        img.src = photo.dataUrl; // validated mime+b64 only (or static demo SVG)
      }
      if (meta) meta.textContent = camPhotoMeta(photo);
      camRenderViewChips(photo.views);
      if (retryBtn) retryBtn.hidden = true;
      if (saveBtn) saveBtn.hidden = false;
      if (fullBtn) fullBtn.hidden = false;
      camLast = {
        dataUrl: photo.dataUrl,
        mime: photo.mime,
        bytes: photo.bytes || 0,
        views: photo.views || [],
        missing: photo.missing || [],
        width: photo.width || 0,
        height: photo.height || 0,
        ts: photo.ts || Date.now(),
        partial: !!photo.partial,
        demo: !!photo.demo,
      };
      if (!lastMode) addMessage({ action: 'camera_quad', ok: true, message: camPhotoMeta(photo) || '2×2', direction: 'out' });
      scheduleRender();
    },
    warn: text => { if (meta) meta.textContent = [meta.textContent, String(text)].filter(Boolean).join(' · '); },
    error: (text, meta) => {
      if (loading) loading.hidden = true;
      if (img) { img.hidden = true; img.removeAttribute('src'); }
      if (badge) badge.hidden = true;
      if (errEl) { errEl.hidden = false; errEl.textContent = String(text || 'Ошибка камеры'); }
      if (retryBtn) {
        retryBtn.hidden = false;
        retryBtn.textContent = meta?.force === true ? 'Повторить с пробуждением'
          : meta?.force === false ? 'Повторить'
            : meta?.code === 'hu_sleeping' ? 'Повторить с пробуждением' : 'Повторить';
      }
      if (!lastMode) addMessage({ action: 'camera_quad', ok: false, message: String(text || 'Ошибка камеры').slice(0, 200), direction: 'out' });
    },
    busy: b => {
      if (retryBtn) retryBtn.disabled = !!b;
      if (saveBtn) saveBtn.disabled = !!b;
      if (fullBtn) fullBtn.disabled = !!b;
    },
    zoom: z => {
      if (img) img.classList.toggle('zoom', !!z);
      if (fullBtn) fullBtn.textContent = z ? '2×' : '1×';
    },
    download: (dataUrl, name) => saveCameraSnapshot(dataUrl, name),
    toast: (text, type) => toast(text, type),
    cleanup: () => {
      if (img) { img.classList.remove('zoom'); img.removeAttribute('src'); }
    },
  };

  camCtl = createCameraQuad({ manager, view, demo });
  camProgressSink = e => camCtl?.onProgress(e);
  if (img) img.addEventListener('dblclick', () => { if (!img.hidden) camCtl?.toggleZoom(); });
  if (lastMode) {
    if (!camCtl.showLast(camLast)) {
      if (loading) loading.hidden = true;
      if (errEl) { errEl.hidden = false; errEl.textContent = 'Снимков ещё нет'; }
      if (badge) badge.hidden = true;
      if (retryBtn) { retryBtn.hidden = false; retryBtn.textContent = 'Повторить'; }
      toast('Снимков ещё нет', 'warn');
    }
  } else {
    camCtl.open()?.catch?.(() => {});
  }
}

/** One place for command outcome toasts: success is shown only for a confirmed ACK. */
function toastCommandResult(res, demo = false) {
  // HU 1.67.8 terminal engine_stop refusal: ok:true/confirmed:false/pending:false
  // with result:"pending" and message "engine_stop отменён: нет активной сессии
  // автозапуска...". That means the engine is already stopped / no active
  // session — show a clear completion message, never "ACK не получен".
  const stopMsg = String(res?.message || '');
  const stopReason = String(res?.reason || res?.raw?.reason || '').toLowerCase();
  const stopNoSession = !!(res && res.confirmed !== true
    && (String(res.code || res.error || res.raw?.error || res.raw?.code || '') === 'no_active_session'
        || stopReason === 'no_session'
        || /no_active_session|нет активной сессии|сессия автозапуска уже закрыта|already stopped|уже останов/i.test(stopMsg)));
  // HU cancellations ignition_active / stale_session are not "no session":
  // show the HU text (e.g. "engine_stop отменён: зажигание включено (ручной запуск)").
  const stopCancelled = !!(res && res.ok !== false && res.confirmed !== true
    && (res.cancelled === true || stopReason === 'ignition_active' || stopReason === 'stale_session'
        || /engine_stop отменён/i.test(stopMsg)));
  if (stopCancelled && !stopNoSession) {
    const cancelText = stopMsg || (stopReason === 'ignition_active' ? 'Отменено: зажигание активно'
      : stopReason === 'stale_session' ? 'Отменено: сессия заменена новым запуском'
      : 'Команда отменена ГУ');
    toast(cancelText, 'ok');
    return;
  }
  if (stopNoSession) {
    toast('Остановка не требуется: сессия автозапуска уже закрыта', 'ok');
    return;
  }
  // HU 1.67.4+: manual climate_power ON is safe; when the car is fully off and
  // there is no remote-start session the HU refuses with climate_requires_power
  // (no cloud/CAN). Show a clear warning, not a generic failure, and let the
  // caller keep the UI state untouched.
  const climateNoPower = !!(res && res.ok === false
    && (String(res.code || res.error || res.raw?.error || res.raw?.code || '') === 'climate_requires_power'
        || /climate_requires_power|Включение климата недоступно/i.test(String(res.message || ''))));
  if (climateNoPower) {
    toast(res.message || 'Включение климата недоступно: машина обесточена', 'warn');
    return;
  }
  if (!res || res.ok === false || res.code === 'disconnected' || res.code === 'command_expired' || res.expired === true) {
    toast(res?.message || 'ГУ отклонил команду', 'bad');
    return;
  }
  if (demo || res.confirmed === true || res.delivered === true) {
    const okMsg = res.message && !/не подтвердил выполнение/i.test(String(res.message))
      ? res.message
      : 'Команда выполнена';
    toast(okMsg, 'ok');
    return;
  }
  const msg = String(res.message || '');
  const lookedPending = res.pending === true && res.confirmed !== true;
  const timeout = res.code === 'command_expired' || res.expired === true || res.code === 'not_confirmed'
    || res.code === 'ack_timeout' || /ответ не получен|не получен|не ответил|тайм-?аут|timeout|истек/i.test(msg);
  // 4.95: immediate local ACK without confirmed is delivered, not a failure:
  // never warn for it and never invite a resend. Only a real timeout/no ACK warns.
  if (lookedPending && !timeout) return;
  if (res.ok === true && res.confirmed !== true && res.pending !== true) return;
  if (lookedPending && timeout && !/соединение потеряно|отключ|disconnected/i.test(msg)) {
    toast('Ожидание подтверждения: ' + (msg || 'ГУ не ответил'), 'warn');
    return;
  }
  if (/соединение потеряно|отключ|disconnected/i.test(msg)) {
    toast('Команда не подтверждена: ' + msg, 'bad');
    return;
  }
  toast(`Не подтверждено: ${msg || 'ГУ не подтвердил выполнение'}`, 'warn');
}

/** A live broker/manager link, even when the CAR is silent (stale). */
function transportLinkAlive() {
  if (!manager) return false;
  if (S.connected) return true;
  try {
    const cur = manager.current;
    // A raw GATT latch is not a live link: BLE must pass its own watchdog.
    if (cur && cur.connected === true) {
      return typeof cur.isHealthy === 'function' ? cur.isHealthy() : true;
    }
    return manager.status === 'stale' || manager.status === 'connected';
  } catch { return false; }
}

/** Home hero "Сервер": the server/channel socket is really alive. A silent or
    sleeping car must not turn it red - that is the "Машина" row. */
function serverLinkInfo() {
  if (isDemoMode()) return { text: 'демо', cls: 'warn' };
  const sum = typeof brokerConnectionSummary === 'function'
    ? brokerConnectionSummary() : { list: [], total: 0, connected: 0 };
  const hasBrokers = sum.total > 0 && (!!manager || sum.connected > 0);
  if (hasBrokers) {
    const text = `Подключено ${sum.connected}/${sum.total}`;
    const liveCar = S.connected || transportLinkAlive()
      || (typeof signalLinkInertiaHeld === 'function' && signalLinkInertiaHeld());
    if (sum.connected > 0 || liveCar) return { text, cls: 'on' };
    if (S.transportStatus === 'connecting' || S.wake?.pending) return { text, cls: 'warn' };
    return { text, cls: 'off' };
  }
  if (S.connected || transportLinkAlive()
      || (typeof signalLinkInertiaHeld === 'function' && signalLinkInertiaHeld())) return { text: 'подключён', cls: 'on' };
  if (S.transportStatus === 'scanning') return { text: 'поиск…', cls: 'warn' };
  if (S.transportStatus === 'connecting' || S.wake?.pending) return { text: 'подключение…', cls: 'warn' };
  return { text: 'нет связи', cls: 'off' };
}

/** Home hero "Машина": the HU itself answered recently. Green only with a
    fresh state; a reachable broker alone is not enough. */
function vehicleLinkInfo(st) {
  st = st || S.carState || {};
  if (isDemoMode()) return { text: 'демо', cls: 'warn' };
  if (typeof signalStateInertiaHeld === 'function' && signalStateInertiaHeld() && Object.keys(st).length > 1) {
    return { text: 'на связи', cls: 'on' };
  }
  if (S.transportStatus === 'asleep' || manager?.current?.carAsleep === true) {
    return { text: 'машина спит', cls: 'warn' };
  }
  // Same 20 s payload-ts freshness rule as the engine/climate indications.
  // Fresh stamped data wins over a stale presence hint; receive time is no proof.
  let fresh = false;
  if (typeof snapshotFresh === 'function') {
    fresh = snapshotFresh(st);
  } else {
    try {
      const ts = typeof snapshotTsOf === 'function' ? snapshotTsOf(st) : 0;
      const now = Date.now();
      fresh = S.connected !== false && !S.vehicleStale && st.online !== false
        && !['asleep', 'stale', 'offline'].includes(String(S.transportStatus || ''))
        && ts > 0 && ts <= now + 60000 && now - ts <= 20 * 1000;
    } catch { fresh = false; }
  }
  if (fresh) {
    return Object.keys(st).length > 1
      ? { text: 'на связи', cls: 'on' }
      : { text: 'нет данных', cls: 'warn' };
  }
  // Explicit sleeping/offline/stale never hides under «будим машину…».
  if (S.transportStatus === 'offline' || S.transportStatus === 'stale') return { text: 'не в сети', cls: 'off' };
  if (presenceWaking()) return { text: 'будим машину…', cls: 'warn' };
  if (S.transportStatus === 'scanning') return { text: 'слушаю', cls: 'warn' };
  if (S.transportStatus === 'connecting' || S.wake?.pending) return { text: 'подключение…', cls: 'warn' };
  return { text: 'нет связи', cls: 'off' };
}

const NON_CONTROL_ACTIONS = new Set([
  'get_state', 'ping', 'wake_hu', 'diag', 'sim_status', 'ota_status',
  'camera_snap', 'camera_quad', 'camera_quad_get', 'cmd_guard', 'cmd_confirm',
  'set_security', 'reset_security', 'sh_exec',
]);
function isControlAction(action) {
  const a = String(action || '');
  if (!a || NON_CONTROL_ACTIONS.has(a)) return false;
  if (a.startsWith('broker_') || a.startsWith('rolling_') || a.startsWith('ota_')
      || a.startsWith('camera_') || a.startsWith('file_')) return false;
  return true;
}
function isControlUiAction(action) {
  const a = String(action || '');
  if (!a) return false;
  if (a === 'quick:climate' || a === 'quick:find') return false;
  return a.startsWith('cmd:') || a.startsWith('cmdset:') || a.startsWith('quick:')
    || a.startsWith('climate:') || a.startsWith('win:') || a.startsWith('winm:')
    || a.startsWith('holdmode:');
}
function applyCmdFlightUi() {
  if (typeof document === 'undefined') return;
  const active = !!cmdFlight;
  const root = document.getElementById('app') || document.body;
  if (!root || !active) return;
  try {
    root.querySelectorAll('[data-action]').forEach(el => {
      const act = String(el.getAttribute('data-action') || '');
      if (!isControlUiAction(act)) return;
      const isBtn = el.tagName === 'BUTTON' || el.tagName === 'A' || el.getAttribute('role') === 'button';
      if (isBtn) {
        try { el.disabled = true; el.setAttribute('aria-disabled', 'true'); } catch { /* ignore */ }
      }
      el.classList.add('is-cmd-pending');
      if (cmdFlight && act === 'cmd:' + cmdFlight.action) el.classList.add('is-cmd-owner');
      try {
        el.style.opacity = '0.5';
        el.style.filter = 'grayscale(1)';
        el.style.pointerEvents = 'none';
      } catch { /* ignore */ }
    });
  } catch { /* ignore */ }
}
/** Offline/asleep/stale: every control button is natively disabled (not a
    grey cmdFlight lock), while informational refresh/wake stay available. */
function applyLiveControlUi() {
  if (typeof document === 'undefined') return;
  const live = typeof liveOnline === 'function' ? liveOnline(S.carState) : false;
  if (live || (typeof signalStateInertiaHeld === 'function' && signalStateInertiaHeld() && Object.keys(S.carState || {}).length > 0)) return;
  const app = document.getElementById('app');
  const modal = document.getElementById('modal-root');
  const roots = [];
  if (app) roots.push({ root: app, modal: false });
  if (modal) roots.push({ root: modal, modal: true });
  if (!roots.length && document.body) roots.push({ root: document.body, modal: false });
  try {
    for (const entry of roots) {
      entry.root.querySelectorAll('[data-action]').forEach(el => {
        const act = String(el.getAttribute('data-action') || '');
        const modalControl = entry.modal && /^(sunroofm|enginem):/.test(act);
        if (!isControlUiAction(act) && !modalControl) return;
        try { el.disabled = true; el.setAttribute('aria-disabled', 'true'); } catch { /* ignore */ }
        el.classList.add('is-offline-disabled');
      });
      if (entry.modal) {
        entry.root.querySelectorAll('input[data-range]').forEach(el => {
          try { el.disabled = true; el.classList.add('is-offline-disabled'); } catch { /* ignore */ }
        });
      }
    }
  } catch { /* ignore */ }
}
async function doSend(action, params = {}, opts = {}) {
  // 5.47: no phone license gate — commands go to the HU, which checks its own license.
  const control = isControlAction(action);
  if (control && cmdFlight) {
    toast('Команда уже выполняется — дождитесь ответа ГУ', 'warn');
    return { ok: false, confirmed: false, pending: true, message: 'Команда уже выполняется' };
  }
  if (control) {
    cmdFlight = { action: String(action || ''), reqId: opts?.reqId || '', startedAt: Date.now() };
    try { applyCmdFlightUi(); } catch { /* logging only */ }
    scheduleRender();
  }
  try {
    return await _doSendCore(action, params, opts);
  } finally {
    if (control) {
      cmdFlight = null;
      // Re-render immediately after the real ACK/timeout: data/buttons update
      // in the same frame without waiting for the next 5 s state.
      try { render(); } catch { try { scheduleRender(); } catch { /* ignore */ } }
    }
  }
}

async function _doSendCore(action, params = {}, opts = {}) {
  hapticTap();
  const __sendAt = Date.now();
  try {
    __ccLogApp('cmd', 'send_begin', {
      action, params, req_id: opts?.reqId || '', screen: S.screen, demo: !!S.car?.demo,
      manual_retry: !!opts?.reqId, stale: !!S.vehicleStale, connected: !!S.connected, status: S.transportStatus,
    });
  } catch { /* logging only */ }
  // Stale state blocks actuators, not informational/E2E-only requests: those
  // are exactly what refreshes the truth over the live connection.
  // Stale state is a warning, not a veto: the HU may be publishing in a short
  // window. The command is sent at once with fresh ts/req_id/signature; the HU
  // rejects a stale one (ts 30 s / expires_at 10 s) and it never runs later.
  const staleInfoOnly = ['get_state', 'ping', 'wake_hu', 'diag', 'sim_status', 'ota_status',
    'camera_quad', 'camera_quad_get', 'camera_snap'].includes(action);
  if (S.vehicleStale && !S.demo && !S.car?.demo && !staleInfoOnly) {
    toast('Данные устарели: команда отправлена напрямую', 'warn');
  }
  // 4.95: low T-Box battery blocks control commands on the phone (raw < 11.9 V).
  // Safety exceptions (engine stop/unlock) proceed; unknown/stale voltage does not block.
  const lowBatteryV = lowVoltageBlocksAction(action);
  if (lowBatteryV != null) {
    const lowMsg = `Низкое напряжение АКБ (${lowBatteryVoltsText(lowBatteryV)} В) — команда не отправлена`;
    toast(lowMsg, 'warn');
    try { __ccLogApp('cmd', 'blocked', { action, params, reason: 'low_battery_voltage', voltage: lowBatteryV, threshold: LOW_BATTERY_COMMAND_V, screen: S.screen }); } catch { /* logging only */ }
    return { ok: false, confirmed: false, pending: false, code: 'low_battery', message: lowMsg };
  }
  const beforeClimate = !!S.carState.hvac_on;
  const homeClimateLocked = S.screen === 'home' && action !== 'engine.start';
  // F1 aligned with HU 1.67.4+: manual climate is always available from the
  // phone, including engine OFF / remote start ("В любое время могу нажать").
  // The HU itself decides safely: ACC/ON/START or an active remote-start
  // session -> local HVAC only (no climateOnCloud/T-Box remoteACOpen); a fully
  // off car without a session -> safe climate_requires_power refusal. OFF and
  // all other manual climate/comfort commands remain available.
  if (action === 'engine.start') {
    engineStopRequested = false;
    clearTimeout(autoClimateTimer);
    autoClimateTimer = null;
    // Owner rule: remember press timestamp + chosen 5/10/15 min duration locally.
    if (typeof rememberRemoteStartPress === 'function') {
      rememberRemoteStartPress(params.minutes, Date.now());
      try { save(); } catch { /* ignore */ }
    }
  }
  if (action === 'engine.stop') {
    // Do not mutate carState/climate/stopping before a confirmed ACK: only
    // cancel the auto-climate timer while the stop request is in flight.
    clearTimeout(autoClimateTimer);
    autoClimateTimer = null;
    autoClimateSeq++;
  }
  if (!transportLinkAlive()) {
    const ok = await connectCar();
    if (!ok) {
      try { __ccLogApp('cmd', 'blocked', { action, params, reason: 'no_connection', screen: S.screen }); } catch { /* logging only */ }
      const noConn = { ok: false, confirmed: false, pending: false, message: 'Нет соединения' };
      try { toastCommandResult(noConn, false); } catch { /* ignore */ }
      return noConn;
    }
  }
  // Manual retry: reuse the req_id (and rolling token) of the last unconfirmed attempt.
  const { key: retryKey, prev, reqId } = commandReqId(action, params, opts);
  let sendParams = { ...(params || {}) };
  if (!isDemoMode() && prev && !prev.confirmed && rollingGate()?.retryCommand) {
    try {
      const retry = rollingGate().retryCommand(reqId);
      if (retry && retry.send) {
        for (const k of ['rolling_epoch', 'rolling_idx', 'rolling_tok']) if (retry[k] != null) sendParams[k] = retry[k];
      }
    } catch { /* ignore */ }
  }
  try {
    sendParams = prepareRollingParams(action, sendParams, reqId);
  } catch (e) {
    toast('Rolling-код недоступен: ' + (e.message || e), 'bad');
    try { __ccLogApp('cmd', 'blocked', { action, params, req_id: reqId, reason: 'rolling_unavailable', error: e?.message || String(e) }); } catch { /* logging only */ }
    return { ok: false, confirmed: false, pending: false, message: e.message || 'Rolling-код недоступен' };
  }
  let res;
  try {
    res = await manager.send(action, sendParams, reqId);
  } catch (e) {
    res = { ok: false, confirmed: false, pending: false, message: e.message || 'Нет соединения' };
  }
  // A real ACK proves the HU is awake; a bare timeout/ok:null does not.
  if (res && res.confirmed === true) clearPresenceWindow('ack');
  const demo = !!S.car?.demo || manager?.activeMode === 'demo';
  const confirmedOk = demo || (res && res.confirmed === true && res.ok === true && res.pending !== true);
  // 4.95: ok:true local ACK without confirmed/pending is delivered/applied, not retryable.
  const deliveredOk = !!(res && res.ok === true && res.confirmed !== true && res.pending !== true);
  if ((res && res.confirmed === true) || deliveredOk) {
    if (typeof noteSignalGood === 'function') noteSignalGood('link');
  }
  toastCommandResult(res, demo);
  // A terminal expired command must not stay in lastCommand: otherwise the
  // retry card and commandReqId keep reusing a req_id the HU will never accept.
  // The HU's safe climate_requires_power refusal is terminal too: show the
  // warning, keep the UI state untouched and do not offer a misleading retry.
  const climateNeedsPower = !!(res && res.ok === false
    && (String(res.code || res.error || res.raw?.error || res.raw?.code || '') === 'climate_requires_power'
        || /climate_requires_power|Включение климата недоступно/i.test(String(res.message || ''))));
  const stopNoSession = !!(action === 'engine.stop' && res && res.confirmed !== true
    && (String(res.code || res.error || res.raw?.error || res.raw?.code || '') === 'no_active_session'
        || /no_active_session|нет активной сессии|сессия автозапуска уже закрыта|engine_stop отменён|already stopped|уже останов/i.test(String(res.message || ''))));
  if (res.code === 'command_expired' || res.expired === true || climateNeedsPower || stopNoSession) {
    S.lastCommand = null;
  } else {
    S.lastCommand = {
      key: retryKey,
      action,
      params: { ...(params || {}) },
      reqId,
      at: Date.now(),
      // Delivered local ACK is final: no pending retry card/reused req_id.
      confirmed: (res.confirmed === true && res.pending !== true) || deliveredOk,
      delivered: deliveredOk,
      pending: res.confirmed !== true && res.pending === true && !deliveredOk,
    };
  }
  try {
    __ccLogApp('cmd', 'result', {
      action, params, req_id: reqId || res?.reqId || '', ok: res?.ok, confirmed: res?.confirmed, pending: res?.pending,
      retryable: res?.retryable, code: res?.code || res?.error || '', message: res?.message || '',
      fallback: !!res?.fellBack, elapsed_ms: Date.now() - __sendAt, screen: S.screen,
      has_state: !!res?.state, last_command_confirmed: S.lastCommand ? !!S.lastCommand.confirmed : null,
    });
  } catch { /* logging only */ }
  // Only a confirmed ACK snapshot (or a delivered local ACK) is applied; a
  // pending/timeout/old ACK state must not overwrite the fresher visible state.
  if (res.state && (confirmedOk || deliveredOk)) {
    // ACK of our own command carries a fresh post-command snapshot: apply it
    // immediately (fast path) so values and buttons update without waiting for
    // the next 5 s state or any flicker debounce.
    try { mergeCarState(res.state, { fast: true }); } catch { mergeCarState(res.state); }
    try { notePayloadTs(res.state); } catch { /* ignore */ }
    try { syncFuelCache(res.state); } catch { /* ignore */ }
    S.lastUpdate = Date.now();
    save();
    try { updateGeoModal(); } catch {}
    try { scheduleRender(); } catch { /* ignore */ }
  }
  if (confirmedOk || deliveredOk) {
    // F2: a confirmed manual climate/comfort command while engine OFF must
    // stay visible in UI (HU state/ACK can report zero/false without power).
    if (typeof noteClimateManualResult === 'function') {
      try { noteClimateManualResult(action, params, res); } catch { /* ignore */ }
    }
  }
  if (confirmedOk) {
    if (action === 'engine.start') {
      const requested = clampEngineMinutes(params.minutes || engineMinutesSetting());
      const ackMinutes = Number(res.engine_run_time ?? res.minutes ?? res.state?.engine_run_minutes ?? res.state?.remote_start_minutes);
      const remaining = Number(res.state?.engine_remaining_s ?? res.engine_remaining_s);
      const effective = Number.isFinite(remaining) && remaining > 0
        ? Math.max(1, Math.ceil(remaining / 60))
        : (Number.isFinite(ackMinutes) && ackMinutes > 0 ? clampEngineMinutes(ackMinutes) : requested);
      climateOffAfterStopAt = 0;
      engineStopRequested = false;
      // ACK confirms the HU accepted the request, not that the engine runs:
      // never optimistically set engine_on=true or start a real countdown timer.
      beginEngineRun(requested, { effectiveMinutes: effective, pending: true, source: 'ack' });
      clearTimeout(autoClimateTimer);
      autoClimateTimer = null;
      // 4.95: auto-climate never fires right after start; scheduler waits for
      // confirmed running stable >=7 s from state updates.
      resetAutoClimateGuard();
      try { autoClimateTrackAndSchedule(); } catch { /* ignore */ }
    } else if (action === 'engine.stop') {
      engineStopRequested = true;
      clearTimeout(autoClimateTimer);
      autoClimateTimer = null;
      S.carState.engine_on = false;
      S.engineRun = null;
      if (typeof clearRemoteStartMemory === 'function') clearRemoteStartMemory();
      save();
      scheduleRender();
      turnOffClimateAfterEngine(true);
    }
  } else if (action === 'engine.start' && res.ok !== false && res.pending === true && res.confirmed !== true) {
    // HU explicitly acknowledged "pending" (or transport returned a pending
    // timeout with ok:null,pending:true,retryable:true): keep a separate pending
    // countdown, never claim engine_on=true and never start auto-climate.
    const requested = clampEngineMinutes(params.minutes || engineMinutesSetting());
    const ackMinutes = Number(res.engine_run_time ?? res.minutes ?? res.state?.engine_run_minutes ?? res.state?.remote_start_minutes);
    const remaining = Number(res.state?.engine_remaining_s ?? res.engine_remaining_s);
    const effective = Number.isFinite(remaining) && remaining > 0
      ? Math.max(1, Math.ceil(remaining / 60))
      : (Number.isFinite(ackMinutes) && ackMinutes > 0 ? clampEngineMinutes(ackMinutes) : requested);
    climateOffAfterStopAt = 0;
    engineStopRequested = false;
    beginEngineRun(requested, { effectiveMinutes: effective, pending: true });
  }
  if (!confirmedOk && action === 'engine.stop') {
    engineStopRequested = false;
    if (S.engineRun) S.engineRun.stopping = false;
    if (stopNoSession) {
      // Terminal HU answer: no active remote-start session / already stopped.
      // Clear the local run/timer and lock immediately (no retry banner).
      try {
        if (typeof cancelEngineRunForStop === 'function') cancelEngineRunForStop(S.carState, 'run_cancel_stopped');
        else S.engineRun = null;
      } catch { S.engineRun = null; }
      if (typeof clearRemoteStartMemory === 'function') { try { clearRemoteStartMemory(); } catch { /* ignore */ } }
    }
    save();
    scheduleRender();
  }
  if (!confirmedOk && !(res.ok !== false && res.pending === true && res.confirmed !== true) && action === 'engine.start' && S.engineRun && S.engineRun.pending) {
    // Failed/timed-out start: drop the pending countdown (never a false ON).
    S.engineRun = null;
    if (typeof clearRemoteStartMemory === 'function') clearRemoteStartMemory();
    save();
    scheduleRender();
  }
  if (action === 'engine.stop' && (confirmedOk || stopNoSession || (res && res.ok !== false && res.pending === true))) {
    if (typeof clearRemoteStartMemory === 'function' && clearRemoteStartMemory()) { try { save(); } catch { /* ignore */ } }
  }
  if (S.engineRun) {
    // EF3/EF4: confirm/promote or clear the local run from a fresh HU snapshot.
    // No 60 s false-grace, no session-only proof.
    noteEngineRunProof(S.carState);
    updateEngineRunFromState(S.carState);
    if (reconcileEngineRun(S.carState)) save();
  }
  // On the home screen only engine start may enable climate. Any other
  // action that accidentally brings hvac_on=true is immediately cancelled.
  if (homeClimateLocked && !beforeClimate && S.carState.hvac_on) {
    forceClimateOffState();
    save();
    try { await manager.send('climate_power', { power: false, on: false }); } catch {}
    addMessage({ action: 'climate_guard', ok: null, message: 'Климат не включается с главной кнопки', direction: 'out' });
  }
  syncEngineNotification();
  scheduleRender();
  return res;
}

let climateOffAfterStopAt = 0;
let autoClimateTimer = null;
let engineStopRequested = false;
let climateTurnOffActive = false;
let suppressQuickClicksUntil = 0;
let suppressAllClicksUntil = 0;

function forceClimateOffState() {
  S.climateManualOverlay = null;
  S.carState = {
    ...S.carState,
    hvac_on: false, ac_on: false, auto_on: false, defrost_on: false, recirc_on: false,
    seat_heat_fl: 0, seat_heat_fr: 0, seat_vent_fl: 0, seat_vent_fr: 0, steering_heat_on: false,
  };
}

async function turnOffClimateAfterEngine(force = false) {
  clearTimeout(autoClimateTimer);
  autoClimateTimer = null;
  // 4.95: respect the phone low-voltage guard for automatic climate commands too.
  if (lowBatteryRawVolts(S.carState || {}) != null) return;
  if (!manager || !S.connected) return;
  if (climateTurnOffActive) return;
  if (!force) {
    // Automatic turn-off only after a confirmed/fresh engine OFF, never from
    // delayed/stale/asleep data or while a remote session is still active.
    if (cmdFlight) return;
    if (typeof liveOnline === 'function' && !liveOnline(S.carState)) return;
    if (enginePowerActive(S.carState) || remoteEngineSessionActive()) return;
    if (S.carState?.engine_on !== false || S.engineRun) return;
    if (typeof engineStateFresh === 'function' && !engineStateFresh(S.carState)) return;
  }
  if (Date.now() - climateOffAfterStopAt < (force ? 15000 : 60000)) return;
  climateOffAfterStopAt = Date.now();
  if (force) engineStopRequested = true;
  climateTurnOffActive = true;
  autoClimateSeq++;
  S.autoClimate = { ...(S.autoClimate || {}), autoRunning: false };
  save();
  let ok = true;
  let pending = false;
  let detail = '';
  try {
    const cmds = [
      ['climate_power', { power: false, on: false }],
      ['seat_heat_fl', { level: 0 }],
      ['seat_heat_fr', { level: 0 }],
      ['seat_vent_fl', { level: 0 }],
      ['seat_vent_fr', { level: 0 }],
      ['steering_heat', { on: false }],
    ];
    for (const [cmd, params] of cmds) {
      try {
        const r = await manager.send(cmd, params);
        // Only a confirmed ACK is success; pending/ok:null/refusal stops the
        // cycle at once, without mutating the local climate state.
        if (!(r && r.confirmed === true && r.ok === true && r.pending !== true)) {
          ok = false;
          pending = !!(r && r.pending === true && r.confirmed !== true);
          detail = r?.message || r?.error || detail;
          break;
        }
      } catch (e) {
        ok = false;
        detail = e.message || detail;
        break;
      }
    }
    if (ok) forceClimateOffState();
    if (ok) {
      addMessage({ action: 'climate_off_after_engine', ok: true, message: 'Климат выключен после остановки двигателя', direction: 'out' });
    } else {
      addMessage({ action: 'climate_off_after_engine', ok: false, message: 'Климат: выключение не подтверждено' + (pending ? ' (ожидание ГУ)' : '') + (detail ? `: ${detail}` : ''), direction: 'out' });
    }
    try { __ccLogApp('climate', 'off_after_engine', { ok, pending, detail, commands: cmds.length }); } catch { /* logging only */ }
  } finally {
    climateTurnOffActive = false;
    save();
    scheduleRender();
  }
}

function quickNeedsConfirm(action) {
  const st = S.carState || {};
  switch (action) {
    case 'quick:lock': return st.doors_locked === true; // confirm only unlocking
    case 'quick:trunk': return trunkIsOpen(st) === false; // confirm only opening
    case 'quick:windows': return !Object.values(st.windows || {}).some(v => Number(v) > 0);
    case 'quick:climate': return !st.hvac_on;
    case 'quick:engine': return !engineRunningIndication(st);
    case 'quick:find': return true;
    case 'quick:sunroof': return true; // 4.89: confirm both opening and closing (inside quickSunroof)
    default: return true;
  }
}

async function quickLock() {
  const locked = S.carState.doors_locked === true;
  return runWithPin(locked ? 'unlock' : 'lock', {}, locked ? 'Открыть автомобиль' : 'Закрыть автомобиль');
}

async function quickWindows() {
  const w = S.carState.windows || {};
  const open = Object.values(w).some(v => Number(v) > 0);
  return doSend(open ? 'windows_close' : 'windows_open', {});
}

async function quickClimate() {
  return doSend('climate_power', { power: !S.carState.hvac_on, on: !S.carState.hvac_on });
}

async function quickTrunk() {
  const open = trunkIsOpen(S.carState);
  if (open === false) {
    const res = await runWithPin('trunk_open', {}, 'Открыть багажник');
    if (res && res.confirmed === true && res.ok === true && res.pending !== true) setTrunkAsserted(true);
    return res;
  }
  // true or unknown: closing is safe/idempotent and must never auto-open.
  const res = await runWithPin('trunk_close', {}, 'Закрыть багажник');
  if (res && res.confirmed === true && res.ok === true && res.pending !== true) setTrunkAsserted(false);
  return res;
}

/** Clamped sunroof position (%) from a state snapshot or slider value. */
function sunroofPosCurrent(st = S.carState) {
  const n = Number(st?.sunroof);
  return Math.max(0, Math.min(100, Number.isFinite(n) ? n : 0));
}

/** 4.91: quick «Люк» position modal (0–100%, step 10, prefilled with current). */
function sunroofModalHtml() {
  const st = S.carState || {};
  const cur = sunroofPosCurrent();
  const live = typeof uiLinkLive === 'function'
    ? uiLinkLive(st)
    : (liveOnline(st) || (typeof signalStateInertiaHeld === 'function' && signalStateInertiaHeld() && Object.keys(st).length > 0));
  const offAttr = live ? '' : 'disabled title="Машина не в сети"';
  return `<h3>Люк</h3>
    <p class="card-sub">Сейчас: <b>${esc(String(cur))}%</b></p>
    <div class="window-item">
      <div class="row"><span>Открытие люка</span><b id="sunroofm-pos-out">${esc(String(cur))}%</b></div>
      <input type="range" min="0" max="100" step="10" value="${esc(String(cur))}" id="sunroofm-pos" data-range ${offAttr}>
    </div>
    <div class="modal-actions">
      <button class="btn ghost" data-action="modal:cancel">Отмена</button>
      <button class="btn primary" data-action="sunroofm:apply" ${offAttr}>${icon('check')} Применить</button>
    </div>`;
}

function openSunroofModal() {
  openModal(sunroofModalHtml());
}

async function quickSunroof() {
  openSunroofModal();
  return { ok: true, modal: true };
}

/** «Применить» in the sunroof modal: close it, confirm by swipe, only then send. */
async function applySunroofModal() {
  const el = typeof $ === 'function' ? $('#sunroofm-pos') : null;
  const value = sunroofPosCurrent({ sunroof: el && el.value != null ? el.value : S.carState?.sunroof });
  closeModal();
  const title = value > 0 ? 'Открыть люк' : 'Закрыть люк';
  const text = value > 0
    ? `Открыть люк до ${value}%`
    : 'Закрыть люк (0%)';
  const ok = await swipeConfirm(title, text);
  if (!ok) return { ok: false, cancelled: true };
  return runWithPin('sunroof_set', { pos: value, value }, title);
}

function engineStartModalHtml(minutes = ENGINE_MINUTES_DEFAULT) {
  const sel = clampEngineMinutes(minutes);
  return `<h3>Запустить двигатель</h3>
    <div class="eng-mins" role="group" aria-label="Время автозапуска">
      ${ENGINE_MINUTE_OPTIONS.map(m => `<button class="btn ${m === sel ? 'primary' : 'soft'}" data-action="enginem:minutes" data-minutes="${m}" aria-pressed="${m === sel ? 'true' : 'false'}">${m} мин</button>`).join('')}
    </div>
    <div class="small muted" style="margin-top:8px">По умолчанию 10 мин · максимум 15</div>
    ${sel === 5 ? `<div class="eng-warn" data-eng-warn="1">5 минут — не рекомендуется: зарядка АКБ начинается только через 5 минут после запуска двигателя. Подробнее: <button type="button" class="eng-warn-link" data-action="enginem:manual">Руководство</button></div>` : ''}
    <div class="modal-actions">
      <button class="btn ghost" data-action="modal:cancel">Отмена</button>
      <button class="btn primary" data-action="enginem:start">${icon('power')} Запустить</button>
    </div>`;
}

function renderEngineStartModal() {
  openModal(engineStartModalHtml(engineStartPick));
}

function openEngineStartModal() {
  engineStartPick = ENGINE_MINUTES_DEFAULT;
  renderEngineStartModal();
}

/** Confirm the duration picked in the engine modal and send the usual start command. */
async function engineStartChosen() {
  const mins = clampEngineMinutes(engineStartPick);
  if (engineRunningIndication(S.carState)) { closeModal(); return { ok: false, running: true }; }
  if (!(typeof uiStateFresh === 'function' ? uiStateFresh(S.carState) : engineStateFresh(S.carState))) {
    toast('Нет свежих данных о двигателе', 'warn');
    return { ok: false, stale: true };
  }
  if (engineStartPending(S.carState)) {
    toast('Ожидание подтверждения ГУ: запуск уже отправлен', 'warn');
    return { ok: false, pending: true };
  }
  if (!isDemoMode() && !(typeof uiLinkLive === 'function' ? uiLinkLive(S.carState) : liveOnline(S.carState))) {
    toast('Машина не в сети или спит — команда недоступна', 'warn');
    return { ok: false, offline: true };
  }
  const ok = await swipeConfirm('Запустить двигатель', 'Подтвердите запуск двигателя.');
  if (!ok) return { ok: false, cancelled: true };
  toast(`Запуск на ${mins} мин`, 'warn');
  return runWithPin('engine.start', { minutes: mins, temp: 22 }, 'Запустить двигатель');
}

async function quickEngine() {
  const runningUi = typeof engineLastKnownRunning === 'function' ? engineLastKnownRunning(S.carState) : engineRunningIndication(S.carState);
  if (runningUi) return runWithPin('engine.stop', {}, 'Остановить двигатель');
  if (!(typeof uiStateFresh === 'function' ? uiStateFresh(S.carState) : engineStateFresh(S.carState))) {
    // The button renders disabled, but a synthetic/legacy click must not start
    // the engine on a stale snapshot either.
    toast('Нет свежих данных о двигателе', 'warn');
    return { ok: false, stale: true };
  }
  if (engineStartPending(S.carState)) {
    toast('Ожидание подтверждения ГУ: запуск уже отправлен', 'warn');
    return { ok: false, pending: true };
  }
  // 4.89: do not start immediately — pick 5/10/15 min (default 10) in a modal first.
  openEngineStartModal();
  return { ok: true, modal: true };
}

/* ---- find car: signal / geolocation -------------------------------- */
function openFindChooser() {
  openModal(`<h3>Поиск автомобиля</h3>
    <div class="grid grid-2" style="margin-top:10px">
      <button class="btn soft" data-action="find:signal" style="padding:18px 10px">${icon('light')}<br>Сигнал</button>
      <button class="btn soft" data-action="find:geo" style="padding:18px 10px">${icon('map')}<br>Геолокация</button>
    </div>
    <div class="modal-actions"><button class="btn ghost" data-action="modal:cancel">Отмена</button></div>`);
}

async function quickFind() {
  openFindChooser();
  return { ok: true, modal: true };
}

async function findSignal() {
  const ok = await swipeConfirm('Найти автомобиль', 'Подтвердите поиск сигналом.');
  if (!ok) return { ok: false, cancelled: true };
  return runWithPin('find_car', {}, 'Найти автомобиль');
}

/** Car GPS from HU state only. Never the phone/browser/IP location. */
function gpsState(st = S.carState) {
  const s = st || {};
  const num = v => { const n = Number(v); return Number.isFinite(n) ? n : null; };
  const lat = num(s.gps_lat);
  const lng = num(s.gps_lng);
  const hasCoords = lat != null && lng != null
    && lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180 && !(lat === 0 && lng === 0);
  const updatedRaw = num(s.gps_updated_ms);
  const updatedMs = updatedRaw == null ? null
    : updatedRaw > 1e12 ? updatedRaw
      : updatedRaw > 1e9 ? updatedRaw * 1000 : null;
  const fixAge = num(s.gps_fix_age_ms);
  // Абсолютное время фикса важнее относительного снимка: gps_fix_age_ms застывает
  // в момент сборки state и не растёт при повторной публикации того же снимка.
  // Поэтому к fixAge добавляется реальный возраст снимка (payload ts): старый
  // снимок с fix 0 не покажет «только что» (R4 P2-2b).
  const snapOneTs = snapshotTsOf(s);
  const snapAge = snapOneTs > 0 ? Math.max(0, Date.now() - snapOneTs) : 0;
  const ageMs = updatedMs != null ? Math.max(0, Date.now() - updatedMs)
    : (fixAge != null ? fixAge + snapAge : null);
  return {
    lat, lng, hasCoords,
    valid: s.gps_valid === true || Number(s.gps_valid) === 1,
    acc: num(s.gps_acc_m ?? s.gps_acc),
    speed: num(s.gps_speed_kmh),
    bearing: num(s.gps_bearing),
    updatedMs, ageMs,
    source: String(s.gps_source || ''),
    status: String(s.gps_status || (hasCoords ? 'fix' : 'no_fix')),
  };
}

function geoAgeInfo(ageMs) {
  if (ageMs == null) return { text: 'нет данных', cls: '' };
  if (ageMs < 60000) return { text: 'актуально · ' + relTime(Date.now() - ageMs), cls: 'ok' };
  if (ageMs < 20 * 60000) return { text: 'последние известные · ' + relTime(Date.now() - ageMs), cls: 'warn' };
  return { text: 'устарело · ' + relTime(Date.now() - ageMs), cls: 'bad' };
}

const GEO_STATUS_TEXT = {
  fix: 'есть GPS-сигнал',
  last_known: 'последние известные координаты',
  no_fix: 'нет GPS-сигнала',
  permission: 'нет разрешения GPS на ГУ',
  disabled: 'GPS выключен на ГУ',
  tbox: 'координаты от T-Box',
};

/** Pure view model of the geolocation modal (testable without a DOM). */
function geoViewModel(st = S.carState) {
  const g = gpsState(st);
  const age = geoAgeInfo(g.ageMs);
  let asleep = false;
  try { asleep = !!currentMqttTransport()?.carAsleep; } catch {}
  return {
    ...g,
    coords: g.hasCoords ? `${g.lat.toFixed(6)}, ${g.lng.toFixed(6)}` : '',
    latText: g.hasCoords ? g.lat.toFixed(6) : '—',
    lngText: g.hasCoords ? g.lng.toFixed(6) : '—',
    accText: g.acc != null ? `±${Math.round(g.acc)} м` : '—',
    speedText: g.speed != null ? `${Math.round(g.speed)} км/ч` : '—',
    sourceText: g.source || (g.hasCoords ? 'ГУ' : '—'),
    ageText: age.text + (asleep && g.hasCoords ? ' · машина спит' : ''),
    ageCls: age.cls,
    statusText: (GEO_STATUS_TEXT[g.status] || g.status || 'нет данных')
      + (g.valid || !g.hasCoords ? '' : ' · не подтверждено')
      + (asleep && g.hasCoords ? ' · GPS не обновляется в стоянке' : ''),
    error: g.hasCoords ? '' : 'Автомобиль не передаёт координаты',
  };
}

function geoMapUrl(g = geoViewModel()) {
  if (!g.hasCoords) return '';
  return `https://yandex.ru/maps/?pt=${encodeURIComponent(g.lng)},${encodeURIComponent(g.lat)}&z=16&l=map`;
}

function geoCopyText(g = geoViewModel()) {
  return g.hasCoords ? `${g.lat.toFixed(6)}, ${g.lng.toFixed(6)}` : '';
}

function stopGeoModal() {
  if (geoModalTimer != null) {
    try { clearInterval(geoModalTimer); } catch {}
    geoModalTimer = null;
  }
}

function openGeoModal() {
  stopGeoModal();
  openModal(`<h3>Геолокация автомобиля</h3>
    <div class="card flat">
      <div class="row"><span class="small muted">Координаты</span><b id="geo-coords">—</b></div>
      <div class="row"><span class="small muted">Широта</span><b id="geo-lat">—</b></div>
      <div class="row"><span class="small muted">Долгота</span><b id="geo-lng">—</b></div>
      <div class="row"><span class="small muted">Точность</span><b id="geo-acc">—</b></div>
      <div class="row"><span class="small muted">Скорость</span><b id="geo-speed">—</b></div>
      <div class="row"><span class="small muted">Источник</span><b id="geo-source">—</b></div>
      <div class="row"><span class="small muted">Обновлено</span><b id="geo-age">—</b></div>
      <div class="row"><span class="small muted">Статус</span><b id="geo-status">—</b></div>
    </div>
    <div id="geo-error" class="auth-note" style="margin-top:10px" hidden>Автомобиль не передаёт координаты</div>
    <div class="modal-actions">
      <button class="btn soft" id="geo-refresh" data-action="geo:refresh">${icon('refresh')} Обновить</button>
      <button class="btn soft" id="geo-copy" data-action="geo:copy">${icon('copy')} Копировать</button>
      <button class="btn soft" id="geo-map" data-action="geo:map">${icon('map')} На карте</button>
      <button class="btn ghost" data-action="modal:cancel">Закрыть</button>
    </div>`);
  updateGeoModal();
  // Live age/status ticker; state pushes (5 s) refresh coordinates themselves.
  geoModalTimer = setInterval(updateGeoModal, 1000);
}

function updateGeoModal() {
  const status = typeof $ === 'function' ? $('#geo-status') : null;
  if (!status) { stopGeoModal(); return; }
  const g = geoViewModel();
  const set = (id, text, cls) => {
    const el = $('#' + id);
    if (!el) return;
    el.textContent = text;
    if (cls != null) el.className = cls;
  };
  set('geo-coords', g.coords || '—');
  set('geo-lat', g.latText);
  set('geo-lng', g.lngText);
  set('geo-acc', g.accText);
  set('geo-speed', g.speedText);
  set('geo-source', g.sourceText);
  set('geo-age', g.ageText, g.ageCls);
  set('geo-status', g.statusText, g.hasCoords ? g.ageCls : 'bad');
  const err = $('#geo-error');
  if (err) err.hidden = !g.error;
  for (const id of ['geo-copy', 'geo-map']) {
    const b = $('#' + id);
    if (b) b.disabled = !g.hasCoords;
  }
}

/** get_state over the live transport (no disconnect/reconnect). */
async function requestCarState(opts = {}) {
  if (!manager) {
    if (!opts.quiet) toast('Нет подключения к автомобилю', 'warn');
    return { ok: false, message: 'Нет соединения' };
  }
  try {
    // An explicit get_state is presence: show «Будим машину…» only after the
    // request was really sent and the HU has not answered with fresh data.
    const wantPresence = !opts.noPresence && !snapshotFresh(S.carState);
    const res = await manager.send('get_state', {}, uid());
    if (!res || res.ok === false) {
      if (res?.state) { mergeCarState(res.state); S.lastUpdate = Date.now(); save(); }
      updateGeoModal();
      scheduleRender();
      return res;
    }
    if (res?.state) {
      mergeCarState(res.state);
      S.lastUpdate = Date.now();
      save();
    }
    if (wantPresence && res?.ok === true && !res?.state && !snapshotFresh(S.carState)) markPresenceWindow(opts.presenceReason || 'request');
    updateGeoModal();
    scheduleRender();
    return res;
  } catch (e) {
    if (!opts.quiet) toast(e?.message || 'Не удалось запросить состояние', 'warn');
    return { ok: false, message: e?.message || '' };
  }
}

/* ================= controls ================= */
function noConnectionScreen(title) {
  const s = statusInfo();
  const waiting = s.cls === 'warn';
  const color = s.cls === 'off' ? 'var(--danger)' : s.cls === 'warn' ? 'var(--warn)' : 'var(--ok)';
  return `<div class="section-head"><h2>${esc(title)}</h2><span class="small muted">${esc(s.label)}</span></div>
    <div class="card" style="text-align:center;padding:34px 20px">
      <div style="width:72px;height:72px;border-radius:24px;background:${waiting ? 'var(--warn-soft)' : 'var(--danger-soft)'};color:${color};display:grid;place-items:center;margin:0 auto 12px">${icon(waiting ? 'refresh' : 'wifi')}</div>
      <div class="card-title" style="color:${color}">${esc(s.label)}</div>
      <div class="card-sub">${waiting ? 'Ждём ответа ГУ…' : 'Создайте подключение'}</div>
    </div>`;
}

/** 4x window sliders with % output; the same markup is used by the Control tab
    (prefix "win-") and by the quick "Окна" modal (prefix "winm-", no duplicate ids). */
function windowsGridHtml(w, live, prefix = 'win-') {
  const names = { fl: 'Переднее левое', fr: 'Переднее правое', rl: 'Заднее левое', rr: 'Заднее правое' };
  return ['fl', 'fr', 'rl', 'rr'].map(k => {
    const unknown = Number(w[k]) < 0;
    const val = unknown ? 0 : Math.max(0, Math.min(100, Number(w[k]) || 0));
    return `<div class="window-item"><div class="row"><span>${names[k]}</span><b id="${prefix}${k}-out">${unknown ? '—' : val + '%'}</b></div><input type="range" min="0" max="100" step="5" value="${val}" id="${prefix}${k}" data-range${unknown ? ' data-unknown="1"' : ''} ${live ? '' : 'disabled'}></div>`;
  }).join('');
}

/** Changed window sliders vs current state (unknown positions untouched are skipped). */
function windowsPlan(current, prefix = 'win-') {
  const plan = [];
  for (const k of ['fl', 'fr', 'rl', 'rr']) {
    const el = $('#' + prefix + k);
    // Неизвестное положение и ползунок не трогали: ничего не шлём.
    if (!el || el.dataset.unknown === '1') continue;
    const value = Number(el.value || 0);
    const cur = Number(current[k]);
    if (value !== (Number.isFinite(cur) ? cur : 0)) plan.push([k, value]);
  }
  return plan;
}

function windowsModalHtml() {
  const st = S.carState || {};
  const w = st.windows || { fl: 0, fr: 0, rl: 0, rr: 0 };
  const live = typeof uiLinkLive === 'function'
    ? uiLinkLive(st)
    : (liveOnline(st) || (typeof signalStateInertiaHeld === 'function' && signalStateInertiaHeld() && Object.keys(st).length > 0));
  const offAttr = live ? '' : 'disabled title="Машина не в сети"';
  return `<h3>Окна</h3>
    <div class="window-grid">${windowsGridHtml(w, live, 'winm-')}</div>
    <div class="control-actions" style="margin-top:12px">
      <button class="btn soft" data-action="winm:apply" ${offAttr}>${icon('check')} Применить</button>
      <button class="btn" data-action="winm:close" ${offAttr}>${icon('window')} Закрыть все</button>
      <button class="btn" data-action="winm:open" ${offAttr}>${icon('window')} Открыть все</button>
      <button class="btn" data-action="winm:vent" ${offAttr}>${icon('wind')} Проветрить</button>
    </div>
    <div class="modal-actions"><button class="btn ghost" data-action="modal:cancel">Отмена</button></div>`;
}

function openWindowsModal() {
  openModal(windowsModalHtml());
}

/** Quick "Окна" modal: same confirmation and commands as the Control tab card. */
async function handleWindowModalAction(sub) {
  if (sub === 'apply') {
    const current = S.carState.windows || {};
    const plan = windowsPlan(current, 'winm-');
    if (!plan.length) { closeModal(); return; }
    if (plan.some(([k, value]) => value > Math.max(0, Number(current[k]) || 0))) {
      const ok = await swipeConfirm('Открыть окна', 'Открыть стёкла сильнее?');
      if (!ok) return;
    }
    for (const [k, value] of plan) await doSend('window_set', { window: k, pct: value, [k]: value });
    closeModal();
    return;
  }
  if (sub === 'open' || sub === 'vent') {
    const ok = await swipeConfirm(sub === 'open' ? 'Открыть все окна' : 'Проветрить салон',
      'Подтвердите открытие окон.');
    if (!ok) return;
  }
  const map = { open: 'windows_open', close: 'windows_close', vent: 'windows_vent' };
  if (map[sub]) { await doSend(map[sub], {}); closeModal(); }
}

async function handleWindowAction(sub) {
  if (sub === 'apply') {
    const current = S.carState.windows || {};
    const plan = windowsPlan(current, 'win-');
    if (!plan.length) return;
    if (plan.some(([k, value]) => value > Math.max(0, Number(current[k]) || 0))) {
      const ok = await swipeConfirm('Открыть окна', 'Открыть стёкла сильнее?');
      if (!ok) { scheduleRender(); return; }
    }
    for (const [k, value] of plan) await doSend('window_set', { window: k, pct: value, [k]: value });
    return;
  }
  if (sub === 'sunroof') {
    const value = Number($('#sunroof-pos')?.value || 0);
    if (value > 0) {
      const ok = await swipeConfirm('Открыть люк', 'Открыть люк?');
      if (!ok) { scheduleRender(); return; }
    }
    await runWithPin('sunroof_set', { pos: value, value }, value > 0 ? 'Открыть люк' : 'Закрыть люк');
    return;
  }
  if (sub === 'open' || sub === 'vent') {
    const ok = await swipeConfirm(sub === 'open' ? 'Открыть все окна' : 'Проветрить салон',
      'Подтвердите открытие окон.');
    if (!ok) return;
  }
  const map = { open: 'windows_open', close: 'windows_close', vent: 'windows_vent' };
  if (map[sub]) await doSend(map[sub], {});
}

/* ================= climate ================= */
let climateTimer = null;
let climateOptimisticTemp = null; // { value, at } — never written into S.carState
function screenClimate() {
  if (!S.car) return noConnectionScreen('Климат');
  const st = S.carState || {};
  const overlay = S.climateManualOverlay && typeof S.climateManualOverlay === 'object' ? S.climateManualOverlay : null;
  const overlayOn = !!(overlay && overlay.hvac_on === true && st.hvac_on === true);
  // Keep last-known climate state visible when the signal/state is stale (door-button pattern).
  const lastKnownOn = !engineStateFresh(st)
    && !!(st.hvac_on || st.engine_on === true || st.engine_state === 'running' || st.ignition_on === true);
  const powerOn = climatePowerActive(st) || overlayOn || lastKnownOn;
  const climateOn = powerOn && !!st.hvac_on;
  const opt = climateOptimisticTemp && Date.now() - (climateOptimisticTemp.at || 0) < 4000 ? climateOptimisticTemp.value : null;
  const tempVal = opt != null ? opt : saneHvacTemp(st.hvac_temp);
  const tempKnown = tempVal != null;
  const temp = tempKnown ? tempVal : 22;
  const autostart = typeof autostartClimateActive === 'function' ? autostartClimateActive(st) : false;
  const f = S.settings.features;
  const auto = !!S.settings.autoClimate;
  const pct = clamp(((temp - 17.5) / 15) * 100, 0, 100);
  const fanRaw = Number(st.hvac_fan);
  const fanSpeed = powerOn && Number.isFinite(fanRaw) && fanRaw >= 1 && fanRaw <= 8 ? fanRaw : 0;
  return `
    <div class="climate-screen">
    <div class="section-head"><h2>Климат-контроль</h2><span class="small muted">${climateOn ? 'включён' : 'выключен'}</span></div>
    <div class="card climate-auto-card" style="margin-bottom:12px">
      <div class="switch-row" style="padding-top:0;padding-bottom:0">
        <div class="txt"><div class="t">Авторежим по погоде</div><div class="s">${auto ? 'включён' : 'выключен'}</div></div>
        <div class="switch ${auto ? 'on' : ''}" data-action="settings:autoclimate"></div>
      </div>
    </div>
    <div class="climate-manual">
    <section class="card climate-hero">
      <div class="chip ${climateOn ? 'ok' : ''}">${icon('climate')} ${climateOn ? 'Климат включён' : 'Климат выключен'}</div>
      <div class="big-temp">${tempKnown ? temp.toFixed(1) : '—'}<small>°C</small></div>
      <div class="sub">В салоне ${tempText(st.cabin_temp)} · на улице ${tempText(weatherTemp(st))}${S.weather?.city ? ' · ' + esc(S.weather.city) : ''}</div>
      <div class="temp-controls">
        <button class="round-btn" data-action="climate:temp-" aria-label="Холоднее" ${tempKnown && !autostart ? '' : 'disabled'}${autostart ? ' title="При автозапуске температура задаётся автоматически" aria-disabled="true"' : ''}>−</button>
        <div class="progress" style="width:150px"><i style="width:${pct}%"></i></div>
        <button class="round-btn" data-action="climate:temp+" aria-label="Теплее" ${tempKnown && !autostart ? '' : 'disabled'}${autostart ? ' title="При автозапуске температура задаётся автоматически" aria-disabled="true"' : ''}>+</button>
      </div>
      ${autostart ? '<div class="tiny muted" style="margin-top:6px">Температура: автоматически</div>' : ''}
      <div class="preset-row" style="margin-top:10px">
        <button class="preset" data-action="climate:power">${icon('power')} ${climateOn ? 'Выключить' : 'Включить'}</button>
        <button class="preset" data-action="climate:preset" data-value="cool">${icon('snow')} Охладить</button>
        <button class="preset" data-action="climate:preset" data-value="warm">${icon('sun')} Прогреть</button>
      </div>
    </section>

    <div class="section-head"><h2>Режимы</h2></div>
    <div class="grid grid-2">
      <section class="card control-card">
        <div class="control-head"><span class="ico">${icon('fan')}</span><div><div class="ttl">Вентилятор</div><div class="sub">${fanSpeed} из 8</div></div></div>
        <div class="level-row">${[1,2,3,4,5,6,7,8].map(n => `<button class="level ${st.hvac_fan === n ? 'active' : ''}" data-action="climate:fan" data-value="${n}">${n}</button>`).join('')}</div>
        <div class="control-actions">
          <button class="btn ${st.ac_on ? 'primary' : ''}" data-action="climate:ac">${icon('snow')} AC</button>
          <button class="btn ${st.auto_on ? 'primary' : ''}" data-action="climate:auto">${icon('refresh')} Авто</button>
          <button class="btn ${st.defrost_on ? 'primary' : ''}" data-action="climate:defrost">${icon('defrost')} Обдув</button>
          <button class="btn ${st.recirc_on ? 'primary' : ''}" data-action="climate:recirc">${icon('recirc')} Рециркуляция</button>
        </div>
      </section>

      <section class="card control-card">
        <div class="control-head"><span class="ico">${icon('seat')}</span><div><div class="ttl">Комфорт</div></div></div>
        ${f.seatHeat ? `<div class="seat-card" style="margin-bottom:8px"><div class="name">Левое · подогрев</div><div class="level-row">${[0,1,2,3].map(n => `<button class="level ${st.seat_heat_fl === n ? 'active' : ''}" data-action="climate:seat" data-seat="fl" data-kind="heat" data-level="${n}">${n || '—'}</button>`).join('')}</div></div>
        <div class="seat-card" style="margin-bottom:8px"><div class="name">Правое · подогрев</div><div class="level-row">${[0,1,2,3].map(n => `<button class="level ${st.seat_heat_fr === n ? 'active' : ''}" data-action="climate:seat" data-seat="fr" data-kind="heat" data-level="${n}">${n || '—'}</button>`).join('')}</div></div>` : ''}
        ${f.seatVent ? `<div class="seat-card" style="margin-bottom:8px"><div class="name">Левое · вентиляция</div><div class="level-row">${[0,1,2,3].map(n => `<button class="level ${st.seat_vent_fl === n ? 'active' : ''}" data-action="climate:seat" data-seat="fl" data-kind="vent" data-level="${n}">${n || '—'}</button>`).join('')}</div></div>
        <div class="seat-card" style="margin-bottom:8px"><div class="name">Правое · вентиляция</div><div class="level-row">${[0,1,2,3].map(n => `<button class="level ${st.seat_vent_fr === n ? 'active' : ''}" data-action="climate:seat" data-seat="fr" data-kind="vent" data-level="${n}">${n || '—'}</button>`).join('')}</div></div>` : ''}
        ${f.steeringHeat ? `<div class="switch-row" style="padding-bottom:0"><div class="txt"><div class="t">Обогрев руля</div><div class="s">${st.steering_heat_on ? 'Включён' : 'Выключен'}</div></div><div class="switch ${st.steering_heat_on ? 'on' : ''}" data-action="climate:steering"></div></div>` : ''}
      </section>
    </div>
    </div>
    </div>

    `;
}

async function runComfortAuto() {
  if (!S.settings?.autoClimate) return false;
  const profile = autoComfortPlan(S.carState || {}, S.settings);
  if (!profile || !profile.commands.length) return false;
  let lastRes = null;
  let sentOk = 0;
  for (const cmd of profile.commands) {
    if (!S.settings?.autoClimate) { sentOk = 0; break; }
    lastRes = await doSend(cmd.action, cmd.params);
    if (!S.settings?.autoClimate) { sentOk = 0; break; }
    if (!lastRes || lastRes.ok === false) { sentOk = 0; break; }
    sentOk++;
  }
  if (sentOk > 0 && sentOk === profile.commands.length && S.settings?.autoClimate) {
    // Record the manual Auto run so weather auto does not duplicate the same plan.
    S.autoClimate = {
      lastTemp: profile.t, lastAt: Date.now(), target: profile.target,
      extras: profile.extras, autoRunning: false, runKey: autoClimateRunKey(S.carState || {}),
    };
    try { save(); } catch { /* ignore */ }
  }
  return lastRes;
}

async function handleClimateAction(sub, target) {
  const st = S.carState;
  if (sub === 'temp-' || sub === 'temp+') {
    if (typeof autostartClimateActive === 'function' && autostartClimateActive(st)) {
      climateOptimisticTemp = null;
      toast('При автозапуске температура задаётся автоматически', 'warn');
      return;
    }
    const base = climateOptimisticTemp && Date.now() - (climateOptimisticTemp.at || 0) < 4000
      ? climateOptimisticTemp.value : saneHvacTemp(st.hvac_temp);
    if (base == null) {
      toast('Температура климата неизвестна', 'warn');
      return;
    }
    const next = clamp(+(base + (sub === 'temp+' ? 0.5 : -0.5)).toFixed(1), 17.5, 32.5);
    // Optimistic display only; S.carState is never mutated before the HU answers.
    climateOptimisticTemp = { value: next, at: Date.now() };
    scheduleRender();
    clearTimeout(climateTimer);
    climateTimer = setTimeout(async () => {
      climateTimer = null;
      // Autostart may start during the 450 ms debounce: never send temp then.
      if (typeof autostartClimateActive === 'function' && autostartClimateActive(S.carState)) {
        climateOptimisticTemp = null;
        scheduleRender();
        return;
      }
      let res = null;
      try { res = await doSend('climate_set_temp', { temp: next }); } catch { /* ignore */ }
      if (!(res && res.confirmed === true && res.ok === true && res.pending !== true) && !isDemoMode()) {
        climateOptimisticTemp = null;
        scheduleRender();
        return;
      }
      if (climateOptimisticTemp && climateOptimisticTemp.value === next) {
        climateOptimisticTemp = null;
        scheduleRender();
      }
    }, 450);
    return;
  }
  if (sub === 'power') return doSend('climate_power', { power: !st.hvac_on, on: !st.hvac_on });
  if (sub === 'preset') {
    const mode = target.dataset.value === 'cool' ? 'cool' : 'warm';
    return doSend('climate_preset', { mode });
  }
  if (sub === 'fan') {
    const n = Number(target.dataset.value);
    return doSend('climate_fan', { fan: n, level: n });
  }
  if (sub === 'ac') return doSend('climate_ac', { on: !st.ac_on });
  if (sub === 'auto') return runComfortAuto();
  if (sub === 'defrost') return doSend('climate_defrost', { defrost: !st.defrost_on, on: !st.defrost_on });
  if (sub === 'recirc') return doSend('climate_recirc', { recirc: !st.recirc_on, on: !st.recirc_on });
  if (sub === 'steering') return doSend('steering_heat', { on: !st.steering_heat_on });
  if (sub === 'seat') {
    const seat = target.dataset.seat;
    const kind = target.dataset.kind;
    const level = Number(target.dataset.level);
    return doSend(kind === 'heat' ? `seat_heat_${seat}` : `seat_vent_${seat}`, { level });
  }
}

/* ================= state ================= */
function screenState() {
  if (!S.car) return noConnectionScreen('Состояние');
  const st = S.carState || {};
  const w = st.windows || {};
  const s = statusInfo();
  const hu = huBrokerInfo();
  const e2e = e2eInfo();
  const cmdPath = commandPathInfo();
  const lockKnown = st.doors_locked != null;
  const lockText = lockKnown ? (st.doors_locked ? 'Закрыт' : 'Открыт') : '—';
  const lockCls = lockKnown ? (st.doors_locked ? 'ok' : 'warn') : '';
  const physical = isDemoMode() ? st.physical_doors_locked : null;
  const doorLocked = physical != null ? !!physical : (lockKnown ? !!st.doors_locked : null);
  const trunkState = trunkIsOpen(st);
  const rpm = Number(st.engine?.rpm);
  const rpmKnown = Number.isFinite(rpm) && rpm >= 0;
  // Last-known state is always displayed (door-button pattern); 20 s signal
  // inertia keeps the connection/indicators smooth, then the link shows offline.
  const signalHeld = typeof signalStateInertiaHeld === 'function' && signalStateInertiaHeld() && Object.keys(st).length > 1;
  const engineFresh = engineStateFresh(st) || signalHeld;
  const enginePending = engineStartPending(st);
  const engineRunning = engineRunningIndication(st);
  const lastKnownRunning = typeof engineLastKnownRunning === 'function'
    ? engineLastKnownRunning(st)
    : engineRunning;
  const ignActiveNow = ignitionActiveFlag(st);
  const engineExplicitOffUi = engineFresh && typeof engineHardStopped === 'function' && engineHardStopped(st);
  const engineStopping = !ignActiveNow && (!engineExplicitOffUi && (!!(S.engineRun && S.engineRun.stopping) || st.engine_stopping === true || st.engine_state === 'stopping'));
  const engineStopFailed = !ignActiveNow && (!engineExplicitOffUi && (st.engine_stop_failed === true || st.engine_state === 'stop_failed'));
  const engineUnconfirmed = engineFresh && !engineRunning && !enginePending && !engineStopping && !engineStopFailed
    && typeof engineRawRunEvidence === 'function' && engineRawRunEvidence(st);
  const engineKnown = rpmKnown || st.engine_on != null || st.engine?.ignition != null || st.engine_state != null;
  const engineText = engineStopping ? 'Остановка…'
    : engineStopFailed ? 'Остановка не подтверждена'
      : enginePending ? 'Ожидание подтверждения'
        : lastKnownRunning ? 'Работает'
          : engineUnconfirmed ? 'Ожидание подтверждения'
            : engineKnown ? 'Выключен' : 'Неизвестно';
  const engineCls = enginePending || lastKnownRunning || engineStopping || engineStopFailed || engineUnconfirmed ? 'warn' : engineText === 'Выключен' ? 'ok' : '';
  const rpmFreshShown = engineFresh && engineRunning && typeof engineFreshRpmFrame === 'function' && engineFreshRpmFrame(st) && rpmKnown && rpm > 550;
  const rpmShown = rpmFreshShown || (rpmKnown && rpm > 550 && !engineStateFresh(st) && lastKnownRunning);
  const rpmText = rpmShown ? Math.round(rpm) + ' об/мин' : '—';
  const ignitionText = (st.engine || st.ignition_on != null || st.engine_state != null) ? ignitionLabel(st) : '—';
  const ignitionCls = ignitionActiveFlag(st) ? 'warn' : '';
  const battState = batteryStatus(st);
  const battAge = typeof batteryAgeText === 'function' ? batteryAgeText(st) : '';
  const items = [
    ['signal', 'SIM T-Box', simNumberValue() || '—', ''],
    ['wifi', 'MQTT-брокер', hu ? huBrokerText(hu) : brokerShortText(), hu ? 'ok' : ''],
    ['shield', 'Шифрование', e2e.short, e2e.chip === 'ok' ? 'ok' : e2e.chip === 'bad' || e2e.chip === 'warn' ? 'warn' : ''],
    ['bluetooth', 'Канал команд', cmdPath.short, cmdPath.cls === 'ok' ? 'ok' : ''],
    ['lock', 'Центральный замок', lockText, lockCls],
    ['door', 'Двери', doorLocked == null ? '—' : doorLocked ? 'Закрыты' : 'Открыты', doorLocked == null ? '' : doorLocked ? 'ok' : 'warn'],
    ['window', 'Окна', [w.fl, w.fr, w.rl, w.rr].map(v => v == null || Number(v) < 0 ? '—' : Number(v) + '%').join(' / '), Object.values(w).some(v => Number(v) > 0) ? 'warn' : Object.values(w).some(v => Number(v) < 0) ? '' : 'ok'],
    ['sunroof', 'Люк', Math.max(0, Math.min(100, Number(st.sunroof) || 0)) + '%', Number(st.sunroof) ? 'warn' : 'ok'],
    ['trunk', 'Багажник', trunkState === true ? 'Открыт' : trunkState === false ? 'Закрыт' : '—', trunkState === true ? 'warn' : trunkState === false ? 'ok' : ''],
    ['engine', 'Двигатель', engineText, engineCls],
    ['rpm', 'Обороты', rpmText, rpmShown ? 'warn' : ''],
    ['ignition', 'Зажигание', ignitionText, ignitionCls],
    ['light', 'Освещение', lightsStatusText(st), lightsStatusClass(st)],
    ['climate', 'Климат', st.hvac_on == null ? '—' : st.hvac_on ? (saneHvacTemp(st.hvac_temp) != null ? saneHvacTemp(st.hvac_temp).toFixed(1) + '°C' : 'Включён') : 'Выключен', st.hvac_on ? 'ok' : ''],
    ['steering', 'Обогрев руля', st.steering_heat_on == null ? '—' : (st.steering_heat_on ? 'Включён' : 'Выключен'), st.steering_heat_on ? 'warn' : ''],
    ['battery', 'АКБ 12 В', batteryText(st) + (battAge ? ' · ' + battAge : '') + (battState.hint ? ' · ' + battState.hint : ''), battState.cls],
  ];
  const tp = st.tpms || {};
  return `
    <div class="section-head"><h2>Состояние</h2><button class="btn sm soft" data-action="refresh">${icon('refresh')} Обновить</button></div>
    <div class="card" style="margin-bottom:12px">
      <div class="row"><div class="dot ${s.cls}"></div><div><div class="bold">${esc(s.label)}</div><div class="small muted">${esc(S.transportDetail || (S.car?.host ? S.car.host : 'канал не настроен'))} · ${esc(snapshotLabel())}</div></div><div class="spacer"></div><span class="chip ${(typeof uiLinkLive === 'function' ? uiLinkLive(st) : S.connected) ? 'ok' : 'bad'}">${(typeof uiLinkLive === 'function' ? uiLinkLive(st) : S.connected) ? 'Онлайн' : 'Офлайн'}</span></div>
      <div class="small muted" style="margin-top:6px">Брокер: <b>${esc(brokerShortText())}</b> · E2E: ${esc(e2e.short)}${hu ? ' · ГУ: ' + esc(huBrokerText(hu)) : ''}</div>
      <div class="small muted" style="margin-top:2px">${esc(protectionModeText())}</div>
      <div class="small muted" style="margin-top:2px">${esc(cmdPath.label)}</div>
    </div>
    <div class="state-grid">
      ${items.map(([ic, k, v, cls]) => `<div class="state-item"><span class="ico">${icon(ic)}</span><div><div class="k">${esc(k)}</div><div class="v ${cls}">${esc(v)}</div></div></div>`).join('')}
    </div>

    <div class="section-head"><h2>Давление в шинах</h2><span class="small muted">бар / °C</span></div>
    <div class="tpms">
      ${[['fl', 'Переднее левое'], ['fr', 'Переднее правое'], ['rl', 'Заднее левое'], ['rr', 'Заднее правое']].map(([k, name]) => `<div class="wheel"><div class="pos">${name}</div><div class="bar">${tp[k + '_bar'] != null && Number.isFinite(Number(tp[k + '_bar'])) ? Number(tp[k + '_bar']).toFixed(1) : '—'}</div><div class="small muted">${tp[k + '_temp'] != null ? esc(String(Number(tp[k + '_temp']) || 0)) + ' °C' : '—'}</div></div>`).join('')}
    </div>

    <div class="section-head"><h2>Пробег и топливо</h2></div>
    <div class="grid grid-3">
      <div class="card flat"><div class="small muted">Общий пробег</div><div class="bold" style="font-size:24px">${esc(st.odometer_km ?? '—')} <span class="small muted">км</span></div></div>
      <div class="card flat"><div class="small muted">Топливо${fuelDisplayInfo(st) ? ' · ' + esc(fuelAgeText(st)) : ''}</div><div class="bold" style="font-size:24px">${fuelPctText(st)} <span class="small muted">%</span></div></div>
      <div class="card flat"><div class="small muted">Запас хода</div><div class="bold" style="font-size:24px">${rangeValue(st) ?? '—'} <span class="small muted">км</span></div></div>
    </div>`;
}

/* ================= режим удержания ГУ (5.00) ================= */
const HOLD_MODE_OPTIONS = [
  ['auto', 'Авто'],
  ['always', 'Всегда на связи'],
  ['eco', 'Энергосбережение'],
];
const HOLD_MODE_LABELS = Object.freeze(Object.fromEntries(HOLD_MODE_OPTIONS));

function holdModeNorm(v) {
  if (v == null) return '';
  const s = String(v).trim().toLowerCase();
  return HOLD_MODE_LABELS[s] ? s : '';
}

/** Читает только реальные поля state ГУ 1.67.17; при их отсутствии ничего не додумывает. */
function holdModeStateInfo(st) {
  const x = st && typeof st === 'object' ? st : {};
  const selected = holdModeNorm(x.hold_mode);
  const effRaw = x.hold_mode_effective != null && String(x.hold_mode_effective).trim() !== ''
    ? String(x.hold_mode_effective).trim() : '';
  const effNorm = effRaw.toLowerCase();
  // ГУ 1.67.17: hold_mode_effective = awake|sleeping (не auto|always|eco).
  const effState = effNorm === 'awake' || effNorm === 'sleeping' ? effNorm : '';
  let remainingS = null;
  if (x.hold_remaining_s != null && x.hold_remaining_s !== '') {
    const r = Number(x.hold_remaining_s);
    if (Number.isFinite(r) && r >= 0) remainingS = Math.floor(r);
  }
  if (remainingS == null && x.hold_until_ms != null && x.hold_until_ms !== '') {
    const u = Number(x.hold_until_ms);
    if (Number.isFinite(u) && u > 0) remainingS = Math.max(0, Math.floor((u - Date.now()) / 1000));
  }
  const hasField = !!(selected || effRaw || remainingS != null
    || x.hold_remaining_s != null || x.hold_until_ms != null);
  const hasData = Object.keys(x).length > 0;
  // 5.01 audit: any stale/offline/non-fresh state is not a mode reading.
  const tsRaw = Number(x.ts ?? x.state_ts ?? x.updated_at ?? 0);
  const tsMs = tsRaw > 0 ? (tsRaw < 1e12 ? tsRaw * 1000 : tsRaw) : 0;
  const staleTs = !(tsMs > 0) || Date.now() - tsMs > 20 * 1000;
  const stale = S.vehicleStale === true || S.connected === false || x.online === false || staleTs;
  return { selected, effRaw, effState, remainingS, hasField, hasData, stale, supported: hasField };
}

/** 5.00: свежий state ГУ с полями режима снимает устаревшую ошибку команды. */
function noteHoldModeStateUpdate(st) {
  if (typeof holdModePending !== 'undefined' && holdModePending) return null;
  const info = holdModeStateInfo(st);
  if (!info.supported || info.stale) return null;
  if (typeof holdModeError !== 'undefined' && holdModeError) holdModeError = '';
  if (typeof holdModeNotice !== 'undefined' && holdModeNotice
      && holdModeNorm(holdModeNotice.mode) && holdModeNorm(holdModeNotice.mode) === info.selected) {
    holdModeNotice = null;
  }
  return info;
}

function holdModeRemainingText(sec) {
  if (sec == null || !Number.isFinite(Number(sec))) return '';
  const s = Math.max(0, Math.floor(Number(sec)));
  if (s < 60) return 'меньше минуты';
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h <= 0) return m + ' мин';
  return h + ' ч' + (m ? ' ' + m + ' мин' : '');
}

function holdModeUntilText(info) {
  const raw = Number(S.carState?.hold_until_ms);
  let until = Number.isFinite(raw) && raw > 0 ? raw : 0;
  if (!until && info && info.remainingS != null && info.remainingS > 0) until = Date.now() + info.remainingS * 1000;
  if (!(until > Date.now())) return '';
  const d = new Date(until);
  const p = n => String(n).padStart(2, '0');
  return p(d.getHours()) + ':' + p(d.getMinutes());
}

/** Короткий статус режима для карточки «Ещё»: title + 1 строка. Детали — в Руководстве. */
function holdModeCardStatus(info, demoOn, pendingMode, pendingLabel, err, notice) {
  if (demoOn) return { text: 'Демо-режим', cls: 'warn' };
  if (pendingMode) return { text: `Отправка «${pendingLabel}»…`, cls: 'warn' };
  if (err) return { text: err, cls: 'bad' };
  // Stale/offline/non-fresh state: neutral short «Нет данных ГУ», never a
  // yellow old mode reading (even when old hold fields are still in state).
  if (info.stale) return { text: 'Нет данных ГУ', cls: '' };
  if (!info.supported) {
    if (!info.hasData) return { text: 'Нет данных ГУ', cls: '' };
    return { text: 'ГУ не поддерживает режим', cls: 'warn' };
  }
  const parts = [];
  let cls = info.selected ? 'ok' : '';
  if (!info.selected) parts.push('Нет данных ГУ');
  else if (info.selected === 'always') {
    parts.push('Всегда на связи');
    if (info.effState === 'sleeping') { parts.push('ГУ спит'); cls = 'warn'; }
    else if (info.effRaw && info.effState !== 'awake') { parts.push(`ГУ: ${info.effRaw}`); cls = 'warn'; }
  } else if (info.selected === 'eco') {
    parts.push('Энергосбережение');
    if (info.effState === 'awake') { parts.push('ГУ бодра'); cls = 'warn'; }
    else if (info.effRaw && info.effState !== 'sleeping') { parts.push(`ГУ: ${info.effRaw}`); cls = 'warn'; }
  } else {
    parts.push('Авто');
    const sleeping = info.effState === 'sleeping' || (info.effState !== 'awake' && info.remainingS === 0);
    if (sleeping) {
      parts.push('энергосбережение'); cls = '';
    } else if (info.effState === 'awake') {
      const until = holdModeUntilText(info);
      if (until) parts.push(`до ${until}`);
      else if (info.remainingS === 0) parts.push('ГУ бодра');
    } else if (info.effRaw) { parts.push(`ГУ: ${info.effRaw}`); cls = 'warn'; }
    else if (info.remainingS != null && info.remainingS > 0) parts.push(`до ${holdModeRemainingText(info.remainingS)}`);
  }
  const noticeMode = notice ? holdModeNorm(notice.mode) : '';
  const noticePending = !!(noticeMode && noticeMode !== info.selected);
  if (noticePending) { parts.push(`подтверждено «${HOLD_MODE_LABELS[noticeMode]}»`); cls = 'warn'; }
  return { text: parts.join(' · '), cls };
}

/** Карточка выбора режима в самом верху вкладки «Ещё» (не в настройках). */
function holdModeCardHtml() {
  const pending = (typeof holdModePending !== 'undefined' && holdModePending && typeof holdModePending === 'object') ? holdModePending : null;
  const err = typeof holdModeError === 'string' ? holdModeError : '';
  const notice = (typeof holdModeNotice !== 'undefined' && holdModeNotice && typeof holdModeNotice === 'object') ? holdModeNotice : null;
  const demoOn = typeof isDemoMode === 'function' ? isDemoMode() : !!(S.car?.demo || S.demo);
  const info = holdModeStateInfo(S.carState || {});
  const pendingMode = pending ? holdModeNorm(pending.mode) : '';
  const pendingLabel = pendingMode ? HOLD_MODE_LABELS[pendingMode] : '';
  const locked = demoOn || !info.supported || !!pending;
  const status = holdModeCardStatus(info, demoOn, pendingMode, pendingLabel, err, notice);
  return `<div class="card hold-card" id="hold-mode-card" data-support="${info.supported ? '1' : '0'}">
    <div class="card-title">Режим связи с ГУ</div>
    <div class="hold-modes" role="radiogroup" aria-label="Режим связи с ГУ">
      ${HOLD_MODE_OPTIONS.map(([id, label]) => {
        const on = info.selected === id;
        const busy = pendingMode === id;
        return `<button type="button" class="hold-mode${on ? ' active' : ''}${busy ? ' pending' : ''}" data-action="holdmode:set" data-mode="${id}" role="radio" aria-checked="${on ? 'true' : 'false'}" aria-busy="${busy ? 'true' : 'false'}"${locked ? ' disabled aria-disabled="true"' : ''}>${busy ? '<span class="hold-spin" aria-hidden="true"></span>' : ''}<span>${esc(label)}</span></button>`;
      }).join('')}
    </div>
    <div class="hold-status ${status.cls}" id="hold-mode-status" role="status" aria-live="polite">${esc(status.text)}</div>
  </div>`;
}

async function applyHoldMode(mode) {
  const m = holdModeNorm(mode);
  if (!m) { toast('Неизвестный режим удержания', 'warn'); return { ok: false }; }
  if (typeof holdModePending !== 'undefined' && holdModePending) {
    toast('Команда уже выполняется — дождитесь ответа ГУ', 'warn');
    return { ok: false, pending: true };
  }
  const demoOn = typeof isDemoMode === 'function' ? isDemoMode() : !!(S.car?.demo || S.demo);
  if (demoOn) { toast('В ДЕМО-режиме режим ГУ недоступен', 'warn'); return { ok: false }; }
  const info = holdModeStateInfo(S.carState || {});
  if (!info.supported) {
    holdModeError = info.stale || !info.hasData ? 'Нет данных ГУ' : 'ГУ не поддерживает режим удержания';
    try { render(); } catch { /* ignore */ }
    toast(holdModeError, 'warn');
    return { ok: false, code: 'hold_mode_unsupported' };
  }
  if (info.selected === m && !info.stale) {
    toast(`Режим уже «${HOLD_MODE_LABELS[m]}»`, 'ok');
    return { ok: true, already: true };
  }
  holdModePending = { mode: m, at: Date.now() };
  holdModeError = '';
  holdModeNotice = null;
  try { render(); } catch { /* ignore */ }
  let res;
  try { res = await doSend('hold_mode_set', { mode: m }); }
  catch (e) { res = { ok: false, confirmed: false, pending: false, code: 'send_error', message: e?.message || 'Ошибка отправки' }; }
  if (typeof holdModePending !== 'undefined') holdModePending = null;
  const ok = !!(res && res.ok === true && res.pending !== true
    && (res.confirmed === true || res.delivered === true));
  if (!ok) {
    const raw = String(res?.message || res?.error || res?.code || res?.raw?.error || '');
    const code = String(res?.code || res?.error || res?.raw?.error || '');
    if (/unknown[_ ]?cmd|unsupported|not[_ ]?supported|не поддерживается/i.test(raw + ' ' + code)) {
      holdModeError = 'ГУ не поддерживает режим удержания';
    } else if (code === 'send_error') {
      holdModeError = 'ГУ не подтвердил режим: ' + (raw || 'ошибка отправки') + '.';
    } else if (res && res.ok === false) {
      holdModeError = 'ГУ отклонил режим: ' + (raw || 'без пояснения') + '.';
    } else if (res && res.pending === true && res.confirmed !== true) {
      holdModeError = 'ГУ не подтвердил режим: ответ не получен.';
    } else {
      holdModeError = 'ГУ не подтвердил режим' + (raw ? ': ' + raw : '') + '.';
    }
  } else {
    const cur = holdModeStateInfo(S.carState || {});
    if (cur.selected !== m) {
      holdModeNotice = { mode: m, text: `Подтверждено «${HOLD_MODE_LABELS[m]}»` };
    }
  }
  try { render(); } catch { /* ignore */ }
  return res;
}

/* ================= license (5.72 v4: no legacy phone license code) =================
 * The phone stores/verifies no legacy license codes anymore: only the v4
 * channel pairing (QR/CH4 code + SAS confirm on HU) remains. The HU checks its
 * own license and replies license_required/invalid when inactive. */
function licenseNativeHost() {
  try {
    return typeof window !== 'undefined' && !!(window.AndroidHttp || window.ChangBLE || window.AndroidNotify || window.ChanVault);
  } catch { return false; }
}
/* 5.72: browser/PWA mode (no native bridges); legacy ChanLicense removed. */
function licenseWebMode() {
  try { return !licenseNativeHost(); } catch { return false; }
}
function licenseCanRun(action) { return true; }
function licenseCanRunUiAction(action) { return true; }

/* Hook for the future "activate HU from phone" scenario (v4 pairing confirm /
 * HU license activation). The screen shows the button; the hook is optional. */
async function runHuActivationViaPhone() {
  try {
    const hook = (typeof window !== 'undefined' && window.HuActivationHook) || null;
    if (hook && typeof hook.start === 'function') {
      const r = await hook.start({ car: S.car || null });
      toast(r?.message || (r?.ok === false ? 'Активация ГУ не завершена' : 'Активация ГУ выполнена'), r?.ok === false ? 'bad' : 'ok');
      return r;
    }
  } catch (e) {
    toast('Активация ГУ: ' + (e?.message || e), 'bad');
    return { ok: false, error: String(e?.message || e) };
  }
  toast('Активация ГУ через телефон: сценарий зарезервирован (хук HuActivationHook). Привязка канала v4 уже выполнена.', 'info');
  return { ok: false, pending: true, message: 'hook_not_configured' };
}

/* ================= more ================= */
function screenMore() {
  const acc = S.account || {};
  const car = S.car || {};
  const initial = (acc.name || 'В').trim().charAt(0).toUpperCase();
  const s = statusInfo();
  const demoOn = !!(car.demo || S.demo);
  return `
    <div class="section-head"><h2>Ещё</h2></div>
    ${typeof holdModeCardHtml === 'function' ? holdModeCardHtml() : ''}
    <div class="card" style="margin-bottom:12px">
      <div class="row">
        <div style="width:54px;height:54px;border-radius:18px;background:linear-gradient(135deg,var(--accent),var(--accent-2));color:#fff;display:grid;place-items:center;font-weight:850;font-size:22px">${esc(initial)}</div>
        <div class="spacer"><div class="bold">${esc(acc.name || 'Владелец')}</div><div class="small muted">${car.vin ? 'VIN ' + esc(car.vin) : 'Подключение не создано'}</div></div>
        <button class="btn sm soft" data-action="nav:appsettings">Настройки</button>
      </div>
      <div class="hr"></div>
      <div class="row"><span class="dot ${s.cls}"></span><div class="small bold">${esc(s.label)}</div><div class="spacer"></div><span class="small muted">${car.channelId ? 'канал ' + esc(car.channelId.slice(0, 8)) + '…' : 'канал не задан'}</span></div>
    </div>

    <div class="list">
      ${moreItem('wifi', 'Подключение', car.host ? `${car.host} · ${car.transport || 'auto'}` : 'Создать подключение', 'nav:settings')}
      ${moreItem('user', 'Профиль и PIN', 'Аккаунт и PIN', 'nav:profile')}
      ${moreItem('diagnostics', 'Функции по TBOX', 'Статус функций', 'nav:features')}
      ${moreItem('car', '3D-авто', 'Модель автомобиля', 'car3d:open')}
      ${moreItem('book', 'Руководство', 'Инструкция', 'nav:manual')}
      ${moreItem('bell', 'Сообщения', `${S.messages.length} записей`, 'nav:messages')}
    </div>
    <div class="card" style="margin-top:12px">
      <div class="row">
        <div class="spacer"><div class="bold">Демо-режим</div><div class="small muted">${demoOn ? 'включён' : 'выключен'}</div></div>
        <button class="btn ${demoOn ? 'danger' : 'soft'}" data-action="demo:toggle">${demoOn ? 'Выйти из ДЕМО' : 'ДЕМО'}</button>
      </div>
    </div>
    <div class="card flat" style="margin-top:14px;text-align:center"><div class="small muted">ChanONE · Changan CS75 Plus 4gen</div></div>`;
}

/* 5.54: 3D-модель CS75 Plus в hero на Главной. Модуль car3d.js грузится лениво
 * (dynamic import) при первом показе Главной; сцена создаётся один раз, после
 * каждого render() canvas переподключается в новый контейнер #hero-3d и не
 * пересоздаётся. Старой картинки авто нет: при загрузке — нейтральный
 * placeholder, при ошибке — текст-заглушка. */
let car3dModule = null;
let car3dHeroLoading = null;
let car3dHeroFailed = false;
/* 5.55: реальное состояние машины → анимации hero-модели (без кнопок).
 * Двери — индивидуально (open_doors/doors: fl/fr/rl/rr, при только общем
 * признаке все четыре), багажник — trunkIsOpen/trunk_open/open_doors.trunk,
 * капот — open_doors.hood, свет — lightsInfo (ближний/дальний → фары,
 * ближний/дальний/габариты/ДХО → габариты+логотип, ПТФ → fog). Стопы и
 * поворотники в state ГУ сейчас не приходят — в покое (off). Нет данных →
 * всё закрыто/выключено. */
function hero3dStateInfo(st = S.carState) {
  const s = st && typeof st === 'object' ? st : {};
  const od = typeof deriveOpenDoors === 'function' ? (deriveOpenDoors(s) || {}) : (s.open_doors && typeof s.open_doors === 'object' ? s.open_doors : {});
  const d = s.doors && typeof s.doors === 'object' ? s.doors : {};
  const pickBool = (...vals) => {
    for (const v of vals) {
      if (typeof v === 'boolean') return v;
      if (v === 1 || v === 0) return v === 1;
    }
    return undefined;
  };
  // Если в state нет отдельных дверей, но есть только общий признак «двери
  // открыты» — открываем/закрываем все четыре.
  const doorsKnown = od.fl !== undefined || od.fr !== undefined || od.rl !== undefined || od.rr !== undefined;
  const commonDoors = pickBool(s.doors_open, s.door_open, s.any_door_open, typeof s.doors === 'boolean' ? s.doors : undefined) === true;
  const anyDoor = od.fl === true || od.fr === true || od.rl === true || od.rr === true || (!doorsKnown && commonDoors);
  const doorFL = od.fl === true || (!doorsKnown && commonDoors);
  const doorFR = od.fr === true || (!doorsKnown && commonDoors);
  const doorRL = od.rl === true || (!doorsKnown && commonDoors);
  const doorRR = od.rr === true || (!doorsKnown && commonDoors);
  let trunk;
  try { trunk = typeof trunkIsOpen === 'function' ? trunkIsOpen(s) : undefined; } catch { trunk = undefined; }
  if (typeof trunk !== 'boolean') trunk = typeof od.trunk === 'boolean' ? od.trunk : pickBool(s.trunk_open);
  const li = typeof lightsInfo === 'function' ? lightsInfo(s) : null;
  const hoodRaw = od.hood !== undefined ? od.hood : pickBool(s.hood_open, s.hood, d.hood);
  // 5.59: окна (0..100%, -1/нет данных = закрыто), люк (0..100%), зеркала
  // (сложены при закрытых замках: physical_doors_locked приоритетнее
  // doors_locked; нет данных = раскрыты).
  const wRaw = s.windows && typeof s.windows === 'object' ? s.windows : {};
  const winPct = k => {
    const n = Number(wRaw[k]);
    return Number.isFinite(n) && n > 0 ? Math.min(100, n) : 0;
  };
  const sunRaw = Number(s.sunroof);
  const sunroofPct = Number.isFinite(sunRaw) && sunRaw > 0 ? Math.min(100, sunRaw) : 0;
  const physLock = pickBool(s.physical_doors_locked);
  const lockedRaw = physLock !== undefined ? physLock : pickBool(s.doors_locked, d.locked);
  // 5.65: двигатель запущен — тот же признак, что у UI (engineRunningIndication:
  // engine_on/RPM/заряд/сессия); без функции (автотесты) — engine_on или RPM > 550.
  let engineRunning = false;
  try {
    engineRunning = typeof engineRunningIndication === 'function'
      ? !!engineRunningIndication(s)
      : (s.engine_on === true || (s.engine_on !== false && Number(s.engine && s.engine.rpm) > 550));
  } catch { engineRunning = false; }
  return {
    doors: { fl: doorFL, fr: doorFR, rl: doorRL, rr: doorRR },
    anyDoor,
    hood: hoodRaw === true,
    trunk: trunk === true,
    lights: {
      lowBeam: !!(li && li.lowBeam),
      highBeam: !!(li && li.highBeam),
      position: !!(li && li.position),
      drl: !!(li && li.drl),
      fog: !!(li && li.fog),
    },
    brake: pickBool(s.brake, s.brake_on, s.brake_lights) === true,
    turnLeft: pickBool(s.turn_left, s.turnLeft, s.left_turn, s.turn_left_on) === true,
    turnRight: pickBool(s.turn_right, s.turnRight, s.right_turn, s.turn_right_on) === true,
    windows: { fl: winPct('fl'), fr: winPct('fr'), rl: winPct('rl'), rr: winPct('rr') },
    sunroof: sunroofPct,
    mirrorsFolded: lockedRaw === true,
    engineRunning,
  };
}
function hero3dMount() {
  if (S.screen !== 'home') return;
  const host = document.getElementById('hero-3d');
  if (!host) return;
  const applyState = mod => {
    try {
      if (mod && typeof mod.syncCar3DHero === 'function') mod.syncCar3DHero(hero3dStateInfo(S.carState || {}));
    } catch { /* ignore */ }
  };
  if (car3dHeroFailed) { host.classList.add('is-error'); return; }
  if (car3dModule && typeof car3dModule.mountCar3DHero === 'function') {
    try { car3dModule.mountCar3DHero(host); applyState(car3dModule); } catch { /* ignore */ }
    return;
  }
  if (car3dHeroLoading) {
    car3dHeroLoading.then(mod => {
      if (!mod || S.screen !== 'home') return;
      const h = document.getElementById('hero-3d');
      if (h) { try { mod.mountCar3DHero(h); applyState(mod); } catch { /* ignore */ } }
    });
    return;
  }
  host.classList.add('is-loading');
  car3dHeroLoading = import('./car3d.js').then(mod => {
    car3dModule = mod;
    if (S.screen === 'home') {
      const h = document.getElementById('hero-3d');
      if (h && mod && typeof mod.mountCar3DHero === 'function') { mod.mountCar3DHero(h); applyState(mod); }
    }
    return mod;
  }).catch(e => {
    car3dHeroLoading = null;
    car3dHeroFailed = true;
    const h = document.getElementById('hero-3d');
    if (h) h.classList.add('is-error');
    try { __ccLogApp('ui', 'car3d_hero_import_failed', { error: String(e && e.message || e) }); } catch { /* logging only */ }
    return null;
  });
}

/* 5.53: «3D-авто» — three.js + GLTFLoader + GLB грузятся лениво, только при
 * открытии оверлея (dynamic import), старт приложения не утяжеляется. */
async function openCar3DViewer() {
  try {
    if (!car3dModule) car3dModule = await import('./car3d.js');
    await car3dModule.openCar3D();
    // 5.59: окна/люк/зеркала/свет во вкладке «3D-авто» — по реальному state.
    if (typeof car3dModule.syncCar3D === 'function') car3dModule.syncCar3D(hero3dStateInfo(S.carState || {}));
  } catch (e) {
    try { __ccLogApp('ui', 'car3d_open_failed', { error: String(e && e.message || e) }); } catch { /* logging only */ }
    toast('Не удалось открыть 3D-авто', 'warn');
  }
}

function moreItem(ic, title, sub, action, danger = false) {
  return `<button class="list-item ${danger ? 'danger' : ''}" data-action="${action}" style="text-align:left;width:100%"><span class="ico">${icon(ic)}</span><span class="txt"><span class="t">${esc(title)}</span><span class="s">${esc(sub)}</span></span><span class="chev">›</span></button>`;
}

/* ================= diagnostics ================= */
function diagnosticsHtml() {
  const diag = S.diagResults;
  const st = S.carState || {};
  const bs = batteryStatus(st);
  const battAge = typeof batteryAgeText === 'function' ? batteryAgeText(st) : '';
  let __logStatus = null;
  try { if (typeof CCLog !== 'undefined' && CCLog && typeof CCLog.status === 'function') __logStatus = CCLog.status(); } catch { __logStatus = null; }
  const __logPath = __logStatus?.log_dir || 'Android/data/com.changan.connect.webclient/files/logs';
  return `
    <div class="section-head"><h2>Диагностика</h2><button class="btn sm soft" data-action="diagnostics:run">${icon('refresh')} Проверить</button></div>
    <div class="card">
      <div class="row"><div class="ico" style="width:44px;height:44px;border-radius:14px;background:var(--accent-soft);color:var(--accent-text);display:grid;place-items:center">${icon('diagnostics')}</div><div class="card-title">Самодиагностика панели</div></div>
      <div class="hr"></div>
      ${diag ? `<div class="list">${diag.map(d => `<div class="row" style="justify-content:space-between;padding:7px 0"><span class="small">${esc(d.name)}</span><span class="chip ${d.ok ? 'ok' : 'warn'}">${esc(d.detail || (d.ok ? 'OK' : 'Нет'))}</span></div>`).join('')}</div>` : `<div class="small muted">Нажмите «Проверить»</div>`}
      ${S.diagMessage ? `<div class="auth-note" style="margin-top:12px">${esc(S.diagMessage)}</div>` : ''}
    </div>

    <div class="section-head"><h2>Автомобиль</h2><span class="small muted">${esc(S.car?.vin || st.vin || 'VIN не указан')}</span></div>
    <div class="grid grid-2">
      <div class="card flat"><div class="small muted">Пробег</div><div class="bold" style="font-size:22px">${esc(st.odometer_km ?? '—')} км</div></div>
      <div class="card flat"><div class="small muted">Топливо</div><div class="bold" style="font-size:22px">${fuelPctText(st)}%</div>${fuelAgeHtml(st)}</div>
      <div class="card flat"><div class="small muted">АКБ 12 В</div><div class="bold" style="font-size:22px"><span class="chip ${bs.cls}">${batteryText(st)}</span></div>${battAge ? `<div class="tiny muted">${esc(battAge)}</div>` : ''}${bs.hint ? `<div class="tiny muted">${esc(bs.hint)}</div>` : ''}</div>
      <div class="card flat"><div class="small muted">Связь</div><div class="bold" style="font-size:22px">${S.connected ? 'Онлайн' : 'Офлайн'}</div></div>
      <div class="card flat"><div class="small muted">SIM T-Box</div><div class="bold" style="font-size:18px">${esc(simNumberValue() || '—')}</div></div>
    </div>

    <div class="card" style="margin-top:12px">
      <div class="row"><div class="card-title">Сырые данные</div><div class="spacer"></div><button class="btn sm ghost" data-action="diagnostics:copy">${icon('copy')} Копировать</button></div>
      <pre style="white-space:pre-wrap;word-break:break-word;font-size:11px;color:var(--muted);max-height:260px;overflow:auto;margin-top:10px">${esc(JSON.stringify(st, null, 2))}</pre>
    </div>

    <div class="card" style="margin-top:12px">
      <div class="row"><div class="card-title">Логи (24 ч)</div><div class="spacer"></div><button class="btn sm soft" data-action="logs:export">Экспорт</button><button class="btn sm primary" data-action="logs:upload" title="Загрузить лог в интернет и получить ссылку">В интернет</button></div>
      <div class="card-sub">Логи за 24 ч · секреты скрыты · «В интернет» — ссылка для чата</div>
      ${S.logUploadUrl ? `<div class="card flat" style="margin-top:8px;word-break:break-all"><div class="small muted">Последняя ссылка на лог</div><div style="font-size:12px;user-select:text;-webkit-user-select:text;margin-top:4px">${esc(S.logUploadUrl)}</div><button class="btn sm soft" data-action="logup:copy" style="margin-top:8px">${icon('copy')} Копировать ссылку</button></div>` : ''}
      <div class="tiny muted" style="margin-top:8px;word-break:break-all">adb pull /sdcard/${esc(__logPath)}</div>
      ${__logStatus ? `<div class="tiny muted" style="margin-top:6px">${esc('bridge=' + (__logStatus.bridge ? 'native' : 'fallback') + ' · lines=' + (__logStatus.written || 0) + ' · cap=' + Math.round((__logStatus.max_total_bytes || 0) / 1048576) + 'MB/файл ' + Math.round((__logStatus.max_file_bytes || 0) / 1048576) + 'MB' + (__logStatus.total_bytes != null ? ' · disk=' + Math.round((__logStatus.total_bytes || 0) / 1024) + 'KB' : '') + ' · gzip=' + (__logStatus.gzip_sealed ? 'on' : 'off') + ' · dropped=' + (__logStatus.dropped || 0) + (__logStatus.pruned_files != null ? ' · pruned=' + __logStatus.pruned_files : '') + (__logStatus.last_error ? ' · err=' + __logStatus.last_error : ''))}</div>` : ''}
    </div>`;
}

async function runDiagnostics() {
  const checks = [];
  checks.push({ name: 'WebCrypto', ok: !!globalThis.crypto?.subtle, detail: globalThis.crypto?.subtle ? 'OK' : 'Нет' });
  checks.push({ name: 'BLE', ok: bleUiAvailable(), detail: bleUiDetail() });
  checks.push({ name: 'Web Bluetooth', ok: !!(navigator.bluetooth && navigator.bluetooth.requestDevice), detail: navigator.bluetooth ? 'OK' : 'Chrome/HTTPS' });
  const qrOk = ('BarcodeDetector' in window) || !!window.jsQR;
  checks.push({ name: 'QR-декодер', ok: qrOk, detail: qrOk ? ('BarcodeDetector' in window ? 'OK' : 'jsQR') : 'Ручной ввод' });
  let ls = false;
  try { localStorage.setItem('__cc_test', '1'); localStorage.removeItem('__cc_test'); ls = true; } catch {}
  checks.push({ name: 'Локальное хранилище', ok: ls, detail: ls ? 'OK' : 'Заблокировано' });
  checks.push({ name: 'Ключ канала VIN+пароль', ok: !!S.car?.channelId, detail: S.car?.channelId ? 'Код создан' : 'Не создан' });
  const mappedFeatures = FEATURE_REGISTRY.filter(f => f.status !== 'todo').length;
  checks.push({ name: 'Функции по TBOX', ok: mappedFeatures === FEATURE_REGISTRY.length, detail: `${mappedFeatures}/${FEATURE_REGISTRY.length} с ID` });
  checks.push({ name: 'Соединение', ok: !!S.connected, detail: statusInfo().label });
  checks.push({ name: 'Защищённый контекст', ok: window.isSecureContext, detail: window.isSecureContext ? 'HTTPS/localhost' : 'HTTP LAN' });
  if (manager) {
    try {
      const p = await manager.ping();
      checks.push({ name: 'Пинг канала', ok: p.ok !== false, detail: p.message || 'OK' });
    } catch (e) {
      checks.push({ name: 'Пинг канала', ok: false, detail: e.message });
    }
  }
  S.diagResults = checks;
  S.diagMessage = checks.every(c => c.ok) ? 'Все проверки пройдены.' : 'Есть предупреждения.';
  render();
  toast('Диагностика завершена', 'ok');
}

/* ================= messages ================= */
function screenMessages() {
  const retry = S.lastCommand && !S.lastCommand.confirmed && Date.now() - (S.lastCommand.at || 0) < COMMAND_RETRY_TTL_MS
    && !(S.lastCommand.action === 'engine.start' && engineRunningIndication(S.carState))
    ? S.lastCommand : null;
  return `
    <div class="section-head"><h2>Сообщения</h2><div class="row"><button class="btn sm ghost" data-action="messages:read">Прочитать</button><button class="btn sm danger" data-action="messages:clear">Очистить</button></div></div>
    ${retry ? `<div class="card" style="margin-bottom:12px"><div class="row"><div class="spacer"><div class="bold small">Последняя команда не подтверждена</div><div class="tiny muted">${esc(actionLabel(retry.action))} · req_id ${esc(String(retry.reqId || '').slice(0, 8))}… · повтор с тем же кодом</div></div><button class="btn sm soft" data-action="cmd:retry">Повторить</button></div></div>` : ''}
    ${S.messages.length ? `<div class="list">${S.messages.map(m => {
      const cls = m.ok === false ? 'bad' : m.pending || m.ok == null ? 'pending' : 'ok';
      return `<div class="log-item ${cls}"><div class="top"><span>${fmtDateTime(m.ts)}</span><span>${m.action === 'broker' ? '⇄ MQTT' : m.action === 'security' ? '⇄ защита' : m.direction === 'out' ? '→ ГУ' : '← ГУ'}</span></div><div class="cmd">${esc(actionLabel(m.action))}</div><div class="msg">${esc(m.message || '')}</div></div>`;
    }).join('')}</div>` : `<div class="card center" style="padding:40px 18px"><div class="muted">Сообщений пока нет</div></div>`}`;
}

function actionLabel(a) {
  return ({
    connect: 'Подключение', broker: 'MQTT-брокер', security: 'Защита команд', lock: 'Закрыть', unlock: 'Открыть', doors_lock: 'Центральный замок', doors_unlock: 'Центральный замок',
    'engine.start': 'Запуск двигателя', 'engine.stop': 'Остановка двигателя', engine_start: 'Запуск двигателя', engine_stop: 'Остановка двигателя',
    trunk_toggle: 'Багажник', trunk_open: 'Багажник', find_car: 'Поиск автомобиля', lights_flash: 'Свет', horn_beep: 'Сигнал',
    windows_open: 'Окна', windows_close: 'Окна', windows_vent: 'Окна', window_set: 'Окна', sunroof_set: 'Люк',
    climate_power: 'Климат', climate_set_temp: 'Температура', climate_fan: 'Вентилятор', climate_ac: 'Кондиционер',
    climate_auto: 'Авторежим', climate_defrost: 'Обдув', climate_recirc: 'Рециркуляция', climate_preset: 'Климат',
    seat_heat_fl: 'Подогрев сиденья', seat_heat_fr: 'Подогрев сиденья', seat_vent_fl: 'Вентиляция сиденья', seat_vent_fr: 'Вентиляция сиденья',
    steering_heat: 'Обогрев руля', mirrors_fold: 'Зеркала', climate_schedule_set: 'Расписание', get_state: 'Обновление', ping: 'Пинг',
    auto_climate: 'Автоклимат по погоде', climate_off_after_engine: 'Климат после остановки', wake_hu: 'Пробуждение ГУ',
    camera_quad: 'Камера', camera_quad_get: 'Камера (догрузка)', camera_snap: 'Камера', ota_update: 'Обновление ГУ', ota_status: 'Лог OTA',
    root_exec: 'Терминал ГУ', sh_exec: 'Терминал ГУ', diag: 'Диагностика ГУ', broker_sync: 'Синхронизация брокеров',
    file_list: 'Файлы ГУ', file_read: 'Файлы ГУ', file_write: 'Файлы ГУ', file_delete: 'Файлы ГУ',
  })[a] || a || 'Команда';
}

/* ================= manual ================= */
const MANUAL = [
  ["Главная", "Главная: плитки, нижние вкладки, Камера — только здесь. Чип: ОЖ <50 син,50–59 гол,60–84 бледн,85–103 зел,104–111 оранж,≥112 кр; ≈ — шкала не подтверждена. «Сервер» — живой сокет канала, «Машина» — свежий state ГУ."],
  ["Окна и двигатель", "Окна: ползунки 0–100% (шаг 5), «Применить» — изменённое, открытие — свайп. Двигатель: 5/10/15 мин (по умолчанию 10), свайп; 5 мин не рекомендуется: зарядка АКБ идёт только через 5 минут — так устроена логика автомобиля. ГУ ограничивает автозапуск 15 минутами."],
  ["Люк", "Люк: плитка открывает ползунок 0–100% (шаг 10) с текущим положением. «Применить» просит свайп: 0% закрывает, больше 0% открывает."],
  ["Багажник, свет, поиск", "Багажник: открытие — свайп, закрытие сразу; неизвестное состояние закрывается для безопасности. Свет — только статус; «Найти»: «Сигнал» (свайп) или координаты авто от ГУ."],
  ["Климат-контроль", "Климат: при работающем двигателе — температура ±0,5 °C (17.5–32.5), вентилятор 1–8, AC/AUTO/обдув/рециркуляция, подогрев сидений 0–3 и руля. При автозапуске смена температуры заблокирована — она задаётся автоматически; ручной климат работает. Авторежим по погоде управляет подогревом, вентиляцией и рулём."],
  ["Состояние", "Состояние: замки, окна, люк, багажник, свет, двигатель, зажигание, климат, шины, пробег, топливо, АКБ. Данные свежи 20 секунд, устаревшие — «Нет данных»; «Обновить» запрашивает свежие."],
  ["Аккумулятор 12 В", "АКБ 12 В: Главная, «Состояние», «Диагностика», 0,1 В. T-Box измеряет на входе (KL30). Калибровка в «Настройках»: «T-Box (сырое)» / «+ Клеммы (реальное)», 6–20 В, шаг 0,1 В, ±3 В, только на телефоне; измерьте клеммы мультиметром, данные ГУ не меняются. При сыром T-Box <11,9 В команды не шлются (кроме стоп и отпирания). Порог пробуждения T-Box по умолчанию 11,9 В: если напряжение на главном экране ниже, запрос к T-Box не отправляется; порог хранится на телефоне и передаётся в ГУ/облако."],
  ["Камера", "Камера: плитка на Главной открывает старый снимок сессии или «Новое» — один снимок 2×2; можно сохранить. Нужен MQTT или Wi-Fi, через BLE камера не работает."],
  ["Ещё", "Ещё: сверху режим ГУ — «Авто» (24 ч от автозапуска или использования приложения, потом энергосбережение), «Всегда на связи» (не спит), «Энергосбережение» (штатный сон); ниже пункты меню и ДЕМО. В демо настройки сети заблокированы."],
  ["Настройки", "Настройки: «Удалённая отладка» (тумблер открывает скрытый терминал ГУ, по умолчанию выключен), калибровка АКБ 12 В, OTA, тема, вибрация, диагностика с логами, сброс с подтверждением. Терминал выполняет shell-команды на реальной системе ГУ."],
  ["Подключение", "Подключение: канал связи (MQTT, Wi-Fi, Bluetooth, Авто), VIN и пароль, SIM, брокеры, защита команд, автопробуждение и автоподключение. Брокеры: авто — на последнем сервере, слушает остальные; ручное — без галочки «Автовыбор». Wi-Fi/HTTP: тот же роутер, IP/порт ГУ и код привязки. BLE: телефон рядом с ГУ, Changan Extra ищется автоматически, BLE-ключ по умолчанию = пароль канала. Авто: BLE → Wi-Fi → 4G/MQTT по приоритету."],
  ["Профиль и PIN", "Профиль и PIN: PIN входа (6 цифр) по умолчанию выключен и закрывает только приложение; после 5 ошибок пауза 30 с. Забытый PIN снимается паролем канала, кроме слабого. Подключение и обновление данных идут в фоне без PIN."],
  ["Функции по TBOX", "Функции по TBOX: список функций и их статус; переключатели скрывают или показывают элементы интерфейса, не меняя автомобиль. «UI есть · ID» — функция в панели, ID известен из дампа; «Нет реализации» — описана, но не исполняется; «Нет в дампе» — не включать без проверки. Команды, которых нет в TBOX, не должны попадать на автомобиль."],
  ["Сообщения", "Сообщения: колокольчик вверху без счётчика непрочитанных; журнал команд и ответов (до 120), «Прочитать», «Очистить», повтор неподтверждённой команды до 30 с."],
  ["Руководство", "Руководство: эта памятка; разделы открываются как аккордеон, можно держать несколько открытыми."],
  ["Демо-режим", "Демо-режим: имитация автомобиля без связи; сетевые настройки, брокеры, защита и сброс подключения заблокированы. Выход — в «Ещё», демо-PIN 123456."],
  ["Расписание", "Расписание климата: пока не исполняется, экран недоступен; значения по умолчанию ни на что не влияют."],
  ["О приложении", "О приложении: ChanONE, версия 5.79; работает с Changan CS75 Plus 4gen через ГУ напрямую. Код передачи управления пока локальный и доступа к авто не даёт."],
  ["Режим связи с ГУ", "Режим связи с ГУ: «Авто» — ГУ бодра 24 ч от последнего подтверждённого автозапуска; если его не было — 24 ч от использования приложения, затем штатный сон. «Всегда на связи» — ГУ не спит. «Энергосбережение» — всегда штатный сон. Источник — только state ГУ; локально режим не сохраняется, команда hold_mode_set уходит на ГУ и ждёт подтверждения. В карточке коротко: «Авто · до 08:30», «Всегда на связи», «Энергосбережение»; «Нет данных ГУ» — нет свежего state или связи (устаревший/офлайн state показывается нейтрально); «ГУ не поддерживает режим» — старая прошивка ГУ. В демо и без поддержки ГУ кнопки недоступны."],
  ["Калибровка АКБ 12 В", "Калибровка АКБ 12 В: «T-Box (сырое)» — напряжение на входе KL30; «+ Клеммы (реальное)» — поправка по мультиметру (клеммы, 6–20 В, шаг 0,1 В, ±3 В), хранится только на телефоне и не меняет данные ГУ. Поправка применяется к показаниям на телефоне. Порог пробуждения T-Box (по умолчанию 11,9 В) сравнивается с напряжением на главном экране: ниже порога запрос к T-Box не отправляется; порог хранится на телефоне и передаётся в ГУ/облако без пересборки."],
  ["Безопасность команд", "Защита команд: E2E (AES-256-GCM) шифрует команды и состояние общим ключом канала — брокер видит только шифротекст; нужны WebCrypto (HTTPS/localhost) и ключ канала. Rolling-коды — одноразовые коды, каждая команда расходует один код, защита от повтора (replay); остаток виден в строке. Двухфазное подтверждение — команда выполняется после второго подтверждения, экспериментально и только если ГУ поддерживает. «Сбросить безопасность» снимает карантин брокеров и предупреждение о подлоге на телефоне и ГУ; «Сбросить rolling-коды» выключает коды, разблокирует устройство и сбрасывает локальные коды. Сброс — только если тревога ложная."],
  ["Брокеры и E2E", "Брокеры MQTT: основной + резервные. Автовыбор включён: телефон остаётся на последнем сервере и слушает остальные, сам не переключается; ручное подключение — только при снятой галочке «Автовыбор брокера». Карантин — брокер помечен ненадёжным (возможен подлог); кнопка выбора снимает ложный карантин на телефоне и ГУ. Автопоиск проверяет публичные TLS/WSS-брокеры; подписанный фид показывает версию и время проверки. E2E: «AES-256-GCM» — включено, «выключено» — ГУ сообщает неактивность, «не поддерживается» — нет WebCrypto/ключа, «нет данных» — появится после связи с ГУ, «демо» — имитация. Слушатели других брокеров только принимают state/ACK (без публикаций, rolling/security и команд)."],
  ["Bluetooth-ключ", "Bluetooth-ключ (BLE): активируйте оба ползунка — сначала нижний, затем верхний; в автомобиле дважды нажмите кнопку запирания на физическом ключе. «Открытие и закрытие» — замки рядом с авто, «Запуск и поездка» — разрешить запуск двигателя с телефона. BLE-ключ хранится только на этом устройстве. Камера через BLE не работает — нужен MQTT или Wi-Fi."],
  ["Диагностика и логи", "Диагностика: «Проверить» проверяет WebCrypto, BLE, Web Bluetooth, QR-декодер, локальное хранилище, ключ канала, функции TBOX, соединение и защищённый контекст; предупреждения нормальны для HTTP LAN или отсутствия BLE. Логи пишутся автоматически 24 ч (действия, MQTT, команды, брокеры, состояние), секреты маскируются, старые сегменты сжимаются gzip, при лимите диска самый старый удаляется. «Экспорт» — файл, «В интернет» — ссылка для отправки в чат."],
  ["Передача управления", "Передача управления: временный код на 30 минут. ГУ пока не поддерживает гостевой доступ (transfer_create не исполняется), поэтому код действует только локально в приложении и НЕ даёт доступа к автомобилю — не передавайте его как способ управления."],
  ["Привязка и вход", "Привязка: отсканируйте QR с экрана ГУ (Changan Connect → «QR-код для привязки телефона») — загрузятся коды и брокеры, подключение по Bluetooth, Wi-Fi/HTTP и MQTT. Вручную: VIN + пароль канала для MQTT; хост/порт и код привязки для Wi-Fi; BLE-ключ отдельно. Неполный список брокеров из QR не применяется, синхронизация с ГУ приостанавливается. Аккаунт локальный; официальное облако Changan не используется."],
];

function screenManual() {
  return `
    <div class="section-head"><h2>Руководство</h2><span class="small muted">по мотивам официальной инструкции</span></div>
    ${MANUAL.map(([title, text], i) => { const open = manualOpen.has(i); return `<div class="acc ${open ? 'open' : ''}"><div class="acc-head" data-action="manual:toggle" data-acc="${i}" role="button" tabindex="0" aria-expanded="${open ? 'true' : 'false'}">${icon('book')} ${esc(title)}<span class="chev">›</span></div><div class="acc-body"><p>${esc(text)}</p></div></div>`; }).join('')}
    <div class="card flat" style="margin-top:14px"><div class="small muted">Адаптировано под CS75 Plus 4gen.</div></div>`;
}

/** 4.90: toggle one manual accordion in the DOM and remember it in manualOpen. */
function toggleManualAccordion(acc, forceOpen) {
  if (!acc || !acc.classList) return false;
  const open = typeof forceOpen === 'boolean' ? acc.classList.toggle('open', forceOpen) : acc.classList.toggle('open');
  const head = typeof acc.querySelector === 'function' ? acc.querySelector('.acc-head') : null;
  if (head) {
    head.setAttribute('aria-expanded', open ? 'true' : 'false');
    const idx = Number(head.dataset ? head.dataset.acc : NaN);
    if (Number.isInteger(idx) && idx >= 0) {
      if (open) manualOpen.add(idx); else manualOpen.delete(idx);
    }
  }
  return open;
}

/** 4.90: open the manual on the given section (engine-start modal link). */
function openManualSection(title) {
  const idx = MANUAL.findIndex(([t]) => t === title);
  if (idx >= 0) manualOpen.add(idx);
  navigate('manual');
  if (idx < 0) return;
  try {
    if (typeof document !== 'undefined' && typeof document.querySelectorAll === 'function') {
      const el = document.querySelectorAll('.acc')[idx];
      if (el && typeof el.scrollIntoView === 'function') el.scrollIntoView({ block: 'start' });
    }
  } catch { /* scrolling is best-effort */ }
}

/* ================= feature registry from TBOX / Factory App dump ================= */
const FEATURE_REGISTRY = [
  { id: 'lock', key: 'lock', name: 'Центральный замок', tbox: 'THU_Service/DoorLockControl (driverDoorLockStatus 0/1) через облако ГУ (охрана при OFF) · fallback ID_DOOR_LOCK 371198722', status: 'mapped', screen: 'Главная' },
  { id: 'windows', key: 'windows', name: 'Окна', tbox: 'WINDOW_POS 322964416 · WINDOW_MOVE 322964417', status: 'mapped', screen: 'Главная' },
  { id: 'engine', key: 'engineStart', name: 'Запуск / остановка двигателя', tbox: 'PDCU_Service/OpenEngine (5/10/15 мин, cmdOverTime 180) · стоп CloseEngine · fallback 557856294', status: 'mapped', screen: 'Главная' },
  { id: 'climate', key: 'remoteClimate', name: 'Климат вкл/выкл', tbox: 'TBOX_REMOTE_AC_STARTUP_REQ 557856299 · HVAC_AC_ON 356517125', status: 'mapped', screen: 'Климат' },
  { id: 'temp', key: 'climateTemp', name: 'Температура климата', tbox: 'TBOX_AC_TEMP_VALUE_REQ 557856300 · HVAC_TEMP 358614275', status: 'mapped', screen: 'Климат' },
  { id: 'fan', key: 'climateFan', name: 'Скорость вентилятора', tbox: 'HVAC_FAN 624957704', status: 'mapped', screen: 'Климат' },
  { id: 'seatHeat', key: 'seatHeat', name: 'Подогрев сидений', tbox: 'HVAC_SEAT_HEAT 356517131 (areas 1/4, 0..3)', status: 'mapped', screen: 'Климат' },
  { id: 'seatVent', key: 'seatVent', name: 'Вентиляция сидений', tbox: 'HVAC_SEAT_VENT 356517139 (areas 1/4, 0..3)', status: 'mapped', screen: 'Климат' },
  { id: 'steeringHeat', key: 'steeringHeat', name: 'Обогрев руля', tbox: 'HVAC_STEER_HEAT 289408269 (area 1)', status: 'mapped', screen: 'Климат' },
  { id: 'trunk', key: 'electricTrunk', name: 'Багажник', tbox: 'DOOR_TRUNK 692121656 · ID_WT_BODY_DOOR_TRUNK_DOOR_POS 692121656', status: 'mapped', screen: 'Главная' },
  { id: 'sunroof', key: 'sunroof', name: 'Люк / шторка', tbox: 'SUNROOF 557903926 · SUNSHADE 557903927', status: 'mapped', screen: 'Главная' },
  { id: 'lights', key: 'lights', name: 'Свет', tbox: 'только статус света (ближний/дальний/габариты/ДХО/противотуманки) и «Моргнуть»: BDC_Service/RemoteSearchCar / аварийка+сигнал · ID_BODY_LIGHT_NODE_CTL 557845038', status: 'mapped', screen: 'Главная' },
  { id: 'horn', key: 'horn', name: 'Сигнал / поиск авто', tbox: 'BDC_Service/RemoteSearchCar через облако ГУ · fallback HORN 557859185', status: 'mapped', screen: 'Главная' },
  { id: 'mirrors', key: 'mirrors', name: 'Складывание зеркал', tbox: 'ID_BODY_MIRROR_FOLD_JK 557855943 · VirtualCar 826278740', status: 'mapped', screen: 'Главная' },
  { id: 'schedule', key: 'schedule', name: 'Расписание климата', tbox: 'нет реализации: экран недоступен, настройки не меняются, ГУ не запускает; хранятся только значения по умолчанию', status: 'todo', screen: '—' },
  { id: 'wake', key: 'wake', name: 'Пробуждение ГУ', tbox: '/proc/fayctrl "0 1" → IPO 0 → "1 1" · IPO_IMPORTANCE_TASK 557856055', status: 'mapped', screen: 'Настройки' },
  { id: 'state', key: 'state', name: 'Состояние и датчики', tbox: 'DOOR_POS/WINDOW_POS/SUNROOF_STATE/TRUNK/TPMS/odometer', status: 'mapped', screen: 'Состояние' },
  { id: 'transfer', key: 'transfer', name: 'Передача управления', tbox: 'в дампе TBOX отдельного гостевого протокола не найдено', status: 'todo', screen: '—' },
];

function featureStatus(f) {
  if (f.status === 'ready') return { label: 'В приложении', cls: 'ok' };
  if (f.status === 'mapped') return { label: 'UI есть · ID', cls: 'blue' };
  // Schedule is known but not implemented; other todos are simply absent from the dump.
  if (f.id === 'schedule') return { label: 'Нет реализации', cls: 'warn' };
  return { label: 'Нет в дампе', cls: 'warn' };
}

function screenFeatures() {
  const mapped = FEATURE_REGISTRY.filter(f => f.status === 'mapped' || f.status === 'ready').length;
  const todo = FEATURE_REGISTRY.filter(f => f.status === 'todo').length;
  return `<div class="section-head"><h2>Функции по TBOX</h2></div>
    <div class="card">
      <div class="row"><div><div class="card-title">Контроль функций</div><div class="card-sub">Сверка с TBOX</div></div><div class="spacer"></div><span class="chip ok">${mapped} с ID</span><span class="chip warn">${todo} требуют проверки</span></div>
      <div class="progress" style="margin-top:12px"><i style="width:${Math.round(mapped / FEATURE_REGISTRY.length * 100)}%"></i></div>
    </div>
    <div class="list" style="margin-top:12px">
      ${FEATURE_REGISTRY.map(f => {
        const st = featureStatus(f);
        const on = featureEnabled(S.settings, f.key);
        return `<div class="card" style="padding:13px"><div class="row"><div class="spacer"><div class="bold">${esc(f.name)}</div><div class="tiny muted" style="margin-top:2px">${esc(f.tbox)}</div><div class="tiny muted">Экран: ${esc(f.screen)}</div></div><span class="chip ${st.cls}">${esc(st.label)}</span><div class="switch ${on ? 'on' : ''}" data-action="feature:toggle" data-key="${esc(f.key)}" title="${on ? 'Выключить функцию' : 'Включить функцию'}"></div></div></div>`;
      }).join('')}
    </div>`;
}

/* ================= settings ================= */
function transportHint(mode) {
  if (mode === 'http') return 'Wi-Fi: IP/порт ГУ; ключ канала v4 (X-Chan-Env)';
  if (mode === 'ble') return 'Bluetooth: телефон рядом с ГУ; ключи v4 BLE';
  if (mode === 'auto') return 'Авто: BLE + Wi-Fi + 4G/MQTT (канал v4)';
  return '4G/MQTT: канал v4 (cid/epoch), брокер';
}

function screenSettings() {
  const s = S.settings;
  const car = S.car || {};
  const channel = car.channelId || '';
  const mode = car.transport || s.mode || 'mqtt';
  const demoLock = !!(car.demo || S.demo || mode === 'demo');
  const showMqtt = mode === 'mqtt' || mode === 'auto';
  const showHttp = mode === 'http' || mode === 'auto';
  const showBle = mode === 'ble';
  return `
    <div class="section-head"><h2>Подключение</h2><button class="btn sm ghost" data-action="nav:more">Назад</button></div>
    ${demoLock ? `<div class="auth-note" style="margin-bottom:12px">ДЕМО: настройки сети заблокированы.</div>` : ''}

    <div class="card">
      <div class="card-title">Способ подключения к ГУ</div>
      <div class="field" style="margin-top:12px"><label>Транспорт</label>
        <select class="input" id="set-type" ${demoLock ? 'disabled' : ''}>
          <option value="mqtt" ${mode === 'mqtt' ? 'selected' : ''}>4G / MQTT — через интернет-брокер</option>
          <option value="http" ${mode === 'http' ? 'selected' : ''}>Wi-Fi — локальный HTTP к ГУ</option>
          <option value="ble" ${mode === 'ble' ? 'selected' : ''}>Bluetooth (BLE) — телефон рядом с ГУ</option>
          <option value="auto" ${mode === 'auto' ? 'selected' : ''}>Авто — все каналы: BLE + Wi-Fi + 4G/MQTT</option>
        </select>
      </div>
      <div class="small muted" id="transport-hint" style="margin-top:8px">${esc(transportHint(mode))}</div>
    </div>

    <div class="card" style="margin-top:12px">
      <div class="card-title">Автомобиль и канал</div>
      <div class="field" style="margin-top:12px"><label>VIN (для лицензии и отображения)</label><input class="input" id="set-vin" ${demoLock ? 'disabled' : ''} value="${esc(car.vin || '')}" placeholder="17 символов VIN (не ключ)"></div>
      <div class="small muted" style="margin-top:6px">Ключ канала v4 хранится только в защищённом хранилище (Keystore / WebCrypto) и вводится привязкой заново; вручную пароль канала не задаётся.</div>
      <div class="field" style="margin-top:10px"><label>Номер SIM T-Box</label><input class="input" id="set-sim-number" inputmode="tel" value="${esc(simNumberValue())}" placeholder="+7..."></div>
      <div class="row wrap" style="margin-top:8px;gap:8px">
        <button class="btn sm soft" data-action="settings:sim-save">${icon('check')} Записать номер</button>
      </div>
      <div class="row wrap" style="margin-top:10px;padding:10px 12px;border-radius:14px;background:var(--inset)">
        <div style="min-width:0"><div class="tiny muted bold">КАНАЛ v4 (CID)</div><div class="bold" style="font-family:ui-monospace,Consolas,monospace;overflow-wrap:anywhere">${esc(channel || '—')}</div>${car.epoch ? `<div class="tiny muted">epoch ${esc(car.epoch)}</div>` : ''}</div>
        <div class="spacer"></div>
        <button class="btn sm ghost" data-action="channel:copy">${icon('copy')} Копировать</button>
      </div>
    </div>

    <div class="card" id="block-mqtt" data-transport-block="mqtt" style="margin-top:12px;${showMqtt ? '' : 'display:none'}">
      <div class="card-title">MQTT / 4G</div>
      <div class="field" style="margin-top:10px"><label>Адрес брокера (WebSocket)</label><input class="input" id="set-mqtt-url" ${demoLock ? 'disabled' : ''} value="${esc(s.mqtt.url)}" placeholder="wss://broker.emqx.io:8084/mqtt"></div>
      <div class="field" style="margin-top:10px"><label>Префикс топиков</label><input class="input" id="set-mqtt-prefix" ${demoLock ? 'disabled' : ''} value="${esc(s.mqtt.prefix || 'changan')}" placeholder="changan"></div>
    </div>

    <div data-transport-block="mqtt" style="margin-top:12px;${showMqtt ? '' : 'display:none'}">${brokerCardHtml()}${securityCardHtml()}</div>

    <div class="card" id="block-http" data-transport-block="http" style="margin-top:12px;${showHttp ? '' : 'display:none'}">
      <div class="card-title">Wi-Fi (локальный HTTP)</div>
      <div class="field" style="margin-top:10px"><label>IP / адрес ГУ</label><input class="input" id="set-host" ${demoLock ? 'disabled' : ''} value="${esc(car.host && car.host !== 'demo' ? car.host : '')}" placeholder="192.168.43.1"></div>
      <div class="field" style="margin-top:10px"><label>Порт HTTP на ГУ</label><input class="input" id="set-port" ${demoLock ? 'disabled' : ''} inputmode="numeric" value="${esc(car.port || 8765)}" placeholder="8765"></div>
      <div class="small muted" style="margin-top:8px">HTTP v4 подписывает запросы ключом канала (X-Chan-V/Cid/Epoch/TS/Nonce/Env); код привязки не используется.</div>
    </div>

    <div class="card" id="block-ble" data-transport-block="ble" style="margin-top:12px;${showBle ? '' : 'display:none'}">
      <div class="card-title">Bluetooth (BLE)</div>
      <div class="small muted" style="margin-top:8px">Мост: ${esc(bleUiDetail())}</div>
      <div class="row" style="margin-top:8px;gap:8px;align-items:center">${bleIndicatorHtml()}<div class="small ${bleConnectionState().connected ? 'bold' : 'muted'}">${esc(commandPathInfo().label)}</div></div>
      <div class="small muted" style="margin-top:4px">Автопоиск Changan Extra${car.bleDeviceAddress ? ` · ${esc(car.bleDeviceAddress)}` : ''}</div>
      <div class="row wrap" style="margin-top:8px">
        <button class="btn soft" data-action="ble:scan" ${bleUiAvailable() ? '' : 'disabled'}>${icon('bluetooth')} Найти устройство</button>
        <button class="btn primary" data-action="ble:test" ${bleUiAvailable() ? '' : 'disabled'}>${icon('bluetooth')} Подключиться</button>
      </div>
      ${(S.bleDevices || []).length ? `<div class="list" style="margin-top:8px">${S.bleDevices.map(d => `<div class="log-item"><div class="top"><span>${esc(d.name || 'BLE')}</span><span>${esc(d.rssi != null ? d.rssi + ' dBm' : '')}</span></div><div class="cmd">${esc(d.address || d.id || '')}</div><button class="btn sm soft" data-action="ble:pick" data-address="${esc(d.address || d.id || '')}" style="margin-top:6px">Выбрать и подключиться</button></div>`).join('')}</div>` : ''}
    </div>

    <div class="card" style="margin-top:12px">
      <div class="row wrap">
        <button class="btn primary" data-action="settings:connect" ${demoLock ? 'disabled' : ''}>${icon('wifi')} Подключиться</button>
        <button class="btn soft" data-action="settings:save" ${demoLock ? 'disabled' : ''}>${icon('check')} Сохранить</button>
        <button class="btn danger" data-action="settings:disconnect" ${demoLock ? 'disabled' : ''}>Отключить</button>
      </div>
      <div class="small muted" style="margin-top:8px">${S.connected ? '● Канал активен' : '○ Не подключено'} · ${esc(statusInfo().label)}</div>
    </div>

    <div class="card" style="margin-top:12px">
      <div class="card-title">Пробуждение экрана</div>
      <div class="card-sub">${esc(wakeStatusText())}</div>
      <div class="row" style="margin-top:10px">
        <button class="btn soft" data-action="wake:hu">${icon('power')} Разбудить</button>
        <div class="switch ${s.autoWake ? 'on' : ''}" data-action="settings:autowake"></div>
      </div>
    </div>

    <div class="card" style="margin-top:12px">
      <div class="card-title">Автоподключение</div>
      <div class="switch-row"><div class="txt"><div class="t">Автоподключаться при запуске</div><div class="s">Сразу открывать канал</div></div><div class="switch ${s.autoConnect ? 'on' : ''}" data-action="settings:autoconnect"></div></div>
    </div>

    <div class="card" id="activation-card" style="margin-top:12px">
      <div class="card-title">Активировать</div>
      <div class="card-sub">${car.cid ? ('Канал v4 привязан · ' + esc(String(car.cid).slice(0, 12)) + '… · epoch ' + esc(car.epoch || 1)) : 'Канал v4 ещё не привязан'}</div>
      <button class="btn primary block" data-action="activate:pair" style="margin-top:10px">${icon('key')} Активировать (QR / код CH4)</button>
      <button class="btn soft block" data-action="activate:hu" style="margin-top:8px">${icon('shield')} Активация ГУ через телефон</button>
    </div>`;
}

/** 4.92: «Настройки» — скрытая отладка, оформление, OTA, диагностика и сброс. */
function screenAppSettings() {
  const s = S.settings;
  const remoteDebug = s.remoteDebug === true;
  const battSt = S.carState || {};
  const battRaw = batteryRawText(battSt);
  const battCorrected = batteryCorrectedText(battSt);
  const battCal = batteryCalSettings();
  const battCalOn = battCal.mode === 'terminals';
  const battWakeMin = tboxWakeMinV();
  const battShown = batteryDisplayedVolts(battSt);
  const battShownText = batteryText(battSt);
  return `
    <div class="section-head"><h2>Настройки</h2><button class="btn sm ghost" data-action="nav:more">Назад</button></div>

    <div class="card" id="remote-debug-card">
      <div class="card-title">Удалённая отладка</div>
      <div class="switch-row" style="padding-bottom:0">
        <div class="txt"><div class="t">Разрешить отладку</div><div class="s">${remoteDebug ? 'включена' : 'выключена'}</div></div>
        <div class="switch ${remoteDebug ? 'on' : ''}" data-action="settings:remotedebug" role="switch" aria-checked="${remoteDebug ? 'true' : 'false'}" tabindex="0" title="${remoteDebug ? 'Выключить удалённую отладку' : 'Включить удалённую отладку'}"></div>
      </div>
      ${remoteDebug ? `<div class="hr"></div>
      <div class="card-title">Терминал ГУ (root)</div>
      <div class="card-sub">Shell-команда на реальной системе ГУ</div>
      <div class="field" style="margin-top:10px"><label>Shell-команда</label><input class="input" id="term-cmd" value="${esc(s.termCmd || 'id; getprop sys.hu.screen; cat /proc/fayctrl')}" placeholder="id; getprop sys.hu.screen"></div>
      <div class="row wrap" style="margin-top:10px">
        <button class="btn primary" data-action="term:run">${icon('settings')} Выполнить</button>
        <button class="btn soft" data-action="term:diag">${icon('diagnostics')} Диагностика ГУ</button>
      </div>` : ''}
    </div>

    <div class="card" id="batt-cal-card" style="margin-top:12px">
      <div class="card-title">АКБ 12 В</div>
      <div class="batt-cal-modes">
        <button class="btn sm ${battCalOn ? 'soft' : 'primary'}" data-action="battery:mode" data-mode="raw" aria-pressed="${battCalOn ? 'false' : 'true'}">T-Box (сырое)</button>
        <button class="btn sm ${battCalOn ? 'primary' : 'soft'}" data-action="battery:mode" data-mode="terminals" aria-pressed="${battCalOn ? 'true' : 'false'}">+ Клеммы (реальное)</button>
      </div>
      <div class="row" style="margin-top:10px;gap:8px">
        <div class="small muted" style="flex:1">T-Box: <b id="batt-raw-val">${esc(battRaw)}</b></div>
        <div class="small muted" style="flex:1">С клеммами: <b id="batt-corrected-val">${esc(battCorrected)}</b></div>
      </div>
      ${battCal.offset != null ? `<div class="tiny muted" style="margin-top:4px">Поправка: ${battCal.offset > 0 ? '+' : ''}${esc(Number(battCal.offset).toFixed(1))} В</div>` : ''}
      <div class="field" style="margin-top:10px"><label>Напряжение на клеммах, В</label><input class="input" id="set-batt-terminal" inputmode="decimal" min="6" max="20" step="0.1" placeholder="${battRaw !== '—' ? esc(battRaw.replace(' В', '')) : '12.4'}" autocomplete="off"></div>
      <button class="btn primary block" data-action="battery:calibrate" style="margin-top:8px">${icon('check')} Калибровать</button>
      <div class="hr"></div>
      <div class="field"><label>Порог пробуждения T-Box, В</label><input class="input" id="set-batt-wakemin" inputmode="decimal" min="6" max="20" step="0.1" value="${esc(battWakeMin.toFixed(1))}" autocomplete="off"></div>
      <button class="btn soft block" data-action="battery:wakemin" style="margin-top:8px">${icon('check')} Сохранить порог</button>
      <div class="tiny muted" style="margin-top:6px">По умолчанию 11,9 В${battShown != null ? ` · сейчас ${esc(battShownText)}` : ''}. Детали — в «Руководстве».</div>
    </div>

    <div class="card" id="appearance-card" style="margin-top:12px">
      <div class="card-title">Оформление</div>
      <div class="switch-row"><div class="txt"><div class="t">Тема как на устройстве (Авто)</div><div class="s">Как в системе</div></div><div class="switch ${s.theme === 'auto' ? 'on' : ''}" data-action="settings:autotheme"></div></div>
      <div class="row" style="margin-top:4px;gap:8px">
        <button class="btn ${s.theme === 'light' ? 'primary' : 'soft'}" data-action="settings:theme" data-theme="light" style="flex:1">Светлая</button>
        <button class="btn ${s.theme === 'dark' ? 'primary' : 'soft'}" data-action="settings:theme" data-theme="dark" style="flex:1">Тёмная</button>
      </div>
      <div class="switch-row" style="margin-top:8px"><div class="txt"><div class="t">Вибрация</div><div class="s">Отклик при нажатии</div></div><div class="switch ${s.vibration ? 'on' : ''}" data-action="settings:vibrate"></div></div>
    </div>

    <div class="card" id="ota-card" style="margin-top:12px">
      <div class="card-title">Обновление ГУ (OTA)</div>
      <div class="card-sub">APK на ГУ по ссылке</div>
      <div class="field" style="margin-top:10px"><label>Ссылка на APK (только https://)</label><input class="input" id="ota-url" value="${esc(s.otaUrl || '')}" placeholder="https://example.com/ChanganHU.apk"></div>
      <div class="field" style="margin-top:10px"><label>SHA-256 (64 hex, обязателен)</label><input class="input" id="ota-sha" placeholder="64 hex-символа контрольной суммы"></div>
      <button class="btn primary block" data-action="ota:send" style="margin-top:10px">${icon('arrow')} Обновить ГУ</button>
      <button class="btn soft block" data-action="ota:status" style="margin-top:8px">Показать лог OTA</button>
    </div>

    ${diagnosticsHtml()}

    <div class="card" id="reset-connection-card" style="margin-top:12px">
      <div class="card-title">Сброс подключения</div>
      <div class="card-sub">Удалить VIN, пароль и ключи с телефона</div>
      <button class="btn danger block" data-action="profile:unbind" style="margin-top:10px">${icon('trash')} Сбросить подключение</button>
    </div>`;
}

function openServerDialog() {
  navigate('settings');
}

async function saveServerDialog() {
  await saveSettings(true);
}

async function saveSettings(connect = false) {
  if (S.car?.demo || S.demo || $('#set-type')?.disabled) {
    toast('В ДЕМО-режиме изменение настроек сети заблокировано', 'warn');
    return false;
  }
  const s = S.settings;
  const type = $('#set-type')?.value || S.car?.transport || s.mode || 'mqtt';
  s.mode = type;
  if ($('#set-mqtt-url')) s.mqtt.url = $('#set-mqtt-url').value.trim() || s.mqtt.url;
  if ($('#set-mqtt-prefix')) s.mqtt.prefix = ($('#set-mqtt-prefix').value.trim() || 'changan').replace(/^\/+|\/+$/g, '') || 'changan';

  if (type === 'demo') {
    save();
    await startDemo();
    return true;
  }

  const old = S.car || {};
  // v4: the channel (cid/epoch/ck) is created only by pairing; settings edit
  // non-secret metadata (VIN for license/display, host/port, SIM, name).
  if (!old.demo && (!isV4CarMeta(old) || !isV4ChannelKey(String(old.channelKey || '').toLowerCase()))) {
    toast('Сначала привяжите телефон v4 (QR или код CH4-…)', 'bad');
    return false;
  }
  const vinField = $('#set-vin');
  const vin = String(vinField ? vinField.value : (old.vin || '')).trim().toUpperCase();
  if (vin && !validVin(vin)) {
    toast('VIN: 17 символов A-Z 0-9 или оставьте поле пустым', 'bad');
    return false;
  }
  const simField = $('#set-sim-number');
  const simRaw = String(simField ? simField.value : (old.simNumber || '')).trim();
  const hostField = $('#set-host');
  const portField = $('#set-port');
  const { host: hostRaw, port } = splitHostPort(
    String(hostField ? hostField.value : (old.host || '')).trim(),
    Number((portField ? portField.value : '') || old.port || 8765));
  if (type === 'http' && !hostRaw) {
    toast('Введите IP или адрес ГУ для Wi-Fi', 'bad');
    return false;
  }
  const useLocal = type === 'http' || type === 'auto';
  const car = {
    ...old,
    name: old.name || 'Changan CS75 Plus',
    vin,
    transport: type,
    demo: false,
    host: useLocal ? hostRaw : '',
    port: useLocal ? (Number.isFinite(port) && port > 0 ? port : 8765) : (old.port || 8765),
    simNumber: simRaw,
  };
  for (const f of LEGACY_CAR_FIELDS) { try { delete car[f]; } catch {} }
  car.cid = String(car.cid || car.channelId || '').toLowerCase();
  car.channelId = car.cid;
  car.epoch = Number(car.epoch) || 0;
  car.channelKey = String(old.channelKey || car.channelKey || '').toLowerCase();
  S.car = car;
  if (S.carState) S.carState.sim_number = simRaw;
  // VIN/host/name are metadata only: the v4 channel (cid/ck/epoch) is unchanged,
  // so the rolling epoch and live state belong to the same channel.
  setBrokerSyncPaused(false, { save: false, resume: true });
  save();
  applyTheme();
  toast('Настройки сохранены', 'ok');
  render();
  if (connect) {
    const ok = await connectCar(type);
    if (ok) navigate('home');
  }
  return true;
}

/* ================= profile / transfer ================= */
function screenProfile() {
  const acc = S.account || {};
  const car = S.car || {};
  return `
    <div class="section-head"><h2>Аккаунт</h2><button class="btn sm ghost" data-action="nav:more">Назад</button></div>
    <div class="card center" style="padding:26px">
      <div style="width:76px;height:76px;border-radius:26px;background:linear-gradient(135deg,var(--accent),var(--accent-2));color:#fff;display:grid;place-items:center;font-size:30px;font-weight:850;margin:0 auto 10px">${esc((acc.name || 'В').charAt(0).toUpperCase())}</div>
      <div class="bold" style="font-size:20px">${esc(acc.name || 'Владелец')}</div>
      <div class="small muted">локальный профиль${pinLockEnabled() ? ' · PIN входа включён' : ' · PIN входа выключен'}</div>
      <div class="row" style="justify-content:center;margin-top:10px"><span class="chip ${S.connected ? 'ok' : ''}">${icon('signal')} ${S.connected ? 'Онлайн' : 'Офлайн'}</span><span class="chip ${car.channelId ? 'blue' : ''}">${icon('key')} ${car.channelId ? 'канал создан' : 'канал не создан'}</span></div>
    </div>
    <div class="card" style="margin-top:12px">
      <div class="card-title">Автомобиль</div>
      <div class="row" style="margin-top:10px"><span class="ico" style="width:42px;height:42px;border-radius:14px;background:var(--accent-soft);color:var(--accent-text);display:grid;place-items:center">${icon('car')}</span><div class="spacer"><div class="bold">${esc(car.name || 'Не подключён')}</div><div class="small muted">${esc(car.vin || 'VIN не задан')} · ${esc(car.channelId || 'канал не создан')}</div></div></div>
    </div>
    <div class="card" style="margin-top:12px">
      <div class="card-title">Защита входа (PIN)</div>
      <div class="switch-row" style="margin-top:10px"><div class="txt"><div class="t">Спрашивать PIN при входе</div><div class="s">По умолчанию выкл.</div></div><div class="switch ${pinLockEnabled() ? 'on' : ''}" data-action="profile:pintoggle" role="switch" aria-checked="${pinLockEnabled()}" tabindex="0" title="${pinLockEnabled() ? 'Выключить PIN при входе' : 'Включить PIN при входе'}"></div></div>
      <div class="row" style="margin-top:10px">
        <button class="btn soft" data-action="profile:pinset">${icon('key')} ${pinLegacy() ? 'Задать новый PIN' : (S.pinSalt && S.pinHash ? 'Изменить PIN' : 'Задать PIN')}</button>
      </div>
      <div class="small muted" style="margin-top:8px">${pinLegacy()
        ? 'PIN устарел — задайте новый.'
        : (pinLockEnabled()
          ? 'Забыли — отключите паролем канала.'
          : 'PIN необязателен.')}</div>
    </div>`;
}

function screenTransfer() {
  const t = S.transfer;
  const active = t && t.expires > Date.now();
  return `
    <div class="section-head"><h2>Передача управления</h2><button class="btn sm ghost" data-action="nav:more">Назад</button></div>
    <div class="card center" style="padding:26px">
      <div style="width:76px;height:76px;border-radius:24px;background:var(--accent-soft);color:var(--accent-text);display:grid;place-items:center;margin:0 auto 12px">${icon('transfer')}</div>
      <div class="card-title">Временный доступ</div>
      <div class="card-sub">Код на 30 минут</div>
      ${active ? `<div style="font-size:42px;font-weight:850;letter-spacing:.18em;margin:18px 0 4px">${esc(t.code)}</div><div class="small muted">Действует до ${fmtTime(t.expires)}</div>` : `<div class="auth-note" style="margin-top:16px">Активного кода нет.</div>`}
      <div class="row" style="justify-content:center;margin-top:16px">
        <button class="btn primary" data-action="transfer:generate">${icon('key')} ${active ? 'Новый код' : 'Сгенерировать'}</button>
        ${active ? `<button class="btn" data-action="transfer:copy">${icon('copy')} Копировать</button>` : ''}
      </div>
    </div>
    <div class="card" style="margin-top:12px">
      <div class="card-title">Важно</div>
      <div class="small muted" style="margin-top:6px">Код действует только в приложении и НЕ открывает автомобиль. Детали — в «Руководстве».</div>
    </div>`;
}

function generateTransfer() {
  const code = String(Math.floor(100000 + Math.random() * 900000));
  S.transfer = { code, expires: Date.now() + 30 * 60 * 1000 };
  save();
  render();
  toast('Временный код создан', 'ok');
  doSend('transfer_create', { code: S.transfer.code, expires: S.transfer.expires }).catch(() => {});
}

function copyText(text) {
  if (!text) return;
  try {
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(text).then(() => toast('Скопировано', 'ok')).catch(() => fallbackCopy(text));
      return;
    }
  } catch { /* Safari: clipboard only in secure context / user gesture */ }
  fallbackCopy(text);
}

function fallbackCopy(text) {
  try {
    const ta = document.createElement('textarea');
    ta.value = text; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
    toast('Скопировано', 'ok');
  } catch { toast('Не удалось скопировать', 'bad'); }
}

async function logout() {
  const ok = await confirmDialog('Выйти из аккаунта?', 'Для безопасности привязка, PIN и временный доступ будут удалены с этого устройства.', 'Выйти', true);
  if (!ok) return;
  await disconnectCar();
  S.account = null;
  S.car = null;
  clearSavedCars();
  S.pinHash = '';
  S.pinSalt = '';
  S.pinLock = false;
  resetCarSessionState();
  // "Привязка удалена" must also drop the rolling seed/epoch and device slot:
  // the next pairing starts with prev == null, so it would never reset them.
  resetRollingForNewCar();
  navStack = [];
  lastExitBackAt = 0;
  S.screen = 'pair';
  save();
  render();
}

async function unbindCar(opts = {}) {
  // The confirmation is always shown on press; only an explicit confirm resets.
  if (!opts.confirmed) {
    const ok = await confirmDialog('Сбросить подключение?', 'Будут удалены сервер, VIN, пароль, ключ канала и состояние на этом устройстве. Автомобиль останется без изменений.', 'Сбросить', true);
    if (!ok) return false;
  }
  if (S.car?.demo || S.demo) { toast('В ДЕМО-режиме сброс подключения заблокирован', 'warn'); return false; }
  await disconnectCar();
  removeCurrentCarFromList();
  S.car = null;
  S.demo = false;
  resetCarSessionState();
  resetRollingForNewCar();
  save();
  navigate('pair');
  return true;
}

/* ================= about ================= */
function screenAbout() {
  return `<div class="section-head"><h2>О приложении</h2><button class="btn sm ghost" data-action="nav:more">Назад</button></div>
    <div class="card center" style="padding:28px"><img src="assets/icon-512.png" alt="" width="80" height="80" style="border-radius:24px;margin:0 auto 12px"><div class="bold" style="font-size:20px">ChanONE</div><div class="small muted">Веб-панель контроля · v5.79</div><div class="auth-note" style="margin-top:14px;text-align:left">Changan CS75 Plus 4gen · напрямую через ГУ.</div></div>`;
}

/* ================= QR scanner ================= */
/* 5.79: качественный QR-сканер.
   - getUserMedia: задняя камера, ideal 1920x1080 (fallback 1280x720 → без размеров → любая),
     aspectRatio 16:9, frameRate ideal/max 30, audio: false;
   - applyConstraints: continuous focus/exposure/white balance, zoom=1 (если диапазон есть),
     torch (фонарик) — только если capability поддерживается;
   - кадр: центральный ROI-кроп (как рамка .qr-frame) в разрешении потока + полный кадр
     как запасная попытка; BarcodeDetector — native, при неудаче/ошибке — jsQR
     (inversionAttempts attemptBoth = попытка в обеих полярностях, как tryHarder);
   - throttle ~180 мс, без наложения detect (qrBusy), в фоне пауза 700 мс;
   - тап по видео — повторный фокус (single-shot → continuous, если API позволяет);
   - плавная остановка: пауза видео, srcObject=null, stop() всех треков, сброс фонарика. */
const QR_CAMERA_PROFILES = [
  { facingMode: { ideal: 'environment' }, width: { ideal: 1920 }, height: { ideal: 1080 }, aspectRatio: { ideal: 16 / 9 }, frameRate: { ideal: 30, max: 30 } },
  { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 }, aspectRatio: { ideal: 16 / 9 }, frameRate: { ideal: 30, max: 30 } },
  { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } },
  { facingMode: { ideal: 'environment' } },
  true,
];
const QR_ROI_FRACTION = 0.78;      // центральный квадрат от min(videoW, videoH)
const QR_DETECT_MAX = 1920;        // BarcodeDetector — без потери разрешения потока
const QR_JSQR_ROI_MAX = 1080;      // jsQR: ROI в разрешении потока (до 1080)
const QR_JSQR_FULL_MAX = 1024;     // jsQR: запасной полный кадр (экономия CPU/АКБ)
const QR_SCAN_GAP_MS = 180;        // пауза между кадрами (не сканируем без остановки)
const QR_SCAN_GAP_IDLE_MS = 300;   // jsQR-only: реже, если подряд много пустых кадров (R2)
const QR_JSQR_IDLE_AFTER = 8;      // пустых кадров подряд до перехода на редкий режим
const QR_JSQR_FULL_EVERY = 3;      // в редком режиме полный кадр — каждый 3-й проход
const QR_JSQR_OPTS = { inversionAttempts: 'attemptBoth', tryHarder: true };
const QR_HINT_DEFAULT = 'Держите QR в рамке · поднесите ближе или дальше · при плохом свете включите фонарик';
const QR_HINT_SUSPENDED = 'Камера остановлена (приложение в фоне). Вернитесь — сканирование продолжится.';
const QR_HINT_RESUMING = 'Камера запускается…';

function qrCapList(v) {
  if (Array.isArray(v)) return v;
  if (v && typeof v === 'object') return Object.keys(v);
  return [];
}

function qrTorchSupported(caps) {
  if (!caps) return false;
  const t = caps.torch;
  return t === true || (Array.isArray(t) && t.includes(true));
}

function qrCameraErrorText(e) {
  const n = (e && e.name) || '';
  if (n === 'NotAllowedError' || n === 'PermissionDeniedError') return 'Доступ к камере запрещён. Разрешите камеру для ChanONE в настройках телефона.';
  if (n === 'NotFoundError' || n === 'DevicesNotFoundError') return 'Камера не найдена на этом устройстве.';
  if (n === 'NotReadableError' || n === 'TrackStartError') return 'Камера занята другим приложением. Закройте его и попробуйте снова.';
  if (n === 'SecurityError') return 'Камера доступна только по HTTPS или внутри приложения ChanONE.';
  if (n === 'OverconstrainedError') return 'Камера не поддерживает запрошенный режим. Попробуйте ещё раз.';
  return 'Не удалось открыть камеру. Проверьте разрешение на камеру и попробуйте снова.';
}

function qrApplyAdvanced(track, patch) {
  if (!track || !patch) return Promise.resolve(false);
  return Promise.resolve()
    .then(() => track.applyConstraints({ advanced: [patch] }))
    .then(() => true)
    .catch(() => Promise.resolve()
      .then(() => track.applyConstraints(patch))
      .then(() => true)
      .catch(() => false));
}

async function qrApplyBestSettings(track) {
  let raw = {};
  if (track && typeof track.getCapabilities === 'function') {
    try { raw = track.getCapabilities() || {}; } catch { raw = {}; }
  }
  const adv = {};
  const focusModes = qrCapList(raw.focusMode);
  if (focusModes.includes('continuous')) adv.focusMode = 'continuous';
  else if (focusModes.includes('single-shot')) adv.focusMode = 'single-shot';
  const expModes = qrCapList(raw.exposureMode);
  if (expModes.includes('continuous')) adv.exposureMode = 'continuous';
  const wbModes = qrCapList(raw.whiteBalanceMode);
  if (wbModes.includes('continuous')) adv.whiteBalanceMode = 'continuous';
  if (raw.zoom && Number.isFinite(raw.zoom.min) && Number.isFinite(raw.zoom.max) && raw.zoom.max >= raw.zoom.min) {
    adv.zoom = Math.max(raw.zoom.min, Math.min(raw.zoom.max, 1));
  }
  const applied = {};
  if (track && Object.keys(adv).length) {
    const okAll = await qrApplyAdvanced(track, adv);
    if (okAll) {
      Object.assign(applied, adv);
    } else {
      for (const k of Object.keys(adv)) {
        if (await qrApplyAdvanced(track, { [k]: adv[k] })) applied[k] = adv[k];
      }
    }
  }
  return { caps: raw, applied, torch: qrTorchSupported(raw) };
}

async function qrOpenCameraStream() {
  const md = (typeof navigator !== 'undefined' && navigator.mediaDevices) || null;
  if (!md || typeof md.getUserMedia !== 'function') {
    const err = new Error('getUserMedia unavailable');
    err.name = 'SecurityError';
    throw err;
  }
  let lastErr = null;
  for (const profile of QR_CAMERA_PROFILES) {
    try {
      return await md.getUserMedia({ video: profile, audio: false });
    } catch (e) {
      lastErr = e;
      const n = (e && e.name) || '';
      if (n === 'NotAllowedError' || n === 'PermissionDeniedError' || n === 'SecurityError' || n === 'NotFoundError' || n === 'NotReadableError') break;
    }
  }
  throw lastErr || new Error('camera unavailable');
}

async function qrCreateDetector() {
  if (typeof BarcodeDetector === 'undefined') return null;
  const formats = ['qr_code'];
  try {
    if (typeof BarcodeDetector.getSupportedFormats === 'function') {
      const sup = await BarcodeDetector.getSupportedFormats();
      if (Array.isArray(sup) && sup.includes('micro_qr_code')) formats.push('micro_qr_code');
    }
  } catch { /* keep qr_code only */ }
  try { return new BarcodeDetector({ formats }); }
  catch {
    try { return new BarcodeDetector({ formats: ['qr_code'] }); }
    catch { return null; }
  }
}

function qrGrabFrame(video, roi, maxSide) {
  const vw = (video && video.videoWidth) || 0;
  const vh = (video && video.videoHeight) || 0;
  if (!vw || !vh || typeof document === 'undefined') return null;
  let sx = 0, sy = 0, sw = vw, sh = vh;
  if (roi) {
    const side = Math.max(64, Math.floor(Math.min(vw, vh) * QR_ROI_FRACTION));
    sx = Math.floor((vw - side) / 2);
    sy = Math.floor((vh - side) / 2);
    sw = side; sh = side;
  }
  const scale = Math.min(1, maxSide / Math.max(sw, sh));
  const dw = Math.max(1, Math.round(sw * scale));
  const dh = Math.max(1, Math.round(sh * scale));
  if (!qrCanvas) qrCanvas = document.createElement('canvas');
  if (qrCanvas.width !== dw) qrCanvas.width = dw;
  if (qrCanvas.height !== dh) qrCanvas.height = dh;
  const ctx = qrCanvas.getContext('2d', { willReadFrequently: true, alpha: false });
  if (!ctx) return null;
  try { ctx.imageSmoothingEnabled = true; ctx.imageSmoothingQuality = 'high'; } catch { /* ignore */ }
  ctx.drawImage(video, sx, sy, sw, sh, 0, 0, dw, dh);
  return { canvas: qrCanvas, ctx, w: dw, h: dh, sx, sy, sw, sh };
}

async function qrDecodeOnce(video, gen) {
  if (!video || !video.videoWidth || !video.videoHeight) return '';
  if (qrDetector && !qrDetectorBroken) {
    let detectorFailed = false;
    for (const roi of [true, false]) {
      if (gen !== qrGen || qrStop) return '';
      const frame = qrGrabFrame(video, roi, QR_DETECT_MAX);
      if (!frame) continue;
      try {
        const codes = await qrDetector.detect(frame.canvas);
        if (gen !== qrGen || qrStop) return '';
        if (codes && codes.length && codes[0] && codes[0].rawValue) return String(codes[0].rawValue);
      } catch { detectorFailed = true; }
    }
    // 5.79 R2: рабочий BarcodeDetector с пустым кадром — НЕ запускаем тяжёлый jsQR
    // на каждом пустом кадре (ROI 842² + полный 1024×576 каждые 180 мс = двойная
    // нагрузка CPU/АКБ). jsQR — только если детектор недоступен или реально упал.
    if (detectorFailed) qrDetectorBroken = true;
    else return '';
    if (typeof window === 'undefined' || !window.jsQR) return '';
  }
  if (typeof window === 'undefined' || !window.jsQR || gen !== qrGen || qrStop) return '';
  // jsQR-only path: при серии пустых кадров реже полный кадр (экономия CPU/АКБ),
  // быстрый ROI-проход и мгновенный возврат к полному кадру после распознавания.
  const idle = qrEmptyStreak >= QR_JSQR_IDLE_AFTER;
  const attempts = [[true, QR_JSQR_ROI_MAX]];
  if (!idle || qrEmptyStreak % QR_JSQR_FULL_EVERY === 0) attempts.push([false, QR_JSQR_FULL_MAX]);
  for (const attempt of attempts) {
    if (gen !== qrGen || qrStop) return '';
    const frame = qrGrabFrame(video, attempt[0], attempt[1]);
    if (!frame) continue;
    try {
      const img = frame.ctx.getImageData(0, 0, frame.w, frame.h);
      const code = window.jsQR(img.data, frame.w, frame.h, QR_JSQR_OPTS);
      if (gen !== qrGen || qrStop) return '';
      if (code && code.data) return String(code.data);
    } catch { /* try next attempt */ }
  }
  return '';
}

async function openQrScanner() {
  if (!('BarcodeDetector' in window) && !window.jsQR) {
    openModal(`<h3>Сканер QR недоступен</h3><p>Браузер не поддерживает QR. Введите данные вручную.</p><div class="modal-actions"><button class="btn primary" data-action="modal:cancel">Понятно</button></div>`);
    return;
  }
  releaseModalState();
  // A reopen must retire the previous stream/loop before starting a new one.
  try { closeQrScanner(); } catch {}
  const gen = ++qrGen;
  $('#modal-root').innerHTML = `<div class="qr-modal" role="dialog" aria-modal="true" aria-label="Сканирование QR-кода">
    <div class="qr-top"><div class="t">Сканирование QR</div><div class="spacer"></div><button type="button" class="btn sm qr-torch" data-action="qr:torch" hidden aria-pressed="false" style="background:rgba(255,255,255,.12);border-color:rgba(255,255,255,.18);color:#fff">Фонарик</button><button class="icon-btn" data-action="qr:close" aria-label="Закрыть сканер" style="background:rgba(255,255,255,.12);border-color:rgba(255,255,255,.18);color:#fff">${icon('x')}</button></div>
    <div class="qr-view" data-action="qr:refocus" title="Коснитесь для фокусировки"><video id="qr-video" autoplay playsinline webkit-playsinline muted aria-label="Камера для сканирования QR-кода"></video><div class="qr-frame"></div></div>
    <div class="qr-bottom"><div data-qr-hint>Держите QR в рамке · поднесите ближе или дальше · при плохом свете включите фонарик</div><div><button class="btn" data-action="qr:close">Отмена</button></div></div>
  </div>`;
  // Focus/inert for real DOMs (same layer as openModal); guarded for harnesses.
  if (typeof document !== 'undefined' && typeof document.getElementById === 'function') {
    const app = document.getElementById('app');
    if (app && !S.locked) {
      app.setAttribute('inert', '');
      app.setAttribute('aria-hidden', 'true');
    }
    const active = document.activeElement;
    const root = $('#modal-root');
    if (active && active !== document.body && root && !root.contains(active)) modalPrevFocus = active;
    const target = root && root.querySelector('button:not([disabled]), [tabindex="0"]');
    if (target && typeof target.focus === 'function') {
      try { target.focus(); } catch { /* ignore */ }
    }
  }
  qrStop = false;
  qrBusy = 0;
  qrTorchOn = false;
  qrTorchBusy = false;
  qrCaps = {};
  qrTrack = null;
  qrOpen = true;
  qrResumePending = false;
  qrDetectorBroken = false;
  qrEmptyStreak = 0;
  qrSetHint(QR_HINT_DEFAULT);
  qrSetTorchButton();
  qrStartCamera(gen);
}

function qrSetHint(text) {
  try {
    if (typeof document !== 'undefined' && typeof document.querySelector === 'function') {
      const hint = document.querySelector('[data-qr-hint]');
      if (hint) hint.textContent = text;
    }
  } catch { /* ignore */ }
}

function qrSetTorchButton() {
  try {
    if (typeof document === 'undefined' || typeof document.querySelector !== 'function') return;
    const btn = document.querySelector('[data-action="qr:torch"]');
    if (!btn) return;
    btn.hidden = !qrTorchSupported(qrCaps);
    btn.setAttribute('aria-pressed', qrTorchOn ? 'true' : 'false');
    btn.textContent = qrTorchOn ? 'Выключить свет' : 'Фонарик';
  } catch { /* ignore */ }
}

function qrCleanupIfCurrent(stream) {
  if (!stream) return;
  if (qrStream === stream) { qrStopStream(); return; }
  try { stream.getTracks().forEach(t => { try { t.stop(); } catch { /* ignore */ } }); } catch { /* ignore */ }
}

async function qrStartCamera(gen) {
  let stream = null;
  try {
    stream = await qrOpenCameraStream();
    // Closed/suspended/reopened while the permission prompt or request was up:
    // never leak this stream.
    if (qrStop || !qrOpen || gen !== qrGen) { qrCleanupIfCurrent(stream); return; }
    const video = $('#qr-video');
    if (!video) { qrCleanupIfCurrent(stream); if (gen === qrGen) closeQrScanner(); return; }
    qrStream = stream;
    qrTrack = (stream.getVideoTracks && stream.getVideoTracks()[0]) || (stream.getTracks && stream.getTracks()[0]) || null;
    if (qrTrack) {
      try {
        const best = await qrApplyBestSettings(qrTrack);
        if (gen === qrGen && !qrStop && qrOpen && qrTrack) qrCaps = best.caps || {};
      } catch { /* capabilities optional */ }
    }
    if (qrStop || !qrOpen || gen !== qrGen) { qrCleanupIfCurrent(stream); return; }
    video.muted = true;
    try { video.playsInline = true; } catch { /* ignore */ }
    try { video.setAttribute('playsinline', ''); video.setAttribute('webkit-playsinline', ''); } catch { /* ignore */ }
    try { video.pause(); } catch { /* ignore */ }
    try { video.srcObject = qrStream; } catch { /* ignore */ }
    try { await video.play(); } catch (pe) {
      if (qrStop || !qrOpen || gen !== qrGen) { qrCleanupIfCurrent(stream); return; }
      // iOS may reject an early play(): qrLoop retries play() and waits for frames (no frozen frame).
    }
    if (qrStop || !qrOpen || gen !== qrGen) { qrCleanupIfCurrent(stream); return; }
    qrDetectorBroken = false;
    qrEmptyStreak = 0;
    qrDetector = await qrCreateDetector();
    if (qrStop || !qrOpen || gen !== qrGen) { qrCleanupIfCurrent(stream); return; }
    // OS/WebView revocation of the track (camera taken by another app, interruption):
    // stop the dead stream and reopen a fresh one instead of showing a frozen frame.
    try {
      if (qrTrack && typeof qrTrack.addEventListener === 'function') {
        qrTrack.addEventListener('ended', () => {
          if (qrOpen && !qrStop && qrStream === stream && gen === qrGen) { qrSuspendCamera(); qrResumeCamera(); }
        });
      }
    } catch { /* ignore */ }
    qrSetTorchButton();
    qrSetHint(QR_HINT_DEFAULT);
    qrLoop(gen);
  } catch (e) {
    qrCleanupIfCurrent(stream);
    if (gen !== qrGen || !qrOpen) return; // a newer scanner/suspend owns the state
    const msg = qrCameraErrorText(e);
    try { closeQrScanner(); } catch {}
    openModal(`<h3>Камера недоступна</h3><p>${msg}</p><p class="small muted">Подсказка: поднесите QR ближе или дальше, протрите объектив, включите свет. В приложении можно включить фонарик кнопкой вверху сканера.</p><div class="modal-actions"><button class="btn primary" data-action="modal:cancel">Понятно</button></div>`);
  }
}

// 5.79 R1: full camera stop when the app goes to background / window loses focus.
// Torch is switched off explicitly, tracks are stopped, video is paused and detached
// (srcObject=null), detector/loop invalidated; the QR modal stays open.
function qrSuspendCamera() {
  if (!qrOpen || qrResumePending) return;
  qrResumePending = true;
  qrStop = true;
  qrGen++;
  if (qrTimer != null) { clearTimeout(qrTimer); qrTimer = null; }
  qrStopStream();
  qrBusy = 0;
  qrSetTorchButton();
  qrSetHint(QR_HINT_SUSPENDED);
}

// 5.79 R1: fresh getUserMedia stream and playback after returning to foreground
// (fixes iOS/WebView frozen video frame and missed interrupts).
async function qrResumeCamera() {
  if (!qrOpen || !qrResumePending) return;
  if (typeof document !== 'undefined' && document.hidden) return;
  if (typeof document !== 'undefined' && typeof document.querySelector === 'function' && !document.querySelector('.qr-modal')) {
    qrOpen = false; qrResumePending = false; return;
  }
  qrResumePending = false;
  qrStop = false;
  qrBusy = 0;
  qrTorchOn = false;
  qrTorchBusy = false;
  qrCaps = {};
  qrDetectorBroken = false;
  qrEmptyStreak = 0;
  const gen = ++qrGen;
  qrSetTorchButton();
  qrSetHint(QR_HINT_RESUMING);
  return qrStartCamera(gen);
}

async function qrRefocus() {
  const track = qrTrack || (qrStream && qrStream.getVideoTracks ? qrStream.getVideoTracks()[0] : null);
  if (!track || !qrOpen) return;
  const hint = (typeof document !== 'undefined' && document.querySelector) ? document.querySelector('[data-qr-hint]') : null;
  const modes = qrCapList(qrCaps && qrCaps.focusMode);
  try {
    if (modes.includes('single-shot')) {
      const ok = await qrApplyAdvanced(track, { focusMode: 'single-shot' });
      if (hint) hint.textContent = ok ? 'Фокусировка… держите телефон ровно' : 'Фокус обновляется автоматически — держите QR в рамке';
      if (qrFocusTimer != null) clearTimeout(qrFocusTimer);
      const gen = qrGen;
      qrFocusTimer = setTimeout(() => {
        qrFocusTimer = null;
        if (gen !== qrGen || qrStop || !track) return;
        try { qrApplyAdvanced(track, { focusMode: 'continuous' }); } catch { /* ignore */ }
      }, 900);
    } else if (modes.includes('continuous')) {
      const ok = await qrApplyAdvanced(track, { focusMode: 'continuous' });
      if (hint) hint.textContent = ok ? 'Фокус обновлён — наведите QR в рамку' : 'Фокус обновляется автоматически — держите QR в рамке';
    } else if (hint) {
      hint.textContent = 'Держите телефон ровно · поднесите QR ближе или дальше';
    }
  } catch { /* ignore */ }
}

async function qrToggleTorch() {
  if (qrTorchBusy || !qrTrack || !qrTorchSupported(qrCaps) || !qrOpen) return;
  const track = qrTrack;
  const next = !qrTorchOn;
  qrTorchBusy = true;
  const ok = await qrApplyAdvanced(track, { torch: next });
  qrTorchBusy = false;
  if (!ok) { if (qrOpen && qrTrack === track) toast('Фонарик недоступен на этой камере', 'warn'); return; }
  if (!qrOpen || qrTrack !== track) {
    // Scanner closed/suspended while awaiting: never leave torch on a dead stream.
    if (next) { try { const p = track.applyConstraints({ advanced: [{ torch: false }] }); if (p && typeof p.catch === 'function') p.catch(() => {}); } catch { /* ignore */ } }
    return;
  }
  qrTorchOn = next;
  qrSetTorchButton();
}

async function qrLoop(gen) {
  if (qrStop || gen !== qrGen) return;
  if (typeof document !== 'undefined' && document.hidden) { qrSuspendCamera(); return; }
  const video = $('#qr-video');
  if (!video || !qrStream) return;
  // Recover from OS/Safari pausing the video without ending the track (no frozen frame).
  if (video.paused && video.srcObject) {
    try { const p = video.play(); if (p && typeof p.catch === 'function') p.catch(() => {}); } catch { /* ignore */ }
  }
  if (video.readyState >= 2 && !qrBusy) {
    qrBusy = gen;
    try {
      const text = await qrDecodeOnce(video, gen);
      if (qrBusy === gen) qrBusy = 0;
      if (gen !== qrGen || qrStop) return;
      if (text) {
        qrEmptyStreak = 0;
        closeQrScanner();
        await handleQrText(text);
        return;
      }
      qrEmptyStreak++;
    } catch { if (qrBusy === gen) qrBusy = 0; qrEmptyStreak++; }
  }
  if (gen !== qrGen || qrStop) return;
  const jsqrOnly = !qrDetector || qrDetectorBroken;
  const gap = (jsqrOnly && qrEmptyStreak >= QR_JSQR_IDLE_AFTER) ? QR_SCAN_GAP_IDLE_MS : QR_SCAN_GAP_MS;
  qrTimer = setTimeout(() => qrLoop(gen), gap);
}

function qrStopStream() {
  if (qrFocusTimer != null) { clearTimeout(qrFocusTimer); qrFocusTimer = null; }
  // Explicit torch off first (R1): backgrounding must not leave the flashlight on.
  if (qrTorchOn && qrTrack && qrTorchSupported(qrCaps)) {
    try { const p = qrTrack.applyConstraints({ advanced: [{ torch: false }] }); if (p && typeof p.catch === 'function') p.catch(() => {}); } catch { /* ignore */ }
  }
  try { if (qrStream && qrStream.getTracks) qrStream.getTracks().forEach(t => { try { t.stop(); } catch { /* ignore */ } }); } catch { /* ignore */ }
  qrStream = null;
  qrTrack = null;
  qrCaps = {};
  qrTorchOn = false;
  qrTorchBusy = false;
  qrDetector = null;
  let video = null;
  try { if (typeof document !== 'undefined' && typeof document.getElementById === 'function') video = document.getElementById('qr-video'); } catch { video = null; }
  if (video) {
    try { video.pause(); } catch { /* ignore */ }
    try { video.srcObject = null; } catch { /* ignore */ }
  }
}

function closeQrScanner() {
  qrOpen = false;
  qrResumePending = false;
  qrStop = true;
  qrGen++;
  if (qrTimer != null) { clearTimeout(qrTimer); qrTimer = null; }
  qrStopStream();
  qrBusy = 0;
  qrDetectorBroken = false;
  qrEmptyStreak = 0;
  const root = $('#modal-root');
  if (root?.querySelector('.qr-modal')) root.innerHTML = '';
  // The scanner takes over #modal-root directly (it is not in S.modal), so
  // every exit path - success, camera error/deny, cancel, Escape, reopen -
  // must release the inert/aria-hidden layer and restore focus, exactly like
  // closeModal. Guarded for unit harnesses that extract only this function.
  try { if (typeof deactivateModalLayer === 'function') deactivateModalLayer(); } catch {}
}

// 5.79 R1: lifecycle listeners (visibilitychange/pagehide/blur -> full stop;
// visible/pageshow/focus -> fresh stream if the QR scanner is still open).
function qrOnVisibilityChange() {
  if (typeof document !== 'undefined' && document.hidden) { qrSuspendCamera(); return; }
  return qrResumeCamera();
}
if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
  document.addEventListener('visibilitychange', qrOnVisibilityChange);
}
if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
  window.addEventListener('pagehide', () => { qrSuspendCamera(); });
  window.addEventListener('pageshow', () => qrResumeCamera());
  window.addEventListener('blur', () => { qrSuspendCamera(); });
  window.addEventListener('focus', () => qrResumeCamera());
}

/* === EVENTS_APPEND === */

/* ================= events ================= */
document.addEventListener('click', async e => {
  const target = e.target.closest('[data-action]');
  if (!target) return;
  // While a dialog is open only its own controls are clickable (inert covers
  // real browsers; this also guards synthetic/legacy clicks).
  const modalRoot = $('#modal-root');
  if (modalIsOpen() && modalRoot && !modalRoot.contains(target)) return;
  if (Date.now() < suppressAllClicksUntil) return;
  const action = target.dataset.action;
  // Under the PIN lock only the lock's own controls are allowed.
  if (S.locked && !String(action).startsWith('lock:')) return;
  // 5.47: no phone license gate for UI actions (HU checks its own license).
  // Single-flight: while a control command waits for the HU ACK/timeout all
  // control buttons are grey and synthetic/double clicks are ignored too.
  if (cmdFlight && isControlUiAction(action)) {
    toast('Команда уже выполняется — дождитесь ответа ГУ', 'warn');
    return;
  }
  // No live online car: control buttons are disabled; during 20 s signal
  // inertia visually active controls stay clickable (same availability as the
  // UI), while real command errors/ACK rejections are always shown below.
  if (isControlUiAction(action) && !isDemoMode()
      && !(typeof uiLinkLive === 'function' ? uiLinkLive(S.carState) : liveOnline(S.carState))) {
    toast('Машина не в сети или спит — команда недоступна', 'warn');
    return;
  }
  const key = target.dataset.key;
  const val = target.dataset.value;
  if (action.startsWith('quick:') && Date.now() < suppressQuickClicksUntil) return;
  // Stale engine snapshot after inertia: the quick button is disabled; a
  // synthetic click must not open the start confirmation either.
  if (action === 'quick:engine' && !(typeof uiStateFresh === 'function' ? uiStateFresh(S.carState) : engineStateFresh(S.carState))
      && !(typeof engineLastKnownRunning === 'function' ? engineLastKnownRunning(S.carState) : engineRunningIndication(S.carState))) {
    toast('Нет свежих данных о двигателе', 'warn');
    return;
  }
  hapticTap();

  if (action === 'modal:back') {
    // Backdrop click closes like Отмена, but only when the backdrop itself
    // (not some child without its own data-action) was clicked.
    if (e.target === target) {
      if (modalResolve) { modalResolve(false); modalResolve = null; }
      closeModal();
    }
    return;
  }
  if (action === 'modal:cancel') { if (modalResolve) { modalResolve(false); modalResolve = null; } closeModal(); return; }
  if (action === 'modal:confirm') { if (modalResolve) { modalResolve(true); modalResolve = null; } closeModal(); return; }
  if (action === 'ccconfirm:ok') { settleCommandConfirmOverlay(true); return; }
  if (action === 'ccconfirm:cancel') { settleCommandConfirmOverlay(false); return; }

  // 5.48: multi-car switcher (topbar car block / «Мои автомобили» modal).
  if (action === 'cars:open') { openCarsModal(); return; }
  if (action === 'cars:add') { closeModal(); navigate('pair'); return; }
  if (action === 'cars:pick') { await switchCar(target.dataset.key); return; }
  if (action === 'cars:remove') { await removeSavedCar(target.dataset.key); return; }

  // 5.53: 3D-авто (ленивый dynamic import three.js/GLB внутри car3d.js).
  if (action === 'car3d:open') { await openCar3DViewer(); return; }

  if (action.startsWith('nav:')) {
    const dest = action.slice(4);
    if (S.screen === 'pin' && dest === 'profile') { leavePinFlow(); return; }
    navigate(dest);
    return;
  }
  if (action === 'connect') {
    if (S.connected) await connectCar();
    else openServerDialog();
    return;
  }
  if (action === 'server:edit') { openServerDialog(); return; }
  if (action === 'server:save') { await saveServerDialog(); return; }
  if (action === 'refresh') {
    // Only a missing transport justifies (re)connecting. With a live manager
    // the refresh asks get_state over the SAME connection and waits for the ACK.
    if (!manager) {
      const ok = await connectCar();
      if (!ok) return;
    }
    const before = S.lastUpdate;
    const res = await requestCarState({ quiet: true });
    const got = S.lastUpdate > before;
    toast(got ? 'Состояние обновлено' : (res?.message || 'Автомобиль не ответил'), got ? 'ok' : 'warn');
    refreshWeather(false);
    scheduleRender();
    return;
  }

  if (action === 'auth:login') { await doLogin(); return; }
  if (action === 'auth:register') { await doRegister(); return; }
  if (action === 'auth:verify') { doVerify(); return; }
  if (action === 'auth:regback') { S.regStep = null; S.regPending = null; render(); return; }

  if (action === 'pair:scan') { openQrScanner(); return; }
  if (action === 'pair:manual') { handleManualPair(); return; }
  if (action === 'prov:apply') {
    const prov = S.pendingProvision;
    if (!prov) { toast('Нет ссылки активации для применения', 'warn'); return; }
    await importProvision(prov, { confirmed: true });
    return;
  }
  if (action === 'prov:cancel') {
    S.pendingProvision = null;
    S.provisionError = '';
    if (S.car && !S.car.demo) navigate('home'); else render();
    return;
  }
  if (action === 'activate:hu') { runHuActivationViaPhone(); return; }
  if (action === 'activate:pair') { navigate('pair'); return; }
  if (action === 'ble:toggle') {
    S.btKey[key] = !S.btKey[key];
    save();
    render();
    return;
  }
  if (action === 'ble:test') { await testBle(); return; }
  if (action === 'ble:scan') { await scanBleDevices(); return; }
  if (action === 'ble:pick') {
    const address = String(target?.dataset?.address || '');
    if (address && S.car) { S.car.bleDeviceAddress = address; save(); }
    await testBle();
    return;
  }
  if (action === 'engine:minutes') {
    const m = Number(target.dataset.minutes);
    if (Number.isFinite(m)) {
      S.settings.engineMinutes = clampEngineMinutes(m);
      save();
      render();
    }
    return;
  }
  if (action === 'ble:skip') {
    // PIN is an optional app-entry lock, never a boot gate.
    navigate('home');
    connectCar();
    return;
  }
  if (action === 'pin:key') { await handlePinKey(String(key)); return; }
  if (action === 'pin:back') { S.pinEntry = S.pinEntry.slice(0, -1); render(); return; }
  if (action === 'pin:clear') { S.pinEntry = ''; render(); return; }
  if (action === 'pin:demo') {
    S.pinSalt = randomHex(16);
    pinHash('123456', S.pinSalt).then(h => {
      S.pinHash = h; S.pinLock = true; S.pinAfter = null; save(); toast('Демо PIN: 123456', 'ok'); leavePinFlow();
    }).catch(e => toast('Не удалось создать PIN: ' + (e?.message || e), 'bad'));
    return;
  }
  if (action === 'pinmodal:key') { await handlePinModalKey(String(key)); return; }
  if (action === 'pinmodal:back') { pinModalValue = pinModalValue.slice(0, -1); updatePinModal(); return; }
  if (action === 'pinmodal:clear') { pinModalValue = ''; updatePinModal(); return; }
  if (action === 'pinmodal:forgot') {
    closeModal();
    if (pinLockEnabled()) {
      showLock();
      S.lockForgot = true;
      renderLockOverlay();
      setTimeout(() => $('#lock-secret')?.focus(), 30);
    } else {
      toast('PIN-защита выключена. Задайте новый PIN в профиле.', 'warn');
    }
    return;
  }

  if (action === 'quick:climate') { navigate('climate'); return; }

  // «Найти» opens a chooser (signal / geolocation); quick:find must not run
  // the old swipe+find_car path directly.
  if (action === 'quick:find') { openFindChooser(); return; }
  if (action === 'quick:windows') { openWindowsModal(); return; }
  if (action === 'quick:engine') { await quickEngine(); return; }
  if (action === 'quick:sunroof') { await quickSunroof(); return; }
  if (action === 'enginem:minutes') {
    const m = Number(target.dataset.minutes);
    if (Number.isFinite(m)) { engineStartPick = clampEngineMinutes(m); renderEngineStartModal(); }
    return;
  }
  if (action === 'enginem:manual') { closeModal(); openManualSection('Окна и двигатель'); return; }
  if (action === 'sunroofm:apply') { await applySunroofModal(); return; }
  if (action === 'enginem:start') { await engineStartChosen(); return; }
  if (action.startsWith('winm:')) { await handleWindowModalAction(action.slice(5)); return; }
  if (action === 'find:signal') { await findSignal(); return; }
  if (action === 'find:geo') { openGeoModal(); return; }
  if (action === 'geo:refresh') { await requestCarState(); return; }
  if (action === 'geo:copy') {
    const text = geoCopyText();
    if (!text) { toast('Координат автомобиля нет', 'warn'); return; }
    copyText(text);
    return;
  }
  if (action === 'geo:map') {
    const url = geoMapUrl();
    if (!url) { toast('Координат автомобиля нет', 'warn'); return; }
    try { window.open(url, '_blank', 'noopener'); } catch { toast('Не удалось открыть карту', 'warn'); }
    return;
  }

  if (action.startsWith('quick:') && quickNeedsConfirm(action)) {
    const titles = {
      'quick:lock': 'Открыть автомобиль',
      'quick:trunk': 'Открыть багажник',
      'quick:find': 'Найти автомобиль',
    };
    const ok = await swipeConfirm(titles[action] || 'Подтверждение', 'Подтвердите действие.');
    if (!ok) return;
  }

  if (action === 'quick:lock') { await quickLock(); return; }
  if (action === 'quick:trunk') { await quickTrunk(); return; }
  if (action === 'quick:find') { await quickFind(); return; }
  if (action === 'weather:refresh') { await refreshWeather(true); return; }
  if (action === 'holdmode:set') { await applyHoldMode(target.dataset.mode); return; }

  if (action === 'cmd:engine.start') {
    if (!(typeof uiStateFresh === 'function' ? uiStateFresh(S.carState) : engineStateFresh(S.carState))) { toast('Нет свежих данных о двигателе', 'warn'); return; }
    if (engineRunningIndication(S.carState)) { toast('Двигатель уже работает', 'warn'); return; }
    if (engineStartPending(S.carState)) { toast('Ожидание подтверждения ГУ: запуск уже отправлен', 'warn'); return; }
    const ok = await swipeConfirm('Запустить двигатель', 'Подтвердите запуск двигателя.');
    if (!ok) return;
  }

  if (action.startsWith('cmd:')) {
    const cmd = action.slice(4);
    let params = {};
    if (cmd === 'trunk_toggle') params = { open: trunkIsOpen(S.carState) === false };
    if (cmd === 'mirrors_fold') params = { fold: !S.carState.mirrors_folded };
    if (cmd === 'steering_heat') params = { on: !S.carState.steering_heat_on };
    if (cmd === 'engine.start') {
      const minutes = engineMinutesSetting();
      params = { minutes, temp: 22 };
    }
    const r = await runWithPin(cmd, params, target.dataset.label || cmd);
    if (r?.confirmed === true && r?.ok === true && r?.pending !== true) {
      if (cmd === 'trunk_toggle') setTrunkAsserted(!!params.open);
      else if (cmd === 'trunk_open') setTrunkAsserted(true);
      else if (cmd === 'trunk_close') setTrunkAsserted(false);
    }
    return;
  }
  if (action.startsWith('cmdset:')) {
    const cmd = action.slice(7);
    let params = {};
    try { params = JSON.parse(target.dataset.params || '{}'); } catch { params = {}; }
    const r = await runWithPin(cmd, params, target.dataset.label || cmd);
    if (r?.confirmed === true && r?.ok === true && r?.pending !== true) {
      if (cmd === 'trunk_open' || cmd === 'trunk_close' || cmd === 'trunk_toggle') {
        setTrunkAsserted(cmd === 'trunk_open' ? true : cmd === 'trunk_close' ? false : !!params.open);
      }
    }
    return;
  }
  if (action.startsWith('climate:')) {
    await handleClimateAction(action.slice(8), target);
    return;
  }
  if (action.startsWith('win:')) {
    await handleWindowAction(action.slice(4), target);
    return;
  }
  if (action === 'settings:autotheme') {
    if (S.settings.theme === 'auto') {
      S.settings.theme = matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    } else {
      S.settings.theme = 'auto';
    }
    save();
    applyTheme();
    render();
    return;
  }
  if (action === 'settings:theme') {
    S.settings.theme = target.dataset.theme === 'dark' ? 'dark' : 'light';
    save();
    applyTheme();
    render();
    return;
  }
  if (action === 'feature:toggle') {
    const key = target.dataset.key;
    if (key) {
      S.settings.features[key] = !featureEnabled(S.settings, key);
      save();
      render();
    }
    return;
  }
  if (action === 'settings:vibrate') { S.settings.vibration = !S.settings.vibration; if (S.settings.vibration) haptic(8); save(); render(); return; }
  if (action === 'settings:autoconnect') { S.settings.autoConnect = !S.settings.autoConnect; save(); render(); return; }
  if (action === 'settings:autowake') { S.settings.autoWake = !S.settings.autoWake; save(); render(); return; }
  if (action === 'settings:remotedebug') {
    S.settings.remoteDebug = S.settings.remoteDebug !== true;
    save();
    render();
    return;
  }
  if (action === 'battery:mode') {
    const cur = batteryCalNormalize(S.settings.battery);
    S.settings.battery = { mode: target?.dataset?.mode === 'terminals' ? 'terminals' : 'raw', offset: cur.offset };
    save();
    try { pushBatteryCtxNow('battery_cal'); } catch {}
    render();
    return;
  }
  if (action === 'battery:calibrate') {
    const res = batteryCalibrate($('#set-batt-terminal')?.value || '', S.carState || {});
    if (!res.ok) {
      const msg = res.reason === 'no_raw'
        ? 'Нет данных о напряжении T-Box — поправка не рассчитана'
        : res.reason === 'range'
          ? 'Напряжение на клеммах: от 6 до 20 В'
          : 'Введите напряжение с точностью до 0,1 В, например 12.4';
      toast(msg, 'warn');
      return;
    }
    S.settings.battery = { mode: 'terminals', offset: res.offset };
    save();
    try { pushBatteryCtxNow('battery_cal'); } catch {}
    toast(`Поправка АКБ: ${res.offset >= 0 ? '+' : ''}${Number(res.offset).toFixed(1)} В`, 'ok');
    render();
    return;
  }
  if (action === 'battery:wakemin') {
    const res = tboxWakeMinParse($('#set-batt-wakemin')?.value || '');
    if (!res.ok) {
      toast(res.reason === 'range' ? 'Порог пробуждения: от 6 до 20 В' : 'Введите порог с точностью до 0,1 В, например 11.9', 'warn');
      return;
    }
    S.settings.tboxWakeMinV = res.value;
    S.settings.tboxWakeMinSyncPending = true;
    save();
    toast(`Порог пробуждения T-Box: ${res.value.toFixed(1)} В`, 'ok');
    render();
    // Explicit owner edit: HU syncs it to backend config (last explicit edit wins).
    try { pushBatteryCtxNow('battery_wakemin'); } catch {}
    return;
  }
  if (action === 'security:rolling') {
    const on = !rollingEnabled();
    S.settings.security = { ...(S.settings.security || {}), rollingCodes: on };
    save();
    const result = await applySecurityMode('rolling');
    // Any refusal (terminal or immediate error): roll the setting back to the
    // actual gate state instead of leaving the UI toggle out of sync.
    if (result.terminal === true || result.ok === false) {
      const gate = rollingGate();
      let actual = false;
      try {
        actual = gate && typeof gate.isRollingEnabled === 'function'
          ? !!gate.isRollingEnabled() : !!(gate && gate.enabled === true);
        if (gate && gate._disablePending && typeof gate.isDisablePending === 'function' && gate.isDisablePending()) actual = false;
        else if (gate && gate._blocked && gate._blocked.code === 'ROLLING_REENABLE_PENDING') actual = false;
      } catch { actual = false; }
      S.settings.security = { ...(S.settings.security || {}), rollingCodes: actual };
      save();
    }
    const tail = result.ok === false
      ? ` · не применено: ${result.message || 'ГУ отклонил'}`
      : result.message ? ` · ${result.message}` : '';
    addMessage({ action: 'security', ok: result.confirmed === true ? true : result.ok === false ? false : null, message: `Rolling-коды: ${on ? 'включены' : 'отключены'}${tail}`, direction: 'out' });
    toastSecurityMode(result);
    render();
    return;
  }
  if (action === 'security:twophase') {
    const on = !twoPhaseEnabled();
    S.settings.security = { ...(S.settings.security || {}), twoPhaseConfirm: on };
    save();
    const result = await applySecurityMode('twophase');
    if (result.terminal === true || result.ok === false) {
      const gate = rollingGate();
      const actual = !!(gate && gate.confirmMode === true);
      S.settings.security = { ...(S.settings.security || {}), twoPhaseConfirm: actual };
      save();
    }
    addMessage({ action: 'security', ok: result.confirmed === true ? true : result.ok === false ? false : null, message: `Двухфазное подтверждение: ${on ? 'включено' : 'выключено'}${result.message ? ' · ' + result.message : ''}`, direction: 'out' });
    toastSecurityMode(result);
    render();
    return;
  }
  if (action === 'brokers:feed-check') {
    if (brokerFeedBusy) return;
    if (isDemoMode()) { toast('В ДЕМО-режиме проверка брокеров недоступна', 'warn'); return; }
    if (typeof navigator !== 'undefined' && navigator.onLine === false) { toast('Нет сети: проверка брокеров недоступна', 'warn'); return; }
    brokerFeedBusy = true;
    render();
    let res = null;
    let msg = null;
    try {
      const feedUrls = brokerFeedState()?.urls || [];
      if (feedUrls.length) {
        res = await requestBrokerFeedRefresh({ force: true });
        msg = brokerFeedCheckMessage(res);
      } else {
        // No signed-feed URL configured: automatically probe public TLS/WSS
        // brokers and apply the reachable ones (no URL/hosting required).
        const listForFeed = () => (typeof window !== 'undefined' && window.BrokerManager?.getBrokers
          ? window.BrokerManager.getBrokers() : brokerItems());
        res = await discoverAndApplyBrokers({
          getBrokersImpl: listForFeed,
          getPinnedBrokerImpl: () => (preferredBrokerItem() && brokerIsPinned() ? preferredBrokerItem() : null),
        });
        if (res && res.ok) {
          msg = {
            text: res.applied
              ? `Проверено брокеров: доступно ${res.reachable} из ${res.checked}; список обновлён`
              : `Проверено брокеров: доступно ${res.reachable} из ${res.checked}; список актуален`,
            type: 'ok',
            applied: !!res.applied,
          };
        } else {
          msg = { text: 'Не удалось проверить брокеров: ' + ((res && res.error) || 'нет доступных'), type: 'warn', applied: false };
        }
      }
    } catch (e) {
      msg = { text: 'Не удалось проверить брокеров: ' + (e?.message || e), type: 'warn', applied: false };
    } finally { brokerFeedBusy = false; }
    toast(msg.text, msg.type);
    if (msg.applied) {
      // Explicit user action: a pause left by a trimmed QR no longer applies.
      setBrokerSyncPaused(false);
      // The brokers 'list' event already refreshed the running transport;
      // restart it (or resend broker_sync) when a connection exists.
      const t = currentMqttTransport();
      if (t && typeof t._onBrokerFeedResult === 'function') t._onBrokerFeedResult(res);
    }
    render();
    return;
  }
  if (action === 'broker:reset-presets') {
    const bm = brokerManager();
    if (!bm || typeof bm.resetToDefaults !== 'function') { toast('Сброс списка недоступен в этой сборке', 'warn'); return; }
    const ok = await confirmDialog('Сбросить список брокеров?',
      'Будет восстановлен встроенный список брокеров. Карантин недоверенных брокеров сохранится.',
      'Сбросить', true);
    if (!ok) return;
    bm.resetToDefaults();
    setBrokerSyncPaused(false);
    toast('Список брокеров сброшен к встроенному', 'ok');
    render();
    return;
  }
  if (action === 'broker:select') {
    await selectBrokerManually(key || '', target.dataset.host || '');
    return;
  }
  if (action === 'broker:auto') {
    // Checkbox: label forwarding may deliver the click twice, the value guard
    // makes the second one a no-op.
    const input = target.matches?.('input') ? target : target.querySelector?.('input');
    const want = input ? !!input.checked : !autoBrokerSelectEnabled();
    if (want !== autoBrokerSelectEnabled()) setAutoBrokerSelectSetting(want);
    return;
  }
  if (action === 'security:reconnect-device') {
    const gate = rollingGate();
    if (!gate) { toast('Rolling-коды недоступны', 'warn'); return; }
    const devInfo = rollingDeviceInfo();
    const t = currentMqttTransport();
    let cleared = false;
    // Revoked on HU: lift the revocation with rolling_unblock BEFORE retrying
    // provisioning (a local-only unblock would just get device_revoked again).
    if (devInfo.revoked && gate.deviceId) {
      if (!manager || !S.connected) {
        if (t && typeof t.queueResetSecurity === 'function') {
          t.queueResetSecurity({ needUnblock: true, device: gate.deviceId });
          try { gate._clearDeviceRevoked?.('ui_queued_unblock'); } catch { /* ignore */ }
          toast('Нет связи: разблокировка будет запрошена при подключении', 'warn');
        } else {
          toast('Нет связи с ГУ: подключитесь, чтобы разблокировать устройство', 'warn');
        }
        render();
        return;
      }
      if (t && typeof t.sendRollingUnblock === 'function') {
        let ur = null;
        try { ur = await t.sendRollingUnblock(gate.deviceId); } catch { ur = null; }
        if (!(ur && (ur.confirmed === true || ur.ok === true))) {
          if (t && typeof t.queueResetSecurity === 'function') {
            t.queueResetSecurity({ needUnblock: true, device: gate.deviceId });
          }
          addMessage({ action: 'security', ok: null, message: 'ГУ не подтвердил разблокировку устройства: запрос будет повторён', direction: 'out' });
          toast('ГУ не подтвердил разблокировку устройства; повторю при связи', 'warn');
          render();
          return;
        }
        cleared = typeof gate._clearDeviceRevoked === 'function' && gate._clearDeviceRevoked('unblock_ack') === true;
        addMessage({ action: 'security', ok: true, message: 'Устройство разблокировано на ГУ', direction: 'out' });
        toast('Устройство разблокировано на ГУ', 'ok');
      }
    }
    // Never reset the floor cap (prepareRenew force) without a live channel:
    // the packet would be dropped and the stuck warning/button would vanish.
    if (!manager || !S.connected) {
      toast('Нет связи с ГУ: подключитесь, чтобы запросить обновление кодов', 'warn');
      render();
      return;
    }
    if (!cleared) {
      try { cleared = typeof gate._clearDeviceRevoked === 'function' && gate._clearDeviceRevoked('ui') === true; } catch {}
    }
    let pkt = null;
    try { pkt = gate.prepareRenew ? gate.prepareRenew({ force: true }) : null; } catch {}
    if (!pkt && !rollingEnabled() && typeof gate.setRollingEnabled === 'function') {
      let res = null;
      try { res = gate.setRollingEnabled(true); } catch {}
      if (res && res.rolling_renew) pkt = res.rolling_renew;
      if (res && res.enabled) {
        S.settings.security = { ...(S.settings.security || {}), rollingCodes: true };
        save();
        // set_security must be sent before provisioning (HU rejects rolling_renew while off).
        try { await applySecurityMode('rolling'); } catch { /* ignore */ }
      }
    }
    if (pkt) {
      // Prefer the transport provisioning path: it sets
      // _rollingProvisionReqId + markRenewSent(reqId), so a lost or
      // bad_epoch ACK is retried instead of leaving pendingRenew forever.
      let provisioned = false;
      if (t && typeof t._maybeProvisionRolling === 'function') {
        // manual=true: a user retry may reset the floor cap once, and a null
        // packet must report "not sent" so the fallback below publishes it.
        try { provisioned = t._maybeProvisionRolling(true, 0, true) === true; } catch { provisioned = false; }
      }
      if (!provisioned && typeof manager.send === 'function') {
        const reqId = uid();
        try { gate.markRenewSent?.(reqId); } catch { /* ignore */ }
        try { await manager.send(pkt.cmd, pkt.params, reqId); } catch { /* the transport retries */ }
      }
    }
    addMessage({ action: 'security', ok: null, message: cleared ? 'Локальная блокировка снята: запрошено обновление rolling-кодов' : 'Запрошено обновление rolling-кодов', direction: 'out' });
    toast(cleared ? 'Блокировка снята; обновление кодов запрошено' : 'Обновление кодов запрошено', 'ok');
    render();
    return;
  }
  if (action === 'security:reset-rolling') { await resetRollingFromPhone(); return; }
  if (action === 'security:hu-disable-rolling') { await disableRollingOnHuFromUi(); return; }
  if (action === 'security:rotate-codes') { await rotateRollingFromUi(); return; }
  if (action === 'cmd:retry') {
    const c = S.lastCommand;
    if (!c) { try { __ccLogApp('cmd', 'retry', { ok: false, reason: 'no_last_command' }); } catch { /* logging only */ } toast('Нет команды для повтора', 'warn'); return; }
    const at = Number(c.at || c.ts || 0);
    if (!at || Date.now() - at > COMMAND_RETRY_TTL_MS) {
      // The req_id/rolling token is expired: resending it would only hang.
      try { __ccLogApp('cmd', 'retry', { ok: false, reason: 'ttl_expired', action: c.action, req_id: c.reqId, age_ms: at ? Date.now() - at : null, ttl_ms: COMMAND_RETRY_TTL_MS }); } catch { /* logging only */ }
      S.lastCommand = null;
      toast('Команда устарела: повтор не отправлен', 'warn');
      render();
      return;
    }
    if (c.action === 'engine.start' && engineRunningIndication(S.carState)) {
      // The engine is already running: never resend engine.start on retry.
      try { __ccLogApp('cmd', 'retry', { ok: false, reason: 'engine_already_running', action: c.action, req_id: c.reqId }); } catch { /* logging only */ }
      S.lastCommand = null;
      toast('Двигатель уже работает', 'warn');
      render();
      return;
    }
    try { __ccLogApp('cmd', 'retry', { ok: true, action: c.action, req_id: c.reqId, params: c.params, age_ms: Date.now() - at, ttl_ms: COMMAND_RETRY_TTL_MS, prev_confirmed: !!c.confirmed, prev_pending: !!c.pending }); } catch { /* logging only */ }
    await doSend(c.action, c.params, { reqId: c.reqId });
    return;
  }
  if (action === 'logs:export') {
    try {
      if (typeof CCLog !== 'undefined' && CCLog && typeof CCLog.exportViaBridge === 'function') {
        const res = CCLog.exportViaBridge();
        if (res && res.ok) {
          toast(res.method === 'native' ? ('Логи сохранены: ' + (res.path || res.name || '')) : ('Логи скачаны: ' + (res.filename || '')), 'ok');
        } else {
          toast('Не удалось экспортировать логи: ' + ((res && res.error) || 'нет доступа'), 'warn');
        }
      } else {
        toast('Логгер недоступен', 'warn');
      }
    } catch (e) { toast('Не удалось экспортировать логи', 'warn'); }
    return;
  }
  if (action === 'logs:upload') {
    if (S.logUploadBusy) { toast('Лог уже отправляется…', 'warn'); return; }
    const nativeLogBridge = (typeof window !== 'undefined' && window.AndroidNotify) || null;
    if (!nativeLogBridge || typeof nativeLogBridge.uploadLogs !== 'function'
        || typeof CCLog === 'undefined' || !CCLog || typeof CCLog.uploadViaBridge !== 'function') {
      toast('Отправка лога в интернет доступна только в приложении', 'warn');
      return;
    }
    S.logUploadBusy = true;
    S.logUploadUrl = '';
    openModal(`<h3>Отправка лога в интернет</h3>
      <div id="log-up-body" class="card-sub">Загрузка лога…</div>
      <div class="modal-actions"><button class="btn ghost" data-action="modal:cancel">Закрыть</button></div>`);
    try {
      const res = await CCLog.uploadViaBridge();
      if (res && res.ok && res.url) {
        S.logUploadUrl = String(res.url);
        try { CCLog.log('logs', 'uploaded', { url: S.logUploadUrl, bytes: res.bytes || 0, host: res.host || '', raw_bytes: res.raw_bytes || 0, files: res.files || 0 }); } catch { /* logging only */ }
        const body = document.getElementById('log-up-body');
        if (body) {
          const kb = res.bytes ? Math.round(Number(res.bytes) / 1024) + ' КБ' : '';
          body.innerHTML = `<div class="bold">Лог отправлен</div>
            <div class="small muted" style="margin-top:6px">Ссылка для чата:</div>
            <div class="card flat" style="margin-top:8px;word-break:break-all;user-select:text;-webkit-user-select:text"><span style="font-size:12px">${esc(S.logUploadUrl)}</span></div>
            <div class="row" style="margin-top:8px;gap:8px"><button class="btn soft sm" data-action="logup:copy">${icon('copy')} Копировать ссылку</button></div>
            ${kb ? `<div class="tiny muted" style="margin-top:6px">${esc(kb)}</div>` : ''}`;
        }
        copyText(S.logUploadUrl);
      } else {
        const msg = String(res && res.error || 'ошибка сети');
        try { CCLog.log('logs', 'upload_failed', { error: msg }); } catch { /* logging only */ }
        const body = document.getElementById('log-up-body');
        if (body) body.innerHTML = `<div class="bold" style="color:var(--danger)">Не удалось отправить лог</div><div class="small muted" style="margin-top:6px">${esc(msg)}</div><div class="small muted" style="margin-top:8px">Или используйте «Экспорт».</div>`;
      }
    } catch (e) {
      const msg = String(e && e.message || e || 'ошибка');
      try { CCLog.log('logs', 'upload_failed', { error: msg }); } catch { /* logging only */ }
      const body = document.getElementById('log-up-body');
      if (body) body.innerHTML = `<div class="bold" style="color:var(--danger)">Не удалось отправить лог</div><div class="small muted" style="margin-top:6px">${esc(msg)}</div>`;
    } finally {
      S.logUploadBusy = false;
    }
    return;
  }
  if (action === 'logup:copy') {
    if (S.logUploadUrl) copyText(S.logUploadUrl);
    else toast('Ссылки пока нет', 'warn');
    return;
  }
  if (action === 'settings:autoclimate') {
    toggleAutoClimateSetting();
    return;
  }
  if (action === 'demo:toggle') {
    if (S.car?.demo || S.demo) await exitDemo();
    else await startDemo();
    return;
  }
  if (action === 'settings:save') { await saveSettings(false); return; }
  if (action === 'settings:sim-save') {
    const num = ($('#set-sim-number')?.value || '').trim();
    if (!S.car) { toast('Сначала создайте подключение', 'bad'); return; }
    S.car.simNumber = num;
    S.carState = { ...(S.carState || {}), sim_number: num };
    save();
    if (manager && S.connected) {
      try {
        const res = await manager.send('set_sim_number', { number: num });
        if (res?.ok === false) toast(res?.message || 'ГУ не сохранил номер', 'bad');
        else if (res?.confirmed) toast('Номер SIM сохранён на ГУ', 'ok');
        else toast('Номер SIM отправлен, ждём подтверждения ГУ', 'warn');
      } catch (e) { toast('Сохранено локально; ГУ не ответил', 'warn'); }
    } else {
      toast('Номер SIM сохранён локально', 'ok');
    }
    render();
    return;
  }
  if (action === 'settings:create') { await saveSettings(true); return; }
  if (action === 'settings:connect') { await saveSettings(true); return; }
  if (action === 'settings:disconnect') { await disconnectCar(); toast('Соединение закрыто'); return; }
  if (action === 'car:edit') { navigate('settings'); return; }
  if (action === 'wake:hu') { await wakeHuManual(); return; }
  if (action === 'security:rearm') { await rearmBrokerConnection(); return; }
  if (action === 'security:reset') { await resetSecurityManually(); return; }
  if (action === 'ota:send') {
    const url = ($('#ota-url')?.value || '').trim();
    const sha = ($('#ota-sha')?.value || '').trim().toLowerCase();
    if (!/^https:\/\//i.test(url)) { toast('Введите https-ссылку на APK', 'bad'); return; }
    if (!/^[0-9a-f]{64}$/.test(sha)) { toast('SHA-256 обязателен: 64 hex-символа', 'bad'); return; }
    if (!isDemoMode()) { S.settings.otaUrl = url; save(); }
    await doSend('ota_update', { url, sha256: sha });
    return;
  }
  if (action === 'cam:open') { openCameraChooser(); return; }
  if (action === 'cam:new') { openCameraViewer(); return; }
  if (action === 'cam:last') { openCameraViewer({ last: true }); return; }
  if (action === 'cam:retry') { camRetryReset(); camCtl?.retry()?.catch?.(() => {}); return; }
  if (action === 'cam:save') { camCtl?.save(); return; }
  if (action === 'cam:full') { camCtl?.toggleZoom(); return; }
  if (action === 'term:run') {
    if (S.settings.remoteDebug !== true) { toast('Терминал ГУ скрыт: включите «Удалённую отладку» в «Настройках»', 'warn'); return; }
    if (!manager || !S.connected) { toast('Нет соединения с ГУ', 'bad'); return; }
    const cmd = ($('#term-cmd')?.value || '').trim();
    if (!cmd) { toast('Введите команду', 'bad'); return; }
    if (!isDemoMode()) { S.settings.termCmd = cmd; save(); }
    openModal(`<h3>Терминал ГУ</h3><div class="small muted">Выполняется…</div>`);
    try {
      const res = await manager.send('root_exec', { cmd, timeout: 30 });
      const out = res?.output || res?.error || res?.message || JSON.stringify(res);
      openModal(`<h3>Терминал ГУ</h3>
        <div class="small muted" style="margin-bottom:8px">rc=${esc(res?.rc ?? '?')} · route=${esc(res?.route || '')} · ${res?.ok ? 'OK' : 'ERROR'}</div>
        <pre style="white-space:pre-wrap;word-break:break-all;font-family:ui-monospace,Consolas,monospace;font-size:12px;max-height:55vh;overflow:auto;background:var(--inset);padding:10px;border-radius:12px">${esc(String(out).slice(0, 12000))}</pre>
        <div class="modal-actions"><button class="btn ghost" data-action="modal:cancel">Закрыть</button></div>`);
    } catch (e) {
      openModal(`<h3>Терминал ГУ</h3><div class="card-sub">${esc(e.message || 'Ошибка')}</div>
        <div class="modal-actions"><button class="btn ghost" data-action="modal:cancel">Закрыть</button></div>`);
    }
    return;
  }
  if (action === 'term:diag') {
    if (S.settings.remoteDebug !== true) { toast('Диагностика ГУ скрыта: включите «Удалённую отладку» в «Настройках»', 'warn'); return; }
    if (!manager || !S.connected) { toast('Нет соединения с ГУ', 'bad'); return; }
    try {
      const res = await manager.send('diag', {});
      openModal(`<h3>Диагностика ГУ</h3>
        <pre style="white-space:pre-wrap;word-break:break-all;font-family:ui-monospace,Consolas,monospace;font-size:12px;max-height:55vh;overflow:auto;background:var(--inset);padding:10px;border-radius:12px">${esc(JSON.stringify(res, null, 2).slice(0, 12000))}</pre>
        <div class="modal-actions"><button class="btn ghost" data-action="modal:cancel">Закрыть</button></div>`);
    } catch (e) { toast(e.message || 'Ошибка', 'bad'); }
    return;
  }
  if (action === 'ota:status') {
    if (!manager || !S.connected) { toast('Нет соединения с ГУ', 'bad'); return; }
    try {
      const res = await manager.send('ota_status', {});
      const logText = String(res?.log || res?.message || 'Лог пуст');
      openModal(`<h3>Лог OTA</h3>
        <pre style="white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,Consolas,monospace;font-size:12px;max-height:55vh;overflow:auto;background:var(--inset);padding:10px;border-radius:12px">${esc(logText.slice(-20000))}</pre>
        <div class="modal-actions"><button class="btn soft" data-action="ota:log-copy" data-payload="${esc(logText.slice(-20000))}">Копировать</button><button class="btn ghost" data-action="modal:cancel">Закрыть</button></div>`);
    } catch (e) { toast(e.message || 'Ошибка', 'bad'); }
    return;
  }
  if (action === 'ota:log-copy') { copyText(target.dataset.payload || ''); return; }
  if (action === 'channel:copy') { copyText(S.car?.channelId || ''); return; }
  if (action === 'profile:logout') { await logout(); return; }
  if (action === 'profile:pintoggle') { await togglePinLock(); return; }
  if (action === 'profile:pinset') { await changePin(); return; }
  if (action === 'lock:key') { await handleLockKey(String(key)); return; }
  if (action === 'lock:back') { S.lockEntry = S.lockEntry.slice(0, -1); renderLockOverlay(); return; }
  if (action === 'lock:clear') { S.lockEntry = ''; renderLockOverlay(); return; }
  if (action === 'lock:forgot') { S.lockForgot = true; S.lockForgotError = ''; S.lockDemoResetArmed = false; renderLockOverlay(); setTimeout(() => $('#lock-secret')?.focus(), 30); return; }
  if (action === 'lock:forgot-cancel') { S.lockForgot = false; S.lockForgotError = ''; S.lockDemoResetArmed = false; renderLockOverlay(); return; }
  if (action === 'lock:forgot-submit') { await unlockWithChannelSecret($('#lock-secret')?.value || ''); return; }
  if (action === 'profile:unbind') {
    await unbindCar(); return;
  }
  if (action === 'car:edit') { navigate('settings'); return; }
  if (action === 'messages:read') { S.lastMessagesRead = Date.now(); save(); render(); return; }
  if (action === 'messages:clear') { S.messages = []; S.lastMessagesRead = Date.now(); save(); render(); return; }
  if (action === 'diagnostics:run') { await runDiagnostics(); return; }
  if (action === 'diagnostics:copy') { copyText(JSON.stringify(S.carState, null, 2)); return; }
  if (action === 'transfer:generate') { generateTransfer(); return; }
  if (action === 'transfer:copy') { copyText(S.transfer?.code || ''); return; }
  if (action === 'manual:toggle') { toggleManualAccordion(target.closest('.acc')); return; }
  if (action === 'qr:refocus') { qrRefocus(); return; }
  if (action === 'qr:torch') { qrToggleTorch(); return; }
  if (action === 'qr:close') { closeQrScanner(); deactivateModalLayer(); return; }
});

document.addEventListener('change', e => {
  const t = e.target;
  if (t.id === 'qr-file') { scanImage(t.files?.[0]); t.value = ''; return; }
  if (t.id === 'set-type') {
    const mode = t.value;
    document.querySelectorAll('[data-transport-block]').forEach(el => {
      const block = el.dataset.transportBlock;
      const show = block === mode || (mode === 'auto' && (block === 'mqtt' || block === 'http'));
      el.style.display = show ? '' : 'none';
    });
    const hint = document.getElementById('transport-hint');
    if (hint) hint.textContent = transportHint(mode);
    return;
  }
  if (t.id === 'schedule-time') { S.schedule.time = t.value || '07:30'; save(); }
  if (t.id === 'schedule-temp') { S.schedule.temp = Number(t.value); }
});

/* Range inputs live-update their percent label. */
document.addEventListener('input', e => {
  if (e.target.matches('[data-range]')) {
    e.target.dataset.unknown = '';
    const out = document.getElementById(e.target.id + '-out');
    if (out) out.textContent = e.target.value + '%';
  }
});

document.addEventListener('keydown', async e => {
  if (S.locked) {
    if (S.lockForgot) {
      if (e.key === 'Enter') { await unlockWithChannelSecret($('#lock-secret')?.value || ''); e.preventDefault(); }
      else if (e.key === 'Escape') { S.lockForgot = false; S.lockForgotError = ''; renderLockOverlay(); e.preventDefault(); }
      else if (e.key === 'Tab') trapLockTab(e);
      return;
    }
    if (/^[0-9]$/.test(e.key)) { await handleLockKey(e.key); e.preventDefault(); }
    else if (e.key === 'Backspace') { S.lockEntry = S.lockEntry.slice(0, -1); renderLockOverlay(); e.preventDefault(); }
    else if (e.key === 'Tab') trapLockTab(e);
    else if (e.key === 'Enter' || e.key === 'Escape') { /* let focused overlay control handle it */ }
    else if (e.key === ' ') e.preventDefault();
    return;
  }
  // 5.52: a stacked command confirmation owns the keyboard above any modal.
  if (ccConfirmActive) {
    if (e.key === 'Escape') { closeCommandConfirmOverlay(); e.preventDefault(); return; }
    if (e.key === 'Enter' && e.target && typeof e.target.closest === 'function' && e.target.closest('[data-cc-confirm]')) {
      if (typeof e.target.click === 'function') e.target.click();
      e.preventDefault(); return;
    }
    if (e.key === 'Tab') { e.preventDefault(); return; }
    return;
  }
  // A modal owns the keyboard: trap Tab, route digits to the PIN modal (unless
  // an input is being edited), and never let Enter/Space re-trigger a control
  // in the inert background (r10_14 F2). The background element used to stay
  // focused, so Enter could run its action while the dialog was open.
  if (modalIsOpen()) {
    const root = $('#modal-root');
    const inModal = !!(e.target && root && root.contains(e.target));
    if (e.key === 'Tab') { trapModalTab(e); return; }
    if (e.key === 'Escape') { closeModal(); e.preventDefault(); return; }
    const editing = e.target && typeof e.target.matches === 'function'
      && e.target.matches('input, textarea, select');
    if (pinModalCtx && /^[0-9]$/.test(e.key) && !editing) {
      await handlePinModalKey(e.key);
      e.preventDefault();
      return;
    }
    if ((e.key === 'Enter' || e.key === ' ') && !inModal) { e.preventDefault(); return; }
    return;
  }
  // Switches are divs with role="switch": Enter/Space must toggle them.
  if ((e.key === 'Enter' || e.key === ' ') && e.target && typeof e.target.matches === 'function'
    && e.target.matches('[role="switch"][data-action]')) {
    e.preventDefault();
    if (typeof e.target.click === 'function') e.target.click();
    return;
  }
  if (S.screen === 'pin' && !$('#modal-root').children.length) {
    if (/^[0-9]$/.test(e.key)) { await handlePinKey(e.key); e.preventDefault(); }
    else if (e.key === 'Backspace') { S.pinEntry = S.pinEntry.slice(0, -1); render(); e.preventDefault(); }
  }
  if (pinModalCtx && /^[0-9]$/.test(e.key)) { await handlePinModalKey(e.key); e.preventDefault(); }
  if (e.key === 'Escape') { closeModal(); }
});

/* ================= init ================= */
function syncAppHeight() {
  document.documentElement.style.setProperty('--app-h', window.innerHeight + 'px');
}
syncAppHeight();
window.addEventListener('resize', syncAppHeight);
window.addEventListener('orientationchange', () => setTimeout(syncAppHeight, 120));
// 5.70: iOS standalone PWA settles the viewport shortly after launch and on visual viewport
// changes; keep --app-h in step so the locked Home layout never uses a stale height.
try {
  if (window.visualViewport && window.visualViewport.addEventListener) {
    window.visualViewport.addEventListener('resize', syncAppHeight);
  }
} catch { /* ignore */ }
[150, 400, 900, 1500].forEach((ms) => setTimeout(syncAppHeight, ms));

load();
// 5.75: provisioning link (changan://provision or #provision/#prov) is parsed once
// at boot and the URL is cleared immediately, but it is NOT applied automatically:
// the user must confirm it on screenPair (current binding is never overwritten silently).
try {
  const __provRes = readProvisionFromLocation();
  if (__provRes && __provRes.ok && __provRes.provision) {
    S.pendingProvision = __provRes.provision;
    S.provisionError = '';
    S.screen = 'pair';
  } else if (__provRes && __provRes.ok === false) {
    S.provisionError = __provRes.error || 'Некорректная ссылка активации';
    setTimeout(() => { try { toast('Активация: ' + S.provisionError, 'bad'); } catch {} }, 0);
  }
} catch (e) {
  S.provisionError = 'Некорректная ссылка активации';
}
// 5.43: PWA service worker (static offline cache) — browser/PWA only, never in the APK WebView.
try {
  if (typeof navigator !== 'undefined' && 'serviceWorker' in navigator && !licenseNativeHost()
      && (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1')) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }
} catch { /* ignore */ }
try {
  if (typeof CCLog !== 'undefined' && CCLog && typeof CCLog.installDomHooks === 'function') {
    CCLog.installDomHooks(window, document, () => ({ screen: S.screen, status: S.transportStatus, connected: S.connected, locked: S.locked }));
  }
  if (typeof CCLog !== 'undefined' && CCLog && typeof CCLog.log === 'function') {
    CCLog.log('app', 'boot', { screen: S.screen, has_car: !!S.car, demo: !!S.car?.demo, locked: !!S.locked });
  }
} catch { /* logging only */ }
if (!(S.car && S.car.demo) && !S.demo) demoResetState();
applyTheme();
syncSecurityGates();
const darkQuery = matchMedia('(prefers-color-scheme: dark)');
let lastSystemDark = darkQuery.matches;
function syncSystemTheme() {
  const dark = darkQuery.matches;
  if (dark === lastSystemDark) return;
  lastSystemDark = dark;
  if (S.settings.theme === 'auto') {
    applyTheme();
    const a = document.activeElement;
    if (!(a && ['INPUT', 'TEXTAREA', 'SELECT'].includes(a.tagName))) render();
  }
}
if (darkQuery.addEventListener) darkQuery.addEventListener('change', syncSystemTheme);
else if (darkQuery.addListener) darkQuery.addListener(syncSystemTheme);
setInterval(syncSystemTheme, 1500);
window.addEventListener('online', () => { toast('Сеть доступна', 'ok'); resumeConnection(); });
window.addEventListener('offline', () => toast('Нет сети', 'warn'));

// Re-lock when the app returns from the background. The connection keeps
// running underneath; only the overlay comes back.
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden') {
    if (pinLockEnabled() && !S.locked) lockRelockPending = true;
    return;
  }
  if (document.visibilityState === 'visible' && lockRelockPending) {
    lockRelockPending = false;
    showLock();
  }
});
window.addEventListener('pagehide', () => {
  if (pinLockEnabled() && !S.locked) lockRelockPending = true;
});

render();
// Show the lock on top of the already-rendering app; connection below starts
// immediately and is never awaited by the lock.
maybeLockApp();
let startupConnectPending = false;
let startupConnectStarted = false;
async function startupConnectFlow() {
  if (startupConnectStarted) return;
  // Hidden/background start: no connect, auto-wake, wake_hu or presence.
  // Defer until the first real visible foreground signal.
  if (!appVisibleNow()) { startupConnectPending = true; return; }
  startupConnectStarted = true;
  startupConnectPending = false;
  // 5.71: in the PWA the encrypted vault is decrypted asynchronously before
  // any secret is used; the native APK bridge is synchronous (instant).
  if (typeof ensureSecretVaultReady === 'function') await ensureSecretVaultReady();
  // 5.75: an unconfirmed provisioning link is never applied at startup; it waits
  // for the explicit confirmation prompt (screenPair) after the vault is ready.
  // Re-render with restored VIN/channel labels and apply the PIN lock once the
  // vault has delivered pin.salt/pin.hash.
  try { render(); } catch {}
  try { if (!S.locked) maybeLockApp(); } catch {}
  if (!S.car) {
    // No saved car: pairing owns the screen. A previous "exited demo" flag must
    // not trap the user on the settings screen - pair is the only way forward.
    if (S.screen !== 'pair') { S.screen = 'pair'; render(); }
    return;
  }
  let connected = false;
  if (S.settings.autoConnect) {
    connected = await connectCar();
  }
  if (!connected) {
    // First launch/resume: wake once. Repeated wakes are blocked until sleep or TTL.
    await maybeAutoWake('open', { skipProbe: !!S.settings.autoConnect });
  }
  // Foreground presence timer: fixed 15 s tiny presence while the app is open
  // (starts immediately; the MQTT leg sends once connected).
  try { manager?.setAppForeground?.(true); } catch { /* ignore */ }
  sendPresence('startup');
}
function maybeRunDeferredStartup() {
  if (!startupConnectPending || !appVisibleNow()) return false;
  startupConnectPending = false;
  startupConnectFlow().catch(() => {});
  return true;
}
startupConnectFlow();
if (appVisibleNow() && S.account && S.car && !S.car.demo && (!S.weather || Date.now() - (S.weather.updatedAt || 0) > 30 * 60 * 1000)) {
  setTimeout(() => { if (appVisibleNow()) refreshWeather(false); }, 900);
}
if (location.hash === '#demo') {
  setTimeout(() => {
    if (!S.account || !S.car) startDemo();
  }, 350);
}

/* The countdown is drawn on home, but the auto-stop safety net must tick on
   every screen (settings/messages/background): run it whenever a run exists. */
function engineTick() {
  if (S.engineRun) updateEngineCountdown();
}
setInterval(engineTick, 1000);
/* Плавные секунды: подписи времени/возраста обновляются каждую секунду. */
setInterval(() => { try { updateLiveHints(); } catch { /* ignore */ } }, 1000);
/* The native BLE bridge may change state without a DOM event: poll cheaply. */
setInterval(pollBleUi, 2000);
/* Automatic public-broker discovery (no URL/hosting): throttled 24 h; runs in
   the background and applies only reachable brokers that pass MQTT CONNECT. */
setTimeout(() => {
  try {
    if (!appVisibleNow() || !S.car || isDemoMode()) return;
    maybeAutoDiscoverBrokers({
      getBrokersImpl: () => (typeof window !== 'undefined' && window.BrokerManager?.getBrokers
        ? window.BrokerManager.getBrokers() : brokerItems()),
      getPinnedBrokerImpl: () => (preferredBrokerItem() && brokerIsPinned() ? preferredBrokerItem() : null),
    }).then(r => {
      if (r && r.applied) {
        toast('Список брокеров обновлён автоматически', 'ok');
        scheduleRender();
      }
    }).catch(() => {});
  } catch { /* ignore */ }
}, 4000);

/* Browser-like inertia for the native WebView shell. */
let flingSeq = 0;
window.__ccFling = function (initialVelocity) {
  const seq = ++flingSeq;
  let velocity = Number(initialVelocity) || 0;
  let last = performance.now();
  function step(now) {
    if (seq !== flingSeq) return;
    const dt = Math.min(0.05, Math.max(0.008, (now - last) / 1000));
    last = now;
    const dy = velocity * dt;
    if (Math.abs(dy) < 0.5) return;
    window.scrollBy(0, dy);
    velocity *= Math.pow(0.92, dt * 60);
    if (Math.abs(velocity) > 30) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
};
window.__ccStopFling = function () { flingSeq++; };

/* ================= zoom lock & tab swipe ================= */
['gesturestart', 'gesturechange', 'gestureend'].forEach(ev => {
  document.addEventListener(ev, e => e.preventDefault(), { passive: false });
});
document.addEventListener('dblclick', e => e.preventDefault(), { passive: false });
document.addEventListener('touchmove', e => {
  if (e.touches && e.touches.length > 1 && e.cancelable) e.preventDefault();
}, { passive: false });

const SWIPE_TABS = ['home', 'climate', 'state', 'more'];
let tabSwipe = null;
const tabSwipeIgnore = 'input, textarea, select, .swipe-track, .modal, .modal-back, [data-range], .level-row, .seat-card, .preset-row, .acc, .hero-3d-canvas';
document.addEventListener('touchstart', e => {
  tabSwipe = null;
  if (e.touches.length !== 1) return;
  if (document.querySelector('#modal-root')?.children.length) return;
  if (!SWIPE_TABS.includes(S.screen)) return;
  const t = e.target;
  if (t instanceof Element && t.closest(tabSwipeIgnore)) return;
  const p = e.touches[0];
  tabSwipe = { x: p.clientX, y: p.clientY, t: performance.now(), locked: false };
}, { passive: true });
document.addEventListener('touchmove', e => {
  if (!tabSwipe || e.touches.length !== 1) return;
  const p = e.touches[0];
  const dx = p.clientX - tabSwipe.x;
  const dy = p.clientY - tabSwipe.y;
  if (!tabSwipe.locked) {
    if (Math.abs(dx) > 22 && Math.abs(dx) > Math.abs(dy) * 1.5) tabSwipe.locked = true;
    else if (Math.abs(dy) > 18) { tabSwipe = null; return; }
  }
  if (tabSwipe.locked && e.cancelable) e.preventDefault();
}, { passive: false });
const endTabSwipe = e => {
  if (!tabSwipe) return;
  const s = tabSwipe;
  tabSwipe = null;
  if (!s.locked) return;
  const t = (e.changedTouches && e.changedTouches[0]) || null;
  if (!t) return;
  const dx = t.clientX - s.x;
  const dy = t.clientY - s.y;
  const dt = performance.now() - s.t;
  if (Math.abs(dx) < 60 || Math.abs(dx) < Math.abs(dy) * 1.4 || dt > 900) return;
  const idx = SWIPE_TABS.indexOf(S.screen);
  if (idx < 0) return;
  const next = clamp(idx + (dx < 0 ? 1 : -1), 0, SWIPE_TABS.length - 1);
  if (next === idx) return;
  suppressAllClicksUntil = Date.now() + 450;
  suppressQuickClicksUntil = Date.now() + 450;
  hapticTap();
  navigate(SWIPE_TABS[next]);
};
document.addEventListener('touchend', endTabSwipe, { passive: true });
document.addEventListener('touchcancel', () => { tabSwipe = null; }, { passive: true });

/* The APK WebView does not native-scroll inside its layout, so vertical drag
   and inertia are driven here. Browsers keep their own scrolling. */
if (window.AndroidNotify || window.AndroidHttp) {
  // 5.79: hero canvas больше не исключение — вертикальный свайп по hero скроллит
  // Главную и в APK (как на iPhone PWA); горизонтальный свайп вращает yaw (JS).
  const ignoreScrollStart = '.swipe-track, [contenteditable="true"]';
  let touch = null;
  let suppressClickUntil = 0;
  document.addEventListener('touchstart', e => {
    window.__ccStopFling();
    touch = null;
    if (e.touches.length !== 1) return;
    if (!(e.target instanceof Element)) return;
    if (e.target.closest(ignoreScrollStart)) return;
    const t = e.touches[0];
    touch = { x: t.clientX, y: t.clientY, lastY: t.clientY, lastT: performance.now(), vy: 0, dragging: false, scroller: e.target.closest('.modal, .cam-viewer, .lock-overlay, .car3d-panel') || window };
  }, { passive: true });
  document.addEventListener('touchmove', e => {
    if (!touch || e.touches.length !== 1) return;
    const t = e.touches[0];
    const dx = t.clientX - touch.x;
    const dy = t.clientY - touch.y;
    if (!touch.dragging) {
      if (Math.abs(dy) < 8) return;
      if (Math.abs(dy) <= Math.abs(dx) * 1.15) { touch = null; return; }
      touch.dragging = true;
    }
    e.preventDefault();
    const now = performance.now();
    const dt = Math.max(8, now - touch.lastT);
    const delta = touch.lastY - t.clientY;
    touch.vy = touch.vy * 0.7 + (delta / dt * 1000) * 0.3;
    touch.lastY = t.clientY;
    touch.lastT = now;
    if (touch.scroller === window) window.scrollBy(0, delta);
    else if (touch.scroller) touch.scroller.scrollTop += delta;
  }, { passive: false });
  const endTouch = () => {
    if (!touch) return;
    const was = touch.dragging;
    const v = touch.vy;
    const idle = performance.now() - touch.lastT;
    const scroller = touch.scroller;
    touch = null;
    if (!was) return;
    suppressClickUntil = Date.now() + 350;
    if (scroller === window && idle < 90) window.__ccFling(Math.max(-4500, Math.min(4500, v)));
  };
  document.addEventListener('touchend', endTouch, { passive: true });
  document.addEventListener('touchcancel', endTouch, { passive: true });
  document.addEventListener('click', e => {
    if (Date.now() >= suppressClickUntil) return;
    e.preventDefault();
    e.stopPropagation();
  }, true);
}

/** Recover the MQTT legs after WebView timers were frozen (resume).
    resumeInFlight is declared near wakeBusy, before the startup call paths. */
function resumeConnection() {
  if (document.hidden) return Promise.resolve(false);
  resumeInFlight++;
  const done = r => { resumeInFlight = Math.max(0, resumeInFlight - 1); return r; };
  try {
    const p = manager?.resumeNetwork?.();
    return p && typeof p.then === 'function'
      ? Promise.resolve(p).then(done, () => done(false))
      : Promise.resolve(p).then(done);
  } catch { return Promise.resolve(done(false)); }
}

/* 4.97 (4.82 timing): after a foreground resume, wait for resumeNetwork to
   settle and give the freshly resumed/opened socket a 700 ms pause before the
   wake check. The wake check must not tear down a link that resume just
   opened/started: it runs once, after resume finishes, and never while a
   resume is still in flight. Double visibility/pageshow events are coalesced
   within 800 ms (and while the pending resume/wake cycle is running).
   lastResumeWakeAt / resumeWakeScheduled are declared near wakeBusy. */
function maybeAutoWakeAfterResume() {
  const now = Date.now();
  if (now - lastResumeWakeAt < 800) return;
  lastResumeWakeAt = now;
  if (typeof document !== 'undefined' && (document.hidden === true || document.visibilityState === 'hidden')) return;
  if (resumeWakeScheduled) return;
  resumeWakeScheduled = true;
  // If auto-wake is about to send wake_hu, suppress parallel wake presence now.
  try {
    if (typeof S !== 'undefined' && S?.settings?.autoWake && S.car && !S.car.demo
        && typeof canAutoWake === 'function' && canAutoWake()) {
      manager?.suppressWakeBurst?.(WAKE_DEDUPE_MS);
    }
  } catch { /* ignore */ }
  const schedule = () => {
    setTimeout(() => {
      // Another resume may have started while the 700 ms pause was pending.
      if (resumeInFlight > 0) { schedule(); return; }
      resumeWakeScheduled = false;
      if (typeof document !== 'undefined' && (document.hidden === true || document.visibilityState === 'hidden')) return;
      try {
        const p = maybeAutoWake('open');
        if (p && typeof p.catch === 'function') p.catch(() => {});
      } catch { /* ignore */ }
    }, 700);
  };
  const p = resumeConnection();
  Promise.resolve(p).then(schedule, schedule);
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    // Background/Doze: stop periodic polling and never send presence.
    try { manager?.setAppForeground?.(false); } catch { /* ignore */ }
    return;
  }
  // A hidden start stays fully idle until the first visible foreground.
  if (maybeRunDeferredStartup()) return;
  // 4.82 order: foreground flag first, then resume, then one presence; the
  // wake check runs 700 ms after resume settles (see maybeAutoWakeAfterResume).
  try { manager?.setAppForeground?.(true); } catch { /* ignore */ }
  maybeAutoWakeAfterResume();
  // Foreground presence: ONE get_state while the HU sleeps/silent.
  sendPresence('foreground');
});
window.addEventListener('pageshow', e => {
  if (!e.persisted) return;
  if (!appVisibleNow()) return;
  if (maybeRunDeferredStartup()) return;
  try { manager?.setAppForeground?.(true); } catch { /* ignore */ }
  maybeAutoWakeAfterResume();
  sendPresence('pageshow');
});
window.addEventListener('focus', () => {
  if (!appVisibleNow()) return;
  if (maybeRunDeferredStartup()) return;
  try { manager?.setAppForeground?.(true); } catch { /* ignore */ }
  sendPresence('focus');
});
document.addEventListener('pointerdown', () => {
  try { maybeRunDeferredStartup(); } catch { /* ignore */ }
}, { passive: true });
window.addEventListener('pagehide', () => {
  try { manager?.setAppForeground?.(false); } catch { /* ignore */ }
});

window.CC = { S, manager: () => manager, connectCar, disconnectCar, doSend, render, maybeAutoWake, wakeHuManual, noteWakeState };
