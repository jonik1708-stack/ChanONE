/* Broker list for the phone MQTT transport: defaults, persistence, active
   broker, HU-reported broker and pure helpers (selection, sync bookkeeping).
   The phone owns the list; the HU only receives it via the `broker_sync`
   command and may report which broker it is actually connected to. */

/* Diagnostic logger hook (globalThis.CCLog from js/logger.js); guarded no-op. */
function __ccLogBr(category, event, data) {
  try {
    const L = (typeof globalThis !== 'undefined' && globalThis.CCLog) || null;
    if (L && typeof L.log === 'function') L.log(category, event, data);
  } catch { /* logging must never break broker manager */ }
}

export const BROKERS_STORAGE_KEY = 'changan_brokers_v1';
export const BROKERS_ACK_STORAGE_KEY = 'changan_brokers_acked_v1';
export const BROKERS_BLOCKED_STORAGE_KEY = 'changan_brokers_blocked_v1';
export const BROKERS_CHANGED_EVENT = 'changan-brokers-changed';
/** Built-in broker list revision. Bump when DEFAULT_BROKERS changes so an
    installed app updates the persisted list instead of keeping the old one. */
export const BROKERS_PRESET_VERSION = 4;
/** Hard list limit mirrored by HU BrokerList.validate (broker_sync max 8). */
export const MAX_BROKERS = 8;

/* Final verified order (strict TLS + WSS, MQTT roundtrip checked on
   2026-12-18): EMQX is primary, HiveMQ / ConnectMQ / Coreflux are backups.
   2026-12-28: local Cudy broker removed; public brokers only. */
export const DEFAULT_BROKERS = Object.freeze([
  Object.freeze({ id: 'emqx', name: 'EMQX', host: 'broker.emqx.io', tls_port: 8883, ws_port: 8084, ws_path: '/mqtt' }),
  Object.freeze({ id: 'hivemq', name: 'HiveMQ', host: 'broker.hivemq.com', tls_port: 8883, ws_port: 8884, ws_path: '/mqtt' }),
  Object.freeze({ id: 'connectmq', name: 'ConnectMQ', host: 'broker.connectmq.com', tls_port: 8883, ws_port: 8084, ws_path: '/mqtt' }),
  Object.freeze({ id: 'coreflux', name: 'Coreflux', host: 'iot.coreflux.cloud', tls_port: 8883, ws_port: 443, ws_path: '/mqtt' }),
]);

/* Public broker candidates for built-in automatic discovery (no URL needed).
   Each candidate is probed over WSS + MQTT CONNECT before being applied;
   unreachable/untrusted entries are ignored, so the list self-heals when a
   public broker goes down and picks up new working candidates automatically. */
export const BROKER_CANDIDATES = Object.freeze([
  ...DEFAULT_BROKERS,
  Object.freeze({ id: 'mosquitto', name: 'Mosquitto', host: 'test.mosquitto.org', tls_port: 8883, ws_port: 8081, ws_path: '/mqtt' }),
  Object.freeze({ id: 'eclipse', name: 'Eclipse', host: 'mqtt.eclipseprojects.io', tls_port: 8883, ws_port: 443, ws_path: '/mqtt' }),
]);

const listeners = new Set();
let brokers = [];
let epoch = 0;
let updatedAt = 0;
/* Effective preset revision: max(built-in, last applied signed feed). It is
   persisted so a signed feed version cannot be rolled back after a reload. */
let presetVersion = BROKERS_PRESET_VERSION;
let presetUpdatedAt = '';
/* Persisted preference: the manual choice or the last broker the car answered
   on. It survives disconnects and broker switches (active_id in storage). */
let active = null;
/* In-memory broker of the current MQTT socket. Never persisted: a probe that
   merely opened a broker must not replace the saved preference. */
let live = null;
/* Explicit user choice: automatic failover/probe may connect elsewhere but
   must not overwrite `active` while this is set. */
let pinned = false;
let hu = null;
let blocked = [];
let securityAlert = null;
let syncedEpoch = 0;

function clone(obj) {
  return obj && typeof obj === 'object' ? JSON.parse(JSON.stringify(obj)) : obj;
}

function storage() {
  try { return typeof localStorage !== 'undefined' ? localStorage : null; } catch { return null; }
}

function loadStored() {
  const st = storage();
  const fresh = { brokers: clone(DEFAULT_BROKERS), epoch: 0, updatedAt: 0, migrated: false, presetVersion: BROKERS_PRESET_VERSION, presetUpdatedAt: '', activeId: '', activeHost: '' };
  if (!st) return fresh;
  try {
    const raw = st.getItem(BROKERS_STORAGE_KEY);
    if (!raw) return fresh;
    const parsed = JSON.parse(raw);
    const storedVersionRaw = Number(parsed?.preset_version);
    // Reject a poisoned persisted version (1e100, NaN): otherwise every
    // normal feed stays stale_version until a manual reset.
    const storedVersion = Number.isSafeInteger(storedVersionRaw) && storedVersionRaw > 0 ? storedVersionRaw : 0;
    let list = normalizeBrokers(Array.isArray(parsed) ? parsed : parsed?.brokers);
    const migrated = storedVersion < BROKERS_PRESET_VERSION;
    const activeId = typeof parsed?.active_id === 'string' ? parsed.active_id.slice(0, 32) : '';
    const activeHost = typeof parsed?.active_host === 'string' ? parsed.active_host.slice(0, 253) : '';
    const keep = (activeId || activeHost) ? { id: activeId, host: activeHost || activeId } : null;
    if (migrated) list = mergePresetBrokers(list, keep);
    // Hard limit 8: a legacy list saved with 9+ brokers is trimmed on load
    // (keeping the saved active broker) so broker_sync never exceeds 8.
    list = limitBrokers(list, keep);
    if (!list.length) return fresh;
    const baseEpoch = Number(parsed?.epoch) || 0;
    return {
      brokers: list,
      // A preset update must reach the HU: bump the epoch/updated_at so the
      // broker_sync hash changes and the list is re-sent.
      epoch: migrated ? Math.max(Date.now(), baseEpoch + 1) : baseEpoch,
      updatedAt: migrated ? Date.now() : (Number(parsed?.updated_at) || 0),
      migrated,
      presetVersion: Math.max(BROKERS_PRESET_VERSION, storedVersion),
      presetUpdatedAt: typeof parsed?.preset_updated_at === 'string' ? parsed.preset_updated_at.slice(0, 64) : '',
      activeId,
      activeHost,
    };
  } catch {
    return fresh;
  }
}

/* Built-in brokers removed from the preset: dropped from a stored list on
   migration instead of being kept as custom entries. */
const REMOVED_PRESET_IDS = new Set(['cudy']);

/** New built-in presets replace same-id entries; custom entries are kept
    up to the hard limit MAX_BROKERS (the kept/active broker is never lost). */
function mergePresetBrokers(storedList, keep = null) {
  const merged = clone(DEFAULT_BROKERS);
  const builtinIds = new Set(DEFAULT_BROKERS.map(b => b.id));
  for (const b of Array.isArray(storedList) ? storedList : []) {
    if (!b || builtinIds.has(String(b.id || ''))) continue;
    if (REMOVED_PRESET_IDS.has(String(b.id || '').toLowerCase())) continue;
    merged.push(b);
  }
  return limitBrokers(merged, keep);
}

const stored = loadStored();
brokers = stored.brokers;
epoch = stored.epoch;
updatedAt = stored.updatedAt;
presetVersion = stored.presetVersion;
presetUpdatedAt = stored.presetUpdatedAt;

function loadBlocked() {
  const st = storage();
  if (!st) return { blocked: [], alert: null };
  try {
    const raw = st.getItem(BROKERS_BLOCKED_STORAGE_KEY);
    if (!raw) return { blocked: [], alert: null };
    const j = JSON.parse(raw);
    let blockedList = Array.isArray(j?.blocked)
      ? j.blocked.filter(x => x && (x.id || x.host)).map(x => ({
        id: String(x.id || ''), host: String(x.host || ''),
        reason: String(x.reason || ''), at: Number(x.at) || 0,
      }))
      : [];
    let alert = j?.alert && typeof j.alert === 'object' ? j.alert : null;
    // Legacy 1.46/false-rolling cleanup: when rolling codes are OFF, a
    // persisted rolling/epoch/rollback quarantine is stale desync, not tamper.
    // Drop it (and its blocked list) at load so it is not shown on the phone
    // and not re-sent to the HU via broker_sync.blocked_ids.
    let rollingOff = false;
    try {
      const g = typeof window !== 'undefined' ? window.RollingCodeGate : null;
      if (g) {
        rollingOff = typeof g.isRollingEnabled === 'function' ? !g.isRollingEnabled() : g.enabled === false;
      }
      if (!rollingOff) {
        const appSt = JSON.parse(st.getItem('changan_connect_web_v1') || '{}');
        if (appSt?.settings?.security?.rollingCodes === false) rollingOff = true;
      }
    } catch {}
    if (rollingOff) {
      const rollRe = /rolling|epoch|rollback|renew|tamper|stale_(mode_)?rev/i;
      const alertRolling = !!alert && rollRe.test(String(alert.reason || alert.message || alert.code || ''));
      const blockedRolling = blockedList.some(x => rollRe.test(String(x.reason || '')));
      if (alertRolling || blockedRolling) {
        const kept = alertRolling ? [] : blockedList.filter(x => !rollRe.test(String(x.reason || '')));
        const changed = kept.length !== blockedList.length || alertRolling;
        blockedList = kept;
        if (alertRolling) alert = null;
        if (changed) {
          try { st.setItem(BROKERS_BLOCKED_STORAGE_KEY, JSON.stringify({ blocked: blockedList, alert })); } catch {}
        }
      }
    }
    return { blocked: blockedList, alert };
  } catch {
    return { blocked: [], alert: null };
  }
}

const blockedStored = loadBlocked();
blocked = blockedStored.blocked;
securityAlert = blockedStored.alert;
// Restore the last selection only when it is still trusted. Match by id
// first, then by the saved host: a preset update may rename the id but the
// broker the car was reached on is the same endpoint.
if (stored.activeId || stored.activeHost) {
  const savedActive = brokers.find(b => b.id === stored.activeId)
    || (stored.activeHost ? brokers.find(b => String(b.host).toLowerCase() === String(stored.activeHost).toLowerCase()) : null)
    || brokers.find(b => String(b.host).toLowerCase() === String(stored.activeId).toLowerCase());
  if (savedActive && !isBrokerBlocked(savedActive)) active = savedActive;
}
// Write preset_version + refreshed hosts/ports AFTER restoring active, so a
// preset migration does not wipe the persisted active_id/active_host.
if (stored.migrated) persist();

function persistBlocked() {
  try {
    storage()?.setItem(BROKERS_BLOCKED_STORAGE_KEY, JSON.stringify({ blocked, alert: securityAlert }));
  } catch {}
}

function persist() {
  try {
    storage()?.setItem(BROKERS_STORAGE_KEY, JSON.stringify({
      preset_version: presetVersion,
      preset_updated_at: presetUpdatedAt,
      epoch,
      updated_at: updatedAt,
      active_id: active ? String(active.id || '') : '',
      active_host: active ? String(active.host || '') : '',
      brokers,
    }));
  } catch {}
}

/** Re-resolve the saved/live selections after the broker list changed.
    A removed broker cannot stay selected, but an unchanged one must survive
    a preset/list refresh instead of being reset to the first entry.
    4.99: preserveActive keeps a valid, non-blocked active broker (last used
    server) on preset/discovery refresh so the sticky main is not lost. */
function reconcileSelection(preserveActive = false) {
  const match = b => (b ? brokers.find(x => x.id === b.id
    || (String(x.host).toLowerCase() === String(b.host || '').toLowerCase()
      && Number(x.ws_port) === Number(b.ws_port))) || null : null);
  if (active) {
    const m = match(active);
    if (m) active = m;
    else if (preserveActive && !isBrokerBlocked(active) && isPublicBrokerHost(active.host)) {
      const restored = normalizeBroker(active);
      // Hard limit 8: never push a 9th broker (HU rejects broker_sync > 8).
      // If the authoritative list is already full, drop the stale active.
      if (restored && brokers.length < MAX_BROKERS) { brokers.push(restored); active = restored; }
      else { active = null; pinned = false; }
    } else {
      active = null;
      pinned = false;
    }
  }
  if (live) live = match(live);
  if (!active) pinned = false;
}

function normalizeBroker(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const host = String(raw.host || '').trim();
  if (!host) return null;
  const id = String(raw.id || host).trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '-') || host;
  const wsPort = Number(raw.ws_port ?? raw.wsPort ?? raw.port);
  const out = {
    id,
    name: String(raw.name || raw.id || host),
    host,
    tls_port: Number(raw.tls_port ?? raw.tlsPort) || 8883,
    ws_port: Number.isFinite(wsPort) && wsPort > 0 ? Math.floor(wsPort) : 8084,
    ws_path: '/' + String(raw.ws_path ?? raw.wsPath ?? 'mqtt').replace(/^\/+/, ''),
  };
  const timeout = Number(raw.ws_timeout_ms ?? raw.connect_timeout_ms);
  if (Number.isFinite(timeout) && timeout > 0) out.ws_timeout_ms = Math.min(60000, Math.max(3000, Math.floor(timeout)));
  return out;
}

export function normalizeBrokers(list) {
  const out = [];
  const seen = new Set();
  for (const raw of Array.isArray(list) ? list : []) {
    const b = normalizeBroker(raw);
    if (!b) continue;
    const key = b.id + '|' + b.host.toLowerCase() + ':' + b.ws_port + b.ws_path;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(b);
  }
  return out;
}

/* Hard limit 8 (mirrors HU BrokerList.validate): keep the first MAX_BROKERS
   entries, but never drop the active/kept broker — if it sits past the limit,
   it takes the last slot instead of the tail entry. */
function limitBrokers(list, keep = null) {
  const arr = Array.isArray(list) ? list : [];
  if (arr.length <= MAX_BROKERS) return arr;
  const kept = arr.slice(0, MAX_BROKERS);
  if (!keep || kept.some(b => sameBroker(b, keep))) return kept;
  const idx = arr.findIndex(b => sameBroker(b, keep));
  if (idx >= MAX_BROKERS) kept[MAX_BROKERS - 1] = arr[idx];
  return kept;
}

/** Public DNS name only, matching HU BrokerList.validHost: no IP literals,
    no localhost/.local/.lan/.home/.arpa, host >= 4 chars, real TLD. */
export function isPublicBrokerHost(host) {
  const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h || h.length < 4 || h.length > 253) return false;
  if (h === 'localhost' || h.startsWith('localhost.') || h.endsWith('.localhost')
    || h.endsWith('.local') || h.endsWith('.internal')
    || h.endsWith('.lan') || h.endsWith('.home') || h.endsWith('.arpa')) return false;
  // HU BrokerList rejects ALL IPv4 literals (public included).
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return false;
  if (h.includes(':')) return false; // IPv6 literals not accepted
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(h)) return false;
  const tld = h.slice(h.lastIndexOf('.') + 1);
  return !/^\d+$/.test(tld) && tld.length >= 2;
}

/** Validated list for broker_sync: 1..8 public brokers with sane ports/paths.
    Mirrors HU BrokerList.validate limits: lowercase DNS host, id<=32, name<=40,
    ws_path<=128 without ?/#/space, unique ids, no private/loopback hosts. */
export function validateBrokers(list, opts = {}) {
  const min = Number(opts.min ?? 1);
  const max = Number(opts.max ?? 8);
  const errors = [];
  const normalized = normalizeBrokers(list);
  for (const raw of Array.isArray(list) ? list : []) {
    if (raw && typeof raw === 'object' && raw.url) errors.push(`url не разрешён в списке брокеров: ${raw.url}`);
  }
  if (normalized.length < min || normalized.length > max) {
    errors.push(`Список брокеров: нужно ${min}..${max}, получено ${normalized.length}`);
  }
  const ids = new Set();
  for (const b of normalized) {
    if (b.host !== b.host.toLowerCase()) errors.push(`Хост должен быть в нижнем регистре: ${b.host}`);
    if (!isPublicBrokerHost(b.host)) errors.push(`Недопустимый хост брокера: ${b.host}`);
    if (!/^[A-Za-z0-9._-]{1,32}$/.test(b.id)) errors.push(`id: 1..32 символов [A-Za-z0-9._-]: ${b.id}`);
    if (ids.has(b.id)) errors.push(`Дублирующийся id: ${b.id}`);
    ids.add(b.id);
    if (String(b.name || '').length > 40) errors.push(`name > 40 символов: ${b.name}`);
    if (!(Number(b.tls_port) > 0 && Number(b.tls_port) <= 65535)) errors.push(`Неверный tls_port: ${b.tls_port}`);
    if (!(Number(b.ws_port) > 0 && Number(b.ws_port) <= 65535)) errors.push(`Неверный ws_port: ${b.ws_port}`);
    const path = String(b.ws_path || '');
    if (!path.startsWith('/')) errors.push(`ws_path должен начинаться с /: ${path}`);
    if (path.length > 128) errors.push(`ws_path > 128 символов: ${path.length}`);
    if (/[?#\s]/.test(path)) errors.push(`ws_path содержит ?/#/пробел: ${path}`);
    else if (!/^\/[A-Za-z0-9._~\/-]*$/.test(path)) errors.push(`ws_path содержит недопустимые символы: ${path}`);
    if (path.includes('..')) errors.push(`ws_path содержит '..': ${path}`);
    if (!String(b.name || '').trim()) errors.push(`name пустой: ${b.id}`);
  }
  return { ok: errors.length === 0, brokers: normalized, errors };
}

function dispatch(reason) {
  const detail = getBrokerStatus(reason);
  try {
    __ccLogBr('broker', 'manager_event', {
      reason: String(reason || ''), epoch: detail && detail.epoch, version: detail && detail.version,
      active: detail && detail.active ? { id: detail.active.id || '', host: detail.active.host || '' } : null,
      live: detail && detail.live ? { id: detail.live.id || '', host: detail.live.host || '' } : null,
      pinned: !!(detail && detail.pinned), count: Array.isArray(detail && detail.brokers) ? detail.brokers.length : null,
      blocked_count: (() => { try { return getBlockedBrokers().length; } catch (e) { return null; } })(),
      alert_active: !!(() => { try { return getSecurityAlert(); } catch (e) { return null; } })(),
    });
  } catch { /* logging only */ }
  for (const fn of Array.from(listeners)) {
    try { fn(detail); } catch {}
  }
  try {
    if (typeof window !== 'undefined' && typeof CustomEvent === 'function') {
      window.dispatchEvent(new CustomEvent(BROKERS_CHANGED_EVENT, { detail }));
      if (reason === 'quarantine') {
        window.dispatchEvent(new CustomEvent('changan-broker-quarantine', { detail }));
      }
      if (reason === 'quarantine' || reason === 'alert-clear' || reason === 'rearm') {
        window.dispatchEvent(new CustomEvent('changan-security-alert', { detail }));
      }
    }
  } catch {}
}

export function getBrokers() {
  // Quarantine flags are exposed to the UI (brokerTrusted() in app.js).
  return clone(brokers).map(b => (isBrokerBlocked(b)
    ? { ...b, quarantined: true, untrusted: true, trusted: false, status: 'quarantined' }
    : b));
}

export function getBrokersEpoch() {
  return epoch;
}

export function getBrokersUpdatedAt() {
  return updatedAt;
}

export function getBrokerStatus(reason = '') {
  const shown = live || active;
  const activeIndex = shown ? brokers.findIndex(b => b.id === shown.id) : -1;
  return {
    brokers: getBrokers(),
    usable: getUsableBrokers(),
    blocked: getBlockedBrokers(),
    quarantined_brokers: getBlockedBrokers(),
    backupAvailable: getUsableBrokers().length > 0,
    securityAlert: getSecurityAlert(),
    syncState: getSyncState(),
    preset_version: presetVersion,
    presetVersion: presetVersion,
    preset_updated_at: presetUpdatedAt,
    epoch,
    updated_at: updatedAt,
    active: getActiveBroker(),
    preferred: getPreferredBroker(),
    pinned,
    activeIndex,
    hu: getHuActiveBroker(),
    reason,
  };
}
export function setBrokers(list) {
  const next = normalizeBrokers(list);
  // Hard limit 8: trim extra entries, keeping the current active broker.
  brokers = limitBrokers(next.length ? next : clone(DEFAULT_BROKERS), active);
  epoch = Math.max(Date.now(), epoch + 1);
  updatedAt = Date.now();
  // NOTE: an explicit list replacement does NOT clear the quarantine or its
  // non-dismissible alert. They clear only after the replacement list version
  // is synced with the HU (markBrokerSyncAck) or on an explicit rearm.
  reconcileSelection();
  persist();
  dispatch('list');
  return getBrokers();
}

/** UI "Сбросить список брокеров": restore the built-in preset list.
    Quarantine/blocked entries are kept (a security decision is not a preset). */
export function resetBrokersToDefaults() {
  brokers = clone(DEFAULT_BROKERS);
  // The effective preset revision must go back to the built-in one: the list
  // is defaults again, so a previously applied signed feed (v3+) may reapply
  // instead of being reported as "up to date" forever.
  presetVersion = BROKERS_PRESET_VERSION;
  presetUpdatedAt = '';
  epoch = Math.max(Date.now(), epoch + 1);
  updatedAt = Date.now();
  reconcileSelection();
  persist();
  dispatch('preset');
  return getBrokers();
}

export function getPresetVersion() {
  return presetVersion;
}

export function getPresetUpdatedAt() {
  return presetUpdatedAt;
}

/** Apply a signed broker-feed preset (already signature-verified by
    broker_feed.js). The feed is authoritative for the non-blocked list:
    brokers are replaced, quarantined ids stay blocked (never auto-unblocked)
    and the epoch is bumped so broker_sync re-sends the new list to the HU.
    Equal or lower versions are rejected (anti-rollback, persisted). */
export function applyRemotePreset(preset) {
  const versionRaw = preset?.version;
  // Strict type: the feed parser rejects string versions too (no coercion).
  // isSafeInteger also rejects 1e100, which would persist and block every
  // later feed as stale_version.
  if (typeof versionRaw !== 'number' || !Number.isSafeInteger(versionRaw) || versionRaw <= 0) {
    return { ok: false, applied: false, reason: 'invalid_version', error: 'Некорректная версия пресета' };
  }
  const version = versionRaw;
  if (version <= presetVersion) {
    return { ok: false, applied: false, reason: 'stale_version', version, current: presetVersion };
  }
  // Public entry (window.BrokerManager.applyRemotePreset) can bypass the feed
  // parser: enforce strict field types here too, never coerce.
  const rawList = Array.isArray(preset?.brokers) ? preset.brokers : [];
  const presetFields = ['id', 'name', 'host', 'tls_port', 'ws_port', 'ws_path', 'ws_timeout_ms', 'connect_timeout_ms'];
  for (const raw of rawList) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return { ok: false, applied: false, reason: 'invalid_brokers', errors: ['брокер должен быть объектом'] };
    }
    for (const k of Object.keys(raw)) {
      if (!presetFields.includes(k)) return { ok: false, applied: false, reason: 'invalid_brokers', errors: [`неизвестное поле ${k}`] };
    }
    // Strict field types for the public entry point (same rule as the signed
    // feed parser): normalizeBroker() must never coerce an array/object/number
    // through String() into a plausible id/name/host.
    for (const f of ['id', 'name', 'host']) {
      if (raw[f] !== undefined && typeof raw[f] !== 'string') {
        return { ok: false, applied: false, reason: 'invalid_brokers', errors: [`${f} должен быть строкой`] };
      }
    }
    if (typeof raw.ws_path !== 'string' || !raw.ws_path.startsWith('/') || /[?#\s]/.test(raw.ws_path) || raw.ws_path.includes('..')) {
      return { ok: false, applied: false, reason: 'invalid_brokers', errors: [`ws_path должен быть явной строкой /mqtt-стиля: ${raw.ws_path}`] };
    }
    // Explicit ports only: normalizeBroker() would silently default a missing
    // ws_port to 8084, exactly what the signed feed parser rejects.
    for (const f of ['tls_port', 'ws_port']) {
      if (raw[f] === undefined || raw[f] === null) {
        return { ok: false, applied: false, reason: 'invalid_brokers', errors: [`${f} обязателен`] };
      }
      if (typeof raw[f] !== 'number' || !Number.isInteger(raw[f]) || raw[f] <= 0 || raw[f] > 65535) {
        return { ok: false, applied: false, reason: 'invalid_brokers', errors: [`${f} должен быть целым 1..65535: ${raw[f]}`] };
      }
    }
    // Optional timeouts must be real positive numbers: an object/string was
    // silently dropped by normalizeBroker().
    for (const f of ['ws_timeout_ms', 'connect_timeout_ms']) {
      if (raw[f] === undefined || raw[f] === null) continue;
      if (typeof raw[f] !== 'number' || !Number.isFinite(raw[f]) || raw[f] <= 0) {
        return { ok: false, applied: false, reason: 'invalid_brokers', errors: [`${f} должен быть положительным числом: ${raw[f]}`] };
      }
    }
  }
  const checked = validateBrokers(preset?.brokers, { min: 1, max: 8 });
  if (!checked.ok) {
    return { ok: false, applied: false, reason: 'invalid_brokers', errors: checked.errors };
  }
  // Raw-vs-normalized 1:1: normalizeBrokers collapses duplicates/empty hosts,
  // so a shorter list means the raw preset was malformed (same guard as the
  // feed parser). Never consume an anti-rollback version for a collapsed list.
  if (checked.brokers.length !== rawList.length) {
    return { ok: false, applied: false, reason: 'invalid_brokers', errors: ['список брокеров изменился при нормализации (дубликаты или пустые записи)'] };
  }
  // Public entry point (window.BrokerManager.applyRemotePreset) can bypass the
  // feed parser: enforce unique ids/endpoints here too.
  const ids = new Set();
  const endpoints = new Set();
  for (const b of checked.brokers) {
    if (ids.has(b.id)) return { ok: false, applied: false, reason: 'duplicate_id', id: b.id };
    ids.add(b.id);
    const endpoint = `${b.host.toLowerCase()}|${b.ws_port}|${b.ws_path}`;
    if (endpoints.has(endpoint)) return { ok: false, applied: false, reason: 'duplicate_endpoint', host: b.host };
    endpoints.add(endpoint);
  }
  // updated_at is metadata: accept only a bounded string, never coerce an
  // object/number into "[object Object]".
  if (preset?.updated_at != null
    && (typeof preset.updated_at !== 'string' || preset.updated_at.length > 64)) {
    return { ok: false, applied: false, reason: 'invalid_updated_at', error: 'Некорректная дата пресета' };
  }
  const next = checked.brokers;
  brokers = next;
  presetVersion = version;
  presetUpdatedAt = typeof preset?.updated_at === 'string' ? preset.updated_at : '';
  epoch = Math.max(Date.now(), epoch + 1);
  updatedAt = Date.now();
  reconcileSelection(true);
  // blocked/securityAlert are deliberately untouched: a signed preset can
  // never clear a quarantine or unblock an untrusted broker.
  persist();
  dispatch('list');
  return {
    ok: true,
    applied: true,
    version: presetVersion,
    preset_updated_at: presetUpdatedAt,
    epoch,
    updated_at: updatedAt,
    brokers: getBrokers(),
  };
}

/**
 * Import broker presets from a scanned pairing QR (operator-initiated trusted
 * provisioning). Applies the same strict schema as the signed feed/broker_sync,
 * replaces the list, bumps the epoch so broker_sync pushes it to the HU, and
 * NEVER clears quarantine/blocked entries or an active security alert.
 */
export function importQrBrokers(rawList) {
  if (!Array.isArray(rawList)) {
    return { ok: false, imported: false, reason: 'invalid_brokers', errors: ['Список брокеров должен быть массивом'] };
  }
  const presetFields = ['id', 'name', 'host', 'tls_port', 'ws_port', 'ws_path', 'ws_timeout_ms', 'connect_timeout_ms'];
  const errors = [];
  for (const raw of rawList) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return { ok: false, imported: false, reason: 'invalid_brokers', errors: ['брокер должен быть объектом'] };
    }
    for (const k of Object.keys(raw)) {
      if (!presetFields.includes(k)) return { ok: false, imported: false, reason: 'invalid_brokers', errors: [`неизвестное поле ${k}`] };
    }
    for (const f of ['id', 'name', 'host']) {
      if (raw[f] !== undefined && typeof raw[f] !== 'string') {
        return { ok: false, imported: false, reason: 'invalid_brokers', errors: [`${f} должен быть строкой`] };
      }
    }
    if (raw.id === undefined || raw.name === undefined || raw.host === undefined) {
      return { ok: false, imported: false, reason: 'invalid_brokers', errors: ['id, name и host обязательны'] };
    }
    if (typeof raw.ws_path !== 'string' || !raw.ws_path.startsWith('/') || /[?#\s]/.test(raw.ws_path) || raw.ws_path.includes('..')) {
      return { ok: false, imported: false, reason: 'invalid_brokers', errors: [`ws_path должен быть /mqtt-стиля: ${raw.ws_path}`] };
    }
    for (const f of ['tls_port', 'ws_port']) {
      if (raw[f] === undefined || raw[f] === null) {
        return { ok: false, imported: false, reason: 'invalid_brokers', errors: [`${f} обязателен`] };
      }
      if (typeof raw[f] !== 'number' || !Number.isInteger(raw[f]) || raw[f] <= 0 || raw[f] > 65535) {
        return { ok: false, imported: false, reason: 'invalid_brokers', errors: [`${f} должен быть целым 1..65535: ${raw[f]}`] };
      }
    }
    for (const f of ['ws_timeout_ms', 'connect_timeout_ms']) {
      if (raw[f] === undefined || raw[f] === null) continue;
      if (typeof raw[f] !== 'number' || !Number.isFinite(raw[f]) || raw[f] <= 0) {
        return { ok: false, imported: false, reason: 'invalid_brokers', errors: [`${f} должен быть положительным числом: ${raw[f]}`] };
      }
    }
  }
  const checked = validateBrokers(rawList, { min: 1, max: 8 });
  if (!checked.ok) {
    return { ok: false, imported: false, reason: 'invalid_brokers', errors: checked.errors };
  }
  if (checked.brokers.length !== rawList.length) {
    return { ok: false, imported: false, reason: 'invalid_brokers', errors: ['список брокеров изменился при нормализации (дубликаты или пустые записи)'] };
  }
  const ids = new Set();
  const endpoints = new Set();
  for (const b of checked.brokers) {
    if (ids.has(b.id)) errors.push(`дублирующийся id: ${b.id}`);
    ids.add(b.id);
    const endpoint = `${b.host.toLowerCase()}|${b.ws_port}|${b.ws_path}`;
    if (endpoints.has(endpoint)) errors.push(`дублирующийся брокер: ${b.host}`);
    endpoints.add(endpoint);
  }
  if (errors.length) return { ok: false, imported: false, reason: 'invalid_brokers', errors };
  const next = checked.brokers;
  brokers = next;
  epoch = Math.max(Date.now(), epoch + 1);
  updatedAt = Date.now();
  reconcileSelection();
  // blocked/securityAlert are deliberately untouched: a QR can never clear a
  // quarantine or unblock an untrusted broker.
  persist();
  dispatch('list');
  return {
    ok: true,
    imported: true,
    epoch,
    updated_at: updatedAt,
    brokers: getBrokers(),
  };
}

/**
 * Apply a freshly probed public-broker list from automatic discovery.
 * Same safety rules as QR/feed: strict schema, public hosts, quarantine and
 * the security alert are never cleared. If the effective list is unchanged,
 * do not bump the epoch (no needless broker_sync/reconnect).
 */
export function applyDiscoveredBrokers(rawList) {
  const checked = validateBrokers(rawList, { min: 1, max: 8 });
  if (!checked.ok) {
    return { ok: false, applied: false, changed: false, reason: 'invalid_brokers', errors: checked.errors };
  }
  const norm = list => list.map(b => `${b.id}|${String(b.host).toLowerCase()}:${b.ws_port}${b.ws_path}`).join(',');
  const current = normalizeBrokers(brokers);
  if (norm(current) === norm(checked.brokers)) {
    return { ok: true, applied: false, changed: false, brokers: getBrokers() };
  }
  brokers = checked.brokers;
  epoch = Math.max(Date.now(), epoch + 1);
  updatedAt = Date.now();
  reconcileSelection(true);
  persist();
  dispatch('list');
  return { ok: true, applied: true, changed: true, epoch, updated_at: updatedAt, brokers: getBrokers() };
}

export function setBrokersEpoch(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= epoch) return epoch;
  epoch = Math.floor(n);
  updatedAt = Date.now();
  persist();
  dispatch('epoch');
  return epoch;
}

/** Authenticated HU ACK is authoritative: may move the epoch backwards. */
export function reconcileBrokersEpoch(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return epoch;
  epoch = Math.floor(n);
  updatedAt = Date.now();
  persist();
  dispatch('epoch');
  return epoch;
}

/** Live broker of the current MQTT socket (null when disconnected). */
export function getActiveBroker() {
  return live ? clone(live) : null;
}

/** Persisted preference: what a restart (and broker_sync) should use. */
export function getPreferredBroker() {
  return active ? clone(active) : null;
}

/** True while the last choice was explicit (manual), not automatic failover. */
export function isBrokerPinned() {
  return pinned;
}

/**
 * Set the broker the phone transport is currently connected to. This is the
 * live marker only: it is NOT persisted, so a probe that merely opened a
 * broker cannot replace the saved selection. `null` (socket closed/switched)
 * keeps the saved selection instead of wiping it.
 */
export function setLiveBroker(broker) {
  const next = broker ? normalizeBroker(broker) : null;
  if (next && isBrokerBlocked(next)) return; // quarantined brokers are never selectable
  const same = (!next && !live) || (next && live && next.id === live.id && next.host === live.host && next.ws_port === live.ws_port);
  live = next;
  if (!same && (live || active)) dispatch('active');
}

/**
 * Persist the broker the car actually answered on. Automatic search must
 * never overwrite an explicit user choice (pin).
 */
export function commitLiveBroker() {
  if (pinned || !live) return false;
  const same = active && active.id === live.id && active.host === live.host && active.ws_port === live.ws_port;
  active = live;
  if (same) return false;
  persist();
  dispatch('active');
  return true;
}

/**
 * 4.99: persist the broker whose main MQTT socket just came up (CONNACK).
 * Together with manual pin this makes the last server sticky across restarts,
 * without touching the pinned flag.
 */
export function rememberBroker(broker) {
  const next = broker ? normalizeBroker(broker) : null;
  if (!next || isBrokerBlocked(next)) return false;
  live = next;
  // Manual pin owns the saved choice: a CONNACK on a backup broker updates
  // only the live marker, never the persisted active selection.
  if (pinned) return false;
  const same = active && active.id === next.id && active.host === next.host && active.ws_port === next.ws_port;
  if (same) return false;
  active = next;
  persist();
  dispatch('active');
  return true;
}

/**
 * Explicit user choice: pin the broker so failover/probe can connect
 * elsewhere (backup) without losing what the user picked. The choice survives
 * restarts through active_id/active_host.
 */
export function pinBroker(broker) {
  const next = broker ? normalizeBroker(broker) : null;
  if (!next || isBrokerBlocked(next)) return null;
  pinned = true;
  live = next;
  const same = active && active.id === next.id && active.host === next.host && active.ws_port === next.ws_port;
  active = next;
  persist();
  if (!same) dispatch('active');
  return clone(active);
}

/** Drop the manual pin: the next successful connection may become active. */
export function unpinBroker() {
  if (!pinned) return false;
  pinned = false;
  return true;
}

/**
 * Set the live broker directly (public API/tests). With a broker it also
 * becomes the saved one unless a manual pin owns the choice; `null` clears
 * both (legacy contract). Production teardown uses setLiveBroker(null), which
 * keeps the saved selection.
 */
/** 5.75: forget the sticky active broker (new cid/provisioning): auto starts from EMQX and scans all. */
export function resetActiveBroker() {
  const changed = !!(live || active || pinned);
  live = null;
  active = null;
  pinned = false;
  persist();
  if (changed) dispatch('active');
  return true;
}

export function setActiveBroker(broker) {
  const next = broker ? normalizeBroker(broker) : null;
  if (!next) {
    const changed = !!(live || active);
    live = null;
    active = null;
    pinned = false;
    if (changed) dispatch('active');
    return;
  }
  if (isBrokerBlocked(next)) return; // quarantined brokers are never selectable
  live = next;
  if (pinned) { dispatch('active'); return; }
  const same = active && next.id === active.id && next.host === active.host && next.ws_port === active.ws_port;
  active = next;
  persist();
  if (!same) dispatch('active');
}

/** HU-reported broker (from state/status). Never overwrites the phone list. */
export function setHuActiveBroker(info) {
  if (!info || typeof info !== 'object') return;
  const id = String(info.id ?? info.broker_id ?? '').trim().slice(0, 128);
  const host = String(info.host ?? info.broker_host ?? '').trim().slice(0, 253);
  const url = String(info.url ?? info.broker_url ?? '').trim().slice(0, 512);
  if (!id && !host && !url) return;
  const next = {
    id: id || host || url,
    host,
    url,
    name: String(info.name || '').slice(0, 128),
    source: String(info.source || ''),
    at: Number(info.at) || Date.now(),
  };
  const prev = hu;
  hu = next;
  if (!prev || prev.id !== next.id || prev.host !== next.host || prev.url !== next.url) dispatch('hu');
}

export function getHuActiveBroker() {
  return hu ? clone(hu) : null;
}

export function clearHuActiveBroker() {
  if (!hu) return;
  hu = null;
  dispatch('hu');
}

/* ---------------- Broker quarantine ---------------- */

function sameBroker(a, b) {
  if (!a || !b) return false;
  // Case-insensitive: a blocked id/host must match regardless of letter case
  // (Broker.EMQX.io vs broker.emqx.io), otherwise quarantine is bypassed.
  const aid = String(a.id || '').trim().toLowerCase(), bid = String(b.id || '').trim().toLowerCase();
  const ah = String(a.host || '').trim().toLowerCase(), bh = String(b.host || '').trim().toLowerCase();
  return (aid && (aid === bid || aid === bh)) || (ah && ah === bh);
}

export function isBrokerBlocked(broker) {
  return blocked.some(x => sameBroker(x, broker));
}

export function getBlockedBrokers() {
  return clone(blocked);
}

/** Phone-side selection list: brokers minus quarantined/untrusted ones. */
export function getUsableBrokers() {
  return getBrokers().filter(b => !isBrokerBlocked(b));
}

export function getSecurityAlert() {
  return securityAlert ? clone(securityAlert) : null;
}

/** Mark a broker blocked/untrusted, raise a non-dismissible alert and move it
    to the end of the list. Selection must then use getUsableBrokers().
    Rate limit: at most one quarantine action per broker per 5 minutes. */
export function quarantineBroker(broker, reason = 'untrusted') {
  try {
    const b = broker && typeof broker === 'object' ? broker : {};
    __ccLogBr('broker', 'quarantine', { id: b.id || '', host: b.host || '', reason: String(reason || 'untrusted') });
  } catch { /* logging only */ }
  const target = (broker ? normalizeBroker(broker) : null) || active || live;
  if (!target) return null;
  const now = Date.now();
  const existing = blocked.find(x => sameBroker(x, target));
  if (existing && securityAlert && now - (Number(existing.at) || 0) < 5 * 60 * 1000) {
    return getUsableBrokers();
  }
  if (existing) {
    existing.at = now;
    existing.reason = String(reason || existing.reason || 'untrusted');
  } else {
    blocked.push({ id: target.id, host: target.host, reason: String(reason || 'untrusted'), at: now });
  }
  const untrusted = brokers.filter(b => isBrokerBlocked(b));
  const trusted = brokers.filter(b => !isBrokerBlocked(b));
  brokers = trusted.concat(untrusted);
  epoch = Math.max(Date.now(), epoch + 1);
  updatedAt = now;
  if (active && isBrokerBlocked(active)) { active = null; pinned = false; }
  if (live && isBrokerBlocked(live)) live = null;
  if (!active) pinned = false;
  securityAlert = {
    active: true,
    alert: true,
    code: 'broker_untrusted',
    message: `Брокер ${target.name || target.host} помечен как недоверенный: ${reason}`,
    broker: { id: target.id, host: target.host, name: target.name, ws_port: target.ws_port, ws_path: target.ws_path },
    broker_id: target.id,
    host: target.host,
    reason: String(reason || 'untrusted'),
    emergency: getUsableBrokers().length === 0,
    backupAvailable: getUsableBrokers().length > 0,
    synced_brokers_version: syncedEpoch,
    at: now,
    nonDismissible: true,
  };
  persist();
  persistBlocked();
  dispatch('quarantine');
  return getUsableBrokers();
}

export function quarantineActiveBroker(reason = 'untrusted') {
  return quarantineBroker(getActiveBroker(), reason);
}

/** HU confirmed a broker-list version. Clears the alert only when the
    replacement list is synced, active broker is trusted and no untrusted
    broker is active. */
export function markBrokerSyncAck(epochValue = 0, huVersion = 0) {
  syncedEpoch = Math.max(syncedEpoch, Number(epochValue) || 0, Number(huVersion) || 0);
  if (!securityAlert) return false;
  if (!active || isBrokerBlocked(active)) return false;
  if (syncedEpoch < epoch) return false;
  // Replacement version synced: untrusted entries are no longer part of it.
  brokers = brokers.filter(b => !isBrokerBlocked(b));
  blocked = [];
  securityAlert = null;
  persist();
  persistBlocked();
  dispatch('alert-clear');
  return true;
}

export function getSyncState() {
  const synced = syncedEpoch >= epoch;
  return {
    epoch,
    syncedEpoch,
    synced,
    syncedToHu: synced,
    huSynced: synced,
    blocked: getBlockedBrokers(),
  };
}

export function isSyncedToHu() {
  return syncedEpoch >= epoch;
}

/** @deprecated Legacy test harness only: NOT exported and NOT in the manager
    API. Production alert clearing must go through markBrokerSyncAck(), which
    requires a trusted active broker and a synced replacement list. */
function clearBrokerSecurityAlert(reason = '') {
  if (!securityAlert) return false;
  securityAlert = null;
  persistBlocked();
  dispatch('alert-clear');
  return true;
}

/** @deprecated Legacy test harness only: NOT exported and NOT in the manager
    API. Unconditional quarantine clearing bypasses the proof chain; the UI
    re-arm (rearmBrokers) is the only user-facing reset. */
function clearBrokerQuarantine() {
  if (!blocked.length && !securityAlert) return false;
  blocked = [];
  securityAlert = null;
  persistBlocked();
  dispatch('unblocked');
  return true;
}

/** Explicit user re-arm (UI button): clears the local quarantine and retries. */
export function rearmBrokers() {
  blocked = [];
  securityAlert = null;
  // Keep the broker the user is on: a re-arm clears the quarantine, it is not
  // a broker choice. Only fall back to the first entry when nothing is saved.
  if (!active || !brokers.some(b => b.id === active.id
      || (b.host === active.host && Number(b.ws_port) === Number(active.ws_port)))) {
    active = brokers[0] || null;
  }
  pinned = false;
  // Bump the epoch: the HU may still hold the quarantined list from a sync
  // whose ACK was lost, and an unchanged epoch/hash would never resend.
  epoch = Math.max(Date.now(), epoch + 1);
  updatedAt = Date.now();
  persistBlocked();
  persist(); // active_id must match the broker the UI just re-armed on
  dispatch('rearm');
  return getBrokerStatus('rearm');
}

/** Resolve a broker object/id/host/name against the current list. */
function resolveBrokerRef(brokerOrId) {
  if (brokerOrId == null) return null;
  if (typeof brokerOrId === 'object') {
    const b = normalizeBroker(brokerOrId);
    if (!b) return null;
    return brokers.find(x => x.id === b.id
      || (String(x.host).toLowerCase() === String(b.host).toLowerCase() && Number(x.ws_port) === Number(b.ws_port))) || b;
  }
  const key = String(brokerOrId).trim().toLowerCase();
  if (!key) return null;
  return brokers.find(x => String(x.id).toLowerCase() === key
    || String(x.host).toLowerCase() === key
    || String(x.name).toLowerCase() === key) || null;
}

/**
 * resetSecurityState([opts]) - explicit local security reset: clears the
 * blocked/quarantine set and the security alert, bumps the epoch (so
 * broker_sync re-sends the trusted list) and optionally activates a broker.
 * The broker list itself is never touched. opts:
 *   broker      - activate this broker after the reset
 *   bumpEpoch   - default true; false keeps the current epoch
 *   dispatch    - broker event reason (default 'rearm')
 */
export function resetSecurityState(opts = {}) {
  const o = opts && typeof opts === 'object' ? opts : {};
  const hadBlocked = blocked.length;
  const hadAlert = !!securityAlert;
  const target = o.broker != null ? resolveBrokerRef(o.broker) : null;
  blocked = [];
  securityAlert = null;
  if (o.bumpEpoch !== false) epoch = Math.max(Date.now(), epoch + 1);
  updatedAt = Date.now();
  if (target) {
    const resolved = brokers.find(b => b.id === target.id
      || (b.host === target.host && Number(b.ws_port) === Number(target.ws_port))) || target;
    active = resolved;
    live = resolved;
    pinned = true;
  }
  persistBlocked();
  persist();
  dispatch(String(o.dispatch || 'rearm'));
  return {
    ok: true,
    cleared: { blocked: hadBlocked, securityAlert: hadAlert },
    blocked: getBlockedBrokers(),
    securityAlert: getSecurityAlert(),
    active: getActiveBroker(),
    epoch,
    updated_at: updatedAt,
  };
}

/**
 * selectBroker(brokerOrId[, opts]) - manual broker choice.
 * A quarantined broker is refused unless opts.force/opts.resetSecurity; then
 * its block is lifted first (epoch bumped, 'unblocked' dispatched).
 * Returns {ok:true, broker, epoch} or {ok:false, error, message}.
 */
export function selectBroker(brokerOrId, opts = {}) {
  const o = opts && typeof opts === 'object' ? opts : {};
  const target = resolveBrokerRef(brokerOrId);
  try {
    __ccLogBr('broker', 'select', {
      target: target ? { id: target.id || '', host: target.host || '', ws_port: target.ws_port || null } : null,
      found: !!target, force: !!o.force, reset_security: !!o.resetSecurity, silent: !!o.silent,
      ok: !!target, error: target ? '' : 'not_found',
    });
  } catch { /* logging only */ }
  if (!target) return { ok: false, error: 'not_found', message: 'Брокер не найден' };
  if (isBrokerBlocked(target)) {
    if (!o.force && !o.resetSecurity) {
      return { ok: false, error: 'blocked', message: 'Брокер в карантине', broker: clone(target) };
    }
    resetSecurityState({ broker: target, bumpEpoch: true, dispatch: 'unblocked' });
  }
  pinBroker(target);
  if (!o.silent) dispatch('select');
  return { ok: true, broker: getActiveBroker() || clone(target), epoch };
}

export function addListener(fn) {
  if (typeof fn === 'function') listeners.add(fn);
}

export function removeListener(fn) {
  listeners.delete(fn);
}

export function brokerWsUrl(broker) {
  if (!broker) return '';
  const host = String(broker.host || '');
  const port = Number(broker.ws_port) || 8084;
  const path = '/' + String(broker.ws_path || 'mqtt').replace(/^\/+/, '');
  return `wss://${host}:${port}${path}`;
}

/* Mosquitto's WSS handshake was measured at 10-12 s; if a user adds it to a
   custom list, do not skip it early. The verified default list answers fast. */
const SLOW_WS_HOSTS = { 'test.mosquitto.org': 20000 };
const DEFAULT_WS_TIMEOUT_MS = 6000;
const DEFAULT_CONNACK_TIMEOUT_MS = 9000;

export function brokerWsTimeoutMs(broker, kind = 'open') {
  const host = String(broker?.host || '').toLowerCase();
  const explicit = Number(broker?.ws_timeout_ms);
  const hasExplicit = Number.isFinite(explicit) && explicit > 0;
  const slow = SLOW_WS_HOSTS[host];
  if (kind === 'connack') {
    const base = hasExplicit ? explicit : (slow || DEFAULT_CONNACK_TIMEOUT_MS);
    return Math.max(6000, Math.min(base, 12000));
  }
  const base = hasExplicit ? explicit : (slow || DEFAULT_WS_TIMEOUT_MS);
  return Math.max(3000, Math.min(base, 60000));
}

function failureOf(failures, broker) {
  if (!failures || !broker) return null;
  if (typeof failures.get === 'function') return failures.get(broker.id) || failures.get(broker.host) || null;
  return failures[broker.id] || failures[broker.host] || null;
}

function isBlockedIn(blockedList, broker) {
  if (!blockedList) return false;
  const entries = blockedList instanceof Map ? Array.from(blockedList.keys())
    : (Array.isArray(blockedList) ? blockedList : []);
  return entries.some(x => (typeof x === 'string'
    ? sameBroker({ id: x, host: x }, broker)
    : sameBroker(x, broker)));
}

/** Next broker in round-robin order, skipping quarantined brokers and brokers
    still in backoff. If every broker is backed off, returns the earliest retry.
    `blockedList` accepts broker objects, ids/hosts or a Map keyed by id/host. */
export function pickNextBroker(list, fromIndex = -1, failures = null, now = Date.now(), blockedList = null) {
  const items = Array.isArray(list) ? list : [];
  const n = items.length;
  if (!n) return null;
  let earliest = null;
  for (let i = 1; i <= n; i++) {
    const index = (((fromIndex | 0) + i) % n + n) % n;
    const broker = items[index];
    if (isBlockedIn(blockedList, broker)) continue;
    const f = failureOf(failures, broker);
    const nextAt = Number(f?.nextAt) || 0;
    if (nextAt <= now) return { broker, index, wait: 0 };
    if (!earliest || nextAt < earliest.nextAt) earliest = { broker, index, nextAt };
  }
  if (!earliest) return null;
  return { broker: earliest.broker, index: earliest.index, wait: Math.max(0, earliest.nextAt - now) };
}

/** Stable hash of the broker list identity (order-sensitive). */
export function brokersHash(list) {
  // The quarantine set is part of what broker_sync sends (blocked_ids): a
  // rearm that only clears it must change the hash, or the HU keeps its copy.
  const blockedIds = blocked
    .map(b => String(b?.id || b?.host || ''))
    .filter(Boolean)
    .sort();
  return JSON.stringify([
    (Array.isArray(list) ? list : []).map(b => [
      String(b?.id || b?.host || ''),
      String(b?.name || ''),
      String(b?.host || '').toLowerCase(),
      Number(b?.tls_port) || 0,
      Number(b?.ws_port) || 0,
      String(b?.ws_path || ''),
    ]),
    blockedIds,
  ]);
}

/** Params of the signed `broker_sync` command sent to the HU. */
export function brokerSyncPayload(list, now = Date.now(), epochValue = 0) {
  const epochN = Number(epochValue) || 0;
  const ts = Number(now) || Date.now();
  // Manual/remembered broker choice: tell the HU which broker the phone
  // prefers. An older HU simply ignores the fields. The live probe broker is
  // deliberately not used here: advertising it before the car is found makes
  // the HU chase the phone from broker to broker.
  const activeBroker = getPreferredBroker() || getActiveBroker();
  // Hard limit 8: never send more than MAX_BROKERS to the HU (it rejects >8);
  // the preferred/active broker is kept even if it sits past the limit.
  const payload = {
    brokers: limitBrokers(Array.isArray(list) ? list : [], activeBroker).map(b => ({
      id: String(b?.id || ''),
      name: String(b?.name || ''),
      host: String(b?.host || ''),
      tls_port: Number(b?.tls_port) || 8883,
      ws_port: Number(b?.ws_port) || 0,
      ws_path: String(b?.ws_path || '/mqtt'),
    })),
    // HU parseEpoch prefers updated_at: never let it undercut the epoch.
    updated_at: Math.max(epochN, ts),
    epoch: epochN,
  };
  // The HU merges blocked_ids into its quarantine set (MqttRelay
  // mergeBlockedIds); without them a phone-side quarantine never reaches it.
  const blockedIds = blocked
    .map(b => String(b?.id || b?.host || '').trim())
    .filter(Boolean);
  if (blockedIds.length) payload.blocked_ids = blockedIds;
  if (activeBroker) {
    payload.preferred_active_id = String(activeBroker.id || '');
    payload.preferred_host = String(activeBroker.host || '');
  }
  // Emergency hint: the HU pauses only while no trusted broker is left.
  if (securityAlert && securityAlert.emergency === true) payload.security = { emergency: true };
  return payload;
}

/** ACK bookkeeping for broker_sync: one ACK stops resends for that list. */
export class BrokerSyncState {
  constructor() { this.reset(); }

  reset() {
    this.ackedHash = '';
    this.pendingHash = '';
    this.reqIds = new Set();
    this.lastSentAt = 0;
    this.pendingEpoch = 0;
    this.ackedEpoch = 0;
    this.lastReqId = '';
  }

  shouldSend(hash, now = Date.now(), intervalMs = 30000) {
    if (!hash || hash === this.ackedHash) return false;
    if (this.pendingHash === hash && this.reqIds.size && now - this.lastSentAt < intervalMs) return false;
    return true;
  }

  onSent(hash, reqId, now = Date.now(), epochValue = 0) {
    if (this.pendingHash !== hash) {
      this.pendingHash = hash;
      this.reqIds.clear();
    }
    this.pendingEpoch = Number(epochValue) || 0;
    this.reqIds.add(String(reqId));
    this.lastSentAt = now;
  }

  onAck(reqId, ok = true, epochValue = null) {
    if (!this.reqIds.has(String(reqId))) return false;
    if (ok) {
      if (epochValue != null && Number(epochValue) < Number(this.pendingEpoch || 0)) {
        // Stale success ACK (HU cached an old list): never accept it. Drop the
        // pending hash/req-id so the next send mints a fresh req_id instead of
        // looping forever on the HU dedup cache (the stale ACK stays unacked).
        this.pendingHash = '';
        this.lastReqId = '';
        return false;
      }
      this.ackedHash = this.pendingHash;
      this.ackedEpoch = this.pendingEpoch;
      this.pendingHash = '';
      this.reqIds.clear();
      return true;
    }
    // An error ACK (bad/stale epoch, rejection) must never be hidden by the
    // epoch guard: reset the pending state so the next send mints a fresh
    // req_id instead of retrying into the HU dedup cache forever.
    this.reqIds.delete(String(reqId));
    this.pendingHash = '';
    this.reqIds.clear();
    this.lastReqId = '';
    return true;
  }

  get pending() { return this.reqIds.size > 0; }
}

export function getBrokerAck() {
  try {
    const raw = storage()?.getItem(BROKERS_ACK_STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}

export function persistBrokerAck(epochValue, hash, targetKey = '') {
  try {
    storage()?.setItem(BROKERS_ACK_STORAGE_KEY, JSON.stringify({
      epoch: Number(epochValue) || 0,
      hash: String(hash || ''),
      target: String(targetKey || ''),
      at: Date.now(),
    }));
  } catch {}
}

/* Security-mode routing: transport registers the real handler at connect. */
let securityModeHandler = null;
let resetSecurityHandler = null;

export function setSecurityModeHandler(fn) {
  securityModeHandler = typeof fn === 'function' ? fn : null;
}

/** Transport registers the full resetSecurity() implementation at connect. */
export function setResetSecurityHandler(fn) {
  resetSecurityHandler = typeof fn === 'function' ? fn : null;
}

function sendSecurityMode(mode = {}) {
  if (securityModeHandler) return securityModeHandler(mode);
  return Promise.resolve({ ok: true, confirmed: false, pending: true, message: 'Режим защиты сохранён локально, ГУ не уведомлён' });
}

function resetSecurityProxy(opts = {}) {
  if (resetSecurityHandler) {
    try { return Promise.resolve(resetSecurityHandler(opts || {})); } catch (e) {
      return Promise.resolve({ ok: false, confirmed: false, sent: false, local: true, message: e?.message || String(e) });
    }
  }
  // No transport registered: still clear the local BrokerManager state.
  const brokerReset = resetSecurityState({ bumpEpoch: true, dispatch: 'rearm' });
  return Promise.resolve({
    ok: true, confirmed: false, sent: false, local: true,
    message: 'Локально сброшено; ГУ сбросит при подключении', brokerReset,
  });
}

function setRollingEnabledProxy(on) {
  try { return root_rolling_gate()?.setRollingEnabled?.(on) ?? null; } catch { return null; }
}

function root_rolling_gate() {
  try { return typeof window !== 'undefined' ? window.RollingCodeGate : null; } catch { return null; }
}

if (typeof window !== 'undefined') {
  window.BrokerManager = {
    DEFAULT_BROKERS,
    PRESET_VERSION: BROKERS_PRESET_VERSION,
    getBrokers,
    setBrokers,
    applyRemotePreset,
    importQrBrokers,
    getPresetVersion,
    getPresetUpdatedAt,
    resetToDefaults: resetBrokersToDefaults,
    getActiveBroker,
    getPreferredBroker,
    resetActiveBroker,
    isBrokerPinned,
    pinBroker,
    unpinBroker,
    setLiveBroker,
    commitLiveBroker,
    getHuActiveBroker,
    addListener,
    removeListener,
    addSecurityListener: addListener,
    removeSecurityListener: removeListener,
    getStatus: getBrokerStatus,
    getSyncState,
    isSyncedToHu,
    getUsableBrokers,
    getBlockedBrokers,
    getSecurityAlert,
    quarantineActiveBroker,
    quarantineBroker,
    // clearBrokerSecurityAlert/clearBrokerQuarantine are intentionally NOT
    // part of the manager API: an unconditional clear is a security hole.
    // Production must use markBrokerSyncAck or the UI re-arm.
    rearm: rearmBrokers,
    selectBroker,
    resetSecurityState,
    resetSecurity: resetSecurityProxy,
    setSecurityMode: sendSecurityMode,
    setRollingEnabled: setRollingEnabledProxy,
  };
}
