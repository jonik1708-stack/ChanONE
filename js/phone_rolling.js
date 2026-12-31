/*!
 * phone_rolling.js - rolling code gate (phone side) for Changan Connect.
 *
 * HU contract "changan-rolling-v1":
 *   token = HMAC-SHA256(seed, "changan-rolling-v1|epoch|index"), first 4 bytes
 *           as 8 lowercase hex chars
 *   - seed: 32 random bytes (64 hex chars), one per epoch
 *   - 1000 tokens per epoch, index 0..999
 *   - control commands carry rolling_epoch / rolling_idx / rolling_tok inside
 *     the E2E-encrypted params
 *   - renewal is one encrypted+signed command:
 *       rolling_renew {new_epoch, new_seed (hex), start_idx: 0, ts}
 *     retried until an encrypted ACK arrives
 *   - set_security {rolling_enabled, confirm_mode_enabled, ts} toggles the gate
 *
 * Flow decision (2026-12-18): single-packet. attachToken() assigns the next
 * token synchronously; the transport sends the command once and waits for the
 * normal final ACK. No echo/confirm round trip, no double commands.
 *
 * No false success (2026-12-18):
 *   beginCommand(reqId, cmd, params) registers an in-flight control command.
 *   handleAck() only reports "confirmed" when the encrypted ACK matches req_id
 *   AND carries confirmed:true without an explicit failure. ok:true alone,
 *   confirmed:false and pending:true stay "pending / not confirmed" (engine_start
 *   included). Timeout/disconnect/epoch switch turn the entry into "failed:
 *   not confirmed" - never success. retryCommand(reqId) reuses the SAME req_id
 *   and the SAME rolling_epoch/idx/tok (the token is not advanced). Final ACKs
 *   that arrive before the pending entry exists are cached (takeCachedAck()).
 *
 * Single-epoch storage (2026-12-18): after a confirmed renewal only the active
 * seed/epoch/nextIndex remain - no old seed/grace list, in memory or in
 * localStorage. Old-epoch outbox entries are failed as "not confirmed" and old
 * ACK cache entries are dropped. Disabling rolling clears seed/tokens/pending;
 * enabling again creates a fresh seed for epoch+1 and a rolling_renew command.
 *
 * Crypto notes:
 *  - HMAC-SHA256 is implemented in pure JS below (sync API), exactly like
 *    changan-connect-web/js/crypto.js. crypto.subtle is async, so attachToken()
 *    cannot use it; deriveTokenAsync() uses WebCrypto when available for
 *    cross-checks. QuickJS has no crypto.subtle - the pure-JS path always works.
 *  - Tokens are never persisted: only seed/epoch/index and the two toggles are.
 */
(function (root, factory) {
  'use strict';
  var api = factory(root);
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root && typeof root === 'object') {
    try { root.RollingCodeGate = api; } catch (e) { /* ignore */ }
  }
})(typeof globalThis !== 'undefined' ? globalThis : (typeof window !== 'undefined' ? window : this), function (root) {
  'use strict';

  var VERSION = 3;
  var TOTAL_TOKENS = 1000;
  var RENEW_THRESHOLD = 800;
  var ACCEPT_WINDOW = 50;
  // Terminates a hostile or buggy peer that keeps raising the epoch floor.
  var ROLLING_FLOOR_MAX_BUMPS = 8;
  var MSG_PREFIX = 'changan-rolling-v1';
  var STORAGE_KEY = 'changan.rolling.v1';
  // Device id lives in its own key: disable/reset/clear must never mint a new
  // device (DESIGN D8). Only an explicit "new device" action regenerates it.
  var DEVICE_KEY = 'changan.rolling.device.v1';
  // Double-buffer: the HU-generated standby 1000-code list (rotate source).
  var STANDBY_KEY = 'changan.rolling.standby.v1';
  // Окно сверки после пробуждения: не короче максимального backoff
  // provisioning (120 с) + запас, иначе пачка renew после сна карантинит
  // доверенный брокер (R4 P2-5).
  var WAKE_RECONCILE_MS = 180000;
  // E2E-only exemption set: identical to the HU gate and transport.js
  // E2E_ONLY_COMMANDS. These are signed+encrypted already; rolling tokens add
  // no security and only caused need_renew / token drain (diag, camera...).
  // This is the TOKEN EXEMPTION list; expiry safety is tracked separately
  // (R3 P1-2): dangerous E2E-only commands must never be treated as
  // read-only / long-lived for expires_at.
  // Synced with HU 1.67.57 Commands.E2E_ONLY_COMMANDS + e2eOnly()
  // (logs_info/logs_read) + MqttRelay special-cased tokenless
  // (set_security/reset_security/rolling_renew_confirm/rolling_switch) +
  // presence. Dangerous commands (camera_*, hold_mode_set, ota_update,
  // sh_exec, file_*) are NOT tokenless: HU 1.67.57 requires a rolling token
  // and confirm for them, so the phone must attach a token too.
  var TOKENLESS_COMMANDS = ['get_state', 'state', 'refresh', 'ping', 'sim_status', 'sim_state', 'diag', 'ota_status', 'broker_sync', 'set_brokers', 'broker_get', 'broker_quarantine', 'security_sync', 'security_lockdown', 'set_security', 'reset_security', 'cmd_confirm', 'cmd_guard', 'rolling_state', 'rolling_renew', 'rolling_renew_confirm', 'rolling_switch', 'rolling_revoke', 'rolling_unblock', 'rolling_device_remove', 'rolling_provision', 'license_activate', 'license_status', 'logs_info', 'logs_read', 'presence'];
  // Truly read-only / non-destructive commands safe for the long 10-minute
  // expires_at on the phone. Deliberately excludes camera_*, sh_exec,
  // file_*, rolling_provision, hold_mode_set and ota_update.
  var READ_ONLY_COMMANDS = ['get_state', 'ping', 'sim_status', 'diag', 'ota_status', 'broker_sync', 'set_brokers', 'broker_quarantine', 'security_sync', 'security_lockdown', 'set_security', 'reset_security', 'cmd_confirm', 'cmd_guard', 'rolling_state', 'rolling_revoke', 'rolling_unblock', 'rolling_device_remove', 'license_activate', 'license_status'];
  // Repair/recovery commands that are always tokenless (no seed needed).
  var RECOVERY_TOKENLESS_COMMANDS = ['rolling_renew', 'rolling_renew_confirm', 'rolling_switch', 'set_security', 'reset_security'];
  var SECURITY_ALERT_TYPES = [
    'rolling_replay_suspected', 'rolling_unknown_epoch', 'rolling_ack_mismatch',
    'rolling_bad_state', 'rolling_unexpected_ack', 'rolling_state_mismatch',
  ];
  var CONFIRMED_RESULTS = ['ok', 'success', 'done', 'completed', 'accepted'];

  /* ======================= SHA-256 / HMAC-SHA256 ======================= */

  var K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];

  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

  function sha256Bytes(input) {
    var msg = input instanceof Uint8Array ? input : new Uint8Array(input);
    var bitLen = msg.length * 8;
    var withPad = new Uint8Array(((msg.length + 8) >> 6) * 64 + 64);
    withPad.set(msg);
    withPad[msg.length] = 0x80;
    var dv = new DataView(withPad.buffer);
    dv.setUint32(withPad.length - 8, Math.floor(bitLen / 0x100000000));
    dv.setUint32(withPad.length - 4, bitLen >>> 0);

    var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    var w = new Uint32Array(64);

    for (var off = 0; off < withPad.length; off += 64) {
      for (var i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
      for (var i2 = 16; i2 < 64; i2++) {
        var s0 = rotr(w[i2 - 15], 7) ^ rotr(w[i2 - 15], 18) ^ (w[i2 - 15] >>> 3);
        var s1 = rotr(w[i2 - 2], 17) ^ rotr(w[i2 - 2], 19) ^ (w[i2 - 2] >>> 10);
        w[i2] = (w[i2 - 16] + s0 + w[i2 - 7] + s1) >>> 0;
      }
      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (var j = 0; j < 64; j++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + K256[j] + w[j]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    var out = new Uint8Array(32);
    var odv = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach(function (v, k) { odv.setUint32(k * 4, v); });
    return out;
  }

  function hmacSha256Bytes(key, msg) {
    var k = key instanceof Uint8Array ? key : utf8Bytes(String(key));
    if (k.length > 64) k = sha256Bytes(k);
    var ipad = new Uint8Array(64);
    var opad = new Uint8Array(64);
    for (var i = 0; i < 64; i++) {
      ipad[i] = (k[i] || 0) ^ 0x36;
      opad[i] = (k[i] || 0) ^ 0x5c;
    }
    var m = msg instanceof Uint8Array ? msg : utf8Bytes(String(msg));
    var inner = new Uint8Array(64 + m.length);
    inner.set(ipad); inner.set(m, 64);
    var innerHash = sha256Bytes(inner);
    var outer = new Uint8Array(64 + 32);
    outer.set(opad); outer.set(innerHash, 64);
    return sha256Bytes(outer);
  }

  function utf8Bytes(str) {
    var s = String(str);
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(s);
    var out = [];
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      else if (c >= 0xd800 && c <= 0xdbff) {
        var c2 = s.charCodeAt(++i);
        var cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
        out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
      } else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return new Uint8Array(out);
  }

  function bytesToHex(bytes) {
    var b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    var s = '';
    for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return s;
  }

  function hexToBytes(hex) {
    var h = String(hex || '');
    var out = new Uint8Array(h.length >> 1);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }

  /* ============================= helpers ============================= */

  function rollingError(code, message) {
    var e = new Error(message || code);
    e.name = 'RollingCodeError';
    e.code = code;
    return e;
  }

  function isInt(n) {
    return typeof n === 'number' && isFinite(n) && Math.floor(n) === n;
  }

  function isHex64(s) {
    return typeof s === 'string' && /^[0-9a-fA-F]{64}$/.test(s);
  }

  function normalizeSeed(seed) {
    if (seed instanceof Uint8Array) {
      if (seed.length !== 32) throw rollingError('ROLLING_BAD_SEED', 'Seed должен быть 32 байта');
      return bytesToHex(seed);
    }
    var s = String(seed == null ? '' : seed).trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(s)) throw rollingError('ROLLING_BAD_SEED', 'Seed должен быть 32 байта (64 hex-символа)');
    return s;
  }

  function validEpoch(v, what) {
    var n = Number(v);
    if (!isInt(n) || n < 0) throw rollingError('ROLLING_BAD_' + String(what || 'epoch').toUpperCase(), 'Некорректная эпоха: ' + v);
    return n;
  }

  function validIndex(v, what) {
    var n = Number(v);
    if (!isInt(n) || n < 0 || n > TOTAL_TOKENS) throw rollingError('ROLLING_BAD_' + String(what || 'index').toUpperCase(), 'Некорректный индекс кода: ' + v);
    return n;
  }

  function normalizeCmd(cmd) {
    if (cmd && typeof cmd === 'object') cmd = cmd.cmd || cmd.action || '';
    return String(cmd == null ? '' : cmd).trim()
      .replace(/\./g, '_')
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .toLowerCase();
  }

  function isReadOnlyCmd(cmd) {
    return READ_ONLY_COMMANDS.indexOf(normalizeCmd(cmd)) >= 0;
  }

  /** Token exemption (E2E-only + repair commands), broader than read-only. */
  function isTokenlessCmd(cmd) {
    var n = normalizeCmd(cmd);
    return TOKENLESS_COMMANDS.indexOf(n) >= 0 || READ_ONLY_COMMANDS.indexOf(n) >= 0;
  }

  /** Rolling/epoch/renew-caused alert text (case-insensitive). */
  function isRollingReason(text) {
    return /rolling|epoch|rollback|renew/.test(String(text == null ? '' : text).toLowerCase());
  }

  function brokerKey(b) {
    if (!b || typeof b !== 'object') return String(b == null ? '' : b);
    return String(b.id || b.host || b.url || b.name || '');
  }

  function sameBroker(a, b) {
    if (!a || !b) return false;
    var ka = brokerKey(a), kb = brokerKey(b);
    if (ka && kb) return ka === kb;
    return String(a.host || '') === String(b.host || '') && String(a.url || '') === String(b.url || '');
  }

  function brokerSummary(b) {
    if (!b || typeof b !== 'object') return { id: String(b == null ? '' : b), host: '', name: '', url: '' };
    return { id: String(b.id || ''), host: String(b.host || ''), name: String(b.name || ''), url: String(b.url || '') };
  }

  function copyBroker(b) {
    return b && typeof b === 'object' ? Object.assign({}, b) : b;
  }

  function tokenFromSeed(seedHex, epoch, index) {
    var msg = MSG_PREFIX + '|' + String(epoch) + '|' + String(index);
    var mac = hmacSha256Bytes(hexToBytes(seedHex), msg);
    return bytesToHex(mac.slice(0, 4));
  }

  function defaultStorage() {
    try { return root && root.localStorage ? root.localStorage : null; } catch (e) { return null; }
  }

  function defaultRng() {
    var c = root && root.crypto;
    if (!c || typeof c.getRandomValues !== 'function') return null;
    return function (n) {
      var a = new Uint8Array(n);
      c.getRandomValues(a);
      return a;
    };
  }

  /** Extract rolling fields from an encrypted HU state object. */
  function parseRollingState(state) {
    if (!state || typeof state !== 'object' || Array.isArray(state)) return null;
    var nested = [state.rolling_state, state.rolling, state.rollingCode, state.rolling_code];
    for (var i = 0; i < nested.length; i++) {
      var o = nested[i];
      if (o && typeof o === 'object' && !Array.isArray(o)) {
        return {
          epoch: o.epoch != null ? o.epoch : (o.rolling_epoch != null ? o.rolling_epoch : null),
          last: o.index != null ? o.index : (o.idx != null ? o.idx : (o.last_idx != null ? o.last_idx : (o.rolling_idx != null ? o.rolling_idx : (o.last != null ? o.last : null)))),
          next: o.next_idx != null ? o.next_idx : (o.next != null ? o.next : (o.expected_idx != null ? o.expected_idx : (o.expected != null ? o.expected : null))),
          raw: o,
        };
      }
    }
    if (state.rolling_epoch != null || state.rolling_idx != null || state.rolling_next_idx != null) {
      return {
        epoch: state.rolling_epoch != null ? state.rolling_epoch : null,
        last: state.rolling_idx != null ? state.rolling_idx : null,
        next: state.rolling_next_idx != null ? state.rolling_next_idx : null,
        raw: { rolling_epoch: state.rolling_epoch, rolling_idx: state.rolling_idx, rolling_next_idx: state.rolling_next_idx },
      };
    }
    return null;
  }

  /**
   * Strict ACK classification for control commands.
   *   confirmed - final success: confirmed:true, no explicit failure
   *   pending   - ok/pending without confirmed:true (engine_start included)
   *   failed    - explicit ok/ack/success:false
   *   unrelated - no req_id / no recognizable fields
   */
  function classifyAck(j, reqId) {
    if (!j || typeof j !== 'object' || Array.isArray(j)) return { status: 'unrelated', reason: 'not an object', label: '' };
    var rid = j.req_id != null ? j.req_id : (j.requestId != null ? j.requestId : j.id);
    if (reqId != null && rid != null && String(rid) !== String(reqId)) return { status: 'unrelated', reason: 'req_id mismatch', label: '' };
    if (reqId == null && rid == null) return { status: 'unrelated', reason: 'no req_id', label: '' };
    var result = String(j.result != null ? j.result : (j.status != null ? j.status : '')).toLowerCase();
    var resultFail = ['error', 'fail', 'failed', 'rejected', 'timeout', 'denied', 'replay', 'bad_token', 'bad_epoch', 'expired', 'need_renew'].indexOf(result) >= 0;
    // Retryable busy/rebooted/camera_busy is a short refusal, never a pending
    // wait: the token is already spent on the HU, a retry needs a fresh req_id.
    var busyCode = String(j.error || j.code || result || '').toLowerCase();
    var retryableBusy = j.retryable === true && j.ok !== true && j.confirmed !== true
      && (j.busy === true || ['busy', 'rebooted', 'camera_busy', 'rate_limited'].indexOf(busyCode) >= 0);
    var explicitFail = j.ok === false || j.ack === false || j.success === false || resultFail || retryableBusy;
    if (explicitFail) {
      return { status: 'failed', reason: String(j.message || j.error || j.detail || result || 'ГУ отклонил команду'), label: 'не подтверждено' };
    }
    // pending:true wins over confirmed:true (HU cmd_confirm for a heavy camera
    // carries confirmed:true,pending:true while the capture is still running).
    if (j.pending === true) return { status: 'pending', reason: '', label: 'ожидает подтверждения (ГУ: pending)' };
    // A confirmed:true ACK is the only final success signal, even for engine_start.
    if (j.confirmed === true) return { status: 'confirmed', reason: '', label: 'подтверждено' };
    var pendingFlag = j.pending === true;
    var knownOk = j.ok === true || j.ack === true || j.success === true || CONFIRMED_RESULTS.indexOf(result) >= 0;
    if (pendingFlag || knownOk || j.confirmed === false) {
      return {
        status: 'pending',
        reason: '',
        label: pendingFlag ? 'ожидает подтверждения (ГУ: pending)'
          : (j.confirmed === false ? 'ответ без подтверждения (confirmed:false)' : 'ответ без подтверждения (не confirmed)'),
      };
    }
    return { status: 'unrelated', reason: 'no ok/confirmed fields', label: '' };
  }

  /* ============================== gate ============================== */

  function createGate(defaultOpts) {
    var gate = {
      VERSION: VERSION,
      TOTAL_TOKENS: TOTAL_TOKENS,
      RENEW_THRESHOLD: RENEW_THRESHOLD,
      ACCEPT_WINDOW: ACCEPT_WINDOW,
      MSG_PREFIX: MSG_PREFIX,
      READ_ONLY_COMMANDS: READ_ONLY_COMMANDS.slice(),
      TOKENLESS_COMMANDS: TOKENLESS_COMMANDS.slice(),
      RECOVERY_TOKENLESS_COMMANDS: RECOVERY_TOKENLESS_COMMANDS.slice(),

      // P1-1: rolling ОБЯЗАТЕЛЬНО выключен по умолчанию. Включается только
      // восстановленным persisted-состоянием (enabled:true) или явным
      // setRollingEnabled(true)/init(seed,...).
      enabled: false,
      confirmMode: false,
      deviceId: '',
      deviceLabel: '',
      seed: '',
      epoch: 0,
      nextIndex: 0,
      highWater: 0,       // highest index assigned in this epoch (diagnostics)
      modeRev: 0,         // monotonic mode revision (included in renew/set_security)
      earlyRenew: null,   // {reason, at, epoch} set by HU resync/need_renew
      pendingRenew: null, // {seed, epoch, createdAt, attempts, reqId, lastTs}
      standby: null,      // HU-generated reserve list {seed, epoch} (double buffer)
      initialized: false,
      alerts: [],
      lastAlert: null,
      inflight: {},       // reqId -> in-flight control command (outbox)
      ackCache: {},       // reqId -> {ack, at, epoch} final ACK received early/duplicate
      quarantine: null,   // persisted non-dismissible broker quarantine
      opts: {
        storage: defaultStorage(),
        storageKey: STORAGE_KEY,
        rng: null,
        now: function () { return Date.now(); },
        onAlert: null,
        onStatus: null,
        onSecurityChange: null,
        autoQuarantine: true,
        commandTtlMs: 60000,
        ackCacheTtlMs: 120000,
        maxInflight: 32,
        maxAckCache: 32,
      },
      _blocked: null,
      _disablePending: false,     // disable sent, HU not confirmed yet: keep seed/tokens until ACK/state
      _disableWasEnabled: false,
      _lastToken: null,
      _reconnectAt: 0,
      _sweepTimer: null,
      _sweeping: false,
      _brokerCtx: null,
      _quarantining: false,
      _carAsleep: false,          // контекст сна ГУ от транспорта (setCarAsleep)
      _wakeReconcileUntil: 0,     // окно сверки после пробуждения: desync ≠ подлог
    };

    gate._configure = function (opts) {
      var o = opts && typeof opts === 'object' ? opts : {};
      if (o.storage !== undefined) this.opts.storage = o.storage;
      if (o.storageKey) this.opts.storageKey = String(o.storageKey);
      if (typeof o.rng === 'function') this.opts.rng = o.rng;
      if (typeof o.now === 'function') this.opts.now = o.now;
      if (typeof o.onAlert === 'function') this.opts.onAlert = o.onAlert;
      if (typeof o.onStatus === 'function') this.opts.onStatus = o.onStatus;
      if (typeof o.onSecurityChange === 'function') this.opts.onSecurityChange = o.onSecurityChange;
      if (o.autoQuarantine !== undefined) this.opts.autoQuarantine = !!o.autoQuarantine;
      if (o.commandTtlMs != null) this.opts.commandTtlMs = Math.max(1000, Number(o.commandTtlMs) || 60000);
      if (o.ackCacheTtlMs != null) this.opts.ackCacheTtlMs = Math.max(1000, Number(o.ackCacheTtlMs) || 120000);
      if (o.confirmGate !== undefined || o.confirmEnabled !== undefined) this.confirmMode = !!(o.confirmGate !== undefined ? o.confirmGate : o.confirmEnabled);
      if (o.rollingEnabled !== undefined) this.enabled = !!o.rollingEnabled;
      return this;
    };

    gate._now = function () {
      try { return Number(this.opts.now()) || 0; } catch (e) { return Date.now(); }
    };

    gate._ensureInit = function () {
      if (!this.initialized) throw rollingError('ROLLING_NOT_INIT', 'RollingCodeGate не инициализирован (нет seed/epoch/index)');
    };

    gate._randomBytes = function (n) {
      var rng = this.opts.rng || defaultRng();
      if (!rng) throw rollingError('ROLLING_NO_RNG', 'Нет источника случайных чисел (crypto.getRandomValues)');
      var out = rng(n);
      if (!(out instanceof Uint8Array) || out.length !== n) throw rollingError('ROLLING_NO_RNG', 'Источник случайных чисел вернул неверные данные');
      return out;
    };

    /**
     * _ensureDeviceId([force]) - 16 lowercase hex from 8 random bytes, read
     * from DEVICE_KEY and persisted there once. force = explicit "new device".
     * Never called from disable/reset/clear/_adoptPending.
     */
    gate._ensureDeviceId = function (force) {
      var st = this.opts.storage;
      var stored = '';
      try {
        if (st && typeof st.getItem === 'function') stored = String(st.getItem(DEVICE_KEY) || '').trim().toLowerCase();
      } catch (e) { stored = ''; }
      if (!force) {
        if (this.deviceId && /^[0-9a-f]{16}$/.test(this.deviceId)) return this.deviceId;
        if (/^[0-9a-f]{16}$/.test(stored)) { this.deviceId = stored; return stored; }
      }
      var id = '';
      try { id = bytesToHex(this._randomBytes(8)); } catch (e) { id = ''; }
      if (!id) {
        this.deviceId = /^[0-9a-f]{16}$/.test(stored) ? stored : '';
        return this.deviceId;
      }
      this.deviceId = id;
      try { if (st && typeof st.setItem === 'function') st.setItem(DEVICE_KEY, id); } catch (e) { /* id stays in RAM */ }
      return id;
    };

    /** regenerateDeviceId() - explicit "new device" action only. */
    gate.regenerateDeviceId = function () {
      var id = this._ensureDeviceId(true);
      this._persist();
      this._emitStatus();
      return id;
    };

    gate.setDeviceLabel = function (label) {
      this.deviceLabel = String(label == null ? '' : label).trim().slice(0, 40);
      this._persist();
      this._emitStatus();
      return this.deviceLabel;
    };

    /* ----------------------------- storage ----------------------------- */

    gate._persist = function () {
      var st = this.opts.storage;
      if (!st || typeof st.setItem !== 'function') return;
      var pending = this.pendingRenew
        ? {
          seed: this.pendingRenew.seed, epoch: this.pendingRenew.epoch,
          createdAt: this.pendingRenew.createdAt, attempts: this.pendingRenew.attempts,
          reqId: this.pendingRenew.reqId || null,
          // Floor-cap state survives a reload: otherwise the UI loses the
          // stuck warning/retry button and the next retry targets nothing.
          floorBumps: Number(this.pendingRenew.floorBumps) || 0,
          badEpochAttempts: Number(this.pendingRenew.badEpochAttempts) || 0,
          floorCapped: !!this.pendingRenew.floorCapped,
          lastFloor: Number(this.pendingRenew.lastFloor) || 0,
          possiblyApplied: !!this.pendingRenew.possiblyApplied,
          lastError: this.pendingRenew.lastError || null,
        }
        : null;
      try {
        this._ensureDeviceId();
        // Exactly one active epoch: no old seed/list is ever stored.
        st.setItem(this.opts.storageKey, JSON.stringify({
          v: 3,
          enabled: !!this.enabled,
          confirm: !!this.confirmMode,
          device_label: this.deviceLabel || '',
          // While a phone-side disable awaits HU confirmation the old seed is kept
          // so commands keep working if the HU still has rolling enabled. It is
          // wiped only after confirmRollingDisabled() (ACK / authoritative state).
          seed: (this.enabled || this._disablePending) ? this.seed : '',
          epoch: this.epoch,
          next: this.nextIndex,
          high: this.highWater,
          mode: this.modeRev,
          pending: (this.enabled || this._disablePending) ? pending : null,
          disablePending: !!this._disablePending,
          disableWasEnabled: !!this._disableWasEnabled,
          blocked: this._blocked ? {
            code: this._blocked.code,
            huEpoch: this._blocked.huEpoch != null ? this._blocked.huEpoch : null,
            at: this._blocked.at || null,
            message: this._blocked.message || '',
          } : null,
          quarantine: this.quarantine ? {
            brokers: this.quarantine.brokers.map(brokerSummary),
            reason: this.quarantine.reason,
            ts: this.quarantine.ts,
            activeId: this.quarantine.activeId || null,
            emergencyPause: !!this.quarantine.emergencyPause,
            clearedAt: this.quarantine.clearedAt || null,
          } : null,
          // Last adopted renewal: a duplicate/late renew ACK (even without an
          // epoch field) is recognised as benign after an app restart.
          lastRenew: this._lastRenewAdopt ? {
            epoch: Number(this._lastRenewAdopt.epoch) || 0,
            reqId: this._lastRenewAdopt.reqId || null,
            at: Number(this._lastRenewAdopt.at) || 0,
          } : null,
          savedAt: this._now(),
        }));
      } catch (e) {
        this._alertOnce('rolling_storage_error', 'Не удалось сохранить состояние кодов: ' + (e && e.message ? e.message : e));
      }
    };

    /** Standby (reserve) list lives in its own key: it survives a reload but
        is never mixed into the active seed/epoch record. */
    gate._persistStandby = function () {
      var st = this.opts.storage;
      if (!st || typeof st.setItem !== 'function') return false;
      try {
        if (this.standby && isHex64(this.standby.seed)
          && isInt(Number(this.standby.epoch)) && Number(this.standby.epoch) >= 0) {
          st.setItem(STANDBY_KEY, JSON.stringify({
            seed: String(this.standby.seed).toLowerCase(),
            epoch: Number(this.standby.epoch),
            savedAt: this._now(),
          }));
          return true;
        }
        if (typeof st.removeItem === 'function') st.removeItem(STANDBY_KEY);
      } catch (e) { /* ignore */ }
      return false;
    };

    /** Drop a reserve list that is not strictly newer than the active epoch. */
    gate._dropStaleStandby = function () {
      if (this.standby && !(Number(this.standby.epoch) > Number(this.epoch || 0))) {
        this.standby = null;
        this._persistStandby();
        return true;
      }
      return false;
    };

    gate._restoreStandby = function () {
      var st = this.opts.storage;
      this.standby = null;
      if (!st || typeof st.getItem !== 'function') return false;
      try {
        var raw = st.getItem(STANDBY_KEY);
        if (!raw) return false;
        var j = JSON.parse(raw);
        var seed = String(j && j.seed || '').trim().toLowerCase();
        var epoch = Number(j && j.epoch);
        if (!isHex64(seed) || !isInt(epoch) || epoch < 0) return false;
        this.standby = { seed: seed, epoch: epoch };
        return true;
      } catch (e) { return false; }
    };

    gate._restore = function () {
      // Пустой/битый storage = rolling выключен (P1-1). Полный сброс runtime-
      // полей (кроме deviceId/opts): старый seed/pending/standby не должны
      // пережить неудачное восстановление.
      this.enabled = false;
      this.initialized = false;
      this.confirmMode = false;
      this.deviceLabel = '';
      this.seed = '';
      this.epoch = 0;
      this.nextIndex = 0;
      this.highWater = 0;
      this.modeRev = 0;
      this.earlyRenew = null;
      this.pendingRenew = null;
      this.standby = null;
      this._disablePending = false;
      this._disableWasEnabled = false;
      this._blocked = null;
      this.alerts = [];
      this.lastAlert = null;
      this.quarantine = null;
      this._lastToken = null;
      this._lastRenewAdopt = null;
      var st = this.opts.storage;
      if (!st || typeof st.getItem !== 'function') return false;
      // The device id is independent of the rolling state: restore/mint it
      // even for legacy v1/v2 payloads so future commands carry it.
      this._ensureDeviceId();
      var raw = null;
      try { raw = st.getItem(this.opts.storageKey); } catch (e) { return false; }
      if (!raw) return false;
      var j = null;
      try { j = JSON.parse(raw); } catch (e) { return false; }
      if (!j || (j.v !== 1 && j.v !== 2 && j.v !== 3) || !isInt(j.epoch) || j.epoch < 0
        || !isInt(j.next) || j.next < 0 || j.next > TOTAL_TOKENS) return false;
      // v2/v3 require an explicit enabled:true; a missing flag is a disabled
      // (or corrupted) record and must not revive rolling with an old seed.
      var enabled = j.v === 1 ? true : j.enabled === true;
      var confirm = j.v === 1 ? false : !!j.confirm;
      var disablePending = !enabled && j.v === 3 && j.disablePending === true;
      var keepSeed = enabled || disablePending;
      var seed = keepSeed && j.seed ? String(j.seed).toLowerCase() : '';
      if (seed && !isHex64(seed)) return false;
      var now = this._now();
      var pending = keepSeed && j.pending && isHex64(j.pending.seed) && isInt(j.pending.epoch) && j.pending.epoch > j.epoch
        ? {
          seed: String(j.pending.seed).toLowerCase(), epoch: j.pending.epoch,
          createdAt: Number(j.pending.createdAt) || now,
          attempts: Math.max(1, Number(j.pending.attempts) || 1),
          reqId: j.pending.reqId || null, lastTs: 0,
          // Clamp persisted cap fields: a forged/legacy storage value must not
          // disable the cap or fake an epoch far above the HU floor.
          floorBumps: Math.max(0, Math.min(ROLLING_FLOOR_MAX_BUMPS, Number(j.pending.floorBumps) || 0)),
          badEpochAttempts: Math.max(0, Math.min(ROLLING_FLOOR_MAX_BUMPS, Number(j.pending.badEpochAttempts) || 0)),
          floorCapped: j.pending.floorCapped === true,
          lastFloor: Math.max(0, Number(j.pending.lastFloor) || 0),
          possiblyApplied: j.pending.possiblyApplied === true,
          lastError: j.pending.lastError ? String(j.pending.lastError).slice(0, 40) : null,
        }
        : null;
      if (enabled && !seed && !pending) return false;
      if (disablePending && !seed) return false;
      this.enabled = enabled;
      this._disablePending = disablePending && !!seed;
      this._disableWasEnabled = this._disablePending && j.disableWasEnabled !== false;
      this.confirmMode = confirm;
      this.deviceLabel = j.v === 3 && j.device_label ? String(j.device_label).slice(0, 40) : '';
      this.seed = seed;
      this.epoch = keepSeed ? j.epoch : 0;
      this.nextIndex = keepSeed ? j.next : 0;
      this.highWater = keepSeed ? (isInt(j.high) ? Math.max(j.next, j.high) : j.next) : 0;
      this.modeRev = isInt(j.mode) && j.mode >= 0 ? j.mode : 0;
      this.earlyRenew = null;
      this.pendingRenew = pending;
      this._blocked = enabled && !seed && pending
        ? { code: 'ROLLING_REENABLE_PENDING', huEpoch: null, at: now, message: 'Ожидание ACK повторного включения' }
        : null;
      if (disablePending && !this._disablePending) return false;
      if (j.v === 3 && j.blocked && j.blocked.code === 'ROLLING_DEVICE_REVOKED') {
        this._blocked = {
          code: 'ROLLING_DEVICE_REVOKED',
          huEpoch: j.blocked.huEpoch != null ? Number(j.blocked.huEpoch) : null,
          at: Number(j.blocked.at) || now,
          message: String(j.blocked.message || 'Устройство отозвано на ГУ'),
        };
      }
      var q = j.quarantine;
      this.quarantine = q && Array.isArray(q.brokers) && q.brokers.length
        ? {
          brokers: q.brokers.slice(0, 8).map(brokerSummary),
          reason: String(q.reason || ''),
          ts: Number(q.ts) || 0,
          activeId: q.activeId != null ? String(q.activeId) : null,
          emergencyPause: !!q.emergencyPause,
          clearedAt: q.clearedAt || null,
        }
        : null;
      if (j.lastRenew && isInt(Number(j.lastRenew.epoch))) {
        this._lastRenewAdopt = {
          epoch: Number(j.lastRenew.epoch),
          reqId: j.lastRenew.reqId || null,
          at: Number(j.lastRenew.at) || 0,
        };
      }
      // Disabled record is NOT initialized: enabling again must request an
      // initial rolling_provision (rotate:false), never rotate a missing standby.
      this.initialized = !!(this.enabled || this._disablePending);
      if ((enabled && seed) || this._disablePending) {
        this._restoreStandby();
        this._dropStaleStandby();
      } else {
        this.standby = null;
        this._persistStandby();
      }
      return true;
    };

    /* ------------------------------ events ------------------------------ */

    gate._emitStatus = function () {
      if (typeof this.opts.onStatus !== 'function') return;
      try { this.opts.onStatus(this.status()); } catch (e) { /* UI must not break the gate */ }
    };

    gate._alert = function (type, message, detail) {
      var entry = { ts: this._now(), type: String(type), message: String(message || type), detail: detail || null };
      // Rolling disabled: rolling/epoch/renew-caused alerts are desync noise,
      // not tampering. Do not raise the alert, do not auto-quarantine, do not
      // flip the status security flag. Device revocation is a real trust
      // decision and is never suppressed here.
      if (this._suppressRollingAlert(entry)) return { ts: entry.ts, type: entry.type, message: entry.message, detail: entry.detail, suppressed: true };
      this.alerts.push(entry);
      if (this.alerts.length > 20) this.alerts.shift();
      this.lastAlert = entry;
      if (typeof this.opts.onAlert === 'function') {
        try { this.opts.onAlert(entry); } catch (e) { /* ignore */ }
      }
      if (root && typeof root.dispatchEvent === 'function' && typeof root.CustomEvent === 'function') {
        try { root.dispatchEvent(new root.CustomEvent('changan-rolling-alert', { detail: entry })); } catch (e) { /* ignore */ }
      }
      this._maybeQuarantine(entry);
      this._emitStatus();
      return entry;
    };

    /** True when a rolling alert must be dropped because rolling is disabled. */
    gate._suppressRollingAlert = function (entry) {
      if (!entry) return false;
      var type = String(entry.type || '').toLowerCase();
      // Сон ГУ / окно сверки после пробуждения: desync-класс (эпоха впереди,
      // расхождение счётчиков, поздние ACK) — не подлог и не повод карантинить
      // брокер (sleep_solve/agent_22, conn_always/agent_16). Сверка по live-state
      // и provisioning восстановят синхронизацию; реальные trust-события видны.
      var DESYNC_TYPES = ['rolling_unknown_epoch', 'rolling_state_mismatch',
        'rolling_replay_suspected', 'rolling_bad_state', 'rolling_unexpected_ack',
        'rolling_ack_mismatch'];
      if ((this._carAsleep || this._now() < (this._wakeReconcileUntil || 0))
          && DESYNC_TYPES.indexOf(type) >= 0) return true;
      if (this.enabled) return false;
      // Real trust/security outcomes and local storage errors stay visible.
      if (type === 'rolling_device_revoked' || type === 'rolling_device_unblocked' || type === 'rolling_storage_error') return false;
      if (SECURITY_ALERT_TYPES.indexOf(type) >= 0) return true;
      var detail = entry.detail && typeof entry.detail === 'object' ? entry.detail : {};
      return isRollingReason(type + ' ' + entry.message + ' ' + (detail.reason || '') + ' ' + (detail.error || ''));
    };

    /**
     * setCarAsleep(bool) — контекст сна от транспорта. Во сне rolling-таймеры
     * заморожены; после пробуждения 180 с окно сверки, в котором desync не
     * считается подлогом (пачка накопленных renew — нормальный desync).
     */
    gate.setCarAsleep = function (asleep) {
      var was = !!this._carAsleep;
      this._carAsleep = !!asleep;
      if (was && !asleep) this._wakeReconcileUntil = this._now() + WAKE_RECONCILE_MS;
      return this;
    };

    gate._alertOnce = function (type, message, detail, windowMs) {
      var now = this._now();
      var ttl = Number(windowMs) > 0 ? Number(windowMs) : 60000;
      var sig = '';
      try { sig = JSON.stringify(detail == null ? null : detail); } catch (e) { sig = String(detail || ''); }
      for (var i = this.alerts.length - 1; i >= 0; i--) {
        var a = this.alerts[i];
        if (!a || a.type !== type) continue;
        if (now - (Number(a.ts) || 0) >= ttl) break;
        if ((a._sig || '') === sig) return a;
      }
      var last = this.lastAlert;
      if (last && last.type === type && now - (Number(last.ts) || 0) < 5000) return last;
      var entry = this._alert(type, message, detail);
      if (entry && !entry.suppressed) entry._sig = sig;
      return entry;
    };

    gate._isDeviceRevoked = function () {
      return !!(this._blocked && this._blocked.code === 'ROLLING_DEVICE_REVOKED');
    };

    /**
     * Revocation is a trust decision, not tampering: block the gate, fail the
     * outbox honestly, alert once, persist and stop (no retry, no quarantine).
     */
    gate._blockDeviceRevoked = function (detail) {
      if (this._isDeviceRevoked()) return false;
      this._blocked = {
        code: 'ROLLING_DEVICE_REVOKED',
        huEpoch: this.epoch || null,
        at: this._now(),
        message: 'Устройство отозвано на ГУ',
      };
      this.pendingRenew = null;
      this.earlyRenew = null;
      this._failAllPending('not confirmed (устройство отозвано)');
      this._persist();
      this._alert('rolling_device_revoked', 'Устройство отозвано на ГУ', detail || null);
      this._emitStatus();
      return true;
    };

    /**
     * HU no longer reports this device as revoked (unblock applied, entry
     * absent, or revoked:false): clear the trust block, fail pending honestly
     * and prepare a fresh renew with the next epoch.
     */
    gate._clearDeviceRevoked = function (reason) {
      if (!this._isDeviceRevoked()) return false;
      this._blocked = null;
      this.pendingRenew = null;
      this.earlyRenew = null;
      // Revoke deletes the HU slot (epoch may restart at 1): the old seed/epoch
      // can never be reused. Drop them and let the transport request a fresh
      // initial provision (rotate:false), which is authoritative for any epoch.
      this.seed = '';
      this.epoch = 0;
      this.nextIndex = 0;
      this.highWater = 0;
      this.standby = null;
      this._lastToken = null;
      this.initialized = false;
      this._persistStandby();
      this._persist();
      this._alert('rolling_device_unblocked', 'Устройство разблокировано на ГУ: подготовка новой эпохи кодов', { reason: String(reason || 'unblocked') });
      this._requestEarlyRenew('unblocked');
      this._emitStatus();
      return true;
    };

    /** Params for rolling_revoke / rolling_unblock / rolling_device_remove. */
    gate.deviceCommand = function (cmd) {
      var name = normalizeCmd(cmd || 'rolling_revoke');
      if (['rolling_revoke', 'rolling_unblock', 'rolling_device_remove'].indexOf(name) < 0) return null;
      var dev = this._ensureDeviceId();
      if (!dev) return null;
      return {
        cmd: name,
        action: name,
        params: {
          rolling_cmd: name === 'rolling_unblock' ? 'unblock' : (name === 'rolling_device_remove' ? 'revoke' : 'revoke'),
          rolling_device: dev,
          ts: this._now(),
        },
      };
    };

    /* ------------------------- tokens / epoch ------------------------- */

    gate._assignToken = function (name, p) {
      if (this.nextIndex >= TOTAL_TOKENS) {
        this._requestEarlyRenew('exhausted');
        this._alertOnce('rolling_need_renew', 'Коды эпохи исчерпаны: нужна новая эпоха (rolling_renew)', { epoch: this.epoch, next: this.nextIndex });
        throw rollingError('ROLLING_NEED_RENEW', 'Коды эпохи исчерпаны: требуется обновление эпохи');
      }
      var idx = this.nextIndex;
      p.rolling_epoch = this.epoch;
      p.rolling_idx = idx;
      p.rolling_tok = tokenFromSeed(this.seed, this.epoch, idx);
      var dev = this._ensureDeviceId();
      if (dev) p.rolling_device = dev;
      this.nextIndex = idx + 1;
      this.highWater = Math.max(this.highWater, idx);
      this._lastToken = { epoch: this.epoch, idx: idx, cmd: name, ts: this._now() };
      this._persist();
      if (this.nextIndex >= TOTAL_TOKENS) {
        this._requestEarlyRenew('exhausted');
        this._alert('rolling_need_renew', 'Использован последний код эпохи ' + this.epoch + '; нужна новая эпоха', { epoch: this.epoch });
      } else if (this.nextIndex >= RENEW_THRESHOLD && !this.pendingRenew) {
        this._emitStatus();
      }
      return p;
    };

    gate._seedForEpoch = function (epoch) {
      if (epoch === this.epoch && this.seed) return this.seed;
      throw rollingError('ROLLING_EPOCH_UNKNOWN', 'Нет seed для эпохи ' + epoch);
    };

    gate._renewCommand = function () {
      var p = this.pendingRenew;
      var ts = this._now();
      p.lastTs = ts;
      // rolling_renew is ALWAYS tokenless (HU E2E-only/recovery path): it never
      // consumes an active-epoch code and retries reuse the same pending
      // seed/epoch. The HU-style epoch fields are sent instead of a token.
      var params = {
        rolling_cmd: 'renew',
        rolling_seed: p.seed,
        new_epoch: p.epoch,
        new_seed: p.seed,
        start_idx: 0,
        rolling_epoch: p.epoch,
        rolling_idx: -1,
        // Use the current (monotonic) mode revision: a stale_mode_rev ACK or a
        // floor bump may have raised gate.modeRev after pendingRenew was built.
        mode_rev: Math.max(isInt(p.modeRev) ? p.modeRev : 0, isInt(this.modeRev) ? this.modeRev : 0),
        ts: ts,
      };
      var dev = this._ensureDeviceId();
      if (dev) params.rolling_device = dev;
      if (this.deviceLabel) params.rolling_label = String(this.deviceLabel).slice(0, 40);
      return { cmd: 'rolling_renew', action: 'rolling_renew', params: params, tokenExpected: false };
    };

    /** HU resync/need_renew: renew before the 800 threshold. */
    gate._requestEarlyRenew = function (reason) {
      if (!this.enabled) return false;
      if (this._isDeviceRevoked()) return false; // no retry after revocation
      this.earlyRenew = { reason: String(reason || 'need_renew'), at: this._now(), epoch: this.epoch };
      this._emitStatus();
      return true;
    };

    /** Floor-bump cap reached: the HU keeps rejecting our epoch. */
    gate._floorStuck = function () {
      return !!(this.pendingRenew && this.pendingRenew.floorCapped);
    };

    /**
     * Stop the renew retry loop after ROLLING_FLOOR_MAX_BUMPS: the pending
     * epoch is at/below the HU floor and every retry gets bad_epoch again.
     * The transport only sends while needsRenew() is true, so clear the early
     * flag and surface an honest, actionable alert instead of a 15 s loop.
     */
    gate._markFloorStuck = function (source, floor) {
      var p = this.pendingRenew;
      if (!p) return false;
      if (isInt(Number(floor))) p.lastFloor = Math.max(Number(p.lastFloor) || 0, Number(floor));
      if (p.floorCapped) {
        // Already capped: keep the newest floor (and the stuck UI) persisted.
        this._persist();
        this._emitStatus();
        return false;
      }
      p.floorCapped = true;
      p.possiblyApplied = true;
      p.lastError = 'bad_epoch';
      this.earlyRenew = null;
      this._alert('rolling_floor_stuck',
        'ГУ не принимает эпоху кодов (лимит повторов). Переподключите или сбросьте устройство на ГУ.',
        { source: String(source || 'floor'), epoch: p.epoch, floor: Number(p.lastFloor) || null, bumps: Number(p.floorBumps) || 0 });
      this._persist();
      this._emitStatus();
      return true;
    };

    /** User-forced retry after the cap: reset the series, target floor+1. */
    gate._retryFloorStuck = function () {
      var p = this.pendingRenew;
      if (!p || !p.floorCapped) return false;
      p.floorBumps = 0;
      p.badEpochAttempts = 0;
      p.floorCapped = false;
      p.possiblyApplied = false;
      p.lastError = null;
      p.epoch = Math.max(Number(p.epoch) || 0, (Number(p.lastFloor) || 0) + 1);
      p.seed = bytesToHex(this._randomBytes(32));
      p.reqId = null;
      p.lastTs = 0;
      if (this.enabled) this.earlyRenew = { reason: 'user_retry', at: this._now(), epoch: this.epoch };
      this._persist();
      this._emitStatus();
      return true;
    };

    /** Apply an epoch_floor from a provision/renew ACK to the pending epoch. */
    gate.noteEpochFloor = function (floor, source) {
      var f = Number(floor);
      if (!isInt(f) || f < 0) return false;
      var p = this.pendingRenew;
      if (!p || Number(p.epoch) > f) return false;
      var bumps = Number(p.floorBumps) || 0;
      // Same cap as the ACK/state paths: a hostile/buggy HU raising the floor
      // forever must terminate instead of looping.
      if (bumps >= ROLLING_FLOOR_MAX_BUMPS) {
        this._markFloorStuck(String(source || 'floor'), f);
        return false;
      }
      p.epoch = f + 1;
      p.seed = bytesToHex(this._randomBytes(32));
      p.reqId = null;
      p.lastTs = 0;
      p.badEpochAttempts = 0;
      p.floorBumps = bumps + 1;
      p.possiblyApplied = false;
      p.lastError = 'epoch_floor';
      if (this.enabled) this.earlyRenew = { reason: String(source || 'epoch_floor'), at: this._now(), epoch: this.epoch };
      this._persist();
      this._emitStatus();
      return true;
    };

    /** Move nextIndex to the HU-reported next expected index (forward only). */
    gate._realignNext = function (target) {
      var t = Math.max(0, Math.min(TOTAL_TOKENS, Number(target)));
      if (!isInt(t)) return false;
      // Never rewind: a stale/late failed ACK must not re-issue consumed codes.
      if (t < this.nextIndex) return false;
      if (t > this.nextIndex) this._failInflightBelow(t, 'not confirmed (код уже использован ГУ)');
      this.nextIndex = t;
      this._persist();
      this._emitStatus();
      return true;
    };

    /**
     * Switch to the pending epoch. Everything from the old epoch is dropped:
     * old outbox entries become "not confirmed", old ACK cache entries are
     * removed, and only the active seed/epoch/nextIndex remain.
     */
    gate._adoptPending = function (idx) {
      var p = this.pendingRenew;
      if (!p) return false;
      var oldEpoch = this.epoch;
      var keepReqId = p.reqId || null;
      this.seed = p.seed;
      this.epoch = p.epoch;
      // nextIndex is the first UNUSED index: 1000 means exhausted (needs renew), never 0.
      var nextRaw = Number(idx);
      this.nextIndex = isInt(nextRaw) ? Math.max(0, Math.min(TOTAL_TOKENS, nextRaw)) : 0;
      this.highWater = this.nextIndex;
      this.initialized = true;
      this.earlyRenew = null;
      this.modeRev = Math.max(this.modeRev, isInt(p.modeRev) ? p.modeRev : 0);
      this.pendingRenew = null;
      this._blocked = null;
      this._lastToken = null;
      this._failInflightEpoch(oldEpoch, 'not confirmed (эпоха кодов обновлена)', keepReqId);
      this._dropAckCacheEpoch(oldEpoch);
      // Remember the switch so a duplicate renew ACK (transport calls
      // onRenewAck and handleAck, which calls it again, possibly after restart)
      // is not treated as forgery.
      this._lastRenewAdopt = { epoch: this.epoch, reqId: keepReqId, at: this._now() };
      this._episodeQuarantineAt = 0;
      this._dropStaleStandby();
      this._persist();
      this._emitStatus();
      return true;
    };

    /* --------------------------- in-flight --------------------------- */

    gate._publicInflight = function (e) {
      if (!e) return null;
      return {
        reqId: e.reqId,
        cmd: e.cmd,
        epoch: e.epoch,
        idx: e.idx,
        attempts: e.attempts,
        state: e.state,
        confirmed: e.state === 'confirmed',
        label: e.state === 'confirmed' ? 'подтверждено'
          : (e.state === 'failed' ? (e.reason || 'не подтверждено')
            : (e.timedOut ? 'таймаут отправки: можно повторить (тот же код)' : (e.pendingLabel || 'ожидает подтверждения'))),
        reason: e.reason || '',
        createdAt: e.createdAt,
        lastSentAt: e.lastSentAt,
        ttlMs: e.ttlMs,
        ageMs: Math.max(0, this._now() - e.createdAt),
        retryable: e.state === 'pending',
        timedOut: !!e.timedOut,
        sameTokenOnRetry: e.state === 'pending',
      };
    };

    gate._pruneInflight = function () {
      var self = this;
      var max = this.opts.maxInflight;
      var ids = Object.keys(this.inflight);
      if (ids.length <= max) return;
      var finished = ids.filter(function (id) { return self.inflight[id].state !== 'pending'; })
        .sort(function (a, b) { return (self.inflight[a].finishedAt || 0) - (self.inflight[b].finishedAt || 0); });
      while (Object.keys(this.inflight).length > max && finished.length) delete this.inflight[finished.shift()];
      var pending = Object.keys(this.inflight).filter(function (id) { return self.inflight[id].state === 'pending'; })
        .sort(function (a, b) { return self.inflight[a].createdAt - self.inflight[b].createdAt; });
      while (pending.length > max) {
        var id = pending.shift();
        var e = this.inflight[id];
        e.state = 'failed';
        e.reason = 'not confirmed (outbox overflow)';
        e.finishedAt = this._now();
      }
    };

    gate._pruneAckCache = function () {
      var ids = Object.keys(this.ackCache);
      if (ids.length <= this.opts.maxAckCache) return;
      var self = this;
      ids.sort(function (a, b) { return (self.ackCache[a].at || 0) - (self.ackCache[b].at || 0); });
      while (ids.length > this.opts.maxAckCache) delete this.ackCache[ids.shift()];
    };

    gate._failInflightEpoch = function (epoch, reason, exceptReqId) {
      var now = this._now();
      var ids = Object.keys(this.inflight);
      for (var i = 0; i < ids.length; i++) {
        var e = this.inflight[ids[i]];
        if (e.state !== 'pending') continue;
        if (exceptReqId != null && String(e.reqId) === String(exceptReqId)) continue;
        if (e.epoch !== epoch) continue;
        e.state = 'failed';
        e.reason = reason;
        e.finishedAt = now;
      }
    };

    gate._failAllPending = function (reason) {
      var now = this._now();
      var ids = Object.keys(this.inflight);
      for (var i = 0; i < ids.length; i++) {
        var e = this.inflight[ids[i]];
        if (e.state !== 'pending') continue;
        e.state = 'failed';
        e.reason = reason;
        e.finishedAt = now;
      }
    };

    /** Entries below a new HU-confirmed index were already consumed. */
    gate._failInflightBelow = function (index, reason) {
      var now = this._now();
      var ids = Object.keys(this.inflight);
      for (var i = 0; i < ids.length; i++) {
        var e = this.inflight[ids[i]];
        if (e.state !== 'pending') continue;
        if (e.idx == null || e.idx >= index) continue;
        e.state = 'failed';
        e.reason = reason;
        e.finishedAt = now;
      }
    };

    gate._dropAckCacheEpoch = function (epoch) {
      var ids = Object.keys(this.ackCache);
      for (var i = 0; i < ids.length; i++) {
        var c = this.ackCache[ids[i]];
        // Entries without an epoch cannot be proven to belong to the new epoch.
        if (c.epoch === epoch || c.epoch == null) delete this.ackCache[ids[i]];
      }
    };

    /** Expire pending commands (-> failed "not confirmed") and old cached ACKs. */
    gate.sweep = function () {
      if (this._sweeping) return false;
      this._sweeping = true;
      var changed = false;
      try {
        var now = this._now();
        var ids = Object.keys(this.inflight);
        for (var i = 0; i < ids.length; i++) {
          var e = this.inflight[ids[i]];
          if (e.state === 'pending' && now - e.createdAt > e.ttlMs) {
            e.state = 'failed';
            e.reason = 'not confirmed (TTL истёк)';
            e.finishedAt = now;
            changed = true;
            this._alertOnce('rolling_cmd_timeout', 'Команда не подтверждена за TTL: ' + (e.cmd || '') + ' #' + String(e.reqId).slice(0, 8), { reqId: e.reqId });
          }
          if (e.state !== 'pending' && now - (e.finishedAt || e.createdAt) > e.ttlMs) {
            delete this.inflight[ids[i]];
            changed = true;
          }
        }
        var aids = Object.keys(this.ackCache);
        for (var k = 0; k < aids.length; k++) {
          if (now - (this.ackCache[aids[k]].at || 0) > this.opts.ackCacheTtlMs) {
            delete this.ackCache[aids[k]];
            changed = true;
          }
        }
      } finally {
        this._sweeping = false;
      }
      return changed;
    };

    /** Optional periodic sweep; stopSweeper() must be called on disconnect. */
    gate.startSweeper = function (intervalMs) {
      this.stopSweeper();
      if (typeof setInterval !== 'function') return false;
      var self = this;
      this._sweepTimer = setInterval(function () { self.sweep(); }, Math.max(1000, Number(intervalMs) || 15000));
      if (this._sweepTimer && typeof this._sweepTimer.unref === 'function') this._sweepTimer.unref();
      return true;
    };

    gate.stopSweeper = function () {
      if (this._sweepTimer && typeof clearInterval === 'function') clearInterval(this._sweepTimer);
      this._sweepTimer = null;
    };

    /* ---------------------- broker quarantine policy ---------------------- */

    gate._raiseBrokerEvent = function (entry, eventName) {
      if (typeof this.opts.onAlert === 'function') {
        try { this.opts.onAlert(entry); } catch (e) { /* ignore */ }
      }
      if (root && typeof root.dispatchEvent === 'function' && typeof root.CustomEvent === 'function') {
        try { root.dispatchEvent(new root.CustomEvent(eventName || 'changan-broker-quarantine', { detail: entry })); } catch (e) { /* ignore */ }
      }
      return entry;
    };

    /** Security/tamper alert: auto-quarantine the current broker if known. */
    gate._maybeQuarantine = function (entry) {
      if (!entry || SECURITY_ALERT_TYPES.indexOf(entry.type) < 0) return null;
      // Late/duplicate/desynced renew ACKs are never proof of forgery: never
      // auto-quarantine the working broker for them (explicit bad_token/replay
      // paths keep their own handling).
      if (entry.type === 'rolling_unexpected_ack' || entry.type === 'rolling_ack_mismatch') return null;
      // Rolling disabled: a rolling/epoch/renew alert is desync noise, never a
      // reason to isolate the broker.
      if (!this.enabled && isRollingReason(entry.type + ' ' + entry.message)) return null;
      var DESYNC_TYPES = ['rolling_unknown_epoch', 'rolling_state_mismatch',
        'rolling_replay_suspected', 'rolling_bad_state', 'rolling_unexpected_ack',
        'rolling_ack_mismatch'];
      var DESYNC_SKIP_ACTIVE = ['rolling_unknown_epoch', 'rolling_state_mismatch',
        'rolling_bad_state', 'rolling_unexpected_ack', 'rolling_ack_mismatch'];
      // Desync is not tamper: while a renew/resync is active or the gate is
      // already waiting/recovering, never quarantine brokers in a loop.
      // (replay_suspected keeps its single quarantine as a possible second client.)
      if (DESYNC_SKIP_ACTIVE.indexOf(entry.type) >= 0
          && (this.pendingRenew || this.earlyRenew || this._blocked)) return null;
      if (DESYNC_TYPES.indexOf(entry.type) >= 0) {
        var lastQ = Number(this._episodeQuarantineAt) || 0;
        if (lastQ && this._now() - lastQ < 10 * 60 * 1000) return null;
      }
      if (this.opts.autoQuarantine === false || this._quarantining) return null;
      if (!this._brokerCtx || !this._brokerCtx.active) return null;
      this._quarantining = true;
      try {
        var res = this.quarantineBroker(entry.message, { sourceAlert: entry.type });
        if (DESYNC_TYPES.indexOf(entry.type) >= 0) this._episodeQuarantineAt = this._now();
        return res;
      } catch (e) { return null; }
      finally { this._quarantining = false; }
    };

    /* --------------------------- public API --------------------------- */

    /**
     * init(seed, epoch, index[, opts]) - set the active epoch (enables rolling)
     * or restore the persisted one when called without arguments.
     * Seed: 64 hex chars or Uint8Array(32); index = next token index (0..1000).
     */
    gate.init = function (seed, epoch, index, opts) {
      if (opts) this._configure(opts);
      if (seed != null) {
        var oldEpoch = this.epoch;
        var oldSeed = this.seed;
        var keepRevoked = this._isDeviceRevoked() ? this._blocked : null;
        this.seed = normalizeSeed(seed);
        this.epoch = validEpoch(epoch, 'epoch');
        this.nextIndex = validIndex(index, 'index');
        this.highWater = this.nextIndex;
        this.earlyRenew = null;
        this.enabled = true;
        this.pendingRenew = null;
        // A trust revocation is never lifted by re-initialising the list.
        this._blocked = keepRevoked;
        if (!keepRevoked) {
          this.alerts = [];
          this.lastAlert = null;
        }
        this._lastToken = null;
        this.initialized = true;
        if (oldSeed && (Number(oldEpoch) !== Number(this.epoch) || oldSeed !== this.seed)) {
          this._failInflightEpoch(oldEpoch, 'not confirmed (эпоха кодов обновлена)', null);
          this._dropAckCacheEpoch(oldEpoch);
        }
        this._dropStaleStandby();
        this._persist();
      } else {
        this._restore();
      }
      this._emitStatus();
      return this;
    };

    /**
     * adoptProvision(ack) - apply the HU-generated double-buffer list:
     *   {ok, confirmed, active_epoch, active_seed, standby_epoch, standby_seed,
     *    start_idx:0, tokens_per_epoch:1000, rolling_device}
     * The active list becomes the working epoch (init), the reserve list is
     * persisted separately for the next rotate. Returns {ok, epoch, standby}.
     */
    gate.adoptProvision = function (ack, opts) {
      var j = ack && typeof ack === 'object' ? ack : {};
      var o = opts && typeof opts === 'object' ? opts : {};
      // A late/duplicate provision ACK must never lift a device revocation.
      if (this._isDeviceRevoked()) return { ok: false, error: 'device_revoked', revoked: true };
      // Only an explicit success ACK may replace the active list.
      if (j.ok === false || j.ack === false || j.success === false || j.confirmed === false) {
        return { ok: false, error: String(j.error || j.reason || 'rejected') };
      }
      var ownDev = String(this.deviceId || '').trim().toLowerCase();
      var ackDev = j.rolling_device != null ? String(j.rolling_device).trim().toLowerCase() : '';
      if (ackDev && ownDev && ackDev !== ownDev) return { ok: false, error: 'bad_device' };
      var activeSeed = String(j.active_seed != null ? j.active_seed : (j.seed != null ? j.seed : '')).trim().toLowerCase();
      var activeEpoch = Number(j.active_epoch != null ? j.active_epoch : j.epoch);
      // HU ACK may carry start_idx (next unused code) and next_idx; prefer next_idx
      // so a legacy HU that consumed index 0 during provision (start_idx:0, next_idx:1)
      // does not make the first command a replay.
      var start = 0;
      if (j.next_idx != null) start = Number(j.next_idx);
      else if (j.start_idx != null) start = Number(j.start_idx);
      else if (j.index != null) start = Number(j.index) + 1;
      if (!isHex64(activeSeed)) return { ok: false, error: 'bad_active_seed' };
      if (!isInt(activeEpoch) || activeEpoch < 0) return { ok: false, error: 'bad_active_epoch' };
      if (!isInt(start) || start < 0 || start > TOTAL_TOKENS) return { ok: false, error: 'bad_start_idx' };
      if (start >= TOTAL_TOKENS) start = TOTAL_TOKENS; // exhausted, not 0
      // A correlated ACK (transport's provision/rotate request) is authoritative
      // even when the HU restarted the slot at a lower epoch (revoke->unblock or
      // slot reset gives epoch 1). Unsolicited ACKs must not downgrade the epoch
      // or replace the seed of the current epoch.
      var authoritative = o.authoritative === true
        || !!(ackDev && ownDev && ackDev === ownDev && (j.confirmed === true || j.ok === true));
      if (this.initialized && !authoritative) {
        if (activeEpoch < Number(this.epoch || 0)) return { ok: false, error: 'stale_epoch' };
        if (activeEpoch === Number(this.epoch || 0) && this.seed !== activeSeed) return { ok: false, error: 'epoch_seed_conflict' };
      }
      var standbySeed = String(j.standby_seed != null ? j.standby_seed : '').trim().toLowerCase();
      var standbyEpoch = Number(j.standby_epoch);
      // Duplicate/late ACK for the list already in use must never rewind
      // nextIndex: only a new epoch/seed is adopted.
      var same = this.initialized && this.seed === activeSeed && Number(this.epoch) === activeEpoch;
      if (!same) {
        this.init(activeSeed, activeEpoch, start);
      } else if (start > this.nextIndex) {
        // HU already consumed further in this same epoch: move forward only.
        this._realignNext(start);
      }
      if (standbySeed || j.standby_epoch != null) {
        this.standby = isHex64(standbySeed) && isInt(standbyEpoch) && standbyEpoch > activeEpoch
          ? { seed: standbySeed, epoch: standbyEpoch }
          : null;
      } else {
        // ACK без standby-полей: старый резерв (возможно, эпохи <= активной)
        // больше не актуален и не должен переживать adoptProvision (R4 P3).
        this.standby = null;
      }
      this._persistStandby();
      if (this.nextIndex >= TOTAL_TOKENS) {
        this._requestEarlyRenew('exhausted');
        this._persist();
      }
      this._emitStatus();
      return { ok: true, epoch: activeEpoch, next: this.nextIndex, standby: this.standby ? this.standby.epoch : null, duplicate: same };
    };

    /**
     * attachToken(cmd, params) - single-packet flow: assigns
     * rolling_epoch/rolling_idx/rolling_tok to params once and increments the
     * index. Read-only commands (and everything while rolling is disabled) are
     * exempt. Throws RollingCodeError when blocked/exhausted: do not send then.
     */
    gate.attachToken = function (cmd, params) {
      var p = params && typeof params === 'object' ? params : {};
      var name = normalizeCmd(cmd);
      if (isTokenlessCmd(name)) return p;       // E2E-only/read-only: never a token
      if (!this.enabled && !(this._disablePending && this.seed)) return p; // disabled: no rolling fields at all
      if (p.rolling_tok != null) return p;      // idempotent: never two tokens for one packet
      if (this._blocked) {
        // P2-6: незавершённое включение (ожидание ACK set_security) не должно
        // блокировать команды: пока ГУ ещё с rolling off, они идут без токена;
        // если ГУ уже включила rolling — честный отказ ГУ. Проверяется ДО
        // _ensureInit: у только что включённого гейта ещё нет seed.
        if (this._blocked.code === 'ROLLING_REENABLE_PENDING') return p;
        var recovery = name === 'rolling_renew' && this.pendingRenew
          && (this._blocked.code === 'ROLLING_UNKNOWN_EPOCH');
        if (!recovery) throw rollingError('ROLLING_BLOCKED', 'Коды остановлены: ' + (this._blocked.message || this._blocked.code));
        // Documented recovery/resync exception: no usable active token.
        return p;
      }
      this._ensureInit();
      if (!this.seed) {
        if ((name === 'rolling_renew' && this.pendingRenew) || name === 'set_security') return p;
        throw rollingError('ROLLING_NOT_INIT', 'Нет активного seed');
      }
      if (this.nextIndex >= TOTAL_TOKENS) {
        if (name === 'rolling_renew') return p; // exhaustion recovery: tokenless renew
        if (this._disablePending) return p; // HU is being disabled: token ignored if already off
        this._requestEarlyRenew('exhausted');
        this._alertOnce('rolling_need_renew', 'Коды эпохи исчерпаны: нужна новая эпоха (rolling_renew)', { epoch: this.epoch, next: this.nextIndex });
        throw rollingError('ROLLING_NEED_RENEW', 'Коды эпохи исчерпаны: требуется обновление эпохи');
      }
      return this._assignToken(name, p);
    };

    /** needsRenew() - true from index 800, at exhaustion, or after HU resync/need_renew. */
    gate.needsRenew = function () {
      // After the floor cap a retry can never succeed: stop the renew loop.
      // The status warning asks the user to reconnect/reset on the HU.
      if (this._floorStuck()) return false;
      return this.enabled && this.initialized
        && (this.nextIndex >= RENEW_THRESHOLD || !!this.earlyRenew);
    };

    /**
     * prepareRenew([opts]) - builds the single rolling_renew command.
     * First call creates {new_epoch, new_seed, start_idx:0, ts}; later calls
     * return a retry with the SAME seed/epoch (fresh ts) until onRenewAck().
     * attachToken('rolling_renew', params) is still called by the transport.
     */
    gate.prepareRenew = function (opts) {
      if (!this.enabled) return null;
      this._ensureInit();
      if (this._isDeviceRevoked()) return null; // revoked: no retry until unblocked on HU
      var force = !!(opts && opts.force);
      if (this.pendingRenew) {
        if (this._floorStuck()) {
          if (!force) return null;
          this._retryFloorStuck();
        }
        this.pendingRenew.attempts += 1;
        this._persist();
        return this._renewCommand();
      }
      if (!force && !this.needsRenew()) return null;
      var epoch = this.epoch + 1;
      if (force && this._blocked && this._blocked.code === 'ROLLING_UNKNOWN_EPOCH' && isInt(this._blocked.huEpoch)) {
        epoch = this._blocked.huEpoch + 1;
      }
      var seedBytes = this._randomBytes(32);
      this.pendingRenew = {
        seed: bytesToHex(seedBytes),
        epoch: epoch,
        modeRev: this.modeRev + 1,
        createdAt: this._now(),
        attempts: 1,
        reqId: null,
        lastTs: 0,
      };
      try { seedBytes.fill(0); } catch (e) { /* ignore */ }
      this._persist();
      this._emitStatus();
      return this._renewCommand();
    };

    /** markRenewSent(reqId) - optional correlation of the ACK to the request. */
    gate.markRenewSent = function (reqId) {
      if (!this.pendingRenew) return false;
      this.pendingRenew.reqId = reqId != null ? String(reqId) : null;
      this._persist();
      return true;
    };

    /**
     * prepareInitialRenew([opts]) - initial provisioning / recovery when the
     * gate has no seed yet. Builds the tokenless rolling_renew
     * {new_epoch,new_seed,start_idx:0,ts}; retries reuse the same
     * seed/epoch/req_id until onRenewAck() switches to it.
     */
    gate.prepareInitialRenew = function (opts) {
      if (!this.enabled) return null;
      if (this._isDeviceRevoked()) return null; // revoked: no provisioning until unblocked on HU
      var o = opts || {};
      var huEpoch = Number(o.huEpoch);
      if (this.pendingRenew) {
        // After the floor cap an automatic retry can never succeed: do not
        // restart the doomed renew loop. Only an explicit user retry resets
        // the series once (target lastFloor+1).
        if (this._floorStuck()) {
          if (!o.force) return null;
          this._retryFloorStuck();
        }
        this.pendingRenew.attempts += 1;
        this._persist();
        return this._renewCommand();
      }
      if (this.initialized && !o.force) return null;
      var epoch = Math.max(1, (Number(this.epoch) || 0) + 1, (Number.isFinite(huEpoch) ? huEpoch + 1 : 0));
      var seedBytes = this._randomBytes(32);
      this.pendingRenew = {
        seed: bytesToHex(seedBytes),
        epoch: epoch,
        createdAt: this._now(),
        attempts: 1,
        reqId: null,
        lastTs: 0,
      };
      try { seedBytes.fill(0); } catch (e) { /* ignore */ }
      this.old = null; // old state is deleted on adoption
      this._blocked = null;
      this._persist();
      this._emitStatus();
      return this._renewCommand();
    };

    /**
     * onRenewAck(ack) - handles the encrypted ACK of rolling_renew. On success
     * switches to the new seed/epoch at start index and drops the old epoch.
     * Returns true only when the switch happened.
     */
    gate.onRenewAck = function (ack) {
      // Rolling disabled: never adopt an epoch from an old/duplicate renew ACK.
      if (!this.enabled) return false;
      if (!this.initialized && !this.pendingRenew) this._ensureInit();
      var j = ack && typeof ack === 'object' ? ack : { ok: !!ack };
      var ackDevice = j.rolling_device != null ? String(j.rolling_device).trim().toLowerCase() : '';
      if (ackDevice && this.deviceId && ackDevice !== this.deviceId) {
        this._alert('rolling_ack_mismatch', 'ACK обновления относится к другому устройству', { ackDevice: ackDevice, deviceId: this.deviceId });
        return false;
      }
      var ackErr = String(j.error || j.reason || '').toLowerCase();
      var ackRes = String(j.result != null ? j.result : (j.status != null ? j.status : '')).toLowerCase();
      if (ackErr === 'device_revoked' || ackRes === 'device_revoked') {
        this._blockDeviceRevoked({ source: 'renew_ack', deviceId: this.deviceId });
        return false;
      }
      var p = this.pendingRenew;
      // A non-renew ACK (unblock/revoke) may carry epoch_floor + confirmed:true
      // and no req_id; it must never be read as a renew ACK. epoch_floor alone
      // is not a renew marker - only an explicit renew shape or our req_id is.
      var ackCmd = String(j.cmd || j.action || '').toLowerCase();
      var ackRollingCmd = String(j.rolling_cmd || '').toLowerCase();
      var nonRenewAck = ['rolling_unblock', 'rolling_revoke', 'rolling_device_remove'].indexOf(ackCmd) >= 0
        || ackRollingCmd === 'unblock' || ackRollingCmd === 'revoke';
      // epoch_floor on its own is not a renew marker (a rolling_unblock ACK
      // carries it with confirmed:true and no req_id). It only counts on an
      // explicit bad_epoch rejection.
      var badEpochSignal = j.epoch_floor != null
        && (j.ok === false || j.ack === false || j.success === false
          || String(j.error || j.reason || '').toLowerCase() === 'bad_epoch'
          || String(j.result != null ? j.result : '').toLowerCase() === 'bad_epoch');
      var renewish = !nonRenewAck && (j.cmd === 'rolling_renew' || j.action === 'rolling_renew' || j.ack === 'renew'
        || j.new_epoch != null || j.rolling_epoch != null || badEpochSignal
        || !!(p && p.reqId && j.req_id != null && String(j.req_id) === String(p.reqId)));
      var renewResult = String(j.result != null ? j.result : (j.status != null ? j.status : '')).toLowerCase();
      var err = String(j.error || j.reason || '').toLowerCase();
      var renewFail = ['error', 'fail', 'failed', 'rejected', 'timeout', 'denied', 'bad_epoch', 'replay', 'bad_token', 'expired', 'need_renew'];
      var failed = j.ok === false || j.ack === false || j.success === false
        || renewFail.indexOf(renewResult) >= 0
        || (j.confirmed === false && j.pending !== true && j.ok !== true && j.ack !== true);
      if (!p) {
        if (renewish) {
          // Duplicate/late renew ACK (QoS1 dup, retry after reconnect/restart,
          // ACK without an epoch field) is benign when it does not contradict
          // the current epoch or the last adopted renewal: never alert/quarantine.
          var la = this._lastRenewAdopt;
          var hasDupEpoch = j.new_epoch != null || j.rolling_epoch != null || j.epoch != null;
          var dupEpoch = Number(j.new_epoch != null ? j.new_epoch : (j.rolling_epoch != null ? j.rolling_epoch : j.epoch));
          var ackRid0 = j.req_id != null ? String(j.req_id) : (j.requestId != null ? String(j.requestId) : null);
          if (!hasDupEpoch) return false;
          if (isInt(dupEpoch) && dupEpoch === Number(this.epoch)) return false;
          if (la && ((isInt(dupEpoch) && dupEpoch === Number(la.epoch))
            || (ackRid0 && la.reqId && ackRid0 === String(la.reqId)))) return false;
          // A failed/old-epoch renew ACK is desync noise, not forgery.
          if (failed) return false;
          this._alert('rolling_unexpected_ack', 'Получен ACK обновления кодов без запроса', { reqId: ackRid0 });
        }
        return false;
      }
      if (!renewish) return false; // normal ACK echoing rolling state - see onState()
      if (j.req_id != null && p.reqId && String(j.req_id) !== String(p.reqId)) return false;
      if (failed) {
        // HU renew is idempotent by epoch: a retry after the switch returns
        // bad_epoch. Keep the same pending seed/epoch; rolling_state adopts it.
        if (err === 'bad_epoch' || renewResult === 'bad_epoch') {
          // Monotonic epoch floor: an unblocked device may be below the HU
          // floor. Bump once to floor+1 with a fresh seed and retry.
          var floorRaw = j.epoch_floor != null ? j.epoch_floor : (j.epochFloor != null ? j.epochFloor : j.floor);
          var floor = Number(floorRaw);
          // Bump whenever the pending epoch is still at/below the HU floor and
          // the floor makes strict progress. The cap terminates a hostile or
          // buggy peer that keeps raising the floor forever.
          var floorBumps = Number(p.floorBumps) || 0;
          // A peer repeating bad_epoch with the same floor never bumps the
          // epoch, so the bump cap alone would loop forever. Count attempts
          // since the last bump toward the same cap.
          var badAttempts = (Number(p.badEpochAttempts) || 0) + 1;
          p.badEpochAttempts = badAttempts;
          if (badAttempts >= ROLLING_FLOOR_MAX_BUMPS) {
            this._markFloorStuck('ack', floorRaw != null && isInt(floor) ? floor : null);
            return false;
          }
          if (floorRaw != null && isInt(floor) && floor >= 0 && Number(p.epoch) <= floor) {
            if (floorBumps >= ROLLING_FLOOR_MAX_BUMPS) {
              this._markFloorStuck('ack', floor);
              return false;
            }
            p.floorBumps = floorBumps + 1;
            p.badEpochAttempts = 0; // progress: the attempt series restarts
            p.lastFloor = floor;
            p.epoch = floor + 1;
            p.seed = bytesToHex(this._randomBytes(32));
            p.reqId = null;
            p.lastTs = 0;
            p.possiblyApplied = false;
            this._persist();
            this._emitStatus();
            // After the bump needsRenew() is false again, so the transport
            // retry would send nothing: request the early renew explicitly.
            this._requestEarlyRenew('floor');
            return false;
          }
          p.possiblyApplied = true;
          p.lastError = 'bad_epoch';
          p.reqId = null; // fresh req_id: the HU dedup may cache the error ACK
          this._persist();
          return false;
        }
        // Fresh req_id on retry: never reuse an id the HU has cached an error for.
        p.reqId = null;
        this._persist();
        this._alertOnce('rolling_renew_rejected', 'ГУ отклонил обновление кодов: ' + (j.message || j.error || 'без причины'), { epoch: p.epoch });
        return false;
      }
      // Epoch mismatch is checked only for SUCCESSFUL ACKs (after the failed
      // branch): an error ACK may echo the HU's current epoch/floor and must
      // still drive bad_epoch/epoch_floor handling above.
      var ackEpoch = j.new_epoch != null ? j.new_epoch : (j.rolling_epoch != null ? j.rolling_epoch : j.epoch);
      if (ackEpoch != null && (!isInt(Number(ackEpoch)) || Number(ackEpoch) !== p.epoch)) {
        this._alert('rolling_ack_mismatch', 'ACK обновления относится к другой эпохе кодов', { ackEpoch: ackEpoch, pendingEpoch: p.epoch });
        return false;
      }
      // Success requires ok && confirmed && result ok. The HU canonical renew
      // ACK {ok, ack:"renew", action:"switch", activated:true} is its explicit
      // confirmation equivalent (the HU renew ACK has no "confirmed" field).
      var resultOk = renewResult === '' || ['ok', 'success', 'done', 'completed', 'accepted', 'switch', 'applied', 'renew'].indexOf(renewResult) >= 0;
      var strictFinal = j.ok === true && j.confirmed === true && resultOk;
      var huRenewAck = j.ok === true && j.confirmed !== false && resultOk
        && (j.activated === true || j.already === true || (j.ack === 'renew' && j.action === 'switch'));
      if (!strictFinal && !huRenewAck) return false;
      var start;
      if (j.next_idx != null) start = Number(j.next_idx);
      else if (j.index != null) start = Number(j.index) + 1; // HU ACK: consumed/start index
      else if (j.start_idx != null) start = Number(j.start_idx);
      else start = 0;
      if (!isInt(start) || start < 0 || start > TOTAL_TOKENS) start = 0;
      return this._adoptPending(start);
    };

    /**
     * onState(state) - reconciles with the HU rolling_state inside the
     * encrypted state: {epoch, index|next_idx}. Returns {handled:false} when
     * the state carries no rolling info (or rolling is disabled).
     */
    gate.onState = function (state) {
      // 5.54: lift a stale local ROLLING_DEVICE_REVOKED from the authoritative
      // HU blocked_devices (cmd_guard / rolling_state) even while rolling is
      // disabled locally: the HU may have already unblocked/reset our slot.
      // Fail-closed: our id in the list keeps the block; a state without any
      // blocked_devices list never clears it.
      if (this._isDeviceRevoked() && state && typeof state === 'object') {
        var cgBlk = state.cmd_guard && typeof state.cmd_guard === 'object' ? state.cmd_guard : null;
        var rsBlk = (state.rolling_state && typeof state.rolling_state === 'object') ? state.rolling_state
          : (state.rolling && typeof state.rolling === 'object') ? state.rolling : null;
        var blkList = (cgBlk && Array.isArray(cgBlk.blocked_devices)) ? cgBlk.blocked_devices
          : (rsBlk && Array.isArray(rsBlk.blocked_devices) ? rsBlk.blocked_devices : null);
        if (blkList) {
          var ownBlk = this._ensureDeviceId();
          var ownListed = false;
          if (ownBlk) {
            for (var bj = 0; bj < blkList.length; bj++) {
              var bEnt = blkList[bj];
              var bId = bEnt && typeof bEnt === 'object' ? (bEnt.device_id != null ? bEnt.device_id : bEnt.deviceId) : bEnt;
              if (String(bId != null ? bId : '').trim().toLowerCase() === ownBlk) { ownListed = true; break; }
            }
          }
          if (ownBlk && !ownListed) {
            this._clearDeviceRevoked('state_unblocked');
            if (!this.enabled) return { handled: true, device: ownBlk, revoked: false, unblocked: true };
          }
        }
      }
      if (!this.enabled) {
        // Disable pending: no renew while waiting for HU OFF; state is reconciled
        // by transport via cmd_guard.rolling_enabled.
        return { handled: false, disabled: true };
      }
      this._ensureInit();
      var parsed = parseRollingState(state);
      if (!parsed) return { handled: false };
      var raw = parsed.raw && typeof parsed.raw === 'object' ? parsed.raw : {};
      var devices = Array.isArray(raw.devices) ? raw.devices : null;
      var ownDev = this._ensureDeviceId();
      // blocked_devices is authoritative even when devices[] is missing or
      // truncated (legacy HU state): never lift a block while own id is listed.
      var blockedList = Array.isArray(raw.blocked_devices) ? raw.blocked_devices
        : (Array.isArray(raw.blockedDevices) ? raw.blockedDevices : null);
      var ownBlocked = false;
      if (blockedList && ownDev) {
        for (var bi = 0; bi < blockedList.length; bi++) {
          var bl = blockedList[bi];
          var bid = bl && typeof bl === 'object' ? (bl.device_id != null ? bl.device_id : bl.deviceId) : bl;
          if (String(bid != null ? bid : '').trim().toLowerCase() === ownDev) { ownBlocked = true; break; }
        }
      }
      var selected = null;
      if (devices && devices.length && ownDev) {
        for (var di = 0; di < devices.length; di++) {
          var d = devices[di];
          if (d && typeof d === 'object'
            && String(d.device_id != null ? d.device_id : (d.deviceId != null ? d.deviceId : '')).trim().toLowerCase() === ownDev) {
            selected = d;
            break;
          }
        }
        if (!selected) {
          // Own id is not in the HU device list: blocked_devices is still
          // authoritative. A non-empty devices[] without our id is a partial
          // or legacy snapshot, not proof of an unblock - keep the revoked
          // block unless blocked_devices explicitly omits us (fail-closed).
          if (ownBlocked) {
            this._blockDeviceRevoked({ source: 'state_blocklist', deviceId: ownDev });
            return { handled: true, device: ownDev, revoked: true, blocked: true };
          }
          if (blockedList) {
            var wasUnblockedNoSlot = this._clearDeviceRevoked('state_blocklist_unblocked');
            this._requestEarlyRenew('resync'); // no slot for this device: allow provisioning
            return wasUnblockedNoSlot
              ? { handled: true, device: ownDev, noDevice: true, blocked: false, unblocked: true, resync: true }
              : { handled: true, device: ownDev, noDevice: true, blocked: false };
          }
          if (this._isDeviceRevoked()) {
            return { handled: true, device: ownDev, revoked: true, blocked: true, noDevice: true };
          }
          // Top-level fields describe the legacy slot: never adopt them here.
          this._requestEarlyRenew('resync'); // no slot for this device: allow provisioning
          return { handled: true, device: ownDev, noDevice: true, blocked: false };
        }
        // A block list entry wins over a devices[] entry with revoked:false:
        // the two snapshots can disagree (import/forged state), and the block
        // must never be lifted by the weaker signal.
        if (ownBlocked) {
          this._blockDeviceRevoked({ source: 'state_blocklist', deviceId: ownDev });
          return { handled: true, device: ownDev, revoked: true, blocked: true };
        }
        if (selected.revoked === true) {
          this._blockDeviceRevoked({ source: 'state', deviceId: ownDev });
          return { handled: true, device: ownDev, revoked: true, blocked: true };
        }
        // HU explicitly reports this device as not revoked: clear a stale block.
        var wasUnblocked = this._clearDeviceRevoked('state_unrevoked');
        if (wasUnblocked && !this.initialized) {
          // Unblock after revoke: the HU slot was recreated (often at epoch 1),
          // so provision a fresh list instead of comparing epochs.
          return { handled: true, device: ownDev, unblocked: true, resync: true };
        }
        if (selected.seeded === false || selected.initialized === false) {
          this._requestEarlyRenew('resync');
          return { handled: true, device: ownDev, unseeded: true };
        }
      } else if (!devices || !devices.length) {
        // Legacy/truncated state without devices[]: blocked_devices decides.
        // A listed own id blocks even here (fail-closed, same as devices[]
        // path): the block list is authoritative over the missing snapshot.
        if (ownBlocked) {
          this._blockDeviceRevoked({ source: 'state_blocklist', deviceId: ownDev });
          return { handled: true, device: ownDev, revoked: true, blocked: true };
        }
        // Only an explicit blocked_devices list without our id lifts the block.
        // A state that carries neither devices[] nor blocked_devices is a
        // truncated/legacy snapshot, not an "unblocked" signal (fail-closed).
        if (blockedList && this._isDeviceRevoked()) {
          var wasUnblockedLegacy = this._clearDeviceRevoked('state_blocklist_unblocked');
          if (wasUnblockedLegacy && !this.initialized) {
            return { handled: true, device: ownDev, unblocked: true, resync: true };
          }
        }
      }
      var epoch = selected
        ? (selected.epoch != null ? Number(selected.epoch) : null)
        : (parsed.epoch != null ? Number(parsed.epoch) : null);
      var huNext = null;
      if (selected) {
        if (selected.next_idx != null) huNext = Number(selected.next_idx);
        else if (selected.index != null) huNext = Number(selected.index) + 1;
        else if (selected.last_idx != null) huNext = Number(selected.last_idx) + 1;
        else if (selected.last != null) huNext = Number(selected.last) + 1;
      } else if (parsed.next != null) huNext = Number(parsed.next);
      else if (parsed.last != null) huNext = Number(parsed.last) + 1;
      if (epoch == null && huNext == null) {
        return selected ? { handled: true, device: ownDev } : { handled: false };
      }
      // Legacy unseeded slot (epoch=-1) is a normal pre-provision snapshot,
      // not a bad state: request provisioning instead of alerting.
      if (!selected && (raw.unseeded === true || raw.initialized === false)) {
        this._requestEarlyRenew('resync');
        return { handled: true, unseeded: true };
      }
      if (epoch != null && (!isInt(epoch) || epoch < 0)) {
        this._alertOnce('rolling_bad_state', 'ГУ прислал некорректную эпоху кодов', parsed.raw, 600000);
        return { handled: true, error: 'bad_epoch' };
      }
      if (huNext != null && (!isInt(huNext) || huNext < 0 || huNext > TOTAL_TOKENS)) {
        this._alertOnce('rolling_bad_state', 'ГУ прислал некорректный счётчик кодов', parsed.raw, 600000);
        return { handled: true, error: 'bad_index' };
      }
      if (this._isDeviceRevoked()) {
        return { handled: true, device: ownDev, revoked: true, blocked: true };
      }
      // 1) HU reports our pending epoch as active (ACK lost / applied on HU):
      // adopt it BEFORE the floor check. On the HU epoch_floor >= active epoch,
      // so equality with the floor is normal, never a rejection.
      if (epoch != null && this.pendingRenew && epoch === this.pendingRenew.epoch) {
        var idx = huNext != null ? huNext : 0;
        this._adoptPending(idx);
        return { handled: true, device: ownDev, resync: 'adopted', epoch: epoch };
      }
      // 2) Pending epoch is NOT the active HU epoch and is at/below the floor:
      // it can never succeed, bump to floor+1 (attempt/bump cap terminates).
      if (selected) {
        var floorRaw = selected.epoch_floor != null ? selected.epoch_floor
          : (selected.epochFloor != null ? selected.epochFloor : selected.floor);
        var selFloor = Number(floorRaw);
        var pend = this.pendingRenew;
        var pendBumps = pend ? (Number(pend.floorBumps) || 0) : 0;
        if (pend && floorRaw != null && isInt(selFloor) && selFloor >= 0) {
          pend.lastFloor = Math.max(Number(pend.lastFloor) || 0, selFloor);
          if (Number(pend.epoch) <= selFloor) {
            // Same attempt cap as the ACK path: a non-advancing floor must
            // terminate instead of retrying forever.
            var stAttempts = (Number(pend.badEpochAttempts) || 0) + 1;
            pend.badEpochAttempts = stAttempts;
            if (stAttempts >= ROLLING_FLOOR_MAX_BUMPS) {
              this._markFloorStuck('state', selFloor);
              return { handled: true, device: ownDev, stuck: true, floor: selFloor };
            }
            if (pendBumps >= ROLLING_FLOOR_MAX_BUMPS) {
              this._markFloorStuck('state', selFloor);
              return { handled: true, device: ownDev, stuck: true, floor: selFloor };
            } else {
              pend.floorBumps = pendBumps + 1;
              pend.badEpochAttempts = 0; // progress: restart the attempt series
              pend.epoch = selFloor + 1;
              pend.seed = bytesToHex(this._randomBytes(32));
              pend.reqId = null;
              pend.lastTs = 0;
              pend.possiblyApplied = false;
              this._persist();
              this._emitStatus();
              this._requestEarlyRenew('floor');
              return { handled: true, device: ownDev, floorBumped: true, epoch: pend.epoch };
            }
          }
        }
      }
      if (this._blocked && this._blocked.code === 'ROLLING_REENABLE_PENDING') {
        return { handled: true, waiting: true };
      }
      var now = this._now();
      if (epoch != null && epoch < this.epoch) {
        // Authoritative HU is on a lower epoch (slot reset/reissued at epoch 1):
        // never block forever. Request a resync/provision; the correlated
        // provision ACK is accepted even when its epoch is lower.
        this._alertOnce('rolling_stale_state', 'Устаревшее состояние кодов от ГУ (эпоха ' + epoch + ' < ' + this.epoch + '): запрошена синхронизация', { huEpoch: epoch, phoneEpoch: this.epoch }, 60000);
        this._requestEarlyRenew('resync');
        return { handled: true, device: ownDev, stale: true, resync: true, epoch: epoch };
      }
      if (epoch != null && epoch > this.epoch) {
        this._blocked = { code: 'ROLLING_UNKNOWN_EPOCH', huEpoch: epoch, at: now, message: 'ГУ на эпохе ' + epoch + ', у телефона ' + this.epoch };
        this._requestEarlyRenew('resync');
        this._alertOnce('rolling_unknown_epoch', 'ГУ сообщает неизвестную эпоху кодов ' + epoch + ' (у телефона ' + this.epoch + ')', { huEpoch: epoch, phoneEpoch: this.epoch }, 3600000);
        this._persist();
        return { handled: true, blocked: true };
      }
      if (huNext == null) return { handled: true, epoch: epoch };
      if (huNext === this.nextIndex) {
        this._reconnectAt = 0;
        return { handled: true, ok: true };
      }
      var delta = huNext - this.nextIndex;
      // HU is AHEAD (delta > 0): those indices are already consumed. Always
      // realign forward, even inside the 50-code window, so the next command
      // never reuses a spent code (cached-ACK false success / replay alert).
      if (delta > 0) {
        if (delta > ACCEPT_WINDOW) {
          this._requestEarlyRenew('resync');
          this._alertOnce('rolling_replay_suspected', 'ГУ ожидает код далеко впереди счётчика телефона: возможен повтор или второй клиент', { huNext: huNext, phoneNext: this.nextIndex, delta: delta, window: ACCEPT_WINDOW }, 600000);
        }
        this._realignNext(huNext);
        return { handled: true, resync: true, delta: delta, nextIndex: this.nextIndex };
      }
      // Phone is ahead of HU (delta < 0): HU accepts unconsumed indices inside
      // the +/-50 window, so no resync inside the window.
      if (Math.abs(delta) <= ACCEPT_WINDOW) {
        return { handled: true, withinWindow: true, delta: delta };
      }
      this._requestEarlyRenew('resync');
      this._alertOnce('rolling_state_mismatch', 'Большое расхождение с ГУ по счётчику кодов', { huNext: huNext, phoneNext: this.nextIndex, delta: delta, window: ACCEPT_WINDOW }, 600000);
      // Never re-issue consumed tokens: the HU state may be stale.
      return { handled: true, resync: false, delta: delta, nextIndex: this.nextIndex };
    };

    /** onReconnect() - marks a transport reconnect; the next HU state reconciles. */
    gate.onReconnect = function () {
      this._reconnectAt = this._now();
      this._emitStatus();
      return this.status();
    };

    /** tokenFor(epoch, index) - token from the single active seed. */
    gate.tokenFor = function (epoch, index) {
      this._ensureInit();
      var e = Number(epoch);
      var i = Number(index);
      if (!isInt(e) || e < 0) throw rollingError('ROLLING_BAD_EPOCH', 'Некорректная эпоха: ' + epoch);
      if (!isInt(i) || i < 0 || i >= TOTAL_TOKENS) throw rollingError('ROLLING_BAD_INDEX', 'Некорректный индекс кода: ' + index);
      return tokenFromSeed(this._seedForEpoch(e), e, i);
    };

    /** deriveTokenAsync(epoch, index) - same token via WebCrypto when present.
     *  Cross-check helper only; the gate itself is synchronous. */
    gate.deriveTokenAsync = function (epoch, index) {
      var self = this;
      var subtle = root && root.crypto && root.crypto.subtle;
      try {
        this._ensureInit();
        var e = Number(epoch);
        var i = Number(index);
        if (!isInt(e) || e < 0) throw rollingError('ROLLING_BAD_EPOCH', 'Некорректная эпоха: ' + epoch);
        if (!isInt(i) || i < 0 || i >= TOTAL_TOKENS) throw rollingError('ROLLING_BAD_INDEX', 'Некорректный индекс кода: ' + index);
        var seed = hexToBytes(self._seedForEpoch(e));
        if (!subtle || typeof subtle.importKey !== 'function' || typeof subtle.sign !== 'function') {
          return Promise.resolve(tokenFromSeed(bytesToHex(seed), e, i));
        }
        return Promise.resolve()
          .then(function () { return subtle.importKey('raw', seed, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); })
          .then(function (key) { return subtle.sign('HMAC', key, utf8Bytes(MSG_PREFIX + '|' + e + '|' + i)); })
          .then(function (sig) { return bytesToHex(new Uint8Array(sig).slice(0, 4)); });
      } catch (err) {
        return Promise.reject(err);
      }
    };

    /* ---------------- command tracking (no false success) ---------------- */

    /**
     * beginCommand(reqId, cmd, params) - registers a sent control command
     * (the outbox entry). params must already carry the rolling fields.
     * A cached final ACK for the same req_id is applied immediately.
     */
    gate.beginCommand = function (reqId, cmd, params) {
      this.sweep();
      var id = String(reqId);
      var p = params && typeof params === 'object' ? params : {};
      var now = this._now();
      var e = {
        reqId: id,
        cmd: normalizeCmd(cmd),
        epoch: p.rolling_epoch != null ? Number(p.rolling_epoch) : null,
        idx: p.rolling_idx != null ? Number(p.rolling_idx) : null,
        tok: p.rolling_tok != null ? String(p.rolling_tok) : null,
        createdAt: now,
        lastSentAt: now,
        attempts: 1,
        ttlMs: this.opts.commandTtlMs,
        state: 'pending',
        reason: '',
        pendingLabel: '',
        ack: null,
        finishedAt: 0,
      };
      var cached = this.ackCache[id];
      if (cached) {
        var cls0 = classifyAck(cached.ack, id);
        if (cls0.status === 'confirmed') { e.state = 'confirmed'; e.ack = cached.ack; e.finishedAt = now; }
        else if (cls0.status === 'failed') { e.state = 'failed'; e.reason = cls0.reason; e.ack = cached.ack; e.finishedAt = now; }
        delete this.ackCache[id];
      }
      this.inflight[id] = e;
      this._pruneInflight();
      return this._publicInflight(e);
    };

    /**
     * handleAck(ack) - classifies an encrypted ACK. Final ACKs (confirmed or
     * failed) are cached by req_id even when no outbox entry exists yet.
     * Also drives onRenewAck() for rolling_renew ACKs.
     */
    gate.handleAck = function (ack) {
      this.sweep();
      var j = ack && typeof ack === 'object' && !Array.isArray(ack) ? ack : null;
      if (!j) return { status: 'unrelated' };
      // Mode revision is monotonic: an error ACK (ok:false, stale_mode_rev) or
      // a state echo may carry the HU's newer revision. Adopt it instead of
      // treating the rejection as rolling tampering.
      var ackModeRev = j.mode_rev != null ? j.mode_rev
        : (j.modeRev != null ? j.modeRev : (j.state && typeof j.state === 'object' ? j.state.mode_rev : null));
      if (ackModeRev != null) this.noteHuModeRev(ackModeRev);
      var rid = j.req_id != null ? String(j.req_id) : (j.requestId != null ? String(j.requestId) : (j.id != null ? String(j.id) : null));
      var ackErr0 = String(j.error || j.reason || '').toLowerCase();
      var ackRes0 = String(j.result != null ? j.result : (j.status != null ? j.status : '')).toLowerCase();
      if (ackErr0 === 'device_revoked' || ackRes0 === 'device_revoked') {
        this._blockDeviceRevoked({ source: 'ack', reqId: rid });
      } else if (j.revoked === true && (j.cmd === 'rolling_revoke' || j.action === 'rolling_revoke' || ackRes0 === 'revoked')) {
        // Self-revoke confirmed: stop locally too (unblock happens on the HU).
        this._blockDeviceRevoked({ source: 'revoke_ack', reqId: rid });
      }
      var renewish = j.cmd === 'rolling_renew' || j.action === 'rolling_renew' || j.ack === 'renew'
        || j.new_epoch != null || j.rolling_seed != null;
      if (!rid) {
        var r0 = null;
        if (renewish) { try { r0 = this.onRenewAck(j); } catch (e0) { r0 = false; } }
        return { status: 'unrelated', renew: r0 };
      }
      var e = this.inflight[rid];
      var cls = classifyAck(j, rid);
      var now = this._now();
      if (cls.status === 'failed') {
        var err = String(j.error || j.reason || '').toLowerCase();
        var res = String(j.result != null ? j.result : (j.status != null ? j.status : '')).toLowerCase();
        // A late failure of an old-epoch command must not trigger a renew of
        // the NEW epoch (e.g. expired/need_renew arriving after rotate).
        var errEpochRaw = j.rolling_epoch != null ? j.rolling_epoch : (e && e.epoch != null ? e.epoch : null);
        var errEpoch = errEpochRaw != null ? Number(errEpochRaw) : null;
        var staleEpochErr = errEpoch != null && isInt(errEpoch) && errEpoch !== Number(this.epoch);
        if (!staleEpochErr && (err.indexOf('need_renew') >= 0 || err.indexOf('out_of_window') >= 0 || err === 'resync'
          || err === 'bad_epoch' || err === 'expired'
          || res === 'need_renew' || res.indexOf('out_of_window') >= 0
          || res === 'bad_epoch' || res === 'expired')) {
          if (j.epoch_floor != null) { try { this.noteEpochFloor(Number(j.epoch_floor), 'ack'); } catch (eF) { /* ignore */ } }
          this._requestEarlyRenew(err || res || 'need_renew');
        }
        // HU may echo its rolling state in the ACK: realign the phone.
        if (j.rolling_epoch != null && Number(j.rolling_epoch) === this.epoch && j.rolling_idx != null) {
          var huLast = Number(j.rolling_idx);
          if (isInt(huLast) && huLast >= -1) this._realignNext(huLast + 1);
        }
      }
      if (cls.status === 'confirmed' || cls.status === 'failed') {
        this.ackCache[rid] = {
          ack: j,
          at: now,
          epoch: e ? e.epoch : (j.rolling_epoch != null ? Number(j.rolling_epoch) : null),
        };
        this._pruneAckCache();
      }
      // Renewal ACKs drive the epoch switch; the switch drops old-epoch caches
      // (including this ACK's cache entry) while the outbox entry stays.
      var renew = null;
      if (renewish) {
        try { renew = this.onRenewAck(j); } catch (e2) { renew = false; }
      }
      if (e) {
        if (cls.status === 'confirmed') { e.state = 'confirmed'; e.ack = j; e.finishedAt = now; }
        else if (cls.status === 'failed') {
          e.state = 'failed';
          e.reason = this._isDeviceRevoked() ? 'not confirmed (устройство отозвано)' : cls.reason;
          e.ack = j; e.finishedAt = now;
        }
        else if (cls.status === 'pending') { e.pendingLabel = cls.label; }
        return { reqId: rid, status: cls.status, confirmed: cls.status === 'confirmed', label: cls.label, renew: renew, outcome: this._publicInflight(e) };
      }
      return { reqId: rid, status: cls.status, confirmed: cls.status === 'confirmed', label: cls.label, renew: renew, cached: cls.status !== 'unrelated' };
    };

    /** retryCommand(reqId) - returns the SAME token/nonce fields, no advance. */
    gate.retryCommand = function (reqId) {
      this.sweep();
      var e = this.inflight[String(reqId)];
      if (!e) return null;
      if (e.state === 'confirmed') return { reqId: e.reqId, state: 'confirmed', send: false, label: 'подтверждено' };
      var now = this._now();
      // A send/ACK timeout is not terminal: the pending entry (or one that an
      // older path marked failed with a timeout reason) stays retryable until
      // TTL. The exact payload is resent by transport with the same req_id.
      var timeoutish = e.timedOut === true || /timeout|таймаут|timed[ _-]?out/i.test(String(e.reason || ''));
      if (e.state === 'failed' && !timeoutish) {
        return { reqId: e.reqId, state: 'failed', send: false, reason: e.reason, label: e.reason || 'не подтверждено' };
      }
      if (now - e.createdAt > e.ttlMs) {
        e.state = 'failed';
        e.reason = 'not confirmed (TTL истёк)';
        e.finishedAt = now;
        return { reqId: e.reqId, state: 'failed', send: false, reason: e.reason, label: e.reason };
      }
      if (e.state === 'failed') {
        // Timed-out entry: keep the same req_id/token so a late ACK still
        // correlates and the HU dedup cache prevents double execution.
        e.state = 'pending';
        e.reason = '';
        e.finishedAt = 0;
      }
      e.attempts += 1;
      e.lastSentAt = this._now();
      e.timedOut = false;
      e.pendingLabel = '';
      return {
        reqId: e.reqId,
        state: 'pending',
        send: true,
        attempt: e.attempts,
        cmd: e.cmd,
        rolling_epoch: e.epoch,
        rolling_idx: e.idx,
        rolling_tok: e.tok,
        reusePayload: true, // resend the same req_id / nonce / encrypted packet
        label: 'повтор с тем же кодом',
      };
    };

    /** failCommand(reqId, reason) - terminal failure (disconnect). A send
     *  timeout is NOT terminal: the entry stays retryable until TTL. */
    gate.failCommand = function (reqId, reason) {
      var e = this.inflight[String(reqId)];
      if (!e) return null;
      var why = String(reason || 'not confirmed');
      if (e.state === 'pending' && /timeout|таймаут|timed[ _-]?out/i.test(why)) {
        e.timedOut = true;
        e.lastTimeoutAt = this._now();
        e.pendingLabel = 'таймаут отправки: можно повторить (тот же код)';
        return this._publicInflight(e);
      }
      if (e.state === 'pending') {
        e.state = 'failed';
        e.reason = why;
        e.finishedAt = this._now();
        this._alertOnce('rolling_cmd_unconfirmed', 'Команда не подтверждена: ' + e.reason, { reqId: e.reqId });
      }
      return this._publicInflight(e);
    };

    /** timeoutCommand(reqId) - single send timed out; keep pending until TTL. */
    gate.timeoutCommand = function (reqId) {
      return this.failCommand(reqId, 'not confirmed (timeout)');
    };

    /** failAllPending(reason) - on disconnect or security disable. */
    gate.failAllPending = function (reason) {
      this._failAllPending(String(reason || 'not confirmed'));
    };

    /** takeCachedAck(reqId) - final ACK received before/without an outbox entry. */
    gate.takeCachedAck = function (reqId) {
      this.sweep();
      var id = String(reqId);
      var c = this.ackCache[id];
      if (!c) return null;
      delete this.ackCache[id];
      return c.ack;
    };

    /** commandOutcome(reqId) - current state of an outbox entry or cached ACK. */
    gate.commandOutcome = function (reqId) {
      this.sweep();
      var id = String(reqId);
      var e = this.inflight[id];
      if (e) return this._publicInflight(e);
      var c = this.ackCache[id];
      if (c) {
        var cls = classifyAck(c.ack, id);
        var state = cls.status === 'confirmed' ? 'confirmed' : (cls.status === 'failed' ? 'failed' : 'pending');
        // Same shape as _publicInflight: a cached pending ACK is retryable
        // (and protected from _sentPayloads eviction) until the cache TTL.
        return {
          reqId: id,
          state: state,
          confirmed: state === 'confirmed',
          label: cls.label || (cls.status === 'failed' ? (cls.reason || 'не подтверждено') : 'ожидает подтверждения'),
          reason: cls.reason || '',
          retryable: state === 'pending',
          timedOut: false,
          sameTokenOnRetry: state === 'pending',
          cached: true,
        };
      }
      return { reqId: id, state: 'unknown', confirmed: false, label: 'нет данных' };
    };

    /* ----------------------------- toggles ----------------------------- */

    /**
     * setRollingEnabled(bool) - persists the toggle and returns the commands
     * the integration must send E2E-encrypted+signed:
     *   {set_security: {rolling_enabled, confirm_mode_enabled, ts},
     *    rolling_renew: null | {new_epoch, new_seed, start_idx:0, ts}}
     * Disabling clears seed/tokens/pending; enabling creates a fresh seed for
     * epoch+1 that the HU must adopt via rolling_renew (send it first, then
     * set_security after the ACK).
     */
    /** Remaining one-time codes (app.js rollingRemaining()). */
    gate.getRemaining = function () {
      return this.initialized && this.enabled ? Math.max(0, TOTAL_TOKENS - this.nextIndex) : 0;
    };

    /** Optional app hooks (attach/check) - stored for the transport bridge. */
    gate.setRollingCodeHooks = function (hooks) {
      this.hooks = hooks && typeof hooks === 'object' ? hooks : null;
      return this;
    };

    gate.setRollingEnabled = function (on) {
      var want = !!on;
      var ts = this._now();
      if (want && this._isDeviceRevoked()) {
        return { changed: false, enabled: this.enabled, revoked: true, confirm_mode: this.confirmMode, mode_rev: this.modeRev, set_security: null, rolling_renew: null, resync: false, ts: ts, message: 'Устройство отозвано на ГУ' };
      }
      if (want && want === this.enabled) {
        return { changed: false, enabled: this.enabled, confirm_mode: this.confirmMode, mode_rev: this.modeRev, set_security: null, rolling_renew: null, resync: false, ts: ts };
      }
      // Disable ALWAYS mints a new revision and a tokenless set_security packet,
      // even when the local flag is already false or the gate is blocked or
      // revoked: the HU may still believe rolling is on, and this packet is the
      // only way to repair that desync. Enabling keeps set_security -> (ACK) ->
      // rolling_renew.
      var wasEnabled = this.enabled;
      this.modeRev += 1;
      var result = { changed: true, enabled: want, confirm_mode: this.confirmMode, mode_rev: this.modeRev, set_security: null, rolling_renew: null, resync: true, ts: ts, was_enabled: wasEnabled };
      if (!want) {
        // Tokenless by design: after a disable/revoke there may be no seed, and
        // set_security is E2E-only exempt on the HU gate anyway.
        var params = { rolling_cmd: 'set_security', rolling_enabled: false, confirm_mode_enabled: !!this.confirmMode, mode_rev: this.modeRev, ts: ts };
        // A revocation is a trust decision: disabling rolling must not clear it.
        var keepRevoked = this._isDeviceRevoked() ? this._blocked : null;
        // Keep the active seed/standby until the HU confirms OFF (ACK or live
        // cmd_guard.rolling_enabled:false): a lost ACK / asleep HU must not leave
        // the HU requiring codes while the phone has none.
        var preserve = !!(wasEnabled || this._disablePending) && !!this.seed && !!this.initialized;
        this.enabled = false;
        if (preserve) {
          this._disablePending = true;
          this._disableWasEnabled = true;
          this.earlyRenew = null;
          this._blocked = keepRevoked;
          this._lastToken = null;
          this._persist();
        } else {
          this._disablePending = false;
          this._disableWasEnabled = false;
          this.seed = '';
          this.epoch = 0;
          this.nextIndex = 0;
          this.highWater = 0;
          this.earlyRenew = null;
          this.pendingRenew = null;
          this.standby = null;
          this.initialized = false;
          this._persistStandby();
          this._blocked = keepRevoked;
          this._lastToken = null;
          this._failAllPending('not confirmed (rolling отключён)');
          this.ackCache = {};
          this._persist();
        }
        result.set_security = { cmd: 'set_security', action: 'set_security', params: params, skipToken: true };
      } else {
        if (this._disablePending) {
          // Re-enabling while a disable was unconfirmed: the HU may have wiped
          // its seeds already, so drop the old local list and provision anew.
          this._disablePending = false;
          this._disableWasEnabled = false;
          this.seed = '';
          this.nextIndex = 0;
          this.highWater = 0;
          this.pendingRenew = null;
          this.standby = null;
          this._persistStandby();
        }
        this.enabled = true;
        this.earlyRenew = null;
        this.highWater = 0;
        var seedBytes = this._randomBytes(32);
        this.pendingRenew = {
          seed: bytesToHex(seedBytes),
          epoch: (this.epoch || 0) + 1,
          modeRev: this.modeRev,
          createdAt: ts,
          attempts: 1,
          reqId: null,
          lastTs: ts,
        };
        try { seedBytes.fill(0); } catch (e) { /* ignore */ }
        this.nextIndex = 0;
        this._blocked = { code: 'ROLLING_REENABLE_PENDING', huEpoch: null, at: ts, message: 'Ожидание ACK повторного включения' };
        this._persist();
        result.rolling_renew = this._renewCommand();
        result.set_security = {
          cmd: 'set_security',
          action: 'set_security',
          params: { rolling_cmd: 'set_security', rolling_enabled: true, confirm_mode_enabled: !!this.confirmMode, mode_rev: this.modeRev, ts: ts },
          skipToken: true,
          after: 'rolling_renew_ack',
        };
      }
      if (typeof this.opts.onSecurityChange === 'function') {
        try { this.opts.onSecurityChange(result); } catch (e) { /* ignore */ }
      }
      this._emitStatus();
      return result;
    };

    /** True while a phone-side disable awaits HU confirmation. */
    gate.isDisablePending = function () { return !!this._disablePending; };

    /** Commands keep carrying tokens while a disable is pending (HU may still be ON). */
    gate.shouldAttachTokens = function () {
      return !!this.enabled || (!!this._disablePending && !!this.seed);
    };

    /** Enable confirmed by HU (ACK or authoritative state): clear re-enable gate. */
    gate.confirmRollingEnabled = function () {
      var changed = false;
      if (this._blocked && this._blocked.code === 'ROLLING_REENABLE_PENDING') {
        this._blocked = null;
        changed = true;
      }
      if (changed) {
        this._persist();
        this._emitStatus();
      }
      return changed;
    };

    /** Disable confirmed by HU (ACK or authoritative state): now wipe seeds/standby. */
    gate.confirmRollingDisabled = function () {
      if (!this._disablePending && !this.enabled && !this.seed && !this.standby && !this.pendingRenew) return false;
      var keepRevoked = this._isDeviceRevoked() ? this._blocked : null;
      this._disablePending = false;
      this._disableWasEnabled = false;
      this.enabled = false;
      this.seed = '';
      // Disabled is not initialized and has no active epoch: re-enabling must
      // start a fresh provision (epoch 1 is authoritative after a reset).
      this.epoch = 0;
      this.nextIndex = 0;
      this.highWater = 0;
      this.earlyRenew = null;
      this.pendingRenew = null;
      this.standby = null;
      this.initialized = false;
      this._persistStandby();
      this._blocked = keepRevoked;
      this._lastToken = null;
      this._failAllPending('not confirmed (rolling отключён)');
      this.ackCache = {};
      this._persist();
      this._emitStatus();
      return true;
    };

    /** HU rejected the disable: keep rolling enabled with the preserved seed. */
    gate.rollbackDisablePending = function () {
      if (!this._disablePending) return false;
      this._disablePending = false;
      var restore = this._disableWasEnabled !== false;
      this._disableWasEnabled = false;
      this.enabled = restore;
      this._persist();
      this._emitStatus();
      return true;
    };

    /** setConfirmMode(bool) - persists and returns the tokenless set_security. */
    gate.setConfirmMode = function (on) {
      var want = !!on;
      var ts = this._now();
      this.confirmMode = want;
      this.modeRev += 1;
      // Tokenless: set_security is E2E-only exempt (works with no seed/blocked).
      var params = { rolling_cmd: 'set_security', rolling_enabled: !!this.enabled, confirm_mode_enabled: want, mode_rev: this.modeRev, ts: ts };
      this._persist();
      var result = {
        changed: true, enabled: this.enabled, confirm_mode: want, mode_rev: this.modeRev,
        set_security: { cmd: 'set_security', action: 'set_security', params: params, skipToken: true },
        rolling_renew: null, resync: true, ts: ts,
      };
      if (typeof this.opts.onSecurityChange === 'function') {
        try { this.opts.onSecurityChange(result); } catch (e) { /* ignore */ }
      }
      this._emitStatus();
      return result;
    };

    gate.setConfirmGate = function (on) { return this.setConfirmMode(on); };

    /**
     * noteHuModeRev(valueOrAck) - adopt a larger mode revision reported by the
     * HU (set_security ACK, cmd_guard state or an error ACK such as
     * {ok:false, error:'stale_mode_rev', mode_rev}). After an app-data reset the
     * local revision may be 0 while the HU still has a higher one; without this
     * the HU would answer stale_mode_rev forever and a toggle could never apply.
     * Accepts a number or an ACK object. Returns the (possibly updated) modeRev.
     */
    gate.noteHuModeRev = function (valueOrAck) {
      var value = valueOrAck;
      if (value && typeof value === 'object') {
        var ack = value;
        var v = ack.mode_rev != null ? ack.mode_rev
          : (ack.modeRev != null ? ack.modeRev
            : (ack.raw && typeof ack.raw === 'object' ? ack.raw.mode_rev : null));
        if (v == null && ack.state && typeof ack.state === 'object') v = ack.state.mode_rev;
        var err = String(ack.error || ack.reason || '').toLowerCase();
        // Only stale-rev rejections carry an authoritative revision; other
        // error ACKs without a mode_rev field must not bump anything.
        if (v == null && !/stale_(mode_)?rev/.test(err)) return this.modeRev;
        value = v;
      }
      var n = Number(value);
      if (!isInt(n) || n < 0) return this.modeRev;
      if (n > this.modeRev) {
        this.modeRev = n;
        if (this.pendingRenew) {
          this.pendingRenew.modeRev = Math.max(isInt(this.pendingRenew.modeRev) ? this.pendingRenew.modeRev : 0, n);
        }
        this._persist();
        this._emitStatus();
      }
      return this.modeRev;
    };

    /** Public truth used by transport.js (_rollingEnabled). */
    gate.isRollingEnabled = function () {
      return !!this.enabled;
    };

    /* --------------------- security repair / reset --------------------- */

    /**
     * buildResetSecurity([opts]) - tokenless reset_security packet the
     * integration can send E2E-encrypted+signed to make the HU forget its
     * rolling/quarantine state for this device. {ts} plus optional reason.
     */
    gate.buildResetSecurity = function (opts) {
      var o = opts || {};
      var params = { ts: this._now() };
      if (o.reason != null) params.reason = String(o.reason).slice(0, 80);
      return { cmd: 'reset_security', action: 'reset_security', params: params, skipToken: true };
    };

    /**
     * clearSecurityState([opts]) - local security/quarantine/alert reset.
     * Never touches the device identity, seed, epoch or index. A device
     * revocation (explicit HU trust decision) is kept unless opts.revoked.
     * Returns a summary for the UI/transport.
     */
    gate.clearSecurityState = function (opts) {
      var o = opts || {};
      var hadQuarantine = this.quarantine;
      var hadAlert = this.lastAlert;
      var keepRevoked = !o.revoked && this._isDeviceRevoked() ? this._blocked : null;
      this.quarantine = null;
      this._blocked = keepRevoked;
      this.alerts = [];
      this.lastAlert = null;
      if (o.persist !== false) this._persist();
      this._emitStatus();
      return {
        ok: true,
        clearedQuarantine: !!hadQuarantine,
        clearedAlert: !!hadAlert,
        blocked: keepRevoked ? keepRevoked.code : null,
        revoked: !!keepRevoked,
        modeRev: this.modeRev,
        epoch: this.epoch,
      };
    };

    /** resetSecurityAlert() - drop the rolling alert/security flag only. */
    gate.resetSecurityAlert = function () {
      var had = !!(this.lastAlert || (this.alerts && this.alerts.length));
      this.alerts = [];
      this.lastAlert = null;
      this._emitStatus();
      return had;
    };

    /* -------------------------- broker quarantine -------------------------- */

    /** setBrokerContext({brokers, active, replacement}) - live broker view. */
    gate.setBrokerContext = function (ctx) {
      var c = ctx && typeof ctx === 'object' ? ctx : {};
      var prev = this._brokerCtx || { brokers: [], active: null, replacement: null };
      this._brokerCtx = {
        brokers: Array.isArray(c.brokers) ? c.brokers.slice() : prev.brokers,
        active: c.active !== undefined ? c.active : prev.active,
        replacement: c.replacement !== undefined ? c.replacement : prev.replacement,
      };
      return this.brokerContext();
    };

    gate.brokerContext = function () {
      var c = this._brokerCtx || { brokers: [], active: null, replacement: null };
      return {
        brokers: c.brokers.map(copyBroker),
        active: c.active ? copyBroker(c.active) : null,
        replacement: c.replacement ? copyBroker(c.replacement) : null,
      };
    };

    /**
     * quarantineBroker(reason[, opts]) - security/tamper policy. The current
     * broker becomes untrusted; the transport must fail over to the next
     * backup broker (MQTT stays up), update the broker list and sync it via
     * the working broker. Returns the broker_quarantine command to send.
     * Emergency pause is reported only when no working backup is left.
     */
    gate.quarantineBroker = function (reason, opts) {
      var o = opts || {};
      var ctx = this._brokerCtx || { brokers: [], active: null, replacement: null };
      var broker = o.broker || ctx.active;
      if (!broker) return null;
      var brokers = (Array.isArray(o.brokers) ? o.brokers : ctx.brokers).slice();
      var now = this._now();
      var prior = this.quarantine && !this.quarantine.clearedAt ? this.quarantine.brokers.slice() : [];
      var known = {};
      prior.concat([broker]).forEach(function (b) {
        var k = brokerKey(b);
        if (k) known[k] = brokerSummary(b);
      });
      var quarantined = Object.keys(known).slice(0, 8).map(function (k) { return known[k]; });
      var isQ = function (b) { return !!known[brokerKey(b)]; };
      var replacement = o.replacement || ctx.replacement || null;
      if (replacement && isQ(replacement)) replacement = null;
      var updated = [];
      var placed = false;
      for (var i = 0; i < brokers.length; i++) {
        if (isQ(brokers[i])) {
          if (replacement && !placed) { updated.push(copyBroker(replacement)); placed = true; }
          continue;
        }
        updated.push(brokers[i]);
      }
      if (replacement && !placed) updated.push(copyBroker(replacement));
      var activeIdx = -1;
      for (var k = 0; k < brokers.length; k++) { if (sameBroker(brokers[k], broker)) { activeIdx = k; break; } }
      var next = null;
      if (o.next && updated.some(function (b) { return sameBroker(b, o.next); })) next = o.next;
      if (!next && updated.length) {
        if (activeIdx < 0) next = updated[0];
        else {
          for (var step = 1; step <= brokers.length && !next; step++) {
            var cand = brokers[(activeIdx + step) % brokers.length];
            if (isQ(cand)) continue;
            for (var u = 0; u < updated.length; u++) {
              if (sameBroker(updated[u], cand)) { next = updated[u]; break; }
            }
          }
          if (!next) next = updated[0];
        }
      }
      this.quarantine = {
        brokers: quarantined,
        reason: String(reason || 'security alert'),
        ts: now,
        activeId: next ? brokerKey(next) : null,
        emergencyPause: !next,
        clearedAt: null,
      };
      this._brokerCtx = {
        brokers: updated.slice(),
        active: next ? copyBroker(next) : null,
        replacement: replacement ? copyBroker(replacement) : null,
      };
      this._persist();
      var alert = {
        ts: now,
        type: 'broker_quarantined',
        dismissible: false,
        message: 'Брокер ' + (broker.name || broker.host || brokerKey(broker)) + ' изолирован: ' + this.quarantine.reason,
        detail: { broker: brokerSummary(broker), next: next ? brokerSummary(next) : null, emergencyPause: !next },
      };
      this._raiseBrokerEvent(alert, 'changan-broker-quarantine');
      this._emitStatus();
      return {
        ok: true,
        broker: brokerSummary(broker),
        brokers: updated.slice(),
        next: next ? copyBroker(next) : null,
        failover: !!next,
        emergencyPause: !next,
        sync: { via: next ? brokerKey(next) : null, brokers: updated.slice() },
        alert: alert,
        broker_quarantine: {
          cmd: 'broker_quarantine',
          action: 'broker_quarantine',
          params: { reason: this.quarantine.reason, broker: brokerSummary(broker), ts: now },
        },
      };
    };

    /**
     * confirmBrokerReplacement({replacement, activeBroker, brokers}) - the only
     * way to clear the non-dismissible quarantine alert: the replacement must
     * be confirmed and the active broker must no longer be quarantined.
     */
    gate.confirmBrokerReplacement = function (opts) {
      var o = opts || {};
      var q = this.quarantine;
      if (!q || q.clearedAt) return { ok: false, reason: 'нет активного карантина' };
      var ctx = this._brokerCtx || { brokers: [], active: null, replacement: null };
      var replacement = o.replacement || ctx.replacement || null;
      var active = o.activeBroker || ctx.active || null;
      var list = Array.isArray(o.brokers) ? o.brokers : ctx.brokers;
      if (!replacement) return { ok: false, reason: 'не указан replacement (замена брокера)' };
      if (q.brokers.some(function (b) { return sameBroker(b, replacement); })) return { ok: false, reason: 'replacement сам в карантине' };
      if (Array.isArray(list) && list.length && !list.some(function (b) { return sameBroker(b, replacement); })) {
        return { ok: false, reason: 'replacement отсутствует в списке брокеров' };
      }
      if (!active) return { ok: false, reason: 'не указан активный брокер' };
      if (q.brokers.some(function (b) { return sameBroker(b, active); })) return { ok: false, reason: 'активный брокер всё ещё в карантине' };
      var cleared = {
        brokers: q.brokers.slice(), reason: q.reason, ts: q.ts,
        replacement: brokerSummary(replacement), active: brokerSummary(active), clearedAt: this._now(),
      };
      this.quarantine = null;
      this._brokerCtx = {
        brokers: Array.isArray(list) ? list.slice() : [],
        active: copyBroker(active),
        replacement: copyBroker(replacement),
      };
      this._persist();
      this._raiseBrokerEvent({
        ts: cleared.clearedAt,
        type: 'broker_quarantine_cleared',
        dismissible: true,
        message: 'Карантин брокера снят: активен ' + (active.name || active.host || brokerKey(active)),
        detail: cleared,
      }, 'changan-broker-quarantine-cleared');
      this._emitStatus();
      return { ok: true, cleared: true, replacement: brokerSummary(replacement), active: brokerSummary(active), quarantine: cleared };
    };

    /* ------------------------------ status ------------------------------ */

    gate.status = function () {
      if (!this._sweeping) this.sweep();
      var init = this.initialized;
      var now = this._now();
      var remaining = init && this.enabled ? Math.max(0, TOTAL_TOKENS - this.nextIndex) : 0;
      var exhausted = init && this.enabled && this.nextIndex >= TOTAL_TOKENS;
      var blocked = this._blocked
        ? { code: this._blocked.code, huEpoch: this._blocked.huEpoch != null ? this._blocked.huEpoch : null }
        : null;
      var revoked = this._isDeviceRevoked();
      var lastAlert = this.lastAlert
        ? { ts: this.lastAlert.ts, type: this.lastAlert.type, message: this.lastAlert.message }
        : null;
      var security = !!(lastAlert && SECURITY_ALERT_TYPES.indexOf(lastAlert.type) >= 0);
      var pendingCount = 0, confirmedCount = 0, failedCount = 0;
      var ids = Object.keys(this.inflight);
      for (var i = 0; i < ids.length; i++) {
        var st = this.inflight[ids[i]].state;
        if (st === 'pending') pendingCount++;
        else if (st === 'confirmed') confirmedCount++;
        else failedCount++;
      }
      var warning = '';
      if (!init) warning = 'Коды не инициализированы';
      else if (revoked) warning = 'Устройство отозвано на ГУ.';
      else if (!this.enabled) warning = this._disablePending
        ? 'Ожидание подтверждения отключения ГУ: коды ещё прикладываются к командам' : '';
      else if (this._floorStuck()) warning = 'Обновление кодов остановлено: ГУ не принимает эпоху (лимит повторов). Переподключите или сбросьте устройство на ГУ.';
      else if (exhausted) warning = 'Коды исчерпаны: управление заблокировано до обновления';
      else if (blocked) warning = 'Коды остановлены: ' + (this._blocked.message || this._blocked.code);
      else if (security) warning = lastAlert.message;
      var brokerUiText = '';
      if (this.quarantine && !this.quarantine.clearedAt) {
        brokerUiText = 'Брокер изолирован: ' + (this.quarantine.brokers.map(brokerKey).join(', ') || '?')
          + (this.quarantine.emergencyPause ? ' ⛔ аварийная пауза' : ' → резерв');
      }
      var uiText;
      if (!init) uiText = 'Коды: не инициализированы';
      else if (revoked) uiText = 'Коды: устройство отозвано ⚠';
      else if (!this.enabled) uiText = this._disablePending ? 'Коды: отключение (ожидание ГУ)' : 'Коды: отключены';
      else {
        uiText = 'Коды: ' + remaining + '/' + TOTAL_TOKENS + ', эпоха ' + this.epoch;
        if (this.pendingRenew) uiText += ' (обновление…)';
        if (exhausted || blocked || security || this._floorStuck()) uiText += ' ⚠';
      }
      return {
        version: VERSION,
        initialized: init,
        rolling_enabled: !!this.enabled,
        enabled: !!this.enabled,
        disablePending: !!this._disablePending,
        device_id: this.deviceId || null,
        device_label: this.deviceLabel || '',
        revoked: revoked,
        confirm_mode: !!this.confirmMode,
        confirmGate: !!this.confirmMode,
        epoch: init ? this.epoch : null,
        nextIndex: init ? this.nextIndex : null,
        highWater: init ? this.highWater : 0,
        modeRev: this.modeRev,
        used: init && this.enabled ? this.nextIndex : 0,
        remaining: remaining,
        total: TOTAL_TOKENS,
        // Reserve list is a full unspent 1000-code epoch (double buffer).
        standby_remaining: this.standby && this.enabled ? TOTAL_TOKENS : 0,
        standby_epoch: this.standby ? this.standby.epoch : null,
        renewThreshold: RENEW_THRESHOLD,
        acceptWindow: ACCEPT_WINDOW,
        needsRenew: init ? this.needsRenew() : false,
        renewRequested: this.earlyRenew ? { reason: this.earlyRenew.reason, at: this.earlyRenew.at, epoch: this.earlyRenew.epoch } : null,
        renewPending: !!this.pendingRenew,
        floorStuck: this._floorStuck(),
        pendingRenew: this.pendingRenew
          ? {
            epoch: this.pendingRenew.epoch,
            attempts: this.pendingRenew.attempts,
            ageMs: Math.max(0, now - this.pendingRenew.createdAt),
            reqId: this.pendingRenew.reqId || null,
            possiblyApplied: !!this.pendingRenew.possiblyApplied,
            lastError: this.pendingRenew.lastError || null,
            floorBumps: Number(this.pendingRenew.floorBumps) || 0,
            badEpochAttempts: Number(this.pendingRenew.badEpochAttempts) || 0,
            floorCapped: !!this.pendingRenew.floorCapped,
            lastFloor: Number(this.pendingRenew.lastFloor) || 0,
          }
          : null,
        blocked: blocked,
        exhausted: exhausted,
        outbox: { pending: pendingCount, confirmed: confirmedCount, failed: failedCount, total: ids.length },
        ackCacheSize: Object.keys(this.ackCache).length,
        quarantine: this.quarantine ? {
          active: !this.quarantine.clearedAt,
          dismissible: false,
          brokers: this.quarantine.brokers.map(brokerKey),
          reason: this.quarantine.reason,
          ts: this.quarantine.ts,
          activeId: this.quarantine.activeId || null,
          emergencyPause: !!this.quarantine.emergencyPause,
        } : null,
        emergencyPause: !!(this.quarantine && !this.quarantine.clearedAt && this.quarantine.emergencyPause),
        activeBroker: this._brokerCtx && this._brokerCtx.active ? brokerKey(this._brokerCtx.active) : null,
        brokerUiText: brokerUiText,
        securityAlert: security,
        lastAlert: lastAlert,
        warningText: warning,
        uiText: uiText,
      };
    };

    /** reset([opts]) - clears state/storage/outbox; may re-init from opts. */
    gate.reset = function (opts) {
      var o = opts || {};
      this.stopSweeper();
      if (o.clearStorage !== false) {
        try { if (this.opts.storage && typeof this.opts.storage.removeItem === 'function') this.opts.storage.removeItem(this.opts.storageKey); } catch (e) { /* ignore */ }
      }
      this.seed = '';
      this.epoch = 0;
      this.nextIndex = 0;
      this.highWater = 0;
      this.modeRev = 0;
      this.earlyRenew = null;
      this.pendingRenew = null;
      this.standby = null;
      this._persistStandby();
      this._disablePending = false;
      this._disableWasEnabled = false;
      this._blocked = null;
      this.alerts = [];
      this.lastAlert = null;
      this._lastToken = null;
      this._reconnectAt = 0;
      this.inflight = {};
      this.ackCache = {};
      this.quarantine = null;
      this._brokerCtx = null;
      this.initialized = false;
      this.enabled = false;
      if (o.seed != null) this.init(o.seed, o.epoch, o.index, o);
      else this._emitStatus();
      return this;
    };

    gate._configure(defaultOpts);
    return gate;
  }

  var singleton = createGate();
  // P0 (conn_always/agent_16): восстанавливаем persisted seed/epoch/index при загрузке.
  // Без этого первый renew после рестарта уходил с epoch 1 → bad_epoch → ложный карантин.
  try { singleton.init(); } catch (e) { /* ignore */ }
  singleton.create = function (opts) { return createGate(opts); };
  // Global alias probed by app.js (syncSecurityHooks).
  if (root && typeof root.setRollingCodeHooks !== 'function') {
    root.setRollingCodeHooks = function (hooks) {
      root.__changanRollingHooks = hooks || null;
      try { singleton.setRollingCodeHooks(hooks); } catch (e) { /* ignore */ }
    };
  }
  return singleton;
});
