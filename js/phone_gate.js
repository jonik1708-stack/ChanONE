/*!
 * phone_gate.js - two-phase command confirmation gate for the phone side of
 * Changan Connect Web (prototype, no external dependencies).
 *
 * ============================================================================
 * README / INTEGRATION NOTES
 * ============================================================================
 *
 * WHY
 * ---
 * A malicious/compromised MQTT broker (or an anonymous squatter on a public
 * broker) can publish anything on the ACK topic. The phone must never act on a
 * single ACK alone: a control command is executed only after the HU echoes a
 * value that the phone generated freshly for that exact command (nonce), and
 * the phone then confirms that echo. An echo that the phone cannot match to a
 * live pending command is treated as a forgery: the phone never confirms it,
 * quarantines the broker it is talking to and fails over to a backup.
 *
 * PROTOCOL (two-phase)
 * --------------------
 *   phone                                          HU
 *     | 1. prepare(cmd, params)                      |
 *     |    -> {req_id, nonce, cmd, params+nonce, ts} |
 *     | 2. send encrypted+signed  ------------------>|
 *     | 3.                       <------------------| echo:
 *     |    {stage:"echo", req_id, nonce, cmd, ts}   |
 *     | 4. verify req_id+nonce+cmd hash+ts           |
 *     | 5. send cmd_confirm (encrypted+signed) ----->|
 *     |    {req_id:new, cmd:"cmd_confirm",           |
 *     |     params:{target_req_id, nonce, ts},       |
 *     |     ts, nonce}                              |
 *     | 6.                       <------------------| final ACK (no echo stage)
 *     |    resolve the original promise/callback    |
 *
 * Rules implemented here:
 *  - pending outbox is a Map keyed by req_id; many commands may be in flight;
 *  - each entry expires (default 10 s, extended after the confirm is sent);
 *  - read-only commands (get_state/ping/broker_get by default) are exempt and
 *    are returned directly, without a nonce and without tracking;
 *  - an echo for an already confirmed req_id with the same nonce is ignored
 *    (idempotent duplicate);
 *  - both echo envelopes are accepted: {stage:"echo", req_id, nonce, cmd, ts}
 *    and the HU form {ok:true, action:"echo", req_id, cmd, ts,
 *    echo:{req_id, cmd, nonce, cmd_hash, ...}} (its ts is the HU wall clock, so
 *    it is not used for the ts tolerance check);
 *  - a result ACK keyed by the confirm req_id settles the original command too
 *    (resolveOnConfirmAck, default true) because the HU answers phase 2 with
 *    the confirm's req_id and adds confirmed_req_id;
 *  - an echo with no live pending entry, or with a wrong nonce/cmd/ts, raises
 *    onSecurityAlert({reason:"unexpected_echo", ...}) immediately and the gate
 *    never sends a confirm for it;
 *  - on disconnect, pending entries are rejected and old echoes for them are
 *    ignored after reconnect (they are never auto-confirmed);
 *  - no auto-confirm survives a reconnect: entries are gone by then.
 *
 * QUARANTINE / FAILOVER (security alert) - what happens automatically
 * -------------------------------------------------------------------
 * Policy: do NOT permanently disconnect on the first unexpected echo.
 *  1. the current broker is marked untrusted and the gate locks itself;
 *  2. the alert {active:true, broker, reason:"unexpected_echo", ts} is
 *     persisted in localStorage ("cc_phone_gate_alert_v1") and is
 *     non-dismissible: there is no dismiss API; it clears only automatically
 *     (step 6) or through an explicit emergency re-arm;
 *  3. onSecurityAlert(alert) is called immediately; the UI shows the
 *     non-dismissible banner «Обнаружена чужая команда — связь с брокером
 *     прервана» while alert.active is true;
 *  4. the gate asks the brokerOps hooks to fail over to the next backup
 *     broker (excluding the untrusted one), then:
 *       - sends the encrypted+signed "broker_quarantine" command through the
 *         working backup (queued and retried if the send fails):
 *           {req_id, cmd:"broker_quarantine",
 *            params:{broker_id, host, reason:"unexpected_echo",
 *                    detected_by:"phone", evidence:{req_id,nonce,ts},
 *                    list_version, ts},
 *            nonce, ts}
 *       - persists the broker list without the untrusted broker,
 *       - sends "broker_sync" to the HU through the working backup with
 *         {reason:"quarantine", version, active_id, blocked_ids, security};
 *  5. if there is no backup broker or failover fails, it enters an emergency
 *     pause (onEmergencyPause) and keeps the alert; re-arm is then the only
 *     exit;
 *  6. the alert (and the gate lock) auto-clears only when the active broker is
 *     no longer the untrusted one, the replacement list excludes it AND the
 *     broker list replacement was acknowledged with list evidence (a
 *     broker_quarantine ACK alone never clears it; requireBrokerSyncAck).
 *
 * The gate owns no transport and no broker manager: the integration supplies
 * the broker operations and performs the actual reconnect.
 *
 *   brokerOps: {
 *     getActiveBroker:     function () -> {id, name, host},
 *     getBrokerListVersion:function () -> number,          // optional
 *     listBrokers:         function () -> [{id, name, host}, ...],
 *     failover:            function (excludeIds) -> Promise<broker>,
 *     saveBrokers:         function (list, meta),
 *     syncBrokers:         function (list, meta) -> Promise<ack>
 *   }
 *
 * Integration example:
 *
 *   var gate = window.CommandConfirmGate;
 *   gate.init({
 *     ttlMs: 10000,
 *     quarantineSendTimeoutMs: 800,
 *     sender: function (cmd) {
 *       // encrypted + signed publish of exactly this object through the
 *       // CURRENT working broker; do NOT re-enter the gate here.
 *       return transport.sendRaw(transport.sealAndSign(cmd));
 *     },
 *     brokerOps: {
 *       getActiveBroker: function () { return brokerManager.active(); },
 *       listBrokers: function () { return brokerManager.list(); },
 *       failover: function (excludeIds) {
 *         return brokerManager.failover({ exclude: excludeIds });
 *       },
 *       saveBrokers: function (list) { brokerManager.setBrokers(list); },
 *       syncBrokers: function (list) { return brokerManager.syncToHu(list); }
 *     },
 *     onFinalAck: function (ack) { transport.emit('ack', ack); },
 *     onSecurityAlert: function (alert) {
 *       ui.showBanner(alert.broker,
 *         'Обнаружена чужая команда — связь с брокером прервана'); // no close button
 *     },
 *     onAlertCleared: function () { ui.hideBanner(); },
 *     onEmergencyPause: function (alert) {
 *       transport.shutdown({ reconnect: false });
 *       ui.showEmergencyPause(alert, {
 *         onRearm: function () { gate.rearm(true); }
 *       });
 *     }
 *   });
 *
 *   // publish a control command:
 *   var c = gate.prepare('lock', { doors: 'all' });
 *   transport.sendCommand(c);          // adds req_id/nonce/ts to the payload
 *
 *   // in the ACK handler:
 *   transport.on('ack', function (ack) { gate.handleIncomingAck(ack); });
 *   // on socket close:
 *   transport.on('close', function () { gate.handleDisconnect('mqtt_close'); });
 *
 * UI / UX
 * -------
 *  - On startup: if (gate.isAlertActive()) show the banner again; if the
 *    phase is "emergency_pause" also show the re-arm action.
 *  - Banner message: «Обнаружена чужая команда — связь с брокером прервана».
 *  - The banner has no close button; it disappears on onAlertCleared only.
 *  - Re-arm is an explicit user action for the emergency pause (optionally
 *    behind the PIN): gate.rearm(true) clears the alert and pending commands.
 *  - clear() does NOT unlock and does NOT clear the alert.
 *
 * API (window.CommandConfirmGate)
 * ------------------------------
 *   init(opts)              configure the singleton (chainable)
 *   create(opts)            new independent gate instance
 *   setSender(fn)           fn(commandObject) -> publish (encrypt+sign)
 *   onFinalAck(fn)          fn(ack) for resolved original commands
 *   onSecurityAlert(fn)     fn(alert) on unexpected echo (quarantine starts)
 *   onAlertCleared(fn)      fn(alert) when the alert auto-clears
 *   onEmergencyPause(fn)    fn(alert) when there is no usable backup broker
 *   prepare(cmd, params)    -> {req_id, nonce, cmd, params, ts, promise}
 *                              (read-only: {req_id, cmd, params, ts, exempt:true})
 *   prepareControlCommand   alias of prepare
 *   handleIncomingAck(ack)  handle one ACK object (echo or final)
 *   handleAck               alias of handleIncomingAck
 *   sweep()                 expire entries now, returns expired req_ids
 *   isPending(reqId)        true while the entry is alive
 *   clear()                 reject+drop pending/settled state (keeps alert)
 *   rearm(force)            explicit re-arm: clear alert + unlock
 *   isLocked()              gate lock state
 *   isAlertActive()         non-dismissible alert is active
 *   getAlert()              persisted alert view or null
 *   buildQuarantineCommand(broker, alert) -> broker_quarantine object
 *   retryQuarantine()       retry queued quarantine send + broker_sync
 *   handleDisconnect(reason) transport closed: reject pending, tombstone
 *   handleReconnect()       transport is back (retries quarantine if active)
 *   dispose()               stop the sweep timer and clear state
 *   stats()                 counters for diagnostics/tests
 *
 * Notes / limits
 * --------------
 *  - cmdHash is an FNV-1a style consistency checksum, not a cryptographic
 *    MAC. The security binding is the 128-bit random nonce generated with
 *    crypto.getRandomValues (no Math.random fallback: if the CSPRNG is absent
 *    the gate throws instead of degrading).
 *  - The echo does not carry params, so the phone can only bind cmd+nonce+ts.
 *    The HU must remember (nonce -> full command) and validate the confirm
 *    against it; this gate adds no trust in params coming back from the wire.
 *  - This file is a standalone snippet: it attaches to window/globalThis and
 *    also exports via module.exports when available (Node/QuickJS tests).
 */
(function (root) {
  'use strict';

  var VERSION = '1.0.0';

  var DEFAULT_TTL_MS = 10000;
  var DEFAULT_SWEEP_INTERVAL_MS = 1000;
  var DEFAULT_ECHO_TS_TOLERANCE_MS = 30000;
  var DEFAULT_MAX_PENDING = 64;
  var DEFAULT_QUARANTINE_SEND_TIMEOUT_MS = 800;
  var DEFAULT_SETTLED_TTL_MS = 5 * 60 * 1000;
  var SETTLED_LIMIT = 128;
  var QUARANTINE_QUEUE_LIMIT = 8;
  var ALERT_STORAGE_KEY = 'cc_phone_gate_alert_v1';
  var LEGACY_LOCKDOWN_STORAGE_KEY = 'cc_phone_gate_lockdown_v1';

  // Synced with HU CommandConfirmGate.defaultExemptions() (1.67.57): these are
  // signed+encrypted information/admin requests exempt from two-phase confirm.
  // Camera capture, hold_mode_set, ota_update, sh_exec and file_* are NOT
  // exempt: the HU requires nonce + confirm for them.
  var READ_ONLY_COMMANDS = ['get_state', 'state', 'refresh', 'ping',
    'sim_status', 'sim_state',
    'broker_sync', 'set_brokers', 'broker_get', 'broker_quarantine',
    'set_security', 'reset_security', 'rolling_renew', 'security_lockdown',
    'rolling_revoke', 'rolling_device_remove', 'rolling_unblock',
    'rolling_provision', 'rolling_switch', 'rolling_renew_confirm',
    'renew_confirm', 'rolling_state', 'cmd_guard',
    'ota_status', 'diag',
    'license_status', 'license_activate',
    'logs_info', 'logs_read'];
  var RESERVED_COMMANDS = ['cmd_confirm', 'security_lockdown', 'broker_quarantine'];

  // ------------------------------------------------------------------ helpers

  function isPlainObject(v) {
    return v !== null && typeof v === 'object' && !Array.isArray(v);
  }

  function copyObject(v) {
    var out = {};
    if (!isPlainObject(v)) return out;
    for (var k in v) {
      if (Object.prototype.hasOwnProperty.call(v, k)) out[k] = v[k];
    }
    return out;
  }

  function isPositiveNumber(v) {
    return typeof v === 'number' && isFinite(v) && v > 0;
  }

  function isNonNegativeNumber(v) {
    return typeof v === 'number' && isFinite(v) && v >= 0;
  }

  function toHex(buf) {
    var out = '';
    for (var i = 0; i < buf.length; i++) {
      out += (buf[i] < 16 ? '0' : '') + buf[i].toString(16);
    }
    return out;
  }

  function secureRandomHex(byteLen) {
    var c = root && root.crypto ? root.crypto : null;
    if (!c || typeof c.getRandomValues !== 'function') {
      throw new Error('CommandConfirmGate: crypto.getRandomValues is required');
    }
    var buf = new Uint8Array(byteLen);
    c.getRandomValues(buf);
    return toHex(buf);
  }

  // FNV-1a 32 bit (two lanes -> 64 bit hex). Consistency check only.
  function fnv1a32(str, seed) {
    var h = seed >>> 0;
    for (var i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul ? Math.imul(h, 0x01000193) >>> 0 : (h * 0x01000193) >>> 0;
    }
    return h >>> 0;
  }

  function commandHash(cmd) {
    var s = String(cmd == null ? '' : cmd);
    var a = fnv1a32(s, 0x811c9dc5);
    var b = fnv1a32(s, 0x9e3779b9);
    return ('00000000' + a.toString(16)).slice(-8) +
           ('00000000' + b.toString(16)).slice(-8);
  }

  function timingSafeEqualHex(a, b) {
    a = String(a == null ? '' : a).toLowerCase();
    b = String(b == null ? '' : b).toLowerCase();
    var len = Math.max(a.length, b.length);
    var diff = a.length ^ b.length;
    for (var i = 0; i < len; i++) {
      diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
    }
    return diff === 0;
  }

  function errorMessage(e) {
    return e && e.message ? String(e.message) : String(e);
  }

  // Retryable busy/rebooted/camera_busy ACK is a short refusal, never a pending
  // wait: the pending entry must be released so a retry with a fresh req_id
  // does not hang or keep the old command alive.
  function isRetryableBusyAck(ack) {
    if (!isPlainObject(ack)) return false;
    if (ack.retryable !== true || ack.ok === true) return false;
    var code = String(ack.code || ack.error || ack.result || ack.status || '').toLowerCase();
    return ack.busy === true || ['busy', 'rebooted', 'camera_busy', 'rate_limited'].indexOf(code) >= 0;
  }

  // Classify a final ACK: 'error' (explicit refusal), 'pending' (HU is still
  // working), 'cancelled' (HU explicitly cancelled the command, e.g.
  // engine_stop ignition_active/no_session - delivered, not confirmed),
  // 'success' (explicit confirmation) or 'unconfirmed' (no proof of success).
  // A refusal or a bare req_id must never settle as success.
  function classifyFinalAck(ack) {
    if (!isPlainObject(ack)) return 'unconfirmed';
    var result = String(ack.result != null ? ack.result : (ack.status != null ? ack.status : '')).toLowerCase();
    var okResult = ['ok', 'success', 'done', 'completed', 'accepted'].indexOf(result) >= 0;
    var failResult = ['error', 'fail', 'failed', 'rejected', 'timeout', 'denied', 'refused'].indexOf(result) >= 0;
    var cancelResult = ['cancelled', 'canceled'].indexOf(result) >= 0;
    var pendingResult = ['pending', 'queued', 'in_progress', 'running', 'waiting', 'sent'].indexOf(result) >= 0;
    if (ack.ok === false || ack.ack === false || ack.success === false || failResult) return 'error';
    if (isRetryableBusyAck(ack)) return 'error';
    if (ack.cancelled === true || cancelResult) return 'cancelled';
    // pending:true wins over confirmed:true: the HU cmd_confirm ACK for a
    // heavy camera carries confirmed:true,pending:true while the capture is
    // still running on the camera lane (the final ACK follows by original req_id).
    if (ack.pending === true || (pendingResult && ack.pending !== false)) return 'pending';
    if (ack.confirmed === true) return 'success';
    var reasonStr = String(ack.reason != null ? ack.reason : '').toLowerCase();
    var cancelReason = ['ignition_active', 'no_session', 'stale_session'].indexOf(reasonStr) >= 0;
    var cancelText = /no_active_session|нет активной сессии|сессия автозапуска уже закрыта|engine_stop отменён|already stopped|уже останов/i
      .test(String(ack.message || ack.detail || ''));
    if (ack.ok === true && ack.confirmed !== true && ack.pending !== true && (cancelReason || cancelText)) return 'cancelled';
    var errText = ack.error != null && ack.error !== '' && ack.error !== false;
    var reasonText = ack.reason != null && ack.reason !== '' && ack.reason !== false;
    if (errText || reasonText) return 'error';
    if (ack.confirmed === false) return 'unconfirmed';
    if (ack.ok === true || ack.ack === true || ack.success === true || okResult) return 'success';
    return 'unconfirmed';
  }

  // ------------------------------------------------------------------- Gate

  function Gate(options) {
    this.version = VERSION;

    this._pending = new Map();       // req_id -> entry (pending/confirmed)
    this._settled = new Map();       // req_id -> tombstone for idempotency
    this._confirmations = new Map(); // confirm req_id -> original req_id

    this._readOnly = new Set(READ_ONLY_COMMANDS);
    this._reserved = new Set(RESERVED_COMMANDS);
    this._isReadOnlyFn = null;

    this._sender = null;
    this._onFinalAck = null;
    this._onSecurityAlert = null;
    this._onLog = null;

    this._now = function () { return Date.now(); };
    this._randomHex = secureRandomHex;

    this._ttlMs = DEFAULT_TTL_MS;
    this._extendOnConfirmMs = DEFAULT_TTL_MS;
    this._sweepIntervalMs = DEFAULT_SWEEP_INTERVAL_MS;
    this._echoTsToleranceMs = DEFAULT_ECHO_TS_TOLERANCE_MS;
    this._maxPending = DEFAULT_MAX_PENDING;
    this._settledTtlMs = DEFAULT_SETTLED_TTL_MS;
    this._quarantineSendTimeoutMs = DEFAULT_QUARANTINE_SEND_TIMEOUT_MS;
    this._requireEchoBeforeFinal = false;
    this._resolveOnConfirmAck = true;
    this._requireBrokerSyncAck = true;

    this._brokerOps = null;
    this._alertStorageKey = ALERT_STORAGE_KEY;
    this._storage = undefined; // resolved lazily to localStorage
    this._locked = false;
    this._alert = null;
    this._lastAlert = null;
    this._alertCount = 0;
    this._quarantineQueue = [];
    this._quarantineReqs = new Map(); // quarantine req_id -> true (ACK tracking)
    this._quarantineInFlight = null;
    this._onAlertCleared = null;
    this._onEmergencyPause = null;

    this._seq = 0;
    this._timer = null;
    this._timerIntervalMs = 0;
    this._autoSweep = true;

    this.init(options);
    this._restoreAlert();
  }

  Gate.prototype.init = function (options) {
    if (!options) {
      this._startTimer();
      return this;
    }
    if (isPositiveNumber(options.ttlMs)) this._ttlMs = options.ttlMs;
    if (isNonNegativeNumber(options.extendOnConfirmMs)) this._extendOnConfirmMs = options.extendOnConfirmMs;
    if (isPositiveNumber(options.sweepIntervalMs)) this._sweepIntervalMs = options.sweepIntervalMs;
    if (isNonNegativeNumber(options.echoTsToleranceMs)) this._echoTsToleranceMs = options.echoTsToleranceMs;
    if (isPositiveNumber(options.maxPending)) this._maxPending = Math.floor(options.maxPending);
    if (isPositiveNumber(options.settledTtlMs)) this._settledTtlMs = options.settledTtlMs;
    if (isPositiveNumber(options.quarantineSendTimeoutMs)) this._quarantineSendTimeoutMs = options.quarantineSendTimeoutMs;
    // Deprecated alias from the first prototype revision.
    if (isPositiveNumber(options.lockdownSendTimeoutMs)) this._quarantineSendTimeoutMs = options.lockdownSendTimeoutMs;
    if (typeof options.requireEchoBeforeFinal === 'boolean') this._requireEchoBeforeFinal = options.requireEchoBeforeFinal;
    if (typeof options.resolveOnConfirmAck === 'boolean') this._resolveOnConfirmAck = options.resolveOnConfirmAck;
    if (typeof options.requireBrokerSyncAck === 'boolean') this._requireBrokerSyncAck = options.requireBrokerSyncAck;
    if (isPlainObject(options.brokerOps)) this._brokerOps = options.brokerOps;
    if (options.brokerOps === null) this._brokerOps = null;
    if (typeof options.alertStorageKey === 'string' && options.alertStorageKey) this._alertStorageKey = options.alertStorageKey;
    if (typeof options.onAlertCleared === 'function') this._onAlertCleared = options.onAlertCleared;
    if (typeof options.onEmergencyPause === 'function') this._onEmergencyPause = options.onEmergencyPause;
    if (Array.isArray(options.readOnlyCommands)) {
      this._readOnly = new Set(options.readOnlyCommands.map(String));
    }
    if (typeof options.isReadOnly === 'function') this._isReadOnlyFn = options.isReadOnly;
    if (typeof options.now === 'function') this._now = options.now;
    if (typeof options.randomHex === 'function') this._randomHex = options.randomHex;
    if (typeof options.sender === 'function') this._sender = options.sender;
    if (options.sender === null) this._sender = null;
    if (typeof options.onFinalAck === 'function') this._onFinalAck = options.onFinalAck;
    if (typeof options.onSecurityAlert === 'function') this._onSecurityAlert = options.onSecurityAlert;
    if (typeof options.onLog === 'function') this._onLog = options.onLog;
    if ('storage' in options) this._storage = options.storage;
    if (typeof options.storageKey === 'string' && options.storageKey) this._alertStorageKey = options.storageKey; // legacy alias
    if (typeof options.autoSweep === 'boolean') this._autoSweep = options.autoSweep;
    this._startTimer();
    return this;
  };

  // ------------------------------------------------------------- public API

  Gate.prototype.setSender = function (fn) {
    if (fn != null && typeof fn !== 'function') throw new Error('setSender: fn must be a function');
    this._sender = fn || null;
    return this;
  };

  Gate.prototype.onFinalAck = function (fn) {
    if (fn != null && typeof fn !== 'function') throw new Error('onFinalAck: fn must be a function');
    this._onFinalAck = fn || null;
    return this;
  };

  Gate.prototype.onSecurityAlert = function (fn) {
    if (fn != null && typeof fn !== 'function') throw new Error('onSecurityAlert: fn must be a function');
    this._onSecurityAlert = fn || null;
    return this;
  };

  Gate.prototype.onAlertCleared = function (fn) {
    if (fn != null && typeof fn !== 'function') throw new Error('onAlertCleared: fn must be a function');
    this._onAlertCleared = fn || null;
    return this;
  };

  Gate.prototype.onEmergencyPause = function (fn) {
    if (fn != null && typeof fn !== 'function') throw new Error('onEmergencyPause: fn must be a function');
    this._onEmergencyPause = fn || null;
    return this;
  };

  Gate.prototype.prepareControlCommand = function (cmd, params, opts) {
    if (typeof cmd !== 'string' || !cmd.trim()) {
      throw new Error('prepare: cmd must be a non-empty string');
    }
    cmd = cmd.trim();
    if (this._reserved.has(cmd)) {
      throw new Error('prepare: "' + cmd + '" is reserved for the gate');
    }
    if (params == null) params = {};
    if (!isPlainObject(params)) throw new Error('prepare: params must be a plain object');
    if (this._locked) {
      throw new Error('CommandConfirmGate: locked after a security alert - re-arm first');
    }

    var now = this._now();

    // Caller may pin req_id (camera capture cache key / rolling dedup): the
    // HU caches camera_quad by req_id and camera_quad_get refers to orig_req_id.
    var pinnedReqId = opts && typeof opts.reqId === 'string' && opts.reqId.trim()
      ? opts.reqId.trim() : '';

    // Read-only commands are exempt from the two-phase handshake.
    if (this._isReadOnly(cmd)) {
      return {
        req_id: pinnedReqId || this._newReqId('ro'),
        cmd: cmd,
        params: copyObject(params),
        ts: now,
        exempt: true
      };
    }

    this.sweep(now);
    if (this._pending.size >= this._maxPending) {
      throw new Error('CommandConfirmGate: too many pending commands (' + this._maxPending + ')');
    }

    var nonce = String(this._randomHex(16));
    if (!/^[0-9a-fA-F]{32}$/.test(nonce)) {
      throw new Error('CommandConfirmGate: randomHex(16) must return 32 hex chars');
    }
    nonce = nonce.toLowerCase();

    var paramsWithNonce = copyObject(params);
    paramsWithNonce.nonce = nonce;

    if (pinnedReqId && this._pending.has(pinnedReqId)) {
      throw new Error('CommandConfirmGate: req_id already pending (' + pinnedReqId + ')');
    }

    var entry = {
      reqId: pinnedReqId || this._newReqId('cc'),
      nonce: nonce,
      cmd: cmd,
      cmdHash: commandHash(cmd),
      params: paramsWithNonce,
      ts: now,
      createdAt: now,
      expiresAt: now + this._ttlMs,
      status: 'pending', // pending -> confirmed
      confirmReqId: null,
      confirmSentAt: 0,
      resolve: null,
      reject: null,
      onAck: null,
      onError: null
    };

    if (typeof Promise === 'function') {
      entry.promise = new Promise(function (resolve, reject) {
        entry.resolve = resolve;
        entry.reject = reject;
      });
      // Avoid unhandled-rejection noise if the caller ignores the promise.
      entry.promise.catch(function () {});
    }

    if (opts) {
      if (typeof opts.onAck === 'function') entry.onAck = opts.onAck;
      if (typeof opts.onError === 'function') entry.onError = opts.onError;
    }

    this._pending.set(entry.reqId, entry);

    return {
      req_id: entry.reqId,
      nonce: nonce,
      cmd: cmd,
      params: paramsWithNonce,
      ts: now,
      promise: entry.promise || null
    };
  };

  Gate.prototype.prepare = Gate.prototype.prepareControlCommand;

  Gate.prototype.handleIncomingAck = function (ack) {
    if (!isPlainObject(ack)) return { handled: false, reason: 'not_an_object' };
    var normalized = this._normalizeAck(ack);
    if (normalized.stage === 'echo') return this._handleEcho(normalized);
    return this._handleFinalAck(normalized);
  };

  Gate.prototype.handleAck = Gate.prototype.handleIncomingAck;

  // Accept both echo shapes:
  //   {stage:"echo", req_id, nonce, cmd, ts}                  (phone_gate contract)
  //   {ok:true, action:"echo", req_id, cmd, ts,
  //    echo:{req_id, cmd, nonce, cmd_hash, ...}}              (HU CommandConfirmGate)
  // Real HU echo-ACK (1.67.17-1.67.19) has no top-level action/stage:
  //   {ok:true, confirmed:false, pending:true, route:"confirm",
  //    require_confirm:true, echo:{req_id, cmd, nonce, cmd_hash, stage:"confirm", ...},
  //    message:"Требуется подтверждение команды", req_id, cmd}
  // HU 1.67.20+ also adds action:"echo". All of them are the same echo.
  Gate.prototype._normalizeAck = function (ack) {
    if (ack.stage === 'echo') return ack;
    if (isPlainObject(ack.echo) && (ack.action === 'echo' || ack.stage === 'echo'
        || (ack.ok !== false && ack.route === 'confirm' && ack.require_confirm === true))) {
      var e = ack.echo;
      return {
        stage: 'echo',
        req_id: e.req_id != null ? e.req_id : ack.req_id,
        nonce: e.nonce,
        cmd: e.cmd != null ? e.cmd : ack.cmd,
        ts: typeof e.ts === 'number' ? e.ts : (typeof ack.ts === 'number' ? ack.ts : null),
        // ts in the HU envelope is the HU wall clock, not the command ts:
        // clock skew is a known issue, so do not use it for matching there.
        _tsFromEnvelope: typeof e.ts !== 'number',
        _nested: true
      };
    }
    return ack;
  };

  Gate.prototype.sweep = function (nowArg) {
    var now = typeof nowArg === 'number' ? nowArg : this._now();
    var expired = [];
    var self = this;
    this._pending.forEach(function (entry, id) {
      if (now >= entry.expiresAt) {
        self._expireEntry(entry, 'expired');
        expired.push(id);
      }
    });
    this._settled.forEach(function (rec, id) {
      if (now - rec.at > self._settledTtlMs) self._settled.delete(id);
    });
    return expired;
  };

  Gate.prototype.isPending = function (reqId) {
    var entry = this._pending.get(reqId);
    return !!(entry && this._now() < entry.expiresAt);
  };

  /** Drop a pending entry silently (e.g. the transport waiter already settled
   *  a chunked camera result). The late echo is tombstoned as ignored. */
  Gate.prototype.release = function (reqId, reason) {
    var entry = this._pending.get(reqId);
    if (!entry) return false;
    this._failEntry(entry, String(reason || 'released'), true);
    return true;
  };

  Gate.prototype.clear = function () {
    var self = this;
    this._pending.forEach(function (entry) {
      self._failEntry(entry, 'cleared');
    });
    this._pending.clear();
    this._confirmations.clear();
    this._settled.clear();
    return this;
  };

  Gate.prototype.isLocked = function () {
    return this._locked;
  };

  Gate.prototype.isAlertActive = function () {
    return !!(this._alert && this._alert.active === true);
  };

  Gate.prototype.getAlert = function () {
    if (!this._alert) return null;
    var a = copyObject(this._alert);
    if (this._alert.broker) a.broker = copyObject(this._alert.broker);
    if (this._alert.activeBroker) a.activeBroker = copyObject(this._alert.activeBroker);
    if (this._alert.security) a.security = copyObject(this._alert.security);
    if (this._alert.security_alert) a.security_alert = copyObject(this._alert.security_alert);
    if (this._alert.quarantine_ack) a.quarantine_ack = copyObject(this._alert.quarantine_ack);
    return a;
  };

  Gate.prototype.rearm = function (force) {
    if (this.isAlertActive() && this._alert.phase === 'quarantining' && !force) {
      this._log('rearm ignored: quarantine in progress (pass true to force)');
      return this;
    }
    this._clearAlert('user_rearm');
    this._locked = false;
    this._lastAlert = null;
    this._failAllPending('rearmed');
    this._settled.clear();
    this._confirmations.clear();
    return this;
  };

  Gate.prototype.handleDisconnect = function (reason) {
    var self = this;
    var why = reason || 'disconnected';
    this._pending.forEach(function (entry) {
      if (self._pending.get(entry.reqId) === entry) self._pending.delete(entry.reqId);
      if (entry.confirmReqId) self._confirmations.delete(entry.confirmReqId);
      // Tombstone as "ignore": a late echo after reconnect must not be
      // confirmed and must not trigger a quarantine storm either.
      self._rememberSettled(entry, 'disconnected', true);
      var err = new Error('CommandConfirmGate: transport disconnected (' + why + ') for req_id=' + entry.reqId);
      err.req_id = entry.reqId;
      err.reason = 'disconnected';
      if (entry.reject) entry.reject(err);
      if (entry.onError) {
        try { entry.onError({ ok: false, req_id: entry.reqId, reason: 'disconnected' }); }
        catch (e) { self._log('onError threw', e); }
      }
    });
    this._pending.clear();
    this._confirmations.clear();
    return this;
  };

  Gate.prototype.handleReconnect = function () {
    // Pending entries died on disconnect and their req_ids are tombstoned as
    // ignored. If a quarantine is still active, retry its queued send/sync.
    if (this.isAlertActive() && this._alert.phase === 'quarantining') {
      this.retryQuarantine();
    }
    return this;
  };

  // Wire format aligned with the confirm design (Part 5.3):
  //   {req_id, cmd:"broker_quarantine",
  //    params:{broker_id, host, reason, detected_by:"phone",
  //            evidence:{req_id, nonce, ts}, list_version, ts},
  //    nonce, ts}
  // The sender is responsible for E2E-encrypting and signing it.
  Gate.prototype.buildQuarantineCommand = function (broker, details) {
    var b = broker || {};
    var d = details || {};
    var ts = this._now();
    var evidence = {};
    if (d.req_id != null) evidence.req_id = d.req_id;
    if (d.nonce != null) evidence.nonce = d.nonce;
    if (d.ts != null) evidence.ts = d.ts;
    return {
      req_id: this._newReqId('bq'),
      cmd: 'broker_quarantine',
      params: {
        broker_id: this._brokerId(b),
        host: b.host || '',
        reason: d.reason || 'unexpected_echo',
        detected_by: 'phone',
        evidence: evidence,
        list_version: this._brokerListVersion(),
        ts: ts
      },
      nonce: this._randomHex(16),
      ts: ts
    };
  };

  Gate.prototype._brokerListVersion = function () {
    var ops = this._brokerOps;
    if (ops && typeof ops.getBrokerListVersion === 'function') {
      try {
        var v = Number(ops.getBrokerListVersion());
        if (isFinite(v) && v >= 0) return v;
      } catch (e) { this._log('getBrokerListVersion failed', e); }
    }
    if (this._alert && typeof this._alert.list_version === 'number') {
      return this._alert.list_version;
    }
    return 0;
  };

  // Deprecated: kept for manual emergency UI. The quarantine flow sends
  // "broker_quarantine"; this object is not sent automatically.
  Gate.prototype.buildLockdownCommand = function (alert) {
    var a = alert || {};
    var ts = this._now();
    return {
      req_id: this._newReqId('sl'),
      cmd: 'security_lockdown',
      params: {
        reason: a.reason || 'unexpected_echo',
        req_id: a.req_id != null ? a.req_id : null,
        nonce: a.nonce != null ? a.nonce : null,
        ts: a.ts != null ? a.ts : null
      },
      ts: ts
    };
  };

  Gate.prototype.retryQuarantine = function () {
    var self = this;
    if (this._quarantineInFlight) return this._quarantineInFlight;
    if (!this.isAlertActive()) return Promise.resolve({ ok: false, reason: 'no_active_alert' });
    if (this._alert.phase === 'emergency_pause') {
      return Promise.resolve({ ok: false, reason: 'emergency_pause' });
    }
    var untrusted = this._alert.broker;
    var list = this._usableBrokerList(untrusted);
    var base = this._lastAlert && this._lastAlert.done ? this._lastAlert.done : Promise.resolve();
    this._quarantineInFlight = base.then(function () {
      return self._flushQuarantineQueue();
    }).then(function () {
      return self._syncBrokerList(self._lastAlert || {}, list);
    }).then(function (r) {
      self._quarantineInFlight = null;
      return r;
    }, function (e) {
      self._quarantineInFlight = null;
      return { ok: false, error: errorMessage(e) };
    });
    return this._quarantineInFlight;
  };

  Gate.prototype.dispose = function () {
    this._stopTimer();
    this.clear();
    return this;
  };

  Gate.prototype.stats = function () {
    var confirmed = 0;
    this._pending.forEach(function (e) { if (e.status === 'confirmed') confirmed++; });
    return {
      pending: this._pending.size,
      confirmed: confirmed,
      settled: this._settled.size,
      locked: this._locked,
      alerts: this._alertCount,
      alertActive: this.isAlertActive(),
      alertPhase: this._alert ? this._alert.phase : null,
      quarantineQueue: this._quarantineQueue.length,
      lastAlertReason: this._lastAlert ? this._lastAlert.reason : (this._alert ? this._alert.reason : null)
    };
  };

  // --------------------------------------------------------------- internals

  Gate.prototype._isReadOnly = function (cmd) {
    if (this._isReadOnlyFn) {
      try { if (this._isReadOnlyFn(cmd)) return true; } catch (e) { /* ignore */ }
    }
    return this._readOnly.has(cmd);
  };

  Gate.prototype._newReqId = function (prefix) {
    this._seq = (this._seq + 1) % 0xffffff;
    return (prefix || 'cc') + '-' + this._now().toString(36) + '-' +
      this._seq.toString(36) + '-' + this._randomHex(4);
  };

  Gate.prototype._handleEcho = function (ack) {
    if (this._locked) {
      return { handled: true, action: 'ignored', reason: 'gate_locked', req_id: ack.req_id || null };
    }

    var reqId = ack.req_id;
    var malformed =
      typeof reqId !== 'string' || !reqId ||
      typeof ack.nonce !== 'string' || !ack.nonce ||
      typeof ack.cmd !== 'string' || !ack.cmd ||
      (!ack._nested && (typeof ack.ts !== 'number' || !isFinite(ack.ts)));

    if (malformed) {
      return this._raiseAlert({
        detail: 'malformed_echo',
        req_id: typeof reqId === 'string' && reqId ? reqId : null,
        cmd: typeof ack.cmd === 'string' ? ack.cmd : null,
        nonce: typeof ack.nonce === 'string' ? ack.nonce : null,
        ts: typeof ack.ts === 'number' && isFinite(ack.ts) ? ack.ts : null
      });
    }

    var now = this._now();
    var entry = this._pending.get(reqId);
    if (entry && now >= entry.expiresAt) {
      this._expireEntry(entry, 'expired');
      entry = null;
    }

    if (entry) {
      var nonceOk = timingSafeEqualHex(entry.nonce, ack.nonce);
      var cmdOk = entry.cmd === ack.cmd && entry.cmdHash === commandHash(ack.cmd);
      var tsOk = ack._tsFromEnvelope || typeof ack.ts !== 'number'
        ? true
        : Math.abs(ack.ts - entry.ts) <= this._echoTsToleranceMs;

      if (!nonceOk || !cmdOk || !tsOk) {
        return this._raiseAlert({
          detail: !nonceOk ? 'nonce_mismatch' : (!cmdOk ? 'cmd_mismatch' : 'ts_mismatch'),
          req_id: reqId,
          cmd: ack.cmd,
          nonce: ack.nonce,
          ts: ack.ts,
          expected: {
            cmd: entry.cmd,
            ts: entry.ts,
            nonce_prefix: String(entry.nonce).slice(0, 8)
          }
        });
      }

      if (entry.status === 'confirmed') {
        // Duplicate echo for a command we already confirmed: idempotent.
        return { handled: true, action: 'ignored', reason: 'duplicate_echo', req_id: reqId };
      }

      if (entry.confirmAsked) {
        // The user confirmation dialog is already open: a duplicate echo must
        // not bypass the user's decision or send cmd_confirm early.
        return { handled: true, action: 'ignored', reason: 'awaiting_user_confirm', req_id: reqId };
      }

      return this._sendConfirm(entry, ack, now);
    }

    // No live pending entry for this echo.
    var tomb = this._settled.get(reqId);
    if (tomb && tomb.ignoreEcho &&
        timingSafeEqualHex(tomb.nonce, ack.nonce) &&
        tomb.cmdHash === commandHash(ack.cmd)) {
      // Old echo replayed after a disconnect/reconnect: never confirm it.
      return { handled: true, action: 'ignored', reason: 'stale_after_disconnect', req_id: reqId };
    }

    return this._raiseAlert({
      detail: tomb ? 'settled_req_id' : 'unknown_req_id',
      req_id: reqId,
      cmd: ack.cmd,
      nonce: ack.nonce,
      ts: ack.ts
    });
  };

  Gate.prototype._sendConfirm = function (entry, echo, now) {
    var confirmReqId = this._newReqId('cf');
    var confirm = {
      req_id: confirmReqId,
      cmd: 'cmd_confirm',
      params: {
        target_req_id: entry.reqId,
        nonce: entry.nonce,
        ts: entry.ts
      },
      ts: now,
      nonce: entry.nonce
    };

    if (!this._sender) {
      this._failEntry(entry, 'no_sender_configured');
      return { handled: true, action: 'error', reason: 'no_sender', req_id: entry.reqId, confirm: confirm };
    }

    // Optional app confirmation dialog (default off). A promise defers the
    // confirm packet until the user answers; a false answer fails the entry.
    if (!entry.confirmAsked && typeof this._confirmHandler === 'function') {
      entry.confirmAsked = true;
      var info = { req_id: entry.reqId, cmd: entry.cmd, nonce: entry.nonce, ts: entry.ts, confirm: confirm };
      var decision;
      try { decision = this._confirmHandler(info); } catch (e) { decision = false; }
      if (decision === false) {
        this._failEntry(entry, 'confirm_declined');
        return { handled: true, action: 'declined', req_id: entry.reqId };
      }
      if (decision && typeof decision.then === 'function') {
        var self = this;
        decision.then(function (ok) {
          if (!ok) { self._failEntry(entry, 'confirm_declined'); return; }
          var cur = self._now();
          // The command may have expired or been settled while the user was
          // answering the dialog: never send a late cmd_confirm.
          if (self._pending.get(entry.reqId) !== entry || cur >= entry.expiresAt) {
            if (self._pending.get(entry.reqId) === entry) self._expireEntry(entry, 'expired');
            return;
          }
          self._sendConfirm(entry, echo, cur);
        });
        return { handled: true, action: 'confirm_pending', req_id: entry.reqId, confirm: confirm };
      }
    }

    entry.status = 'confirmed';
    entry.confirmReqId = confirmReqId;
    var confirmNow = this._now();
    entry.confirmSentAt = confirmNow;
    entry.expiresAt = confirmNow + this._extendOnConfirmMs;
    this._confirmations.set(confirmReqId, entry.reqId);

    var result;
    try {
      result = this._sender(confirm);
    } catch (e) {
      this._failEntry(entry, 'confirm_send_failed: ' + errorMessage(e));
      return {
        handled: true, action: 'error', reason: 'confirm_send_failed',
        req_id: entry.reqId, confirm: confirm, error: errorMessage(e)
      };
    }

    if (result && typeof result.then === 'function') {
      var self = this;
      result.then(null, function (e) {
        self._failEntry(entry, 'confirm_send_failed: ' + errorMessage(e));
      });
    }

    return { handled: true, action: 'confirm_sent', req_id: entry.reqId, confirm: confirm };
  };

  Gate.prototype._handleFinalAck = function (ack) {
    var reqId = ack.req_id;
    if (typeof reqId !== 'string' || !reqId) {
      return { handled: false, reason: 'no_req_id' };
    }

    var now = this._now();
    var entry = this._pending.get(reqId);
    if (entry && now >= entry.expiresAt) {
      this._expireEntry(entry, 'expired');
      entry = null;
    }

    if (entry) {
      if (this._requireEchoBeforeFinal && entry.status !== 'confirmed') {
        this._failEntry(entry, 'final_ack_before_echo');
        return { handled: true, action: 'error', reason: 'final_ack_before_echo', req_id: reqId };
      }
      var verdict = classifyFinalAck(ack);
      // Camera capture in confirm mode streams summary + chunks + final ACK by
      // the ORIGINAL req_id after the cmd_confirm ACK. Pending/chunk ACKs are
      // progress, not a terminal answer: keep the entry alive for the final ACK
      // (the transport reassembles the chunks in parallel).
      var camCapture = entry.cmd === 'camera_quad' || entry.cmd === 'camera_snap';
      if (verdict === 'pending' && camCapture
          && (ack.camera_quad === true || ack.chunk_idx != null || ack.chunk_total != null
              || ack.chunks != null || ack.chunk_data != null || ack.pending === true)) {
        entry.expiresAt = Math.max(entry.expiresAt, now + Math.max(this._extendOnConfirmMs, 30000));
        return { handled: true, action: 'final_ack_pending_progress', req_id: reqId, confirmed: false, pending: true, progress: true };
      }
      if (verdict === 'error') {
        var why = 'final_ack_error: ' + (ack.error || ack.reason || ack.result || ack.status || 'error');
        this._failEntry(entry, why, false, ack);
        return { handled: true, action: 'final_ack', req_id: reqId, confirmed: false, ok: false, error: why };
      }
      if (verdict === 'pending') {
        // The HU publishes a single terminal ACK per req_id: a pending ACK is
        // its final answer (no second confirmed ACK follows). Settle the entry
        // as pending (never success) so the transport/UI receives it and shows
        // the waiting state instead of hanging until the gate TTL and failing.
        this._settleEntry(entry, ack, 'final_ack_pending');
        return { handled: true, action: 'final_ack_pending', req_id: reqId, confirmed: false, pending: true };
      }
      if (verdict === 'cancelled') {
        // Explicit HU cancellation (engine_stop ignition_active/no_session):
        // delivered with the HU message, never confirmed success.
        this._settleEntry(entry, ack, 'final_ack_cancelled');
        return { handled: true, action: 'final_ack', req_id: reqId, confirmed: false, ok: true, delivered: true, cancelled: true };
      }
      if (verdict !== 'success') {
        this._failEntry(entry, 'final_ack_unconfirmed');
        return { handled: true, action: 'final_ack', req_id: reqId, confirmed: false, ok: false, reason: 'unconfirmed' };
      }
      this._settleEntry(entry, ack, 'final_ack');
      return {
        handled: true, action: 'final_ack', req_id: reqId,
        confirmed: true, ok: true
      };
    }

    // ACK for a queued/sent broker_quarantine: remember it, but NEVER clear
    // the alert from this ACK alone. Only the replacement-list confirmation in
    // _maybeClearAlert() may clear it.
    if (this._quarantineReqs.has(reqId)) {
      var qOk = !!(ack && ack.ok === true);
      if (this._alert) {
        this._alert.quarantine_ack = { ok: qOk, req_id: reqId, ts: this._now() };
        this._persistAlert();
      }
      if (this._lastAlert) {
        this._lastAlert.quarantineAck = ack;
        this._lastAlert.quarantineAcked = qOk;
      }
      return { handled: true, action: 'quarantine_ack', req_id: reqId, ok: qOk, cleared: false };
    }

    // Final ACK for a cmd_confirm we sent ourselves. The HU keeps the confirm
    // req_id for the result ACK (and adds confirmed_req_id), so by default this
    // also settles the original command.
    var targetId = this._confirmations.get(reqId);
    if (targetId) {
      var target = this._pending.get(targetId);
      if (target) {
        if (ack && ack.confirmed_req_id != null && String(ack.confirmed_req_id) !== String(targetId)) {
          return { handled: false, reason: 'confirm_target_mismatch', req_id: reqId };
        }
        var cVerdict = classifyFinalAck(ack);
        if (cVerdict === 'error') {
          var cWhy = 'confirm_rejected: ' + (ack.error || ack.reason || ack.result || ack.status || 'error');
          this._failEntry(target, cWhy, false, ack);
          return { handled: true, action: 'confirm_ack', req_id: reqId, target_req_id: targetId, ok: false, confirmed: false, error: cWhy };
        }
        if (cVerdict === 'pending') {
          if (ack.confirmed === true && ack.pending === true) {
            // Heavy camera: confirm accepted, capture still running on the HU
            // camera lane. Keep the original entry pending and wait for the
            // final ACK keyed by the ORIGINAL req_id (never a false success).
            target.confirmAcked = true;
            var extMs = /^camera_/.test(String(target.cmd || ''))
              ? Math.max(this._extendOnConfirmMs, 30000)
              : this._extendOnConfirmMs;
            target.expiresAt = Math.max(target.expiresAt, now + extMs);
            this._settled.set(reqId, {
              nonce: null, cmd: 'cmd_confirm', cmdHash: null,
              outcome: 'confirm_pending:confirm', at: now, ignoreEcho: false
            });
            return {
              handled: true, action: 'confirm_ack', req_id: reqId,
              target_req_id: targetId, ok: true, confirmed: false,
              pending: true, resolved: false
            };
          }
          this._settleEntry(target, ack, 'confirm_pending');
          return { handled: true, action: 'confirm_ack', req_id: reqId, target_req_id: targetId, ok: true, confirmed: false, pending: true, resolved: true };
        }
        if (cVerdict === 'cancelled') {
          this._settleEntry(target, ack, 'confirm_cancelled');
          return { handled: true, action: 'confirm_ack', req_id: reqId, target_req_id: targetId, ok: true, confirmed: false, delivered: true, cancelled: true, resolved: true };
        }
        if (cVerdict !== 'success') {
          this._failEntry(target, 'confirm_unconfirmed');
          return { handled: true, action: 'confirm_ack', req_id: reqId, target_req_id: targetId, ok: false, confirmed: false, reason: 'unconfirmed' };
        }
        if (this._resolveOnConfirmAck) {
          this._settleEntry(target, ack, 'confirm_ack');
          return {
            handled: true, action: 'confirm_ack', req_id: reqId,
            target_req_id: targetId, ok: true, confirmed: true, resolved: true
          };
        }
        target.confirmAcked = true;
        return { handled: true, action: 'confirm_ack', req_id: reqId, target_req_id: targetId, ok: true, confirmed: true };
      }
    }

    if (this._settled.has(reqId)) {
      return { handled: true, action: 'ignored', reason: 'duplicate_final_ack', req_id: reqId };
    }

    // Unknown final ACKs are not a security event (they may belong to a
    // read-only command or a previous page session); echoes are.
    return { handled: false, reason: 'unknown_req_id', req_id: reqId };
  };

  Gate.prototype._settleEntry = function (entry, ack, outcome) {
    if (this._pending.get(entry.reqId) === entry) this._pending.delete(entry.reqId);
    if (entry.confirmReqId) {
      this._confirmations.delete(entry.confirmReqId);
      // Keep the confirm req_id idempotent for duplicate result ACKs.
      this._settled.set(entry.confirmReqId, {
        nonce: null, cmd: 'cmd_confirm', cmdHash: null,
        outcome: outcome + ':confirm', at: this._now(), ignoreEcho: false
      });
    }
    this._rememberSettled(entry, outcome, false);
    if (entry.resolve) entry.resolve(ack);
    if (entry.onAck) {
      try { entry.onAck(ack); } catch (e) { this._log('onAck threw', e); }
    }
    if (ack && ack.ok === false && entry.onError) {
      try { entry.onError(ack); } catch (e) { this._log('onError threw', e); }
    }
    this._emitFinalAck(ack);
  };

  Gate.prototype._emitFinalAck = function (ack) {
    if (!this._onFinalAck) return;
    try { this._onFinalAck(ack); } catch (e) { this._log('onFinalAck threw', e); }
  };

  Gate.prototype._raiseAlert = function (details) {
    var d = details || {};
    // Rolling disabled: an echo for a rolling/epoch/renew command is leftover
    // desync noise, not tamper evidence. Never lock/quarantine for it.
    if (this._rollingDisabled() && this._isRollingAlert(d)) {
      this._log('rolling alert suppressed (rolling disabled)', d.detail, d.cmd, d.req_id);
      return { handled: true, action: 'ignored', reason: 'rolling_disabled', req_id: d.req_id != null ? d.req_id : null };
    }
    var alert = this._triggerSecurityAlert(details);
    return {
      handled: true,
      action: 'security_alert',
      reason: 'unexpected_echo',
      alert: alert
    };
  };

  /** True when the shared rolling gate says rolling is off. */
  Gate.prototype._rollingDisabled = function () {
    try {
      var g = root ? root.RollingCodeGate : null;
      if (!g) return false;
      if (typeof g.isRollingEnabled === 'function') return !g.isRollingEnabled();
      return g.enabled === false;
    } catch (e) { return false; }
  };

  /** Rolling/epoch/renew-caused alert (command, detail or reason text). */
  Gate.prototype._isRollingAlert = function (details) {
    var d = details || {};
    var text = [d.detail, d.reason, d.cmd, d.message].map(function (v) {
      return String(v == null ? '' : v);
    }).join(' ').toLowerCase();
    if (/rolling|epoch|rollback|renew/.test(text)) return true;
    var cmd = String(d.cmd || '').toLowerCase();
    return cmd === 'set_security' || cmd === 'reset_security' || cmd.indexOf('rolling_') === 0;
  };

  /** resetSecurityAlert([reason]) - full local alert/lock reset (no epoch juggling). */
  Gate.prototype.resetSecurityAlert = function (reason) {
    var had = !!this._alert || this.isAlertActive();
    if (this._alert) this._clearAlert(String(reason || 'reset_security'));
    this._locked = false;
    this._lastAlert = null;
    this._alertCount = 0;
    this._quarantineQueue = [];
    this._quarantineReqs.clear();
    this._quarantineInFlight = null;
    return had;
  };

  // Symmetric alias used by TransportManager (same reset, no broker changes).
  Gate.prototype.clearSecurityState = Gate.prototype.resetSecurityAlert;

  Gate.prototype._triggerSecurityAlert = function (details) {
    if (this._rollingDisabled() && this._isRollingAlert(details)) {
      return { suppressed: true, reason: 'rolling_disabled', at: this._now() };
    }
    if (this.isAlertActive()) return this._lastAlert || this.getAlert();
    this._locked = true;

    var d = details || {};
    var now = this._now();
    var untrusted = this._activeBroker();
    var broker = this._brokerInfo(untrusted);
    var listVersion = this._brokerListVersion();
    var alert = {
      reason: 'unexpected_echo',
      detail: d.detail || '',
      req_id: d.req_id != null ? d.req_id : null,
      cmd: d.cmd != null ? d.cmd : null,
      nonce: d.nonce != null ? d.nonce : null,
      ts: d.ts != null ? d.ts : null,
      at: now,
      locked: true,
      source: 'CommandConfirmGate',
      broker: broker,
      list_version: listVersion,
      until_brokers_version: listVersion + 1
    };
    if (d.expected) alert.expected = d.expected;

    var security = this._securityView(alert, false, false);
    // Non-dismissible persisted alert, written before anything asynchronous.
    this._alert = {
      active: true,
      broker: broker,
      broker_id: broker ? broker.id : '',
      broker_name: broker ? broker.name : '',
      reason: alert.reason,
      ts: now,
      phase: 'quarantining',
      emergency: false,
      detail: alert.detail,
      req_id: alert.req_id,
      list_version: listVersion,
      until_brokers_version: alert.until_brokers_version,
      security: security,
      security_alert: this._securityAlertView(security)
    };

    // Quarantine-first: build and queue the encrypted+signed command before any
    // async failover. It is flushed through the first working backup broker.
    var quarantineCommand = this.buildQuarantineCommand(broker, alert);
    alert.quarantineCommand = quarantineCommand;
    this._alert.quarantine_req_id = quarantineCommand.req_id;
    this._quarantineReqs.set(quarantineCommand.req_id, true);
    this._queueQuarantine(quarantineCommand);

    this._persistAlert();
    this._lastAlert = alert;
    this._alertCount++;

    // The session that produced the bogus echo is compromised: fail every
    // in-flight command and never confirm anything from it.
    this._failAllPending('broker_quarantine');

    alert.quarantine = this.getAlert();
    alert.security = security;
    alert.done = this._runQuarantine(alert);

    if (this._onSecurityAlert) {
      try { this._onSecurityAlert(alert); }
      catch (e) { this._log('onSecurityAlert threw', e); }
    }
    this._log('SECURITY ALERT', alert.reason, alert.detail, alert.req_id);
    return alert;
  };

  // Quarantine flow: failover -> flush broker_quarantine -> save list ->
  // broker_sync. The alert is cleared only by _maybeClearAlert().
  Gate.prototype._runQuarantine = function (alert) {
    var self = this;
    return Promise.resolve().then(function () {
      var ops = self._brokerOps;
      var untrusted = alert.broker || self._brokerInfo(self._activeBroker());
      alert.broker = untrusted;

      if (!ops || typeof ops.failover !== 'function') {
        return self._emergencyPause(alert, 'no_broker_failover');
      }

      var remaining = self._usableBrokerList(untrusted);
      if (!remaining.length) return self._emergencyPause(alert, 'no_backup_brokers');

      return Promise.resolve(ops.failover([self._brokerId(untrusted)], untrusted))
        .then(function (active) {
          if (!active) return self._emergencyPause(alert, 'failover_failed');
          alert.activeBroker = self._brokerInfo(active);
          if (self._alert) {
            self._alert.activeBroker = alert.activeBroker;
            self._alert.active_broker_id = alert.activeBroker ? alert.activeBroker.id : '';
            self._alert.phase = 'quarantining';
            self._persistAlert();
          }
          if (typeof ops.saveBrokers === 'function') {
            try { ops.saveBrokers(remaining, self._syncMeta(alert, remaining)); }
            catch (e) { self._log('saveBrokers failed', e); }
          }
          return self._flushQuarantineQueue().then(function (sends) {
            alert.quarantineSend = sends && sends.length ? sends[0] : { ok: false, error: 'not_queued' };
            return self._syncBrokerList(alert, remaining);
          });
        });
    }).then(function (result) {
      alert.result = result;
      return result;
    }, function (e) {
      return self._emergencyPause(alert, errorMessage(e));
    });
  };

  Gate.prototype._usableBrokerList = function (untrusted) {
    var self = this;
    var untrustedId = this._brokerId(untrusted);
    return this._brokerList().filter(function (b) {
      if (self._brokerId(b) === untrustedId) return false;
      if (b && b.blocked === true) return false;
      return true;
    });
  };

  Gate.prototype._syncBrokerList = function (alert, list) {
    var self = this;
    var ops = this._brokerOps;
    alert = alert || {};
    alert.replacementIds = (list || []).map(function (b) { return self._brokerId(b); });
    alert.replacementListOk = alert.replacementIds.indexOf(self._brokerId(alert.broker)) < 0;
    var meta = this._syncMeta(alert, list);

    if (!ops || typeof ops.syncBrokers !== 'function') {
      alert.syncAck = null;
      alert.replacementAcked = true;
      alert.replacementConfirmed = true;
      return Promise.resolve(this._maybeClearAlert(alert));
    }
    return Promise.resolve().then(function () { return ops.syncBrokers(list, meta); }).then(
      function (ack) {
        alert.syncAck = ack;
        alert.replacementAcked = self._isReplacementAck(alert, ack);
        alert.replacementConfirmed = alert.replacementAcked;
        if (!alert.replacementAcked) {
          alert.syncError = (ack && (ack.error || ack.reason)) || 'broker list replacement not acknowledged';
        }
        return self._maybeClearAlert(alert);
      },
      function (e) {
        alert.syncError = errorMessage(e);
        return self._maybeClearAlert(alert);
      }
    );
  };

  Gate.prototype._syncMeta = function (alert, list) {
    var self = this;
    var security = this._securityView(alert || {}, false, !!(this._alert && this._alert.emergency));
    return {
      reason: 'quarantine',
      version: alert && alert.until_brokers_version != null
        ? alert.until_brokers_version
        : this._brokerListVersion() + 1,
      active_id: this._brokerId(this._activeBroker()),
      blocked_ids: this._brokerId(alert && alert.broker) ? [this._brokerId(alert.broker)] : [],
      broker_ids: (list || []).map(function (b) { return self._brokerId(b); }),
      security: security,
      security_alert: this._securityAlertView(security)
    };
  };

  // A quarantine ACK alone never counts: the ACK must carry broker-list
  // evidence (applied / version / active id / the replacement list).
  Gate.prototype._isReplacementAck = function (alert, ack) {
    if (!ack || ack.ok === false || ack.applied === false || ack.quarantined === false) return false;
    var untrustedId = this._brokerId(alert && alert.broker);
    var activeId = ack.active_broker_id != null ? ack.active_broker_id : ack.active_id;
    var version = ack.broker_list_version != null ? ack.broker_list_version : ack.list_version;
    var hasListEvidence = ack.applied === true ||
      typeof version === 'number' ||
      Array.isArray(ack.brokers) ||
      activeId != null;
    if (!hasListEvidence) return false;
    if (activeId != null && this._brokerId(activeId) === untrustedId) return false;
    if (typeof version === 'number' &&
        typeof alert.until_brokers_version === 'number' &&
        version < alert.until_brokers_version) return false;
    if (Array.isArray(ack.brokers)) {
      for (var i = 0; i < ack.brokers.length; i++) {
        if (this._brokerId(ack.brokers[i]) === untrustedId) return false;
      }
    }
    return true;
  };

  Gate.prototype._securityView = function (alert, resolved, paused) {
    var broker = alert && alert.broker ? alert.broker : null;
    return {
      alert: !resolved,
      untrusted_broker: this._brokerId(broker),
      untrusted_host: broker && broker.host ? broker.host : '',
      reason: (alert && alert.reason) || 'unexpected_echo',
      ts: alert && alert.ts != null ? alert.ts : (alert && alert.at != null ? alert.at : this._now()),
      detected_by: 'phone',
      until_brokers_version: alert && alert.until_brokers_version != null
        ? alert.until_brokers_version
        : this._brokerListVersion() + 1,
      resolved: !!resolved,
      paused: !!paused
    };
  };

  Gate.prototype._securityAlertView = function (security) {
    var s = security || {};
    return {
      active: !!s.alert,
      broker: s.untrusted_broker || '',
      reason: s.reason || '',
      emergency: !!s.paused
    };
  };

  Gate.prototype._maybeClearAlert = function (alert) {
    if (!this.isAlertActive()) {
      return { ok: false, cleared: false, reason: 'no_active_alert' };
    }
    var activeId = this._brokerId(this._activeBroker());
    var untrustedId = this._brokerId(
      alert && alert.broker ? alert.broker : this._alert.broker
    );
    var changed = !!activeId && !!untrustedId && activeId !== untrustedId;
    var listOk = true;
    if (alert && Array.isArray(alert.replacementIds)) {
      listOk = alert.replacementIds.indexOf(untrustedId) < 0;
    }
    var ackOk = !!(alert && alert.replacementAcked === true);
    var syncAvailable = !!(this._brokerOps && typeof this._brokerOps.syncBrokers === 'function');
    var needAck = this._requireBrokerSyncAck && syncAvailable;

    if (!changed || !listOk || (needAck && !ackOk)) {
      return {
        ok: false, cleared: false, activeBroker: activeId,
        untrustedBroker: untrustedId, replacementAcked: ackOk, replacementListOk: listOk
      };
    }

    this._clearAlert('broker_replaced');
    return {
      ok: true, cleared: true, activeBroker: activeId,
      untrustedBroker: untrustedId, replacementAcked: ackOk, replacementListOk: listOk
    };
  };

  Gate.prototype._emergencyPause = function (alert, reason) {
    alert = alert || {};
    alert.phase = 'emergency_pause';
    alert.emergency = true;
    alert.error = reason;
    if (this._alert) {
      var security = this._securityView(alert, false, true);
      this._alert.phase = 'emergency_pause';
      this._alert.emergency = true;
      this._alert.error = reason;
      this._alert.security = security;
      this._alert.security_alert = this._securityAlertView(security);
      this._persistAlert();
    }
    this._locked = true;
    if (this._onEmergencyPause) {
      try { this._onEmergencyPause(alert); }
      catch (e) { this._log('onEmergencyPause threw', e); }
    }
    this._log('EMERGENCY PAUSE', reason);
    return { ok: false, emergency: true, reason: reason };
  };

  Gate.prototype._clearAlert = function (reason) {
    var prev = this._alert;
    this._alert = null;
    this._quarantineInFlight = null;
    this._quarantineQueue = [];
    this._quarantineReqs.clear();
    var st = this._storageHandle();
    if (st) {
      try { st.removeItem(this._alertStorageKey); }
      catch (e) { this._log('alert storage clear failed', e); }
    }
    if (prev) {
      var security = this._securityView(prev, true, false);
      prev.active = false;
      prev.emergency = false;
      prev.cleared_at = this._now();
      prev.clear_reason = reason || 'cleared';
      prev.security = security;
      prev.security_alert = this._securityAlertView(security);
      if (this._onAlertCleared) {
        try { this._onAlertCleared(prev); }
        catch (e) { this._log('onAlertCleared threw', e); }
      }
    }
    this._locked = false;
    return prev;
  };

  Gate.prototype._queueQuarantine = function (command) {
    if (!command) return;
    for (var i = 0; i < this._quarantineQueue.length; i++) {
      if (this._quarantineQueue[i].req_id === command.req_id) return;
    }
    if (this._quarantineQueue.length >= QUARANTINE_QUEUE_LIMIT) this._quarantineQueue.shift();
    this._quarantineQueue.push(command);
  };

  Gate.prototype._flushQuarantineQueue = function () {
    var self = this;
    if (!this._quarantineQueue.length) return Promise.resolve([]);
    var queue = this._quarantineQueue.slice();
    this._quarantineQueue = [];
    return Promise.all(queue.map(function (command) {
      if (!self._sender) {
        self._queueQuarantine(command);
        return Promise.resolve({ ok: false, req_id: command.req_id, error: 'no_sender' });
      }
      var send = Promise.resolve().then(function () { return self._sender(command); });
      return self._withTimeout(send, self._quarantineSendTimeoutMs).then(
        function (value) { return { ok: true, req_id: command.req_id, value: value }; },
        function (e) {
          self._queueQuarantine(command);
          return { ok: false, req_id: command.req_id, error: errorMessage(e) };
        }
      );
    }));
  };

  Gate.prototype._brokerId = function (b) {
    if (b == null) return '';
    if (typeof b === 'string') return b;
    return String(b.id || b.broker_id || b.host || '');
  };

  Gate.prototype._brokerInfo = function (b) {
    if (!b) return null;
    return { id: this._brokerId(b), name: b.name || '', host: b.host || '' };
  };

  Gate.prototype._activeBroker = function () {
    var ops = this._brokerOps;
    if (!ops || typeof ops.getActiveBroker !== 'function') return null;
    try { return ops.getActiveBroker() || null; }
    catch (e) { this._log('getActiveBroker failed', e); return null; }
  };

  Gate.prototype._brokerList = function () {
    var ops = this._brokerOps;
    if (!ops || typeof ops.listBrokers !== 'function') return [];
    try {
      var list = ops.listBrokers();
      return Array.isArray(list) ? list.filter(function (b) { return b != null; }) : [];
    } catch (e) {
      this._log('listBrokers failed', e);
      return [];
    }
  };

  Gate.prototype._withTimeout = function (p, ms) {
    if (typeof setTimeout !== 'function' || !isPositiveNumber(ms)) return p;
    return new Promise(function (resolve, reject) {
      var done = false;
      var timer = setTimeout(function () {
        if (done) return;
        done = true;
        reject(new Error('timeout after ' + ms + ' ms'));
      }, ms);
      p.then(function (v) {
        if (done) return;
        done = true;
        if (typeof clearTimeout === 'function') clearTimeout(timer);
        resolve(v);
      }, function (e) {
        if (done) return;
        done = true;
        if (typeof clearTimeout === 'function') clearTimeout(timer);
        reject(e);
      });
    });
  };

  Gate.prototype._expireEntry = function (entry, reason) {
    this._failEntry(entry, reason, false);
  };

  Gate.prototype._failEntry = function (entry, reason, ignoreEcho, ack) {
    if (!entry) return;
    if (this._pending.get(entry.reqId) === entry) this._pending.delete(entry.reqId);
    if (entry.confirmReqId) this._confirmations.delete(entry.confirmReqId);
    this._rememberSettled(entry, reason, !!ignoreEcho);

    var err = new Error('CommandConfirmGate: ' + reason + ' (req_id=' + entry.reqId + ')');
    err.req_id = entry.reqId;
    err.reason = reason;
    // Preserve the HU refusal code/retry hints (camera_busy/rate_limited) so
    // the transport/camera controller can retry with a fresh req_id and token.
    if (isPlainObject(ack)) {
      var code = String(ack.error || ack.code || ack.result || ack.status || '');
      if (code) err.code = code;
      if (ack.retryable === true) {
        err.retryable = true;
        var ra = Number(ack.retry_after_ms != null ? ack.retry_after_ms
          : (ack.retryAfterMs != null ? ack.retryAfterMs : ack.retry_after));
        if (isFinite(ra) && ra > 0) err.retryAfterMs = Math.floor(ra);
      }
    }
    if (entry.reject) entry.reject(err);
    if (entry.onError) {
      try { entry.onError({ ok: false, req_id: entry.reqId, reason: reason }); }
      catch (e) { this._log('onError threw', e); }
    }
  };

  Gate.prototype._failAllPending = function (reason) {
    var self = this;
    this._pending.forEach(function (entry) {
      self._failEntry(entry, reason);
    });
    this._pending.clear();
    this._confirmations.clear();
  };

  Gate.prototype._rememberSettled = function (entry, outcome, ignoreEcho) {
    this._settled.set(entry.reqId, {
      nonce: entry.nonce,
      cmd: entry.cmd,
      cmdHash: entry.cmdHash,
      outcome: outcome,
      at: this._now(),
      ignoreEcho: !!ignoreEcho
    });
    while (this._settled.size > SETTLED_LIMIT) {
      var first = this._settled.keys().next();
      if (first.done) break;
      this._settled.delete(first.value);
    }
  };

  Gate.prototype._startTimer = function () {
    if (!this._autoSweep) return this._stopTimer();
    if (typeof setInterval !== 'function') return this;
    if (this._timer && this._timerIntervalMs === this._sweepIntervalMs) return this;
    if (this._timer) this._stopTimer();
    var self = this;
    this._timer = setInterval(function () { self.sweep(); }, this._sweepIntervalMs);
    this._timerIntervalMs = this._sweepIntervalMs;
    if (this._timer && typeof this._timer.unref === 'function') this._timer.unref();
    return this;
  };

  Gate.prototype._stopTimer = function () {
    if (this._timer && typeof clearInterval === 'function') clearInterval(this._timer);
    this._timer = null;
    this._timerIntervalMs = 0;
    return this;
  };

  Gate.prototype._storageHandle = function () {
    if (this._storage !== undefined) return this._storage;
    try {
      if (root && root.localStorage && typeof root.localStorage.getItem === 'function') {
        this._storage = root.localStorage;
        return this._storage;
      }
    } catch (e) { /* storage can throw in private mode */ }
    this._storage = null;
    return this._storage;
  };

  Gate.prototype._restoreAlert = function () {
    var st = this._storageHandle();
    if (!st) return;
    var raw = null;
    try { raw = st.getItem(this._alertStorageKey); } catch (e) { return; }
    if (raw) {
      try {
        var o = JSON.parse(raw);
        if (o && o.active === true) {
          // Normalize fields written by older revisions / other agents.
          if (!o.broker && o.broker_id) o.broker = { id: o.broker_id, name: o.broker_name || '', host: '' };
          if (!o.security) o.security = this._securityView(o, false, o.phase === 'emergency_pause');
          if (!o.security_alert) o.security_alert = this._securityAlertView(o.security);
          if (o.until_brokers_version == null) o.until_brokers_version = this._brokerListVersion() + 1;
          this._alert = o;
          this._lastAlert = o;
          this._locked = true;
        }
      } catch (e) { this._log('alert restore failed', e); }
      return;
    }
    // Migrate the first prototype revision's lockdown record, if present.
    try {
      var old = st.getItem(LEGACY_LOCKDOWN_STORAGE_KEY);
      if (old) {
        var lo = JSON.parse(old);
        if (lo && lo.locked) {
          this._alert = {
            active: true,
            broker: null,
            reason: lo.reason || 'unexpected_echo',
            ts: lo.at || this._now(),
            phase: 'emergency_pause',
            emergency: true,
            migrated: true,
            until_brokers_version: this._brokerListVersion() + 1
          };
          this._alert.security = this._securityView(this._alert, false, true);
          this._alert.security_alert = this._securityAlertView(this._alert.security);
          this._lastAlert = this._alert;
          this._locked = true;
          this._persistAlert();
        }
        st.removeItem(LEGACY_LOCKDOWN_STORAGE_KEY);
      }
    } catch (e) { this._log('legacy lockdown migration failed', e); }
  };

  Gate.prototype._persistAlert = function () {
    var st = this._storageHandle();
    if (!st || !this._alert) return;
    try { st.setItem(this._alertStorageKey, JSON.stringify(this._alert)); }
    catch (e) { this._log('alert persist failed', e); }
  };

  Gate.prototype._log = function () {
    if (!this._onLog) return;
    try { this._onLog.apply(null, arguments); } catch (e) { /* never break the gate */ }
  };

  // ------------------------------------------------------------- singleton

  var singleton = new Gate();
  singleton.create = function (options) { return new Gate(options); };
  singleton.Gate = Gate;

  // Adapters used by app.js (window.TwoPhaseConfirm + toggle/confirm handlers).
  Gate.prototype.setEnabled = function (on) { this.confirmGate = !!on; return this.confirmGate; };
  Gate.prototype.setTwoPhaseEnabled = Gate.prototype.setEnabled;
  Gate.prototype.setTwoPhaseConfirm = Gate.prototype.setEnabled;
  Gate.prototype.isEnabled = function () { return !!this.confirmGate; };
  for (const m of ['setConfirmHandler', 'setHandler', 'onConfirm', 'setConfirmer']) {
    if (typeof Gate.prototype[m] !== 'function') {
      Gate.prototype[m] = function (fn) { this._confirmHandler = typeof fn === 'function' ? fn : null; return this; };
    }
  }

  root.CommandConfirmGate = singleton;
  if (!root.TwoPhaseConfirm) root.TwoPhaseConfirm = singleton;

  if (typeof module !== 'undefined' && module && module.exports) {
    module.exports = singleton;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
