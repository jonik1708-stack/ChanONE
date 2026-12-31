/* ChanONE license gate (classic script, loaded before app.js).
 *
 * Native bridge: window.ChanLicenseNative (LicenseBridge.java, registered by
 * MainActivity only on the trusted https://changan.local/ page). The code is
 * stored natively in SharedPreferences("chanone_license"); this file never
 * writes the code to localStorage and never logs it.
 *
 * Public API: window.ChanLicense
 *   getState() / isActive() / canRun(action) / canRunUiAction(uiAction)
 *   activate(code) / bindCar(vin, channelId) / refresh() / clear()
 *   getActivationInfo() / getCode() / onChange(cb)
 *
 * 5.43: browser / PWA mode (no native bridges) uses window.ChanLicenseWeb
 * (js/license_web.js): WebCrypto ECDSA P-256 verification of the stored code,
 * fail-closed before the first async verification and without crypto.subtle
 * (no HTTPS). The code is stored in localStorage only in web mode; the Android
 * APK keeps it in native SharedPreferences (this file never touches
 * localStorage). Inside the APK (AndroidHttp/ChangBLE/AndroidNotify present) a
 * missing ChanLicenseNative fails closed. Native code re-checks every command
 * on the HTTP/BLE bridges as well. 5.45: a clock rollback in web mode returns
 * inactive CLOCK_ROLLBACK from license_web.js and canRun() also rejects it.
 * 5.46: device-bound (FLAG_DEV, T-Box device_hash) codes are accepted in web
 * mode without comparing device_hash; state carries has_dev/device_bound.
 * 5.47: the phone no longer requires a license/activation. The phone gate is
 * disabled (ENFORCE=false): canRun/canRunUiAction always allow and getState
 * reports an active state. License is checked only on the HU; the HU rejects
 * commands itself with license_required/invalid and the phone shows its reply.
 */
(function (root) {
  'use strict';

  /* 5.47: phone-side license enforcement is off (HU checks its own license). */
  var ENFORCE = false;

  var FEAT_CONTROL = 0x0001;
  var FEAT_CLIMATE = 0x0002;
  var FEAT_CAMERA = 0x0004;
  var FEAT_ROLLING_ADMIN = 0x0008;
  var FEAT_SETTINGS = 0x0010;
  var FEAT_OTA = 0x0020;
  var FEAT_DIAGNOSTICS = 0x0040;
  var FEAT_SCHEDULE = 0x0080;
  var FEAT_BLE = 0x0100;
  var FEAT_ALL = 0xFFFF;

  /* Commands allowed without an active license: read-only/info, activation,
   * safety/security (engine_stop, rolling revoke/unblock, security reset/lockdown,
   * broker quarantine), wake_hu, broker_sync (needed to connect and deliver
   * license_activate), cmd_confirm (the HU re-checks the target command) and
   * sim_activate (1.67.48 demo: APN/SIM/4G setup so the buyer can get 4G and
   * request activation; vehicle control/settings stay locked). */
  var ALWAYS_ALLOWED = [
    'get_state', 'state', 'refresh', 'ping', 'presence',
    'cmd_guard', 'rolling_state', 'sim_status', 'sim_state', 'ota_status',
    'diag', 'broker_get', 'security_sync',
    'license_status', 'license_activate',
    'sim_activate',
    'engine_stop',
    'rolling_revoke', 'rolling_device_remove', 'rolling_unblock',
    'reset_security', 'security_lockdown', 'broker_quarantine',
    'wake_hu', 'broker_sync',
    'cmd_confirm'
  ];

  var CLIMATE = [
    'climate_on', 'climate_off', 'climate_power', 'climate_ac', 'climate_auto',
    'climate_recirc', 'climate_set_temp', 'climate_fan', 'climate_defrost',
    'climate_quick', 'climate_preset', 'climate_seat_heat', 'climate_seat_vent',
    'seat_heat', 'seat_vent', 'seat_heat_fl', 'seat_heat_fr',
    'seat_vent_fl', 'seat_vent_fr', 'steering_heat'
  ];

  var CONTROL = [
    'engine_start', 'doors_lock', 'doors_unlock',
    'trunk_open', 'trunk_close', 'trunk_toggle',
    'windows_open', 'windows_close', 'windows_set', 'windows_vent',
    'sunroof_set', 'sunshade_set', 'mirrors_fold',
    'find_car', 'horn_beep', 'lights_flash', 'lights_on', 'lights_off',
    'sentry_mode', 'sentry_mode_toggle'
  ];

  var CAMERA = ['camera_quad', 'camera_quad_get', 'camera_snap'];

  var ROLLING_ADMIN = ['rolling_provision', 'rolling_switch', 'rolling_renew', 'rolling_renew_confirm'];

  var SETTINGS = [
    'set_brokers', 'hold_mode_set', 'set_sim_number', 'set_security',
    'clear_security', 'clear_security_state', 'set_settings', 'settings',
    'reset', 'factory_reset', 'reboot', 'restart'
  ];

  var OTA = ['ota_update'];

  var DIAGNOSTICS = [
    'sh_exec', 'root_exec', 'term', 'exec', 'su',
    'file_list', 'file_stat', 'file_read', 'file_write', 'file_delete',
    'raw_get', 'raw_set', 'logs_info', 'logs_read'
  ];

  var SCHEDULE = ['checkin_schedule', 'schedule_set', 'set_schedule'];

  var BLE = ['ble_trust', 'ble_untrust', 'ble_block', 'ble_unblock', 'ble_pair'];

  function setOf(arr) {
    var o = {};
    for (var i = 0; i < arr.length; i++) o[arr[i]] = true;
    return o;
  }

  var ALWAYS = setOf(ALWAYS_ALLOWED);
  var CLIMATE_SET = setOf(CLIMATE);
  var CONTROL_SET = setOf(CONTROL);
  var CAMERA_SET = setOf(CAMERA);
  var ROLLING_SET = setOf(ROLLING_ADMIN);
  var SETTINGS_SET = setOf(SETTINGS);
  var OTA_SET = setOf(OTA);
  var DIAG_SET = setOf(DIAGNOSTICS);
  var SCHEDULE_SET = setOf(SCHEDULE);
  var BLE_SET = setOf(BLE);

  /* 5.40: ASCII-only lowercasing (locale-independent, like Locale.ROOT). */
  function asciiLower(s) {
    var out = '';
    for (var i = 0; i < s.length; i++) {
      var ch = s.charCodeAt(i);
      out += (ch >= 65 && ch <= 90) ? String.fromCharCode(ch + 32) : s.charAt(i);
    }
    return out;
  }

  /* Canonical command name (aliases + optional "hu." prefix, case-insensitive).
   * Mirrors LicensePolicy.canonical() in license_tool/java. */
  function canonical(cmd) {
    if (cmd == null) return '';
    var c = String(cmd).trim();
    if (!c) return '';
    var low = asciiLower(c);
    if (low.indexOf('hu.') === 0) low = low.slice(3);
    switch (low) {
      case 'lock':
      case 'doors_lock':
        return 'doors_lock';
      case 'unlock':
      case 'doors_unlock':
        return 'doors_unlock';
      case 'engine.start':
      case 'engine_start':
        return 'engine_start';
      case 'engine.stop':
      case 'engine_stop':
        return 'engine_stop';
      case 'ota':
      case 'ota_update':
        return 'ota_update';
      case 'cam_remote_probe':
      case 'camera_snap':
        return 'camera_snap';
      case 'shell':
      case 'sh_exec':
        return 'sh_exec';
      case 'sim_number':
      case 'set_sim_number':
        return 'set_sim_number';
      case 'sim_state':
      case 'sim_status':
        return 'sim_status';
      case 'renew_confirm':
      case 'rolling_renew_confirm':
        return 'rolling_renew_confirm';
      case 'rolling_device_remove':
      case 'rolling_revoke':
        return 'rolling_revoke';
      case 'hold_mode_set':
      case 'set_hold_mode':
        return 'hold_mode_set';
      default:
        return low;
    }
  }

  function isAlwaysAllowed(cmd) {
    return ALWAYS[canonical(cmd)] === true;
  }

  /* Required feature bit; 0 for always-allowed commands. Unknown commands
   * conservatively require control (same as the HU policy). */
  function featureOf(cmd) {
    var c = canonical(cmd);
    if (ALWAYS[c]) return 0;
    if (CLIMATE_SET[c]) return FEAT_CLIMATE;
    if (CONTROL_SET[c]) return FEAT_CONTROL;
    if (CAMERA_SET[c]) return FEAT_CAMERA;
    if (ROLLING_SET[c]) return FEAT_ROLLING_ADMIN;
    if (SETTINGS_SET[c]) return FEAT_SETTINGS;
    if (OTA_SET[c]) return FEAT_OTA;
    if (DIAG_SET[c]) return FEAT_DIAGNOSTICS;
    if (SCHEDULE_SET[c]) return FEAT_SCHEDULE;
    if (BLE_SET[c]) return FEAT_BLE;
    return FEAT_CONTROL;
  }

  function nativeBridge() {
    try {
      var n = root.ChanLicenseNative;
      if (n && typeof n.getState === 'function') return n;
    } catch (e) { /* ignore */ }
    return null;
  }

  /* 5.40: true inside the APK WebView (other native bridges are present).
   * In that mode a missing/removed ChanLicenseNative must fail closed. */
  function nativeHost() {
    try {
      return !!(root.AndroidHttp || root.ChangBLE || root.AndroidNotify);
    } catch (e) { return false; }
  }

  function failState(reason) {
    return {
      ok: false, active: false, reason: reason || 'NO_NATIVE', message: 'Проверка лицензии недоступна',
      serial: 0, kid: 0, feat: 0, exp_days: 0, exp_date: '', days_left: -1,
      type: '', has_ch: false, has_dev: false, device_bound: false, vin: '', channel_id: '',
      has_code: false, enforced: true, native: true
    };
  }

  /* 5.43: web/PWA mode — no native bridges and no native license bridge. */
  function webApi() {
    try {
      var w = root.ChanLicenseWeb;
      if (w && typeof w.activate === 'function' && typeof w.getState === 'function') return w;
    } catch (e) { /* ignore */ }
    return null;
  }

  function isWebMode() {
    if (nativeBridge()) return false;
    if (nativeHost()) return false;
    return true;
  }

  function webFailState(reason) {
    return {
      ok: false, active: false, reason: reason || 'NO_WEB', message: 'Проверка лицензии недоступна',
      serial: 0, kid: 0, feat: 0, exp_days: 0, exp_date: '', days_left: -1,
      type: '', has_ch: false, has_dev: false, device_bound: false, vin: webVin, channel_id: webChannel,
      has_code: false, enforced: true, native: false, web: true
    };
  }

  var webVin = '';
  var webChannel = '';

  function webGetState() {
    var w = webApi();
    if (!w) { state = webFailState('NO_WEB'); return state; }
    try {
      var st = w.getState(webVin, webChannel);
      if (st && typeof st === 'object') { state = st; return st; }
    } catch (e) { /* fall through: fail closed */ }
    state = webFailState('ERROR');
    return state;
  }

  function webActivate(code) {
    var w = webApi();
    if (!w) {
      return Promise.resolve({
        ok: false, active: false, error: 'no_native', code: 'license_invalid',
        message: 'Проверка лицензии недоступна'
      });
    }
    return Promise.resolve().then(function () {
      return w.activate(String(code == null ? '' : code), webVin, webChannel);
    }).then(function (res) {
      webGetState();
      notify();
      return res || { ok: false, active: false, error: 'ERROR', code: 'license_invalid', message: 'Ошибка проверки лицензии' };
    }, function () {
      state = webFailState('ERROR');
      notify();
      return { ok: false, active: false, error: 'ERROR', code: 'license_invalid', message: 'Ошибка проверки лицензии' };
    });
  }

  function webBindCar(vin, channelId) {
    var w = webApi();
    webVin = String(vin == null ? '' : vin).trim().toUpperCase();
    webChannel = String(channelId == null ? '' : channelId).trim().toLowerCase();
    if (!w) return Promise.resolve(webFailState('NO_WEB'));
    return Promise.resolve().then(function () {
      return w.bindCar(webVin, webChannel);
    }).then(function () {
      var st = webGetState();
      notify();
      return st;
    }, function () {
      state = webFailState('ERROR');
      notify();
      return state;
    });
  }

  function webRefresh() {
    var w = webApi();
    if (!w) return Promise.resolve(webFailState('NO_WEB'));
    return Promise.resolve().then(function () {
      return w.refresh(webVin, webChannel);
    }).then(function () {
      var st = webGetState();
      notify();
      return st;
    }, function () {
      state = webFailState('ERROR');
      notify();
      return state;
    });
  }

  function webClear() {
    var w = webApi();
    if (!w) return Promise.resolve(webFailState('NO_WEB'));
    try { w.clear(); } catch (e) { /* ignore */ }
    var st = webGetState();
    notify();
    return Promise.resolve(st);
  }

  function parseJson(s) {
    try {
      var o = JSON.parse(String(s));
      return o && typeof o === 'object' ? o : null;
    } catch (e) {
      return null;
    }
  }

  function devState(reason) {
    return {
      ok: true, active: true, reason: reason || 'no_native', message: '',
      serial: 0, kid: 0, feat: FEAT_ALL, exp_days: 0, exp_date: '', days_left: -1,
      type: '', has_ch: false, has_dev: false, device_bound: false, vin: '', channel_id: '',
      has_code: false, enforced: false, native: false
    };
  }

  function normalizeState(o) {
    if (!o || typeof o !== 'object') return null;
    var active = o.active === true;
    var feat = Number(o.feat);
    if (!isFinite(feat)) feat = 0;
    var daysLeft = o.days_left == null ? -1 : Number(o.days_left);
    if (!isFinite(daysLeft)) daysLeft = -1;
    return {
      ok: o.ok !== false,
      active: active,
      reason: String(o.reason || (active ? 'OK' : 'NO_CODE')),
      message: String(o.message || ''),
      serial: Number(o.serial) || 0,
      kid: Number(o.kid) || 0,
      feat: feat,
      exp_days: Number(o.exp_days) || 0,
      exp_date: String(o.exp_date || ''),
      days_left: daysLeft,
      type: String(o.type || ''),
      has_ch: o.has_ch === true,
      has_dev: o.has_dev === true,
      device_bound: o.device_bound === true || o.has_dev === true,
      vin: String(o.vin || ''),
      channel_id: String(o.channel_id || ''),
      has_code: o.has_code === true,
      enforced: o.enforced === true,
      native: true
    };
  }

  var state = null;
  var listeners = [];

  function notify() {
    var st = state;
    for (var i = 0; i < listeners.length; i++) {
      try { listeners[i](st); } catch (e) { /* ignore */ }
    }
  }

  function setState(st) {
    state = st;
    notify();
    return st;
  }

  /* Fresh state from the native bridge (re-verifies the stored code). */
  function getState() {
    if (!ENFORCE) return devState('disabled');
    var n = nativeBridge();
    if (!n) {
      if (nativeHost()) { state = failState('NO_NATIVE'); return state; }
      return webGetState();
    }
    try {
      var st = normalizeState(parseJson(n.getState()));
      if (st) { state = st; return st; }
    } catch (e) { /* fall through: fail closed */ }
    state = failState('ERROR');
    return state;
  }

  function isActive() {
    return getState().active === true;
  }

  /* Gate for a command/action. Always-allowed commands pass; everything else
   * needs an active license whose feature mask includes the command's bit.
   * 5.40: fail closed in the APK when the native bridge is missing; prefer the
   * native canRun() policy when the bridge exposes it. */
  function canRun(action) {
    if (!ENFORCE) return true;
    var a = action == null ? '' : String(action).trim();
    if (!a) return false;
    var c = canonical(a);
    if (ALWAYS[c]) return true;
    var n = nativeBridge();
    if (!n) {
      if (nativeHost()) return false; /* APK fail closed */
      /* 5.43: web/PWA mode is fail-closed until WebCrypto confirms the code. */
      var wst = webGetState();
      if (!wst || wst.active !== true) return false;
      if (wst.reason === 'CLOCK_ROLLBACK') return false;
      var wneed = featureOf(c);
      return wneed !== 0 && (wst.feat & wneed) === wneed;
    }
    try {
      if (typeof n.canRun === 'function') return n.canRun(a) === true;
    } catch (e) { return false; }
    var st = getState();
    if (!st.active) return false;
    var need = featureOf(c);
    return need !== 0 && (st.feat & need) === need;
  }

  /* UI actions (data-action) blocked without an active license. Navigation,
   * pairing, license screen, safety/security reset and local settings stay
   * available; engine stop and the engine tile (stop path) stay available. */
  var UI_BLOCK_PREFIXES = [
    'cmd:', 'quick:', 'climate:', 'win:', 'winm:', 'sunroofm:', 'enginem:',
    'cam:', 'ble:', 'term:', 'ota:', 'broker:', 'brokers:', 'holdmode:'
  ];
  /* 5.40: each gated UI action maps to the command whose feature bit it needs
   * (settings:save -> SETTINGS, security toggles -> SETTINGS, rotation ->
   * ROLLING_ADMIN, etc.), instead of only checking isActive(). */
  var UI_BLOCK_EXACT = {
    'settings:save': 'settings',
    'security:rolling': 'set_security',
    'security:twophase': 'set_security',
    'security:rotate-codes': 'rolling_provision',
    'security:hu-disable-rolling': 'set_security',
    'security:reset-rolling': 'reset_security'
  };
  var UI_ALLOW_EXACT = {
    'cmd:engine.stop': true,
    'cmd:retry': true,
    'quick:engine': true,
    'ble:skip': true
  };

  function uiCommandFor(a) {
    if (UI_BLOCK_EXACT[a]) return UI_BLOCK_EXACT[a];
    if (a.indexOf('cmd:') === 0) return a.slice(4);
    if (a.indexOf('quick:') === 0) {
      var q = a.slice(6);
      if (q === 'lock') return 'doors_lock';
      if (q === 'trunk') return 'trunk_toggle';
      if (q === 'windows') return 'windows_vent';
      if (q === 'climate') return 'climate_power';
      if (q === 'find') return 'find_car';
      if (q === 'sunroof') return 'sunroof_set';
      return 'engine_start';
    }
    if (a.indexOf('climate:') === 0) return 'climate_power';
    if (a.indexOf('win:') === 0 || a.indexOf('winm:') === 0) return 'windows_set';
    if (a.indexOf('sunroofm:') === 0) return 'sunroof_set';
    if (a.indexOf('enginem:') === 0) return 'engine_start';
    if (a.indexOf('cam:') === 0) return 'camera_snap';
    if (a.indexOf('ble:') === 0) return 'ble_pair';
    if (a.indexOf('term:') === 0) return 'sh_exec';
    if (a.indexOf('ota:') === 0) return 'ota_update';
    if (a.indexOf('broker:') === 0 || a.indexOf('brokers:') === 0) return 'set_brokers';
    if (a.indexOf('holdmode:') === 0) return 'hold_mode_set';
    return '';
  }

  function canRunUiAction(action) {
    if (!ENFORCE) return true;
    var a = action == null ? '' : String(action);
    if (!a) return true;
    if (UI_ALLOW_EXACT[a]) return true;
    var cmd = uiCommandFor(a);
    if (!cmd) return true;
    return canRun(cmd);
  }

  function activate(code) {
    var n = nativeBridge();
    if (!n || typeof n.activate !== 'function') {
      if (!nativeHost() && isWebMode()) return webActivate(code);
      return { ok: false, active: false, error: 'no_native', code: 'license_invalid', message: 'Проверка лицензии доступна только в приложении' };
    }
    var res = null;
    try { res = parseJson(n.activate(String(code == null ? '' : code))); } catch (e) { res = null; }
    if (!res) res = { ok: false, active: false, error: 'ERROR', code: 'license_invalid', message: 'Ошибка проверки лицензии' };
    if (res.ok === true) {
      var st = normalizeState(res);
      if (st) setState(st);
    } else {
      /* Refresh the cached state (still inactive) and notify listeners. */
      try { getState(); notify(); } catch (e) { /* ignore */ }
    }
    return res;
  }

  function bindCar(vin, channelId) {
    var n = nativeBridge();
    if (!n || typeof n.bindCar !== 'function') {
      if (!nativeHost() && isWebMode()) return webBindCar(vin, channelId);
      return devState('no_native');
    }
    var res = null;
    try { res = parseJson(n.bindCar(String(vin == null ? '' : vin), String(channelId == null ? '' : channelId))); } catch (e) { res = null; }
    var st = normalizeState(res);
    if (st) { setState(st); return st; }
    return getState();
  }

  function refresh() {
    var n = nativeBridge();
    if (!n) {
      if (!nativeHost() && isWebMode()) return webRefresh();
      return devState('no_native');
    }
    var res = null;
    try {
      if (typeof n.refresh === 'function') res = parseJson(n.refresh());
      else res = parseJson(n.getState());
    } catch (e) { res = null; }
    var st = normalizeState(res);
    if (st) return setState(st);
    return getState();
  }

  function clear() {
    var n = nativeBridge();
    if (!n || typeof n.clear !== 'function') {
      if (!nativeHost() && isWebMode()) return webClear();
      return devState('no_native');
    }
    var res = null;
    try { res = parseJson(n.clear()); } catch (e) { res = null; }
    var st = normalizeState(res);
    if (st) return setState(st);
    return getState();
  }

  function getActivationInfo() {
    var n = nativeBridge();
    if (!n || typeof n.getActivationInfo !== 'function') {
      if (!nativeHost() && isWebMode()) {
        var w = webApi();
        if (w && typeof w.getActivationInfo === 'function') {
          try {
            var wi = w.getActivationInfo(webVin, webChannel);
            if (wi && typeof wi === 'object') return wi;
          } catch (e) { /* ignore */ }
        }
      }
      return { ok: false, error: 'no_native', vin: '', channel_id: '', device_id: '', app_version: '' };
    }
    var res = null;
    try { res = parseJson(n.getActivationInfo()); } catch (e) { res = null; }
    return res || { ok: false, error: 'ERROR', vin: '', channel_id: '', device_id: '', app_version: '' };
  }

  /* Stored code for the trusted panel only (push license_activate to the HU).
   * Never persisted in localStorage and never logged. */
  function getCode() {
    var n = nativeBridge();
    if (!n || typeof n.getCode !== 'function') {
      if (!nativeHost() && isWebMode()) {
        var w = webApi();
        if (w && typeof w.getCode === 'function') {
          try { return String(w.getCode() || ''); } catch (e) { return ''; }
        }
      }
      return '';
    }
    try { return String(n.getCode() || ''); } catch (e) { return ''; }
  }

  function onChange(cb) {
    if (typeof cb !== 'function') return function () {};
    listeners.push(cb);
    return function () {
      var i = listeners.indexOf(cb);
      if (i >= 0) listeners.splice(i, 1);
    };
  }

  /* Called from native MainActivity.onResume with the fresh state object. */
  function onNativeChange(st) {
    var n = normalizeState(st);
    if (n) setState(n);
    return state;
  }

  var api = {
    ENFORCE: ENFORCE,
    FEAT_CONTROL: FEAT_CONTROL,
    FEAT_CLIMATE: FEAT_CLIMATE,
    FEAT_CAMERA: FEAT_CAMERA,
    FEAT_ROLLING_ADMIN: FEAT_ROLLING_ADMIN,
    FEAT_SETTINGS: FEAT_SETTINGS,
    FEAT_OTA: FEAT_OTA,
    FEAT_DIAGNOSTICS: FEAT_DIAGNOSTICS,
    FEAT_SCHEDULE: FEAT_SCHEDULE,
    FEAT_BLE: FEAT_BLE,
    FEAT_ALL: FEAT_ALL,
    ALWAYS_ALLOWED: ALWAYS_ALLOWED.slice(),
    canonical: canonical,
    isAlwaysAllowed: isAlwaysAllowed,
    featureOf: featureOf,
    getState: getState,
    isActive: isActive,
    canRun: canRun,
    canRunUiAction: canRunUiAction,
    activate: activate,
    bindCar: bindCar,
    refresh: refresh,
    clear: clear,
    getActivationInfo: getActivationInfo,
    getCode: getCode,
    onChange: onChange,
    isWebMode: isWebMode,
    isNativeHost: nativeHost
  };

  root.ChanLicense = api;
  root.ChanLicenseOnChange = onNativeChange;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;

  /* 5.43: in web mode verify a stored code early (if the car is known). */
  try {
    if (ENFORCE && isWebMode()) {
      var w0 = webApi();
      if (w0 && typeof w0.hasCode === 'function' && w0.hasCode()) {
        var car0 = typeof w0.loadCar === 'function' ? w0.loadCar() : null;
        if (car0 && car0.vin) {
          webVin = car0.vin;
          webChannel = car0.ch || '';
          webRefresh();
        }
      }
    }
  } catch (e) { /* ignore */ }
})(typeof globalThis !== 'undefined' ? globalThis : this);
