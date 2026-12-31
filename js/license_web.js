/* ChanONE web license verifier (classic script, loaded before license.js).
 *
 * Browser / PWA mode (no native bridges): verifies the CHN1-... license code
 * with WebCrypto ECDSA P-256 (raw r||s 64 bytes, kid=1 public key embedded
 * below — public key only, never the private key). Mirrors
 * license_tool/ref/verify_webcrypto.js and LicenseVerifier.java.
 *
 * Storage (localStorage, web origin only):
 *   chanone_license_web       license code (web mode only; Android APK keeps
 *                             the code in native SharedPreferences)
 *   chanone_license_web_seen  anti-rollback last seen wall clock (never reset
 *                             by activate/clear, only updated as max)
 *   chanone_license_web_car   {vin, ch} bound car identity
 *   chanone_license_web_dev   random web device id (for getActivationInfo)
 *
 * Fail-closed: without crypto.subtle (no HTTPS), before the first async
 * verification, or when the wall clock is earlier than the last seen time
 * (5.45: reason CLOCK_ROLLBACK) the state is inactive. getState() is
 * synchronous and reads the in-memory cache; activate/refresh/bindCar are async.
 *
 * 5.46: FLAG_DEV (device_hash = SHA256("ChanONE-DEV-v1\0" + TUID|CERT_ID T-Box)[:8])
 * is a T-Box hardware binding. The phone does not know the T-Box TUID/CERT_ID,
 * so it parses device_hash and accepts the code (shows has_dev/device_bound)
 * without comparing it; the HU verifies the hash. Codes without FLAG_DEV are
 * accepted as before. Signature/kid/dates/VIN+channelId checks are unchanged.
 * 5.47: the phone does not require a license — canRun/canRunUiAction always
 * allow. The verifier below is kept for diagnostics/compatibility only.
 */
(function (root) {
  'use strict';

  var DOMAIN = 'ChanONE-LIC-v1\0';
  var ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  var EPOCH_MS = Date.UTC(2026, 0, 1);
  var DAY_MS = 86400000;
  var SIG_LEN = 64;
  var FIXED_LEN = 21;
  var HASH_LEN = 8;
  var SEEN_WRITE_INTERVAL_MS = 60000;

  var K_CODE = 'chanone_license_web';
  var K_SEEN = 'chanone_license_web_seen';
  var K_CAR = 'chanone_license_web_car';
  var K_DEV = 'chanone_license_web_dev';

  /* Public key kid=1 (license_tool/public_key.json, SPKI base64). Public only. */
  var PUBLIC_KEYS = {
    1: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKK1uafMPT6gPV5lx/gmO3+sMXX6jRyu/C06XcmUvuTDrjMebhXBmsl/ocfVdI+gJHc1ZzovOlytKy0U8FQh6rQ=='
  };
  var APP_VERSION = '5.69';

  var cached = null;
  var memVin = '';
  var memCh = '';
  var lastSeenMem = 0;

  function storage() {
    try {
      if (typeof root.localStorage !== 'undefined' && root.localStorage) return root.localStorage;
    } catch (e) { /* Safari private mode / disabled storage */ }
    return null;
  }

  function lsGet(k) {
    try {
      var s = storage();
      return s ? String(s.getItem(k) || '') : '';
    } catch (e) { return ''; }
  }

  function lsSet(k, v) {
    try {
      var s = storage();
      if (!s) return false;
      s.setItem(k, String(v));
      return true;
    } catch (e) { return false; }
  }

  function lsDel(k) {
    try {
      var s = storage();
      if (s) s.removeItem(k);
    } catch (e) { /* ignore */ }
  }

  function subtle() {
    try {
      var c = root.crypto;
      if (c && c.subtle && typeof c.subtle.verify === 'function'
          && typeof c.subtle.importKey === 'function'
          && typeof c.subtle.digest === 'function') return c.subtle;
    } catch (e) { /* ignore */ }
    return null;
  }

  function isSupported() {
    return !!subtle();
  }

  function utf8Bytes(str) {
    var s = String(str == null ? '' : str);
    if (typeof root.TextEncoder !== 'undefined') {
      try { return new root.TextEncoder().encode(s); } catch (e) { /* fallback */ }
    }
    var out = [];
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) { out.push(0xC0 | (c >> 6), 0x80 | (c & 0x3F)); }
      else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s.length) {
        var c2 = s.charCodeAt(++i);
        var cp = 0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00);
        out.push(0xF0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3F), 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
      } else {
        out.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F));
      }
    }
    return new Uint8Array(out);
  }

  function b64ToBytes(b64) {
    var s = String(b64 == null ? '' : b64).replace(/[\r\n\s]/g, '').replace(/-/g, '+').replace(/_/g, '/');
    var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    var out = [];
    var acc = 0, bits = 0;
    for (var i = 0; i < s.length; i++) {
      var ch = s.charAt(i);
      if (ch === '=') continue;
      var v = alphabet.indexOf(ch);
      if (v < 0) throw new Error('bad base64');
      acc = (acc << 6) | v;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out.push((acc >> bits) & 0xFF);
        acc &= (1 << bits) - 1;
      }
    }
    return new Uint8Array(out);
  }

  function b32Decode(code) {
    var t = String(code == null ? '' : code).toUpperCase().replace(/[-\s]/g, '')
      .replace(/[IL]/g, '1').replace(/O/g, '0');
    if (t.indexOf('CHN1') === 0) t = t.slice(4);
    if (!t) throw new Error('empty code');
    var out = [];
    var bits = 0, nbits = 0;
    for (var i = 0; i < t.length; i++) {
      var v = ALPHABET.indexOf(t.charAt(i));
      if (v < 0) throw new Error('bad char');
      bits = (bits << 5) | v;
      nbits += 5;
      if (nbits >= 8) {
        nbits -= 8;
        out.push((bits >> nbits) & 0xFF);
        bits &= (1 << nbits) - 1;
      }
    }
    if (nbits && bits !== 0) throw new Error('non-canonical code');
    return new Uint8Array(out);
  }

  async function hash8(domain, value) {
    var st = subtle();
    if (!st) throw new Error('no crypto');
    var data = utf8Bytes(domain + value);
    var digest = new Uint8Array(await st.digest('SHA-256', data));
    return digest.slice(0, HASH_LEN);
  }

  function bytesEqual(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  function hex(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return s;
  }

  function todayDays(nowMs) {
    var now = (typeof nowMs === 'number' && isFinite(nowMs)) ? nowMs : Date.now();
    return Math.floor((now - EPOCH_MS) / DAY_MS);
  }

  function dateFromDays(days) {
    try {
      return new Date(EPOCH_MS + Number(days) * DAY_MS).toISOString().slice(0, 10);
    } catch (e) { return ''; }
  }

  /* Anti-rollback: effective time is never earlier than the last seen wall clock. */
  function effectiveNowPure(nowWall, lastSeen) {
    var n = Number(nowWall) || 0;
    var l = Number(lastSeen) || 0;
    return Math.max(n, l);
  }

  /* 5.45: clock rollback is fail-closed. If the wall clock is earlier than the
   * last seen time, the license is inactive (CLOCK_ROLLBACK) and gated
   * commands stay locked until the clock returns to >= lastSeen. */
  function clockRollbackPure(nowWall, lastSeen) {
    var n = Number(nowWall) || 0;
    var l = Number(lastSeen) || 0;
    return l > 0 && n < l;
  }

  function lastSeenValue() {
    var stored = Number(lsGet(K_SEEN)) || 0;
    return Math.max(stored, lastSeenMem);
  }

  function clockRollback(nowMs) {
    var now = (typeof nowMs === 'number' && isFinite(nowMs)) ? nowMs : Date.now();
    return clockRollbackPure(now, lastSeenValue());
  }

  function effectiveNow(nowMs) {
    var now = (typeof nowMs === 'number' && isFinite(nowMs)) ? nowMs : Date.now();
    var last = lastSeenValue();
    var eff = effectiveNowPure(now, last);
    if (eff > last && (last === 0 || eff - last >= SEEN_WRITE_INTERVAL_MS)) {
      lsSet(K_SEEN, String(eff));
    }
    if (eff > lastSeenMem) lastSeenMem = eff;
    return eff;
  }

  function messageFor(reason) {
    switch (String(reason || '')) {
      case 'OK': return 'Лицензия активна';
      case 'NO_CODE': return 'Лицензия не активирована';
      case 'PENDING': return 'Проверка лицензии…';
      case 'NO_CRYPTO': return 'Нужен защищённый адрес HTTPS (WebCrypto недоступен)';
      case 'NO_WEB': return 'Проверка лицензии недоступна в этом браузере';
      case 'BAD_FORMAT': return 'Неверный формат кода лицензии';
      case 'UNKNOWN_KID': return 'Неизвестный ключ лицензии';
      case 'BAD_SIGNATURE': return 'Подпись лицензии недействительна';
      case 'BAD_SERIAL': return 'Некорректный серийный номер лицензии';
      case 'BAD_EXP': return 'Некорректный срок лицензии';
      case 'NOT_YET_VALID': return 'Лицензия ещё не действует (проверьте часы)';
      case 'CLOCK_ROLLBACK': return 'Часы устройства переведены назад — установите верное время';
      case 'EXPIRED': return 'Срок лицензии истёк';
      case 'VIN_REQUIRED': return 'Не задан VIN автомобиля';
      case 'VIN_MISMATCH': return 'Лицензия выдана для другого VIN';
      case 'CHANNEL_REQUIRED': return 'Не удалось определить канал (VIN+пароль)';
      case 'CHANNEL_MISMATCH': return 'Лицензия выдана для другого канала (пароль канала изменён?)';
      case 'DEVICE_REQUIRED': return 'Лицензия привязана к устройству';
      case 'DEVICE_MISMATCH': return 'Лицензия привязана к другому устройству';
      case 'MISSING_FEATURES': return 'Лицензия не включает эту функцию';
      case 'PERSIST_FAILED': return 'Не удалось сохранить лицензию (localStorage недоступен)';
      default: return 'Лицензия недействительна';
    }
  }

  function normVin(v) { return String(v == null ? '' : v).trim().toUpperCase(); }
  function normCh(v) { return String(v == null ? '' : v).trim().toLowerCase(); }

  function loadCar() {
    try {
      var o = JSON.parse(lsGet(K_CAR) || 'null');
      if (o && typeof o === 'object') return { vin: normVin(o.vin), ch: normCh(o.ch) };
    } catch (e) { /* ignore */ }
    return { vin: '', ch: '' };
  }

  function saveCar(vin, ch) {
    memVin = normVin(vin);
    memCh = normCh(ch);
    try { lsSet(K_CAR, JSON.stringify({ vin: memVin, ch: memCh })); } catch (e) { /* ignore */ }
  }

  function currentCar(vin, ch) {
    if (vin != null && String(vin).trim() !== '') memVin = normVin(vin);
    if (ch != null && String(ch).trim() !== '') memCh = normCh(ch);
    if (!memVin && !memCh) {
      var c = loadCar();
      memVin = c.vin;
      memCh = c.ch;
    }
    return { vin: memVin, ch: memCh };
  }

  function getCode() {
    return lsGet(K_CODE);
  }

  function hasCode() {
    return !!getCode().trim();
  }

  function getDevId() {
    var d = lsGet(K_DEV);
    if (d) return d;
    var s = '';
    try {
      var c = root.crypto;
      if (c && typeof c.getRandomValues === 'function') {
        var a = new Uint8Array(16);
        c.getRandomValues(a);
        for (var i = 0; i < a.length; i++) s += (a[i] < 16 ? '0' : '') + a[i].toString(16);
      }
    } catch (e) { s = ''; }
    if (!s) {
      for (var j = 0; j < 32; j++) s += Math.floor(Math.random() * 16).toString(16);
    }
    lsSet(K_DEV, s);
    return s;
  }

  function failState(reason, car, hasCodeFlag) {
    return {
      ok: true, active: false, reason: reason || 'NO_CODE', message: messageFor(reason || 'NO_CODE'),
      serial: 0, kid: 0, feat: 0, exp_days: 0, exp_date: '', days_left: -1,
      type: '', has_ch: false, has_dev: false, device_bound: false,
      vin: car ? car.vin : '', channel_id: car ? car.ch : '',
      has_code: hasCodeFlag === true, enforced: true, native: false, web: true
    };
  }

  function stateFromResult(res, car, hasCodeFlag, today) {
    var info = (res && res.info) || {};
    var ok = !!(res && res.ok);
    var expDays = Number(info.exp_days) || 0;
    var typeNum = Number(info.type) || 0;
    var typeName = typeNum === 0 ? 'car' : (typeNum === 1 ? 'trial' : (typeNum === 2 ? 'service' : ''));
    var daysLeft = -1;
    if (expDays) {
      var t = (typeof today === 'number') ? today : todayDays(effectiveNow());
      daysLeft = ok ? Math.max(0, expDays - t) : 0;
    }
    var reason = ok ? 'OK' : String((res && res.reason) || 'ERROR');
    return {
      ok: true, active: ok, reason: reason, message: messageFor(reason),
      serial: Number(info.serial) || 0, kid: Number(info.kid) || 0, feat: Number(info.feat) || 0,
      exp_days: expDays, exp_date: expDays ? dateFromDays(expDays) : '', days_left: daysLeft,
      type: typeName, has_ch: info.has_ch === true, has_dev: info.has_dev === true,
      device_bound: info.has_dev === true,
      vin: car.vin, channel_id: car.ch, has_code: hasCodeFlag === true,
      enforced: true, native: false, web: true
    };
  }

  /* Verify a license code (format v1). Mirrors verify_webcrypto.js + UNKNOWN_KID. */
  async function verify(opts) {
    opts = opts || {};
    var keys = opts.keys || PUBLIC_KEYS;
    var raw;
    try { raw = b32Decode(opts.code); } catch (e) { return { ok: false, reason: 'BAD_FORMAT' }; }
    if (raw.length < FIXED_LEN + SIG_LEN) return { ok: false, reason: 'BAD_FORMAT' };
    var payload = raw.slice(0, raw.length - SIG_LEN);
    var sig = raw.slice(raw.length - SIG_LEN);
    var dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    var ver = payload[0], kid = payload[1], flags = payload[2];
    var feat = dv.getUint16(3), iat = dv.getUint16(5), exp = dv.getUint16(7), serial = dv.getUint32(9);
    if (ver !== 1 || (flags & 0xE0) !== 0) return { ok: false, reason: 'BAD_FORMAT' };
    var type = (flags >> 2) & 0x07;
    if (type > 2) return { ok: false, reason: 'BAD_FORMAT' };
    var hasCh = !!(flags & 0x02), hasDev = !!(flags & 0x01);
    var expected = FIXED_LEN + (hasCh ? HASH_LEN : 0) + (hasDev ? HASH_LEN : 0);
    if (payload.length !== expected) return { ok: false, reason: 'BAD_FORMAT' };
    var info = {
      ver: ver, kid: kid, type: type, feat: feat, iat_days: iat, exp_days: exp, serial: serial,
      has_ch: hasCh, has_dev: hasDev
    };
    var vinHash = payload.slice(13, 21);
    var pos = FIXED_LEN, chHash = null, devHash = null;
    if (hasCh) { chHash = payload.slice(pos, pos + HASH_LEN); pos += HASH_LEN; }
    if (hasDev) { devHash = payload.slice(pos, pos + HASH_LEN); pos += HASH_LEN; }

    var spki = keys && keys[kid] ? keys[kid] : null;
    if (!spki) return { ok: false, reason: 'UNKNOWN_KID', info: info };
    var st = subtle();
    if (!st) return { ok: false, reason: 'NO_CRYPTO', info: info };

    var sigOk = false;
    try {
      var key = await st.importKey('spki', b64ToBytes(spki), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      var domain = utf8Bytes(DOMAIN);
      var msg = new Uint8Array(domain.length + payload.length);
      msg.set(domain, 0);
      msg.set(payload, domain.length);
      sigOk = await st.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, msg);
    } catch (e) { sigOk = false; }
    if (!sigOk) return { ok: false, reason: 'BAD_SIGNATURE', info: info };

    if (serial === 0) return { ok: false, reason: 'BAD_SERIAL', info: info };
    if (exp !== 0 && exp < iat) return { ok: false, reason: 'BAD_EXP', info: info };
    var today = (typeof opts.nowDays === 'number' && isFinite(opts.nowDays)) ? opts.nowDays : todayDays(Date.now());
    if (iat > today + 1) return { ok: false, reason: 'NOT_YET_VALID', info: info };
    if (exp !== 0 && today > exp) return { ok: false, reason: 'EXPIRED', info: info };

    var vin = opts.vin == null ? '' : String(opts.vin).trim();
    if (!vin) return { ok: false, reason: 'VIN_REQUIRED', info: info };
    if (!bytesEqual(vinHash, await hash8('ChanONE-VIN-v1\0', vin.toUpperCase()))) {
      return { ok: false, reason: 'VIN_MISMATCH', info: info };
    }
    if (hasCh) {
      var ch = opts.channelId == null ? '' : String(opts.channelId).trim();
      if (!ch) return { ok: false, reason: 'CHANNEL_REQUIRED', info: info };
      if (!bytesEqual(chHash, await hash8('ChanONE-CH-v1\0', ch.toLowerCase()))) {
        return { ok: false, reason: 'CHANNEL_MISMATCH', info: info };
      }
    }
    /* 5.46: hasDev means the code is bound to the T-Box hardware
     * (device_id = TUID|CERT_ID); the phone does not know it, so device_hash
     * is only parsed/reported here and verified by the HU. Do not reject. */
    var requireFeat = Number(opts.requireFeat) || 0;
    if ((requireFeat & ~feat) !== 0) return { ok: false, reason: 'MISSING_FEATURES', info: info };

    return {
      ok: true, reason: 'OK', info: info,
      payload: {
        ver: ver, kid: kid, type: type, feat: feat, iat_days: iat, exp_days: exp, serial: serial,
        vin_hash: hex(vinHash), channel_hash: chHash ? hex(chHash) : null,
        device_hash: devHash ? hex(devHash) : null
      }
    };
  }

  /* Synchronous cached state (fail-closed before the first verification). */
  function getState(vin, ch) {
    var car = currentCar(vin, ch);
    if (!isSupported()) {
      cached = failState('NO_CRYPTO', car, hasCode());
      return cached;
    }
    if (clockRollback()) {
      return failState('CLOCK_ROLLBACK', car, hasCode());
    }
    if (!cached) {
      if (!hasCode()) return failState('NO_CODE', car, false);
      return failState('PENDING', car, true);
    }
    if (cached.active) {
      if (cached.vin !== car.vin || cached.channel_id !== car.ch) {
        cached = failState('PENDING', car, true);
        return cached;
      }
      if (cached.exp_days) {
        var today = todayDays(effectiveNow());
        if (today > cached.exp_days) {
          cached.active = false;
          cached.reason = 'EXPIRED';
          cached.message = messageFor('EXPIRED');
          cached.days_left = 0;
          return cached;
        }
        cached.days_left = Math.max(0, cached.exp_days - today);
      }
    }
    return cached;
  }

  async function refresh(vin, ch, nowMs) {
    var car = currentCar(vin, ch);
    if (vin != null && String(vin).trim() !== '') saveCar(car.vin, car.ch);
    if (!isSupported()) {
      cached = failState('NO_CRYPTO', car, hasCode());
      return cached;
    }
    if (clockRollback(nowMs)) {
      return failState('CLOCK_ROLLBACK', car, hasCode());
    }
    var code = getCode().trim();
    if (!code) {
      cached = failState('NO_CODE', car, false);
      return cached;
    }
    try {
      var today = todayDays(effectiveNow(nowMs));
      var res = await verify({
        code: code, vin: car.vin, channelId: car.ch, deviceId: getDevId(),
        nowDays: today, requireFeat: 0
      });
      cached = stateFromResult(res, car, true, today);
      return cached;
    } catch (e) {
      cached = failState('ERROR', car, true);
      return cached;
    }
  }

  function activateFail(reason, car) {
    return {
      ok: false, active: false, error: reason, code: 'license_invalid', reason: reason,
      message: messageFor(reason), vin: car.vin, channel_id: car.ch
    };
  }

  async function activate(code, vin, ch, nowMs) {
    var raw = String(code == null ? '' : code).trim();
    var car = currentCar(vin, ch);
    if (vin != null && String(vin).trim() !== '') saveCar(car.vin, car.ch);
    if (!raw) return activateFail('BAD_FORMAT', car);
    if (!isSupported()) return activateFail('NO_CRYPTO', car);
    if (clockRollback(nowMs)) return activateFail('CLOCK_ROLLBACK', car);
    try {
      var today = todayDays(effectiveNow(nowMs));
      var res = await verify({
        code: raw, vin: car.vin, channelId: car.ch, deviceId: getDevId(),
        nowDays: today, requireFeat: 0
      });
      if (!res.ok) {
        if (hasCode()) await refresh(car.vin, car.ch, nowMs);
        else cached = stateFromResult(res, car, false, today);
        return activateFail(res.reason, car);
      }
      if (!lsSet(K_CODE, raw)) {
        cached = failState('PERSIST_FAILED', car, false);
        return {
          ok: false, active: false, error: 'persist_failed', code: 'license_invalid',
          reason: 'PERSIST_FAILED', message: messageFor('PERSIST_FAILED')
        };
      }
      cached = stateFromResult(res, car, true, today);
      var out = {};
      for (var k in cached) {
        if (Object.prototype.hasOwnProperty.call(cached, k)) out[k] = cached[k];
      }
      out.ok = true;
      out.active = true;
      out.message = 'Лицензия активирована';
      return out;
    } catch (e) {
      cached = failState('ERROR', car, hasCode());
      return {
        ok: false, active: false, error: 'ERROR', code: 'license_invalid',
        reason: 'ERROR', message: 'Ошибка проверки лицензии'
      };
    }
  }

  async function bindCar(vin, ch) {
    saveCar(vin, ch);
    return refresh(memVin, memCh);
  }

  function clear() {
    lsDel(K_CODE);
    var car = currentCar();
    cached = failState('NO_CODE', car, false);
    return cached;
  }

  function isActive(vin, ch) {
    return getState(vin, ch).active === true;
  }

  function getActivationInfo(vin, ch) {
    var car = currentCar(vin, ch);
    return {
      ok: true, vin: car.vin, channel_id: car.ch,
      device_id: getDevId(), app_version: APP_VERSION
    };
  }

  /* 5.47: phone gate is disabled — always allow (HU checks its own license). */
  function canRun(action) { return true; }
  function canRunUiAction(action) { return true; }

  var api = {
    ENFORCE: false,
    canRun: canRun,
    canRunUiAction: canRunUiAction,
    DOMAIN: DOMAIN,
    PUBLIC_KEYS: PUBLIC_KEYS,
    APP_VERSION: APP_VERSION,
    K_CODE: K_CODE,
    K_SEEN: K_SEEN,
    K_CAR: K_CAR,
    K_DEV: K_DEV,
    isSupported: isSupported,
    verify: verify,
    b32Decode: b32Decode,
    hash8: hash8,
    todayDays: todayDays,
    dateFromDays: dateFromDays,
    effectiveNowPure: effectiveNowPure,
    clockRollbackPure: clockRollbackPure,
    clockRollback: clockRollback,
    effectiveNow: effectiveNow,
    getState: getState,
    isActive: isActive,
    refresh: refresh,
    activate: activate,
    bindCar: bindCar,
    clear: clear,
    getCode: getCode,
    hasCode: hasCode,
    getActivationInfo: getActivationInfo,
    loadCar: loadCar,
    messageFor: messageFor,
    _resetForTest: function () { cached = null; memVin = ''; memCh = ''; lastSeenMem = 0; }
  };

  root.ChanLicenseWeb = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
