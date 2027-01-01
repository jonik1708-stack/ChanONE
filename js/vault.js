/* ChanONE SecretVault (5.71) — classic script, globalThis.SecretVault.
 *
 * Keeps channel secrets (pairing code, VIN, derived channel/BLE keys, PIN hash,
 * license code) OUT of the page's plain persistent key-value storage.
 *
 * Modes:
 *   native  - Android APK: window.ChanVault bridge -> Android Keystore
 *             AES-256-GCM (SecretVault.java), synchronous, persistent.
 *   webaes  - PWA/browser: non-extractable AES-GCM CryptoKey generated on the
 *             device and kept in IndexedDB; the vault blob in IndexedDB is
 *             encrypted with it. hydrate() is async (decrypts the blob).
 *   session - no WebCrypto/IndexedDB: memory + sessionStorage only (cleared
 *             when the tab/app session ends). Never plain browser storage.
 *
 * API (sync unless noted):
 *   initSync() -> status object; available(); mode(); hydrated();
 *   get(k) -> string ('' if missing); set(k, v) -> bool; setMany(obj) -> bool;
 *   remove(k); removeMany([k]); clear(); keys() -> [k];
 *   hydrate() -> Promise<{ok, mode, ...}>; persistNow() -> Promise;
 *   status() -> {mode, hydrated, keys, error}.
 */
(function (root) {
  'use strict';

  var SESSION_KEY = 'chanone_vault_session_v1';
  var DB_NAME = 'chanone_vault';
  var STORE = 'kv';
  var K_KEY = '__key__';
  var K_BLOB = '__blob__';
  var MAX_VALUE_CHARS = 64 * 1024;

  var mem = Object.create(null);
  var state = { mode: 'memory', hydrated: false, error: '' };
  var hkey = null;
  var dbp = null;
  var chain = Promise.resolve();
  var hydrateP = null;
  var dirty = false;

  function bridge() {
    try {
      var b = root.ChanVault;
      if (b && typeof b.get === 'function' && typeof b.set === 'function'
          && typeof b.setMany === 'function' && typeof b.keys === 'function') return b;
    } catch (e) {}
    return null;
  }

  function subtle() {
    try {
      var c = root.crypto;
      if (c && c.subtle && typeof c.subtle.encrypt === 'function'
          && typeof c.subtle.decrypt === 'function'
          && typeof c.subtle.generateKey === 'function'
          && typeof c.getRandomValues === 'function') return c.subtle;
    } catch (e) {}
    return null;
  }

  function hasIdb() {
    try { return !!(root.indexedDB && typeof root.indexedDB.open === 'function'); } catch (e) { return false; }
  }

  function sessionStore() {
    try { return root.sessionStorage || null; } catch (e) { return null; }
  }

  function enc(str) {
    if (typeof root.TextEncoder !== 'undefined') return new root.TextEncoder().encode(String(str));
    var s = String(str);
    var out = [];
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) { out.push(0xC0 | (c >> 6), 0x80 | (c & 0x3F)); }
      else { out.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F)); }
    }
    return new Uint8Array(out);
  }

  function dec(buf) {
    var b = new Uint8Array(buf);
    if (typeof root.TextDecoder !== 'undefined') return new root.TextDecoder().decode(b);
    var s = '';
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    try { return decodeURIComponent(escape(s)); } catch (e) { return s; }
  }

  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function b64enc(bytes) {
    var b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    var out = '';
    for (var i = 0; i < b.length; i += 3) {
      var n = (b[i] << 16) | ((b[i + 1] || 0) << 8) | (b[i + 2] || 0);
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63]
        + (i + 1 < b.length ? B64[(n >> 6) & 63] : '=')
        + (i + 2 < b.length ? B64[n & 63] : '=');
    }
    return out;
  }

  function b64dec(text) {
    var s = String(text || '').replace(/\s+/g, '');
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) throw new Error('bad base64');
    var out = [];
    for (var i = 0; i < s.length; i += 4) {
      var c = [];
      for (var k = 0; k < 4; k++) {
        var ch = s.charAt(i + k);
        c.push(ch === '=' ? 0 : B64.indexOf(ch));
      }
      var n = (c[0] << 18) | (c[1] << 12) | (c[2] << 6) | c[3];
      out.push((n >> 16) & 255);
      if (s.charAt(i + 2) !== '=') out.push((n >> 8) & 255);
      if (s.charAt(i + 3) !== '=') out.push(n & 255);
    }
    return new Uint8Array(out);
  }

  function validKey(k) {
    return typeof k === 'string' && k.length > 0 && k.length <= 128;
  }

  function saveSession() {
    var ss = sessionStore();
    if (!ss) return;
    try {
      var ks = Object.keys(mem);
      if (!ks.length) { ss.removeItem(SESSION_KEY); return; }
      var out = {};
      for (var i = 0; i < ks.length; i++) out[ks[i]] = mem[ks[i]];
      ss.setItem(SESSION_KEY, JSON.stringify(out));
    } catch (e) { /* quota/private mode: memory only */ }
  }

  function loadSession() {
    var ss = sessionStore();
    if (!ss) return;
    try {
      var raw = ss.getItem(SESSION_KEY);
      if (!raw) return;
      var o = JSON.parse(raw);
      if (!o || typeof o !== 'object') return;
      var ks = Object.keys(o);
      for (var i = 0; i < ks.length; i++) {
        if (validKey(ks[i]) && typeof o[ks[i]] === 'string' && mem[ks[i]] === undefined) {
          mem[ks[i]] = o[ks[i]];
        }
      }
    } catch (e) { /* ignore broken session blob */ }
  }

  function initSync() {
    if (state.mode !== 'memory') return status();
    if (bridge()) {
      state.mode = 'native';
      var b = bridge();
      try {
        var ks = JSON.parse(b.keys() || '[]');
        if (Array.isArray(ks)) {
          for (var i = 0; i < ks.length; i++) {
            var k = String(ks[i] || '');
            if (!validKey(k)) continue;
            var v = b.get(k);
            if (typeof v === 'string' && v !== '') mem[k] = v;
          }
        }
      } catch (e) { state.error = 'native_read_failed'; }
      state.hydrated = true;
      return status();
    }
    loadSession();
    state.mode = (subtle() && hasIdb()) ? 'webaes' : 'session';
    if (state.mode === 'session') state.hydrated = true;
    return status();
  }

  function openDb() {
    if (dbp) return dbp;
    dbp = new Promise(function (resolve, reject) {
      try {
        var req = root.indexedDB.open(DB_NAME, 1);
        req.onupgradeneeded = function () {
          try {
            var d = req.result;
            if (!d.objectStoreNames.contains(STORE)) d.createObjectStore(STORE);
          } catch (e) {}
        };
        req.onsuccess = function () { resolve(req.result); };
        req.onerror = function () { reject(req.error || new Error('idb_open_failed')); };
        req.onblocked = function () { reject(new Error('idb_blocked')); };
      } catch (e) { reject(e); }
    });
    dbp.catch(function () { dbp = null; });
    return dbp;
  }

  function idbGet(k) {
    return openDb().then(function (db) {
      return new Promise(function (resolve, reject) {
        try {
          var tx = db.transaction(STORE, 'readonly');
          var rq = tx.objectStore(STORE).get(k);
          rq.onsuccess = function () { resolve(rq.result); };
          rq.onerror = function () { reject(rq.error || new Error('idb_get_failed')); };
        } catch (e) { reject(e); }
      });
    });
  }

  function idbPut(k, v) {
    return openDb().then(function (db) {
      return new Promise(function (resolve, reject) {
        try {
          var tx = db.transaction(STORE, 'readwrite');
          tx.objectStore(STORE).put(v, k);
          tx.oncomplete = function () { resolve(true); };
          tx.onerror = function () { reject(tx.error || new Error('idb_put_failed')); };
          tx.onabort = function () { reject(tx.error || new Error('idb_put_aborted')); };
        } catch (e) { reject(e); }
      });
    });
  }

  function getOrCreateKey() {
    if (hkey) return Promise.resolve(hkey);
    return idbGet(K_KEY).then(function (existing) {
      if (existing && existing.type === 'secret') { hkey = existing; return hkey; }
      return subtle().generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
        .then(function (k) {
          // Keep the CryptoKey non-extractable and store it for later runs.
          return idbPut(K_KEY, k).then(function () { hkey = k; return hkey; },
            function () { state.mode = 'session'; state.error = 'key_persist_failed'; hkey = k; return hkey; });
        });
    });
  }

  function persistOnce() {
    if (state.mode !== 'webaes' || !state.hydrated) return Promise.resolve(false);
    var sub = subtle();
    if (!sub) return Promise.resolve(false);
    var snapshot = {};
    var ks = Object.keys(mem);
    for (var i = 0; i < ks.length; i++) snapshot[ks[i]] = mem[ks[i]];
    var json = JSON.stringify(snapshot);
    var iv = new Uint8Array(12);
    root.crypto.getRandomValues(iv);
    return getOrCreateKey().then(function (key) {
      if (state.mode !== 'webaes') return false;
      return sub.encrypt({ name: 'AES-GCM', iv: iv }, key, enc(json)).then(function (ct) {
        var blob = { v: 1, alg: 'A256GCM', iv: b64enc(iv), ct: b64enc(new Uint8Array(ct)) };
        return idbPut(K_BLOB, blob).then(function () { return true; });
      });
    }).catch(function () {
      state.error = 'persist_failed';
      return false;
    });
  }

  function enqueuePersist() {
    if (state.mode !== 'webaes') return;
    if (!state.hydrated) { dirty = true; return; }
    dirty = false;
    chain = chain.then(persistOnce, persistOnce);
  }

  function hydrate() {
    if (hydrateP) return hydrateP;
    if (state.mode === 'memory') initSync();
    if (state.hydrated) { hydrateP = Promise.resolve({ ok: true, mode: state.mode }); return hydrateP; }
    hydrateP = openDb().then(function () {
      return Promise.all([idbGet(K_BLOB), idbGet(K_KEY)]);
    }).then(function (r) {
      var blob = r[0];
      var key = r[1];
      if (!blob) {
        if (key && key.type === 'secret') hkey = key;
        state.hydrated = true;
        if (dirty || Object.keys(mem).length) enqueuePersist();
        return { ok: true, mode: 'webaes', restored: 0 };
      }
      if (!key || key.type !== 'secret') {
        state.hydrated = true;
        state.error = 'missing_key';
        return { ok: false, mode: 'webaes', error: 'missing_key' };
      }
      hkey = key;
      var sub = subtle();
      if (!sub || blob.v !== 1 || typeof blob.iv !== 'string' || typeof blob.ct !== 'string') {
        state.hydrated = true;
        state.error = 'bad_blob';
        return { ok: false, mode: 'webaes', error: 'bad_blob' };
      }
      var iv, ct;
      try { iv = b64dec(blob.iv); ct = b64dec(blob.ct); } catch (e) {
        state.hydrated = true; state.error = 'bad_blob';
        return { ok: false, mode: 'webaes', error: 'bad_blob' };
      }
      if (iv.length !== 12 || ct.length < 16) {
        state.hydrated = true; state.error = 'bad_blob';
        return { ok: false, mode: 'webaes', error: 'bad_blob' };
      }
      return sub.decrypt({ name: 'AES-GCM', iv: iv }, key, ct).then(function (pt) {
        var o = JSON.parse(dec(pt));
        var n = 0;
        if (o && typeof o === 'object') {
          var ks = Object.keys(o);
          for (var i = 0; i < ks.length; i++) {
            if (!validKey(ks[i]) || typeof o[ks[i]] !== 'string') continue;
            if (mem[ks[i]] === undefined) { mem[ks[i]] = o[ks[i]]; n++; }
          }
        }
        saveSession();
        state.hydrated = true;
        if (dirty || Object.keys(mem).length) enqueuePersist();
        return { ok: true, mode: 'webaes', restored: n };
      }).catch(function () {
        // Wrong key / tampered ciphertext / broken JSON: refuse the blob.
        state.hydrated = true;
        state.error = 'decrypt_failed';
        return { ok: false, mode: 'webaes', error: 'decrypt_failed' };
      });
    }).catch(function (e) {
      state.mode = 'session';
      state.hydrated = true;
      state.error = String((e && e.message) || e || 'idb_failed');
      return { ok: true, mode: 'session', degraded: true };
    });
    return hydrateP;
  }

  function nativeCall(method, arg) {
    var b = bridge();
    if (!b || typeof b[method] !== 'function') return false;
    try {
      var r = JSON.parse(b[method](arg) || '{}');
      if (r && r.ok === false) { state.error = String(r.error || 'vault_error'); return false; }
      return true;
    } catch (e) { state.error = 'native_call_failed'; return false; }
  }

  function get(k) {
    if (!validKey(k)) return '';
    return mem[k] === undefined ? '' : String(mem[k]);
  }

  function setMany(map) {
    if (!map || typeof map !== 'object') return false;
    var out = {};
    var n = 0;
    var ks = Object.keys(map);
    for (var i = 0; i < ks.length; i++) {
      var k = ks[i];
      if (!validKey(k)) continue;
      var v = map[k] == null ? '' : String(map[k]);
      if (v.length > MAX_VALUE_CHARS) continue;
      out[k] = v;
      mem[k] = v;
      n++;
    }
    if (!n) return true;
    saveSession();
    if (state.mode === 'native') return nativeCall('setMany', JSON.stringify(out));
    enqueuePersist();
    return true;
  }

  function set(k, v) {
    var m = {};
    m[k] = v;
    return setMany(m);
  }

  function removeMany(list) {
    var arr = Array.isArray(list) ? list : [list];
    var removed = [];
    for (var i = 0; i < arr.length; i++) {
      var k = arr[i];
      if (!validKey(k)) continue;
      if (mem[k] !== undefined) { delete mem[k]; removed.push(k); }
      else removed.push(k);
    }
    if (!removed.length) return true;
    saveSession();
    if (state.mode === 'native') return nativeCall('removeMany', JSON.stringify(removed));
    enqueuePersist();
    return true;
  }

  function remove(k) { return removeMany([k]); }

  function clear() {
    var ks = Object.keys(mem);
    for (var i = 0; i < ks.length; i++) delete mem[ks[i]];
    saveSession();
    if (state.mode === 'native') return nativeCall('clear');
    enqueuePersist();
    return true;
  }

  function keys() { return Object.keys(mem); }

  function status() {
    return {
      mode: state.mode,
      hydrated: state.hydrated,
      keys: Object.keys(mem).length,
      error: state.error,
      available: true
    };
  }

  function persistNow() {
    return chain.then(function () { return state.error || ''; });
  }

  var api = {
    initSync: initSync,
    available: function () { return true; },
    mode: function () { return state.mode; },
    hydrated: function () { return state.hydrated; },
    get: get,
    set: set,
    setMany: setMany,
    remove: remove,
    removeMany: removeMany,
    clear: clear,
    keys: keys,
    hydrate: hydrate,
    persistNow: persistNow,
    status: status
  };

  root.SecretVault = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
