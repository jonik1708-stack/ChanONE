/* CHANGAN CONNECT - diagnostic logger (24h rolling, JSONL, secrets masked).
 *
 * Classic (non-module) script: loaded before app.js in index.html so it can
 * catch early errors and wrap console. Also works as CommonJS in Node tests:
 *   const CCLog = require('./js/logger.js');
 *   const log = CCLog.createLogger({ now, mono, bridge, storage, persistFallback:false });
 *
 * In the APK the batch is handed to the existing AndroidNotify bridge
 * (logBatch/logInfo/exportLogs); the native AppLogger writes buffered JSONL
 * files into getExternalFilesDir("logs") with hourly/size rotation and a
 * 24-26 h retention. Without a bridge (desktop chat / plain browser) the
 * logger silently falls back to a bounded in-memory ring + bounded
 * localStorage text and never throws into the app.
 *
 * Line format (one JSON object per line):
 *   ts_wall_ms, ts_mono_ms, local_time, tz_offset_min, tz_name,
 *   session_id, boot_id, seq, category, event, data
 */
(function (root, factory) {
  var api = factory(root);
  if (typeof module !== 'undefined' && module.exports) {
    try { module.exports = api; } catch (e) { /* ignore */ }
  }
  try { if (root && typeof root === 'object') root.CCLog = api; } catch (e) { /* ignore */ }
})(typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : this), function (root) {
  'use strict';

  var VERSION = '1.0.0';
  var HOUR_MS = 60 * 60 * 1000;
  /* 4.88: pending native "upload log to internet" requests (id -> callbacks). */
  var pendingLogUploads = {};
  try {
    if (root) {
      root.__ccLogUploadDone = function (id, raw) {
        var key = String(id == null ? '' : id);
        var p = pendingLogUploads[key];
        if (!p) return;
        delete pendingLogUploads[key];
        try { clearTimeout(p.timer); } catch (e) { /* ignore */ }
        var res = null;
        try { res = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch (e2) { res = { ok: false, error: 'bad upload response' }; }
        if (!res || typeof res !== 'object') res = { ok: false, error: 'bad upload response' };
        p.resolve(res);
      };
    }
  } catch (e) { /* ignore */ }

  var DEFAULTS = {
    maxLinesPerBatch: 40,
    maxBatchBytes: 24 * 1024,
    flushIntervalMs: 800,
    maxLineBytes: 8192,
    maxBufferLines: 1500,
    memoryLines: 1500,
    fallbackStorageKey: 'cc_log_fallback_v1',
    fallbackStorageCap: 160 * 1024,
    persistFallback: true,
    autoFlush: true,
    maxFileBytes: 8 * 1024 * 1024,
    maxTotalBytes: 128 * 1024 * 1024,
    retentionMs: 24 * HOUR_MS,
    retentionGraceMs: 2 * HOUR_MS,
    gzipSealed: true,
    minFreeBytes: 32 * 1024 * 1024,
    filePrefix: 'log-',
    exportPrefix: 'export-'
  };

  /* ------------------------------------------------------------------ masks */

  // Key names whose values are secrets and must never reach the log.
  var SECRET_KEY_RE = /(^|_)(pass(word|wd)?|pwd|secret|token|authorization|cookie|credential|otp|e2e|passcode)(_|$)|pin(hash|salt|entry|first|code|value|lock)|(^|_)pin(_|$)|rolling|secret|password|(^|_)(channel|sign|api|private|enc|access|refresh|session|auth|app|bt|master|log|rolling)?_?key$|^key$/i;
  var VIN_KEY_RE = /(^|_)vin($|_)/i;
  var PHONE_KEY_RE = /(^|_)(sim_?number|simnumber|phone|phone_?number|msisdn|tel|telephone|number)$/i;
  var GPS_KEY_RE = /(^|_)(gps_?lat|gps_?lng|gps_?lon|lat|lng|lon|latitude|longitude|gps|location|coords?)$/i;
  var PII_KEY_RE = /(^|_)(email|e_?mail|user_?id|chat_?id|from_?id|account_?id|telegram_?id|fio|full_?name|password_?hint)$/i;

  var MASK = '***';
  var MASK_GPS = '[gps]';
  var MASK_PII = '[pii]';

  function baseKey(key) {
    // camelCase -> snake_case for the key rules (channelKey -> channel_key).
    return String(key == null ? '' : key).replace(/([a-z0-9])([A-Z])/g, '$1_$2');
  }

  function maskKind(key) {
    var k = baseKey(key);
    if (SECRET_KEY_RE.test(k)) return 'secret';
    if (GPS_KEY_RE.test(k)) return 'gps';
    if (PHONE_KEY_RE.test(k)) return 'phone';
    if (VIN_KEY_RE.test(k)) return 'vin';
    if (PII_KEY_RE.test(k)) return 'pii';
    return '';
  }

  function maskVin(v) {
    var s = String(v == null ? '' : v);
    if (s.length <= 4) return MASK;
    return s.slice(0, 3) + '***' + s.slice(-2);
  }

  function maskPhone(v) {
    var s = String(v == null ? '' : v).replace(/\s+/g, '');
    if (s.length <= 2) return MASK;
    return MASK + s.slice(-2);
  }

  // Apply by key name. Returns { masked: boolean, value: any }.
  function maskValue(key, value) {
    var kind = maskKind(key);
    if (!kind) return { masked: false, value: value };
    if (kind === 'secret') return { masked: true, value: MASK };
    if (kind === 'gps') return { masked: true, value: MASK_GPS };
    if (kind === 'phone') return { masked: true, value: maskPhone(value) };
    if (kind === 'vin') return { masked: true, value: maskVin(value) };
    if (kind === 'pii') return { masked: true, value: MASK_PII };
    return { masked: false, value: value };
  }

  var TEXT_RULES = [
    // Authorization header: whole value including "Bearer <token>" is replaced.
    [/\bAuthorization\b(\s*[:=]\s*)(["']?)[^\r\n,;"'}]+/gi, 'Authorization$1$2' + MASK],
    // key=value / key: value inside messages
    [/\b(password|passwd|pwd|passcode|secret|token|channelKey|channel_key|signKey|sign_key|apiKey|api_key|access_token|refresh_token|rolling_code|rolling_tok|rolling_secret|rolling_epoch|auth)\b(\s*[:=]\s*)(["']?)([^&\s,;"'}]+)/gi, '$1$2$3' + MASK],
    // URL query parameters
    [/([?&](?:password|passwd|pwd|secret|token|key|k|s|code|auth|sig)=)[^&#\s]*/gi, '$1' + MASK],
    // Bearer tokens (standalone)
    [/\bBearer\s+[A-Za-z0-9._~+\/-]+=*/gi, 'Bearer ' + MASK],
    // Telegram bot tokens / long JWT-like tokens
    [/\b\d{7,12}:[A-Za-z0-9_-]{25,}\b/g, '[token]'],
    [/\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g, '[jwt]'],
    // Long hex blobs (rolling seeds / raw keys)
    [/\b[a-f0-9]{40,}\b/gi, '[hexsecret]']
  ];

  function maskText(value, maxLen) {
    var limit = maxLen || 600;
    var s = String(value == null ? '' : value);
    if (s.length > 16000) s = s.slice(0, 16000);
    for (var i = 0; i < TEXT_RULES.length; i++) {
      try { s = s.replace(TEXT_RULES[i][0], TEXT_RULES[i][1]); } catch (e) { /* ignore */ }
    }
    if (s.length > limit) s = s.slice(0, limit) + '…';
    return s;
  }

  function sanitize(value, depth, seen, keyName) {
    if (keyName) {
      var mk = maskValue(keyName, value);
      if (mk.masked) return mk.value;
    }
    if (value === null) return null;
    if (value === undefined) return undefined;
    var t = typeof value;
    if (t === 'string') {
      var s = value.length > 1200 ? value.slice(0, 1200) : value;
      return maskText(s, 600);
    }
    if (t === 'number') return Number.isFinite(value) ? value : String(value);
    if (t === 'boolean') return value;
    if (t === 'bigint') return String(value);
    if (t === 'function') return '[fn]';
    if (t === 'symbol') return String(value);
    if (depth > 6) return '[depth]';
    if (t !== 'object') return String(value);
    if (seen.indexOf(value) >= 0) return '[circular]';
    if (value instanceof Error || (typeof value.message === 'string' && typeof value.stack === 'string' && typeof value.name === 'string')) {
      return { name: String(value.name || 'Error'), message: maskText(value.message || '', 300), stack: maskText(value.stack || '', 900) };
    }
    seen.push(value);
    var out;
    try {
      if (Array.isArray(value)) {
        var arr = [];
        var maxA = Math.min(value.length, 60);
        for (var i = 0; i < maxA; i++) {
          var sv = sanitize(value[i], depth + 1, seen, '');
          if (sv !== undefined) arr.push(sv);
        }
        if (value.length > maxA) arr.push('…+' + (value.length - maxA));
        out = arr;
      } else if (typeof Map !== 'undefined' && value instanceof Map) {
        out = { _map_size: value.size, entries: Array.from(value.keys()).slice(0, 30).map(function (k) { return String(k); }) };
      } else if (typeof Set !== 'undefined' && value instanceof Set) {
        out = Array.from(value).slice(0, 40).map(function (x) { return sanitize(x, depth + 1, seen, ''); });
      } else {
        var obj = {};
        var keys;
        try { keys = Object.keys(value); } catch (e) { keys = []; }
        var maxK = Math.min(keys.length, 100);
        for (var j = 0; j < maxK; j++) {
          var k = keys[j];
          var v;
          try { v = value[k]; } catch (e) { v = '[unreadable]'; }
          if (typeof v === 'function') continue;
          var sv2 = sanitize(v, depth + 1, seen, k);
          if (sv2 !== undefined) obj[k] = sv2;
        }
        if (keys.length > maxK) obj['…'] = '+' + (keys.length - maxK) + ' keys';
        out = obj;
      }
    } finally {
      seen.pop();
    }
    return out;
  }

  function sanitizeTop(data) {
    if (data === undefined || data === null) return {};
    if (typeof data !== 'object' || Array.isArray(data)) {
      var v = sanitize(data, 1, [], '');
      return { value: v === undefined ? null : v };
    }
    var s = sanitize(data, 0, [], '');
    return s && typeof s === 'object' && !Array.isArray(s) ? s : { value: s };
  }

  /* ------------------------------------------------------------------- time */

  function pad(n, w) {
    var s = String(Math.abs(Math.trunc(n)));
    while (s.length < (w || 2)) s = '0' + s;
    return s;
  }

  function localOffsetMin(ms) {
    try { return -new Date(ms).getTimezoneOffset(); } catch (e) { return 0; }
  }

  function formatLocal(ms) {
    var d = new Date(ms);
    var off = localOffsetMin(ms);
    var sign = off >= 0 ? '+' : '-';
    var a = Math.abs(off);
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate())
      + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds())
      + '.' + pad(d.getMilliseconds(), 3) + sign + pad(Math.floor(a / 60)) + ':' + pad(a % 60);
  }

  function formatLocalCompact(ms) {
    var d = new Date(ms);
    return '' + d.getFullYear() + pad(d.getMonth() + 1) + pad(d.getDate()) + '-' + pad(d.getHours());
  }

  function parseLocalCompact(compact) {
    // YYYYMMDD-HH -> local ms of the start of that hour; NaN when malformed.
    var m = /^(\d{4})(\d{2})(\d{2})-(\d{2})$/.exec(String(compact || ''));
    if (!m) return NaN;
    var d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), 0, 0, 0);
    var t = d.getTime();
    return Number.isFinite(t) ? t : NaN;
  }

  var tzCache = null;
  function tzName() {
    if (tzCache !== null) return tzCache;
    tzCache = '';
    try {
      if (typeof Intl !== 'undefined' && Intl.DateTimeFormat) {
        tzCache = String(Intl.DateTimeFormat().resolvedOptions().timeZone || '');
      }
    } catch (e) { tzCache = ''; }
    return tzCache;
  }

  function randHex(n) {
    var out = '';
    try {
      if (typeof crypto !== 'undefined' && crypto && typeof crypto.getRandomValues === 'function') {
        var b = new Uint8Array(Math.ceil(n / 2));
        crypto.getRandomValues(b);
        for (var i = 0; i < b.length; i++) out += ('0' + b[i].toString(16)).slice(-2);
        return out.slice(0, n);
      }
    } catch (e) { /* fall through */ }
    while (out.length < n) out += Math.floor(Math.random() * 16).toString(16);
    return out.slice(0, n);
  }

  function normText(v, max) {
    var s = String(v == null ? '' : v).replace(/\s+/g, ' ').trim();
    if (s.length > max) s = s.slice(0, max) + '…';
    return s;
  }

  function basename(u) {
    try {
      var s = String(u || '');
      s = s.replace(/^[a-z]+:\/\/[^\/]+/i, '');
      return s.split(/[?#]/)[0].split('/').pop() || '';
    } catch (e) { return ''; }
  }

  /* ------------------------------------------------------- file store (Node) */

  function nodeFs() {
    try {
      if (typeof require === 'function') {
        var fs = require('fs');
        var path = require('path');
        if (fs && path) return { fs: fs, path: path };
      }
    } catch (e) { /* browser */ }
    return null;
  }

  /**
   * Portable hourly/size rotating JSONL file store with 24-26 h retention and
   * a total disk cap. Used by Node tests and optionally as a Node fallback;
   * the APK uses the same policy in AppLogger.java.
   */
  function createFileStore(options) {
    var o = options || {};
    var np = nodeFs();
    var fs = o.fs || (np && np.fs);
    var path = o.path || (np && np.path);
    if (!fs || !path || typeof fs.appendFileSync !== 'function') return null;
    var zlib = null;
    try { if (typeof require === 'function') zlib = require('zlib'); } catch (e) { zlib = null; }
    var dir = o.dir;
    if (!dir) throw new Error('createFileStore: dir is required');
    var opts = {
      maxFileBytes: Math.max(1024, Number(o.maxFileBytes) || DEFAULTS.maxFileBytes),
      maxTotalBytes: Math.max(1024, Number(o.maxTotalBytes) || DEFAULTS.maxTotalBytes),
      retentionMs: Math.max(1000, Number(o.retentionMs) || DEFAULTS.retentionMs),
      retentionGraceMs: Math.max(0, o.retentionGraceMs == null ? DEFAULTS.retentionGraceMs : Number(o.retentionGraceMs)),
      gzipSealed: o.gzipSealed !== false,
      minFreeBytes: Math.max(0, o.minFreeBytes == null ? DEFAULTS.minFreeBytes : Number(o.minFreeBytes)),
      prefix: String(o.prefix || DEFAULTS.filePrefix),
      exportPrefix: String(o.exportPrefix || DEFAULTS.exportPrefix),
      pruneIntervalMs: Math.max(0, o.pruneIntervalMs == null ? 60000 : Number(o.pruneIntervalMs)),
      spaceCheckIntervalMs: Math.max(0, o.spaceCheckIntervalMs == null ? 30000 : Number(o.spaceCheckIntervalMs)),
      freeSpace: typeof o.freeSpace === 'function' ? o.freeSpace : null
    };
    var nowFn = typeof o.now === 'function' ? o.now : function () { return Date.now(); };
    var current = null; // { name, path, hourKey, index, size, mtimeMs }
    var lastPruneAt = -Infinity;
    var lastSpaceCheckAt = -Infinity;
    var lastError = '';
    var totalBytesCache = 0;
    var totalValid = false;
    var droppedForCap = 0;
    var prunedFiles = 0;
    var gzippedFiles = 0;

    function ensureDir() {
      try { fs.mkdirSync(dir, { recursive: true }); } catch (e) { /* ignore */ }
    }

    function freeBytesNow() {
      if (opts.freeSpace) {
        try { var v = Number(opts.freeSpace()); return Number.isFinite(v) ? v : null; } catch (e) { return null; }
      }
      try {
        if (typeof fs.statfsSync === 'function') {
          var st = fs.statfsSync(dir);
          var b = Number(st.bavail) * Number(st.bsize);
          return Number.isFinite(b) ? b : null;
        }
      } catch (e) { /* older Node / unsupported */ }
      return null;
    }

    function parseName(name) {
      // log-YYYYMMDD-HH[-N].jsonl[.gz] | export-YYYYMMDD-HHMMSS[-N].jsonl
      var compressed = false;
      var base = name;
      if (/\.jsonl\.gz$/.test(base)) { compressed = true; base = base.slice(0, -3); }
      if (base.indexOf(opts.prefix) === 0 && /\.jsonl$/.test(base)) {
        var rest = base.slice(opts.prefix.length, -6);
        var m = /^(\d{8}-\d{2})(?:-(\d+))?$/.exec(rest);
        if (m) return { kind: 'log', hourKey: m[1], hourStart: parseLocalCompact(m[1]), index: Number(m[2] || 1), compressed: compressed };
      }
      if (!compressed && base.indexOf(opts.exportPrefix) === 0 && /\.jsonl$/.test(base)) {
        var restE = base.slice(opts.exportPrefix.length, -6);
        var mE = /^(\d{8})-(\d{6})(?:-(\d+))?$/.exec(restE);
        if (mE) {
          var d = new Date(Number(mE[1].slice(0, 4)), Number(mE[1].slice(4, 6)) - 1, Number(mE[1].slice(6, 8)),
            Number(mE[2].slice(0, 2)), Number(mE[2].slice(2, 4)), Number(mE[2].slice(4, 6)));
          return { kind: 'export', hourKey: mE[1] + '-' + mE[2].slice(0, 2), hourStart: d.getTime(), index: Number(mE[3] || 1), compressed: false };
        }
      }
      return null;
    }

    function listFiles() {
      var out = [];
      try {
        var names = fs.readdirSync(dir);
        for (var i = 0; i < names.length; i++) {
          var info = parseName(names[i]);
          if (!info) continue;
          var full = path.join(dir, names[i]);
          var st = null;
          try { st = fs.statSync(full); } catch (e) { continue; }
          if (!st || typeof st.isFile === 'function' && !st.isFile()) continue;
          out.push({
            name: names[i], path: full, size: Number(st.size) || 0, mtimeMs: Number(st.mtimeMs) || 0,
            kind: info.kind, hourKey: info.hourKey, hourStart: info.hourStart, index: info.index, compressed: !!info.compressed
          });
        }
      } catch (e) { lastError = String(e && e.message || e); }
      out.sort(function (a, b) {
        var d = (a.hourStart - b.hourStart);
        if (d) return d;
        var k = (a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0);
        if (k) return k;
        if (a.index !== b.index) return a.index - b.index;
        var c = (a.compressed === b.compressed ? 0 : a.compressed ? 1 : -1);
        if (c) return c;
        return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
      });
      return out;
    }

    function oldestFirst(a, b) {
      var ma = a.mtimeMs || 0, mb = b.mtimeMs || 0;
      if (ma !== mb) return ma - mb;
      var ha = Number.isFinite(a.hourStart) ? a.hourStart : 0, hb = Number.isFinite(b.hourStart) ? b.hourStart : 0;
      if (ha !== hb) return ha - hb;
      if (a.index !== b.index) return a.index - b.index;
      return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
    }

    function isCurrentFile(f) {
      return !!(current && f && f.path === current.path);
    }

    function refreshTotal() {
      var files = listFiles();
      var total = 0;
      for (var i = 0; i < files.length; i++) total += files[i].size;
      totalBytesCache = total;
      totalValid = true;
      return files;
    }

    // Compress one sealed (non-current) plain log file to .jsonl.gz and remove
    // the original. On any failure the plain file stays untouched.
    function gzipFile(f) {
      try {
        if (!opts.gzipSealed || !zlib || !f || f.compressed || f.kind !== 'log') return f;
        if (isCurrentFile(f)) return f;
        var data = fs.readFileSync(f.path);
        var gz = zlib.gzipSync(data, { level: 6 });
        var gzPath = f.path + '.gz';
        fs.writeFileSync(gzPath, gz);
        var tm = f.mtimeMs ? new Date(f.mtimeMs) : new Date();
        try { fs.utimesSync(gzPath, tm, tm); } catch (e) { /* keep fs mtime */ }
        try { fs.unlinkSync(f.path); } catch (e2) {
          try { fs.unlinkSync(gzPath); } catch (e3) { /* ignore */ }
          lastError = 'gzip unlink: ' + String(e2 && e2.message || e2);
          return f;
        }
        gzippedFiles++;
        return {
          name: f.name + '.gz', path: gzPath, size: gz.length, mtimeMs: f.mtimeMs || 0, kind: f.kind,
          hourKey: f.hourKey, hourStart: f.hourStart, index: f.index, compressed: true
        };
      } catch (e) {
        lastError = 'gzip: ' + String(e && e.message || e);
        return f;
      }
    }

    // Ring rotation: delete the oldest non-current segments until the total
    // fits maxTotalBytes (+reserve for the next line) and free space is above
    // minFreeBytes. Never deletes the active segment; if it is the only file
    // left, the caller still writes (one segment is bounded by maxFileBytes).
    function enforceBudget(nowMs, reserve) {
      var now = Number.isFinite(Number(nowMs)) ? Number(nowMs) : Number(nowFn());
      var need = Math.max(0, Number(reserve) || 0);
      var files = listFiles();
      var total = 0;
      for (var i = 0; i < files.length; i++) total += files[i].size;
      var deleted = 0;
      var candidates = files.slice().sort(oldestFirst);
      for (var a = 0; a < candidates.length && (total + need) > opts.maxTotalBytes; a++) {
        var f = candidates[a];
        if (isCurrentFile(f)) continue;
        try {
          fs.unlinkSync(f.path);
          total -= f.size;
          deleted++;
          f._deleted = true;
        } catch (e) { lastError = String(e && e.message || e); }
      }
      // Free-space guard: keep minFreeBytes free on the volume, deleting the
      // oldest segments first. The active segment is never deleted here.
      var free = freeBytesNow();
      if (free != null && opts.minFreeBytes > 0 && free < opts.minFreeBytes) {
        for (var b = 0; b < candidates.length && free < opts.minFreeBytes; b++) {
          var g = candidates[b];
          if (isCurrentFile(g) || g._deleted) continue;
          try {
            if (fs.existsSync && !fs.existsSync(g.path)) continue;
            fs.unlinkSync(g.path);
            free += g.size;
            total -= g.size;
            deleted++;
            g._deleted = true;
          } catch (e2) { lastError = String(e2 && e2.message || e2); }
        }
      }
      totalBytesCache = Math.max(0, total);
      totalValid = true;
      if (deleted > 0) prunedFiles += deleted;
      return { deleted: deleted, totalBytes: totalBytesCache, freeBytes: free, now: now };
    }

    function pickCurrent(nowMs) {
      ensureDir();
      var hourKey = formatLocalCompact(nowMs);
      if (current && current.hourKey === hourKey) {
        var stNow = null;
        try { stNow = fs.statSync(current.path); } catch (e) { stNow = null; }
        if (stNow) current.size = Number(stNow.size) || 0;
        if (stNow && current.size < opts.maxFileBytes) { current.hourKey = hourKey; return current; }
      }
      // Resume the newest plain file of this hour when it still has room;
      // consider compressed files too so a new segment never reuses an index.
      var all = listFiles().filter(function (f) { return f.kind === 'log' && f.hourKey === hourKey; });
      var maxIdx = 0;
      var lastPlain = null;
      for (var i = 0; i < all.length; i++) {
        if (all[i].index > maxIdx) maxIdx = all[i].index;
        if (!all[i].compressed && (!lastPlain || all[i].index > lastPlain.index)) lastPlain = all[i];
      }
      if (lastPlain && lastPlain.size < opts.maxFileBytes) {
        current = { hourKey: hourKey, index: lastPlain.index, name: lastPlain.name, path: lastPlain.path, size: lastPlain.size, mtimeMs: lastPlain.mtimeMs };
        return current;
      }
      var idx = maxIdx > 0 ? maxIdx + 1 : 1;
      var name = opts.prefix + hourKey + (idx > 1 ? '-' + idx : '') + '.jsonl';
      var full = path.join(dir, name);
      while ((fs.existsSync && (fs.existsSync(full) || fs.existsSync(full + '.gz')))) {
        idx++;
        name = opts.prefix + hourKey + '-' + idx + '.jsonl';
        full = path.join(dir, name);
      }
      current = { hourKey: hourKey, index: idx, name: name, path: full, size: 0, mtimeMs: nowMs };
      return current;
    }

    function prune(nowMs) {
      var now = Number.isFinite(Number(nowMs)) ? Number(nowMs) : Number(nowFn());
      var cutoff = now - opts.retentionMs - opts.retentionGraceMs;
      var files = listFiles();
      var deleted = 0;
      var gzipped = 0;
      var kept = [];
      // 1) gzip sealed (non-current) plain segments.
      for (var i = 0; i < files.length; i++) {
        var f = files[i];
        if (f.kind === 'log' && !f.compressed && !isCurrentFile(f)) {
          var nf = gzipFile(f);
          if (nf && nf.compressed) { gzipped++; f = nf; }
        }
        kept.push(f);
      }
      // 2) 24h (+2h grace) retention; a file expires when its hour ENDED
      //    before the cutoff or its mtime is older than the cutoff.
      var afterAge = [];
      for (var j = 0; j < kept.length; j++) {
        var k = kept[j];
        if (isCurrentFile(k)) { afterAge.push(k); continue; }
        var hourEnd = (Number.isFinite(k.hourStart) ? k.hourStart + HOUR_MS : 0);
        var byName = Number.isFinite(k.hourStart) && hourEnd <= cutoff;
        var byMtime = k.mtimeMs > 0 && k.mtimeMs < cutoff;
        if (byName || byMtime) {
          try { fs.unlinkSync(k.path); deleted++; } catch (e) { lastError = String(e && e.message || e); afterAge.push(k); }
        } else {
          afterAge.push(k);
        }
      }
      // 3) ring cap + free space guard (oldest first, current protected).
      if (deleted > 0) prunedFiles += deleted; // enforceBudget counts its own deletions
      var total = 0;
      for (var t = 0; t < afterAge.length; t++) total += afterAge[t].size;
      totalBytesCache = total;
      totalValid = true;
      var b = enforceBudget(now, 0);
      deleted += b.deleted;
      lastPruneAt = now;
      lastSpaceCheckAt = now;
      return { deleted: deleted, gzipped: gzipped, totalBytes: totalBytesCache, freeBytes: b.freeBytes };
    }

    function appendLine(line) {
      try {
        var now = Number(nowFn());
        var text = String(line == null ? '' : line).replace(/[\r\n]+/g, ' ').trim();
        if (!text) return false;
        ensureDir();
        if (!current) {
          pickCurrent(now);
          refreshTotal();
        }
        var nowHour = formatLocalCompact(now);
        var reserve = Buffer.byteLength(text + '\n', 'utf8');
        if (current.hourKey !== nowHour || current.size >= opts.maxFileBytes) {
          var prev = current;
          pickCurrent(now);
          if (prev && prev.path !== current.path) {
            // New segment created: seal the previous one (gzip) and run the ring
            // rotation BEFORE writing, deleting the oldest segments if needed.
            var prevEntry = { name: prev.name, path: prev.path, size: prev.size, mtimeMs: prev.mtimeMs || now, kind: 'log', hourKey: prev.hourKey, hourStart: parseLocalCompact(prev.hourKey), index: prev.index, compressed: false };
            try {
              var stp = fs.statSync(prev.path);
              prevEntry.size = Number(stp.size) || prevEntry.size;
              prevEntry.mtimeMs = Number(stp.mtimeMs) || prevEntry.mtimeMs;
            } catch (e0) { /* already gone */ }
            gzipFile(prevEntry);
            if (!totalValid) refreshTotal();
            enforceBudget(now, reserve);
            lastSpaceCheckAt = now;
          }
        }
        if (!totalValid) refreshTotal();
        // Hard limit: never grow past maxTotalBytes when older segments exist.
        if (totalBytesCache + reserve > opts.maxTotalBytes) {
          enforceBudget(now, reserve);
          lastSpaceCheckAt = now;
          // Only the active segment is protected; if it alone exceeds the cap
          // the next segment rotation trims it. Count the overflow for status.
          if (totalBytesCache + reserve > opts.maxTotalBytes) droppedForCap++;
        } else if (opts.minFreeBytes > 0 && now - lastSpaceCheckAt >= opts.spaceCheckIntervalMs) {
          var freeNow = freeBytesNow();
          if (freeNow != null && freeNow < opts.minFreeBytes) enforceBudget(now, reserve);
          lastSpaceCheckAt = now;
        }
        var buf = Buffer.from(text + '\n', 'utf8');
        fs.appendFileSync(current.path, buf);
        current.size += buf.length;
        current.mtimeMs = now;
        totalBytesCache += buf.length;
        if (opts.pruneIntervalMs === 0 || now - lastPruneAt >= opts.pruneIntervalMs || lastPruneAt === -Infinity) prune(now);
        return true;
      } catch (e) {
        lastError = String(e && e.message || e);
        return false;
      }
    }

    function append(text) {
      var lines = String(text == null ? '' : text).split(/\r?\n/);
      var ok = 0;
      for (var i = 0; i < lines.length; i++) {
        if (!lines[i].trim()) continue;
        if (appendLine(lines[i])) ok++;
      }
      return ok;
    }

    function exportAll(name) {
      try {
        var now = Number(nowFn());
        ensureDir();
        var files = listFiles().filter(function (f) { return f.kind === 'log'; });
        var outName = name || (opts.exportPrefix + formatLocalCompact(now) + pad(new Date(now).getMinutes()) + pad(new Date(now).getSeconds()) + '.jsonl');
        var outPath = path.join(dir, outName);
        var chunks = [];
        for (var i = 0; i < files.length; i++) {
          try {
            var raw = fs.readFileSync(files[i].path);
            if (files[i].compressed) {
              if (!zlib) continue;
              raw = zlib.gunzipSync(raw);
            }
            chunks.push(raw);
          } catch (e) { /* skip unreadable */ }
        }
        var all = Buffer.concat(chunks);
        fs.writeFileSync(outPath, all);
        // The export copy counts toward the hard disk cap: drop oldest logs if
        // needed (the fresh export is newest and stays).
        totalValid = false;
        var b = enforceBudget(now, 0);
        return { ok: true, path: outPath, name: outName, bytes: all.length, files: files.length, deleted: b.deleted, totalBytes: b.totalBytes };
      } catch (e) {
        lastError = String(e && e.message || e);
        return { ok: false, error: lastError, path: '', bytes: 0, files: 0 };
      }
    }

    return {
      dir: dir,
      options: opts,
      appendLine: appendLine,
      append: append,
      prune: prune,
      listFiles: listFiles,
      exportAll: exportAll,
      stats: function () {
        var files = listFiles();
        var total = 0;
        var compressed = 0;
        for (var i = 0; i < files.length; i++) { total += files[i].size; if (files[i].compressed) compressed++; }
        return {
          dir: dir, files: files.length, totalBytes: total, compressedFiles: compressed, current: current ? current.name : '',
          lastError: lastError, droppedForCap: droppedForCap, gzippedFiles: gzippedFiles, prunedFiles: prunedFiles,
          freeBytes: freeBytesNow(), options: opts
        };
      },
      enforceBudget: enforceBudget,
      get current() { return current; }
    };
  }

  /* ---------------------------------------------------------------- logger */

  function createLogger(options) {
    var opts = {};
    var k;
    for (k in DEFAULTS) opts[k] = DEFAULTS[k];
    if (options) for (k in options) opts[k] = options[k];

    var initialized = false;
    var sessionId = '';
    var bootId = '';
    var configuredSessionId = '';
    var configuredBootId = '';
    var bootSource = 'generated';
    var infoCache = {};
    var seq = 0;
    var buffer = [];
    var bufferBytes = 0;
    var memory = [];
    var flushTimer = null;
    var flushSoonTimer = null;
    var written = 0;
    var dropped = 0;
    var fallbackDisabled = false;
    var fallbackFailures = 0;
    var lastError = '';
    var inLog = false;
    var bridgeObj = options && 'bridge' in options ? options.bridge : undefined; // undefined = auto-detect
    var storageOpt = options && 'storage' in options ? options.storage : undefined;
    var hooks = null;

    function nowMs() {
      if (typeof opts.now === 'function') {
        var v = Number(opts.now());
        if (Number.isFinite(v)) return v;
      }
      return Date.now();
    }

    function monoMs() {
      if (typeof opts.mono === 'function') {
        var v = Number(opts.mono());
        if (Number.isFinite(v)) return Math.round(v * 1000) / 1000;
      }
      try {
        if (typeof performance !== 'undefined' && performance && typeof performance.now === 'function') {
          return Math.round(performance.now() * 1000) / 1000;
        }
      } catch (e) { /* ignore */ }
      return 0;
    }

    function getStorage() {
      if (storageOpt !== undefined) return storageOpt;
      if (storageOpt === null) return null;
      try {
        if (root && root.localStorage) {
          var ls = root.localStorage;
          if (typeof ls.getItem === 'function' && typeof ls.setItem === 'function') return ls;
        }
      } catch (e) { /* blocked storage */ }
      return null;
    }

    function findBridge() {
      if (bridgeObj !== undefined) return bridgeObj;
      try {
        var candidates = [root && root.AndroidNotify, root && root.AndroidLog];
        for (var i = 0; i < candidates.length; i++) {
          var b = candidates[i];
          if (b && (typeof b.logBatch === 'function' || typeof b.logLine === 'function')) return b;
        }
      } catch (e) { /* ignore */ }
      return null;
    }

    function bridgeAvailable() {
      var b = findBridge();
      return !!(b && (typeof b.logBatch === 'function' || typeof b.logLine === 'function'));
    }

    function safeStorageGet(key) {
      var st = getStorage();
      if (!st) return null;
      try { return st.getItem(key); } catch (e) { return null; }
    }

    function safeStorageSet(key, val) {
      var st = getStorage();
      if (!st) return false;
      try { st.setItem(key, val); return true; } catch (e) { return false; }
    }

    function bootIdFromStorage() {
      var key = 'cc_log_boot_v1';
      var cur = safeStorageGet(key);
      if (cur && typeof cur === 'string' && cur.length <= 80) return cur;
      var fresh = 'b-' + Math.round(nowMs()).toString(36) + '-' + randHex(8);
      safeStorageSet(key, fresh);
      return fresh;
    }

    function appVersion() {
      try {
        if (root && root.navigator && typeof root.navigator.userAgent === 'string') {
          var m = /ChanganWebClient\/([0-9A-Za-z._-]+)/.exec(root.navigator.userAgent);
          if (m) return m[1];
        }
      } catch (e) { /* ignore */ }
      return '';
    }

    function initRuntime() {
      if (initialized) return;
      initialized = true;
      var b = findBridge();
      infoCache = {};
      if (b && typeof b.logInfo === 'function') {
        try {
          var raw = b.logInfo();
          var info = typeof raw === 'string' ? JSON.parse(raw) : raw;
          if (info && typeof info === 'object') infoCache = info;
        } catch (e) { lastError = 'logInfo: ' + String(e && e.message || e); }
      }
      sessionId = String(configuredSessionId || opts.sessionId || infoCache.session_id || ('s-' + Math.round(nowMs()).toString(36) + '-' + randHex(8)));
      if (configuredBootId || opts.bootId) { bootId = String(configuredBootId || opts.bootId); bootSource = 'option'; }
      else if (infoCache.boot_id) { bootId = String(infoCache.boot_id); bootSource = 'native'; }
      else { bootId = bootIdFromStorage(); bootSource = safeStorageGet('cc_log_boot_v1') === bootId ? 'storage' : 'generated'; }
      var env = {};
      try {
        if (root && root.navigator) {
          env.ua = root.navigator.userAgent || '';
          env.platform = root.navigator.platform || '';
          env.language = root.navigator.language || '';
          env.online = root.navigator.onLine;
        }
        if (root && root.screen) env.screen = (root.screen.width || 0) + 'x' + (root.screen.height || 0);
        if (root && root.devicePixelRatio) env.dpr = root.devicePixelRatio;
        if (typeof document !== 'undefined' && document && document.visibilityState) env.visibility = document.visibilityState;
      } catch (e) { /* ignore */ }
      logRecord('app', 'logger_init', {
        logger_version: VERSION,
        boot_source: bootSource,
        app_version: appVersion(),
        bridge: b ? (typeof b.logBatch === 'function' ? 'native-batch' : 'native-line') : (getStorage() ? 'storage-fallback' : 'memory-fallback'),
        log_dir: infoCache.log_dir || '',
        device: infoCache.device || null,
        app: infoCache.app || null,
        env: env,
        tz_name: tzName(),
        tz_offset_min: localOffsetMin(nowMs())
      });
    }

    function pushLine(line) {
      memory.push(line);
      if (memory.length > opts.memoryLines) memory.splice(0, memory.length - opts.memoryLines);
      buffer.push(line);
      bufferBytes += line.length + 1;
      if (buffer.length > opts.maxBufferLines) {
        var cut = buffer.length - opts.maxBufferLines;
        buffer.splice(0, cut);
        dropped += cut;
        bufferBytes = 0;
        for (var i = 0; i < buffer.length; i++) bufferBytes += buffer[i].length + 1;
      }
      if (!opts.autoFlush) return;
      if (buffer.length >= opts.maxLinesPerBatch || bufferBytes >= opts.maxBatchBytes) scheduleFlush(0);
      else scheduleFlush(opts.flushIntervalMs);
    }

    function scheduleFlush(delay) {
      try {
        if (delay <= 0) {
          if (flushSoonTimer) return;
          flushSoonTimer = setTimeout(function () { flushSoonTimer = null; flush(); }, 0);
          if (flushSoonTimer && typeof flushSoonTimer.unref === 'function') flushSoonTimer.unref();
          return;
        }
        if (flushTimer) return;
        flushTimer = setTimeout(function () { flushTimer = null; flush(); }, Math.max(10, Number(delay) || opts.flushIntervalMs));
        if (flushTimer && typeof flushTimer.unref === 'function') flushTimer.unref();
      } catch (e) { /* no timers: buffer stays for explicit flush */ }
    }

    function clearFlushTimers() {
      try {
        if (flushTimer) { clearTimeout(flushTimer); flushTimer = null; }
        if (flushSoonTimer) { clearTimeout(flushSoonTimer); flushSoonTimer = null; }
      } catch (e) { /* ignore */ }
    }

    function persistFallback(text) {
      if (fallbackDisabled || !opts.persistFallback) return false;
      var st = getStorage();
      if (!st) return false;
      try {
        var cur = '';
        try { cur = String(st.getItem(opts.fallbackStorageKey) || ''); } catch (e) { cur = ''; }
        var next = cur + text;
        var cap = Math.max(1024, Number(opts.fallbackStorageCap) || DEFAULTS.fallbackStorageCap);
        if (next.length > cap) {
          var cut = next.length - cap;
          var nl = next.indexOf('\n', cut);
          if (nl < 0) nl = next.length - 1;
          next = next.slice(nl + 1);
        }
        st.setItem(opts.fallbackStorageKey, next);
        fallbackFailures = 0;
        return true;
      } catch (e) {
        fallbackFailures++;
        lastError = 'fallback: ' + String(e && e.message || e);
        if (fallbackFailures >= 3) fallbackDisabled = true;
        return false;
      }
    }

    function flush() {
      clearFlushTimers();
      if (!buffer.length) return 0;
      var batch = buffer;
      buffer = [];
      bufferBytes = 0;
      var text = batch.join('\n') + '\n';
      var b = findBridge();
      if (b && typeof b.logBatch === 'function') {
        try {
          b.logBatch(text);
          return batch.length;
        } catch (e) {
          lastError = 'bridge: ' + String(e && e.message || e);
          persistFallback(text);
          return batch.length;
        }
      }
      if (b && typeof b.logLine === 'function') {
        try {
          for (var i = 0; i < batch.length; i++) b.logLine(batch[i]);
          return batch.length;
        } catch (e2) {
          lastError = 'bridge: ' + String(e2 && e2.message || e2);
          persistFallback(text);
          return batch.length;
        }
      }
      persistFallback(text);
      return batch.length;
    }

    function flushSync() {
      clearFlushTimers();
      return flush();
    }

    function shrinkLine(rec, line, maxLen) {
      var minimal = {
        ts_wall_ms: rec.ts_wall_ms, ts_mono_ms: rec.ts_mono_ms, local_time: rec.local_time,
        tz_offset_min: rec.tz_offset_min, tz_name: rec.tz_name,
        session_id: rec.session_id, boot_id: rec.boot_id, seq: rec.seq,
        category: rec.category, event: rec.event,
        data: { _truncated: true, bytes: line.length }
      };
      var out = '';
      try { out = JSON.stringify(minimal); } catch (e) { out = ''; }
      if (!out || out.length > maxLen) {
        try {
          var preview = line.slice(0, Math.max(0, maxLen - 220));
          minimal.data = { _truncated: true, bytes: line.length, preview: preview };
          out = JSON.stringify(minimal);
          if (out.length > maxLen) {
            minimal.data = { _truncated: true, bytes: line.length };
            out = JSON.stringify(minimal);
          }
        } catch (e2) { out = ''; }
      }
      return out || '{"category":"logger","event":"oversize_dropped","data":{}}';
    }

    function logRecord(category, event, data) {
      if (inLog) return null;
      var rec = null;
      try {
        inLog = true;
        if (!initialized) { inLog = false; initRuntime(); inLog = true; }
        var wall = Math.round(nowMs());
        var mono = monoMs();
        var tzOff = localOffsetMin(wall);
        rec = {
          ts_wall_ms: wall,
          ts_mono_ms: mono,
          local_time: formatLocal(wall),
          tz_offset_min: tzOff,
          tz_name: tzName(),
          session_id: sessionId,
          boot_id: bootId,
          seq: ++seq,
          category: String(category == null ? 'app' : category).slice(0, 48),
          event: String(event == null ? '' : event).slice(0, 96),
          data: sanitizeTop(data)
        };
        var line;
        try { line = JSON.stringify(rec); } catch (e) { line = JSON.stringify({ ts_wall_ms: wall, ts_mono_ms: mono, session_id: sessionId, boot_id: bootId, seq: seq, category: rec.category, event: rec.event, data: { _stringify_error: String(e && e.message || e) } }); }
        if (line.length > opts.maxLineBytes) line = shrinkLine(rec, line, opts.maxLineBytes);
        pushLine(line);
        written++;
        return rec;
      } catch (e) {
        lastError = 'log: ' + String(e && e.message || e);
        return null;
      } finally {
        inLog = false;
      }
    }

    function configure(patch) {
      if (!patch || typeof patch !== 'object') return;
      for (var key in patch) {
        if (key === 'bridge') { bridgeObj = patch.bridge; continue; }
        if (key === 'storage') { storageOpt = patch.storage; continue; }
        opts[key] = patch[key];
      }
      if ('sessionId' in patch || 'bootId' in patch) {
        initialized = false;
        if ('sessionId' in patch) { configuredSessionId = String(patch.sessionId || ''); sessionId = configuredSessionId; }
        if ('bootId' in patch) { configuredBootId = String(patch.bootId || ''); bootId = configuredBootId; }
      }
    }

    function exportText() {
      try { flush(); } catch (e) { /* ignore */ }
      if (!bridgeAvailable()) {
        var st = getStorage();
        if (st && opts.persistFallback && !fallbackDisabled) {
          try {
            var saved = String(st.getItem(opts.fallbackStorageKey) || '');
            if (saved) return saved;
          } catch (e2) { /* ignore */ }
        }
      }
      return memory.length ? (memory.join('\n') + '\n') : '';
    }

    function downloadText(text, filename) {
      try {
        if (typeof document === 'undefined' || typeof Blob === 'undefined' || typeof URL === 'undefined' || !URL.createObjectURL) return false;
        var blob = new Blob([String(text || '')], { type: 'application/x-ndjson;charset=utf-8' });
        var href = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = href;
        a.download = filename || ('changan-connect-logs-' + formatLocalCompact(nowMs()) + '.jsonl');
        a.style.display = 'none';
        try { (document.body || document.documentElement).appendChild(a); } catch (e) { /* ignore */ }
        try { a.click(); } catch (e2) { /* ignore */ }
        setTimeout(function () { try { a.remove(); URL.revokeObjectURL(href); } catch (e3) { /* ignore */ } }, 1500);
        return true;
      } catch (e) { return false; }
    }

    function exportViaBridge(filename) {
      var b = findBridge();
      if (b && typeof b.exportLogs === 'function') {
        try {
          flush();
          var raw = b.exportLogs();
          var res = typeof raw === 'string' ? JSON.parse(raw) : raw;
          if (res && res.ok) return res;
          logRecord('logs', 'export_failed', { error: res && res.error || 'native export failed' });
        } catch (e) {
          lastError = 'export: ' + String(e && e.message || e);
        }
      }
      var text = exportText();
      var name = filename || ('changan-connect-logs-' + formatLocalCompact(nowMs()) + '.jsonl');
      if (downloadText(text, name)) {
        logRecord('logs', 'exported', { method: 'download', bytes: text.length, filename: name });
        return { ok: true, method: 'download', filename: name, bytes: text.length };
      }
      logRecord('logs', 'export_failed', { error: 'no bridge and no download support', bytes: text.length });
      return { ok: false, method: 'none', error: lastError || 'no bridge and no download support', bytes: text.length };
    }

    /** 4.88: ask the native bridge (AndroidNotify.uploadLogs) to export and
        upload the 24 h bundle; resolves with the native result object. */
    function uploadViaBridge() {
      var b = findBridge();
      if (!b || typeof b.uploadLogs !== 'function') {
        return Promise.reject(new Error('Отправка лога в интернет доступна только в приложении'));
      }
      try { flush(); } catch (e) { /* ignore */ }
      return new Promise(function (resolve, reject) {
        var id = 'up-' + Date.now().toString(36) + '-' + Math.floor(Math.random() * 0x7fffffff).toString(36);
        var timer = setTimeout(function () {
          if (pendingLogUploads[id]) {
            delete pendingLogUploads[id];
            reject(new Error('Превышено время ожидания отправки лога'));
          }
        }, 120000);
        try { if (timer && typeof timer.unref === 'function') timer.unref(); } catch (e2) { /* ignore */ }
        pendingLogUploads[id] = { resolve: resolve, reject: reject, timer: timer };
        try {
          b.uploadLogs(id);
        } catch (e3) {
          try { clearTimeout(timer); } catch (e4) { /* ignore */ }
          delete pendingLogUploads[id];
          reject(new Error(String(e3 && e3.message || e3)));
        }
      });
    }

    function status() {
      var st = getStorage();
      return {
        version: VERSION,
        session_id: sessionId,
        boot_id: bootId,
        initialized: initialized,
        bridge: bridgeAvailable(),
        log_dir: infoCache.log_dir || '',
        device: infoCache.device || null,
        app: infoCache.app || null,
        seq: seq,
        written: written,
        buffered: buffer.length,
        dropped: dropped,
        memory_lines: memory.length,
        last_error: lastError,
        fallback_disabled: fallbackDisabled,
        fallback_storage: !!st && !bridgeAvailable(),
        max_total_bytes: Number(infoCache.max_total_bytes) || opts.maxTotalBytes,
        max_file_bytes: Number(infoCache.max_file_bytes) || opts.maxFileBytes,
        retention_ms: Number(infoCache.retention_ms) || opts.retentionMs,
        min_free_bytes: Number(infoCache.min_free_bytes) || opts.minFreeBytes,
        gzip_sealed: infoCache.gzip_sealed !== undefined ? !!infoCache.gzip_sealed : !!opts.gzipSealed,
        log_files: infoCache.log_files != null ? infoCache.log_files : null,
        total_bytes: infoCache.total_bytes != null ? infoCache.total_bytes : null,
        compressed_files: infoCache.compressed_files != null ? infoCache.compressed_files : null,
        usable_space_bytes: infoCache.usable_space_bytes != null ? infoCache.usable_space_bytes : null,
        pruned_files: infoCache.pruned_files != null ? infoCache.pruned_files : null,
        dropped_for_space: infoCache.dropped_for_space != null ? infoCache.dropped_for_space : null
      };
    }

    /* ---- state helpers ---- */

    function sanitizedByKey(key, value) {
      var mk = maskValue(key, value);
      if (mk.masked) return mk.value;
      var sv = sanitize(value, 1, [], key);
      return sv === undefined ? null : sv;
    }

    function sameVal(a, b) {
      if (a === b) return true;
      if (a == null || b == null) return false;
      if (typeof a !== 'object' || typeof b !== 'object') return false;
      try { return JSON.stringify(a) === JSON.stringify(b); } catch (e) { return false; }
    }

    function logStateMerge(before, after, rawPayload) {
      try {
        before = before && typeof before === 'object' ? before : {};
        after = after && typeof after === 'object' ? after : {};
        var keys = {};
        var kk;
        for (kk in before) keys[kk] = 1;
        for (kk in after) keys[kk] = 1;
        var changes = [];
        var count = 0;
        for (var key in keys) {
          if (!(key in after)) {
            count++;
            if (changes.length < 40) changes.push({ field: key, old: sanitizedByKey(key, before[key]), new: null, removed: true });
            continue;
          }
          if (!(key in before)) {
            count++;
            if (changes.length < 40) changes.push({ field: key, old: null, new: sanitizedByKey(key, after[key]), added: true });
            continue;
          }
          if (!sameVal(before[key], after[key])) {
            count++;
            if (changes.length < 40) changes.push({ field: key, old: sanitizedByKey(key, before[key]), new: sanitizedByKey(key, after[key]) });
          }
        }
        if (!count) return;
        var raw = rawPayload && typeof rawPayload === 'object' ? rawPayload : {};
        var rawKeys = [];
        try { rawKeys = Object.keys(raw).slice(0, 60); } catch (e) { rawKeys = []; }
        logRecord('state', 'merge', {
          changed_count: count,
          changes: changes,
          raw_keys: rawKeys,
          raw_ts: raw.ts || raw.state_ts || (raw.state && raw.state.ts) || null,
          online_before: before.online,
          online_after: after.online
        });
      } catch (e) { /* never break state merge */ }
    }

    function logNormalize(raw, norm) {
      try {
        if (!raw || typeof raw !== 'object' || !norm || typeof norm !== 'object') return;
        var dropped = [];
        var clamped = [];
        var overrides = [];
        for (var rk in raw) {
          if (!(rk in norm)) dropped.push(rk);
        }
        var rw = raw.windows;
        if (rw && typeof rw === 'object' && norm.windows && typeof norm.windows === 'object') {
          var wk = ['fl', 'fr', 'rl', 'rr'];
          for (var i = 0; i < wk.length; i++) {
            var w = wk[i];
            if (rw[w] == null) continue;
            var rn = Number(rw[w]);
            var nn = Number(norm.windows[w]);
            if (rn !== nn) clamped.push({ path: 'windows.' + w, raw: rawValue(rw[w]), out: norm.windows[w], reason: rn < 0 ? 'negative_unknown' : 'clamped_0_100' });
          }
        }
        var re = raw.energy;
        if (re && typeof re === 'object' && re.fuel != null && re.fuel !== '') {
          var rf = Number(re.fuel);
          if (!(Number.isFinite(rf) && rf >= 0 && rf <= 100) || (raw.fuel_level == null && norm.fuel_level != null && Number(norm.fuel_level) !== rf)) {
            if (!(Number.isFinite(rf) && rf >= 0 && rf <= 100)) clamped.push({ path: 'energy.fuel', raw: rawValue(re.fuel), out: raw.fuel_level == null ? (norm.fuel_level == null ? null : norm.fuel_level) : raw.fuel_level, reason: 'out_of_range_0_100' });
          }
        }
        var rc = raw.climate;
        if (rc && typeof rc === 'object') {
          if (rc.temp != null && raw.hvac_temp == null) {
            var t = Number(rc.temp);
            if (!(t >= 10 && t <= 40)) clamped.push({ path: 'climate.temp', raw: rawValue(rc.temp), out: norm.hvac_temp == null ? null : norm.hvac_temp, reason: 'out_of_range_10_40' });
          }
          if (rc.fan != null && raw.hvac_fan == null) {
            var f = Number(rc.fan);
            if (!(f >= 1 && f <= 8)) clamped.push({ path: 'climate.fan', raw: rawValue(rc.fan), out: norm.hvac_fan == null ? null : norm.hvac_fan, reason: 'out_of_range_1_8' });
          }
        }
        if (raw.engine_on != null && norm.engine_on != null && !!raw.engine_on !== !!norm.engine_on) {
          overrides.push({ path: 'engine_on', raw: rawValue(raw.engine_on), out: norm.engine_on, reason: 'derived_override' });
        }
        if (raw.doors && typeof raw.doors === 'object' && raw.doors.trunk != null) {
          var dt = Number(raw.doors.trunk);
          if (dt !== 0 && dt !== 1 && raw.trunk_open == null) overrides.push({ path: 'trunk_open', raw: rawValue(raw.doors.trunk), out: norm.trunk_open == null ? null : norm.trunk_open, reason: 'vendor_code_unknown' });
        }
        if (dropped.length || clamped.length || overrides.length) {
          logRecord('state', 'normalize', {
            dropped: dropped.slice(0, 30),
            dropped_count: dropped.length,
            clamped: clamped.slice(0, 20),
            overrides: overrides.slice(0, 10),
            raw_keys_count: Object.keys(raw).length
          });
        }
      } catch (e) { /* never break normalize */ }
    }

    function rawValue(v) {
      if (v === null || v === undefined) return null;
      if (typeof v === 'string') return maskText(v, 80);
      if (typeof v === 'number' || typeof v === 'boolean') return v;
      try { return sanitize(v, 2, [], ''); } catch (e) { return String(v); }
    }

    /* ---- UI snapshot/diff ---- */

    function snapshotUi(rootEl) {
      try {
        if (!rootEl || typeof rootEl.querySelectorAll !== 'function') return null;
        var map = {};
        var nodes = rootEl.querySelectorAll('[id], .status-pill, .nav-item.active, .switch[data-action], [data-action^="quick:"]');
        var limit = Math.min(nodes.length, 180);
        for (var i = 0; i < limit; i++) {
          var el = nodes[i];
          if (!el) continue;
          var id = el.id ? ('#' + el.id) : '';
          if (!id && el.dataset && el.dataset.action) id = '@' + el.dataset.action;
          if (!id && el.classList && el.classList.contains('status-pill')) id = '.status-pill';
          if (!id) continue;
          var text = normText(el.textContent, 90);
          var cls = '';
          try {
            if (el.classList) {
              var keep = [];
              for (var c = 0; c < el.classList.length; c++) {
                var cn = el.classList[c];
                if (cn === 'on' || cn === 'off' || cn === 'warn' || cn === 'ok' || cn === 'bad' || cn === 'active' || cn === 'disabled' || cn === 'hide') keep.push(cn);
              }
              cls = keep.sort().join('.');
            }
          } catch (e) { cls = ''; }
          var extra = '';
          try {
            if (el.getAttribute) {
              var ac = el.getAttribute('aria-checked');
              if (ac != null) extra += ' ac=' + ac;
            }
            if (el.disabled) extra += ' disabled';
          } catch (e2) { /* ignore */ }
          var val = text + (cls ? ' [' + cls + ']' : '') + (extra ? ' {' + extra.trim() + '}' : '');
          if (!(id in map)) map[id] = val;
          else if (map[id] !== val) map[id] = (map[id] + ' | ' + val).slice(0, 200);
        }
        return map;
      } catch (e) { return null; }
    }

    function logUiDiff(reason, before, rootEl, extra) {
      try {
        if (!before || typeof before !== 'object') return;
        var after = snapshotUi(rootEl);
        if (!after) return;
        var changes = [];
        var key;
        for (key in after) {
          if (!(key in before)) {
            changes.push({ id: key, old: null, new: after[key], added: true });
          } else if (before[key] !== after[key]) {
            changes.push({ id: key, old: before[key], new: after[key] });
          }
        }
        for (key in before) {
          if (!(key in after)) changes.push({ id: key, old: before[key], new: null, removed: true });
        }
        if (!changes.length) return;
        var data = { reason: String(reason || 'render'), changes: changes.slice(0, 30), total: changes.length };
        if (extra && typeof extra === 'object') for (var k in extra) data[k] = extra[k];
        logRecord('ui', 'ui_diff', data);
      } catch (e) { /* ignore */ }
    }

    /* ---- global error / lifecycle hooks ---- */

    function safeJsonArgs(args) {
      var arr = [];
      var n = Math.min(args.length, 6);
      for (var i = 0; i < n; i++) {
        var a = args[i];
        if (a instanceof Error) arr.push(a);
        else if (typeof a === 'string') arr.push(a.length > 600 ? a.slice(0, 600) + '…' : a);
        else if (typeof a === 'number' || typeof a === 'boolean' || a == null) arr.push(a);
        else arr.push(sanitize(a, 2, [], ''));
      }
      return arr;
    }

    function wrapConsole(win) {
      var c = win && win.console;
      if (!c) return false;
      var levels = ['log', 'info', 'warn', 'error', 'debug'];
      var originals = {};
      var budgetAt = 0;
      var budgetUsed = 0;
      var suppressed = 0;
      var MAX_PER_SEC = 60;
      for (var i = 0; i < levels.length; i++) {
        (function (level) {
          var orig = c[level];
          if (typeof orig !== 'function') return;
          originals[level] = orig;
          c[level] = function () {
            var args = arguments;
            try { orig.apply(c, args); } catch (e) { /* keep app alive */ }
            try {
              var t = nowMs();
              if (t - budgetAt >= 1000) {
                if (suppressed > 0) {
                  logRecord('console', 'suppressed', { count: suppressed, window_ms: t - budgetAt });
                  suppressed = 0;
                }
                budgetAt = t;
                budgetUsed = 0;
              }
              if (budgetUsed >= MAX_PER_SEC) { suppressed++; return; }
              budgetUsed++;
              logRecord('console', level, { args: safeJsonArgs(args) });
            } catch (e2) { /* ignore */ }
          };
        })(levels[i]);
      }
      return originals;
    }

    function installGlobalHooks(win, doc) {
      try {
        var w = win || root;
        if (!w || typeof w.addEventListener !== 'function') return false;
        if (hooks && hooks.win === w) return true;
        var d = doc || (typeof document !== 'undefined' ? document : null);
        hooks = { win: w, doc: d, consoleOriginals: null, prevOnError: null };
        // Runtime errors go through window.onerror (chained, never replaced).
        if (typeof w.onerror !== 'function' || !w.onerror.__ccLogWrapped) {
          hooks.prevOnError = w.onerror;
          var wrapped = function (message, source, lineno, colno, error) {
            try {
              logRecord('error', 'window_error', {
                message: String(message == null ? '' : message).slice(0, 400),
                source: basename(source),
                line: lineno == null ? null : lineno,
                col: colno == null ? null : colno,
                error: error || null
              });
            } catch (e) { /* ignore */ }
            if (typeof hooks && typeof hooks.prevOnError === 'function') {
              try { return hooks.prevOnError.apply(this, arguments); } catch (e2) { return false; }
            }
            return false;
          };
          try { wrapped.__ccLogWrapped = true; } catch (e3) { /* ignore */ }
          try { w.onerror = wrapped; } catch (e4) { /* ignore */ }
        }
        // Resource load errors (img/script/css) never reach window.onerror.
        try {
          w.addEventListener('error', function (ev) {
            try {
              var tg = ev && ev.target;
              if (!tg || tg === w || !tg.tagName) return;
              logRecord('error', 'resource_error', {
                tag: String(tg.tagName).toLowerCase(),
                id: tg.id || '',
                url: basename(tg.src || tg.href || '')
              });
            } catch (e) { /* ignore */ }
          }, true);
        } catch (e) { /* ignore */ }
        try {
          w.addEventListener('unhandledrejection', function (ev) {
            try {
              var reason = ev && ev.reason;
              var payload = { reason: reason };
              if (reason && typeof reason === 'object' && reason.message) payload.message = String(reason.message).slice(0, 300);
              logRecord('error', 'unhandled_rejection', payload);
            } catch (e) { /* ignore */ }
          }, true);
        } catch (e) { /* ignore */ }
        try { hooks.consoleOriginals = wrapConsole(w); } catch (e) { /* ignore */ }

        function on(target, type, fn, capture) {
          try { if (target && typeof target.addEventListener === 'function') target.addEventListener(type, fn, !!capture); } catch (e) { /* ignore */ }
        }
        on(w, 'pagehide', function (ev) {
          logRecord('lifecycle', 'pagehide', { persisted: !!(ev && ev.persisted) });
          flush();
        }, true);
        on(w, 'pageshow', function (ev) {
          logRecord('lifecycle', 'pageshow', { persisted: !!(ev && ev.persisted) });
        }, true);
        on(w, 'focus', function () { logRecord('lifecycle', 'focus', {}); }, true);
        on(w, 'blur', function () { logRecord('lifecycle', 'blur', {}); }, true);
        on(w, 'online', function () { logRecord('network', 'online', { on_line: true }); }, true);
        on(w, 'offline', function () { logRecord('network', 'offline', { on_line: false }); }, true);
        on(w, 'beforeunload', function () { logRecord('lifecycle', 'beforeunload', {}); flush(); }, true);
        on(w, 'resize', function () {
          try { logRecord('lifecycle', 'resize', { w: w.innerWidth || 0, h: w.innerHeight || 0 }); } catch (e) { /* ignore */ }
        }, true);
        if (d && typeof d.addEventListener === 'function') {
          on(d, 'visibilitychange', function () {
            try {
              logRecord('lifecycle', 'visibility', { state: d.visibilityState || '', hidden: !!d.hidden });
              if (d.visibilityState === 'hidden') flush();
            } catch (e) { /* ignore */ }
          }, true);
          on(d, 'freeze', function () { logRecord('lifecycle', 'freeze', {}); flush(); }, true);
          on(d, 'resume', function () { logRecord('lifecycle', 'resume', {}); }, true);
          on(d, 'pointerlockchange', function () { logRecord('lifecycle', 'pointerlockchange', { locked: !!(d.pointerLockElement) }); }, true);
        }
        return true;
      } catch (e) {
        lastError = 'hooks: ' + String(e && e.message || e);
        return false;
      }
    }

    function installDomHooks(win, doc, getState) {
      try {
        var w = win || root;
        var d = doc || (typeof document !== 'undefined' ? document : null);
        if (!d || typeof d.addEventListener !== 'function') return false;
        if (hooks && hooks.domDoc === d) return true;
        if (!hooks) hooks = { win: w, doc: d };
        hooks.domDoc = d;

        function stateInfo() {
          try { return typeof getState === 'function' ? getState() : null; } catch (e) { return null; }
        }
        function closest(el, sel) {
          try { return el && typeof el.closest === 'function' ? el.closest(sel) : null; } catch (e) { return null; }
        }
        function elInfo(el) {
          if (!el) return null;
          try {
            var info = { tag: String(el.tagName || '').toLowerCase(), id: el.id || '' };
            if (el.dataset && el.dataset.action) info.action = String(el.dataset.action);
            if (el.getAttribute) {
              var role = el.getAttribute('role');
              if (role) info.role = role;
              var type = el.getAttribute('type');
              if (type) info.type = type;
            }
            var t = normText(el.textContent, 80);
            if (t) info.text = t;
            return info;
          } catch (e) { return { tag: '?' }; }
        }
        function targetInfo(t) {
          var act = closest(t, '[data-action]') || t;
          var info = elInfo(act) || { tag: '?' };
          if (t && t !== act) {
            var raw = elInfo(t);
            if (raw) info.hit = raw.tag + (raw.id ? '#' + raw.id : '');
          }
          if (act && act.dataset) {
            var ds = {};
            var keys = ['action', 'key', 'value', 'theme', 'minutes', 'host', 'label', 'idx'];
            for (var i = 0; i < keys.length; i++) {
              var v = act.dataset[keys[i]];
              if (v != null) ds[keys[i]] = String(v).slice(0, 120);
            }
            if (Object.keys(ds).length) info.dataset = ds;
          }
          return info;
        }
        function isSensitiveInput(el) {
          if (!el) return false;
          try {
            var type = String(el.type || '').toLowerCase();
            if (type === 'password') return true;
            var hint = String(el.id || '') + ' ' + String(el.name || '') + ' ' + String(el.getAttribute && el.getAttribute('autocomplete') || '');
            return /(pass|pwd|secret|token|channel|pair|ble|key|pin|lock|vin|sim|phone|email|code)/i.test(hint);
          } catch (e) { return true; }
        }
        function inputValue(el) {
          if (!el) return undefined;
          try {
            var type = String(el.type || el.tagName || '').toLowerCase();
            if (type === 'file') {
              var files = el.files || [];
              var out = [];
              for (var i = 0; i < Math.min(files.length, 5); i++) out.push({ size: Number(files[i].size) || 0, type: String(files[i].type || '').slice(0, 40) });
              return { files: out, count: files.length };
            }
            if (type === 'checkbox' || type === 'radio') return { checked: !!el.checked };
            if (type === 'range' || type === 'number') return { value: el.value };
            var v = String(el.value == null ? '' : el.value);
            if (isSensitiveInput(el)) return { value: MASK, length: v.length };
            return { value: v.length > 160 ? v.slice(0, 160) + '…' : v, length: v.length };
          } catch (e) { return undefined; }
        }
        function coords(e) {
          try {
            if (!e) return null;
            var x = e.clientX, y = e.clientY;
            if (x == null && e.touches && e.touches[0]) { x = e.touches[0].clientX; y = e.touches[0].clientY; }
            if (x == null && e.changedTouches && e.changedTouches[0]) { x = e.changedTouches[0].clientX; y = e.changedTouches[0].clientY; }
            if (x == null) return null;
            return { x: Math.round(x), y: Math.round(y) };
          } catch (err) { return null; }
        }
        function screenNow() { var s = stateInfo(); return s && s.screen ? s.screen : null; }

        function logUi(event, e, extra) {
          try {
            var t = e && e.target;
            var data = { target: targetInfo(t), at: coords(e), screen: screenNow() };
            if (extra) for (var k in extra) data[k] = extra[k];
            logRecord('ui', event, data);
          } catch (err) { /* ignore */ }
        }

        // Pointer/touch-down: records the physical press even if the app later suppresses the click.
        d.addEventListener('pointerdown', function (e) { logUi('pointerdown', e, { pointer: e.pointerType || '', button: e.button == null ? null : e.button }); }, true);
        d.addEventListener('touchstart', function (e) { if (typeof w.PointerEvent === 'undefined') logUi('touchstart', e, {}); }, { capture: true, passive: true });
        d.addEventListener('click', function (e) { logUi('click', e, {}); }, true);
        d.addEventListener('input', function (e) { logUi('input', e, { input: inputValue(e && e.target) }); }, true);
        d.addEventListener('change', function (e) {
          var ex = { input: inputValue(e && e.target) };
          try { if (e && e.target && e.target.tagName === 'SELECT') ex.selectedIndex = e.target.selectedIndex; } catch (err) { /* ignore */ }
          logUi('change', e, ex);
        }, true);
        d.addEventListener('submit', function (e) { logUi('submit', e, {}); }, true);
        d.addEventListener('keydown', function (e) {
          try {
            if (!e) return;
            var t = e.target;
            var typing = !!(t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable));
            var key = e.key;
            if (typing && isSensitiveInput(t) && key && key.length === 1) key = '[masked]';
            logUi('keydown', e, {
              key: key == null ? '' : String(key).slice(0, 20),
              code: e.code || '',
              ctrl: !!e.ctrlKey, alt: !!e.altKey, meta: !!e.metaKey, shift: !!e.shiftKey,
              repeat: !!e.repeat, typing: typing
            });
          } catch (err) { /* ignore */ }
        }, true);
        return true;
      } catch (e) {
        lastError = 'domHooks: ' + String(e && e.message || e);
        return false;
      }
    }

    function resetForTests() {
      clearFlushTimers();
      initialized = false;
      sessionId = '';
      bootId = '';
      infoCache = {};
      seq = 0;
      buffer = [];
      bufferBytes = 0;
      memory = [];
      written = 0;
      dropped = 0;
      fallbackDisabled = false;
      fallbackFailures = 0;
      lastError = '';
      if (hooks && hooks.consoleOriginals && hooks.win && hooks.win.console) {
        for (var lvl in hooks.consoleOriginals) { try { hooks.win.console[lvl] = hooks.consoleOriginals[lvl]; } catch (e) { /* ignore */ } }
      }
      if (hooks && hooks.win && hooks.win.onerror && hooks.win.onerror.__ccLogWrapped) {
        try { hooks.win.onerror = hooks.prevOnError; } catch (e2) { /* ignore */ }
      }
      hooks = null;
    }

    return {
      log: logRecord,
      logRecord: logRecord,
      init: initRuntime,
      configure: configure,
      flush: flush,
      flushSync: flushSync,
      exportText: exportText,
      exportViaBridge: exportViaBridge,
      uploadViaBridge: uploadViaBridge,
      downloadText: downloadText,
      status: status,
      installGlobalHooks: installGlobalHooks,
      installDomHooks: installDomHooks,
      snapshotUi: snapshotUi,
      logUiDiff: logUiDiff,
      logStateMerge: logStateMerge,
      logNormalize: logNormalize,
      getMemoryLines: function () { return memory.slice(); },
      getBuffer: function () { return buffer.slice(); },
      resetForTests: resetForTests
    };
  }

  /* -------------------------------------------------------- default instance */

  var defaultLogger = createLogger({});

  var api = {
    VERSION: VERSION,
    DEFAULTS: DEFAULTS,
    HOUR_MS: HOUR_MS,
    createLogger: createLogger,
    createFileStore: createFileStore,
    maskText: maskText,
    maskValue: maskValue,
    maskKind: maskKind,
    sanitize: sanitizeTop,
    formatLocal: formatLocal,
    createBootId: function () { return 'b-' + Math.round(Date.now()).toString(36) + '-' + randHex(8); }
  };

  ['log', 'logRecord', 'init', 'configure', 'flush', 'flushSync', 'exportText', 'exportViaBridge', 'uploadViaBridge', 'downloadText',
    'status', 'installGlobalHooks', 'installDomHooks', 'snapshotUi', 'logUiDiff', 'logStateMerge', 'logNormalize',
    'getMemoryLines', 'getBuffer', 'resetForTests'].forEach(function (name) {
    api[name] = function () { return defaultLogger[name].apply(defaultLogger, arguments); };
  });

  // Auto-start in a browser (classic script): only when a document exists.
  try {
    if (typeof document !== 'undefined' && document && root && typeof root.addEventListener === 'function') {
      defaultLogger.init();
      defaultLogger.installGlobalHooks(root, document);
    }
  } catch (e) { /* logger must never break the page */ }

  return api;
});
