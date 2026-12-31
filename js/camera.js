/* camera.js — one press «Камера» = ONE 2×2 photo.
 *
 * The HU takes four views, stitches them into one JPEG and answers the
 * `camera_quad` command (single ACK or chunked ACK, chunks are reassembled in
 * transport.js). This module owns:
 *   - ACK normalisation (root / ack.raw / nested raw),
 *   - strict image validation (mime allowlist, base64, size),
 *   - stage/error texts,
 *   - the demo 2×2 SVG,
 *   - the single-flight controller with a 30 s UI watchdog and a generation
 *     token so a late ACK after closing the modal is ignored.
 *
 * No imports: the module is standalone so the QuickJS harness can run it
 * without the rest of the panel.
 */

export const CAM_MIME = ['image/jpeg', 'image/png'];
export const CAM_MAX_BYTES = 4 * 1024 * 1024;
export const CAM_MAX_B64 = 5.4e6;          // ~4 MiB decoded, with padding headroom
export const CAM_TIMEOUT_MS = 28000;        // transport timeout for camera_quad
export const CAM_WATCHDOG_MS = 30000;       // UI watchdog
// HU ceiling error (image_too_large) asks for lower quality/size: the retry
// must actually change the request, otherwise it is a deterministic dead end.
export const QUAD_PARAMS = Object.freeze({ layout: '2x2', max_width: 1280, quality: 70 });
export const QUAD_PARAMS_RETRY = Object.freeze({ layout: '2x2', max_width: 960, quality: 50 });
// Recovery via the HU cache (camera_quad_get): bounded so a hostile/buggy
// peer cannot turn one failed capture into an unbounded request storm.
export const CAM_RECOVERY_MAX_CHUNKS = 64;
// Bounded recovery: ask the cache summary first for large gaps, then fetch at
// most this many missing chunks. A 64-get sequential storm drained the rolling
// index and queued behind the HU's single command thread.
export const CAM_RECOVERY_MAX_REQUESTS = 24;

const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

/** HTML-escape for text that has to go into a template string. */
export function camEsc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

/** Normalise an ACK that may be at the root, under `raw`, or under `raw.raw`. */
export function camNormalizeAck(res) {
  const outer = res && typeof res === 'object' ? res : {};
  const raw = outer.raw && typeof outer.raw === 'object' && !Array.isArray(outer.raw) ? outer.raw : outer;
  const inner = raw.raw && typeof raw.raw === 'object' && !Array.isArray(raw.raw)
    && (raw.raw.image_b64 != null || raw.raw.chunk != null || raw.raw.chunk_idx != null
      || raw.raw.chunk_data != null || raw.raw.chunks != null || raw.raw.views != null)
    ? raw.raw : raw;
  const out = { ...outer, ...inner };
  // Never lose the envelope's outcome fields to a data-only inner object.
  for (const k of ['ok', 'confirmed', 'pending', 'result', 'message', 'error', 'req_id', 'cmd', 'ts', 'partial', 'retry_after_ms', 'retryAfterMs']) {
    if (out[k] == null && outer[k] != null) out[k] = outer[k];
    if (out[k] == null && raw[k] != null) out[k] = raw[k];
  }
  if (out.image_b64 == null && inner.data_b64 != null) out.image_b64 = inner.data_b64;
  return out;
}

/** views: array of strings or {id,label,ok,error} -> normalised objects. */
export function camViews(ack) {
  const list = Array.isArray(ack?.views) ? ack.views : [];
  const out = [];
  for (const item of list) {
    if (typeof item === 'string') {
      const label = item.slice(0, 60);
      if (label) out.push({ id: label, label, ok: true, error: '' });
      continue;
    }
    if (!item || typeof item !== 'object') continue;
    const id = String(item.id ?? item.key ?? item.name ?? '').slice(0, 60);
    const label = String(item.label ?? item.title ?? item.name ?? id).slice(0, 60);
    if (!id && !label) continue;
    out.push({
      id: id || label,
      label: label || id,
      ok: item.ok !== false,
      error: item.error ? String(item.error).slice(0, 120) : '',
    });
  }
  return out;
}

/** Missing views from `missing` and from views with ok:false. */
export function camMissing(ack, views = camViews(ack)) {
  const out = [];
  const push = v => {
    const s = String(v ?? '').slice(0, 60).trim();
    if (s && !out.includes(s)) out.push(s);
  };
  if (Array.isArray(ack?.missing)) ack.missing.forEach(push);
  for (const v of views) if (v.ok === false) push(v.label || v.id);
  return out;
}

/** Validate the image payload. Success is a validated image, not `confirmed`. */
export function camValidate(p) {
  const obj = p && typeof p === 'object' ? p : {};
  let mime = String(obj.mime || 'image/jpeg').toLowerCase().trim();
  if (mime === 'image/jpg') mime = 'image/jpeg';
  if (!CAM_MIME.includes(mime)) return { ok: false, error: 'Неподдерживаемый формат' };
  const raw = String(obj.image_b64 || obj.data_b64 || '');
  const dm = raw.match(/^data:([^;,]*)[^,]*,/i);
  if (dm) {
    const prefixMime = String(dm[1] || '').toLowerCase();
    if (prefixMime && !CAM_MIME.includes(prefixMime === 'image/jpg' ? 'image/jpeg' : prefixMime)) {
      return { ok: false, error: 'Неподдерживаемый формат' };
    }
    if (prefixMime) mime = prefixMime === 'image/jpg' ? 'image/jpeg' : prefixMime;
  }
  const b64 = raw.replace(/^data:[^,]*,/, '');
  if (!b64 || b64.length % 4 || !B64_RE.test(b64)) return { ok: false, error: 'Повреждённые данные' };
  const bytes = Math.floor(b64.length * 3 / 4) - (b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0);
  if (bytes > CAM_MAX_BYTES) return { ok: false, error: 'Снимок слишком большой' };
  return { ok: true, mime, b64, bytes, dataUrl: `data:${mime};base64,${b64}` };
}

/** Stage text: elapsed time, or chunk progress when chunks are arriving. */
export function camStageText(elapsedMs, progress) {
  const el = Math.max(0, Number(elapsedMs) || 0);
  const total = Math.floor(Number(progress?.total) || 0);
  const idx = Math.floor(Number(progress?.idx));
  if (total > 0 && idx >= 0) {
    const done = Math.min(total, idx + 1);
    return `Получено ${Math.floor(done / total * 100)}% · ${done}/${total}`;
  }
  if (el < 4000) return 'Снимаем 4 вида…';
  if (el < 10000) return 'ГУ склеивает 2×2…';
  if (el < 16000) return 'Ещё собираем (обычно до 15 с)…';
  if (el < 24000) return 'Медленная связь, ждём ГУ…';
  return 'Почти тайм-аут…';
}

/** Human error text. Always plain text: the caller renders it with textContent. */
export function camErrorText(input) {
  const r = typeof input === 'string'
    ? { message: input }
    : (input && typeof input === 'object' ? input : {});
  const code = String(r.code || '').toLowerCase();
  const raw = String(r.message || r.error || '')
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const err = String(r.error || '').toLowerCase();
  const kind = code || err;
  if (kind === 'ble_unsupported') return 'Камера недоступна через Bluetooth. Нужен MQTT или Wi-Fi.';
  if (kind === 'hu_sleeping' || err === 'hu_sleeping') return 'Машина спит: камера обесточена. Разбудите автомобиль и повторите.';
  if (kind === 'low_battery' || err === 'low_battery') return 'Низкий заряд АКБ 12 В: камера отключена. Заведите автомобиль или зарядите АКБ.';
  if (kind === 'read_denied' || err === 'read_denied') return 'ГУ запретил доступ к камере (нет доверия устройству).';
  if (code === 'offline') return 'Автомобиль не в сети. Камера работает только при связи с ГУ.';
  if (code === 'rate_limited' || err === 'rate_limited' || err === 'camera_busy'
      || /rate_limited|camera_busy/i.test(raw)) {
    const a = typeof input === 'string' ? {} : (input && typeof input === 'object' ? input : {});
    const ra = Number(a.retry_after_ms ?? a.retryAfterMs ?? a.retry_after);
    const sec = Number.isFinite(ra) && ra > 0 ? Math.ceil(ra / 1000) : 0;
    return 'Слишком часто: подождите' + (sec > 0 ? ' ' + sec + ' с' : '') + ' и повторите.';
  }
  if (code === 'timeout' || r.pending === true) return 'ГУ не прислал снимок за 30 с.';
  if (code === 'bad_image') return raw || 'ГУ прислал повреждённый снимок.';
  if (code === 'no_views') return 'ГУ не отдал ни одного вида.';
  if (!raw) return 'Камера не ответила. Попробуйте ещё раз.';
  return raw.slice(0, 200);
}

/** Local demo 2×2 SVG ("ДЕМО" badge). Static, escaped, never presented as HU. */
export function demoQuadSvg(views, opts = {}) {
  const list = (Array.isArray(views) ? views : []).map(v => (
    typeof v === 'string' ? v : (v?.label || v?.id || '')
  )).filter(Boolean);
  const labels = ['Перед', 'Зад', 'Лево', 'Право'].map((d, i) => list[i] || d).map(v => camEsc(v).slice(0, 24));
  const d = new Date(Number(opts.now) || Date.now());
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const cell = (x, y, label) => `
    <g>
      <rect x="${x}" y="${y}" width="308" height="208" rx="12" fill="#0b1220" stroke="#1e293b"/>
      <path d="M${x + 8} ${y + 150} L${x + 90} ${y + 60} L${x + 160} ${y + 150} Z" fill="#13233d" opacity=".9"/>
      <rect x="${x + 40}" y="${y + 150}" width="90" height="34" rx="8" fill="#1b2c46"/>
      <text x="${x + 18}" y="${y + 28}" fill="#cbd5e1" font-family="sans-serif" font-size="16" font-weight="700">${label}</text>
    </g>`;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="640" height="480" viewBox="0 0 640 480">
    <rect width="640" height="480" fill="#030712"/>
    ${cell(0, 0, labels[0])}${cell(324, 0, labels[1])}
    ${cell(0, 232, labels[2])}${cell(324, 232, labels[3])}
    <rect x="214" y="196" width="212" height="76" rx="16" fill="rgba(0,0,0,.66)" stroke="#f59e0b"/>
    <text x="320" y="228" text-anchor="middle" fill="#fbbf24" font-family="sans-serif" font-size="28" font-weight="800" letter-spacing="6">ДЕМО</text>
    <text x="320" y="252" text-anchor="middle" fill="#cbd5e1" font-family="sans-serif" font-size="14">${hh}:${mm} · 4 вида</text>
  </svg>`;
  return 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
}

function defaultReqId() {
  return 'cam-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10);
}

/**
 * Controller for the camera modal.
 * opts: { manager, view, demo, now, setTimer, clearTimer, newId }
 * view: {
 *   stage(text), progress(pct), show(photo), warn(text), error(text, meta),
 *   busy(bool), zoom(bool), download(dataUrl, name) -> bool, toast(text, type),
 *   cleanup()
 * }
 */
export function createCameraQuad(opts = {}) {
  const manager = opts.manager || null;
  const view = opts.view && typeof opts.view === 'object' ? opts.view : {};
  const demo = opts.demo === true;
  const now = typeof opts.now === 'function' ? opts.now : () => Date.now();
  const setTimer = typeof opts.setTimer === 'function' ? opts.setTimer : (fn, ms) => setTimeout(fn, ms);
  const clearTimer = typeof opts.clearTimer === 'function' ? opts.clearTimer : id => clearTimeout(id);
  const newId = typeof opts.newId === 'function' ? opts.newId : defaultReqId;
  const v = (name, ...args) => { try { return view[name]?.(...args); } catch { return undefined; } };

  let gen = 0;
  let busy = false;
  let closed = false;
  let startedAt = 0;
  let stageTimer = null;
  let watchdog = null;
  let watchdogAt = 0;
  let rearmOnProgress = null;
  let reqId = '';
  let progress = null;
  let last = null;
  let zoomed = false;
  let preferLower = false;
  // A hu_sleeping error arms exactly ONE explicit retry with force:true per
  // modal session; a repeated hu_sleeping does not re-arm it (R4 P3-3).
  let forceNext = false;
  let forceSpent = false;

  const stopTimers = () => {
    if (stageTimer != null) { clearTimer(stageTimer); stageTimer = null; }
    if (watchdog != null) { clearTimer(watchdog); watchdog = null; }
  };
  const finish = () => {
    busy = false;
    stopTimers();
    rearmOnProgress = null;
    progress = null;
    v('busy', false);
  };
  const fail = (res, code) => {
    const merged = res && typeof res === 'object' ? { ...res } : { message: String(res || '') };
    if (code && !merged.code) merged.code = code;
    // PH6-06: the retry label follows whether the next press really sends force.
    v('error', camErrorText(merged), { code: merged.code || '', force: !!forceNext });
  };
  const stageTick = g => {
    if (g !== gen || !busy) return;
    v('stage', camStageText(Math.max(0, now() - startedAt), progress));
    stageTimer = setTimer(() => stageTick(g), 1000);
  };

  const showPhoto = (photo, warnText = '') => {
    last = photo;
    // Keep preferLower for the next manual retry in this modal; it is reset
    // only when the modal closes (close()).
    v('show', photo);
    if (warnText) v('warn', warnText);
  };

  /** HU ceiling error (too large collage): retry with lower quality/width. */
  const isTooLarge = res => {
    const ack = camNormalizeAck(res);
    const text = `${ack.error || ''} ${ack.code || ''} ${ack.message || ''}`.toLowerCase();
    if (/image_too_large|too[ _-]?large|слишком большой/.test(text)) return true;
    // HU sent a valid JPEG bigger than the phone limit: retry with smaller params.
    if (typeof ack.image_b64 === 'string' && ack.image_b64) {
      const val = camValidate(ack);
      if (!val.ok && val.error === 'Снимок слишком большой') return true;
    }
    return false;
  };

  const isRateLimited = res => {
    const ack = camNormalizeAck(res);
    const text = `${ack.error || ''} ${ack.code || ''} ${ack.message || ''}`.toLowerCase();
    return /rate_limited|camera_busy|rate[ _-]?limit|слишком часто/.test(text);
  };

  /** Assemble an inline chunk_data ACK (HTTP/Wi-Fi) into a single image or parts. */
  const assembleInlineAck = ack => {
    const list = Array.isArray(ack?.chunk_data) ? ack.chunk_data : [];
    if (!list.length) return ack;
    const totalRaw = Number(ack.chunks ?? ack.chunk_total);
    const total = Number.isFinite(totalRaw) && totalRaw > 0 ? Math.floor(totalRaw) : list.length;
    const parts = new Array(total);
    for (const it of list) {
      if (!it || typeof it !== 'object') continue;
      const idx = Number(it.idx ?? it.index ?? it.chunk_idx);
      const data = typeof it.data === 'string' ? it.data
        : (typeof it.chunk_data === 'string' ? it.chunk_data : (typeof it.data_b64 === 'string' ? it.data_b64 : ''));
      if (Number.isInteger(idx) && idx >= 0 && idx < total && data) parts[idx] = data;
    }
    const got = parts.filter(p => typeof p === 'string');
    if (!got.length) return ack;
    if (got.length === total) {
      const okValue = ack.ok !== false;
      return { ...ack, image_b64: parts.join(''), pending: false, ok: okValue, confirmed: okValue ? true : ack.confirmed };
    }
    return {
      ...ack,
      chunkTotal: total,
      chunkParts: parts.map((p, i) => [i, p]).filter(([, p]) => typeof p === 'string'),
    };
  };

  /** HU power/trust refusal for the camera: honest text, no auto-retries. */
  const powerErrorCode = ack => {
    if (!ack || typeof ack !== 'object') return '';
    const text = `${ack.code || ''} ${ack.error || ''} ${ack.reason || ''}`.toLowerCase();
    if (/hu_sleeping/.test(text)) return 'hu_sleeping';
    if (/low_battery/.test(text)) return 'low_battery';
    if (/read_denied/.test(text)) return 'read_denied';
    return '';
  };

  /** HU retry delay from the ACK (transport preserves retry_after_ms). */
  const retryAfterMs = res => {
    const ack = camNormalizeAck(res);
    const ms = Number(ack.retry_after_ms ?? ack.retryAfterMs ?? ack.retry_after);
    if (!(Number.isFinite(ms) && ms > 0)) return 0;
    // The watchdog is already ticking since the send: a fixed 29 s clamp can
    // outlive the remaining budget and kill the retry as 'late'. Clamp to what
    // is actually left; the caller re-arms the watchdog after the wait.
    const elapsed = watchdogAt ? Math.max(0, now() - watchdogAt) : 0;
    const remaining = CAM_WATCHDOG_MS - elapsed - 1000;
    return Math.max(0, Math.min(ms, remaining));
  };

  const sleep = ms => new Promise(resolve => setTimer(resolve, Math.max(0, Number(ms) || 0)));

  /** One bounded retry when the send failed because the link was resuming. */
  const isConnError = e => /не подключ|not connected|offline|disconnect|соединен|mqtt|socket/i
    .test(String(e?.code || '') + ' ' + String(e?.message || ''));
  const sendCam = async (action, params, id, rearm) => {
    try {
      return await manager.send(action, params, id, { skipBle: true });
    } catch (e) {
      if (closed || !isConnError(e)) throw e;
      // The transport reconnects on its own; give it one short window, then
      // retry the same request id exactly once (no unbounded loop).
      if (typeof rearm === 'function') rearm();
      await sleep(1500);
      if (closed) throw e;
      if (typeof rearm === 'function') rearm();
      return await manager.send(action, params, id, { skipBle: true });
    }
  };

  const joinParts = (parts, total, mime) => {
    let out = '';
    for (let i = 0; i < total; i++) {
      const part = parts.get(i);
      if (typeof part !== 'string') return null;
      out += part;
    }
    const val = camValidate({ mime: mime || 'image/jpeg', image_b64: out });
    return val.ok ? val : null;
  };

  /**
   * A chunked capture failed after its summary (missing chunks, final ACK
   * without chunks, timeout). The HU keeps the finished image in a 300 s
   * cache: fetch exactly the missing chunk indices with camera_quad_get.
   */
  const recoverChunks = async (res, origReqId, g, armWatchdog) => {
    if (!manager || typeof manager.send !== 'function' || !origReqId) return null;
    const normRes = camNormalizeAck(res);
    let total = Math.floor(Number(normRes?.chunkTotal ?? normRes?.chunks ?? normRes?.chunk_total) || 0);
    const parts = new Map();
    for (const it of Array.isArray(normRes?.chunkParts) ? normRes.chunkParts : []) {
      if (Array.isArray(it) && Number.isInteger(it[0]) && typeof it[1] === 'string') parts.set(it[0], it[1]);
    }
    // PH6-01: HTTP/Wi-Fi ACKs may carry chunk_data: [{idx, data}] inline.
    const inlineChunks = Array.isArray(normRes?.chunk_data) ? normRes.chunk_data : [];
    if (inlineChunks.length) {
      for (const it of inlineChunks) {
        if (!it || typeof it !== 'object') continue;
        const idx = Number(it.idx ?? it.index ?? it.chunk_idx);
        const data = typeof it.data === 'string' ? it.data
          : (typeof it.chunk_data === 'string' ? it.chunk_data : (typeof it.data_b64 === 'string' ? it.data_b64 : ''));
        if (Number.isInteger(idx) && idx >= 0 && idx < CAM_RECOVERY_MAX_CHUNKS && data) parts.set(idx, data);
      }
      if (!(total > 0)) total = parts.size;
    }
    let mime = String(res?.chunkMime || 'image/jpeg');
    let summaryTried = false;
    if (!(total > 0) || total > CAM_RECOVERY_MAX_CHUNKS) {
      // The aborted stream did not announce a total: ask the HU cache for its
      // summary get(-1). It either returns the whole cached image or
      // error:'use_chunks' with the real chunk count (R7-02 F6).
      summaryTried = true;
      if (typeof armWatchdog === 'function') armWatchdog();
      let summary;
      try {
        summary = await sendCam('camera_quad_get', { orig_req_id: origReqId, chunk_idx: -1 }, newId(), armWatchdog);
      } catch { return null; }
      if (g !== gen || closed) return null;
      const sa = camNormalizeAck(summary);
      if (typeof sa.image_b64 === 'string' && sa.image_b64) {
        const whole = camValidate(sa);
        return whole.ok ? whole : null;
      }
      const n = Math.floor(Number(sa.chunks ?? sa.chunk_total) || 0);
      if (String(sa.error || '') !== 'use_chunks' || !(n > 0) || n > CAM_RECOVERY_MAX_CHUNKS) return null;
      total = n;
      mime = String(sa.mime || mime);
    }
    const missing = [];
    for (let i = 0; i < total; i++) if (typeof parts.get(i) !== 'string') missing.push(i);
    // Many gaps: the cache summary is one request and may return the whole
    // image, instead of hammering the HU with one get per chunk.
    if (!summaryTried && missing.length > 8) {
      if (typeof armWatchdog === 'function') armWatchdog();
      try {
        const summary = await sendCam('camera_quad_get', { orig_req_id: origReqId, chunk_idx: -1 }, newId(), armWatchdog);
        if (g !== gen || closed) return null;
        const sa = camNormalizeAck(summary);
        if (typeof sa.image_b64 === 'string' && sa.image_b64) {
          const whole = camValidate(sa);
          return whole.ok ? whole : null;
        }
      } catch { return null; }
    }
    if (missing.length > CAM_RECOVERY_MAX_REQUESTS) return null;
    for (const idx of missing) {
      if (g !== gen || closed) return null;
      // The 30 s UI watchdog was armed at t=0 and the transport may have used
      // 28 s before this recovery: re-arm it for the get loop so recovery is
      // not aborted with ~2 s of budget left.
      if (typeof armWatchdog === 'function') armWatchdog();
      let r;
      try {
        r = await sendCam('camera_quad_get', { orig_req_id: origReqId, chunk_idx: idx }, newId(), armWatchdog);
      } catch { return null; }
      if (g !== gen || closed) return null;
      const ack = camNormalizeAck(r);
      // The HU may answer with the whole cached image instead of one chunk.
      if (typeof ack.image_b64 === 'string' && ack.image_b64) {
        const whole = camValidate(ack);
        return whole.ok ? whole : null;
      }
      const data = typeof ack.chunk_data === 'string' ? ack.chunk_data
        : (typeof ack.data_b64 === 'string' ? ack.data_b64 : '');
      if (!data) return null;
      const gotIdx = ack.chunk_idx != null ? Number(ack.chunk_idx) : idx;
      if (gotIdx !== idx) return null;
      if (ack.chunks != null && Number(ack.chunks) !== total) return null;
      parts.set(idx, data);
    }
    return joinParts(parts, total, mime);
  };

  const handleAck = res => {
    const ack = camNormalizeAck(res);
    const power = powerErrorCode(ack);
    if (power) { fail({ ...ack, code: power }); return false; }
    const views = camViews(ack);
    const missing = camMissing(ack, views);
    const partial = ack.partial === true || missing.length > 0;
    const val = camValidate(ack);
    if (!val.ok) {
      if (partial && !ack.image_b64) { fail({ code: 'no_views', message: 'ГУ не отдал ни одного вида.' }, 'no_views'); return false; }
      if (ack.ok === false) { fail(ack); return false; }
      // PH6-07: preserve the exact validation reason (format vs size), not a
      // generic "corrupted image".
      const why = val.error || 'ГУ прислал повреждённый снимок.';
      fail({ ...ack, code: 'bad_image', error: why, message: why }, 'bad_image');
      return false;
    }
    const warn = partial && missing.length ? 'Нет видов: ' + missing.join(', ') : '';
    showPhoto({
      dataUrl: val.dataUrl,
      mime: val.mime,
      b64: val.b64,
      bytes: Number(ack.bytes) > 0 ? Number(ack.bytes) : val.bytes,
      views,
      missing,
      partial,
      width: Number(ack.width) || 0,
      height: Number(ack.height) || 0,
      ts: now(),
      demo: false,
    }, warn);
    return true;
  };

  const run = async () => {
    if (busy) return { ok: false, ignored: true };
    if (closed) return { ok: false, closed: true };
    if (demo) {
      const views = [
        { id: 'front', label: 'Перед', ok: true },
        { id: 'rear', label: 'Зад', ok: true },
        { id: 'left', label: 'Лево', ok: true },
        { id: 'right', label: 'Право', ok: true },
      ];
      showPhoto({
        dataUrl: demoQuadSvg(views, { now: now() }),
        mime: 'image/svg+xml',
        b64: '',
        bytes: 0,
        views,
        missing: [],
        partial: false,
        width: 640,
        height: 480,
        ts: now(),
        demo: true,
      });
      return { ok: true, demo: true };
    }
    if (!manager || typeof manager.send !== 'function') {
      fail({ code: 'offline' }, 'offline');
      return { ok: false };
    }
    busy = true;
    const g = ++gen;
    reqId = newId();
    startedAt = now();
    progress = null;
    v('busy', true);
    v('stage', camStageText(0, null));
    v('progress', 0);
    stageTimer = setTimer(() => stageTick(g), 1000);
    const armWatchdog = () => {
      if (watchdog != null) clearTimer(watchdog);
      watchdogAt = now();
      watchdog = setTimer(() => {
        if (g !== gen || !busy) return;
        gen++; // a late ACK must not touch the UI after the watchdog
        fail({ code: 'timeout' });
        finish();
      }, CAM_WATCHDOG_MS);
    };
    // Inactivity watchdog: every chunk/progress re-arms the full window, so a
    // slow but progressing transfer is never killed by total elapsed time.
    rearmOnProgress = () => { if (busy) armWatchdog(); };
    armWatchdog();

    let res;
    // Consume the one-shot force flag armed by a hu_sleeping error.
    const forceThis = forceNext;
    forceNext = false;
    if (forceThis) forceSpent = true;
    const normRes = r => assembleInlineAck(camNormalizeAck(r));
    // Power/trust refusal after ANY send (first, auto-retry, rate-limit retry):
    // no automatic retry storm; hu_sleeping arms ONE explicit force retry.
    const finishPower = r => {
      const ack = camNormalizeAck(r);
      const power = powerErrorCode(ack);
      if (!power) return '';
      if (power === 'hu_sleeping' && !forceSpent) forceNext = true;
      fail({ ...ack, code: power });
      finish();
      return power;
    };
    let rateRetried = false;
    try {
      res = normRes(await sendCam('camera_quad', {
        ...(preferLower ? QUAD_PARAMS_RETRY : QUAD_PARAMS),
        ...(forceThis ? { force: true } : {}),
      }, reqId, armWatchdog));
    } catch (e) {
      if (g === gen && !closed) { fail({ message: e?.message || '', code: e?.code || '' }); finish(); }
      return { ok: false };
    }
    if (g !== gen || closed) return { ok: false, late: true };
    // Power/trust refusal: no automatic retry storm. hu_sleeping arms one
    // explicit retry (force:true) for the next press of «Повторить».
    if (finishPower(res)) return res;
    // PH6-08: rate_limited/camera_busy on the FIRST attempt too: honour
    // retry_after_ms, wait, and retry exactly once (if retry_after_ms is given).
    if (isRateLimited(res)) {
      if (!rateRetried) {
        const wait = retryAfterMs(res);
        if (wait > 0) {
          rateRetried = true;
          await sleep(wait);
          if (g !== gen || closed) return { ok: false, late: true };
          armWatchdog();
          reqId = newId();
          try {
            res = normRes(await sendCam('camera_quad',
              preferLower ? QUAD_PARAMS_RETRY : QUAD_PARAMS, reqId, armWatchdog));
          } catch (e) {
            if (g === gen && !closed) { fail({ message: e?.message || '', code: e?.code || '' }); finish(); }
            return { ok: false, retried: true };
          }
          if (g !== gen || closed) return { ok: false, late: true };
          if (finishPower(res)) return res;
        }
      }
    }
    if (isTooLarge(res)) {
      // One automatic retry: NEW req_id (a new HU capture, not the same cache
      // key) and lower quality/width. Remember it for the next manual retry.
      preferLower = true;
      reqId = newId();
      startedAt = now();
      progress = null;
      v('stage', camStageText(0, null));
      v('progress', 0);
      armWatchdog();
      try {
        res = normRes(await sendCam('camera_quad', QUAD_PARAMS_RETRY, reqId, armWatchdog));
      } catch (e) {
        if (g === gen && !closed) { fail({ message: e?.message || '', code: e?.code || '' }); finish(); }
        return { ok: false, retried: true };
      }
      if (g !== gen || closed) return { ok: false, late: true };
      // PH6-06: power error after the automatic retry must arm force too.
      if (finishPower(res)) return res;
      // The HU allows one capture per 8 s: the immediate retry is usually
      // rate-limited. Honour retry_after_ms instead of failing right away.
      if (isRateLimited(res)) {
        if (!rateRetried) {
          const wait = retryAfterMs(res);
          if (wait > 0) {
            rateRetried = true;
            await sleep(wait);
            if (g !== gen || closed) return { ok: false, late: true };
            armWatchdog();
            reqId = newId();
            try {
              res = normRes(await sendCam('camera_quad', QUAD_PARAMS_RETRY, reqId, armWatchdog));
            } catch (e) {
              if (g === gen && !closed) { fail({ message: e?.message || '', code: e?.code || '' }); finish(); }
              return { ok: false, retried: true };
            }
            if (g !== gen || closed) return { ok: false, late: true };
            if (finishPower(res)) return res;
          }
        }
      }
    }
    if (res?.code === 'ble_unsupported') { fail(res, 'ble_unsupported'); finish(); return res; }
    // A send that ended unconfirmed because the link dropped is retried once
    // over the resumed connection before any cache recovery.
    if (res?.retryable === true && (res?.code === 'disconnected' || res?.code === 'not_confirmed')
        && !(Number(res?.chunkTotal ?? res?.chunks) > 0)) {
      await sleep(1500);
      if (g !== gen || closed) return { ok: false, late: true };
      armWatchdog();
      reqId = newId();
      try {
        res = normRes(await sendCam('camera_quad', preferLower ? QUAD_PARAMS_RETRY : QUAD_PARAMS, reqId, armWatchdog));
      } catch (e) {
        if (g === gen && !closed) { fail({ message: e?.message || '', code: e?.code || '' }); finish(); }
        return { ok: false, retried: true };
      }
      if (g !== gen || closed) return { ok: false, late: true };
      if (finishPower(res)) return res;
    }
    // Chunked capture failed after its summary (missing chunks, final ACK
    // without data, timeout) or the cache said use_chunks: recover from the
    // HU cache instead of dead-ending.
    if ((res?.pending === true || res?.retryable === true || res?.code === 'bad_chunks' || res?.error === 'use_chunks')
        && (Number(res?.chunkTotal ?? res?.chunks) > 0 || res?.error === 'use_chunks'
          || res?.code === 'bad_chunks' || res?.retryable === true)) {
      const rec = await recoverChunks(res, reqId, g, armWatchdog);
      // Watchdog/close during recovery: never fail or show a stale photo.
      if (g !== gen || closed) return { ok: false, late: true };
      if (rec && rec.ok) {
        showPhoto({
          dataUrl: rec.dataUrl,
          mime: rec.mime,
          b64: rec.b64,
          bytes: rec.bytes,
          views: [],
          missing: [],
          partial: false,
          width: 0,
          height: 0,
          ts: now(),
          demo: false,
        }, 'Снимок восстановлен из кэша ГУ');
        finish();
        return { ok: true, recovered: true };
      }
    }
    if (res?.ok === false) { fail(res); finish(); return res; }
    if (res?.pending === true) { fail({ code: 'timeout', message: res?.message || '' }); finish(); return res; }
    const ok = handleAck(res);
    finish();
    return { ok, res };
  };

  return {
    get busy() { return busy; },
    get last() { return last; },
    open() { return run(); },
    retry() { return run(); },
    showLast(p) {
      if (!p || !p.dataUrl) return false;
      const photo = {
        dataUrl: p.dataUrl,
        mime: p.mime || 'image/jpeg',
        b64: '',
        bytes: Number(p.bytes) || 0,
        views: Array.isArray(p.views) ? p.views : [],
        missing: Array.isArray(p.missing) ? p.missing : [],
        partial: !!p.partial,
        width: Number(p.width) || 0,
        height: Number(p.height) || 0,
        ts: Number(p.ts) || now(),
        demo: !!p.demo,
      };
      last = photo;
      v('show', photo);
      return true;
    },
    onProgress(e) {
      if (!busy || !e) return;
      if (reqId && e.reqId && String(e.reqId) !== String(reqId)) return;
      const idx = Number(e.idx);
      if (!(idx >= 0)) return;
      progress = {
        idx,
        total: Number(e.total) || 0,
        receivedB64: Number(e.receivedB64) || 0,
        bytesTotal: Number(e.bytesTotal) || 0,
      };
      const pct = progress.total > 0 ? Math.floor(Math.min(1, (idx + 1) / progress.total) * 100) : 0;
      v('stage', camStageText(Math.max(0, now() - startedAt), progress));
      v('progress', pct);
      // Any chunk is progress: restart the inactivity watchdog.
      if (typeof rearmOnProgress === 'function') rearmOnProgress();
    },
    toggleZoom() {
      zoomed = !zoomed;
      v('zoom', zoomed);
      return zoomed;
    },
    save() {
      if (!last?.dataUrl) return false;
      const ext = last.mime === 'image/png' ? 'png' : last.mime === 'image/svg+xml' ? 'svg' : 'jpg';
      const stamp = new Date(last.ts || now()).toISOString().replace(/[:.]/g, '-');
      const saved = v('download', last.dataUrl, `changan-camera-${stamp}.${ext}`);
      // The view owns the honest success/failure toast (native bridge or blob).
      if (saved === undefined) { v('toast', 'Сохранение не поддерживается', 'warn'); return false; }
      return saved !== false;
    },
    close() {
      closed = true;
      gen++;
      busy = false;
      rearmOnProgress = null;
      // The lower-params memory is only for a manual retry inside this modal.
      preferLower = false;
      forceNext = false;
      forceSpent = false;
      stopTimers();
      progress = null;
      v('cleanup');
    },
  };
}
