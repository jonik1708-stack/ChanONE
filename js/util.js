export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

export function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

export function uid() {
  if (crypto.randomUUID) return crypto.randomUUID();
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
    const r = Math.random() * 16 | 0;
    return (c === 'x' ? r : (r & 3 | 8)).toString(16);
  });
}

export const sleep = ms => new Promise(r => setTimeout(r, ms));

export function clamp(n, min, max) { return Math.min(max, Math.max(min, n)); }

export function fmtTime(ts) {
  if (!ts) return '—';
  const d = new Date(ts);
  return d.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
}

export function fmtDateTime(ts) {
  if (!ts) return '—';
  return new Date(ts).toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
}

export function relTime(ts) {
  if (!ts) return 'нет данных';
  const s = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (s < 10) return 'только что';
  if (s < 60) return `${s} сек назад`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} мин назад`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} ч назад`;
  return fmtDateTime(ts);
}

export function pad2(n) { return String(n).padStart(2, '0'); }

export function storeGet(key, fallback = null) {
  try {
    const v = localStorage.getItem(key);
    return v == null ? fallback : JSON.parse(v);
  } catch { return fallback; }
}

export function storeSet(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); } catch {}
}

export function storeDel(key) {
  try { localStorage.removeItem(key); } catch {}
}

export function haptic(ms = 8) {
  try { if (navigator.vibrate) navigator.vibrate(ms); } catch {}
}

export function bytesToHex(buf) {
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(hex) {
  const out = new Uint8Array(Math.floor(hex.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function b64encode(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

export function b64decode(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

export function normBase(url, port = 8765) {
  let u = String(url || '').trim();
  if (!u) return '';
  if (!/^https?:\/\//i.test(u)) u = 'http://' + u;
  u = u.replace(/\/+$/, '');
  try {
    const x = new URL(u);
    // 8765 is the HU's plain-HTTP port: only http gets it. https keeps its
    // default 443 unless the caller wrote an explicit port.
    if (!x.port && port && x.protocol === 'http:') x.port = String(port);
    return x.origin;
  } catch { return u; }
}

// Strict IPv6 literal parser: exactly 8 hextets, at most one "::" compression.
// Returns numeric groups or null. No IPv4-mapped tail (not needed for the HU).
function ipv6Groups(addr) {
  if (!addr || !/^[0-9a-f:]+$/i.test(addr)) return null;
  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1 ? head.length !== 8 : head.length + tail.length > 7) return null;
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  const parts = [...head, ...Array(fill).fill('0'), ...tail];
  if (parts.length !== 8) return null;
  const out = [];
  for (const p of parts) {
    if (!/^[0-9a-f]{1,4}$/i.test(p)) return null;
    out.push(parseInt(p, 16));
  }
  return out;
}

/** Shared rule with WebPanelPolicy: ::1 loopback, fe80::/10 link-local, zone validated then ignored. */
function isLocalIpv6(addr) {
  let a = String(addr || '');
  const zi = a.indexOf('%');
  if (zi >= 0) {
    // Same zone charset as WebPanelPolicy (URL form %25wlan0 included).
    const zone = a.slice(zi + 1);
    if (!zone || !/^[a-z0-9._%-]+$/.test(zone)) return false;
    a = a.slice(0, zi);
  }
  if (a === '::1') return true;
  const groups = ipv6Groups(a);
  if (!groups) return false;
  return (groups[0] & 0xffc0) === 0xfe80;
}

function validPort(p) {
  return /^\d{1,5}$/.test(String(p)) && Number(p) >= 1 && Number(p) <= 65535;
}

export function isLocalHost(host) {
  let h = String(host || '').trim().toLowerCase();
  if (!h) return false;
  h = h.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  // Bracketed IPv6 with an optional port: [::1], [::1]:8765, [fe80::1%25wlan0]:8765.
  if (h.startsWith('[')) {
    const m = h.match(/^\[([^\]]+)\](?::(.*))?$/);
    if (!m) return false;
    if (m[2] != null && !validPort(m[2])) return false;
    return isLocalIpv6(m[1]);
  }
  const colons = (h.match(/:/g) || []).length;
  if (colons === 1) {
    // Only a single colon is an unambiguous host:port (name or IPv4).
    const cut = h.indexOf(':');
    if (!validPort(h.slice(cut + 1))) return false;
    h = h.slice(0, cut);
  } else if (colons > 1) {
    // Bare IPv6: never strip a trailing "port" (::1:8765 is an address).
    return isLocalIpv6(h);
  }
  if (h.length > 1 && h.endsWith('.')) h = h.slice(0, -1);
  if (h === 'localhost') return true;
  // Same policy as the APK's WebPanelPolicy: exact localhost + private IPv4
  // literals. Generic *.local names and 169.254/16 are NOT local (they can
  // resolve anywhere; the wrapper bridge rejects them anyway).
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const parts = m.slice(1);
  // Leading zeros are ambiguous (some resolvers read them as octal).
  if (parts.some(x => (x.length > 1 && x[0] === '0') || Number(x) > 255)) return false;
  const a = Number(parts[0]);
  const b = Number(parts[1]);
  return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && b === 168);
}

export function dayName(i) { return ['Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб', 'Вс'][i] || ''; }

export function featureEnabled(settings, key) {
  return settings?.features?.[key] !== false;
}
