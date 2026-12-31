import { normBase } from './util.js';

const QR_BROKERS_MAX_CHARS = 16384;

function first(obj, keys) {
  for (const k of keys) {
    if (obj[k] != null && String(obj[k]).trim() !== '') return String(obj[k]).trim();
  }
  return '';
}

function b64urlDecodeToString(input) {
  const s = String(input || '').trim();
  if (!s || s.length % 4 === 1 || !/^[A-Za-z0-9_-]+={0,2}$/.test(s)) {
    throw new Error('некорректный base64url');
  }
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const norm = s.replace(/-/g, '+').replace(/_/g, '/');
  let bits = 0;
  let value = 0;
  let bin = '';
  for (const ch of norm) {
    if (ch === '=') break;
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error('некорректный base64url');
    value = (value << 6) | idx;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bin += String.fromCharCode((value >> bits) & 0xff);
    }
  }
  try {
    return decodeURIComponent(escape(bin));
  } catch {
    throw new Error('некорректный UTF-8 в base64url');
  }
}

function b64urlEncodeString(text) {
  const bytes = new TextEncoder().encode(String(text));
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += alphabet[b0 >> 2];
    out += alphabet[((b0 & 3) << 4) | (b1 >> 4)];
    if (i + 1 < bytes.length) out += alphabet[((b1 & 15) << 2) | (b2 >> 6)];
    if (i + 2 < bytes.length) out += alphabet[b2 & 63];
  }
  return out;
}

function parseBrokersValue(raw) {
  if (raw == null || raw === '') return { brokers: null, error: '' };
  if (Array.isArray(raw)) return { brokers: raw, error: '' };
  if (typeof raw !== 'string') return { brokers: null, error: 'Список брокеров в QR должен быть массивом' };
  let text = raw.trim();
  if (!text) return { brokers: null, error: '' };
  if (text.length > QR_BROKERS_MAX_CHARS) return { brokers: null, error: 'Список брокеров в QR слишком большой' };
  try {
    if (!text.startsWith('[')) {
      if (text.startsWith('b64.')) text = text.slice(4);
      text = b64urlDecodeToString(text);
    }
    const arr = JSON.parse(text);
    if (!Array.isArray(arr)) return { brokers: null, error: 'Список брокеров в QR должен быть массивом' };
    return { brokers: arr, error: '' };
  } catch (e) {
    return { brokers: null, error: 'Не удалось разобрать брокеров из QR: ' + (e?.message || e) };
  }
}

function parseFeedValue(raw) {
  if (raw == null || raw === '') return [];
  let list = [];
  if (Array.isArray(raw)) list = raw;
  else if (typeof raw === 'string') {
    const text = raw.trim();
    if (!text) return [];
    if (text.startsWith('[') || text.startsWith('"')) {
      try {
        const j = JSON.parse(text);
        list = Array.isArray(j) ? j : (typeof j === 'string' ? [j] : []);
      } catch { list = text.split(/[\n,]+/); }
    } else {
      list = text.split(/[\n,]+/);
    }
  }
  // Keep up to 8 entries: the strict HTTPS validator (setBrokerFeedUrlsFromQr)
  // rejects >4 with a visible warning instead of silently truncating.
  return list.map(x => String(x || '').trim()).filter(Boolean).slice(0, 8);
}

export function parsePairing(raw) {
  let text = String(raw || '').trim();
  if (!text) throw new Error('Пустая строка привязки');

  // JSON QR: a string that looks like JSON must never fall through to the
  // plain "id,host,key" split — a broken JSON QR is rejected with an error.
  if (text.startsWith('{')) {
    let j;
    try {
      j = JSON.parse(text);
    } catch {
      throw new Error('Не удалось разобрать JSON в QR. Отсканируйте код Changan Connect или введите данные вручную.');
    }
    return normalize({
      id: first(j, ['id', 'vehicle_id', 'vehicleId', 'vid', 'car_id']),
      host: first(j, ['host', 'server', 's', 'url']),
      port: first(j, ['port', 'p']),
      key: first(j, ['key', 'pairing_code', 'pairingCode', 'code', 'k']),
      secret: first(j, ['secret', 'password', 'channel_password', 'channelPassword', 'pw']),
      bleKey: first(j, ['ble_key', 'bleKey', 'bk']),
      name: first(j, ['name', 'title', 'model', 'n']),
      vin: first(j, ['vin', 'VIN']),
      brokersRaw: j.brokers ?? j.br,
      brokersTotalRaw: j.bt ?? j.brokers_total ?? j.brokersTotal,
      feedRaw: j.feed ?? j.feed_urls ?? j.feedUrls ?? j.fu,
      raw: text,
    });
  }

  // URI format
  try {
    const u = new URL(text);
    if (/^(changan|changan-connect|chantel|car):$/i.test(u.protocol) || u.protocol === 'https:') {
      const q = u.searchParams;
      const direct = {};
      q.forEach((v, k) => { direct[k] = v; });
      return normalize({
        id: first(direct, ['id', 'vehicle_id', 'vehicleId', 'vid']),
        host: first(direct, ['s', 'host', 'server', 'h']),
        port: first(direct, ['p', 'port']),
        key: first(direct, ['k', 'key', 'pairing_code', 'pairingCode', 'code']),
        secret: first(direct, ['pw', 'secret', 'password', 'channel_password', 'channelPassword']),
        bleKey: first(direct, ['bk', 'ble_key', 'bleKey']),
        name: first(direct, ['n', 'name', 'model']),
        vin: first(direct, ['vin', 'VIN']),
        brokersRaw: direct.br ?? direct.brokers,
        brokersTotalRaw: direct.bt ?? direct.brokers_total,
        feedRaw: direct.fu ?? direct.feed,
        raw: text,
      });
    }
  } catch { /* continue */ }

  // Query string without scheme
  if (/[?&](id|vehicle_id|k|pairing_code|k|pw)=/i.test(text)) {
    const q = new URLSearchParams(text.replace(/^.*\?/, ''));
    const direct = {};
    q.forEach((v, k) => { direct[k] = v; });
    return normalize({
      id: first(direct, ['id', 'vehicle_id', 'vehicleId', 'vid']),
      host: first(direct, ['s', 'host', 'server', 'h']),
      port: first(direct, ['p', 'port']),
      key: first(direct, ['k', 'key', 'pairing_code', 'pairingCode', 'code']),
      secret: first(direct, ['pw', 'secret', 'password', 'channel_password', 'channelPassword']),
      bleKey: first(direct, ['bk', 'ble_key', 'bleKey']),
      name: first(direct, ['n', 'name', 'model']),
      vin: first(direct, ['vin', 'VIN']),
      brokersRaw: direct.br ?? direct.brokers,
      brokersTotalRaw: direct.bt ?? direct.brokers_total,
      feedRaw: direct.fu ?? direct.feed,
      raw: text,
    });
  }

  // Plain fallback: id|host|key or id,host,key. JSON-looking text is never
  // split by commas/semicolons — it must be rejected, not turned into garbage.
  if (text.startsWith('{') || text.startsWith('[')) {
    throw new Error('Не удалось разобрать QR. Отсканируйте код Changan Connect или введите данные вручную.');
  }
  const parts = text.split(/[|,;\n\t]/).map(s => s.trim()).filter(Boolean);
  if (parts.length >= 2) {
    return normalize({ id: parts[0], host: parts[1], key: parts[2] || '', raw: text });
  }

  throw new Error('Не удалось разобрать QR. Отсканируйте код Changan Connect или введите данные вручную.');
}

function normalize(o) {
  const id = (o.id || '').trim();
  const keyRaw = (o.key || '').trim();
  const secret = (o.secret || '').trim();
  if (!id) throw new Error('В QR нет ID автомобиля');
  if (!keyRaw && !secret) throw new Error('В QR нет кода привязки');
  const key = keyRaw || secret;
  let host = (o.host || '').trim();
  // Port is either absent (HU default 8765) or a strict TCP port. A garbage
  // value must never silently become 8765: reject it before any disconnect.
  let port = 8765;
  const portRaw = o.port == null ? '' : String(o.port).trim();
  if (portRaw) {
    if (!/^\d+$/.test(portRaw)) throw new Error('Порт ГУ должен быть целым числом 1–65535');
    port = Number(portRaw);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Порт ГУ должен быть целым числом 1–65535');
  }
  if (host && !/^https?:\/\//i.test(host)) {
    host = host.replace(/^\/+|\/+$/g, '');
  }
  const bp = parseBrokersValue(o.brokersRaw);
  // Optional total carried by the HU when the QR broker list was trimmed to
  // fit: brokers.length < brokersTotal means "prefix only, list incomplete".
  const btText = o.brokersTotalRaw == null ? '' : String(o.brokersTotalRaw).trim();
  const btPresent = btText !== '';
  const btNum = btPresent ? Number(btText) : 0;
  // Only a positive integer is a usable marker; anything else is "present but
  // broken" and the phone must neither import nor re-sync a partial list.
  const btValid = btPresent && /^\d+$/.test(btText) && btNum > 0;
  const brokersTotal = btValid ? btNum : 0;
  return {
    id,
    host,
    port,
    key,
    secret,
    bleKey: (o.bleKey || '').trim(),
    name: (o.name || '').trim() || 'Changan CS75 Plus',
    vin: (o.vin || '').trim(),
    brokers: bp.brokers,
    brokersTotal,
    brokersTotalPresent: btPresent,
    brokersTotalInvalid: btPresent && !btValid,
    brokersError: bp.error || '',
    feedUrls: parseFeedValue(o.feedRaw),
    raw: o.raw || '',
    local: !!host && !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host.replace(/^https?:\/\//, '').split(':')[0]),
    base: host ? normBase(host, port) : '',
  };
}

function compactBrokerForQr(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out = {};
  for (const f of ['id', 'name', 'host', 'tls_port', 'ws_port', 'ws_path', 'ws_timeout_ms', 'connect_timeout_ms']) {
    if (raw[f] !== undefined && raw[f] !== null) out[f] = raw[f];
  }
  return out;
}

export function buildPairingUri(car) {
  const p = new URLSearchParams();
  p.set('v', '2');
  p.set('id', car.id || '');
  if (car.host) p.set('s', car.host);
  if (car.port) p.set('p', String(car.port));
  p.set('k', car.key || '');
  if (car.secret) p.set('pw', car.secret);
  if (car.bleKey) p.set('bk', car.bleKey);
  if (car.name) p.set('n', car.name);
  if (car.vin) p.set('vin', car.vin);
  if (Array.isArray(car.brokers) && car.brokers.length) {
    const compact = car.brokers.map(compactBrokerForQr).filter(Boolean);
    if (compact.length) p.set('br', b64urlEncodeString(JSON.stringify(compact)));
  }
  if (Number(car.brokersTotal) > 0) p.set('bt', String(Math.floor(Number(car.brokersTotal))));
  if (Array.isArray(car.feedUrls) && car.feedUrls.length) p.set('fu', car.feedUrls.join(','));
  return 'changan://pair?' + p.toString();
}

export function maskKey(key) {
  const k = String(key || '');
  if (k.length <= 6) return k ? '••••' : '—';
  return k.slice(0, 3) + '••••' + k.slice(-3);
}
