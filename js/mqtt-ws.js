/* Minimal MQTT 3.1.1 client over WebSocket. Supports QoS 0/1, subscribe, ping, LWT. */
import { uid } from './util.js';

const enc = new TextEncoder();
const dec = new TextDecoder();

/* Diagnostic logger hook (globalThis.CCLog from js/logger.js); guarded no-op. */
function __ccLogWs(category, event, data) {
  try {
    const L = (typeof globalThis !== 'undefined' && globalThis.CCLog) || null;
    if (L && typeof L.log === 'function') L.log(category, event, data);
  } catch { /* logging must never break MQTT */ }
}
function __ccTopicWs(topic) {
  const s = String(topic || '');
  return s.length > 160 ? s.slice(0, 160) + '…' : s;
}

// Harden against a broken/malicious broker: the HU relay caps packets at 2 MB
// (MqttRelay.java readPacket), so the phone uses the same limit.
const MAX_PACKET_BYTES = 2 * 1024 * 1024;
const MAX_BUFFER_BYTES = MAX_PACKET_BYTES + 5;
const WS_OPEN_TIMEOUT_MS = 12000;
const CONNACK_TIMEOUT_MS = 9000;
const MAX_PENDING_QOS1 = 256;
// A QoS1 publish may be replayed with DUP only while it is young: after a long
// background/doze the HU may have restarted and lost its req_id cache, so an
// old replay can execute a command twice. Older entries are forgotten.
const MAX_RESEND_AGE_MS = 30000;

function utf8(s) {
  const b = enc.encode(String(s ?? ''));
  const out = new Uint8Array(2 + b.length);
  out[0] = (b.length >> 8) & 255;
  out[1] = b.length & 255;
  out.set(b, 2);
  return out;
}

function remainingLength(n) {
  const out = [];
  do {
    let d = n % 128;
    n = Math.floor(n / 128);
    if (n > 0) d |= 128;
    out.push(d);
  } while (n > 0);
  return out;
}

function packet(typeFlags, parts) {
  let len = 0;
  for (const p of parts) {
    if (p instanceof Uint8Array || Array.isArray(p)) len += p.length;
    else len += 1;
  }
  const head = remainingLength(len);
  const out = new Uint8Array(1 + head.length + len);
  out[0] = typeFlags;
  out.set(head, 1);
  let off = 1 + head.length;
  for (const p of parts) {
    if (p instanceof Uint8Array || Array.isArray(p)) { out.set(p, off); off += p.length; }
    else out[off++] = p & 255;
  }
  return out;
}

export class MqttWsClient {
  constructor(opts = {}) {
    this.url = normalizeWsUrl(opts.url || 'wss://broker.emqx.io:8084/mqtt');
    // Strict TLS: a plaintext ws:// fallback is never allowed.
    if (!/^wss:\/\//i.test(this.url)) throw new Error('MQTT: разрешён только wss:// (TLS), ws:// не поддерживается');
    this.clientId = opts.clientId || ('cc-web-' + uid().slice(0, 8));
    this.username = opts.username || '';
    this.password = opts.password || '';
    this.keepalive = Math.max(15, Number(opts.keepalive || 60));
    this.wsOpenTimeoutMs = Math.max(1000, Number(opts.wsOpenTimeoutMs || WS_OPEN_TIMEOUT_MS));
    this.connackTimeoutMs = Math.max(1000, Number(opts.connackTimeoutMs || CONNACK_TIMEOUT_MS));
    this.willTopic = opts.willTopic || '';
    this.willPayload = opts.willPayload || '';
    this.onMessage = opts.onMessage || (() => {});
    this.onStatus = opts.onStatus || (() => {});
    this.onError = opts.onError || (() => {});
    this.ws = null;
    this.buf = new Uint8Array(0);
    // Connection generation: async frame decoding must not inject bytes from
    // a previous socket into the RX buffer of a newer connection.
    this.gen = 0;
    this.connected = false;
    this.connecting = false;
    this.connectPromise = null;
    this.connectTimer = null;
    this.packetId = 1;
    this.pending = new Map();
    this.ackWaiters = new Map();
    this.subPending = new Map();
    this.pingTimer = null;
    this.pongTimer = null;
    this.lastRxAt = 0;
    this.closedByUser = false;
    this.connectResolve = null;
    this.connectReject = null;
    this.reconnectTimer = null;
    this.reconnectAttempt = 0;
    this.autoReconnect = opts.autoReconnect !== false;
    this.everConnected = false;
    this.authFailed = false;
    this.subs = [];
  }

  status(s, detail = '') {
    try {
      __ccLogWs('mqtt', 'ws_status', {
        status: s, detail: String(detail == null ? '' : detail).slice(0, 240),
        connected: !!this.connected, connecting: !!this.connecting,
        reconnect_attempt: Number(this.reconnectAttempt) || 0, url: this.url,
      });
    } catch { /* logging only */ }
    try { this.onStatus(s, detail); } catch {}
  }

  connect() {
    if (this.connected) return Promise.resolve(this);
    if (this.connecting) return this.connectPromise || Promise.resolve(this);
    return this._open(false);
  }

  _open(reconnecting) {
    if (this.connected) return Promise.resolve(this);
    if (this.connecting) return this.connectPromise;
    this.closedByUser = false;
    // A fresh explicit connect() must not inherit the auto-reconnect loop of a
    // previous session; reconnect attempts keep it alive.
    if (!reconnecting) this.everConnected = false;
    this._clearReconnect();
    this._teardownSocket();
    this.connected = false;
    this.authFailed = false;
    this.subPending.clear();
    this.connecting = true;
    this.status('connecting', this.url);
    this.connectPromise = new Promise((resolve, reject) => {
      this.connectResolve = resolve;
      this.connectReject = reject;
      let ws;
      try {
        ws = new WebSocket(this.url, ['mqtt']);
      } catch (e) {
        this.connecting = false;
        this._fail(e);
        return;
      }
      this.ws = ws;
      ws.binaryType = 'arraybuffer';
      this._armConnectTimer(this.wsOpenTimeoutMs);
      ws.onopen = () => {
        if (this.ws !== ws) return;
        // The WebSocket is up but the broker may never answer CONNECT.
        this._armConnectTimer(this.connackTimeoutMs);
        this.status('handshake');
        this._sendConnect();
      };
      ws.onmessage = ev => {
        if (this.ws !== ws) return;
        this._onFrame(ev.data);
      };
      ws.onerror = () => {
        if (this.ws !== ws) return;
        this._fail(new Error('Ошибка WebSocket MQTT'));
      };
      ws.onclose = ev => {
        if (this.ws !== ws) return;
        this._onClose(ev);
      };
    });
    return this.connectPromise;
  }

  _fail(err, opts = {}) {
    if (opts.noReconnect) this.authFailed = true;
    this._clearConnectTimer();
    this.connecting = false;
    this.status('error', err.message);
    try { this.onError(err); } catch {}
    const reject = this.connectReject;
    this.connectReject = null;
    this.connectResolve = null;
    if (reject) reject(err);
    try { this.ws?.close(); } catch {}
  }

  _onClose(ev) {
    this.gen = (this.gen || 0) + 1; // drop frames still resolving for this socket
    this._clearConnectTimer();
    this._stopTimers();
    this._resetBuf();
    this._failAckWaiters('MQTT соединение закрыто');
    this.connected = false;
    this.connecting = false;
    this.ws = null;
    this.subPending.clear();
    this.status('closed', `code=${ev?.code ?? ''}`);
    const reject = this.connectReject;
    this.connectReject = null;
    this.connectResolve = null;
    if (reject) reject(new Error('MQTT соединение закрыто'));
    // Retry even the very first connect (e.g. broker unreachable at app start,
    // phone just resumed from doze): otherwise the panel stays dead until the
    // user presses "Подключиться" again.
    if (!this.closedByUser && this.autoReconnect && !this.authFailed) {
      this._scheduleReconnect();
    }
  }

  _scheduleReconnect() {
    if (this.reconnectTimer || this.closedByUser) return;
    const delay = Math.min(15000, 1500 * Math.pow(2, Math.min(4, this.reconnectAttempt++)));
    this.status('reconnect', `${Math.round(delay / 1000)} с`);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this._open(true).catch(() => {});
    }, delay);
  }

  _clearReconnect() {
    if (this.reconnectTimer) { clearTimeout(this.reconnectTimer); this.reconnectTimer = null; }
  }

  /**
   * Принудительный реконнект после сна/resume: сбрасывает backoff и
   * полумёртвый сокет, не дожидаясь pong-timeout.
   */
  reconnectNow() {
    if (this.closedByUser) return;
    this.reconnectAttempt = 0;
    this._clearReconnect();
    // Never replay an old command after resume: only a young QoS1 publish is
    // safe (see MAX_RESEND_AGE_MS).
    this._prunePending();
    if (this.connected || this.connecting) {
      const reject = this.connectReject;
      this.connectReject = null;
      this.connectResolve = null;
      this.connectPromise = null;
      this.connected = false;
      this.connecting = false;
      this._teardownSocket();
      if (reject) reject(new Error('MQTT reconnect requested'));
    }
    this._open(true).catch(() => {});
  }

  _teardownSocket() {
    this.gen = (this.gen || 0) + 1; // invalidate async frames of the old socket
    this._clearConnectTimer();
    this._stopTimers();
    this._failAckWaiters('MQTT соединение закрыто');
    const ws = this.ws;
    this.ws = null;
    if (ws) {
      // Detach handlers so a late onclose of the old socket cannot clobber the
      // state of the socket created right after it.
      ws.onopen = ws.onmessage = ws.onerror = ws.onclose = null;
      try { ws.close(); } catch {}
    }
    this._resetBuf();
  }

  _resetBuf() { this.buf = new Uint8Array(0); }

  _armConnectTimer(ms) {
    this._clearConnectTimer();
    this.connectTimer = setTimeout(() => {
      this.connectTimer = null;
      if (!this.connected) this._fail(new Error('Таймаут подключения к MQTT'));
    }, ms);
  }

  _clearConnectTimer() {
    if (this.connectTimer) { clearTimeout(this.connectTimer); this.connectTimer = null; }
  }

  _sendConnect() {
    // MQTT-3.1.2-22: password flag (0x40) is only valid together with username (0x80).
    const hasUser = !!this.username;
    const hasPass = hasUser && !!this.password;
    const flags = 0x02 | (this.willTopic ? 0x04 : 0) | (hasUser ? 0x80 : 0) | (hasPass ? 0x40 : 0);
    const payload = [utf8(this.clientId)];
    if (this.willTopic) payload.push(utf8(this.willTopic), utf8(this.willPayload));
    if (hasUser) payload.push(utf8(this.username));
    if (hasPass) payload.push(utf8(this.password));
    const variable = [
      ...utf8('MQTT'),
      4,
      flags,
      (this.keepalive >> 8) & 255,
      this.keepalive & 255,
    ];
    this._send(packet(0x10, [variable, ...payload]));
  }

  _onFrame(data) {
    // Capture the socket/generation when the frame arrives: Blob/text
    // decoding resolves later and may land after a reconnect.
    const gen = this.gen;
    const ws = this.ws;
    const stale = () => this.gen !== gen || this.ws !== ws;
    if (data instanceof ArrayBuffer) {
      this._onData(new Uint8Array(data));
    } else if (ArrayBuffer.isView(data)) {
      this._onData(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
    } else if (typeof data === 'string') {
      // MQTT over WebSocket is binary, but tolerate brokers that send text.
      this._onData(enc.encode(data));
    } else if (typeof Blob !== 'undefined' && data instanceof Blob) {
      data.arrayBuffer()
        .then(b => { if (!stale()) this._onData(new Uint8Array(b)); })
        .catch(e => { if (!stale()) this._protocolError(e.message); });
    } else if (data && typeof data.text === 'function') {
      data.text()
        .then(t => { if (!stale()) this._onData(enc.encode(t)); })
        .catch(e => { if (!stale()) this._protocolError(e.message); });
    }
  }

  _onData(data) {
    if (!data || !data.length) return;
    this.lastRxAt = Date.now();
    if (this.buf.length + data.length > MAX_BUFFER_BYTES) {
      this._protocolError('MQTT: переполнение RX-буфера');
      return;
    }
    const merged = new Uint8Array(this.buf.length + data.length);
    merged.set(this.buf);
    merged.set(data, this.buf.length);
    this.buf = merged;
    while (this.buf.length >= 2) {
      let pos = 1;
      let len = 0;
      let mult = 1;
      let bytes = 0;
      let b;
      do {
        if (pos >= this.buf.length) return;
        b = this.buf[pos++];
        len += (b & 127) * mult;
        mult *= 128;
        bytes++;
        if (bytes > 4) { this._protocolError('MQTT: неверная длина пакета'); return; }
      } while (b & 128);
      if (len > MAX_PACKET_BYTES) { this._protocolError(`MQTT: пакет слишком большой (${len} байт)`); return; }
      if (this.buf.length < pos + len) return;
      const head = this.buf[0];
      const body = this.buf.slice(pos, pos + len);
      this.buf = this.buf.slice(pos + len);
      this._handle(head, body);
    }
  }

  _protocolError(msg) {
    this._resetBuf();
    try { __ccLogWs('mqtt', 'protocol_error', { error: String(msg || ''), client_id: this.clientId }); } catch { /* logging only */ }
    this.status('error', msg);
    try { this.onError(new Error(msg)); } catch {}
    try { this.ws?.close(); } catch {}
  }

  _handle(head, body) {
    const type = head >> 4;
    const flags = head & 0x0f;
    if (type === 2) { // CONNACK
      if (body.length < 2) { this._protocolError('MQTT: короткий CONNACK'); return; }
      this._clearConnectTimer();
      const code = body[1];
      if (code === 0) {
        this.connecting = false;
        this.connected = true;
        this.everConnected = true;
        this.reconnectAttempt = 0;
        this.status('connected');
        this._startTimers();
        for (const s of this.subs) this._sendSubscribe(s.topic, s.qos);
        this._resendPending();
        const resolve = this.connectResolve;
        this.connectResolve = null;
        this.connectReject = null;
        if (resolve) resolve(this);
      } else {
        // 4 = bad username/password, 5 = not authorized: retrying cannot help.
        this._fail(new Error('MQTT CONNACK: код ' + code), { noReconnect: code === 4 || code === 5 });
      }
      return;
    }
    if (type === 4) { // PUBACK
      if (body.length < 2) { this.status('error', 'MQTT: короткий PUBACK'); return; }
      const id = (body[0] << 8) | body[1];
      this.pending.delete(id);
      const w = this.ackWaiters.get(id);
      if (w) { clearTimeout(w.timer); this.ackWaiters.delete(id); w.resolve(id); }
      try { __ccLogWs('mqtt', 'puback_rx', { packet_id: id, waiter: !!w, pending_left: this.pending.size }); } catch { /* logging only */ }
      return;
    }
    if (type === 9) { // SUBACK
      if (body.length < 2) return;
      const pid = (body[0] << 8) | body[1];
      const topic = this.subPending.get(pid) || '';
      this.subPending.delete(pid);
      for (let i = 2; i < body.length; i++) {
        if (body[i] === 0x80) this.status('error', `MQTT: подписка отклонена ${topic}`);
      }
      try { __ccLogWs('mqtt', 'suback_rx', { topic: __ccTopicWs(topic), packet_id: pid, granted: Array.from(body.subarray(2, 10)) }); } catch { /* logging only */ }
      return;
    }
    if (type === 3) { // PUBLISH
      const qos = (flags >> 1) & 3;
      const retain = !!(flags & 1);
      const dup = !!((flags >> 3) & 1);
      if (body.length < 2) { this._protocolError('MQTT: короткий PUBLISH'); return; }
      let pos = 0;
      const tlen = (body[pos] << 8) | body[pos + 1];
      pos += 2;
      if (pos + tlen > body.length) { this._protocolError('MQTT: неверная тема PUBLISH'); return; }
      const topic = dec.decode(body.subarray(pos, pos + tlen));
      pos += tlen;
      if (qos > 0) {
        if (pos + 2 > body.length) { this._protocolError('MQTT: нет packet id в PUBLISH'); return; }
        const pid = (body[pos] << 8) | body[pos + 1];
        pos += 2;
        if (qos === 1 && pid) this._send(new Uint8Array([0x40, 0x02, (pid >> 8) & 255, pid & 255]));
      }
      const payload = dec.decode(body.subarray(pos));
      try {
        __ccLogWs('mqtt', 'rx', {
          topic: __ccTopicWs(topic), suffix: topic.split('/').pop(), qos, retain, dup,
          bytes: body.length, payload_chars: payload.length, client_id: this.clientId,
        });
      } catch { /* logging only */ }
      try { this.onMessage(topic, payload, { qos, retain, dup }); } catch {}
      return;
    }
    if (type === 13) { // PINGRESP
      if (this.pongTimer) { clearTimeout(this.pongTimer); this.pongTimer = null; }
      return;
    }
    if (type === 14) { // DISCONNECT
      this.status('closed', 'broker disconnect');
      try { this.ws?.close(); } catch {}
    }
  }

  _send(bytes) {
    if (this.ws && this.ws.readyState === 1) {
      try { this.ws.send(bytes); return true; } catch { return false; }
    }
    return false;
  }

  _startTimers() {
    this._stopTimers();
    const interval = Math.max(10000, Math.floor(this.keepalive * 1000 * 0.7));
    // A socket can stay "connected" while the broker is gone (half-open after
    // doze). PINGRESP is the only proof of life; give it a short budget.
    const pongTimeout = Math.max(4000, Math.min(10000, Math.floor(this.keepalive * 250)));
    const staleAfter = Math.max(30000, this.keepalive * 2000);
    this.pingTimer = setInterval(() => {
      if (!this.connected) return;
      if (this.lastRxAt && Date.now() - this.lastRxAt > staleAfter) {
        this.status('error', 'MQTT: брокер не отвечает');
        try { this.ws?.close(); } catch {}
        return;
      }
      this._send(new Uint8Array([0xc0, 0x00]));
      if (this.pongTimer) clearTimeout(this.pongTimer);
      this.pongTimer = setTimeout(() => {
        this.status('error', 'PINGRESP timeout');
        try { this.ws?.close(); } catch {}
      }, pongTimeout);
    }, interval);
  }

  _stopTimers() {
    if (this.pingTimer) clearInterval(this.pingTimer);
    if (this.pongTimer) clearTimeout(this.pongTimer);
    this.pingTimer = this.pongTimer = null;
  }

  subscribe(topic, qos = 0) {
    this.subs = this.subs.filter(s => s.topic !== topic);
    this.subs.push({ topic, qos });
    if (this.connected) this._sendSubscribe(topic, qos);
  }

  _sendSubscribe(topic, qos = 0) {
    const id = this._nextId();
    const body = [(id >> 8) & 255, id & 255, ...utf8(topic), qos & 3];
    const ok = this._send(packet(0x82, [body]));
    if (ok) this.subPending.set(id, topic);
    try { __ccLogWs('mqtt', 'subscribe_tx', { topic: __ccTopicWs(topic), qos, packet_id: id, ok }); } catch { /* logging only */ }
  }

  publish(topic, payload, qos = 0) {
    if (!this.connected) {
      try { __ccLogWs('mqtt', 'tx_error', { topic: __ccTopicWs(topic), qos, error: 'not_connected' }); } catch { /* logging only */ }
      throw new Error('MQTT не подключён');
    }
    const id = qos > 0 ? this._nextId() : 0;
    const topicBytes = utf8(topic);
    const payloadBytes = enc.encode(typeof payload === 'string' ? payload : JSON.stringify(payload));
    const body = new Uint8Array(topicBytes.length + (qos > 0 ? 2 : 0) + payloadBytes.length);
    body.set(topicBytes);
    let off = topicBytes.length;
    if (qos > 0) {
      body[off++] = (id >> 8) & 255;
      body[off++] = id & 255;
      if (qos === 1) {
        this.pending.set(id, { topic, payload: payloadBytes });
        // Age guard: an old QoS1 publish must not be replayed after resume.
        this.pending.get(id).at = Date.now();
        while (this.pending.size > MAX_PENDING_QOS1) {
          this.pending.delete(this.pending.keys().next().value);
        }
      }
    }
    body.set(payloadBytes, off);
    const __sent = this._send(packet(0x30 | ((qos & 3) << 1), [body]));
    try {
      __ccLogWs('mqtt', 'tx', {
        topic: __ccTopicWs(topic), suffix: topic.split('/').pop(), qos, retain: false, dup: false,
        bytes: payloadBytes.length, packet_id: id, ok: !!__sent, client_id: this.clientId,
      });
    } catch { /* logging only */ }
    return id;
  }

  /** Publish QoS1 and wait for PUBACK (bounded); no fixed sleep. */
  publishWait(topic, payload, qos = 1, timeoutMs = 4000) {
    if (qos === 0) { this.publish(topic, payload, 0); return Promise.resolve(0); }
    const id = this.publish(topic, payload, qos);
    if (qos !== 1) return Promise.resolve(id);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.ackWaiters.delete(id);
        reject(new Error('MQTT: PUBACK не получен'));
      }, Math.max(500, Number(timeoutMs) || 4000));
      this.ackWaiters.set(id, { resolve, reject, timer });
    });
  }

  _failAckWaiters(message) {
    for (const [, w] of this.ackWaiters) {
      clearTimeout(w.timer);
      try { w.reject(new Error(message)); } catch {}
    }
    this.ackWaiters.clear();
  }

  /** Drop QoS1 publishes too old to be replayed safely (see MAX_RESEND_AGE_MS). */
  _prunePending(maxAgeMs = MAX_RESEND_AGE_MS) {
    const now = Date.now();
    for (const [id, p] of this.pending) {
      if (!p) { this.pending.delete(id); continue; }
      // Entries without a timestamp predate this guard; keep them (the map is
      // in-memory only, so real old entries always carry `at`).
      if (p.at && now - p.at > maxAgeMs) this.pending.delete(id);
    }
  }

  _resendPending() {
    this._prunePending();
    for (const [id, p] of this.pending) {
      const topicBytes = utf8(p.topic);
      const body = new Uint8Array(topicBytes.length + 2 + p.payload.length);
      body.set(topicBytes);
      body[topicBytes.length] = (id >> 8) & 255;
      body[topicBytes.length + 1] = id & 255;
      body.set(p.payload, topicBytes.length + 2);
      // DUP + QoS1 retransmission, same packet id as the original publish.
      const ok = this._send(packet(0x30 | 0x08 | 0x02, [body]));
      try {
        __ccLogWs('mqtt', 'tx_resend', {
          topic: __ccTopicWs(p.topic), suffix: p.topic.split('/').pop(), qos: 1, retain: false, dup: true,
          bytes: p.payload.length, packet_id: id, ok: !!ok, age_ms: p.at ? Date.now() - p.at : null,
        });
      } catch { /* logging only */ }
    }
  }

  _nextId() {
    let id;
    do {
      this.packetId = (this.packetId % 65535) + 1;
      id = this.packetId;
    } while (this.pending.has(id) || this.subPending.has(id));
    return id;
  }

  close() {
    this.closedByUser = true;
    this._clearReconnect();
    this._clearConnectTimer();
    this._stopTimers();
    this._failAckWaiters('MQTT соединение закрыто пользователем');
    try { if (this.connected) this._send(new Uint8Array([0xe0, 0x00])); } catch {}
    this.connected = false;
    this.connecting = false;
    this.pending.clear();
    this.subPending.clear();
    this._resetBuf();
    const ws = this.ws;
    this.ws = null;
    if (ws) {
      ws.onopen = ws.onmessage = ws.onerror = ws.onclose = null;
      try { ws.close(); } catch {}
    }
    const reject = this.connectReject;
    this.connectReject = null;
    this.connectResolve = null;
    if (reject) reject(new Error('MQTT соединение закрыто пользователем'));
    this.status('closed', 'by user');
  }
}

export function normalizeWsUrl(url) {
  let u = String(url || '').trim();
  if (!u) u = 'wss://broker.emqx.io:8084/mqtt';
  if (!/^wss?:\/\//i.test(u)) u = 'wss://' + u;
  if (/^wss?:\/\/[^/]+$/i.test(u)) {
    u += u.startsWith('wss://') && !/:\d+/.test(u.split('/')[2]) ? ':8084/mqtt' : '/mqtt';
  }
  return u;
}
