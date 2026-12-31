const DEMO_STATE_KEY = 'changan_demo_state_v1';
const DEMO_STATE_TTL_MS = 24 * 60 * 60 * 1000;
const APP_STATE_KEY = 'changan_connect_web_v1';

function cloneState(s) {
  try { if (typeof structuredClone === 'function') return structuredClone(s); } catch {}
  return JSON.parse(JSON.stringify(s));
}

/** Демо-состояние восстанавливаем только когда само приложение в демо-режиме
 *  (иначе пустое состояние реальной машины получило бы демо-данные из storage). */
function demoContextActive() {
  try {
    if (typeof localStorage === 'undefined') return false;
    const d = JSON.parse(localStorage.getItem(APP_STATE_KEY) || 'null');
    return !!(d && (d.demo || (d.car && d.car.demo)));
  } catch { return false; }
}

function loadDemoState() {
  try {
    if (!demoContextActive()) {
      // Явный вход в демо из обычного режима: старый демо-снимок не восстанавливаем.
      if (typeof localStorage !== 'undefined') localStorage.removeItem(DEMO_STATE_KEY);
      return null;
    }
    const raw = localStorage.getItem(DEMO_STATE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    const saved = parsed && parsed.state ? parsed.state : parsed;
    const savedAt = Number(parsed && parsed.saved_at || 0);
    if (!saved || typeof saved !== 'object' || !saved.vehicle_id) return null;
    if (savedAt && Date.now() - savedAt > DEMO_STATE_TTL_MS) return null;
    return saved;
  } catch { return null; }
}

function saveDemoState(s) {
  try {
    if (typeof localStorage === 'undefined' || !s || !s.vehicle_id) return;
    localStorage.setItem(DEMO_STATE_KEY, JSON.stringify({ saved_at: Date.now(), state: s }));
  } catch {}
}

/** Сброс сохранённого демо-состояния (вызывать при явном входе/выходе из демо). */
export function demoResetState() {
  try { if (typeof localStorage !== 'undefined') localStorage.removeItem(DEMO_STATE_KEY); } catch {}
}

function mergeDemoState(base, saved) {
  const out = { ...base, ...saved };
  for (const k of ['doors', 'open_doors', 'engine', 'climate', 'tbox', 'windows', 'tpms']) {
    out[k] = { ...(base[k] || {}), ...(saved[k] || {}) };
  }
  out.timestamp = Date.now();
  out.updatedAt = Date.now();
  return out;
}

/** Плоские поля и вложенные объекты StateBuilder держим согласованными. */
function syncDoors(s) {
  if (!s.open_doors || typeof s.open_doors !== 'object') s.open_doors = {};
  for (const k of ['fl', 'fr', 'rl', 'rr', 'trunk', 'hood']) if (s.open_doors[k] == null) s.open_doors[k] = false;
  s.open_doors.trunk = !!s.trunk_open;
  if (!s.doors || typeof s.doors !== 'object') s.doors = {};
  s.doors.locked = !!s.doors_locked;
  s.doors.driver = s.open_doors.fl ? 1 : 0;
  s.doors.passenger = s.open_doors.fr ? 1 : 0;
  s.doors.rear = (s.open_doors.rl || s.open_doors.rr) ? 1 : 0;
  s.doors.trunk = s.trunk_open ? 1 : 0;
  const anyOpen = ['fl', 'fr', 'rl', 'rr', 'trunk', 'hood'].some(k => !!s.open_doors[k]);
  s.physical_doors_locked = anyOpen ? false : !!s.doors_locked;
  return s;
}

function syncEngine(s) {
  if (!s.engine || typeof s.engine !== 'object') s.engine = {};
  s.engine.running = s.engine_on ? 1 : 0;
  s.engine.ignition = s.engine_on ? (s.ignition_on ? 4 : 2) : 2;
  s.engine.rpm = s.engine_on ? Math.max(780, Number(s.engine.rpm) || 0) : 0;
  return s;
}

function syncClimate(s) {
  if (!s.climate || typeof s.climate !== 'object') s.climate = {};
  const c = s.climate;
  c.power = s.hvac_on ? 1 : 0;
  c.ac = s.ac_on ? 2 : 1;
  c.temp = s.hvac_temp;
  c.fan = s.hvac_on ? s.hvac_fan : 0;
  c.auto = s.auto_on ? 2 : 0;
  c.recirc = s.recirc_on ? 0 : 1; // raw 0 = ON, 1 = OFF
  c.defrost = s.defrost_on ? 1 : 0;
  c.seat_heat_driver = s.seat_heat_fl;
  c.seat_heat_passenger = s.seat_heat_fr;
  c.seat_vent_driver = s.seat_vent_fl;
  c.seat_vent_passenger = s.seat_vent_fr;
  c.steering_heat = s.steering_heat_on ? 1 : 0;
  return s;
}

function syncTbox(s) {
  if (!s.tbox || typeof s.tbox !== 'object') s.tbox = {};
  if (s.sim_number != null) s.tbox.sim_number = s.sim_number;
  s.tbox.engine_req = s.engine_on ? 1 : 0;
  s.tbox.ac_req = s.hvac_on ? 1 : 0;
  return s;
}

function syncDerived(s) {
  return syncTbox(syncClimate(syncEngine(syncDoors(s))));
}

function setTrunk(s, open, moving) {
  s.trunk_open = !!open;
  s.trunk_known = true;
  s.trunk_state = moving || (s.trunk_open ? 'open' : 'closed');
  return s;
}

function climateAllOff(s) {
  s.hvac_on = false; s.ac_on = false; s.auto_on = false; s.defrost_on = false; s.recirc_on = false;
  s.seat_heat_fl = 0; s.seat_heat_fr = 0; s.seat_vent_fl = 0; s.seat_vent_fr = 0; s.steering_heat_on = false;
  return s;
}

/** Применяет истёкшие эффекты (двигатель по minutes, кратковременный свет).
 *  Вызывается при каждом demoApply и при восстановлении сохранённого состояния. */
export function demoExpire(state) {
  if (!state || typeof state !== 'object') return { state };
  const now = Date.now();
  let s = state;
  let message;
  if (s.engine_on && Number(s.engine_run_ends_at) && now >= Number(s.engine_run_ends_at)) {
    const res = _demoApply(s, 'engine.stop', {});
    s = res.state;
    message = res.message;
  }
  if (s.lights_on && Number(s.lights_flash_until) && now >= Number(s.lights_flash_until)) {
    s = cloneState(s);
    s.lights_on = false;
    s.lights_flash_until = 0;
  }
  if (s === state) return { state };
  return { state: syncDerived(s), message };
}

export function demoInitialState() {
  const base = {
    vehicle_id: 'CS75PLUS-DEMO-0001',
    model: 'Changan CS75 Plus 4gen',
    vin: 'LS4DEMO0000000000',
    timestamp: Date.now(),
    updatedAt: Date.now(),
    online: true,
    sleep_mode: false,
    doors_locked: true,
    physical_doors_locked: true,
    doors: { locked: true, driver: -1, passenger: -1, rear: -1, trunk: -1 },
    open_doors: { fl: false, fr: false, rl: false, rr: false, trunk: false, hood: false },
    sim_number: '+7 900 000-00-00',
    trunk_open: false,
    trunk_known: true,
    trunk_state: 'closed',
    windows: { fl: 0, fr: 0, rl: 0, rr: 0 },
    sunroof: 0,
    sunshade: 0,
    engine_on: false,
    ignition_on: false,
    remote_start: false,
    engine_run_minutes: 0,
    engine_run_ends_at: 0,
    engine: { running: 0, ignition: -1, rpm: 0, speed: 0, odometer: 17536 },
    lights_mode: 1,
    lights_on: false,
    lights_known: true,
    lights_flash_until: 0,
    hvac_on: false,
    ac_on: false,
    auto_on: false,
    defrost_on: false,
    recirc_on: false,
    hvac_temp: 22.0,
    hvac_fan: 0,
    climate: { power: -1, ac: -1, temp: 22.0, fan: 0, auto: -1, recirc: -1, defrost: -1, seat_heat_driver: 0, seat_heat_passenger: 0, seat_vent_driver: 0, seat_vent_passenger: 0, steering_heat: 0 },
    cabin_temp: 21.5,
    outside_temp: 14.0,
    seat_heat_fl: 0,
    seat_heat_fr: 0,
    seat_vent_fl: 0,
    seat_vent_fr: 0,
    steering_heat_on: false,
    mirrors_folded: false,
    tpms: { fl_bar: 2.4, fr_bar: 2.4, rl_bar: 2.3, rr_bar: 2.3, fl_temp: 24, fr_temp: 24, rl_temp: 23, rr_temp: 23 },
    odometer_km: 17536,
    fuel_level: 68,
    total_range_km: 512,
    avg_fuel: 8.4,
    gps_valid: true,
    gps_lat: 42.8746,
    gps_lng: 74.5698,
    last_cmd_result: 'Готов к работе',
    sentry_mode_active: false,
    battery_12v_raw: 12.6,
    wifi_ip: '192.168.43.1',
    cellular_ip: '10.74.85.205',
    tbox: { sim_number: '+7 900 000-00-00', engine_req: 0, ac_req: 0 },
    has_sunroof: true,
    has_seat_heat_fl: true,
    has_seat_heat_fr: true,
    has_seat_vent_fl: true,
    has_seat_vent_fr: true,
    has_steering_heat: true,
  };
  const saved = loadDemoState();
  if (!saved) return base;
  return syncDerived(demoExpire(mergeDemoState(base, saved)).state);
}

function msg(text, ok = true) { return { ok, message: text }; }

function _demoApply(state, action, params = {}) {
  const s = cloneState(state);
  s.timestamp = Date.now();
  s.updatedAt = Date.now();
  const p = params || {};

  switch (action) {
    case 'ping':
      return { state: s, ...msg('Связь с автомобилем есть') };
    case 'get_state':
    case 'refresh':
      return { state: s, ...msg('Состояние обновлено') };

    case 'lock':
    case 'doors_lock':
      s.doors_locked = true;
      return { state: s, ...msg('Двери заблокированы') };
    case 'unlock':
    case 'doors_unlock':
      s.doors_locked = false;
      return { state: s, ...msg('Двери разблокированы') };

    case 'trunk':
    case 'trunk_toggle': {
      const open = p.open != null ? !!p.open : !s.trunk_open;
      setTrunk(s, open);
      return { state: s, ...msg(s.trunk_open ? 'Багажник открыт' : 'Багажник закрыт') };
    }
    case 'trunk_open':
      setTrunk(s, true, 'open');
      return { state: s, ...msg('Багажник открыт') };
    case 'trunk_close':
      setTrunk(s, false, 'closed');
      return { state: s, ...msg('Багажник закрыт') };
    case 'trunk_set': {
      const v = String(p.state || p.value || '').toLowerCase();
      if (v === 'opening') { setTrunk(s, true, 'opening'); return { state: s, ...msg('Багажник открывается') }; }
      if (v === 'closing') { setTrunk(s, false, 'closing'); return { state: s, ...msg('Багажник закрывается') }; }
      setTrunk(s, v === 'open' || p.open === true);
      return { state: s, ...msg(s.trunk_open ? 'Багажник открыт' : 'Багажник закрыт') };
    }

    case 'door_open':
    case 'doors_open': {
      const d = String(p.door || p.doors || p.position || 'all');
      if (d === 'trunk') { setTrunk(s, true); return { state: s, ...msg('Багажник открыт') }; }
      if (d === 'all') ['fl', 'fr', 'rl', 'rr'].forEach(k => { s.open_doors[k] = true; });
      else if (s.open_doors[d] != null) s.open_doors[d] = true;
      return { state: s, ...msg('Двери открыты (демо)') };
    }
    case 'door_close':
    case 'doors_close': {
      const d = String(p.door || p.doors || p.position || 'all');
      if (d === 'trunk') { setTrunk(s, false); return { state: s, ...msg('Багажник закрыт') }; }
      if (d === 'all') Object.keys(s.open_doors).forEach(k => { s.open_doors[k] = false; });
      else if (s.open_doors[d] != null) s.open_doors[d] = false;
      return { state: s, ...msg('Двери закрыты (демо)') };
    }

    case 'windows_open':
      s.windows = { fl: 100, fr: 100, rl: 100, rr: 100 };
      return { state: s, ...msg('Окна открыты') };
    case 'windows_close':
      s.windows = { fl: 0, fr: 0, rl: 0, rr: 0 };
      return { state: s, ...msg('Окна закрыты') };
    case 'windows_vent':
      s.windows = { fl: 20, fr: 20, rl: 20, rr: 20 };
      return { state: s, ...msg('Окна приоткрыты для проветривания') };
    case 'window_set': {
      const w = { ...s.windows };
      for (const k of ['fl', 'fr', 'rl', 'rr']) if (p[k] != null) w[k] = Math.max(0, Math.min(100, Number(p[k])));
      if (p.window && p.window !== 'all') {
        const val = p.pct ?? p.pos ?? p.value ?? 0;
        if (w[p.window] != null) w[p.window] = Math.max(0, Math.min(100, Number(val)));
      } else if (p.window === 'all' || p.pct != null || p.pos != null) {
        const val = p.pct ?? p.pos ?? p.value ?? 0;
        for (const k of ['fl', 'fr', 'rl', 'rr']) w[k] = Math.max(0, Math.min(100, Number(val)));
      }
      s.windows = w;
      return { state: s, ...msg('Положение окон изменено') };
    }

    case 'engine.start':
    case 'engine_start': {
      if (s.fuel_level < 10) return { state: s, ok: false, message: 'Мало топлива для запуска' };
      const minutes = Math.max(1, Math.min(30, Number(p.minutes || p.run_time || 10)));
      s.engine_on = true; s.ignition_on = true; s.remote_start = true;
      s.engine_run_minutes = minutes;
      s.engine_run_ends_at = Date.now() + minutes * 60000;
      return { state: s, ...msg(`Двигатель запущен (${minutes} мин)`) };
    }
    case 'engine.stop':
    case 'engine_stop':
      s.engine_on = false; s.ignition_on = false; s.remote_start = false;
      s.engine_run_minutes = 0; s.engine_run_ends_at = 0;
      climateAllOff(s);
      return { state: s, ...msg('Двигатель остановлен') };

    case 'climate_power': {
      s.hvac_on = p.power != null ? !!p.power : p.on != null ? !!p.on : !s.hvac_on;
      if (!s.hvac_on) climateAllOff(s);
      return { state: s, ...msg(s.hvac_on ? 'Климат включён' : 'Климат выключен') };
    }
    case 'climate.on': s.hvac_on = true; return { state: s, ...msg('Климат включён') };
    case 'climate.off': climateAllOff(s); return { state: s, ...msg('Климат выключен') };
    case 'climate_set_temp':
    case 'climate.temp': {
      const t = Number(p.temp ?? p.value ?? 22);
      s.hvac_temp = Math.max(17.5, Math.min(32.5, t));
      s.hvac_on = true;
      return { state: s, ...msg(`Температура ${s.hvac_temp.toFixed(1)} °C` ) };
    }
    case 'climate_fan':
    case 'climate.fan':
      s.hvac_fan = Math.max(1, Math.min(8, Number(p.fan ?? p.level ?? p.speed ?? p.value ?? 3)));
      s.hvac_on = true;
      return { state: s, ...msg(`Вентилятор: ${s.hvac_fan}` ) };
    case 'climate_ac': s.ac_on = p.on != null ? !!p.on : !s.ac_on; if (s.ac_on) s.hvac_on = true; return { state: s, ...msg(s.ac_on ? 'Кондиционер включён' : 'Кондиционер выключен') };
    case 'climate_auto': s.auto_on = p.on != null ? !!p.on : !s.auto_on; if (s.auto_on) s.hvac_on = true; return { state: s, ...msg(s.auto_on ? 'Авторежим включён' : 'Авторежим выключен') };
    case 'climate_defrost': s.defrost_on = p.defrost != null ? !!p.defrost : p.on != null ? !!p.on : !s.defrost_on; if (s.defrost_on) s.hvac_on = true; return { state: s, ...msg(s.defrost_on ? 'Обдув лобового включён' : 'Обдув лобового выключен') };
    case 'climate_recirc': s.recirc_on = p.recirc != null ? !!p.recirc : p.on != null ? !!p.on : !s.recirc_on; if (s.recirc_on) s.hvac_on = true; return { state: s, ...msg(s.recirc_on ? 'Рециркуляция включена' : 'Рециркуляция выключена') };
    case 'climate_airflow_mode': s.airflow_mode = Number(p.mode ?? 1); return { state: s, ...msg('Направление обдува изменено') };
    case 'climate.defrost': s.defrost_on = true; s.hvac_on = true; return { state: s, ...msg('Обдув лобового включён') };
    case 'climate.quick':
    case 'climate_preset': {
      const mode = p.mode || 'warm';
      s.hvac_on = true;
      s.hvac_temp = mode === 'cool' ? 18.0 : 26.0;
      s.ac_on = mode === 'cool';
      s.defrost_on = mode === 'warm' || mode === 'heat' || mode === 'defrost';
      return { state: s, ...msg(mode === 'cool' ? 'Быстрое охлаждение включено' : 'Быстрый прогрев включён') };
    }
    case 'climate.allOff':
      climateAllOff(s);
      return { state: s, ...msg('Все функции климата выключены') };

    case 'seat_heat_fl':
    case 'seat_heat_fr': {
      const k = action.endsWith('_fr') ? 'seat_heat_fr' : 'seat_heat_fl';
      s[k] = Math.max(0, Math.min(3, Number(p.level ?? p.value ?? 0)));
      return { state: s, ...msg(`${k.endsWith('fr') ? 'Правое' : 'Левое'} сиденье: подогрев ${s[k]}`) };
    }
    case 'seat_vent_fl':
    case 'seat_vent_fr': {
      const k = action.endsWith('_fr') ? 'seat_vent_fr' : 'seat_vent_fl';
      s[k] = Math.max(0, Math.min(3, Number(p.level ?? p.value ?? 0)));
      return { state: s, ...msg(`${k.endsWith('fr') ? 'Правое' : 'Левое'} сиденье: вентиляция ${s[k]}`) };
    }
    case 'steering_heat':
      s.steering_heat_on = p.on != null ? !!p.on : !s.steering_heat_on;
      return { state: s, ...msg(s.steering_heat_on ? 'Обогрев руля включён' : 'Обогрев руля выключен') };

    case 'sunroof_set':
      s.sunroof = Math.max(0, Math.min(100, Number(p.pos ?? p.pct ?? p.value ?? 0)));
      return { state: s, ...msg(s.sunroof ? `Люк открыт на ${s.sunroof}%` : 'Люк закрыт') };
    case 'sunshade_set':
      s.sunshade = Math.max(0, Math.min(100, Number(p.value ?? p.pos ?? 0)));
      return { state: s, ...msg('Шторка люка изменена') };

    case 'find_car':
    case 'search':
      s.last_cmd_result = 'Автомобиль сигналит и мигает фарами';
      return { state: s, ...msg('Автомобиль сигналит и мигает фарами') };
    case 'lights_flash':
    case 'lights_honk':
    case 'horn_beep':
      s.lights_on = true;
      s.lights_known = true;
      s.lights_flash_until = Date.now() + 1500;
      return { state: s, ...msg('Свет и звуковой сигнал включены') };
    case 'lights_on': s.lights_on = true; s.lights_known = true; s.lights_flash_until = 0; return { state: s, ...msg('Фары включены') };
    case 'lights_off': s.lights_on = false; s.lights_known = true; s.lights_flash_until = 0; return { state: s, ...msg('Фары выключены') };
    case 'mirrors_fold':
      s.mirrors_folded = p.fold != null ? !!p.fold : !s.mirrors_folded;
      return { state: s, ...msg(s.mirrors_folded ? 'Зеркала сложены' : 'Зеркала раскрыты') };

    case 'wake_hu':
      return { state: s, ...msg('ДЕМО: ГУ разбужено') };
    case 'diag':
      return { state: s, ok: true, message: 'Диагностика (демо)', sim_number: s.sim_number,
        diag: { ok: true, app: 'changan-hu', sim_number: s.sim_number, demo: true } };
    case 'root_exec':
    case 'term': {
      const cmd = String(p.cmd || '');
      return { state: s, ok: true, rc: 0, route: 'demo', message: 'root_exec ok (демо)',
        output: 'uid=0(root) (демо)\n$ ' + cmd } ;
    }
    case 'ota_update':
    case 'ota':
      return { state: s, ok: true, status: 'accepted', message: 'OTA: демо-режим (скачивание не требуется)' };
    case 'ota_status':
      return { state: s, ok: true, status: 'idle', state_text: 'idle', message: 'OTA не запускалась (демо)',
        log: 'ДЕМО: OTA-обновление отключено в демо-режиме' };
    case 'camera_quad':
      return { state: s, ok: true, confirmed: true, demo: true, message: 'ДЕМО: 4 вида' };
    case 'camera_snap':
    case 'cam_remote_probe':
      return { state: s, ok: false, error: 'demo_camera', message: 'Камера в демо-режиме недоступна' };
    case 'climate_schedule_set':
      return { state: s, ...msg('Расписание сохранено') };
    case 'sentry_mode_toggle':
      s.sentry_mode_active = !s.sentry_mode_active;
      return { state: s, ...msg(s.sentry_mode_active ? 'Охранный режим включён' : 'Охранный режим выключен') };
    case 'sentry_mode':
      s.sentry_mode_active = p.on != null ? !!p.on : !s.sentry_mode_active;
      return { state: s, ...msg(s.sentry_mode_active ? 'Охранный режим включён' : 'Охранный режим выключен') };
    case 'set_sim_number':
    case 'sim_number':
      s.sim_number = String(p.number ?? p.value ?? p.sim_number ?? '').trim();
      return { state: s, ...msg(s.sim_number ? 'Номер SIM сохранён (демо)' : 'Номер SIM очищен (демо)') };

    default:
      return { state: s, ...msg('Команда принята (демо)') };
  }
}

/** Публичная обёртка: применяет истёкшие эффекты, синхронизирует поля и сохраняет демо-состояние. */
export function demoApply(state, action, params = {}) {
  const res = _demoApply(demoExpire(state).state, action, params);
  const out = { ...res, state: syncDerived(res.state) };
  saveDemoState(out.state);
  return out;
}

export function demoStateSummary(s) {
  return {
    locked: !!s.doors_locked,
    engine: !!s.engine_on,
    climate: !!s.hvac_on,
    trunk: !!s.trunk_open,
    trunkState: s.trunk_state,
    openDoors: s.open_doors,
    windows: s.windows,
  };
}
