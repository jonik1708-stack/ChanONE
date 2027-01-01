/* ChanONE 5.75 — выбор цвета кузова и темы салона (телефон/PWA).
 *
 * Данные палитры: cs75_color_palette.json (7 цветов кузова, 6 тем салона),
 * зоны салона: cs75_interior_material_zones.json (15 зон x 6 тем).
 * Кузов: материал c928_car_paint (9 мешей), перекраска в car3d.js без GLB.
 * Салон: 4 атласа GLB (c928_ip/seat/door_inside/nvh) перекрашиваются по
 * UV-маскам в canvas (recolorAtlas); пол и руль вне масок (всегда чёрные),
 * экран/хром защищены protect-прямоугольниками и пиксельной защитой.
 * Дефолт curtain_night_black = исходный GLB-салон без перекраски (1:1 5.74).
 * GLB не меняется. Модуль без зависимостей от three/DOM в данных (кроме canvas).
 */
export const COLOR_STORAGE_KEY = 'chanone_car_color_v1';
export const ATLAS_MASK_VERSION = 1;
export const DEFAULT_CAR_COLOR = Object.freeze({ v: 1, body: 'crystal_white', interior: 'curtain_night_black' });
export const FIXED_BLACK_ZONES = Object.freeze(['floor', 'steering_wheel']);
export const ATLAS_BY_MATERIAL = Object.freeze({
  c928_ip: 'ip',
  c928_seat: 'seat',
  c928_door_inside: 'door',
  c928_nvh: 'nvh',
});
export const ATLAS_REF_LUM = Object.freeze({ ip: 0.14, seat: 0.13, door: 0.14, nvh: 0.12 });
export const ATLAS_GAMMA = 0.8;
export const ATLAS_MOD_MIN = 0.35;
export const ATLAS_MOD_MAX = 1.35;
export const BODY_COLORS = [
  {
    "id": "crystal_white",
    "name": "Кристальный белый",
    "short": "Белый",
    "hex": "#F8FAFC",
    "paint": {
      "metalness": 0.0,
      "roughness": 0.6,
      "gain": 1.0,
      "tint": [
        1.0,
        1.005,
        1.015
      ]
    }
  },
  {
    "id": "noble_black",
    "name": "Глубокий чёрный",
    "short": "Чёрный",
    "hex": "#0F172A",
    "paint": {
      "metalness": 0.2,
      "roughness": 0.4,
      "gain": 1.2
    }
  },
  {
    "id": "atomic_grey",
    "name": "Атомный серый",
    "short": "Атомный",
    "hex": "#94A3B8",
    "paint": {
      "metalness": 0.1,
      "roughness": 0.42,
      "gain": 1.1
    }
  },
  {
    "id": "andes_grey",
    "name": "Горный серый",
    "short": "Графит",
    "hex": "#475569",
    "paint": {
      "metalness": 0.18,
      "roughness": 0.4,
      "gain": 1.15
    }
  },
  {
    "id": "sky_blue",
    "name": "Воздушный голубой",
    "short": "Голубой",
    "hex": "#93C5FD",
    "paint": {
      "metalness": 0.12,
      "roughness": 0.4,
      "gain": 1.1
    }
  },
  {
    "id": "nebula_glow",
    "name": "Песочный хром",
    "short": "Песочный",
    "hex": "#D6C7B2",
    "paint": {
      "metalness": 0.15,
      "roughness": 0.38,
      "gain": 1.08
    }
  },
  {
    "id": "moonlight_silver",
    "name": "Лунно-серебристый",
    "short": "Серебро",
    "hex": "#CBD5E1",
    "paint": {
      "metalness": 0.18,
      "roughness": 0.36,
      "gain": 1.08
    }
  }
];
export const INTERIOR_THEMES = [
  {
    "id": "curtain_night_black",
    "name": "Чёрный (暮夜黑 / Curtain Night Black)",
    "short": "Чёрный",
    "swatch": "#1E293B",
    "zones": {
      "floor": "#101214",
      "steering_wheel": "#14161A",
      "seats_center": "#1E293B",
      "seats_bolster": "#14171C",
      "seats_stitch": "#C2410C",
      "dash_top": "#14171C",
      "dash_lower": "#1E2229",
      "dash_decor": "#3A3735",
      "door_upper": "#16191E",
      "door_insert": "#232830",
      "armrest": "#1D2128",
      "console": "#1B1F26",
      "headliner": "#16181D",
      "pillars": "#1B1E24",
      "accents": "#C2410C"
    },
    "swatchPair": [
      "#1E293B",
      "#14171C"
    ]
  },
  {
    "id": "mystery_red",
    "name": "Таинственный красный (神秘红 / Mystery Red)",
    "short": "Красный",
    "swatch": "#7F1D1D",
    "zones": {
      "floor": "#101214",
      "steering_wheel": "#14161A",
      "seats_center": "#7F1D1D",
      "seats_bolster": "#17191E",
      "seats_stitch": "#B04242",
      "dash_top": "#14161C",
      "dash_lower": "#1A1C22",
      "dash_decor": "#44352F",
      "door_upper": "#15171C",
      "door_insert": "#7F1D1D",
      "armrest": "#1B1D23",
      "console": "#1B1D23",
      "headliner": "#1C1F25",
      "pillars": "#202329",
      "accents": "#A82A2A"
    },
    "swatchPair": [
      "#7F1D1D",
      "#17191E"
    ]
  },
  {
    "id": "smoke_wave_brown",
    "name": "Дымчато-коричневый (烟波棕 / Smoke Wave Brown)",
    "short": "Коричневый",
    "swatch": "#5C4033",
    "zones": {
      "floor": "#101214",
      "steering_wheel": "#14161A",
      "seats_center": "#5C4033",
      "seats_bolster": "#1A1C20",
      "seats_stitch": "#8A6A55",
      "dash_top": "#14171C",
      "dash_lower": "#1C1E22",
      "dash_decor": "#4A3A2E",
      "door_upper": "#15171C",
      "door_insert": "#5C4033",
      "armrest": "#4E372C",
      "console": "#5C4033",
      "headliner": "#1E2024",
      "pillars": "#22252A",
      "accents": "#2A2C31"
    },
    "swatchPair": [
      "#5C4033",
      "#1A1C20"
    ]
  },
  {
    "id": "heat_wave_orange",
    "name": "Ярко-оранжевый (热浪橙 / Heat Wave Orange)",
    "short": "Оранжевый",
    "swatch": "#C2410C",
    "zones": {
      "floor": "#101214",
      "steering_wheel": "#14161A",
      "seats_center": "#C2410C",
      "seats_bolster": "#17191D",
      "seats_stitch": "#1A1C20",
      "dash_top": "#14171C",
      "dash_lower": "#1B1D22",
      "dash_decor": "#3E342D",
      "door_upper": "#15171C",
      "door_insert": "#C2410C",
      "armrest": "#A6370B",
      "console": "#1B1D22",
      "headliner": "#1D1F24",
      "pillars": "#21242A",
      "accents": "#1A1C20"
    },
    "swatchPair": [
      "#C2410C",
      "#17191D"
    ]
  },
  {
    "id": "smoky_ink_grey",
    "name": "Дымчато-серый (烟墨灰 / Smoky Ink Grey)",
    "short": "Серый",
    "swatch": "#64748B",
    "zones": {
      "floor": "#101214",
      "steering_wheel": "#14161A",
      "seats_center": "#64748B",
      "seats_bolster": "#222732",
      "seats_stitch": "#94A3B8",
      "dash_top": "#14161C",
      "dash_lower": "#262B36",
      "dash_decor": "#3C414B",
      "door_upper": "#171A20",
      "door_insert": "#64748B",
      "armrest": "#2A303C",
      "console": "#20242D",
      "headliner": "#1F232B",
      "pillars": "#23272F",
      "accents": "#94A3B8"
    },
    "swatchPair": [
      "#64748B",
      "#222732"
    ]
  },
  {
    "id": "snowy_green_mountains",
    "name": "Туманные горы (慕雪青山 / Snowy Green Mountains)",
    "short": "Бирюза",
    "swatch": "#99F6E4",
    "zones": {
      "floor": "#101214",
      "steering_wheel": "#14161A",
      "seats_center": "#F0E8DA",
      "seats_bolster": "#8FB8B5",
      "seats_stitch": "#5E8E93",
      "dash_top": "#232B33",
      "dash_lower": "#EFE7D9",
      "dash_decor": "#CDBBA0",
      "door_upper": "#232A31",
      "door_insert": "#8FB8B5",
      "armrest": "#E6DDCE",
      "console": "#E8E0D2",
      "headliner": "#F2EEE6",
      "pillars": "#EDE8DF",
      "accents": "#99F6E4"
    },
    "swatchPair": [
      "#F0E8DA",
      "#8FB8B5"
    ]
  }
];
// Упорядоченные UV-маски: protect-прямоугольники идут первыми, матчинг «первый подходящий».
export const ATLAS_MASKS = {
  "ip": [
    {
      "u0": 0.81,
      "v0": 0.0,
      "u1": 1.0,
      "v1": 0.53,
      "protect": true,
      "name": "screens"
    },
    {
      "u0": 0.005,
      "v0": 0.48,
      "u1": 0.085,
      "v1": 0.98,
      "protect": true,
      "name": "steering_wheel_rim"
    },
    {
      "u0": 0.69,
      "v0": 0.54,
      "u1": 0.83,
      "v1": 0.76,
      "protect": true,
      "name": "steering_wheel_hub"
    },
    {
      "u0": 0.82,
      "v0": 0.53,
      "u1": 1.0,
      "v1": 1.0,
      "protect": true,
      "name": "steering_column"
    },
    {
      "u0": 0.005,
      "v0": 0.0,
      "u1": 0.67,
      "v1": 0.33,
      "zone": "dash_top"
    },
    {
      "u0": 0.005,
      "v0": 0.33,
      "u1": 0.67,
      "v1": 0.61,
      "zone": "dash_lower"
    },
    {
      "u0": 0.08,
      "v0": 0.61,
      "u1": 0.6,
      "v1": 0.84,
      "zone": "console"
    },
    {
      "u0": 0.655,
      "v0": 0.3,
      "u1": 0.82,
      "v1": 0.56,
      "zone": "console"
    },
    {
      "u0": 0.75,
      "v0": 0.73,
      "u1": 0.85,
      "v1": 0.995,
      "zone": "armrest"
    }
  ],
  "seat": [
    {
      "u0": 0.672,
      "v0": 0.25,
      "u1": 0.872,
      "v1": 0.452,
      "zone": "seats_center"
    },
    {
      "u0": 0.672,
      "v0": 0.555,
      "u1": 0.872,
      "v1": 0.68,
      "zone": "seats_center"
    },
    {
      "u0": 0.118,
      "v0": 0.735,
      "u1": 0.22,
      "v1": 0.935,
      "zone": "seats_center"
    },
    {
      "u0": 0.4,
      "v0": 0.07,
      "u1": 0.52,
      "v1": 0.335,
      "zone": "seats_center"
    },
    {
      "u0": 0.05,
      "v0": 0.495,
      "u1": 0.212,
      "v1": 0.655,
      "zone": "seats_center"
    },
    {
      "u0": 0.362,
      "v0": 0.495,
      "u1": 0.54,
      "v1": 0.655,
      "zone": "seats_center"
    },
    {
      "u0": 0.59,
      "v0": 0.085,
      "u1": 0.985,
      "v1": 0.52,
      "zone": "seats_bolster"
    },
    {
      "u0": 0.58,
      "v0": 0.52,
      "u1": 0.99,
      "v1": 0.76,
      "zone": "seats_bolster"
    },
    {
      "u0": 0.086,
      "v0": 0.712,
      "u1": 0.253,
      "v1": 0.991,
      "zone": "seats_bolster"
    },
    {
      "u0": 0.29,
      "v0": 0.05,
      "u1": 0.575,
      "v1": 0.36,
      "zone": "seats_bolster"
    },
    {
      "u0": 0.01,
      "v0": 0.36,
      "u1": 0.575,
      "v1": 0.69,
      "zone": "seats_bolster"
    },
    {
      "u0": 0.335,
      "v0": 0.69,
      "u1": 0.48,
      "v1": 0.885,
      "zone": "seats_bolster"
    },
    {
      "u0": 0.48,
      "v0": 0.69,
      "u1": 0.605,
      "v1": 0.885,
      "zone": "seats_bolster"
    },
    {
      "u0": 0.01,
      "v0": 0.06,
      "u1": 0.28,
      "v1": 0.35,
      "zone": "seats_bolster"
    }
  ],
  "door": [
    {
      "u0": 0.0,
      "v0": 0.235,
      "u1": 0.475,
      "v1": 0.38,
      "zone": "door_upper"
    },
    {
      "u0": 0.5,
      "v0": 0.22,
      "u1": 1.0,
      "v1": 0.38,
      "zone": "door_upper"
    },
    {
      "u0": 0.0,
      "v0": 0.38,
      "u1": 0.475,
      "v1": 0.455,
      "zone": "door_insert"
    },
    {
      "u0": 0.5,
      "v0": 0.38,
      "u1": 1.0,
      "v1": 0.455,
      "zone": "door_insert"
    }
  ],
  "nvh": [
    {
      "u0": 0.4,
      "v0": 0.02,
      "u1": 0.665,
      "v1": 0.4,
      "protect": true,
      "name": "floor"
    },
    {
      "u0": 0.3,
      "v0": 0.4,
      "u1": 0.67,
      "v1": 1.0,
      "protect": true,
      "name": "floor_lower"
    },
    {
      "u0": 0.0,
      "v0": 0.7,
      "u1": 0.4,
      "v1": 1.0,
      "protect": true,
      "name": "floor_left"
    },
    {
      "u0": 0.0,
      "v0": 0.72,
      "u1": 0.3,
      "v1": 1.0,
      "protect": true,
      "name": "trunk_floor"
    },
    {
      "u0": 0.095,
      "v0": 0.13,
      "u1": 0.265,
      "v1": 0.415,
      "protect": true,
      "name": "dome_lamp"
    },
    {
      "u0": 0.005,
      "v0": 0.005,
      "u1": 0.355,
      "v1": 0.71,
      "zone": "headliner"
    },
    {
      "u0": 0.665,
      "v0": 0.02,
      "u1": 1.0,
      "v1": 0.4,
      "zone": "pillars"
    },
    {
      "u0": 0.36,
      "v0": 0.4,
      "u1": 1.0,
      "v1": 1.0,
      "zone": "pillars"
    }
  ]
};

const BODY_BY_ID = new Map(BODY_COLORS.map(b => [b.id, b]));
const THEME_BY_ID = new Map(INTERIOR_THEMES.map(t => [t.id, t]));

export function getBodyColor(id) {
  return BODY_BY_ID.get(String(id || '')) || BODY_BY_ID.get(DEFAULT_CAR_COLOR.body);
}

export function getInteriorTheme(id) {
  return THEME_BY_ID.get(String(id || '')) || THEME_BY_ID.get(DEFAULT_CAR_COLOR.interior);
}

/** Нормализация состояния цвета: только v=1 и известные id, иначе дефолт. */
export function normalizeCarColor(obj) {
  const o = obj && typeof obj === 'object' && !Array.isArray(obj) ? obj : {};
  const v = Number(o.v);
  if (v !== 1) return { ...DEFAULT_CAR_COLOR };
  const body = typeof o.body === 'string' && BODY_BY_ID.has(o.body) ? o.body : DEFAULT_CAR_COLOR.body;
  const interior = typeof o.interior === 'string' && THEME_BY_ID.has(o.interior) ? o.interior : DEFAULT_CAR_COLOR.interior;
  return { v: 1, body, interior };
}

export function loadCarColor(storage) {
  try {
    const s = storage || (typeof localStorage !== 'undefined' ? localStorage : null);
    if (!s) return { ...DEFAULT_CAR_COLOR };
    const raw = s.getItem(COLOR_STORAGE_KEY);
    if (!raw) return { ...DEFAULT_CAR_COLOR };
    return normalizeCarColor(JSON.parse(raw));
  } catch {
    return { ...DEFAULT_CAR_COLOR };
  }
}

export function saveCarColor(state, storage) {
  const norm = normalizeCarColor(state);
  try {
    const s = storage || (typeof localStorage !== 'undefined' ? localStorage : null);
    if (s) s.setItem(COLOR_STORAGE_KEY, JSON.stringify(norm));
  } catch { /* storage unavailable: state stays in memory */ }
  return norm;
}

/** Чистая функция: зона UV-точки атласа (protect/вне масок → null). */
export function resolveZone(atlasKey, u, v) {
  const list = ATLAS_MASKS[atlasKey];
  if (!list) return null;
  if (!(u >= 0 && u <= 1 && v >= 0 && v <= 1)) return null;
  for (const r of list) {
    if (u >= r.u0 && u <= r.u1 && v >= r.v0 && v <= r.v1) {
      return r.protect ? null : (r.zone || null);
    }
  }
  return null;
}

export function hexToLinear(hex) {
  const m = /^#?([0-9a-f]{6})$/i.exec(String(hex || '').trim());
  if (!m) return [0, 0, 0];
  const n = parseInt(m[1], 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255].map(c => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
}

export function linearToSrgbByte(x) {
  const c = Math.max(0, Math.min(1, Number(x) || 0));
  const s = c <= 0.0031308 ? c * 12.92 : 1.055 * Math.pow(c, 1 / 2.4) - 0.055;
  return Math.max(0, Math.min(255, Math.round(s * 255)));
}

/** Пиксельная перекраска: сохраняет светотень атласа, не трогает цветной UI/хром. */
export function recolorPixel(r, g, b, zoneHex, atlasKey) {
  const rr = Number(r) || 0, gg = Number(g) || 0, bb = Number(b) || 0;
  const maxc = Math.max(rr, gg, bb);
  const minc = Math.min(rr, gg, bb);
  const sat = maxc > 0 ? (maxc - minc) / maxc : 0;
  if (sat > 0.18 || maxc / 255 > 0.72) return [rr, gg, bb];
  const ref = ATLAS_REF_LUM[atlasKey] || 0.14;
  const lum = maxc / 255;
  const mod = Math.max(ATLAS_MOD_MIN, Math.min(ATLAS_MOD_MAX, Math.pow(Math.max(lum, 0.001) / ref, ATLAS_GAMMA)));
  const lin = hexToLinear(zoneHex);
  return lin.map(v => linearToSrgbByte(v * mod));
}

const _atlasCache = new Map();
export function clearAtlasCache() { _atlasCache.clear(); }
export function _atlasCacheSize() { return _atlasCache.size; }

/** Перекрасить атлас (ImageBitmap/HTMLImageElement) в canvas по маскам темы. */
export function recolorAtlas(image, atlasKey, themeOrId) {
  try {
    if (typeof document === 'undefined' || !image || !ATLAS_MASKS[atlasKey]) return null;
    const theme = typeof themeOrId === 'string' ? (THEME_BY_ID.get(themeOrId) || null) : themeOrId;
    if (!theme || !theme.zones || theme.id === DEFAULT_CAR_COLOR.interior) return null;
    const key = atlasKey + '|' + theme.id + '|' + ATLAS_MASK_VERSION;
    if (_atlasCache.has(key)) {
      const hit = _atlasCache.get(key);
      _atlasCache.delete(key); _atlasCache.set(key, hit);
      return { canvas: hit, width: hit.width, height: hit.height };
    }
    const w = Number(image.width || image.videoWidth || 0);
    const h = Number(image.height || image.videoHeight || 0);
    if (!(w > 0 && h > 0)) return null;
    const canvas = document.createElement('canvas');
    canvas.width = w; canvas.height = h;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) return null;
    ctx.drawImage(image, 0, 0, w, h);
    const img = ctx.getImageData(0, 0, w, h);
    const d = img.data;
    for (let y = 0; y < h; y++) {
      const v = (y + 0.5) / h;
      for (let x = 0; x < w; x++) {
        const u = (x + 0.5) / w;
        const zone = resolveZone(atlasKey, u, v);
        if (!zone) continue;
        const hex = theme.zones[zone];
        if (!hex) continue;
        const i = (y * w + x) * 4;
        const out = recolorPixel(d[i], d[i + 1], d[i + 2], hex, atlasKey);
        d[i] = out[0]; d[i + 1] = out[1]; d[i + 2] = out[2];
      }
    }
    ctx.putImageData(img, 0, 0);
    _atlasCache.set(key, canvas);
    while (_atlasCache.size > 8) {
      const oldest = _atlasCache.keys().next().value;
      _atlasCache.delete(oldest);
    }
    return { canvas, width: w, height: h };
  } catch {
    return null;
  }
}

/** Двухцветный градиент для кружка-превью салона. */
export function interiorSwatchCss(themeOrId) {
  const t = typeof themeOrId === 'string' ? getInteriorTheme(themeOrId) : (themeOrId || getInteriorTheme());
  const pair = Array.isArray(t.swatchPair) ? t.swatchPair : [t.zones.seats_center, t.zones.seats_bolster];
  return 'linear-gradient(135deg,' + pair[0] + ' 0 55%,' + pair[1] + ' 55% 100%)';
}
