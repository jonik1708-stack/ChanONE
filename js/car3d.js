/* ChanONE 5.69 — «3D-авто»: интерактивный просмотр модели CS75 Plus (C928 AVM v12).
 *
 * Модуль загружается ЛЕНИВО (dynamic import из app.js) только при открытии
 * экрана 3D. three.js и GLTFLoader лежат локально в js/vendor/three/ —
 * никаких внешних запросов и CDN, работает офлайн (PWA и WebView APK).
 *
 * Модель: assets/car3d/cs75plus_cluster_car.glb — C928 AVM v12 (оригинальный
 * CS75 Plus 2025 из прошивки ГУ: кузов, салон, панели дверей, багажник,
 * моторный отсек, 15 glow-узлов; 14 анимаций). Оси: +Y вверх, перед −Z,
 * лево −X. 5.64: серая заглушка салона убрана (в C928 её нет).
 * 5.68: интеграция C928 — окна дверей 4DLF_P2_glass / 2DRF_P2_galss /
 * 5DLR_P2_glass / 3DRR_P2_galss, заднее стекло 6TK_P2_glass (под
 * pivot_trunk), готовые пивоты зеркал pivot_mirror_l/r (складывание ±38°),
 * гало на 15 штатных glow-узлах C928. Стёкла C928 уже прозрачные
 * (c928_glass_windshield / c928_glass_sides) — свои материалы им не
 * навязываем; вырезание крыши/лобового и процедурный люк старой модели
 * отключены (в C928 панорама и стёкла — часть оригинальной геометрии).
 * 5.69 (C928 AVM v12): панорама разделена на подвижную панель люка
 * 1M_P2_glass_sunroof под пивотом pivot_sunroof (сдвиг назад +0.70 м,
 * подъём +0.05 м, наклон 1.5°; material c928_glass_roof) и фиксированное
 * заднее стекло 1M_P2_glass_t; стёкла/панорама темнее (c928_glass_roof,
 * c928_glass_windshield 0.56, c928_glass_sides 0.40). Люк открывается по
 * state.sunroof (0..100%) через pivot_sunroof в updateCarExtras.
 * Анимации через THREE.AnimationMixer: открытие — play вперёд, закрытие —
 * reverse (timeScale < 0) с текущей позиции, LoopOnce + clampWhenFinished
 * (поза удерживается), поворотники — LoopRepeat (мигают, пока включены).
 * Составные клипы doors_open / open_all разложены на независимые каналы
 * (по одному действию на узел), чтобы анимации не конфликтовали в микшере.
 */
import * as THREE from './vendor/three/three.module.min.js';
import { GLTFLoader } from './vendor/three/GLTFLoader.js';
import { loadCarColor, saveCarColor, normalizeCarColor, getBodyColor, getInteriorTheme, BODY_COLORS, INTERIOR_THEMES, ATLAS_BY_MATERIAL, recolorAtlas, interiorSwatchCss, COLOR_STORAGE_KEY, DEFAULT_CAR_COLOR, ATLAS_MASK_VERSION } from './car_colors.js';

const MODEL_URL = new URL('../assets/car3d/cs75plus_cluster_car.glb', import.meta.url).href;

const VIEW_DEFAULT = { theta: -Math.PI + 0.62, phi: 1.24, zoom: 1 };
const PHI_MIN = 0.35;
const PHI_MAX = 1.52;
const ZOOM_MIN = 0.5;
const ZOOM_MAX = 1.65;

// Каналы анимации: один клип = одно действие = один набор узлов (без пересечений).
const CHANNEL_DEFS = {
  doorFL: { kind: 'move', clip: 'door_fl_open' },
  doorFR: { kind: 'move', clip: 'door_fr_open' },
  doorRL: { kind: 'move', clip: 'door_rl_open' },
  doorRR: { kind: 'move', clip: 'door_rr_open' },
  hood: { kind: 'move', clip: 'hood_open' },
  trunk: { kind: 'move', clip: 'trunk_open' },
  headlights: { kind: 'light', clip: 'headlights_on' },
  // lights_on = фары + габариты + подсветка логотипа; габариты/логотип — отдельный канал.
  marker: { kind: 'light', from: 'lights_on', exclude: /^glow_headlight/ },
  brake: { kind: 'light', clip: 'brake_on' },
  fog: { kind: 'light', clip: 'fog_rear_on' },
  turnLeft: { kind: 'blink', clip: 'turn_left_blink' },
  turnRight: { kind: 'blink', clip: 'turn_right_blink' },
};

const DOOR_KEYS = ['doorFL', 'doorFR', 'doorRL', 'doorRR'];
const ALL_KEYS = ['doorFL', 'doorFR', 'doorRL', 'doorRR', 'hood', 'trunk'];

// Длительности составных клипов из GLB (doors_open 1.2 с, open_all 1.4 с).
const DOORS_ALL_SEC = 1.2;
const OPEN_ALL_SEC = 1.4;

// 5.64: процедурная серая заглушка салона/моторного отсека/багажника
// удалена — в модели 3,36 МБ есть настоящий салон, панели дверей,
// багажник и моторный отсек; заглушка больше не нужна.

/* ======================================================================
 * 5.68–5.69 — окна, люк, заднее стекло, зеркала и гало фонарей C928 AVM v12
 * (общее для hero на Главной и вкладки «3D-авто»).
 * ====================================================================== */
// Стёкла дверей — отдельные прозрачные меши C928 (дети pivot_door_*),
// опускаются вниз по Y на высоту стекла (0% — закрыто, 100% — в двери).
// Имена как в GLB, включая опечатку galss у переднего правого и заднего правого.
const WINDOW_NODES = {
  fl: '4DLF_P2_glass',
  fr: '2DRF_P2_galss',
  rl: '5DLR_P2_glass',
  rr: '3DRR_P2_galss',
};
// Заднее стекло крышки багажника C928 (6TK_P2_glass) уже лежит под
// pivot_trunk и едет вместе с крышкой; проверка/переподвес — на всякий случай.
const REAR_GLASS_NODE = '6TK_P2_glass';
const REAR_GLASS_PARENT = 'pivot_trunk';
// Зеркала C928 — готовые пивоты pivot_mirror_l/r (дети pivot_door_fl/fr) с
// корпусом и повторителем; новых групп не создаём, только складываем по Y.
const MIRROR_PIVOTS = [
  { side: 'l', node: 'pivot_mirror_l', sign: 1 },
  { side: 'r', node: 'pivot_mirror_r', sign: -1 },
];
const MIRROR_FOLD_DEG = 38; // складывание зеркал C928: левое +38°, правое −38°
// 5.69: люк C928 v12 — подвижная панель 1M_P2_glass_sunroof под пивотом
// pivot_sunroof (передняя кромка панели по центру, в покое y=1.68, z=−0.1671).
// Сдвиг назад +0.70 м, подъём +0.05 м, наклон 1.5° (рад: updateCarExtras
// пишет rotation.x = -tilt*cur; зазор над крышей по траектории +4.3 мм).
const ROOF_PIVOT_NAME = 'pivot_sunroof';
const ROOF_SLIDE = 0.70;
const ROOF_RAISE = 0.05;
const ROOF_TILT = 1.5 * Math.PI / 180;
const CAR_ANIM_RATE = 6;      // сглаживание окон/зеркал/люка, 1/с
const HIGH_BEAM_BOOST = 1.4;  // дальний свет: ярче эмиссия фар
const HEADLIGHT_SOFT_LEVEL = 0.2; // ДХО/габариты/двигатель — мягче ближнего (1.0)
const _haloV = new THREE.Vector3(); // временный вектор для гало фонарей
// 5.68: мягкое гало (bloom-подобный спрайт) только на штатных glow-элементах
// C928 (15 узлов: фары, задние габариты/фонари крышки, стопы, поворотники,
// задний ПТФ). Спрайт виден ровно настолько, насколько раскрыт штатный
// glow-узел (анимация scale 0.0001→1), и следует за своим фонарём.
const HALO_SPEC = [
  { node: 'glow_headlight_l', color: 0xcfe2ff, opacity: 0.46, k: 1.45, min: 0.46, max: 0.66, level: true },
  { node: 'glow_headlight_r', color: 0xcfe2ff, opacity: 0.46, k: 1.45, min: 0.46, max: 0.66, level: true },
  { node: 'glow_tail_l', color: 0xff5a2a, opacity: 0.26, k: 1.8, min: 0.24, max: 0.36 },
  { node: 'glow_tail_r', color: 0xff5a2a, opacity: 0.26, k: 1.8, min: 0.24, max: 0.36 },
  { node: 'glow_tail_tk_l', color: 0xff5a2a, opacity: 0.26, k: 1.8, min: 0.24, max: 0.36 },
  { node: 'glow_tail_tk_r', color: 0xff5a2a, opacity: 0.26, k: 1.8, min: 0.24, max: 0.36 },
  { node: 'glow_brake_l', color: 0xff2414, opacity: 0.42, k: 1.8, min: 0.26, max: 0.38 },
  { node: 'glow_brake_r', color: 0xff2414, opacity: 0.42, k: 1.8, min: 0.26, max: 0.38 },
  { node: 'glow_brake_tk_l', color: 0xff2414, opacity: 0.42, k: 1.8, min: 0.26, max: 0.38 },
  { node: 'glow_brake_tk_r', color: 0xff2414, opacity: 0.42, k: 1.8, min: 0.26, max: 0.38 },
  { node: 'glow_turn_fl', color: 0xff9a2a, opacity: 0.36, k: 1.8, min: 0.22, max: 0.32 },
  { node: 'glow_turn_fr', color: 0xff9a2a, opacity: 0.36, k: 1.8, min: 0.22, max: 0.32 },
  { node: 'glow_turn_rl', color: 0xff9a2a, opacity: 0.36, k: 1.8, min: 0.22, max: 0.32 },
  { node: 'glow_turn_rr', color: 0xff9a2a, opacity: 0.36, k: 1.8, min: 0.22, max: 0.32 },
  { node: 'glow_fog_rear', color: 0xff2a18, opacity: 0.36, k: 1.8, min: 0.22, max: 0.34 },
];

function findNode(model, name) {
  if (!model || !name) return null;
  try { if (typeof model.getObjectByName === 'function') return model.getObjectByName(name) || null; } catch { /* ignore */ }
  return null;
}

/** Переподвесить узел к новому родителю, сохранив мировую позу (5.59). */
function reparentKeepWorld(child, parent) {
  if (!child || !parent || child === parent) return false;
  try {
    if (typeof parent.attach === 'function') { parent.attach(child); return true; }
  } catch { /* fallback ниже */ }
  try {
    child.updateWorldMatrix(true, false);
    parent.updateWorldMatrix(true, false);
    const m = new THREE.Matrix4().copy(parent.matrixWorld).invert().multiply(child.matrixWorld);
    m.decompose(child.position, child.quaternion, child.scale);
    if (child.parent && typeof child.parent.remove === 'function') child.parent.remove(child);
    parent.add(child);
    return true;
  } catch { return false; }
}

/** 5.65: мягкая радиальная текстура для гало фонарей (без внешних файлов). */
function makeGlowTexture() {
  try {
    if (typeof document === 'undefined' || !document.createElement) return null;
    const c = document.createElement('canvas');
    c.width = 128;
    c.height = 128;
    const g = c.getContext && c.getContext('2d');
    if (!g) return null;
    const grad = g.createRadialGradient(64, 64, 0, 64, 64, 64);
    grad.addColorStop(0, 'rgba(255,255,255,0.9)');
    grad.addColorStop(0.28, 'rgba(255,255,255,0.5)');
    grad.addColorStop(0.6, 'rgba(255,255,255,0.15)');
    grad.addColorStop(1, 'rgba(255,255,255,0)');
    g.fillStyle = grad;
    g.fillRect(0, 0, 128, 128);
    const tex = new THREE.CanvasTexture(c);
    if (tex.colorSpace !== undefined) tex.colorSpace = THREE.SRGBColorSpace;
    return tex;
  } catch { return null; }
}

/**
 * 5.65: собрать мягкие гало на штатных glow-узлах (только на время, пока
 * узел «включён» анимацией scale 0.0001→1). Позиция кластера считается по
 * вершинам штатного glow-меша (широкие задние полосы делятся на левый/правый
 * кластеры), спрайт следует за родителем (багажник/дверь/кузов).
 */
function buildLightHalos(model, extras) {
  const tex = makeGlowTexture();
  if (!tex || !extras || !Array.isArray(extras.halos)) return;
  const v = new THREE.Vector3();
  try { model.updateMatrixWorld(true); } catch { /* ignore */ }
  HALO_SPEC.forEach(spec => {
    try {
      // three.js GLTFLoader убирает точки из имён узлов — запасной поиск без точек
      const glow = findNode(model, spec.node) || findNode(model, spec.node.replace(/\./g, ''));
      const par = glow && glow.parent;
      if (!par || !glow.scale) return;
      // 5.68: у C928 glow-узел с несколькими примитивами — это группа с мешами-
      // детьми (без своего geometry); собираем вершины со всех мешей glow-узла.
      par.updateWorldMatrix(true, false);
      try { glow.updateWorldMatrix(true, true); } catch { /* ignore */ }
      const pts = [];
      let minX = Infinity, maxX = -Infinity;
      glow.traverse(o => {
        if (!o.isMesh || !o.geometry) return;
        const pos = o.geometry.attributes && o.geometry.attributes.position;
        if (!pos || !pos.count) return;
        const mw = o.matrixWorld || par.matrixWorld;
        for (let i = 0; i < pos.count; i++) {
          v.fromBufferAttribute(pos, i).applyMatrix4(mw);
          pts.push(v.clone());
          if (v.x < minX) minX = v.x;
          if (v.x > maxX) maxX = v.x;
        }
      });
      if (!pts.length) return;
      const clusters = [];
      if (maxX - minX > 0.8) {
        const left = pts.filter(p => p.x < 0), right = pts.filter(p => p.x >= 0);
        if (left.length) clusters.push(left);
        if (right.length) clusters.push(right);
      } else clusters.push(pts);
      clusters.forEach(cl => {
        const box = new THREE.Box3().setFromPoints(cl);
        const center = new THREE.Vector3();
        box.getCenter(center);
        const size = Math.max(box.max.x - box.min.x, box.max.y - box.min.y, box.max.z - box.min.z);
        const mat = new THREE.SpriteMaterial({
          map: tex, color: spec.color, transparent: true, opacity: 0,
          blending: THREE.AdditiveBlending, depthWrite: false, depthTest: true,
        });
        const sprite = new THREE.Sprite(mat);
        sprite.name = 'procedural_halo_' + spec.node;
        sprite.visible = false;
        sprite.position.copy(center);
        const s = clamp(Math.max(size * (spec.k || 1.6), spec.min || 0.22), 0.18, spec.max || 0.7);
        sprite.scale.set(s, s, 1);
        model.add(sprite);
        try { sprite.position.copy(model.worldToLocal(center.clone())); } catch { /* center в мире */ }
        extras.halos.push({ glow, parent: par, centerLocal: par.worldToLocal(center.clone()), sprite, mat, opacity: spec.opacity, level: !!spec.level });
      });
    } catch { /* один фонарь не построился — остальные работают */ }
  });
}

/**
 * Собрать управляемые узлы модели C928: заднее стекло багажника (к пивоту
 * крышки), стёкла дверей, существующие пивоты зеркал, пивот люка
 * pivot_sunroof (C928 v12, 5.69), материалы фар.
 * Стёкла C928 уже прозрачные (c928_glass_*), вырезание крыши/лобового и
 * процедурный люк старой модели не применяются.
 */
function buildCarExtras(model, renderer) {
  const extras = {
    windows: {},
    mirrors: { cur: 0, target: 0, applied: 0, pivots: [] },
    sunroof: { cur: 0, target: 0, applied: 0, pivot: null, slide: 0, raise: 0, tilt: 0 },
    rearGlassMoved: false,
    highBeam: false,
    headlightLevel: 1,
    headlightMats: [],
    halos: [],
    glassMat: null,
    roofHoleTris: 0,
    sunroofRearGlass: false,
    windshieldGlass: false,
    windshieldTris: 0,
  };
  if (!model) return extras;
  try { model.updateMatrixWorld(true); } catch { /* ignore */ }
  // 1) Заднее стекло багажника — под пивотом крышки багажника (едет с крышкой).
  try {
    const glass = findNode(model, REAR_GLASS_NODE);
    const trunk = findNode(model, REAR_GLASS_PARENT);
    if (glass && trunk) {
      if (glass.parent !== trunk) extras.rearGlassMoved = reparentKeepWorld(glass, trunk);
      else extras.rearGlassMoved = true;
    }
  } catch { /* ignore */ }
  // 2) Стёкла дверей C928: высота стекла (мир, м) = глубина опускания; в локальных
  // единицах узла (у C928 масштаб 1, но делим на масштаб по Y для запаса).
  Object.keys(WINDOW_NODES).forEach(key => {
    const node = findNode(model, WINDOW_NODES[key]);
    if (!node) return;
    let drop = 0.42;
    try {
      const box = new THREE.Box3().setFromObject(node);
      const h = box.max.y - box.min.y;
      if (Number.isFinite(h) && h > 0.05) drop = Math.max(0.05, Math.min(0.8, h));
    } catch { /* 0.42 */ }
    let scaleY = 1;
    try {
      if (node.matrixWorld && THREE.Vector3) {
        const col = new THREE.Vector3().setFromMatrixColumn(node.matrixWorld, 1);
        if (Number.isFinite(col.y) && Math.abs(col.y) > 1e-6) scaleY = col.y;
      }
    } catch { scaleY = 1; }
    extras.windows[key] = {
      node,
      baseY: node.position && Number.isFinite(Number(node.position.y)) ? Number(node.position.y) : 0,
      drop, dropLocal: drop / scaleY, cur: 0, target: 0, applied: 0,
    };
  });
  // 3) Зеркала C928: готовые пивоты pivot_mirror_l/r (дети pivot_door_fl/fr);
  // новых групп не создаём, только управляем rotation.y (0…±38°).
  MIRROR_PIVOTS.forEach(def => {
    try {
      const pivot = findNode(model, def.node);
      if (!pivot) return;
      extras.mirrors.pivots.push({ pivot, sign: def.sign });
    } catch { /* ignore */ }
  });
  // 4) Люк C928 v12: подвижная панель 1M_P2_glass_sunroof под pivot_sunroof.
  // baseY/baseZ — положение пивота в покое из GLB (1.68 / −0.1671); сама
  // анимация (slide/raise/tilt) — в updateCarExtras по state.sunroof 0..100%.
  try {
    const roofPivot = findNode(model, ROOF_PIVOT_NAME);
    if (roofPivot) {
      extras.sunroof.pivot = roofPivot;
      extras.sunroof.baseY = roofPivot.position && Number.isFinite(Number(roofPivot.position.y)) ? Number(roofPivot.position.y) : 1.68;
      extras.sunroof.baseZ = roofPivot.position && Number.isFinite(Number(roofPivot.position.z)) ? Number(roofPivot.position.z) : -0.1671;
      extras.sunroof.slide = ROOF_SLIDE;
      extras.sunroof.raise = ROOF_RAISE;
      extras.sunroof.tilt = ROOF_TILT;
    }
  } catch { /* ignore */ }
  // 5) Фары: базовая emissiveIntensity для дальнего/ближнего/ДХО. У C928
  // glow_headlight_l/r — группы из двух мешей (light+lampshade), берём материалы
  // всех мешей внутри glow-узла (с дедупликацией).
  try {
    ['glow_headlight_l', 'glow_headlight_r'].forEach(nm => {
      const m = findNode(model, nm);
      if (!m) return;
      const addMat = mat => {
        if (!mat || typeof mat.emissiveIntensity !== 'number') return;
        if (extras.headlightMats.some(h => h.mat === mat)) return;
        extras.headlightMats.push({ mat, base: mat.emissiveIntensity });
      };
      if (m.material) (Array.isArray(m.material) ? m.material : [m.material]).forEach(addMat);
      try {
        m.traverse(o => {
          if (!o.isMesh || !o.material) return;
          (Array.isArray(o.material) ? o.material : [o.material]).forEach(addMat);
        });
      } catch { /* ignore */ }
    });
  } catch { /* ignore */ }
  // 6) Мягкие гало на штатных glow-фонарях C928 (стопы/габариты/фары/ПТФ/поворотники).
  try { buildLightHalos(model, extras); } catch { /* ignore */ }
  return extras;
}

/** Нормализовать state для окон/люка/зеркал/дальнего света (5.59). */
function carExtrasFromInfo(info) {
  const s = info && typeof info === 'object' ? info : {};
  const w = s.windows && typeof s.windows === 'object' ? s.windows : {};
  const pct = v => { const n = Number(v); return Number.isFinite(n) && n > 0 ? Math.min(100, n) : 0; };
  const l = s.lights && typeof s.lights === 'object' ? s.lights : {};
  const hb = heroBool(s.highBeam != null ? s.highBeam : (l.highBeam != null ? l.highBeam : l.high_beam));
  // 5.65: уровень яркости передних фар: дальний ×1.4, ближний ×1.0,
  // ДХО/габаритная подсветка/запущенный двигатель — мягче (×0.5).
  const lb = heroBool(s.lowBeam != null ? s.lowBeam : (l.lowBeam != null ? l.lowBeam : l.low_beam));
  const headlightLevel = hb ? HIGH_BEAM_BOOST : (lb ? 1 : HEADLIGHT_SOFT_LEVEL);
  const foldRaw = s.mirrorsFolded != null ? s.mirrorsFolded
    : (s.doors_locked != null ? s.doors_locked : s.locked);
  return {
    windows: { fl: pct(w.fl), fr: pct(w.fr), rl: pct(w.rl), rr: pct(w.rr) },
    sunroof: pct(s.sunroof),
    mirrorsFolded: heroBool(foldRaw),
    highBeam: hb,
    lowBeam: lb,
    headlightLevel,
  };
}

/** Задать целевые значения (повторный тот же state ничего не перезапускает). */
function setCarExtrasTarget(extras, state) {
  if (!extras || !state) return false;
  let changed = false;
  const w = state.windows && typeof state.windows === 'object' ? state.windows : {};
  Object.keys(extras.windows).forEach(k => {
    const wd = extras.windows[k];
    const t = clamp(Number(w[k]) || 0, 0, 100) / 100;
    if (wd.target !== t) { wd.target = t; changed = true; }
  });
  const sun = clamp(Number(state.sunroof) || 0, 0, 100) / 100;
  if (extras.sunroof.target !== sun) { extras.sunroof.target = sun; changed = true; }
  const fold = state.mirrorsFolded ? 1 : 0;
  if (extras.mirrors.target !== fold) { extras.mirrors.target = fold; changed = true; }
  const hb = !!state.highBeam;
  const lvlRaw = Number(state.headlightLevel);
  const lvl = Number.isFinite(lvlRaw) && lvlRaw > 0 ? lvlRaw : (hb ? HIGH_BEAM_BOOST : 1);
  if (extras.highBeam !== hb || extras.headlightLevel !== lvl) {
    extras.highBeam = hb;
    extras.headlightLevel = lvl;
    extras.headlightMats.forEach(h => { h.mat.emissiveIntensity = h.base * lvl; });
    changed = true;
  }
  return changed;
}

/** Плавно продвинуть окна/люк/зеркала к цели; true — если что-то изменилось. */
function updateCarExtras(extras, dt) {
  if (!extras) return false;
  const step = dt > 0 ? dt : 0;
  const k = 1 - Math.exp(-CAR_ANIM_RATE * step);
  let moved = false;
  const advance = (obj) => {
    if (obj.cur === obj.target || step <= 0) return false;
    obj.cur += (obj.target - obj.cur) * k;
    if (Math.abs(obj.target - obj.cur) < 0.002) obj.cur = obj.target;
    return true;
  };
  Object.keys(extras.windows).forEach(key => {
    const wd = extras.windows[key];
    const ch = advance(wd);
    if (ch || wd.applied !== wd.cur) {
      if (wd.node && wd.node.position) wd.node.position.y = wd.baseY - wd.dropLocal * wd.cur;
      wd.applied = wd.cur;
      moved = true;
    }
  });
  const m = extras.mirrors;
  const mch = advance(m);
  if (mch || m.applied !== m.cur) {
    const ang = m.cur * MIRROR_FOLD_DEG * Math.PI / 180;
    m.pivots.forEach(p => { if (p.pivot && p.pivot.rotation) p.pivot.rotation.y = p.sign * ang; });
    m.applied = m.cur;
    moved = true;
  }
  const s = extras.sunroof;
  const sch = advance(s);
  if (sch || s.applied !== s.cur) {
    if (s.pivot) {
      if (s.pivot.position) {
        s.pivot.position.z = s.baseZ + s.slide * s.cur;
        s.pivot.position.y = s.baseY + s.raise * s.cur;
      }
      if (s.pivot.rotation) s.pivot.rotation.x = -s.tilt * s.cur;
    }
    s.applied = s.cur;
    moved = true;
  }
  // 5.65: мягкие гало фонарей — видны ровно настолько, насколько раскрыт
  // штатный glow-узел (его scale анимирует микшер 0.0001→1), и следуют за
  // родителем (багажник/дверь/кузов).
  if (extras.halos && extras.halos.length) {
    for (let i = 0; i < extras.halos.length; i++) {
      const h = extras.halos[i];
      const gs = h.glow && h.glow.scale ? Math.abs(h.glow.scale.x) : 0;
      // гало фар ярче на ближнем/дальнем и мягче на ДХО/габаритах/двигателе
      const lvlK = h.level ? clamp(Number(extras.headlightLevel) || 1, 0.28, HIGH_BEAM_BOOST) : 1;
      const op = h.opacity * lvlK * clamp((gs - 0.02) / 0.98, 0, 1);
      const vis = op > 0.012;
      const p = _haloV.copy(h.centerLocal).applyMatrix4(h.parent.matrixWorld);
      const opChanged = Math.abs(h.mat.opacity - op) > 0.002 || vis !== h.sprite.visible;
      const posMoved = vis && h.sprite.position.distanceToSquared(p) > 1e-9;
      if (opChanged || posMoved) {
        h.mat.opacity = op;
        h.sprite.visible = vis;
        h.sprite.position.copy(p);
        moved = true;
      }
    }
  }
  return moved;
}

/** Отладочное состояние окон/люка/зеркал/стёкол (для тестов и скринов). */
function carExtrasDebug(extras) {
  if (!extras) return null;
  const w = {};
  Object.keys(extras.windows).forEach(k => {
    const d = extras.windows[k];
    w[k] = {
      cur: Number(d.cur.toFixed(3)), target: Number(d.target.toFixed(3)), drop: Number(d.drop.toFixed(3)),
      y: Number((d.node && d.node.position ? d.node.position.y : d.baseY).toFixed(3)),
    };
  });
  const halosOn = (extras.halos || []).filter(h => h.sprite && h.sprite.visible).length;
  return {
    windows: w,
    sunroof: {
      cur: Number(extras.sunroof.cur.toFixed(3)), target: Number(extras.sunroof.target.toFixed(3)),
      hasPanel: !!extras.sunroof.pivot,
      pivot: extras.sunroof.pivot && extras.sunroof.pivot.name ? extras.sunroof.pivot.name : null,
      slide: extras.sunroof.slide, raise: Number(extras.sunroof.raise || 0),
      tilt: Number((extras.sunroof.tilt || 0).toFixed(5)),
      baseY: Number(extras.sunroof.baseY || 0), baseZ: Number(extras.sunroof.baseZ || 0),
      y: Number((extras.sunroof.pivot && extras.sunroof.pivot.position ? extras.sunroof.pivot.position.y : 0).toFixed(4)),
      z: Number((extras.sunroof.pivot && extras.sunroof.pivot.position ? extras.sunroof.pivot.position.z : 0).toFixed(4)),
      rotX: Number((extras.sunroof.pivot && extras.sunroof.pivot.rotation ? extras.sunroof.pivot.rotation.x : 0).toFixed(5)),
      roofHoleTris: extras.roofHoleTris || 0, rearGlass: !!extras.sunroofRearGlass,
    },
    mirrors: { cur: Number(extras.mirrors.cur.toFixed(3)), target: Number(extras.mirrors.target.toFixed(3)), pivots: extras.mirrors.pivots.length },
    rearGlassMoved: !!extras.rearGlassMoved,
    highBeam: !!extras.highBeam,
    headlightLevel: Number(extras.headlightLevel || 0),
    headlightMats: extras.headlightMats.length,
    glass: {
      mode: 'c928-native',
      material: 'c928_glass_windshield/c928_glass_sides',
      windows: Object.keys(extras.windows).length,
      windshield: false,
      windshieldTris: 0,
    },
    halos: (extras.halos || []).length,
    halosOn,
  };
}

/** 5.74: restore the previous white pearl body colour (5.54–5.67 model used the
 *  car_atlas material: metallic 0, roughness 0.6, bright pixels ~#D2D3D5 with a
 *  slight cold tint B-R=+3). The C928 car_paint material (metallic 0.2, roughness
 *  0.3, grey C928_P1_carpaint.jpg, no envMap) rendered darker and flatter.
 *  Only the body paint material is touched: glass, interior, chrome, wheels and
 *  lights stay exactly as in the C928 model. */
const PAINT_METALNESS = 0.0;
const PAINT_ROUGHNESS = 0.6;
const PAINT_TINT = [1.00, 1.005, 1.015];

/* ================= 5.75: цвет кузова и тема салона =================
 * Общее состояние для hero и оверлея «3D-авто»; слоты — загруженные модели
 * (два рендерера). Дефолт crystal_white + curtain_night_black = вид 5.74 1:1. */
let colorState = loadCarColor();
const colorSlots = new Set();

function applyBodyPaint(m) {
  if (!m || !m.color) return;
  const body = getBodyColor(colorState.body);
  if (body.id === DEFAULT_CAR_COLOR.body) {
    m.metalness = PAINT_METALNESS;
    m.roughness = PAINT_ROUGHNESS;
    if (typeof m.color.setRGB === 'function') m.color.setRGB(PAINT_TINT[0], PAINT_TINT[1], PAINT_TINT[2]);
  } else {
    const p = body.paint || {};
    m.metalness = clamp(Number(p.metalness) || 0, 0, 0.25);
    m.roughness = clamp(Number(p.roughness) || 0.4, 0.25, 0.7);
    const c = new THREE.Color(body.hex);
    const gain = Number(p.gain) || 1;
    if (typeof m.color.setRGB === 'function') m.color.setRGB(c.r * gain, c.g * gain, c.b * gain);
  }
  m.needsUpdate = true;
}

function applyInteriorTheme(m, slot) {
  const atlasKey = ATLAS_BY_MATERIAL[m.name];
  if (!atlasKey) return;
  if (!m.userData) m.userData = {};
  if (!m.userData.__origMap) m.userData.__origMap = m.map;
  const orig = m.userData.__origMap;
  const theme = getInteriorTheme(colorState.interior);
  if (theme.id === DEFAULT_CAR_COLOR.interior || !orig || !orig.image) {
    const oldTex = m.userData.__colorTex;
    if (m.map !== orig) m.map = orig;
    m.userData.__colorTex = null;
    m.userData.__colorTheme = '';
    if (oldTex) { try { oldTex.dispose(); } catch { /* ignore */ } }
    m.needsUpdate = true;
    return;
  }
  if (m.userData.__colorTex && m.userData.__colorTheme === theme.id && m.map === m.userData.__colorTex) return;
  const res = recolorAtlas(orig.image, atlasKey, theme);
  if (!res || !res.canvas) {
    if (m.map !== orig) m.map = orig;
    m.needsUpdate = true;
    return;
  }
  const tex = new THREE.CanvasTexture(res.canvas);
  tex.flipY = false;
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.wrapS = orig.wrapS;
  tex.wrapT = orig.wrapT;
  tex.generateMipmaps = true;
  tex.minFilter = THREE.LinearMipmapLinearFilter;
  tex.magFilter = THREE.LinearFilter;
  tex.anisotropy = Number(slot && slot.maxAniso) || Number(orig.anisotropy) || 1;
  tex.needsUpdate = true;
  const oldTex = m.userData.__colorTex;
  m.map = tex;
  m.userData.__colorTex = tex;
  m.userData.__colorTheme = theme.id;
  m.needsUpdate = true;
  if (oldTex && oldTex !== tex) { try { oldTex.dispose(); } catch { /* ignore */ } }
}

function applyColorSlot(slot) {
  if (!slot || !slot.model) return;
  const seen = new Set();
  slot.model.traverse(o => {
    if (!o.isMesh || !o.material) return;
    const mats = Array.isArray(o.material) ? o.material : [o.material];
    mats.forEach(m => {
      if (!m || seen.has(m)) return;
      seen.add(m);
      if (String(m.name || '').indexOf('car_paint') >= 0) applyBodyPaint(m);
      else if (ATLAS_BY_MATERIAL[m.name]) applyInteriorTheme(m, slot);
    });
  });
  try { slot.invalidate?.(); } catch { /* ignore */ }
}

function registerColorSlot(model, renderer, invalidate) {
  if (!model) return null;
  let maxAniso = 1;
  try {
    if (renderer && renderer.capabilities && typeof renderer.capabilities.getMaxAnisotropy === 'function') {
      maxAniso = renderer.capabilities.getMaxAnisotropy();
    }
  } catch { maxAniso = 1; }
  const slot = { model, renderer, invalidate, maxAniso: maxAniso > 0 ? maxAniso : 1 };
  colorSlots.add(slot);
  applyColorSlot(slot);
  return slot;
}

function unregisterColorSlot(slot) {
  if (!slot) return;
  colorSlots.delete(slot);
  try {
    slot.model.traverse(o => {
      if (!o.isMesh || !o.material) return;
      const mats = Array.isArray(o.material) ? o.material : [o.material];
      mats.forEach(m => {
        if (!m || !m.userData) return;
        const oldTex = m.userData.__colorTex;
        const orig = m.userData.__origMap;
        if (oldTex) { try { oldTex.dispose(); } catch { /* ignore */ } }
        if (orig && m.map === oldTex) m.map = orig;
        m.userData.__colorTex = null;
        m.userData.__colorTheme = '';
      });
    });
  } catch { /* ignore */ }
}

function colorDebug() {
  const maps = new Set();
  for (const slot of colorSlots) {
    try {
      slot.model.traverse(o => {
        if (!o.isMesh || !o.material) return;
        const mats = Array.isArray(o.material) ? o.material : [o.material];
        mats.forEach(m => {
          if (m && m.userData && m.userData.__colorTex && m.map === m.userData.__colorTex) maps.add(String(m.name || ''));
        });
      });
    } catch { /* ignore */ }
  }
  return {
    body: colorState.body,
    interior: colorState.interior,
    bodyHex: getBodyColor(colorState.body).hex,
    interiorSwatch: getInteriorTheme(colorState.interior).swatch,
    maskVersion: ATLAS_MASK_VERSION,
    maps: Array.from(maps).sort(),
  };
}

/** Текущий выбор {v, body, interior}. */
export function getCarColor() { return { ...colorState }; }

/** Изменить цвет кузова/тему салона: сохранить и применить ко всем моделям. */
export function setCarColor(patch) {
  const nextRaw = patch && typeof patch === 'object' ? { ...colorState, ...patch, v: 1 } : colorState;
  colorState = normalizeCarColor(nextRaw);
  saveCarColor(colorState);
  for (const slot of colorSlots) applyColorSlot(slot);
  try { if (current && typeof current.syncColors === 'function') current.syncColors(); } catch { /* ignore */ }
  try {
    if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
      window.dispatchEvent(new CustomEvent('chanone-carcolor', { detail: { ...colorState } }));
    }
  } catch { /* ignore */ }
  return { ...colorState };
}

/** Сброс на дефолт: Кристальный белый + Чёрный (исходный GLB-салон). */
export function resetCarColor() { return setCarColor({ ...DEFAULT_CAR_COLOR }); }

try {
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('storage', e => {
      if (!e || e.key !== COLOR_STORAGE_KEY) return;
      colorState = loadCarColor();
      for (const slot of colorSlots) applyColorSlot(slot);
      try { if (current && typeof current.syncColors === 'function') current.syncColors(); } catch { /* ignore */ }
    });
  }
} catch { /* ignore */ }

/** 5.59: максимальное качество текстур — анизотропия, мипмапы, SRGB. */
function tuneCarTextures(model, renderer) {
  let maxAniso = 1;
  try {
    if (renderer && renderer.capabilities && typeof renderer.capabilities.getMaxAnisotropy === 'function') {
      maxAniso = renderer.capabilities.getMaxAnisotropy();
    }
  } catch { maxAniso = 1; }
  if (!(maxAniso > 0)) maxAniso = 1;
  if (!model) return maxAniso;
  model.traverse(o => {
    if (!o.isMesh) return;
    const mats = Array.isArray(o.material) ? o.material : [o.material];
    mats.forEach(m => {
      if (!m) return;
      if (m.isMeshStandardMaterial) m.envMapIntensity = 0.6;
      ['map', 'emissiveMap', 'normalMap', 'roughnessMap', 'metalnessMap', 'aoMap', 'alphaMap'].forEach(k => {
        const t = m[k];
        if (!t || !t.isTexture) return;
        t.anisotropy = maxAniso;
        t.generateMipmaps = true;
        t.minFilter = THREE.LinearMipmapLinearFilter;
        t.magFilter = THREE.LinearFilter;
        if (t.colorSpace !== undefined) t.colorSpace = THREE.SRGBColorSpace;
        t.needsUpdate = true;
      });
    });
  });
  return maxAniso;
}

const BTN_SPEC = [
  ['doors', 'Двери'],
  ['hood', 'Капот'],
  ['trunk', 'Багажник'],
  ['openAll', 'Открыть всё'],
  ['doorFL', 'Передняя левая', 'sub'],
  ['doorFR', 'Передняя правая', 'sub'],
  ['doorRL', 'Задняя левая', 'sub'],
  ['doorRR', 'Задняя правая', 'sub'],
  ['headlights', 'Фары', 'light'],
  ['lights', 'Свет', 'light'],
  ['brake', 'Стопы', 'light'],
  ['fog', 'ПТФ', 'light'],
  ['turnLeft', 'Поворотник левый', 'light'],
  ['turnRight', 'Поворотник правый', 'light'],
];

let current = null;

export function isCar3DOpen() {
  return !!(current && !current.closed);
}

export function closeCar3D() {
  if (current) current.close();
}

/** 5.59: состояние авто → открытая вкладка «3D-авто» (окна/люк/зеркала/свет). */
export function syncCar3D(info) {
  if (!current || current.closed) return false;
  try { current.syncState(info || {}); return true; } catch { return false; }
}

/** Точка входа: создаёт оверлей, грузит three.js-сцену и GLB. */
export function openCar3D() {
  if (current && !current.closed) return current.readyPromise;
  current = createViewer();
  return current.readyPromise;
}

// Кнопка/жест «Назад» в app.js: сначала закрывает 3D-оверлей.
try {
  window.__ccCar3dBack = function () {
    if (current && !current.closed) { current.close(); return true; }
    return false;
  };
} catch { /* non-browser context */ }

function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, v)); }

function buildHtml() {
  const btn = (id, label, cls) =>
    `<button type="button" class="car3d-btn${cls ? ' ' + cls : ''}" data-c3d="${id}" aria-pressed="false">${label}</button>`;
  const bodyBtns = BTN_SPEC.filter(b => !b[2] || b[2] === 'sub').map(b => btn(b[0], b[1], b[2])).join('');
  const lightBtns = BTN_SPEC.filter(b => b[2] === 'light').map(b => btn(b[0], b[1], b[2])).join('');
  const attr = v => String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
  const bodySwatches = BODY_COLORS.map(c =>
    `<button type="button" class="car3d-swatch" role="radio" aria-checked="false" data-c3d-color="body" data-id="${attr(c.id)}" title="${attr(c.name)}" aria-label="${attr(c.name)}"><span class="sw-dot" style="background:${attr(c.hex)}"></span><span class="sw-lbl">${attr(c.short)}</span></button>`).join('');
  const interiorSwatches = INTERIOR_THEMES.map(t =>
    `<button type="button" class="car3d-swatch" role="radio" aria-checked="false" data-c3d-color="interior" data-id="${attr(t.id)}" title="${attr(t.name)}" aria-label="${attr(t.name)}"><span class="sw-dot" style="background:${attr(interiorSwatchCss(t))}"></span><span class="sw-lbl">${attr(t.short)}</span></button>`).join('');
  return `
    <div class="car3d-top">
      <button type="button" class="btn sm soft car3d-back" data-c3d="close" aria-label="Назад">‹ Назад</button>
      <div class="car3d-title">3D-авто</div>
      <button type="button" class="btn sm ghost car3d-reset" data-c3d="reset" title="Сбросить ракурс">Сброс</button>
    </div>
    <div class="car3d-stage">
      <canvas class="car3d-canvas" aria-label="3D-модель автомобиля"></canvas>
      <div class="car3d-hint">Вращение — пальцем · масштаб — щипком</div>
      <div class="car3d-status" data-c3d-status>
        <div class="car3d-spinner" aria-hidden="true"></div>
        <div class="car3d-status-text">Загрузка 3D-модели…</div>
        <button type="button" class="btn sm primary car3d-retry" data-c3d="retry" hidden>Повторить</button>
      </div>
    </div>
    <div class="car3d-panel">
      <div class="car3d-group">
        <div class="car3d-group-title">Цвет кузова</div>
        <div class="car3d-swatches" role="radiogroup" aria-label="Цвет кузова">${bodySwatches}</div>
      </div>
      <div class="car3d-group">
        <div class="car3d-group-title">Салон</div>
        <div class="car3d-swatches" role="radiogroup" aria-label="Цвет салона">${interiorSwatches}</div>
      </div>
      <div class="car3d-group">
        <div class="car3d-group-title">Кузов</div>
        <div class="car3d-btns car3d-btns-main">${bodyBtns}</div>
      </div>
      <div class="car3d-group">
        <div class="car3d-group-title">Свет</div>
        <div class="car3d-btns car3d-btns-light">${lightBtns}</div>
      </div>
    </div>`;
}

function createViewer() {
  const root = document.createElement('div');
  root.className = 'car3d-overlay';
  root.id = 'car3d-root';
  root.setAttribute('role', 'dialog');
  root.setAttribute('aria-modal', 'true');
  root.setAttribute('aria-label', '3D-авто');
  root.innerHTML = buildHtml();
  document.body.appendChild(root);

  const stage = root.querySelector('.car3d-stage');
  const canvas = root.querySelector('.car3d-canvas');
  const statusEl = root.querySelector('[data-c3d-status]');
  const statusText = root.querySelector('.car3d-status-text');
  const spinner = root.querySelector('.car3d-spinner');
  const retryBtn = root.querySelector('.car3d-retry');
  const btns = {};
  root.querySelectorAll('[data-c3d]').forEach(el => { btns[el.dataset.c3d] = el; });
  const colorBtns = Array.from(root.querySelectorAll('[data-c3d-color]'));
  function syncColorButtons() {
    for (const b of colorBtns) {
      const on = colorState[b.dataset.c3dColor] === b.dataset.id;
      b.classList.toggle('on', on);
      b.setAttribute('aria-checked', on ? 'true' : 'false');
    }
  }
  syncColorButtons();

  let closed = false;
  let ready = false;
  let disposed = false;
  let colorSlot = null;
  let resolveReady = null;
  const readyPromise = new Promise(res => { resolveReady = res; });

  // --- three.js ---
  let renderer = null;
  let scene = null;
  let camera = null;
  let mixer = null;
  let model = null;
  let resizeObs = null;
  const target = new THREE.Vector3(0, 0.78, 0);
  const view = { theta: VIEW_DEFAULT.theta, phi: VIEW_DEFAULT.phi, zoom: VIEW_DEFAULT.zoom };
  let baseDist = 9;
  let fitRadius = 2.72;
  const channels = {};
  // 5.59: окна/люк/зеркала/заднее стекло/дальний свет по state (общий модуль).
  let extras = null;
  let lastExtras = null;
  let lastInfo = null;
  let manualLights = false;
  let dirty = true;
  let raf = 0;
  let lastT = 0;
  let loadToken = 0;

  function failText(msg) {
    statusEl.classList.add('error');
    statusEl.classList.remove('hidden');
    spinner.style.display = 'none';
    statusText.textContent = msg;
    retryBtn.hidden = false;
  }

  function initThree() {
    if (disposed) return false;
    try {
      renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: 'high-performance' });
    } catch (e) {
      failText('WebGL недоступен на этом устройстве');
      return false;
    }
    // 5.59: максимальное качество без потерь — DPR до 3 (не режем до 2),
    // antialias, sRGB, ACES Filmic; тени и плоскость тени под авто убраны.
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 3));
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.05;
    renderer.shadowMap.enabled = false;
    renderer.setClearColor(0x000000, 0);

    scene = new THREE.Scene();

    const hemi = new THREE.HemisphereLight(0xcfe0ff, 0x0b1220, 1.15);
    scene.add(hemi);

    const key = new THREE.DirectionalLight(0xffffff, 2.4);
    key.position.set(-4.5, 6.5, -5.5); // спереди-слева-сверху (перед −Z, лево −X)
    scene.add(key);

    const fill = new THREE.DirectionalLight(0x8fb4ff, 0.85);
    fill.position.set(5.5, 3.5, 5);
    scene.add(fill);

    const rim = new THREE.DirectionalLight(0x9ec5ff, 0.45);
    rim.position.set(3.5, 2.5, -5);
    scene.add(rim);

    camera = new THREE.PerspectiveCamera(36, 1, 0.1, 120);
    camera.position.set(-4.5, 3.2, -6.5);
    camera.lookAt(target);

    bindPointer();
    resize();
    if (typeof ResizeObserver === 'function') {
      resizeObs = new ResizeObserver(() => resize());
      resizeObs.observe(stage);
    }
    window.addEventListener('resize', onResize);
    document.addEventListener('visibilitychange', onVisibility);
    document.addEventListener('keydown', onKeyDown);
    raf = requestAnimationFrame(frame);
    return true;
  }

  function onResize() { resize(); }
  function onVisibility() {
    lastT = 0;
    if (!document.hidden) dirty = true;
  }
  function onKeyDown(e) {
    if (e.key === 'Escape' && !closed) { e.preventDefault(); close(); }
  }

  function computeFit() {
    if (model) {
      const box = new THREE.Box3().setFromObject(model);
      const sphere = new THREE.Sphere();
      box.getBoundingSphere(sphere);
      if (isFinite(sphere.radius) && sphere.radius > 0.5) {
        fitRadius = sphere.radius;
        target.set(sphere.center.x, sphere.center.y, sphere.center.z);
        target.y = Math.max(0.55, Math.min(1.1, target.y));
      }
    }
    const w = stage.clientWidth || 1;
    const h = stage.clientHeight || 1;
    const aspect = w / h;
    const vFov = THREE.MathUtils.degToRad(camera.fov);
    const hFov = 2 * Math.atan(Math.tan(vFov / 2) * aspect);
    const fit = Math.min(vFov, hFov);
    baseDist = (fitRadius / Math.sin(fit / 2)) * 1.02;
    applyCamera();
  }

  function applyCamera() {
    if (!camera) return;
    const d = baseDist * view.zoom;
    const sp = Math.sin(view.phi);
    const cp = Math.cos(view.phi);
    camera.position.set(
      target.x + d * sp * Math.sin(view.theta),
      target.y + d * cp,
      target.z + d * sp * Math.cos(view.theta)
    );
    camera.lookAt(target);
    dirty = true;
  }

  function resize() {
    if (!renderer || !camera || closed) return;
    const w = Math.max(1, Math.floor(stage.clientWidth));
    const h = Math.max(1, Math.floor(stage.clientHeight));
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 3));
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    computeFit();
    dirty = true;
  }

  // --- orbit: один палец — вращение, два — щипок, колесо — зум ---
  const pointers = new Map();
  let pinchDist = 0;

  function pointerDistance() {
    const pts = Array.from(pointers.values());
    if (pts.length < 2) return 0;
    const dx = pts[0].x - pts[1].x;
    const dy = pts[0].y - pts[1].y;
    return Math.hypot(dx, dy);
  }

  function bindPointer() {
    canvas.addEventListener('pointerdown', e => {
      if (closed) return;
      try { canvas.setPointerCapture(e.pointerId); } catch { /* ignore */ }
      pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (pointers.size === 2) pinchDist = pointerDistance();
      if (e.pointerType === 'mouse') e.preventDefault();
    });
    canvas.addEventListener('pointermove', e => {
      const p = pointers.get(e.pointerId);
      if (!p || closed) return;
      const dx = e.clientX - p.x;
      const dy = e.clientY - p.y;
      p.x = e.clientX;
      p.y = e.clientY;
      if (pointers.size === 1) {
        view.theta -= dx * 0.008;
        view.phi = clamp(view.phi - dy * 0.006, PHI_MIN, PHI_MAX);
        applyCamera();
      } else if (pointers.size >= 2) {
        const d = pointerDistance();
        if (pinchDist > 0 && d > 0) {
          view.zoom = clamp(view.zoom * (pinchDist / d), ZOOM_MIN, ZOOM_MAX);
          pinchDist = d;
          applyCamera();
        }
      }
    });
    const release = e => {
      pointers.delete(e.pointerId);
      pinchDist = pointers.size >= 2 ? pointerDistance() : 0;
    };
    canvas.addEventListener('pointerup', release);
    canvas.addEventListener('pointercancel', release);
    canvas.addEventListener('lostpointercapture', release);
    canvas.addEventListener('wheel', e => {
      if (closed) return;
      e.preventDefault();
      const k = Math.exp((e.deltaY > 0 ? 1 : -1) * Math.min(Math.abs(e.deltaY), 120) * 0.0015);
      view.zoom = clamp(view.zoom * k, ZOOM_MIN, ZOOM_MAX);
      applyCamera();
    }, { passive: false });
  }

  // --- анимации ---
  function buildChannels(clips) {
    const byName = new Map();
    clips.forEach(c => byName.set(c.name, c));
    Object.keys(CHANNEL_DEFS).forEach(key => {
      const def = CHANNEL_DEFS[key];
      let clip = null;
      if (def.from) {
        const src = byName.get(def.from);
        if (src) {
          const tracks = src.tracks.filter(t => !def.exclude.test(t.name));
          clip = new THREE.AnimationClip(key + '_on', src.duration, tracks);
        }
      } else {
        clip = byName.get(def.clip) || null;
      }
      if (!clip || !clip.tracks.length) return;
      const action = mixer.clipAction(clip);
      action.enabled = true;
      action.setEffectiveWeight(1);
      if (def.kind === 'blink') {
        action.setLoop(THREE.LoopRepeat, Infinity);
        action.clampWhenFinished = false;
      } else {
        action.setLoop(THREE.LoopOnce, 1);
        action.clampWhenFinished = true;
      }
      channels[key] = { key, kind: def.kind, action, dur: Math.max(0.01, clip.duration), on: false };
    });
  }

  function setChannel(key, on, rate) {
    const ch = channels[key];
    if (!ch) return;
    const r = rate || 1;
    const a = ch.action;
    if (ch.kind === 'blink') {
      if (on && !ch.on) {
        ch.on = true;
        a.reset();
        a.setLoop(THREE.LoopRepeat, Infinity);
        a.clampWhenFinished = false;
        a.timeScale = 1;
        a.setEffectiveWeight(1);
        a.play();
        dirty = true;
      } else if (!on && ch.on) {
        ch.on = false;
        a.stop(); // возврат к покою (scale 0.0001 = выключено)
        dirty = true;
      }
      return;
    }
    if (ch.on === on) return;
    ch.on = on;
    a.enabled = true;
    a.setEffectiveWeight(1);
    if (on) {
      if (a.paused && a.time >= ch.dur - 1e-3) return; // уже в конечной позе
      a.paused = false;
      a.timeScale = r;
      a.play();
    } else {
      if (!a.isRunning() && a.time <= 1e-3) { a.stop(); return; }
      a.paused = false;
      a.timeScale = -r;
      a.play();
    }
    dirty = true;
  }

  function toggleDoors() {
    const targetOn = !DOOR_KEYS.every(k => channels[k] && channels[k].on);
    DOOR_KEYS.forEach(k => {
      const ch = channels[k];
      if (ch) setChannel(k, targetOn, ch.dur / DOORS_ALL_SEC);
    });
    syncButtons();
  }

  function toggleAll() {
    const targetOn = !ALL_KEYS.every(k => channels[k] && channels[k].on);
    ALL_KEYS.forEach(k => {
      const ch = channels[k];
      if (ch) setChannel(k, targetOn, ch.dur / OPEN_ALL_SEC);
    });
    syncButtons();
  }

  function toggleLights() {
    const targetOn = !(channels.headlights && channels.headlights.on && channels.marker && channels.marker.on);
    setChannel('headlights', targetOn, 1);
    setChannel('marker', targetOn, 1);
    syncButtons();
  }

  function toggleTurn(side) {
    const on = !(channels[side] && channels[side].on);
    const other = side === 'turnLeft' ? 'turnRight' : 'turnLeft';
    if (on) setChannel(other, false, 1);
    setChannel(side, on, 1);
    syncButtons();
  }

  const OVERLAY_LIGHT_KEYS = ['headlights', 'marker', 'brake', 'fog', 'turnLeft', 'turnRight'];
  const OVERLAY_LIGHT_BTNS = ['headlights', 'lights', 'brake', 'fog', 'turnLeft', 'turnRight'];

  function onButton(id) {
    if (closed || !ready) return;
    // 5.59: ручное управление светом в «3D-авто» имеет приоритет над state.
    if (OVERLAY_LIGHT_BTNS.includes(id)) manualLights = true;
    if (id === 'doors') toggleDoors();
    else if (id === 'openAll') toggleAll();
    else if (id === 'lights') toggleLights();
    else if (id === 'turnLeft' || id === 'turnRight') toggleTurn(id);
    else if (DOOR_KEYS.includes(id) || id === 'hood' || id === 'trunk' || id === 'headlights' || id === 'brake' || id === 'fog') {
      const ch = channels[id];
      if (ch) setChannel(id, !ch.on, 1);
      syncButtons();
    }
  }

  function isOn(key) { return !!(channels[key] && channels[key].on); }

  function syncButtons() {
    const set = (id, on) => {
      const el = btns[id];
      if (!el) return;
      el.classList.toggle('on', !!on);
      el.setAttribute('aria-pressed', on ? 'true' : 'false');
    };
    set('doors', DOOR_KEYS.every(isOn));
    set('openAll', ALL_KEYS.every(isOn));
    DOOR_KEYS.forEach(k => set(k, isOn(k)));
    set('hood', isOn('hood'));
    set('trunk', isOn('trunk'));
    set('headlights', isOn('headlights'));
    set('lights', isOn('headlights') && isOn('marker'));
    set('brake', isOn('brake'));
    set('fog', isOn('fog'));
    set('turnLeft', isOn('turnLeft'));
    set('turnRight', isOn('turnRight'));
  }

  function anyRunning() {
    for (const k in channels) {
      if (channels[k].action.isRunning()) return true;
    }
    return false;
  }

  /** 5.59: свет в «3D-авто» по state (пока пользователь не нажал кнопку света). */
  function applyOverlayLights(desired) {
    if (!desired) return;
    OVERLAY_LIGHT_KEYS.forEach(k => {
      if (channels[k]) setChannel(k, !!desired[k], 1);
    });
    syncButtons();
  }

  // 5.59: окна/люк/зеркала/свет в «3D-авто» по реальному state; повторный тот
  // же state ничего не перезапускает. Двери/капот/багажник — кнопки.
  function syncState(info) {
    lastInfo = info && typeof info === 'object' ? info : {};
    lastExtras = carExtrasFromInfo(lastInfo);
    if (!ready || !extras) return;
    setCarExtrasTarget(extras, lastExtras);
    if (!manualLights) applyOverlayLights(heroNormalizeState(lastInfo));
    dirty = true;
  }

  function frame(t) {
    if (closed) return;
    raf = requestAnimationFrame(frame);
    if (document.hidden || !renderer) { lastT = 0; return; }
    const dt = lastT ? Math.min(0.05, (t - lastT) / 1000) : 0;
    lastT = t;
    if (mixer) mixer.update(dt);
    if (extras && updateCarExtras(extras, dt)) dirty = true;
    if (dirty || anyRunning()) {
      renderer.render(scene, camera);
      dirty = false;
    }
  }

  // --- загрузка GLB ---
  function loadModel() {
    const token = ++loadToken;
    statusEl.classList.remove('error', 'hidden');
    spinner.style.display = '';
    statusText.textContent = 'Загрузка 3D-модели…';
    retryBtn.hidden = true;
    const loader = new GLTFLoader();
    loader.load(
      MODEL_URL,
      gltf => {
        if (closed || disposed || token !== loadToken) {
          disposeObject(gltf && gltf.scene);
          return;
        }
        try {
          model = gltf.scene;
          model.traverse(o => {
            if (!o.isMesh) return;
            const nm = String(o.name || '');
            const isGlow = nm.indexOf('glow_') === 0;
            o.castShadow = false;
            o.receiveShadow = false;
            if (isGlow) o.frustumCulled = false;
          });
          tuneCarTextures(model, renderer);
          colorSlot = registerColorSlot(model, renderer, () => { dirty = true; });
          scene.add(model);
          mixer = new THREE.AnimationMixer(model);
          buildChannels(gltf.animations || []);
          extras = buildCarExtras(model, renderer);
          if (lastExtras) setCarExtrasTarget(extras, lastExtras);
          if (lastInfo && !manualLights) applyOverlayLights(heroNormalizeState(lastInfo));
          computeFit();
          ready = true;
          statusEl.classList.add('hidden');
          syncButtons();
          dirty = true;
          try { if (window.CCLog && typeof window.CCLog.log === 'function') window.CCLog.log('ui', 'car3d_loaded', { clips: (gltf.animations || []).length, channels: Object.keys(channels).length }); } catch { /* logging only */ }
          if (resolveReady) resolveReady(true);
        } catch (e) {
          failText('Не удалось подготовить 3D-модель');
          if (resolveReady) resolveReady(false);
        }
      },
      ev => {
        if (closed || token !== loadToken) return;
        if (ev && ev.lengthComputable && ev.total > 0) {
          const pct = Math.min(99, Math.round((ev.loaded / ev.total) * 100));
          statusText.textContent = 'Загрузка 3D-модели… ' + pct + '%';
        }
      },
      () => {
        if (closed || token !== loadToken) return;
        failText('Не удалось загрузить 3D-модель');
        try { if (window.CCLog && typeof window.CCLog.log === 'function') window.CCLog.log('ui', 'car3d_load_failed', {}); } catch { /* logging only */ }
        if (resolveReady) resolveReady(false);
      }
    );
  }

  function disposeObject(obj) {
    if (!obj) return;
    obj.traverse(o => {
      if (!o.isMesh && !o.isSprite) return;
      try { if (o.geometry && o.geometry.dispose) o.geometry.dispose(); } catch { /* ignore */ }
      const mats = Array.isArray(o.material) ? o.material : [o.material];
      mats.forEach(m => {
        if (!m) return;
        ['map', 'emissiveMap', 'normalMap', 'roughnessMap', 'metalnessMap', 'aoMap', 'alphaMap'].forEach(k => {
          const t = m[k];
          try { if (t && t.dispose) t.dispose(); } catch { /* ignore */ }
        });
        try { if (m.dispose) m.dispose(); } catch { /* ignore */ }
      });
    });
  }

  function close() {
    if (closed) return;
    closed = true;
    loadToken++;
    cancelAnimationFrame(raf);
    raf = 0;
    try { window.removeEventListener('resize', onResize); } catch { /* ignore */ }
    try { document.removeEventListener('visibilitychange', onVisibility); } catch { /* ignore */ }
    try { document.removeEventListener('keydown', onKeyDown); } catch { /* ignore */ }
    try { if (resizeObs) resizeObs.disconnect(); } catch { /* ignore */ }
    resizeObs = null;
    try { pointers.clear(); } catch { /* ignore */ }
    try { if (mixer) { mixer.stopAllAction(); if (model) mixer.uncacheRoot(model); } } catch { /* ignore */ }
    mixer = null;
    try { unregisterColorSlot(colorSlot); } catch { /* ignore */ }
    colorSlot = null;
    try {
      if (model) {
        scene.remove(model);
        disposeObject(model);
      }
    } catch { /* ignore */ }
    model = null;
    extras = null;
    lastExtras = null;
    lastInfo = null;
    try {
      if (renderer) {
        renderer.dispose();
        if (typeof renderer.forceContextLoss === 'function') renderer.forceContextLoss();
      }
    } catch { /* ignore */ }
    renderer = null;
    scene = null;
    camera = null;
    disposed = true;
    ready = false;
    try { root.remove(); } catch { /* ignore */ }
    if (current === api) current = null;
    if (resolveReady) { resolveReady(false); resolveReady = null; }
  }

  // --- обработчики UI ---
  root.addEventListener('click', e => {
    const sw = e.target.closest ? e.target.closest('[data-c3d-color]') : null;
    if (sw && root.contains(sw)) {
      const field = sw.dataset.c3dColor;
      const id = sw.dataset.id;
      if (field === 'body' || field === 'interior') setCarColor({ [field]: id });
      return;
    }
    const el = e.target.closest ? e.target.closest('[data-c3d]') : null;
    if (!el || !root.contains(el)) return;
    const id = el.dataset.c3d;
    if (id === 'close') { close(); return; }
    if (id === 'reset') {
      view.theta = VIEW_DEFAULT.theta;
      view.phi = VIEW_DEFAULT.phi;
      view.zoom = VIEW_DEFAULT.zoom;
      applyCamera();
      return;
    }
    if (id === 'retry') {
      if (!renderer || !scene) { failText('WebGL недоступен на этом устройстве'); return; }
      unregisterColorSlot(colorSlot);
      colorSlot = null;
      if (model) { scene.remove(model); disposeObject(model); model = null; }
      if (mixer) { mixer.stopAllAction(); mixer = null; }
      extras = null;
      for (const k in channels) delete channels[k];
      ready = false;
      loadModel();
      return;
    }
    onButton(id);
  });

  const api = { close, syncState, syncColors: syncColorButtons, get closed() { return closed; }, readyPromise, get ready() { return ready; } };

  // Отладочное состояние для автотестов (без секретов и без влияния на UI).
  try {
    window.__car3dState = function () {
      if (closed) return { open: false };
      const ch = {};
      Object.keys(channels).forEach(k => {
        const c = channels[k];
        ch[k] = { on: !!c.on, time: Number(c.action.time.toFixed(3)), dur: Number(c.dur.toFixed(3)), running: !!c.action.isRunning() };
      });
      return {
        open: true, ready: !!ready, error: statusEl.classList.contains('error'), status: statusText.textContent,
        channels: ch, view: { theta: view.theta, phi: view.phi, zoom: view.zoom },
        extras: carExtrasDebug(extras), manualLights: !!manualLights,
        pixelRatio: renderer ? renderer.getPixelRatio() : null, shadows: false,
        color: colorDebug(),
      };
    };
  } catch { /* ignore */ }

  if (initThree()) loadModel();
  else if (resolveReady) resolveReady(false);

  return api;
}

/* ======================================================================
 * 5.54 — 3D-модель CS75 Plus в hero на Главной (вместо старой картинки).
 * 5.55 — вращение 360° пальцем/мышью с инерцией (орбита вокруг авто),
 *        без кнопок: анимации дверей/капота/багажника/света/ПТФ/стопов/
 *        поворотников идут автоматически по реальному state машины.
 *
 * Сцена создаётся ОДИН РАЗ и живёт в постоянном DOM-узле .hero-3d-stage:
 * app.js после каждого render() вызывает mountCar3DHero(host) — stage
 * переподключается (appendChild) в новый контейнер #hero-3d, canvas и
 * WebGL-контекст не пересоздаются. Рендер идёт только пока stage в
 * документе и вкладка видима: ушли с Главной — цикл останавливается.
 * Ракурс по умолчанию — тот же 3/4 спереди-слева, что был у старой
 * картинки; камера подбирает дистанцию/центр по вершинам модели так,
 * чтобы авто помещалось в бокс hero при любом повороте на 360°, и чуть
 * уменьшает его (HERO_FIT.shrink; 5.62 — 1.22; canvas на всю карточку hero).
 * 5.57 — вращение по двум осям (азимут theta 360° + полярный phi: сверху /
 *        под углом / снизу-сбоку, без переворота камеры и без выхода под пол);
 *        ракурс сохраняется в localStorage (chanone_car3d_hero_view) и
 *        восстанавливается при следующем входе.
 * ====================================================================== */
const HERO_VIEW = { theta: -Math.PI + 0.74, phi: 1.46 };
const HERO_PHI_MIN = 0.18;          // почти сверху (не переворачиваем камеру)
const HERO_PHI_MAX = 1.86;          // снизу-сбоку (не под пол)
const HERO_CAM_MIN_Y = 0.18;        // камера не опускается ниже этой высоты (пол)
// 5.62: canvas занимает всю карточку hero (портретная рамка) — модель чуть
// ниже центра (shiftDown 0.07) и крупнее (shrink 1.22 вместо 1.344);
// при любом повороте на 360° остаётся запас, чтобы не обрезаться краями.
const HERO_FIT = { fillX: 0.93, fillY: 0.92, shiftDown: 0.07, shrink: 1.22 };
const HERO_DRAG_RATE = 0.0075;      // рад на пиксель горизонтального свайпа
const HERO_PHI_RATE = 0.006;        // рад на пиксель вертикального свайпа (phi)
const HERO_INERTIA_DAMPING = 3.4;   // затухание инерции, 1/с
const HERO_INERTIA_MIN = 0.05;      // порог остановки инерции, рад/с
const HERO_VEL_MAX = 9;             // предел угловой скорости, рад/с
const HERO_VIEW_KEY = 'chanone_car3d_hero_view'; // localStorage: сохранённый ракурс hero
const HERO_VIEW_SAVE_MS = 250;      // дебаунс сохранения ракурса при вращении, мс
// Каналы, которые hero ведёт по state (полный набор, как в 3D-авто).
const HERO_CHANNEL_KEYS = ['doorFL', 'doorFR', 'doorRL', 'doorRR', 'hood', 'trunk', 'headlights', 'marker', 'brake', 'fog', 'turnLeft', 'turnRight'];

let hero = null;
let heroSeq = 0;

/** Подключить (или переподключить) постоянную hero-сцену к контейнеру. */
export function mountCar3DHero(host) {
  if (!host || typeof document === 'undefined') return false;
  try {
    if (!hero) hero = createHeroViewer();
    hero.attach(host);
    return true;
  } catch (e) {
    try { if (window.CCLog && typeof window.CCLog.log === 'function') window.CCLog.log('ui', 'car3d_hero_failed', { error: String(e && e.message || e) }); } catch { /* logging only */ }
    return false;
  }
}

/** Синхронизация с реальным состоянием авто (двери/капот/багажник/свет/ПТФ/стопы/поворотники). */
export function syncCar3DHero(info) {
  if (!hero) return;
  try { hero.syncState(info || {}); } catch { /* ignore */ }
}

export function isCar3DHeroMounted() {
  return !!(hero && hero.attached());
}

function buildHeroHtml() {
  return `
    <canvas class="hero-3d-canvas" aria-label="3D-модель автомобиля Changan CS75 Plus"></canvas>
    <div class="hero-3d-loading" data-h3d-loading aria-hidden="true"><span class="hero-3d-spin"></span></div>
    <div class="hero-3d-error" data-h3d-error hidden><span data-h3d-error-text>3D-модель недоступна</span><button type="button" class="h3d-retry" data-h3d="retry" hidden>Повторить</button></div>`;
}

function disposeHeroObject(obj) {
  if (!obj) return;
  obj.traverse(o => {
    if (!o.isMesh && !o.isSprite) return;
    try { if (o.geometry && o.geometry.dispose) o.geometry.dispose(); } catch { /* ignore */ }
    const mats = Array.isArray(o.material) ? o.material : [o.material];
    mats.forEach(m => {
      if (!m) return;
      ['map', 'emissiveMap', 'normalMap', 'roughnessMap', 'metalnessMap', 'aoMap', 'alphaMap'].forEach(k => {
        const t = m[k];
        try { if (t && t.dispose) t.dispose(); } catch { /* ignore */ }
      });
      try { if (m.dispose) m.dispose(); } catch { /* ignore */ }
    });
  });
}

function heroBool(v) {
  return v === true || v === 1 || v === '1' || v === 'true';
}

/** Привести info от app.js к набору каналов; нет данных → покой (false). */
function heroNormalizeState(info) {
  const s = info && typeof info === 'object' ? info : {};
  const d = s.doors && typeof s.doors === 'object' ? s.doors : {};
  const l = s.lights && typeof s.lights === 'object' ? s.lights : {};
  const lowBeam = heroBool(l.lowBeam != null ? l.lowBeam : (l.low_beam != null ? l.low_beam : s.lowBeam));
  const highBeam = heroBool(l.highBeam != null ? l.highBeam : (l.high_beam != null ? l.high_beam : s.highBeam));
  const position = heroBool(l.position != null ? l.position : s.position);
  const drl = heroBool(l.drl != null ? l.drl : s.drl);
  const fogLamp = heroBool(l.fog != null ? l.fog : s.fog);
  // 5.65: двигатель запущен — то же поле, что у UI (engineRunning из app.js:
  // engineRunningIndication по engine_on/RPM/заряду); fallback для прямых
  // вызовов — engine_on / engineOn / engine.running / engine.rpm > 550.
  const e = s.engine && typeof s.engine === 'object' ? s.engine : {};
  const engRaw = s.engineRunning != null ? s.engineRunning
    : (s.engine_running != null ? s.engine_running
      : (s.engine_on != null ? s.engine_on : (s.engineOn != null ? s.engineOn : e.running)));
  const rpmRaw = e.rpm != null ? e.rpm : s.rpm;
  const rpm = Number(rpmRaw);
  const rpmRun = rpmRaw != null && rpmRaw !== '' && Number.isFinite(rpm) && rpm > 550;
  const engineRunning = engRaw != null ? heroBool(engRaw) : rpmRun;
  // 5.65: честное разделение света:
  //  - только габариты (position): габаритная подсветка (marker: задние габариты +
  //    логотип) и мягкая подсветка передних фар (headlights на пониженном уровне),
  //    НЕ ближний; ближний — только когда в state реально lowBeam;
  //  - ДХО (drl): мягкая подсветка передних фар + габариты;
  //  - дальний (highBeam): фары ярче (HIGH_BEAM_BOOST) + габариты;
  //  - двигатель запущен: стопы (brake) + мягкая подсветка фар (DRL) и габариты.
  const frontSoft = position || drl || engineRunning;
  return {
    doorFL: heroBool(d.fl != null ? d.fl : (d.doorFL != null ? d.doorFL : (s.doorFL != null ? s.doorFL : s.door_fl))),
    doorFR: heroBool(d.fr != null ? d.fr : (d.doorFR != null ? d.doorFR : (s.doorFR != null ? s.doorFR : s.door_fr))),
    doorRL: heroBool(d.rl != null ? d.rl : (d.doorRL != null ? d.doorRL : (s.doorRL != null ? s.doorRL : s.door_rl))),
    doorRR: heroBool(d.rr != null ? d.rr : (d.doorRR != null ? d.doorRR : (s.doorRR != null ? s.doorRR : s.door_rr))),
    hood: heroBool(s.hood != null ? s.hood : d.hood),
    trunk: heroBool(s.trunk != null ? s.trunk : d.trunk),
    // lights_on = фары + габариты + логотип; headlights — фары, marker — габариты/логотип.
    headlights: lowBeam || highBeam || frontSoft,
    marker: lowBeam || highBeam || frontSoft,
    brake: heroBool(s.brake != null ? s.brake : (s.brakeOn != null ? s.brakeOn : s.brake_on)) || engineRunning,
    fog: fogLamp,
    turnLeft: heroBool(s.turnLeft != null ? s.turnLeft : (s.turn_left != null ? s.turn_left : (s.left_turn != null ? s.left_turn : s.turn_left_on))),
    turnRight: heroBool(s.turnRight != null ? s.turnRight : (s.turn_right != null ? s.turn_right : (s.right_turn != null ? s.right_turn : s.turn_right_on))),
  };
}

/** Прочитать сохранённый ракурс hero из localStorage; нет/битые данные → null. */
function heroLoadSavedView() {
  try {
    if (typeof localStorage === 'undefined') return null;
    const raw = localStorage.getItem(HERO_VIEW_KEY);
    if (!raw) return null;
    const d = JSON.parse(raw);
    if (!d || typeof d !== 'object') return null;
    if (typeof d.theta !== 'number' || typeof d.phi !== 'number') return null;
    if (!isFinite(d.theta) || !isFinite(d.phi)) return null;
    if (Math.abs(d.theta) > 1e6) return null;
    return { theta: d.theta, phi: clamp(d.phi, HERO_PHI_MIN, HERO_PHI_MAX) };
  } catch { return null; }
}

function createHeroViewer() {
  const stageUid = ++heroSeq;
  const stage = document.createElement('div');
  stage.className = 'hero-3d-stage';
  stage.dataset.h3dUid = String(stageUid);
  stage.innerHTML = buildHeroHtml();
  const canvas = stage.querySelector('.hero-3d-canvas');
  const loadingEl = stage.querySelector('[data-h3d-loading]');
  const errorEl = stage.querySelector('[data-h3d-error]');
  const errorText = stage.querySelector('[data-h3d-error-text]');
  const retryBtn = stage.querySelector('[data-h3d="retry"]');

  let hostEl = null;
  let started = false;
  let raf = 0;
  let lastT = 0;
  let renders = 0;
  let renderer = null;
  let scene = null;
  let camera = null;
  let heroHemi = null;
  let mixer = null;
  let model = null;
  let colorSlot = null;
  let resizeObs = null;
  let ready = false;
  let loading = false;
  let error = false;
  let loadToken = 0;
  let dirty = true;
  let lastSync = null;
  // 5.59: окна/люк/зеркала/заднее стекло/дальний свет по state.
  let extras = null;
  let lastExtras = null;
  const channels = {};
  // 5.57: сохранённый ракурс из localStorage (битые данные → стартовый 3/4).
  const restoredView = heroLoadSavedView();
  const view = restoredView
    ? { theta: restoredView.theta, phi: restoredView.phi }
    : { theta: HERO_VIEW.theta, phi: HERO_VIEW.phi };
  const heroFit = { pivot: new THREE.Vector3(0, 0.8, 0), dist: 9 };
  const _v = new THREE.Vector3();
  const _p = new THREE.Vector3();
  const _look = new THREE.Vector3();
  const _up = new THREE.Vector3();
  const _right = new THREE.Vector3();
  let velTheta = 0;
  let velPhi = 0;
  let drag = null;
  let viewDirty = false;
  let saveTimer = 0;
  const activePointers = new Set();

  function heroPhiLimit() {
    const dist = heroFit && heroFit.dist > 0.01 ? heroFit.dist : 9;
    const pivotY = heroFit && heroFit.pivot ? heroFit.pivot.y : 0.8;
    const minCos = (HERO_CAM_MIN_Y - pivotY) / dist;
    if (minCos >= 1) return HERO_PHI_MIN;
    const lim = Math.acos(Math.max(-1, Math.min(1, minCos)));
    return Math.max(HERO_PHI_MIN, Math.min(HERO_PHI_MAX, lim));
  }

  function heroSaveViewNow() {
    if (saveTimer) { clearTimeout(saveTimer); saveTimer = 0; }
    if (!viewDirty) return;
    viewDirty = false;
    try {
      const twoPi = Math.PI * 2;
      const theta = ((view.theta + Math.PI) % twoPi + twoPi) % twoPi - Math.PI;
      localStorage.setItem(HERO_VIEW_KEY, JSON.stringify({
        v: 1,
        theta: Number(theta.toFixed(5)),
        phi: Number(view.phi.toFixed(5)),
      }));
    } catch { /* localStorage недоступен — не критично */ }
  }

  function heroScheduleViewSave() {
    viewDirty = true;
    if (saveTimer) clearTimeout(saveTimer);
    saveTimer = setTimeout(() => { saveTimer = 0; heroSaveViewNow(); }, HERO_VIEW_SAVE_MS);
  }

  function setLoading(on) {
    loading = !!on;
    if (loadingEl) loadingEl.hidden = !loading;
  }

  function failHero(msg, canRetry) {
    error = true;
    ready = false;
    loading = false;
    velTheta = 0;
    velPhi = 0;
    drag = null;
    try { canvas.classList.remove('is-dragging'); } catch { /* ignore */ }
    if (loadingEl) loadingEl.hidden = true;
    if (errorEl) {
      errorEl.hidden = false;
      if (errorText) errorText.textContent = msg || '3D-модель недоступна';
      if (retryBtn) retryBtn.hidden = !canRetry;
    }
    dirty = true;
  }

  function clearErrorUi() {
    error = false;
    if (errorEl) errorEl.hidden = true;
  }

  function anyRunning() {
    for (const k in channels) {
      if (channels[k].action.isRunning()) return true;
    }
    return false;
  }

  function frame(t) {
    if (!started) return;
    raf = requestAnimationFrame(frame);
    if (!stage.isConnected || document.hidden || !renderer) {
      lastT = 0;
      if (!stage.isConnected) stopLoop();
      return;
    }
    const dt = lastT ? Math.min(0.05, (t - lastT) / 1000) : 0;
    lastT = t;
    if (mixer) mixer.update(dt);
    if (extras && updateCarExtras(extras, dt)) dirty = true;
    if (!drag && dt > 0 && (Math.abs(velTheta) > HERO_INERTIA_MIN || Math.abs(velPhi) > HERO_INERTIA_MIN)) {
      let moved = false;
      if (Math.abs(velTheta) > HERO_INERTIA_MIN) {
        view.theta += velTheta * dt;
        velTheta *= Math.exp(-HERO_INERTIA_DAMPING * dt);
        if (Math.abs(velTheta) < HERO_INERTIA_MIN) velTheta = 0;
        moved = true;
      }
      if (Math.abs(velPhi) > HERO_INERTIA_MIN) {
        const lim = heroPhiLimit();
        const next = view.phi + velPhi * dt;
        view.phi = clamp(next, HERO_PHI_MIN, lim);
        if (view.phi <= HERO_PHI_MIN || view.phi >= lim) velPhi = 0;
        else {
          velPhi *= Math.exp(-HERO_INERTIA_DAMPING * dt);
          if (Math.abs(velPhi) < HERO_INERTIA_MIN) velPhi = 0;
        }
        moved = true;
      }
      if (moved) { applyHeroCamera(); heroScheduleViewSave(); }
    }
    if (dirty || anyRunning()) {
      renderer.render(scene, camera);
      dirty = false;
      renders++;
    }
  }

  function startLoop() {
    if (started || error) return;
    started = true;
    lastT = 0;
    raf = requestAnimationFrame(frame);
  }

  function stopLoop() {
    started = false;
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
    lastT = 0;
    velTheta = 0;
    velPhi = 0;
    drag = null;
    heroSaveViewNow();
    try { canvas.classList.remove('is-dragging'); } catch { /* ignore */ }
  }

  function applyThemeLighting() {
    if (!renderer) return;
    let dark = true;
    try { dark = document.documentElement.getAttribute('data-theme') === 'dark'; } catch { /* ignore */ }
    renderer.toneMappingExposure = dark ? 1.05 : 1.12;
    if (heroHemi) {
      heroHemi.intensity = dark ? 1.2 : 1.5;
      heroHemi.groundColor.setHex(dark ? 0x1b2436 : 0x8fa3bf);
    }
    dirty = true;
  }

  // --- камера: вписать проекцию габаритов модели в бокс hero ---
  // Точки — реальные вершины мешей кузова (прореженные до ~4000, emissive-
  // оверлеи glow_* пропускаем), а не углы общего Box3: углы бокса в ракурсе
  // 3/4 торчат за силуэт и машина получается заметно меньше нужного.
  function heroFitPoints() {
    const pts = [];
    if (!model) return pts;
    try { model.updateMatrixWorld(true); } catch { /* ignore */ }
    let total = 0;
    model.traverse(o => {
      if (!o.isMesh || !o.geometry) return;
      const nm = String(o.name || '');
      if (nm.indexOf('glow_') === 0 || nm.indexOf('procedural_') === 0) return;
      const pos = o.geometry.attributes && o.geometry.attributes.position;
      if (pos && pos.count) total += pos.count;
    });
    const stride = Math.max(1, Math.ceil(total / 4000));
    let idx = 0;
    model.traverse(o => {
      if (!o.isMesh || !o.geometry) return;
      const nm = String(o.name || '');
      if (nm.indexOf('glow_') === 0 || nm.indexOf('procedural_') === 0) return;
      const pos = o.geometry.attributes && o.geometry.attributes.position;
      if (!pos || !pos.count) return;
      for (let i = 0; i < pos.count; i++) {
        if ((idx++ % stride) !== 0) continue;
        pts.push(new THREE.Vector3().fromBufferAttribute(pos, i).applyMatrix4(o.matrixWorld));
      }
    });
    return pts;
  }

  function heroDir(theta, phi, out) {
    const sp = Math.sin(phi);
    out.set(sp * Math.sin(theta), Math.cos(phi), sp * Math.cos(theta));
    return out;
  }

  function applyHeroCamera() {
    if (!camera) return;
    // 5.57: phi ограничен сверху/снизу-сбоку; у пола — не опускаем камеру под пол.
    view.phi = clamp(view.phi, HERO_PHI_MIN, heroPhiLimit());
    const dir = heroDir(view.theta, view.phi, _v);
    camera.position.copy(heroFit.pivot).addScaledVector(dir, heroFit.dist);
    camera.lookAt(heroFit.pivot);
    camera.updateMatrixWorld(true);
    if (HERO_FIT.shiftDown) {
      // Сдвиг камеры и look-at вверх по экранной оси опускает машину в боксе
      // (место под строку АКБ/статистику), одинаково при любом повороте.
      const vFov = THREE.MathUtils.degToRad(camera.fov);
      const worldH = 2 * Math.tan(vFov / 2) * heroFit.dist;
      _up.setFromMatrixColumn(camera.matrixWorld, 1);
      const shift = HERO_FIT.shiftDown * worldH / 2;
      camera.position.addScaledVector(_up, shift);
      _look.copy(heroFit.pivot).addScaledVector(_up, shift);
      camera.lookAt(_look);
      camera.updateMatrixWorld(true);
    }
    dirty = true;
  }

  function computeHeroFit() {
    if (!model || !camera) return;
    const pts = heroFitPoints();
    if (!pts.length) return;
    const bounds = new THREE.Box3();
    pts.forEach(p => bounds.expandByPoint(p));
    const pivot = bounds.getCenter(new THREE.Vector3());
    pivot.y = Math.max(0.55, Math.min(1.1, pivot.y));
    // Вписываем стартовый ракурс 3/4 (как старая картинка) по реальному
    // силуэту: итеративно центрируем проекцию и подбираем дистанцию. При
    // повороте на 360° камера вращается вокруг этого же центра, а дистанция
    // увеличена (HERO_FIT.shrink) — 5.56: ещё в 1.2 раза меньше (1.12 * 1.2 = 1.344).
    const dir = heroDir(HERO_VIEW.theta, HERO_VIEW.phi, new THREE.Vector3());
    const vFov = THREE.MathUtils.degToRad(camera.fov);
    let dist = Math.max(4, bounds.getSize(new THREE.Vector3()).length());
    for (let i = 0; i < 10; i++) {
      camera.position.copy(pivot).addScaledVector(dir, dist);
      camera.lookAt(pivot);
      camera.updateMatrixWorld(true);
      let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
      for (const c of pts) {
        _p.copy(c).project(camera);
        if (_p.x < minX) minX = _p.x;
        if (_p.x > maxX) maxX = _p.x;
        if (_p.y < minY) minY = _p.y;
        if (_p.y > maxY) maxY = _p.y;
      }
      const cx = (minX + maxX) / 2;
      const cy = (minY + maxY) / 2;
      const halfW = Math.max(1e-4, (maxX - minX) / 2);
      const halfH = Math.max(1e-4, (maxY - minY) / 2);
      const scale = Math.max(halfW / HERO_FIT.fillX, halfH / HERO_FIT.fillY);
      _right.setFromMatrixColumn(camera.matrixWorld, 0);
      _up.setFromMatrixColumn(camera.matrixWorld, 1);
      const worldH = 2 * Math.tan(vFov / 2) * dist;
      const worldW = worldH * camera.aspect;
      pivot.addScaledVector(_right, cx * worldW / 2).addScaledVector(_up, cy * worldH / 2);
      dist *= scale;
      if (Math.abs(scale - 1) < 0.004 && Math.abs(cx) < 0.004 && Math.abs(cy) < 0.004) break;
    }
    heroFit.pivot.copy(pivot);
    heroFit.dist = dist * HERO_FIT.shrink;
    view.phi = clamp(view.phi, HERO_PHI_MIN, heroPhiLimit());
    applyHeroCamera();
  }

  function resize() {
    if (!renderer || !camera || error) return;
    const w = Math.floor(canvas.clientWidth || 0);
    const h = Math.floor(canvas.clientHeight || 0);
    if (w < 8 || h < 8) return; // detached / not laid out yet: keep last size
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 3));
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    if (model) computeHeroFit();
    dirty = true;
  }

  function onWinResize() { try { resize(); } catch { /* ignore */ } }
  function onVis() {
    lastT = 0;
    if (document.hidden) {
      velTheta = 0; velPhi = 0; drag = null;
      heroSaveViewNow();
      try { canvas.classList.remove('is-dragging'); } catch { /* ignore */ }
    }
    if (!document.hidden && stage.isConnected) { dirty = true; startLoop(); }
  }
  function onPageHide() { try { heroSaveViewNow(); } catch { /* ignore */ } }

  // --- 5.57: 2D-орбита в hero (азимут 360° + полярный угол с инерцией) ---
  // 5.79 (фикс iPhone PWA): вертикальный свайп по машинке на Главной — это скролл
  // страницы (CSS .hero-3d-canvas touch-action: pan-y), поэтому touch-жест с
  // вертикальным преобладанием (totalY > totalX * 1.15) не захватывает указатель
  // и не вращает авто. Горизонтальный свайп вращает yaw (theta) как раньше;
  // вертикальный pitch на телефоне — в полноэкранном 3D-авто (.car3d-canvas,
  // touch-action: none), на ПК мышь по-прежнему вращает обе оси.
  // Щипок и колесо в hero отключены; второй палец отменяет вращение.
  function bindHeroPointer() {
    canvas.addEventListener('pointerdown', e => {
      if (error || !ready) return;
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      activePointers.add(e.pointerId);
      if (activePointers.size > 1) {
        velTheta = 0;
        velPhi = 0;
        drag = null;
        try { canvas.classList.remove('is-dragging'); } catch { /* ignore */ }
        return;
      }
      if (drag) return;
      const isMouse = e.pointerType === 'mouse';
      drag = {
        id: e.pointerId,
        x: e.clientX, y: e.clientY,
        startX: e.clientX, startY: e.clientY,
        lastT: performance.now(),
        started: false,
        mouse: isMouse,
        captured: isMouse,
      };
      velTheta = 0;
      velPhi = 0;
      // 5.79: mouse rotates both axes and captures immediately; touch waits for the
      // axis lock (vertical swipe = page scroll, only horizontal drag captures).
      if (isMouse) {
        try { canvas.setPointerCapture(e.pointerId); } catch { /* ignore */ }
        try { canvas.classList.add('is-dragging'); } catch { /* ignore */ }
      }
    });
    canvas.addEventListener('pointermove', e => {
      if (!drag || e.pointerId !== drag.id) return;
      const now = performance.now();
      const dx = e.clientX - drag.x;
      const dy = e.clientY - drag.y;
      if (!dx && !dy) return;
      if (!drag.started) {
        if (Math.abs(e.clientX - drag.startX) + Math.abs(e.clientY - drag.startY) < 4) return;
        if (!drag.mouse) {
          const totalX = Math.abs(e.clientX - drag.startX);
          const totalY = Math.abs(e.clientY - drag.startY);
          // 5.79: vertical gesture on touch = page scroll (do not capture / rotate).
          // 5.74-style axis lock for iOS Safari/PWA: hero canvas is touch-action: pan-y.
          if (totalY > totalX * 1.15) {
            activePointers.delete(e.pointerId);
            drag = null;
            try { canvas.classList.remove('is-dragging'); } catch { /* ignore */ }
            return;
          }
          if (totalX < 4) return;
          drag.captured = true;
          try { canvas.setPointerCapture(e.pointerId); } catch { /* ignore */ }
          try { canvas.classList.add('is-dragging'); } catch { /* ignore */ }
        }
        drag.started = true;
      }
      drag.x = e.clientX;
      drag.y = e.clientY;
      const dt = Math.max(8, now - drag.lastT) / 1000;
      drag.lastT = now;
      const dTheta = -dx * HERO_DRAG_RATE;
      const dPhi = -dy * HERO_PHI_RATE;
      view.theta += dTheta;
      const lim = heroPhiLimit();
      view.phi = clamp(view.phi + dPhi, HERO_PHI_MIN, lim);
      const instTheta = dTheta / dt;
      velTheta = velTheta * 0.45 + instTheta * 0.55;
      if (velTheta > HERO_VEL_MAX) velTheta = HERO_VEL_MAX;
      else if (velTheta < -HERO_VEL_MAX) velTheta = -HERO_VEL_MAX;
      const instPhi = dPhi / dt;
      velPhi = velPhi * 0.45 + instPhi * 0.55;
      if (velPhi > HERO_VEL_MAX) velPhi = HERO_VEL_MAX;
      else if (velPhi < -HERO_VEL_MAX) velPhi = -HERO_VEL_MAX;
      if (view.phi <= HERO_PHI_MIN || view.phi >= lim) velPhi = 0;
      applyHeroCamera();
      heroScheduleViewSave();
    });
    const endDrag = e => {
      if (e && e.pointerId !== undefined) activePointers.delete(e.pointerId);
      if (!drag || (e && e.pointerId !== undefined && e.pointerId !== drag.id)) return;
      if (e && e.type === 'pointercancel') { velTheta = 0; velPhi = 0; }
      drag = null;
      try { canvas.classList.remove('is-dragging'); } catch { /* ignore */ }
      if (Math.abs(velTheta) < 0.12) velTheta = 0;
      if (Math.abs(velPhi) < 0.12) velPhi = 0;
      heroScheduleViewSave();
    };
    canvas.addEventListener('pointerup', endDrag);
    canvas.addEventListener('pointercancel', endDrag);
    canvas.addEventListener('lostpointercapture', endDrag);
  }

  // --- анимации (те же клипы/каналы, что в полноэкранном 3D-авто) ---
  function buildHeroChannels(clips) {
    const byName = new Map();
    clips.forEach(c => byName.set(c.name, c));
    HERO_CHANNEL_KEYS.forEach(key => {
      const def = CHANNEL_DEFS[key];
      if (!def) return;
      let clip = null;
      if (def.from) {
        const src = byName.get(def.from);
        if (src) clip = new THREE.AnimationClip(key + '_on', src.duration, src.tracks.filter(t => !def.exclude.test(t.name)));
      } else {
        clip = byName.get(def.clip) || null;
      }
      if (!clip || !clip.tracks.length) return;
      const action = mixer.clipAction(clip);
      action.enabled = true;
      action.setEffectiveWeight(1);
      if (def.kind === 'blink') {
        action.setLoop(THREE.LoopRepeat, Infinity);
        action.clampWhenFinished = false;
      } else {
        action.setLoop(THREE.LoopOnce, 1);
        action.clampWhenFinished = true;
      }
      channels[key] = { key, kind: def.kind, action, dur: Math.max(0.01, clip.duration), on: false };
    });
  }

  function setHeroChannel(key, on, rate) {
    const ch = channels[key];
    if (!ch) return;
    const r = rate || 1;
    const a = ch.action;
    if (ch.kind === 'blink') {
      if (on && !ch.on) {
        ch.on = true;
        a.reset();
        a.setLoop(THREE.LoopRepeat, Infinity);
        a.clampWhenFinished = false;
        a.timeScale = 1;
        a.setEffectiveWeight(1);
        a.play();
        dirty = true;
      } else if (!on && ch.on) {
        ch.on = false;
        a.stop(); // возврат к покою (scale 0.0001 = выключено)
        dirty = true;
      }
      return;
    }
    if (ch.on === on) return;
    ch.on = on;
    a.enabled = true;
    a.setEffectiveWeight(1);
    if (on) {
      if (a.paused && a.time >= ch.dur - 1e-3) return; // уже в конечной позе
      a.paused = false;
      a.timeScale = r;
      a.play();
    } else {
      if (!a.isRunning() && a.time <= 1e-3) { a.stop(); return; }
      a.paused = false;
      a.timeScale = -r;
      a.play();
    }
    dirty = true;
  }

  function applyDesired(desired) {
    if (!desired) return;
    Object.keys(desired).forEach(k => {
      if (channels[k]) setHeroChannel(k, !!desired[k], 1);
    });
  }

  // Вызывается из app.js при каждом mount и по новому state. Повторный вызов
  // с тем же состоянием ничего не перезапускает (setHeroChannel: ch.on === on).
  function syncState(info) {
    const desired = heroNormalizeState(info);
    lastSync = desired;
    lastExtras = carExtrasFromInfo(info);
    if (!ready || error) return; // применим после загрузки модели
    applyDesired(desired);
    if (extras) setCarExtrasTarget(extras, lastExtras);
    dirty = true;
  }

  function loadHeroModel() {
    const token = ++loadToken;
    setLoading(true);
    const loader = new GLTFLoader();
    loader.load(MODEL_URL, gltf => {
      if (token !== loadToken) { disposeHeroObject(gltf && gltf.scene); return; }
      try {
        model = gltf.scene;
        model.traverse(o => {
          if (!o.isMesh) return;
          const nm = String(o.name || '');
          const isGlow = nm.indexOf('glow_') === 0;
          o.castShadow = false;
          o.receiveShadow = false;
          if (isGlow) o.frustumCulled = false;
        });
        tuneCarTextures(model, renderer);
        colorSlot = registerColorSlot(model, renderer, () => { dirty = true; });
        scene.add(model);
        mixer = new THREE.AnimationMixer(model);
        buildHeroChannels(gltf.animations || []);
        extras = buildCarExtras(model, renderer);
        if (lastExtras) setCarExtrasTarget(extras, lastExtras);
        ready = true;
        setLoading(false);
        resize();
        if (model) computeHeroFit();
        if (lastSync) applyDesired(lastSync);
        dirty = true;
        try { if (window.CCLog && typeof window.CCLog.log === 'function') window.CCLog.log('ui', 'car3d_hero_loaded', { clips: (gltf.animations || []).length, channels: Object.keys(channels).length }); } catch { /* logging only */ }
      } catch (e) {
        failHero('3D-модель недоступна', true);
      }
    }, undefined, () => {
      if (token !== loadToken) return;
      failHero('3D-модель недоступна', true);
      try { if (window.CCLog && typeof window.CCLog.log === 'function') window.CCLog.log('ui', 'car3d_hero_load_failed', {}); } catch { /* logging only */ }
    });
  }

  function retryHero() {
    if (!renderer || !scene || !camera) { failHero('3D-модель недоступна (WebGL)', false); return; }
    try { unregisterColorSlot(colorSlot); } catch { /* ignore */ }
    colorSlot = null;
    if (model) { try { scene.remove(model); } catch { /* ignore */ } disposeHeroObject(model); model = null; }
    if (mixer) { try { mixer.stopAllAction(); mixer.uncacheRoot(model); } catch { /* ignore */ } mixer = null; }
    extras = null;
    for (const k in channels) delete channels[k];
    ready = false;
    clearErrorUi();
    loadHeroModel();
  }

  function initHeroThree() {
    try {
      renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: 'high-performance' });
    } catch (e) {
      failHero('3D-модель недоступна (WebGL)', false);
      return false;
    }
    // 5.59: максимальное качество без потерь — DPR до 3 (не режем до 2),
    // antialias, sRGB, ACES Filmic; тени и плоскость тени под авто убраны.
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 3));
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.05;
    renderer.shadowMap.enabled = false;
    renderer.setClearColor(0x000000, 0);
    scene = new THREE.Scene();
    heroHemi = new THREE.HemisphereLight(0xdbe8ff, 0x1b2436, 1.2);
    scene.add(heroHemi);
    const key = new THREE.DirectionalLight(0xffffff, 2.45);
    key.position.set(-4.5, 6.5, -5.5);
    scene.add(key);
    const fill = new THREE.DirectionalLight(0x9fc0ff, 0.9);
    fill.position.set(5.5, 3.5, 5);
    scene.add(fill);
    const rim = new THREE.DirectionalLight(0x9ec5ff, 0.55);
    rim.position.set(3.5, 2.5, -5);
    scene.add(rim);
    camera = new THREE.PerspectiveCamera(24, 2, 0.1, 120);
    camera.position.copy(heroFit.pivot).addScaledVector(heroDir(view.theta, clamp(view.phi, HERO_PHI_MIN, HERO_PHI_MAX), _v), heroFit.dist);
    camera.lookAt(heroFit.pivot);
    bindHeroPointer();
    if (typeof ResizeObserver === 'function') {
      resizeObs = new ResizeObserver(() => { try { resize(); } catch { /* ignore */ } });
      resizeObs.observe(canvas);
    }
    window.addEventListener('resize', onWinResize);
    document.addEventListener('visibilitychange', onVis);
    window.addEventListener('pagehide', onPageHide);
    window.addEventListener('beforeunload', onPageHide);
    return true;
  }

  function attach(host) {
    if (!host) return;
    if (hostEl !== host) {
      hostEl = host;
      try { host.classList.add('is-mounted'); host.classList.remove('is-error'); } catch { /* ignore */ }
      if (stage.parentNode !== host) host.appendChild(stage);
    }
    applyThemeLighting();
    if (error) { dirty = true; if (renderer && scene && camera) { try { renderer.render(scene, camera); } catch { /* ignore */ } } return; }
    startLoop();
    resize();
  }

  stage.addEventListener('click', e => {
    const el = e.target && e.target.closest ? e.target.closest('[data-h3d]') : null;
    if (!el || !stage.contains(el)) return;
    if (el.dataset.h3d === 'retry') retryHero();
  });

  const api = {
    attach,
    syncState,
    attached() { return !!(stage.isConnected && stage.parentNode); },
  };

  try {
    window.__car3dHeroState = function () {
      const ch = {};
      Object.keys(channels).forEach(k => {
        const c = channels[k];
        ch[k] = { on: !!c.on, time: Number(c.action.time.toFixed(3)), dur: Number(c.dur.toFixed(3)), running: !!c.action.isRunning() };
      });
      return {
        mounted: !!(stage.isConnected && stage.parentNode), started, ready, error, loading, uid: stageUid, renders,
        canvas: { w: canvas.width, h: canvas.height, cw: canvas.clientWidth, ch: canvas.clientHeight },
        channels: ch,
        lastSync: lastSync ? { ...lastSync } : null,
        extras: carExtrasDebug(extras),
        pixelRatio: renderer ? renderer.getPixelRatio() : null,
        shadows: false,
        color: colorDebug(),
        stageCount: document.querySelectorAll('.hero-3d-stage').length,
        canvasCount: document.querySelectorAll('.hero-3d-canvas').length,
        view: {
          theta: Number(view.theta.toFixed(4)), phi: Number(view.phi.toFixed(4)),
          thetaDefault: HERO_VIEW.theta, phiDefault: HERO_VIEW.phi,
          phiMin: HERO_PHI_MIN, phiMax: HERO_PHI_MAX,
          phiLimit: Number(heroPhiLimit().toFixed(4)),
          velTheta: Number(velTheta.toFixed(4)), velPhi: Number(velPhi.toFixed(4)), dragging: !!drag,
          storageKey: HERO_VIEW_KEY, stored: heroLoadSavedView(),
          cameraY: camera ? Number(camera.position.y.toFixed(3)) : null,
        },
        fit: { dist: Number(heroFit.dist.toFixed(3)), pivot: { x: Number(heroFit.pivot.x.toFixed(3)), y: Number(heroFit.pivot.y.toFixed(3)), z: Number(heroFit.pivot.z.toFixed(3)) } },
      };
    };
  } catch { /* ignore */ }

  if (initHeroThree()) loadHeroModel();
  return api;
}
