/* ChanONE PWA service worker (browser/PWA only; the Android APK WebView does
 * not register it). Static offline cache:
 *   - navigation / index.html: network-first, cache fallback (updates picked up)
 *   - other same-origin static files: cache-first, network fallback
 * Bump CACHE_VERSION on every web release so old caches are replaced.
 */
'use strict';

var CACHE_VERSION = 'chanone-static-5.79-211';
var PRECACHE = [
  './',
  './index.html',
  './manifest.webmanifest',
  './css/app.css',
  './js/vendor/jsQR.js',
  './js/logger.js',
  './js/vault.js',
  './js/phone_rolling.js',
  './js/phone_gate.js',
  './js/app.js',
  './js/car3d.js',
  './js/car_colors.js',
  './js/vendor/three/three.module.min.js',
  './js/vendor/three/GLTFLoader.js',
  './js/vendor/three/BufferGeometryUtils.js',
  './js/transport.js',
  './js/mqtt-ws.js',
  './js/brokers.js',
  './js/broker_feed.js',
  './js/camera.js',
  './js/crypto.js',
  './js/demo.js',
  './js/icons.js',
  './js/pairing.js',
  './js/util.js',
  './assets/icon-192.png',
  './assets/icon-512.png',
  './assets/apple-touch-icon.png',
  './assets/car_cs75.png',
  './assets/car_cs75_hero.png',
  './assets/hu_hero_bg.jpg',
  './assets/car3d/cs75plus_cluster_car.glb'
];

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE_VERSION).then(function (cache) {
      // 5.79: precache each entry with cache:'reload' (bypass HTTP cache so an iOS
      // PWA never precaches a stale copy) and tolerate a single failure (e.g. the
      // big GLB on a slow link) — the new SW must still install and clear old caches.
      return Promise.all(PRECACHE.map(function (url) {
        return fetch(new Request(url, { cache: 'reload' })).then(function (resp) {
          if (resp && resp.ok) return cache.put(url, resp);
          return null;
        }).catch(function () { return null; });
      }));
    }).then(function () {
      return self.skipWaiting();
    })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.map(function (k) {
        if (k !== CACHE_VERSION && k.indexOf('chanone-static-') === 0) return caches.delete(k);
        return null;
      }));
    }).then(function () {
      return self.clients.claim();
    })
  );
});

self.addEventListener('fetch', function (event) {
  var req = event.request;
  if (!req || req.method !== 'GET') return;
  var url;
  try { url = new URL(req.url); } catch (e) { return; }
  // Never intercept blob:/data: requests (GLTFLoader loads embedded GLB
  // textures via blob: URLs; SW cache/fetch would break them on some WebViews).
  if (url.protocol === 'blob:' || url.protocol === 'data:') return;
  if (url.origin !== self.location.origin) return;

  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req, { cache: 'no-cache' }).then(function (resp) {
        if (resp && resp.ok) {
          var copy = resp.clone();
          caches.open(CACHE_VERSION).then(function (cache) { cache.put('./index.html', copy); }).catch(function () {});
        }
        return resp;
      }).catch(function () {
        return caches.match('./index.html').then(function (hit) {
          return hit || caches.match('./');
        });
      })
    );
    return;
  }

  // 5.71 (audit P1-4): JS/CSS are network-first so a fresh release is picked
  // up even before the manual CACHE_VERSION bump; cache is the offline fallback.
  if (/\.(?:js|css)$/i.test(url.pathname)) {
    event.respondWith(
      fetch(req, { cache: 'no-cache' }).then(function (resp) {
        if (resp && resp.ok && resp.type === 'basic') {
          var copy = resp.clone();
          caches.open(CACHE_VERSION).then(function (cache) { cache.put(req, copy); }).catch(function () {});
        }
        return resp;
      }).catch(function () {
        return caches.match(req).then(function (hit) {
          return hit || caches.match('./');
        });
      })
    );
    return;
  }

  event.respondWith(
    caches.match(req).then(function (hit) {
      if (hit) return hit;
      return fetch(req).then(function (resp) {
        if (resp && resp.ok && resp.type === 'basic') {
          var copy = resp.clone();
          caches.open(CACHE_VERSION).then(function (cache) { cache.put(req, copy); }).catch(function () {});
        }
        return resp;
      });
    })
  );
});
