/* rdesk PWA Service Worker：仅缓存静态壳资源，接口与 WebSocket 始终直连网络 */
const CACHE = 'rdesk-shell-v1';
const ASSETS = ['/manifest.json', '/icon.svg', '/theme/realms.css', '/theme/realm.js', '/vendor/xterm.css', '/vendor/xterm.js', '/vendor/addon-fit.js'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(ASSETS)).catch(() => {}));
  self.skipWaiting();
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const u = new URL(req.url);
  if (u.origin !== location.origin || u.pathname.startsWith('/api/') || u.pathname.startsWith('/ws/')) return;
  e.respondWith(
    fetch(req).then(res => {
      if (res.ok && ASSETS.includes(u.pathname)) {
        const copy = res.clone();
        caches.open(CACHE).then(c => c.put(req, copy)).catch(() => {});
      }
      return res;
    }).catch(() => caches.match(req))
  );
});
