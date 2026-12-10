// Keeps the connect page available when the device is offline. It is registered with the
// connect path as its scope, so it never sees the panel's own pages.
const CACHE = 'dns-ui-connect-v1';
const ASSETS = ['connect', 'assets/base.css', 'assets/console.css', 'assets/app.css', 'assets/js/connect.js', 'assets/logo.svg'];

self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE).then(c => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    for (const key of await caches.keys()) if (key !== CACHE) await caches.delete(key);
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  if (req.mode === 'navigate') {
    event.respondWith((async () => {
      try {
        const res = await fetch(req);
        if (res.ok) (await caches.open(CACHE)).put(req, res.clone());
        return res;
      } catch {
        return (await caches.match(req)) || (await caches.match('connect')) || Response.error();
      }
    })());
    return;
  }
  event.respondWith(caches.match(req).then(res => res || fetch(req)));
});
