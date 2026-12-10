const prefix = 'dns-ui-registration-' + self.registration.scope + '-';
const cacheName = prefix + '1';
const appFiles = new Set([
  './', 'assets/base.css', 'assets/app.css', 'assets/registration.css', 'assets/logo.svg', 'assets/js/register-ip.js',
].map(path => new URL(path, self.registration.scope).href));

self.addEventListener('install', event => {
  event.waitUntil(caches.open(cacheName).then(cache => cache.addAll([...appFiles])));
});

self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys
    .filter(key => key.startsWith(prefix) && key !== cacheName)
    .map(key => caches.delete(key)))));
});

self.addEventListener('fetch', event => {
  if (event.request.method !== 'GET' || !appFiles.has(event.request.url)) return;
  event.respondWith(fetch(event.request).catch(async () => {
    const cache = await caches.open(cacheName);
    return await cache.match(event.request) || Response.error();
  }));
});
