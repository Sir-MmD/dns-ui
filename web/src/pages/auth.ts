// Standalone PWA script for client IP self-registration using HttpOnly cookie sessions.
interface AuthStatus {
  name: string;
  enabled: boolean;
  blocked: boolean;
  throttled: boolean;
  ips: string[];
  auth_ips?: string[];
  ccs: string[];
  max_ips: number;
  authorized: boolean;
  changed: boolean;
  detected_ip: string;
  detected_cc: string;
  used_bytes: number;
  limit_gb: number;
  expires: string;
  reset: string;
  allow_manual_ip: boolean;
  whitelist: boolean;
  dns: { ipv4?: string; ipv6?: string; doh?: string; dot?: string };
}

const AUTO_KEY = 'dnsui_cauth_auto';
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const esc = (s: unknown) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function formatBytes(n: number): string {
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return (i === 0 ? String(Math.round(n)) : n.toFixed(n >= 100 ? 0 : 1)) + ' ' + u[i];
}

function flagImg(cc: string): string {
  if (!cc || cc === 'ZZ' || cc.length !== 2) return '';
  return '<img src="assets/flags/' + esc(cc.toLowerCase()) + '.svg" alt="' + esc(cc) + '">';
}

async function req<T>(path: string, body?: unknown): Promise<T> {
  const init: RequestInit = body !== undefined
    ? { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-DNS-UI': '1' }, body: JSON.stringify(body) }
    : { method: 'GET', credentials: 'same-origin' };
  const r = await fetch(path, init);
  const txt = await r.text();
  let data: any = null;
  try { data = txt ? JSON.parse(txt) : null; } catch { /* ignore */ }
  if (!r.ok) {
    const err: any = new Error((data && data.error) || txt || r.statusText);
    err.status = r.status;
    throw err;
  }
  return data as T;
}

function showMsg(text: string, ok: boolean) {
  const el = $('a-msg');
  el.textContent = text;
  el.className = 'msg ' + (ok ? 'ok' : 'err');
  el.hidden = !text;
}

function dnsItem(label: string, val: string): string {
  return '<div class="dns-row"><div><small>' + esc(label) + '</small><code>' + esc(val) + '</code></div>'
    + '<button class="btn" type="button" data-copy="' + esc(val) + '" style="padding:4px 10px;font-size:12px">Copy</button></div>';
}

function render(s: AuthStatus) {
  $('a-login').hidden = true;
  $('a-app').hidden = false;
  $('a-name').textContent = s.name;
  $('a-exp').textContent = s.expires ? 'Expires ' + s.expires : 'No expiration';
  $('a-cur').innerHTML = flagImg(s.detected_cc) + esc(s.detected_ip || 'Unknown');

  const pill = $('a-pill');
  const btn = $<HTMLButtonElement>('a-auth');
  if (!s.enabled || s.blocked) {
    pill.className = 'st-pill st-err';
    pill.textContent = s.enabled ? 'Blocked' : 'Disabled';
    btn.disabled = true;
    btn.textContent = 'Account unavailable';
  } else if (s.authorized) {
    pill.className = 'st-pill st-ok';
    pill.textContent = 'Authorized';
    btn.disabled = false;
    btn.textContent = 'IP Authorized (Refresh)';
  } else {
    pill.className = 'st-pill st-warn';
    pill.textContent = 'Not authorized';
    btn.disabled = false;
    btn.textContent = 'Authorize This IP';
  }

  $('a-manual-box').hidden = !s.allow_manual_ip || !s.enabled || s.blocked;
  const authSet = new Set(s.auth_ips || []);
  $('a-slots').textContent = authSet.size + ' / ' + s.max_ips + ' dynamic';
  $('a-ips').innerHTML = s.ips.length
    ? s.ips.map((ip, i) => {
      const canRm = authSet.has(ip);
      return '<div class="ip-item' + (ip === s.detected_ip ? ' cur' : '') + '"><span>' + flagImg(s.ccs[i] || '') + ' ' + esc(ip) + '</span>'
        + (canRm
          ? '<button type="button" data-rm="' + esc(ip) + '" title="Remove" aria-label="Remove ' + esc(ip) + '">&times;</button>'
          : '<span class="muted" style="font-family:var(--font-sans);font-size:11px">static</span>')
        + '</div>';
    }).join('')
    : '<div class="muted">No authorized IPs yet. Tap Authorize This IP above.</div>';

  if (s.limit_gb > 0) {
    const pct = Math.min(100, (s.used_bytes / (s.limit_gb * 1e9)) * 100);
    $('a-use-txt').textContent = formatBytes(s.used_bytes) + ' / ' + s.limit_gb + ' GB (' + s.reset + ')';
    $('a-meter').hidden = false;
    ($('a-meter').firstElementChild as HTMLElement).style.width = pct.toFixed(1) + '%';
  } else {
    $('a-use-txt').textContent = formatBytes(s.used_bytes) + ' / Unlimited';
    $('a-meter').hidden = true;
  }

  const dnsRows: string[] = [];
  if (s.dns.ipv4) dnsRows.push(dnsItem('DNS IPv4', s.dns.ipv4));
  if (s.dns.ipv6) dnsRows.push(dnsItem('DNS IPv6', s.dns.ipv6));
  if (s.dns.doh) dnsRows.push(dnsItem('DNS over HTTPS (DoH)', s.dns.doh));
  if (s.dns.dot) dnsRows.push(dnsItem('DNS over TLS (DoT)', s.dns.dot));
  $('a-dns').innerHTML = dnsRows.length ? dnsRows.join('') : '<div class="muted">Use this server IP as your DNS server.</div>';
}

(async function main() {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js').catch(() => { /* ignore */ });
  }

  let deferredPrompt: any = null;
  window.addEventListener('beforeinstallprompt', (e: any) => {
    e.preventDefault();
    deferredPrompt = e;
    $('a-pwa').hidden = false;
  });
  $('a-install').addEventListener('click', async () => {
    if (!deferredPrompt) return;
    deferredPrompt.prompt();
    await deferredPrompt.userChoice;
    deferredPrompt = null;
    $('a-pwa').hidden = true;
  });
  const isIOS = /iPad|iPhone|iPod/.test(navigator.userAgent) && !(window as any).MSStream;
  const isStandalone = window.matchMedia('(display-mode: standalone)').matches || (navigator as any).standalone;
  if (isIOS && !isStandalone) $('a-ios').hidden = false;

  try {
    const info = await req<{ title: string }>('api/info');
    if (info.title) {
      $('a-title').textContent = info.title;
      document.title = info.title;
    }
  } catch { /* ignore */ }

  // Clear legacy localStorage secret if present from an older version.
  try { localStorage.removeItem('dnsui_cauth_token'); } catch { /* ignore */ }

  const params = new URLSearchParams(location.search);
  const hashTok = location.hash.startsWith('#t=') ? decodeURIComponent(location.hash.slice(3)) : '';
  const urlTok = (hashTok || params.get("t") || '').trim();
  if (urlTok || location.hash) {
    history.replaceState(null, '', location.pathname);
  }

  const autoBox = $<HTMLInputElement>('a-auto');
  autoBox.checked = localStorage.getItem(AUTO_KEY) === '1';
  autoBox.addEventListener('change', () => { localStorage.setItem(AUTO_KEY, autoBox.checked ? '1' : '0'); });

  async function loadStatus(enrollToken: string, autoRegister: boolean) {
    try {
      const s = await req<AuthStatus>('api/status', enrollToken ? { token: enrollToken } : {});
      render(s);
      if (autoRegister && autoBox.checked && !s.authorized && s.enabled && !s.blocked) {
        const updated = await req<AuthStatus>('api/register', {});
        render(updated);
        showMsg('IP automatically authorized: ' + updated.detected_ip, true);
      }
    } catch (e: any) {
      $('a-login').hidden = false;
      $('a-app').hidden = true;
      if (enrollToken || (e && e.status !== 401)) {
        $('a-login-err').textContent = e.message || String(e);
        $('a-login-err').hidden = false;
      }
    }
  }

  $('a-signin').addEventListener('click', async () => {
    const t = $<HTMLInputElement>('a-tok').value.trim();
    if (!t) return;
    $('a-login-err').hidden = true;
    $<HTMLInputElement>('a-tok').value = '';
    await loadStatus(t, false);
  });

  $('a-signout').addEventListener('click', async () => {
    try { await req('api/logout', {}); } catch { /* ignore */ }
    $('a-app').hidden = true;
    $('a-login').hidden = false;
    $<HTMLInputElement>('a-tok').value = '';
    showMsg('', true);
  });

  $('a-auth').addEventListener('click', async () => {
    showMsg('', true);
    try {
      const s = await req<AuthStatus>('api/register', {});
      render(s);
      showMsg(s.changed ? 'Authorized IP: ' + s.detected_ip : 'Your IP is already authorized', true);
    } catch (e: any) { showMsg(e.message || String(e), false); }
  });

  $('a-manual-go').addEventListener('click', async () => {
    const ip = $<HTMLInputElement>('a-manual-ip').value.trim();
    if (!ip) return;
    showMsg('', true);
    try {
      const s = await req<AuthStatus>('api/register', { ip });
      $<HTMLInputElement>('a-manual-ip').value = '';
      render(s);
      showMsg('Added IP: ' + ip, true);
    } catch (e: any) { showMsg(e.message || String(e), false); }
  });

  document.addEventListener('click', async e => {
    const t = e.target as HTMLElement;
    const rm = t.closest('[data-rm]');
    if (rm) {
      const ip = rm.getAttribute('data-rm')!;
      try {
        const s = await req<AuthStatus>('api/remove', { ip });
        render(s);
        showMsg('Removed IP: ' + ip, true);
      } catch (er: any) { showMsg(er.message || String(er), false); }
      return;
    }
    const cp = t.closest('[data-copy]');
    if (cp) {
      const val = cp.getAttribute('data-copy') || '';
      navigator.clipboard.writeText(val).then(() => showMsg('Copied ' + val, true), () => showMsg('Copy failed', false));
    }
  });

  await loadStatus(urlTok, true);
})();
