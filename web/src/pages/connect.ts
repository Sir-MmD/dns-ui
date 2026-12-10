import { $, ApiError, bytes, get, post, start } from '../common';

interface Client { name: string; enabled: boolean; blocked: boolean; limit_gb: number; speed_mbps: number; used_bytes: number; ips: string[] }
interface State { enabled: boolean; ip: string; registered: boolean; client: Client | null }

start(async () => {
  const fromLink = new URLSearchParams(location.search).get('key') || '';
  const key = $<HTMLInputElement>('key');
  key.value = fromLink;

  // the panel answers with the address it sees, so there is no external lookup to make
  let state: State;
  try { state = await get<State>('connect' + (fromLink ? '?key=' + encodeURIComponent(fromLink) : '')); }
  catch (e) { show('Could not reach the panel.'); return; }

  $('ip').textContent = state.ip || 'unknown';
  if (!state.enabled) { $('off').hidden = false; $('cn-form').hidden = true; return; }
  if (state.client) draw(state.client, state.registered);
  else if (fromLink) show('That link is not valid any more. Ask the admin for a new one.');

  function show(msg: string) {
    $('err-t').textContent = msg;
    $('err').hidden = !msg;
  }

  function draw(c: Client, registered: boolean) {
    $('done').hidden = false;
    $('c-name').textContent = c.name;
    const badge = $('c-badge');
    badge.textContent = c.blocked ? 'Stopped' : c.enabled ? 'Active' : 'Off';
    badge.className = 'badge ' + (c.blocked || !c.enabled ? 'err' : 'ok');
    const lim = c.limit_gb * 1e9;
    const over = c.limit_gb > 0 && c.used_bytes >= lim;
    const pct = c.limit_gb > 0 ? Math.min(100, c.used_bytes / lim * 100) : 0;
    $('c-use').innerHTML = '<span' + (over ? ' style="color:var(--warn)"' : '') + '>' + bytes(c.used_bytes) + ' / ' + (c.limit_gb ? c.limit_gb + ' GB' : 'no limit') + '</span>'
      + (c.limit_gb ? '<div class="meter' + (over ? ' meter--warn' : '') + '"><i style="width:' + pct + '%"></i></div>' : '');
    $('c-note').textContent = registered
      ? 'This device is registered. Your DNS traffic now uses this client.'
      : 'This link belongs to ' + c.name + '. Register to replace the address this link used before.';
    if (registered) { $('cn-form').hidden = true; return; }
    $('cn-form').hidden = false;
    $('go-t').textContent = state.client ? 'Register this address instead' : 'Register this device';
  }

  key.addEventListener('input', () => { show(''); $('go-t').textContent = 'Register this device'; });
  $('go').addEventListener('click', async () => {
    const k = key.value.trim();
    if (!k) { show('Paste the key from your link.'); key.focus(); return; }
    const b = $('go');
    b.classList.add('busy');
    try {
      const r = await post<{ ok: boolean; ip: string; client: Client }>('connect', { key: k });
      state.client = r.client;
      $('ip').textContent = r.ip;
      draw(r.client, true);
    } catch (e) {
      show(e instanceof ApiError ? e.message.charAt(0).toUpperCase() + e.message.slice(1) + '.' : 'Could not register this address.');
    } finally { b.classList.remove('busy'); }
  });

  // an installed copy opens the same page, and this one still works without a connection
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('connect-sw.js', { scope: './connect' }).catch(() => { /* not served under this path */ });
}, { chrome: false });
