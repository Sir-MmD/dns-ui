interface RegistrationState {
  ip: string;
  ready: boolean;
  registered_ip?: string;
  blocked?: boolean;
}

interface InstallPromptEvent extends Event {
  prompt(): Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

const form = document.querySelector<HTMLFormElement>('#register-form')!;
const inviteField = document.querySelector<HTMLElement>('#invite-field')!;
const invite = document.querySelector<HTMLInputElement>('#invite')!;
const register = document.querySelector<HTMLButtonElement>('#register-button')!;
const install = document.querySelector<HTMLButtonElement>('#install-button')!;
const message = document.querySelector<HTMLElement>('#registration-message')!;
let linkCode = location.hash.slice(1);

if (linkCode) history.replaceState(null, '', location.pathname);

function showMessage(text: string, style = '') {
  message.textContent = text;
  message.className = 'callout ' + style;
  message.hidden = !text;
}

function showState(state: RegistrationState) {
  document.querySelector<HTMLElement>('#current-ip')!.textContent = state.ip;
  document.querySelector<HTMLElement>('#address')!.hidden = false;
  const needsInvite = !state.ready && !linkCode;
  inviteField.hidden = invite.disabled = !needsInvite;
  invite.required = needsInvite;
  form.hidden = false;
  if (state.registered_ip === state.ip && !linkCode) {
    showMessage(state.blocked ? 'This IP is registered. DNS access is currently blocked for this client.' : 'This IP is registered for DNS access.', state.blocked ? 'warn' : 'ok');
  } else {
    showMessage(state.ready && !linkCode ? 'Your network address changed. Register this IP to update DNS access.' : '');
  }
}

async function request(method: 'GET' | 'POST', code = ''): Promise<RegistrationState> {
  let response: Response;
  try {
    response = await fetch('registration', method === 'POST' ? {
      method, headers: { 'Content-Type': 'application/json', 'X-DNS-UI': '1' },
      body: JSON.stringify({ invite: code }), cache: 'no-store',
    } : { cache: 'no-store' });
  } catch {
    throw new Error('Can’t reach DNS-UI. Check your connection and try again.');
  }
  const data = await response.json().catch(() => undefined);
  if (!response.ok || !data) {
    const error = new Error(data?.error || 'DNS-UI did not return a registration status.');
    if (response.status === 401) error.name = 'RegistrationExpired';
    throw error;
  }
  return data as RegistrationState;
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  let code = linkCode || invite.value.trim();
  if (code.includes('#')) code = code.slice(code.lastIndexOf('#') + 1);
  register.disabled = true;
  showMessage('Registering your IP…');
  try {
    const state = await request('POST', code);
    linkCode = invite.value = '';
    showState(state);
  } catch (error) {
    if (error instanceof Error && error.name === 'RegistrationExpired') {
      linkCode = '';
      inviteField.hidden = invite.disabled = false;
      invite.required = true;
    }
    showMessage(error instanceof Error ? error.message : 'Could not register your IP.', 'err');
  } finally {
    register.disabled = false;
  }
});

async function refresh() {
  if (register.disabled) return;
  try {
    const state = await request('GET');
    if (!register.disabled) showState(state);
  } catch (error) {
    if (!register.disabled) showMessage(error instanceof Error ? error.message : 'Could not check your IP.', 'err');
  }
}

window.addEventListener('hashchange', () => location.reload());
window.addEventListener('online', refresh);
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
refresh();

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('service-worker.js').catch(() => { /* registration works in the browser */ });
}

let promptEvent: InstallPromptEvent | undefined;
window.addEventListener('beforeinstallprompt', event => {
  event.preventDefault();
  promptEvent = event as InstallPromptEvent;
  install.hidden = false;
});
install.addEventListener('click', async () => {
  const prompt = promptEvent;
  if (!prompt) return;
  promptEvent = undefined;
  install.hidden = true;
  await prompt.prompt();
});
