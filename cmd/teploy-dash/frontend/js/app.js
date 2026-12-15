// ── Top loading bar ──
// A blue→white light sweeps left→right across the bottom of the header while
// any request is in flight, and completes at the right edge when it finishes.
// Replaces the old inline spinners; driven by every api/rawFetch call below.
const progressBar = {
  inflight: 0,
  generation: 0, // F064: a newer request's start() invalidates older hide timers
  hideTimer: null,
  resetTimer: null,
  _el() { return document.getElementById('load-bar'); },
  start() {
    this.inflight++;
    // F064: cancel a pending hide/reset from a previous completion — a new
    // request beginning inside the 220ms window used to have its bar hidden
    // (and width zeroed) by the OLD timers while it was loading.
    this.generation++;
    clearTimeout(this.hideTimer);
    clearTimeout(this.resetTimer);
    if (this.inflight !== 1) return; // only kick off on the first in-flight req
    const el = this._el();
    if (!el) return;
    el.style.transition = 'none';
    el.style.width = '0%';
    el.style.opacity = '1';
    void el.offsetWidth; // reflow so the reset lands before the sweep animates
    el.style.transition = '';
    el.style.width = '90%'; // race toward the right, easing as it goes
  },
  done() {
    if (this.inflight > 0) this.inflight--;
    if (this.inflight !== 0) return; // wait until every request has settled
    const el = this._el();
    if (!el) return;
    el.style.width = '100%'; // snap to the right edge — loading complete
    const generation = this.generation;
    this.hideTimer = setTimeout(() => {
      if (this.inflight || generation !== this.generation) return;
      el.style.opacity = '0';
      this.resetTimer = setTimeout(() => {
        if (!this.inflight && generation === this.generation) el.style.width = '0%';
      }, 300);
    }, 220);
  },
};

async function trackedFetch(...args) {
  progressBar.start();
  try {
    return await fetch(...args);
  } finally {
    progressBar.done();
  }
}

// ── API Client ──
// requestJSON is the single shared parser: it checks HTTP status (a plain-text
// 401/500 used to surface as a JSON parse error), understands 204, rejects
// non-JSON success payloads, and unwraps the {data: ...} envelope when asked
// (raw endpoints like monitors answer directly).
async function requestJSON(url, options = {}, unwrap = true) {
  const {body, _meta, ...init} = options;
  const headers = new Headers(init.headers || {});
  headers.set('Accept', 'application/json');
  if (body !== undefined) headers.set('Content-Type', 'application/json');
  const response = await trackedFetch(url, {
    ...init, headers, credentials: 'same-origin', cache: 'no-store',
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (_meta) _meta.etag = response.headers.get('ETag') || '';
  if (response.status === 401) {
    window.dispatchEvent(new CustomEvent('teploy:unauthorized'));
  }
  if (response.status === 204 || response.status === 205) return null;
  const text = await response.text();
  const media = response.headers.get('Content-Type') || '';
  let payload;
  if (media.includes('json') && text) {
    try { payload = JSON.parse(text); }
    catch { if (response.ok) throw new Error('Invalid JSON response'); }
  }
  if (!response.ok || payload?.error) {
    const detail = typeof payload?.error === 'string' ? payload.error : payload?.error?.message;
    const fallback = media.startsWith('text/plain') ? text.trim().slice(0, 512) : '';
    const error = new Error(detail || fallback || `Request failed (HTTP ${response.status})`);
    error.status = response.status;
    error.payload = payload;
    throw error;
  }
  if (payload === undefined) throw new Error('Expected a JSON response');
  if (!unwrap) return payload;
  if (payload === null || typeof payload !== 'object' || !Object.hasOwn(payload, 'data')) {
    throw new Error('Unexpected API response shape');
  }
  return payload.data;
}

const api = {
  get: (url, options = {}) => requestJSON(url, options, true),
  post: (url, body, options = {}) => requestJSON(url, {...options, method: 'POST', body}, true),
  put: (url, body, options = {}) => requestJSON(url, {...options, method: 'PUT', body}, true),
  del: (url, options = {}) => requestJSON(url, {...options, method: 'DELETE'}, true),
};

// ── Raw fetch helper for monitors (they return data directly, not wrapped) ──
const rawFetch = {
  get: (url, options = {}) => requestJSON(url, options, false),
  post: (url, body, options = {}) => requestJSON(url, {...options, method: 'POST', body}, false),
  del: (url, options = {}) => requestJSON(url, {...options, method: 'DELETE'}, false),
};

// An enqueued operation, not a completed result. Mutating actions now return
// one of these, so callers must follow it rather than report success.
function isOperation(result) {
  return !!(result && typeof result === 'object' && result.id && result.status && result.request);
}

// ── Deploy-form host readiness (D03 onboarding preflight) ──
// Shared by the two deploy forms (projects page + project detail). Loads
// /api/onboarding/preflight for the selected server and exposes the checks:
// blocking failures gate the Deploy button (canDeploy), warnings render
// non-blocking, and an unreadable preflight leaves readiness UNKNOWN and
// gated — never a silent pass. Late responses are dropped when the server
// selection changed mid-flight.
function withDeployReadiness(component) {
  component.preflight = null;
  component.preflightLoading = false;
  component.preflightError = null;
  component.loadPreflight = async function () {
    const server = this.deployForm && this.deployForm.server;
    this.preflight = null;
    this.preflightError = null;
    if (!server) return;
    this.preflightLoading = true;
    try {
      const env = await api.get('/api/onboarding/preflight?server=' + encodeURIComponent(server));
      if (this.deployForm.server !== server) return;
      this.preflight = env;
    } catch (e) {
      if (this.deployForm.server === server) this.preflightError = e.message;
    } finally {
      if (this.deployForm.server === server) this.preflightLoading = false;
    }
  };
  component.resetPreflight = function () {
    this.preflight = null;
    this.preflightLoading = false;
    this.preflightError = null;
  };
  Object.defineProperties(component, {
    preflightChecks: {
      get() { return (this.preflight && this.preflight.checks) || []; },
      enumerable: true,
    },
    blockingChecks: {
      get() { return this.preflightChecks.filter((c) => c.severity === 'blocking' && c.result !== 'pass'); },
      enumerable: true,
    },
    warningChecks: {
      get() { return this.preflightChecks.filter((c) => c.severity === 'warning' && c.result !== 'pass'); },
      enumerable: true,
    },
    canDeploy: {
      get() {
        const f = this.deployForm;
        if (!f || !f.app || !f.image || !f.domain || !f.server) return false;
        if (this.preflightLoading || this.preflightError || !this.preflight) return false;
        return this.preflight.ready !== false;
      },
      enumerable: true,
    },
  });
  // Spec P2: a NEW app deployed from the form is created with its settings
  // in Teploy (editable here and by any client) when the CLI can; an app
  // already on that server redeploys exactly as before.
  component.deployRequest = async function (f) {
    const body = { ...f };
    const exists = (this.apps || []).some((a) => (a.app ?? a.name) === f.app && a.server === f.server);
    if (!exists) {
      const caps = await api.get('/api/capabilities').catch(() => null);
      if (caps && caps.features && caps.features.deploy_home) body.home = 'teploy';
    }
    return body;
  };
  component.preflightCheckClass = function (c) {
    return 'preflight-check check-' + c.result + ' sev-' + c.severity;
  };
  return component;
}

// ── Async view states (D07: misleading states are P0) ──
// withAsyncLoad gives a page the four-state discipline every async surface
// must distinguish: loading / error / empty / stale.
//   - loadError: the last FAILED load's message (null after a success);
//   - loadedAt:  the last SUCCESSFUL load's time (null until one lands).
// Derived:
//   - loadFailed:   a failure with no data behind it — render the error
//     state with a Retry, never the empty state (which used to claim "no
//     monitors yet" while the API was down);
//   - showingStale: a failure with earlier data still displayed — keep the
//     data and name its age and the exact failure; it must not paint as
//     fresh and it must not vanish.
// The empty state renders only after a successful load.
function withAsyncLoad(component) {
  component.loadError = null;
  component.loadedAt = null;
  Object.defineProperties(component, {
    loadFailed: { get() { return !!this.loadError; }, enumerable: true },
    showingStale: { get() { return !!this.loadError && !!this.loadedAt; }, enumerable: true },
  });
  component.staleBannerText = function () {
    if (!this.showingStale) return '';
    return 'Showing data from ' + formatObservedAt(this.loadedAt) + ' — refresh failed: ' + this.loadError;
  };
  return component;
}

// ── Toast ──
function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 4000);
}

// ── Theme ──
// F064: storage access can throw (locked-down browsers, disabled storage) —
// a throw here used to abort Alpine initialization; unexpected stored
// values normalize to dark.
function readTheme() {
  try {
    const saved = localStorage.getItem('teploy-theme');
    return saved === 'light' ? 'light' : 'dark';
  } catch { return 'dark'; }
}

function initTheme() {
  const saved = readTheme();
  document.documentElement.setAttribute('data-theme', saved);
  return saved;
}

function setTheme(mode) {
  const next = mode === 'light' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  try { localStorage.setItem('teploy-theme', next); } catch {}
  return next;
}

function toggleTheme() {
  return setTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
}

// formatObservedAt renders a timestamp for humans; unparseable values pass
// through verbatim rather than rendering "Invalid Date". Top-level so both
// the fleet pages and the shared async-state helper (withAsyncLoad) use one
// formatter.
function formatObservedAt(iso) {
  const date = new Date(iso);
  return isNaN(date.getTime()) ? String(iso) : date.toLocaleString();
}

// opDotClass colours an operation's status dot: in progress is a pulsing
// blue (never the green of a finished success), succeeded green, failed or
// interrupted red, canceled or otherwise settled grey.
function opDotClass(status) {
  if (['queued', 'running', 'cancel_requested', 'stopping'].includes(status)) return 'active';
  if (status === 'succeeded') return 'running';
  if (status === 'failed' || status === 'interrupted') return 'stopped';
  return 'idle';
}

// arr: a list from a response field, or empty when the field is missing or
// not a list (a mis-shaped response must not break the page that reads it).
function arr(v) { return Array.isArray(v) ? v : []; }

// "Protect my data" states, shared by the Backups page and Home so the two
// never disagree. protected_except is protected: what is left out was the
// owner's own choice.
function backupSetupDone(state) { return state === 'protected' || state === 'protected_except'; }
function backupSetupStateLabel(state) {
  return ({
    not_protected: 'not backed up', unknown: 'could not be read', capped: 'daily cap reached',
    unreachable: 'cannot reach storage', empty: 'nothing to back up yet',
    waiting_first_backup: 'waiting for the first backup', late: 'backups are late', failing: 'backups are failing',
    waiting_restore_test: 'waiting for a restore test', guard_skipped: 'restore test put off',
    restore_test_failed: 'restore test failed', restore_test_overdue: 'restore test overdue',
    not_covered: 'not fully backed up', protected_except: 'protected, with exceptions', all_skipped: 'skipped',
    protected: 'protected',
  })[state] || state;
}
function backupSetupStateClass(state) {
  if (backupSetupDone(state)) return 'green';
  if (state === 'failing' || state === 'restore_test_failed' || state === 'unreachable' || state === 'not_protected' || state === 'not_covered') return 'red';
  if (state === 'empty' || state === 'unknown' || state === 'all_skipped') return 'gray';
  return 'yellow';
}

// The one date helper (2026-11 rework). Times read as relative text ("5 min
// ago", "in 3 h") with the exact local time in a title attribute: in
// templates, x-time="<iso>" does both; relTime / ageText give the text where
// a time is part of a longer sentence.
function ageText(seconds) {
  const future = seconds < 0;
  const abs = Math.abs(seconds);
  if (abs < 90) return 'just now';
  const minutes = Math.round(abs / 60);
  let text;
  if (minutes < 120) text = `${minutes} min`;
  else if (minutes / 60 < 48) text = `${Math.round(minutes / 60)} h`;
  else text = `${Math.round(minutes / 1440)} days`;
  return future ? 'in ' + text : text + ' ago';
}
function relTime(iso) {
  if (!iso || String(iso).startsWith('0001')) return '';
  const t = Date.parse(iso);
  if (isNaN(t)) return String(iso);
  return ageText(Math.round((Date.now() - t) / 1000));
}

// ── Confirm dialog (2026-11 rework) ──
// One dialog for every confirmation and every question that used to be a
// browser confirm() or prompt(). askConfirm resolves true/false; a `typed`
// name must be typed exactly before the confirm button enables. askForm
// shows labelled fields and resolves their values, or null when cancelled.
//   askConfirm({ title, message, confirmLabel, danger, typed })
//   askForm({ title, message, confirmLabel, danger, typed, fields: [{ key, label, value, type, placeholder, hint, required, minLength }] })
function askConfirm(opts) {
  if (typeof opts === 'string') opts = questionDialog(opts);
  return Alpine.store('dialog').open({ ...opts, kind: 'confirm' });
}
// questionDialog turns a one-string question ("Remove x?\n\nWhat happens.")
// into dialog options: the question is the title, the rest the message, and
// the confirm button is named by the question's verb.
function questionDialog(text) {
  let title = String(text), message = '';
  const para = title.indexOf('\n\n');
  if (para > 0) { message = title.slice(para + 2); title = title.slice(0, para); }
  else {
    const q = title.indexOf('? ');
    if (q > 0) { message = title.slice(q + 2); title = title.slice(0, q + 1); }
  }
  const verb = (title.match(/^(Sign out|Roll back|[A-Z][a-z]+)/) || [''])[0];
  const labels = { Roll: 'Roll back', Edit: 'Switch', Poll: 'Poll now', Put: 'Start maintenance', Restore: 'Restore settings' };
  const danger = /^(Delete|Remove|Revoke|Stop|Roll|Sign out|Restart|Reset)\b/.test(title);
  return { title, message, confirmLabel: labels[verb] || verb || 'Confirm', danger };
}
function askForm(opts) { return Alpine.store('dialog').open({ ...opts, kind: 'form' }); }

// ── Accessibility helpers ──
// trapDialogFocus keeps Tab/Shift+Tab inside an open dialog (A49/A58).
// Attach with @keydown.tab on the dialog overlay; focus is kept within the
// focusable controls it contains, wrapping at both ends. Mechanical by
// design: no heuristics, just the wrap.
function trapDialogFocus(e) {
  const container = e.currentTarget;
  if (!container) return;
  const focusables = Array.from(container.querySelectorAll(
    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
  )).filter(el => el.offsetParent !== null);
  if (!focusables.length) return;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = document.activeElement;
  const outside = !container.contains(active);
  if (e.shiftKey && (active === first || outside)) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && (active === last || outside)) {
    e.preventDefault();
    first.focus();
  }
}

// ── Auth ──
// F063: a failed logout must not navigate as though the session ended —
// the server is the authority; only an acknowledged sign-out does.
async function logout() {
  try {
    const response = await fetch('/api/logout', {method: 'POST', credentials: 'same-origin', cache: 'no-store'});
    if (!response.ok) throw new Error(`sign-out failed (HTTP ${response.status})`);
    location.replace('/login');
  } catch (e) {
    showToast(`${e.message}. Your session may still be active — retry before walking away.`, 'error');
  }
}

// randomID generates resource IDs without crypto.randomUUID, which exists
// only in secure contexts (A57) — crypto.getRandomValues does not have that
// restriction.
function randomID() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('').slice(0, 21);
}

// authRole reads the role out of /api/auth/me's envelope: {mode, user:{role}}
// when auth is enabled, {mode:"disabled", ...} when it is off (A05).
function authRole(me) {
  if (!me) return null;
  if (me.mode === 'disabled') return 'admin';
  return (me.user && me.user.role) || me.role || null;
}

// authCaps reads the effective capability set out of /api/auth/me (X03).
// Null (network failure / unknown) means "don't guess" — the server is the
// enforcement point; this only chooses which panel shape to request first.
function authCaps(me) {
  if (!me) return null;
  if (me.mode === 'disabled') return ['*'];
  const caps = me.capabilities || (me.user && me.user.capabilities) || [];
  return Array.isArray(caps) ? caps : [];
}

// formatInterval names common check intervals (hourly, daily, weekly) and
// falls back to "every N h".
function formatInterval(hours) {
  const h = Number(hours);
  if (!Number.isFinite(h) || h <= 0) return '';
  return { 1: 'hourly', 24: 'daily', 168: 'weekly' }[h] || (h % 24 === 0 ? `every ${h / 24} days` : `every ${h} h`);
}

// routeTab reads the ?tab= of a route's params: one of the page's tab names,
// else the page's default tab.
function routeTab(params, allowed, fallback) {
  const t = params && params.tab;
  return allowed.includes(t) ? t : fallback;
}
const APP_TABS = ['general', 'settings', 'repository', 'env', 'logs', 'deploys', 'releases', 'history', 'backups', 'kv'];
const SERVER_TABS = ['overview', 'proxy', 'cleanup'];
const SETTINGS_TABS = ['servers', 'groups', 'notifications', 'registry', 'mcp', 'users', 'sso', 'links', 'integrations', 'git-sources', 'account'];
const BACKUP_TABS = ['coverage', 'setup', 'restore-tests'];

// Header destinations (2026-11 nav rework): Home, Apps, Servers, Monitoring,
// Backups, Activity, then Settings. Every page belongs to one.
const NAV_SECTIONS = {
  'homepage': 'home',
  'projects': 'apps', 'project-detail': 'apps', 'app-detail': 'apps', 'templates': 'apps',
  'servers': 'servers', 'server-detail': 'servers', 'cleanup': 'servers',
  'monitors': 'monitoring', 'monitor-detail': 'monitoring', 'domains': 'monitoring', 'alerts': 'monitoring',
  'backups': 'backups',
  'operations': 'activity', 'operation-detail': 'activity',
  'settings': 'settings',
};
// Hub list pages that share a tab strip; each tab is its own page and URL.
const HUB_APPS = [['projects', 'Apps'], ['templates', 'Templates']];
const HUB_SERVERS = [['servers', 'Servers'], ['cleanup', 'Cleanup']];
const HUB_MONITORING = [['monitors', 'Uptime'], ['domains', 'Domains'], ['alerts', 'Alerts']];
const HUB_TABS = {
  'projects': HUB_APPS, 'templates': HUB_APPS,
  'servers': HUB_SERVERS, 'cleanup': HUB_SERVERS,
  'monitors': HUB_MONITORING, 'domains': HUB_MONITORING, 'alerts': HUB_MONITORING,
};

// restoreTestRows merges the automatic (dash-owned, from /api/backups) and
// hand-added (/api/restore-tests) restore tests into one list for the
// Backups > Restore tests table.
function restoreTestRows(automatic, manual) {
  const rows = [];
  for (const t of automatic || []) {
    const last = t.last_run;
    rows.push({
      key: 'auto:' + t.id, auto: t, manual: null,
      label: [t.server, t.app || t.accessory, t.database].filter(Boolean).join(' · '),
      engine: t.engine || '',
      addedBy: t.adopted ? 'Automatic (adopted)' : 'Automatic',
      state: !last ? 'never' : last.skipped ? 'skipped' : last.ok ? 'ok' : 'failed',
      lastText: !last ? 'not yet' : last.skipped ? last.skipped : last.ok ? 'passed' : 'failed',
    });
  }
  for (const t of manual || []) {
    const ran = t.last_run_at && !String(t.last_run_at).startsWith('0001');
    rows.push({
      key: 'manual:' + t.id, auto: null, manual: t,
      label: [t.server, t.app + '/' + t.accessory].join(' · '),
      engine: '',
      addedBy: 'By hand',
      state: !ran ? 'never' : t.last_ok ? 'ok' : 'failed',
      lastText: !ran ? 'never run' : t.last_ok ? 'passed' : 'failed',
    });
  }
  return rows;
}

// ── Alpine.js App ──
document.addEventListener('alpine:init', () => {
  // ── Router Store ──
  // URL-routed navigation: every page has a real path (history API), so
  // views are linkable, reloadable, and back/forward work. The server serves
  // index.html for unknown routes (SPA fallback), so deep links resolve.
  // The store API (page/params/navigate) is unchanged — pages don't know.
  //
  // D07 IA regroup: the canonical paths are unchanged (stable URLs), and
  // task-named ALIASES follow the same pages — /projects, /fleet,
  // /activity deep-link to the same views. Canonical entries stay FIRST in
  // the table so navigate() keeps pushing canonical URLs; aliases only add
  // matchURL recognition. Remove an alias and its links break, so treat them
  // as stable as the canonical paths.
  const ROUTES = [
    { page: 'homepage', path: '/' },
    { page: 'projects', path: '/deployments' },
    { page: 'project-detail', path: '/deployments/groups/:group/:project' },
    { page: 'app-detail', path: '/deployments/:server/:name' },
    { page: 'monitors', path: '/monitors' },
    { page: 'monitor-detail', path: '/monitors/:id' },
    { page: 'domains', path: '/domains' },
    { page: 'alerts', path: '/alerts' },
    { page: 'cleanup', path: '/cleanup' },
    { page: 'backups', path: '/backups' },
    { page: 'templates', path: '/templates' },
    { page: 'servers', path: '/servers' },
    { page: 'server-detail', path: '/servers/:name' },
    { page: 'operations', path: '/operations' },
    { page: 'operation-detail', path: '/operations/:id' },
    { page: 'settings', path: '/settings' },
    // Task-named aliases (D07): same pages, task-meaningful paths.
    { page: 'projects', path: '/projects' },
    { page: 'projects', path: '/apps' },
    { page: 'servers', path: '/fleet' },
    { page: 'server-detail', path: '/fleet/:name' },
    { page: 'operations', path: '/activity' },
    { page: 'operation-detail', path: '/activity/:id' },
    // Pages that became tabs (2026-11 nav rework): the old URLs open the
    // page and tab they moved to. `params` are fixed by the route.
    { page: 'server-detail', path: '/cleanup/:name', params: { tab: 'cleanup' } },
    { page: 'settings', path: '/siblings', params: { tab: 'integrations' } },
    { page: 'settings', path: '/sources', params: { tab: 'git-sources' } },
    { page: 'backups', path: '/restore-tests', params: { tab: 'restore-tests' } },
  ];
  // Page names from before the rework, still accepted by navigate().
  const MOVED_PAGES = {
    'cleanup-detail': (p) => ['server-detail', { name: p.server || p.name, tab: 'cleanup' }],
    'siblings': (p) => ['settings', { ...p, tab: 'integrations' }],
    'sources': (p) => ['settings', { ...p, tab: 'git-sources' }],
    'restore-tests': (p) => ['backups', { ...p, tab: 'restore-tests' }],
  };

  function routeToURL(page, params) {
    const route = ROUTES.find(r => r.page === page);
    if (!route) return '/';
    const used = new Set();
    const path = route.path.split('/').map(seg => {
      if (!seg.startsWith(':')) return seg;
      const key = seg.slice(1);
      used.add(key);
      return encodeURIComponent(params[key] ?? '');
    }).join('/') || '/';
    // Leftover params ride the query string so breadcrumb context (e.g.
    // fromGroup) survives reloads without polluting the path.
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (!used.has(k) && v !== null && v !== undefined && v !== '') qs.set(k, v);
    }
    const q = qs.toString();
    return q ? `${path}?${q}` : path;
  }

  function matchURL(pathname, search) {
    for (const route of ROUTES) {
      const want = route.path.split('/');
      const have = pathname.replace(/\/+$/, '').split('/');
      if (want.length !== have.length && !(route.path === '/' && pathname === '/')) continue;
      if (route.path === '/' && pathname !== '/') continue;
      const params = {};
      let ok = true;
      for (let i = 0; i < want.length; i++) {
        if (want[i].startsWith(':')) {
          // A malformed percent-escape (e.g. /apps/prod/web%zz) used to throw
          // out of decodeURIComponent and blank the whole app.
          try { params[want[i].slice(1)] = decodeURIComponent(have[i] || ''); }
          catch { return { page: 'homepage', params: {} }; }
        }
        else if (want[i] !== have[i]) { ok = false; break; }
      }
      if (!ok) continue;
      Object.assign(params, route.params || {});
      // Path-derived identifiers are authoritative: a conflicting query
      // parameter must not retarget the page onto another resource.
      for (const [k, v] of new URLSearchParams(search)) {
        if (!Object.hasOwn(params, k)) params[k] = v;
      }
      return { page: route.page, params };
    }
    return { page: 'homepage', params: {} };
  }

  Alpine.store('router', {
    page: 'homepage',
    params: {},
    // The header destination the current page belongs to.
    get section() { return NAV_SECTIONS[this.page] || ''; },
    // The page-level tabs (each its own URL) shown above a hub's list pages.
    get hubTabs() { return HUB_TABS[this.page] || null; },
    url(page, params = {}) { return routeToURL(page, params); },
    navigate(page, params = {}) {
      if (MOVED_PAGES[page]) [page, params] = MOVED_PAGES[page](params);
      this.page = page;
      this.params = params;
      history.pushState({ page, params }, '', routeToURL(page, params));
    },
    restore() {
      const { page, params } = matchURL(location.pathname, location.search);
      this.page = page;
      this.params = params;
    },
    // Tabs live in the URL as ?tab=<name> (the default tab is left out so
    // canonical URLs stay clean). A tab change replaces the current history
    // entry rather than pushing one: reload and shared links land on the tab,
    // Back leaves the page, and arrow-keying across a tab strip does not fill
    // the history.
    setTab(tab, fallback) {
      const params = { ...this.params };
      if (!tab || tab === fallback) delete params.tab; else params.tab = tab;
      if ((this.params.tab || '') === (params.tab || '')) return;
      this.params = params;
      history.replaceState({ page: this.page, params }, '', routeToURL(this.page, params));
    },
  });
  Alpine.store('router').restore();
  window.addEventListener('popstate', () => Alpine.store('router').restore());

  // x-scroll-hint on a horizontally scrolling strip: marks the sides that
  // have more content (.more-left / .more-right), which the CSS fades.
  if (Alpine.directive) {
    Alpine.directive('scroll-hint', (el, _, { cleanup }) => {
      const update = () => {
        const max = el.scrollWidth - el.clientWidth;
        el.classList.toggle('more-left', max > 1 && el.scrollLeft > 1);
        el.classList.toggle('more-right', max > 1 && el.scrollLeft < max - 1);
      };
      el.addEventListener('scroll', update, { passive: true });
      const ro = typeof ResizeObserver === 'function' ? new ResizeObserver(update) : null;
      if (ro) { ro.observe(el); for (const child of el.children) ro.observe(child); }
      // Keep the active tab in view: on open (its class lands after this
      // runs) and whenever the active tab changes.
      let shown = null, shownAt = -1;
      const reveal = () => {
        const active = el.querySelector('.active');
        if (active && (active !== shown || active.offsetLeft !== shownAt)) {
          shown = active; shownAt = active.offsetLeft;
          const left = active.offsetLeft - el.offsetLeft, right = left + active.offsetWidth;
          if (left < el.scrollLeft || right > el.scrollLeft + el.clientWidth) el.scrollLeft = Math.max(0, left - 24);
        }
        update();
      };
      const mo = typeof MutationObserver === 'function' ? new MutationObserver(reveal) : null;
      if (mo) mo.observe(el, { attributes: true, attributeFilter: ['class', 'style'], subtree: true, childList: true });
      setTimeout(reveal, 0);
      cleanup(() => { el.removeEventListener('scroll', update); if (ro) ro.disconnect(); if (mo) mo.disconnect(); });
    });
  }

  // x-time="<iso>": relative text, exact time on hover (the one date helper).
  if (Alpine.directive) {
    Alpine.directive('time', (el, { expression }, { effect, evaluateLater }) => {
      const read = evaluateLater(expression);
      effect(() => read((iso) => {
        el.textContent = relTime(iso) || '—';
        if (iso && !String(iso).startsWith('0001')) el.title = formatObservedAt(iso); else el.removeAttribute('title');
      }));
    });
  }

  Alpine.store('dialog', {
    current: null,
    values: {},
    typedValue: '',
    _resolve: null,
    _returnFocus: null,
    open(opts) {
      if (this._resolve) this._finish(false);
      this.current = { title: '', message: '', confirmLabel: 'Confirm', danger: false, typed: '', fields: [], ...opts };
      this.values = {};
      for (const f of this.current.fields) this.values[f.key] = f.value ?? '';
      this.typedValue = '';
      this._returnFocus = typeof document !== 'undefined' ? document.activeElement : null;
      return new Promise((resolve) => { this._resolve = resolve; });
    },
    canSubmit() {
      const c = this.current;
      if (!c) return false;
      if (c.typed && this.typedValue !== c.typed) return false;
      for (const f of c.fields) {
        const v = String(this.values[f.key] ?? '');
        if (f.required && !v.trim()) return false;
        if (f.minLength && v.length < f.minLength) return false;
      }
      return true;
    },
    submit() {
      if (!this.canSubmit()) return;
      this._finish(true);
    },
    cancel() { this._finish(false); },
    _finish(ok) {
      const c = this.current, resolve = this._resolve;
      const result = c && c.kind === 'form' ? (ok ? { ...this.values } : null) : !!ok;
      this.current = null;
      this._resolve = null;
      const back = this._returnFocus;
      this._returnFocus = null;
      if (back && typeof back.focus === 'function') setTimeout(() => back.focus(), 0);
      if (resolve) resolve(result);
    },
  });

  // ── Service-link icons ──
  // Built-in monochrome glyphs, drawn in the current text colour so they flip
  // with the theme instead of relying on the site's favicon. Favicons are fine
  // when they are colourful; the ones that are a dark mark (or a dark tile with
  // the mark cut out) read as a smudge against a dark header. Path data is
  // 24x24 viewBox; a link can supply its own via the Icon field in Settings.
  const LINK_GLYPHS = {
    'github.com': 'M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12',
    'x.com': 'M18.901 1.153h3.68l-8.04 9.19L24 22.846h-7.406l-5.8-7.584-6.638 7.584H.474l8.6-9.83L0 1.154h7.594l5.243 6.932ZM17.61 20.644h2.039L6.486 3.24H4.298Z',
    'twitter.com': 'M18.901 1.153h3.68l-8.04 9.19L24 22.846h-7.406l-5.8-7.584-6.638 7.584H.474l8.6-9.83L0 1.154h7.594l5.243 6.932ZM17.61 20.644h2.039L6.486 3.24H4.298Z',
  };

  // safeHttpURL returns url when it is an absolute http(s) URL and null
  // otherwise, for every :href bound to a URL another system supplied (a
  // sibling's discovery doc, an env var). The server already refuses
  // anything else (audit D-1); this is the render-side half, so a
  // javascript: or data: URL can never become a clickable link even if one
  // slips through. null makes Alpine drop the attribute entirely.
  window.safeHttpURL = function (url) {
    if (typeof url !== 'string' || url.trim() === '') return null;
    try {
      const u = new URL(url.trim());
      if ((u.protocol !== 'http:' && u.protocol !== 'https:') || !u.hostname || u.username || u.password) return null;
      return u.href;
    } catch { return null; }
  };

  // glyphPath returns the SVG path to draw for a link, or '' to fall back to
  // the favicon. An explicit icon always wins over the built-in table.
  window.linkGlyph = function (item) {
    if (item.icon) return item.icon;
    try {
      const host = new URL(item.url).hostname.replace(/^www\./, '');
      return LINK_GLYPHS[host] || '';
    } catch { return ''; }
  };

  // ── Header service links ──
  // Renders the shortcuts pinned in Settings > Links as icons on the right of
  // the header. Reads the same /api/homepage list the Home grid uses, and
  // reloads when either surface edits it.
  Alpine.data('navLinks', () => ({
    items: [],
    _alive: false,

    async init() {
      this._alive = true;
      await this.load();
      if (!this._alive) return; // destroyed during load (A50)
      window.addEventListener('teploy:links-changed', this._reload = () => this.load());
    },

    destroy() {
      this._alive = false;
      if (this._reload) window.removeEventListener('teploy:links-changed', this._reload);
    },

    async load() {
      try {
        const raw = (await api.get('/api/homepage')) || [];
        // Capped: the header is chrome, not a bookmarks bar.
        this.items = raw.filter(i => i.pinned).slice(0, 8).map(i => ({ ...i, _faviconFailed: false }));
      } catch (e) {
        this.items = [];
      }
    },

    faviconUrl(url) { return faviconCandidates(url)[0] || ''; },

    // Advance to the next candidate path before giving up on an icon. See
    // faviconCandidates.
    faviconError(item, el) {
      const list = faviconCandidates(item.url);
      const next = list[(list.indexOf(el.getAttribute('src')) + 1)] || '';
      if (next) { el.setAttribute('src', next); return; }
      item._faviconFailed = true;
    },

    iconLetters(name) {
      return name.trim().split(/\s+/).slice(0, 2).map(w => w[0].toUpperCase()).join('');
    },
  }));

  // Where a pinned app's icon might live.
  //
  // This used to be one hardcoded `origin + '/favicon.ico'`, in three copies.
  // That path is the 1999 convention and plenty of current software does not
  // serve it - teploy-arcade declares `<link rel="icon" type="image/svg+xml">`
  // and serves only `/favicon.svg`, which is correct and modern, and pinning it
  // here produced coloured initials instead of its icon.
  //
  // The bug survived because dash serves both paths for itself (server.go), so
  // the one app anybody tested this against could not fail.
  //
  // Ordered, not guessed: SVG first because an app that has one is saying so
  // deliberately, then the legacy path, then PNG. Reading <link rel="icon"> out
  // of the app's HTML would be more correct still and is not possible from
  // here - it is cross-origin, and these are arbitrary third-party apps.
  function faviconCandidates(url) {
    let origin;
    try { origin = new URL(url).origin; } catch { return []; }
    return [origin + '/favicon.svg', origin + '/favicon.ico', origin + '/favicon.png'];
  }

  // ── Theme Store ──
  Alpine.store('theme', {
    mode: initTheme(),
    toggle() {
      this.mode = toggleTheme();
    },
    set(mode) {
      this.mode = setTheme(mode);
    },
  });

  // ── CLI Status Banner ──
  Alpine.data('cliStatusBanner', () => ({
    installed: true,
    loading: true,
    async init() {
      try {
        const status = await rawFetch.get('/api/cli/status');
        this.installed = !!status?.installed;
      } catch { this.installed = false; }
      this.loading = false;
    },
  }));

  // ── Projects Page ──
  Alpine.data('projectsPage', () => withDeployReadiness({
    apps: [],
    groups: [],
    serverList: [],
    search: '',
    loading: true,
    loadError: null,
    deployingToGroup: null,
    deploying: false,
    deployForm: { app: '', image: '', domain: '', server: '', port: 80 },
    // Group suggestions (Programme B item 7): a diff accepted one at a time.
    suggestions: [],
    suggestionBusy: '',
    suggestionsSaving: false,
    suggestionsHidden: false,
    dismissedSuggestions: {},
    _alive: true,
    _staleRetry: null,

    async init() {
      await this.load();
      await this.loadSuggestions();
    },

    destroy() {
      this._alive = false;
      if (this._staleRetry) clearTimeout(this._staleRetry);
    },

    // Oldest observation behind the cards. The server answers from its last
    // fleet snapshot while it re-sweeps (stale-while-revalidate), so a page
    // must never present that snapshot's state as current: it shows the age
    // and re-reads once the sweep has had time to land.
    oldestObservedMs() {
      let oldest = Infinity;
      for (const a of this.apps || []) {
        const t = a.observed_at && !String(a.observed_at).startsWith('0001') ? new Date(a.observed_at).getTime() : NaN;
        if (!isNaN(t) && t < oldest) oldest = t;
      }
      return oldest === Infinity ? null : oldest;
    },

    fleetAge() {
      const t = this.oldestObservedMs();
      if (t === null) return '';
      const s = Math.max(0, Math.floor((Date.now() - t) / 1000));
      if (s < 60) return s + 's ago';
      if (s < 3600) return Math.floor(s / 60) + 'm ago';
      if (s < 86400) return Math.floor(s / 3600) + 'h ago';
      return Math.floor(s / 86400) + 'd ago';
    },

    async load({ silent = false } = {}) {
      if (this._staleRetry) { clearTimeout(this._staleRetry); this._staleRetry = null; }
      if (!silent) this.loading = true;
      this.loadError = null;
      try {
        const [groups, servers] = await Promise.all([
          api.get('/api/groups'),
          // /api/servers is viewer-readable; /api/config/servers is admin-only
          // and left a 403-catch producing an empty dropdown for editors.
          api.get('/api/servers'),
        ]);
        // Scoped memberships need envelope identities, including legacy
        // name-hash ids. Read the apps and ids from the SAME fleet snapshot
        // so a rename/name swap between requests cannot misbind a card.
        const scoped = (groups || []).some(g => (g.server_apps || []).length > 0 || (g.projects || []).some(p => (p.server_apps || []).length > 0));
        let apps;
        if (scoped) {
          const fleet = await api.get('/api/fleet');
          if (!Array.isArray(fleet?.servers)) throw new Error('Fleet identities unavailable');
          if (fleet.servers.length && fleet.servers.every(s => s.error)) {
            throw new Error(`Fleet app collection failed for all ${fleet.servers.length} server(s)`);
          }
          // Match /api/apps: only successful observations contribute apps.
          apps = fleet.servers.filter(s => !s.error).flatMap(s =>
            (s.apps || []).map(a => ({ ...a, server: s.server, server_id: s.id })));
        } else {
          apps = (await api.get('/api/apps')) || [];
        }
        // AppState's wire key is `app`; cards and routes use `name`.
        if (!this._alive) return;
        this.apps = apps.map(a => ({ ...a, name: a.app ?? a.name }));
        this.groups = groups || [];
        this.serverList = Object.keys(servers || {});
        // A snapshot older than the server's 60s cache window was served
        // while a fresh sweep runs; read again once (not a poll loop).
        const oldest = this.oldestObservedMs();
        if (!silent && oldest !== null && Date.now() - oldest > 60000) {
          this._staleRetry = setTimeout(() => { if (this._alive) this.load({ silent: true }); }, 8000);
        }
      } catch (e) {
        if (!this._alive) return;
        // A failed background re-read keeps the cards on screen; only a
        // failed visible load is an error state.
        if (silent) return;
        this.loadError = `Could not load deployments: ${e.message}`;
        showToast(this.loadError, 'error');
      }
      this.loading = false;
    },

    openDeployForm(groupName) {
      this.deployingToGroup = groupName;
      this.deployForm = { app: '', image: '', domain: '', server: '', port: 80 };
      this.resetPreflight();
    },

    async doDeploy(groupName) {
      const f = this.deployForm;
      if (!f.app || !f.image || !f.domain || !f.server) {
        showToast('All fields are required', 'error');
        return;
      }
      this.deploying = true;
      try {
        const op = await api.post('/api/deploy', await this.deployRequest(f));
        // Auto-assign the app to this group. A failure here is organizational
        // metadata only — warn separately rather than swallowing it or
        // pretending the deploy failed.
        if (groupName) {
          await api.post(`/api/groups/${encodeURIComponent(groupName)}/apps`, { app: f.app, server: f.server })
            .catch(e => showToast(`Deploy queued, but group assignment failed: ${e.message}`, 'error'));
        }
        this.deployingToGroup = null;
        this.deployForm = { app: '', image: '', domain: '', server: '', port: 80 };
        // A deploy is a queued operation — follow it live rather than
        // claiming success before the build has even started.
        if (isOperation(op)) {
          Alpine.store('router').navigate('operation-detail', { id: op.id });
          return;
        }
        showToast(`Deployed ${f.app} successfully`, 'success');
        await this.load();
      } catch (e) {
        showToast(e.message, 'error');
      } finally {
        this.deploying = false;
      }
    },

    // ── Group suggestions: one accept at a time, through the same API a
    // person uses (create if needed, then server-bound assignment per app).
    async loadSuggestions() {
      try {
        const data = await api.get('/api/group-suggestions');
        this.suggestions = (data && data.suggestions) || [];
      } catch (e) {
        this.suggestions = [];
      }
    },

    get visibleSuggestions() {
      return (this.suggestions || []).filter(s => !this.dismissedSuggestions[s.name]);
    },

    dismissSuggestion(name) {
      this.dismissedSuggestions[name] = true;
    },

    async acceptSuggestion(s) {
      if (this.suggestionsSaving) return;
      this.suggestionBusy = s.name;
      this.suggestionsSaving = true;
      try {
        if (!s.exists) {
          // Creating a group that appeared meanwhile is not an error.
          await api.post('/api/groups', { name: s.name }).catch(e => {
            if (e.status !== 409) throw e;
          });
        }
        for (const a of s.apps) {
          await api.post('/api/groups/' + encodeURIComponent(s.name) + '/apps', { app: a.app, server: a.server });
        }
        showToast('Grouped ' + s.apps.map(a => a.app).join(', ') + ' under ' + s.name, 'success');
        await this.load({ silent: true });
        await this.loadSuggestions();
      } catch (e) {
        showToast(e.message, 'error');
        await this.loadSuggestions();
      }
      this.suggestionBusy = '';
      this.suggestionsSaving = false;
    },

    get filteredApps() {
      if (!this.search) return this.apps || [];
      const q = this.search.toLowerCase();
      return (this.apps || []).filter(a =>
        a.name.toLowerCase().includes(q) ||
        a.server.toLowerCase().includes(q)
      );
    },

    groupedApps() {
      // Legacy bare names retain their old all-servers meaning. Scoped refs
      // match the pair; a server rename keeps its binding, while a new server
      // reusing the old name cannot inherit it.
      const belongs = (g, a) => (g.apps || []).includes(a.name) ||
        (g.server_apps || []).some(ref => a.server_id && ref.app === a.name && ref.server_id === a.server_id);
      const groups = (this.groups || []).map(g => {
        const inProject = a => (g.projects || []).some(p => belongs(p, a));
        const directApps = this.filteredApps.filter(a => belongs(g, a) && !inProject(a));
        const projects = (g.projects || []).map(p => ({
          ...p,
          resolvedApps: this.filteredApps.filter(a => belongs(p, a)),
        }));
        return { ...g, directApps, projects, system: false };
      });
      const ungrouped = this.filteredApps.filter(a => !(this.groups || []).some(g =>
        belongs(g, a) || (g.projects || []).some(p => belongs(p, a))));
      // Also shown while deploying into it, so a first deploy has a form
      // even before any app or group exists.
      if (ungrouped.length > 0 || this.deployingToGroup === 'Ungrouped') {
        groups.push({ name: 'Ungrouped', directApps: ungrouped, projects: [], system: true });
      }
      return groups;
    },

    openApp(app, fromProject, fromGroup) {
      Alpine.store('router').navigate('app-detail', { name: app.name, server: app.server, fromProject: fromProject || null, fromGroup: fromGroup || null });
    },

    openProject(groupName, projectName) {
      Alpine.store('router').navigate('project-detail', { group: groupName, project: projectName });
    },

    async createProject(groupName) {
      const form = await askForm({ title: 'New project in ' + groupName, confirmLabel: 'Create project',
        fields: [{ key: 'name', label: 'Project name', required: true, placeholder: 'storefront' }] });
      const name = form && form.name.trim();
      if (!name) return;
      try {
        await api.post(`/api/groups/${encodeURIComponent(groupName)}/projects`, { name });
        showToast('Project created', 'success');
        await this.load();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async createGroup() {
      const form = await askForm({ title: 'New group', confirmLabel: 'Create group',
        fields: [{ key: 'name', label: 'Group name', required: true, placeholder: 'Shop', hint: 'Groups hold projects, and projects hold apps.' }] });
      const name = form && form.name.trim();
      if (!name) return;
      try {
        await api.post('/api/groups', { name });
        showToast('Group created', 'success');
        await this.load();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async deleteProject(groupName, projectName) {
      if (!(await askConfirm(`Delete project "${projectName}"? Apps inside remain in the group.`))) return;
      try {
        await api.del(`/api/groups/${encodeURIComponent(groupName)}/projects/${encodeURIComponent(projectName)}`);
        showToast('Project deleted', 'success');
        await this.load();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async unassignFromGroup(groupName, app) {
      const appName = app.name;
      const group = (this.groups || []).find(g => g.name === groupName);
      const refs = (group?.server_apps || []).filter(ref => ref.app === appName);
      const scoped = refs.some(ref => ref.server_id === app.server_id);
      const query = scoped ? `?server_id=${encodeURIComponent(app.server_id)}` : '?legacy=1';
      if (!(await askConfirm(`Remove "${appName}" from group "${groupName}"?`))) return;
      try {
        await api.del(`/api/groups/${encodeURIComponent(groupName)}/apps/${encodeURIComponent(appName)}${query}`);
        showToast('App removed from group', 'success');
        await this.load();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },
  }));

  // ── Project Detail Page ──
  Alpine.data('projectDetailPage', () => withDeployReadiness(withAsyncLoad({
    apps: [],
    groups: [],
    serverList: [],
    loading: true,
    groupName: '',
    projectName: '',
    projectApps: [],
    deployingToProject: false,
    deploying: false,
    deployForm: { app: '', image: '', domain: '', server: '', port: 80 },

    generation: 0, destroyed: false,
    routeIdentity() { const r = Alpine.store('router'); return r.page === 'project-detail' ? JSON.stringify([r.params.group, r.params.project]) : ''; },
    current(generation) { return !this.destroyed && generation === this.generation && this.routeIdentity() === JSON.stringify([this.groupName, this.projectName]); },
    async init() {
      this.boundIdentity = this.routeIdentity();
      const initialLoad = this.bindRoute();
      this.routeEffect = Alpine.effect(() => {
        const identity = this.routeIdentity();
        if (identity !== this.boundIdentity) { this.boundIdentity = identity; this.bindRoute(); }
      });
      await initialLoad;
    },
    destroy() { this.destroyed = true; this.generation++; if (this.routeEffect) Alpine.release(this.routeEffect); this.deployForm = {}; this.projectApps = []; },
    async bindRoute() {
      if (this.destroyed) return;
      this.generation++;
      const r = Alpine.store('router');
      this.groupName = r.params.group; this.projectName = r.params.project;
      this.apps = []; this.groups = []; this.projectApps = []; this.serverList = [];
      this.deploying = false; this.deployingToProject = false;
      this.deployForm = { app: '', image: '', domain: '', server: '', port: 80 };
      this.resetPreflight();
      if (r.page === 'project-detail') await this.load();
    },
    async load() {
      if (this.destroyed) return;
      const generation = this.generation, groupName = this.groupName, projectName = this.projectName;
      this.loading = true;
      let failure = null;
      const [apps, groups, servers] = await Promise.all([
        api.get('/api/apps').catch(e => { failure = failure || e; return []; }),
        api.get('/api/groups').catch(e => { failure = failure || e; return []; }),
        api.get('/api/servers').catch(e => { failure = failure || e; return {}; }),
      ]);
      if (!this.current(generation)) return;
      let resolvedApps = (apps || []).map(a => ({ ...a, name: a.app ?? a.name }));
      const group = (groups || []).find(g => g.name === groupName);
      const proj = group ? (group.projects || []).find(p => p.name === projectName) : null;
      if ((proj?.server_apps || []).length) {
        try {
          const fleet = await api.get('/api/fleet');
          if (!this.current(generation)) return;
          if (!Array.isArray(fleet?.servers)) throw new Error('Fleet identities unavailable');
          if (fleet.servers.length && fleet.servers.every(s => s.error)) throw new Error('Fleet app collection failed for all servers');
          resolvedApps = fleet.servers.filter(s => !s.error).flatMap(s => (s.apps || []).map(a => ({ ...a, name: a.app ?? a.name, server: s.server, server_id: s.id })));
        } catch (e) { if (!this.current(generation)) return; failure = failure || e; resolvedApps = []; }
      }
      if (!this.current(generation)) return;
      this.apps = resolvedApps; this.groups = groups || []; this.serverList = Object.keys(servers || {});
      this.projectApps = resolvedApps.filter(a => (proj?.apps || []).includes(a.name) ||
        (proj?.server_apps || []).some(ref => ref.app === a.name && ref.server_id === a.server_id));
      this.loadError = failure ? `Could not load the project fully: ${failure.message}` : null;
      if (!failure) this.loadedAt = new Date().toISOString();
      this.loading = false;
    },

    openApp(app) {
      if (!this.current(this.generation)) return;
      Alpine.store('router').navigate('app-detail', { name: app.name, server: app.server, fromProject: this.projectName, fromGroup: this.groupName });
    },

    async unassignFromProject(app) {
      const generation = this.generation, groupName = this.groupName, projectName = this.projectName;
      if (!this.current(generation)) return;
      const appName = app.name;
      const group = this.groups.find(g => g.name === this.groupName);
      const project = (group?.projects || []).find(p => p.name === this.projectName);
      const scoped = (project?.server_apps || []).some(ref => ref.app === appName && ref.server_id === app.server_id);
      const query = scoped ? `?server_id=${encodeURIComponent(app.server_id)}` : '?legacy=1';
      if (!(await askConfirm(`Remove "${appName}" from project "${this.projectName}"?`))) return;
      try {
        await api.del(`/api/groups/${encodeURIComponent(groupName)}/projects/${encodeURIComponent(projectName)}/apps/${encodeURIComponent(appName)}${query}`);
        if (!this.current(generation)) return;
        showToast('App removed from project', 'success');
        await this.load();
      } catch (e) {
        if (this.current(generation)) showToast(e.message, 'error');
      }
    },

    async deleteThisProject() {
      const generation = this.generation, groupName = this.groupName, projectName = this.projectName;
      if (!this.current(generation)) return;
      if (!(await askConfirm(`Delete project "${this.projectName}"? Apps remain in the group.`))) return;
      try {
        await api.del(`/api/groups/${encodeURIComponent(groupName)}/projects/${encodeURIComponent(projectName)}`);
        if (!this.current(generation)) return;
        showToast('Project deleted', 'success');
        Alpine.store('router').navigate('projects');
      } catch (e) {
        if (this.current(generation)) showToast(e.message, 'error');
      }
    },

    async renameThisProject() {
      const generation = this.generation, groupName = this.groupName, projectName = this.projectName;
      if (!this.current(generation)) return;
      const form = await askForm({ title: 'Rename project', confirmLabel: 'Rename',
        fields: [{ key: 'name', label: 'Project name', value: this.projectName, required: true }] });
      const name = form && form.name.trim();
      if (!name || name === this.projectName) return;
      try {
        await api.put(`/api/groups/${encodeURIComponent(groupName)}/projects/${encodeURIComponent(projectName)}`, { name });
        if (!this.current(generation)) return;
        Alpine.store('router').navigate('project-detail', {group: groupName, project: name});
        const renamedIdentity = JSON.stringify([groupName, name]);
        await this.bindRoute();
        if (this.destroyed || this.routeIdentity() !== renamedIdentity) return;
        showToast('Project renamed', 'success');
      } catch (e) {
        if (this.current(generation)) showToast(e.message, 'error');
      }
    },

    openDeployForm() {
      if (!this.current(this.generation)) return;
      this.deployingToProject = true;
      this.deployForm = { app: '', image: '', domain: '', server: '', port: 80 };
      this.resetPreflight();
    },

    async doDeploy() {
      const generation = this.generation, groupName = this.groupName, projectName = this.projectName;
      if (!this.current(generation)) return;
      const f = this.deployForm;
      if (!f.app || !f.image || !f.domain || !f.server) {
        showToast('All fields are required', 'error');
        return;
      }
      this.deploying = true;
      try {
        const op = await api.post('/api/deploy', await this.deployRequest(f));
        if (!this.current(generation)) return;
        // Auto-assign to the group and project; failures are metadata-only
        // and warned separately.
        const assign = (url) => api.post(url, { app: f.app, server: f.server })
          .catch(e => { if (this.current(generation)) showToast(`Deploy queued, but assignment failed: ${e.message}`, 'error'); });
        await assign(`/api/groups/${encodeURIComponent(groupName)}/apps`);
        if (!this.current(generation)) return;
        await assign(`/api/groups/${encodeURIComponent(groupName)}/projects/${encodeURIComponent(projectName)}/apps`);
        if (!this.current(generation)) return;
        this.deployingToProject = false;
        this.deployForm = { app: '', image: '', domain: '', server: '', port: 80 };
        if (isOperation(op)) {
          Alpine.store('router').navigate('operation-detail', { id: op.id });
          return;
        }
        showToast(`Deployed ${f.app} successfully`, 'success');
        await this.load();
      } catch (e) {
        if (this.current(generation)) showToast(e.message, 'error');
      } finally {
        if (this.current(generation)) this.deploying = false;
      }
    },
  })));

  // ── App Detail Page ──
  Alpine.data('appDetailPage', () => withAsyncLoad({
    tab: 'general',
    related: { loaded: false, monitor: null, domain: null },
    // resource is the IMMUTABLE identity this page was opened for (A49).
    // Every path and destructive action reads it — never the live router
    // params, which already point at the NEXT app the moment the user
    // navigates app-detail -> app-detail without a remount.
    resource: null,
    app: null,
    envVars: [],
    // Where this app's settings are edited (the CLI's config home), the env
    // keys a Teploy-home config declares, and whether the config changed
    // since the running release. Drives the env tab's settings note, the
    // per-key badges and the read-only treatment of declared keys.
    configAuthority: null,
    // Server-authority P2: the CLI features this dash can use (null until
    // /api/capabilities answers), the app's Teploy config and editor draft,
    // its config history and its server event history.
    features: null,
    settings: null,
    settingsDraft: '',
    settingsBase: '',
    settingsLoading: false,
    settingsSaving: false,
    settingsError: '',
    settingsMerge: null,
    settingsHistory: [],
    settingsViewing: null,
    events: [],
    eventsLoading: false,
    eventsError: '',
    // D5 screens state: the releases list with rollback-to, write-only
    // secrets, and the app's backups. All CLI-backed; empty until their
    // tab opens. backupRestore holds the row whose typed confirmation is
    // open ({id, accessory}); backupRestoreConfirm is the typed app name.
    releases: [],
    releasesLoading: false,
    releasesError: '',
    secrets: [],
    secretsLoading: false,
    newSecretKey: '',
    newSecretValue: '',
    backups: null,
    backupsLoading: false,
    backupsError: '',
    backupSaving: false,
    backupRestore: null,
    backupRestoreConfirm: '',
    // Drafts for the two structured Settings fields (Web instances /
    // Domain). They patch the YAML draft on Update; the save itself is the
    // existing compare-and-swap PUT.
    settingsFields: { replicas: '', domain: '' },
    deployLog: [],
    accessories: [],
    // D05 database-action inventory state: dbActions holds the server's
    // action classes (support status, blast radius, remedy); dbActionsFor
    // is the accessory row the panel was opened for.
    dbActions: [],
    dbActionsFor: null,
    loading: true,
    actionLoading: false,
    newEnvKey: '',
    newEnvValue: '',
    drift: null,
    driftLoading: false,
    stats: [],
    statsLoading: false,
    health: null,
    healthLoading: false,
    // KV panel. kvValues holds only what the operator explicitly revealed,
    // in component memory — never localStorage/sessionStorage, and never as a
    // substitute for asking the CLI again. A reveal is point-in-time: every
    // list refresh invalidates the revealed values (a value written since the
    // reveal must not display as current), and late responses are dropped
    // when the scope (app/accessory) changed mid-flight (A46).
    kvKeys: [],
    kvReadonly: new Set(),
    kvValues: {},
    kvGeneration: 0,
    kvPattern: '*',
    kvAccessory: 'nucleus',
    kvLoading: false,
    kvSaving: false,
    kvError: '',
    newKvKey: '',
    newKvValue: '',
    newKvTtl: '',
    // role is null until /api/auth/me answers, and stays null when auth is
    // disabled (that endpoint 401s with --no-auth). Both mean "don't hide
    // anything" — the server is the enforcement point; this only avoids
    // showing a viewer buttons that would 403.
    role: null,
    roleLoaded: false,
    // caps carries the session's effective capabilities (X03). null until
    // loaded or when they cannot be determined — the server enforces either
    // way; this only picks the metadata-first panel shape.
    caps: null,

    // ── Git source / repository tab (server-authority D4) ──
    // Everything below is a view over the CLI's answers (config source
    // show/key/host-key, trigger reset/retry/install-timer); dash holds no
    // app facts. The connect wizard drives the existing CAS config PUT for
    // the git: block, then the key, host-key and registration endpoints.
    gitShow: null,
    gitShowLoading: false,
    gitShowError: '',
    gitTimer: null,
    // Wizard step: '' (idle), 'form', 'hostkey', 'done'.
    gitStep: '',
    gitForm: {forge: 'github', repository: '', branch: 'main'},
    gitKeyInfo: null,
    gitHostKeys: null,
    gitExpectedFingerprint: '',
    gitRegister: null,
    gitBusy: false,
    gitError: '',

    canRevealSecrets() {
      if (this.caps === null) return true; // unknown: let the server answer
      return this.caps.includes('*') || this.caps.includes('reveal.secrets');
    },

    // Backup restore overwrites live data: restore.data, not execute.deploy.
    canRestoreData() {
      if (this.caps === null) return true; // unknown: let the server answer
      return this.caps.includes('*') || this.caps.includes('restore.data');
    },

    async init() {
      this.activateResource(Alpine.store('router').params);
      // Same-type navigation (app A -> app B) does not remount this
      // component; watch the route identity and re-activate when it changes
      // so a stale page can never display A while acting on B (A49).
      Alpine.effect(() => {
        const params = Alpine.store('router').params;
        if (Alpine.store('router').page !== 'app-detail') return;
        if (!this.resource) return;
        if (params.server !== this.resource.server || params.name !== this.resource.name) {
          this.activateResource(params);
          this.reload();
        }
      });
      // The tab follows the URL (reload, links, Back into the page).
      this.tabEffect = Alpine.effect(() => {
        const r = Alpine.store('router');
        if (r.page !== 'app-detail' || !this.resource) return;
        const t = routeTab(r.params, APP_TABS, 'general');
        if (t !== this.tab) queueMicrotask(() => this.switchTab(t));
      });
      await this.reload();
    },

    // F059: clear EVERYTHING resource-bound when identity changes — not
    // just the visible panels. Previously the retained KV tab could display
    // app A's revealed values under app B, a secret draft typed for A could
    // be submitted to B, and the KV scope/accessory carried over.
    activateResource(params) {
      this.resource = Object.freeze({server: params.server, name: params.name});
      this.tab = 'general';
      this.related = { loaded: false, monitor: null, domain: null };
      this.app = null;
      this.envVars = [];
      this.configAuthority = null;
      this.resetSettings();
      this.resetGitSource();
      this.events = [];
      this.eventsError = '';
      this.eventsLoading = false;
      this.releases = [];
      this.releasesLoading = false;
      this.releasesError = '';
      this.secrets = [];
      this.secretsLoading = false;
      this.newSecretKey = '';
      this.newSecretValue = '';
      this.backups = null;
      this.backupsLoading = false;
      this.backupsError = '';
      this.backupSaving = false;
      this.backupRestore = null;
      this.backupRestoreConfirm = '';
      this.settingsFields = { replicas: '', domain: '' };
      this.deployLog = [];
      this.accessories = [];
      this.drift = null;
      this.stats = [];
      this.health = null;
      this.loadError = null;
      this.loadedAt = null;
      this.newEnvKey = '';
      this.newEnvValue = '';
      this.resetKvScope(); // bumps kvGeneration: in-flight KV reads for the old app are dropped
      this.kvAccessory = 'nucleus';
      this.kvPattern = '*';
      this.newKvKey = '';
      this.newKvValue = '';
      this.newKvTtl = '';
      this.kvSaving = false;
      this.actionLoading = false;
      this.roleLoaded = false;
      this.loading = true;
      this.statsLoading = false;
      this.driftLoading = false;
      this.healthLoading = false;
    },

    // F059: scrub secret-bearing state when the component unmounts.
    destroy() {
      if (this.tabEffect) Alpine.release(this.tabEffect);
      this.kvValues = {};
      this.newEnvValue = '';
      this.newKvValue = '';
      this.newSecretValue = '';
    },

    async reload() {
      await Promise.all([this.loadStatus(), this.loadAccessories(), this.loadFeatures()]);
      // Both are extra SSH round trips; run them after the page paints and in
      // parallel with each other so neither delays the view.
      this.loadDrift();
      this.loadStats();
      this.loadConfigAuthority();
      this.loadRelated();
    },

    // The app's monitor and domain-health row (cached reads, no SSH), for
    // the links on the General tab. A failed read just leaves the plain
    // page links; it never claims the app is healthy.
    async loadRelated() {
      const target = this.resource;
      if (!target) return;
      const [monitors, domains] = await Promise.all([
        rawFetch.get('/api/monitors').catch(() => null),
        api.get('/api/domains').catch(() => null),
      ]);
      if (this.resource !== target) return;
      const monitor = arr(monitors).find((m) => m.app === target.name && (!m.server || m.server === target.server)) || null;
      const domain = arr(domains && domains.rows).find((r) => r.app === target.name && (!r.server || r.server === target.server)) || null;
      this.related = { loaded: true, monitor, domain, monitorsRead: !!monitors, domainsRead: !!domains };
    },
    // Running / stopped / unknown, from the observed status.
    appState() {
      const st = (this.app && this.app.status) || '';
      if (st === 'running') return { cls: 'running', label: 'Running' };
      if (['stopped', 'exited', 'dead', 'created'].includes(st)) return { cls: 'stopped', label: 'Stopped' };
      return { cls: 'idle', label: st ? st.charAt(0).toUpperCase() + st.slice(1) : 'State unknown' };
    },
    domainURL() {
      const d = this.app && this.app.domain;
      return d ? (/^https?:\/\//.test(d) ? d : 'https://' + d) : '';
    },

    // The CLI's config-home answer for this app.
    // local file read (no SSH); a failure degrades to "unknown" — the env
    // tab then shows no indicators and the SERVER guard still refuses
    // source-owned edits explicitly, so a degraded read can only cost the
    // chrome, never create a competing edit.
    async loadConfigAuthority() {
      const target = this.resource;
      try {
        const value = await api.get(`${this.appPath()}/config-authority`);
        if (this.resource !== target) return; // F058
        this.configAuthority = value || null;
      } catch {
        if (this.resource === target) this.configAuthority = null;
      }
    },

    // Which server-authority surfaces the installed CLI provides. Unknown
    // (null) hides them: an older CLI must show today's page, not errors.
    async loadFeatures() {
      if (this.features) return;
      try {
        const caps = await api.get('/api/capabilities');
        this.features = (caps && caps.features) || {};
      } catch {
        this.features = {};
      }
    },
    hasFeature(name) { return !!(this.features && this.features[name]); },

    // "Settings edited in": folder, its repository, Teploy or unknown (''
    // with an older CLI).
    configHome() { return (this.configAuthority && this.configAuthority.home) || ''; },
    configHomeLabel() {
      switch (this.configHome()) {
        case 'teploy': return 'Teploy';
        case 'folder': return 'Its folder (teploy.yml)';
        case 'repo': return 'Its repository';
        default: return '';
      }
    },
    // Config changed since the running release was deployed (desired vs
    // applied, spec §2.3).
    configPending() {
      const a = this.configAuthority;
      return !!(a && a.home === 'teploy' && a.config_commit && a.config_commit !== a.applied_commit);
    },

    resetSettings() {
      this.settings = null;
      this.settingsDraft = '';
      this.settingsBase = '';
      this.settingsLoading = false;
      this.settingsSaving = false;
      this.settingsError = '';
      this.settingsMerge = null;
      this.settingsHistory = [];
      this.settingsViewing = null;
    },

    // Settings tab: the app's config as the CLI reads it from the server.
    // The draft starts from the loaded commit; a save is compare-and-swap
    // against that commit, so a concurrent edit (laptop, CI, another tab)
    // is never overwritten silently.
    async loadSettings() {
      const target = this.resource;
      this.settingsLoading = true;
      this.settingsError = '';
      try {
        const [cfg, history] = await Promise.all([
          api.get(`${this.appPath()}/config`),
          api.get(`${this.appPath()}/config/history`).catch(() => null),
        ]);
        if (this.resource !== target) return;
        this.settings = cfg || null;
        this.settingsDraft = (cfg && cfg.content) || '';
        this.settingsBase = (cfg && cfg.commit) || '';
        this.settingsMerge = null;
        this.settingsViewing = null;
        this.settingsHistory = (history && history.commits) || [];
        this.resetSettingsFields();
      } catch (e) {
        if (this.resource === target) this.settingsError = e.message;
      }
      if (this.resource === target) this.settingsLoading = false;
    },

    settingsDirty() {
      return !!this.settings && this.settings.home === 'teploy' && this.settingsDraft !== (this.settings.content || '');
    },

    async saveSettings() {
      const target = this.resource;
      if (!this.settingsDirty() && !this.settingsMerge) return;
      this.settingsSaving = true;
      this.settingsError = '';
      try {
        await api.put(`${this.appPath()}/config`, { content: this.settingsDraft, expect: this.settingsBase });
        if (this.resource !== target) return;
        showToast('Settings saved. Deploy to apply them.', 'success');
        await Promise.all([this.loadSettings(), this.loadConfigAuthority()]);
      } catch (e) {
        if (this.resource !== target) return;
        const merge = e.status === 409 && e.payload && e.payload.merge;
        if (merge && typeof merge.merged === 'string') {
          // Someone else saved since this edit started. The CLI merged both
          // edits key by key; overlapping keys are listed for review, and
          // the next save is against the commit that now exists.
          this.settingsMerge = merge;
          this.settingsDraft = merge.merged;
          this.settingsBase = merge.current;
          this.settingsError = (merge.conflicts && merge.conflicts.length)
            ? 'These settings changed elsewhere while you edited. Both edits were merged; review the keys listed below, then save again.'
            : 'These settings changed elsewhere while you edited. Your edit was merged with theirs; review it, then save again.';
        } else {
          this.settingsError = e.message;
        }
      }
      if (this.resource === target) this.settingsSaving = false;
    },

    discardSettings() {
      if (!this.settings) return;
      this.settingsDraft = this.settings.content || '';
      this.settingsBase = this.settings.commit || '';
      this.settingsMerge = null;
      this.settingsError = '';
      this.resetSettingsFields();
    },

    mergeValue(v, removed) {
      if (removed) return '(removed)';
      if (v === null || v === undefined) return '(unset)';
      return typeof v === 'string' ? v : JSON.stringify(v);
    },

    async viewSettingsAt(commit) {
      const target = this.resource;
      try {
        const cfg = await api.get(`${this.appPath()}/config?at=${encodeURIComponent(commit)}`);
        if (this.resource !== target) return;
        this.settingsViewing = { commit, content: (cfg && cfg.content) || '' };
      } catch (e) {
        if (this.resource === target) showToast(e.message, 'error');
      }
    },

    async restoreSettings(commit) {
      const target = this.resource;
      if (!(await askConfirm(`Restore the settings from ${this.shortHash(commit)}?\n\nThey become the current settings as a new change; nothing is deployed until you deploy.`))) return;
      try {
        await api.post(`${this.appPath()}/config/restore`, { commit });
        if (this.resource !== target) return;
        showToast('Settings restored. Deploy to apply them.', 'success');
        await Promise.all([this.loadSettings(), this.loadConfigAuthority()]);
      } catch (e) {
        if (this.resource === target) showToast(e.message, 'error');
      }
    },

    async deployPending() {
      const target = this.resource;
      if (!(await askConfirm(`Deploy ${target.name} on ${target.server} with its current settings?`))) return;
      this.actionLoading = true;
      try {
        const op = await api.post(`${this.appPath()}/deploy`);
        if (isOperation(op)) Alpine.store('router').navigate('operation-detail', { id: op.id });
      } catch (e) {
        if (this.resource === target) showToast(e.message, 'error');
      }
      if (this.resource === target) this.actionLoading = false;
    },

    // "Make editable here": the CLI rebuilds the config from the server's
    // records and adopts it only if it reproduces what runs exactly; when it
    // cannot, its refusal names the way forward.
    async makeEditableHere() {
      const target = this.resource;
      if (!(await askConfirm(`Edit ${target.name}'s settings in Teploy from now on?\n\nTeploy rebuilds them from what is running, and only switches if that matches exactly. After this, deploys from the app's folder are refused until you switch back.`))) return;
      this.settingsSaving = true;
      try {
        await api.post(`${this.appPath()}/config/home`, { home: 'teploy' });
        if (this.resource !== target) return;
        showToast('Settings are now edited in Teploy', 'success');
        await Promise.all([this.loadSettings(), this.loadConfigAuthority()]);
      } catch (e) {
        if (this.resource === target) this.settingsError = e.message;
      }
      if (this.resource === target) this.settingsSaving = false;
    },

    // Back to folder home: the server config is archived and its last
    // content offered as a teploy.yml download for the app's folder.
    async moveSettingsToFolder() {
      const target = this.resource;
      if (!(await askConfirm(`Edit ${target.name}'s settings in a folder again?\n\nThe Teploy settings are kept in history and downloaded as teploy.yml; deploy from the folder that holds it from now on.`))) return;
      this.settingsSaving = true;
      try {
        const res = await api.post(`${this.appPath()}/config/home`, { home: 'folder' });
        if (this.resource !== target) return;
        if (res && res.teploy_yml) {
          const url = URL.createObjectURL(new Blob([res.teploy_yml], { type: 'text/yaml' }));
          const a = document.createElement('a');
          a.href = url;
          a.download = 'teploy.yml';
          a.click();
          URL.revokeObjectURL(url);
        }
        showToast('Settings are now edited in the app folder', 'success');
        await Promise.all([this.loadSettings(), this.loadConfigAuthority()]);
      } catch (e) {
        if (this.resource === target) this.settingsError = e.message;
      }
      if (this.resource === target) this.settingsSaving = false;
    },

    // Activity tab: the app's server event history, the one record every
    // client (laptop CLI, CI, this dashboard) writes to.
    async loadEvents() {
      const target = this.resource;
      this.eventsLoading = true;
      this.eventsError = '';
      try {
        const res = await api.get(`${this.appPath()}/events`);
        if (this.resource !== target) return;
        this.events = ((res && res.events) || []).slice().reverse();
      } catch (e) {
        if (this.resource === target) this.eventsError = e.message;
      }
      if (this.resource === target) this.eventsLoading = false;
    },

    eventActor(ev) {
      const a = ev.actor || {};
      const client = a.client === 'dash' ? 'Dashboard' : a.client === 'cli' ? 'CLI' : (a.client || 'unknown');
      return a.label ? `${client} (${a.label})` : client;
    },

    eventSummary(ev) {
      const d = ev.detail || {};
      const parts = [];
      if (ev.release) parts.push(this.shortHash(ev.release));
      if (d.image) parts.push(d.image);
      if (Array.isArray(d.keys) && d.keys.length) parts.push(d.keys.join(', '));
      if (ev.kind === 'config.home' && d.to) parts.push(`${d.from || '?'} to ${d.to}`);
      else if (d.to) parts.push('to ' + this.shortHash(d.to));
      if (d.privileged) parts.push('privileged');
      if (ev.config_commit && ev.kind !== 'config.set') parts.push('settings ' + this.shortHash(ev.config_commit));
      if (d.message) parts.push(d.message);
      if (d.error) parts.push(d.error);
      return parts.join(' · ');
    },

    eventOutcomeClass(ev) {
      switch (ev.outcome) {
        case 'succeeded': return 'running';
        case 'failed': case 'refused': return 'stopped';
        default: return '';
      }
    },

    // ── D5 screens: releases, secrets, backups ──
    // Every method is a fresh CLI invocation against the app's server; dash
    // keeps none of it. Mutations that change deploy state go through the
    // durable operation path and hand off to the operation page.

    async loadReleases() {
      const target = this.resource;
      this.releasesLoading = true;
      this.releasesError = '';
      try {
        const res = await api.get(`${this.appPath()}/releases`);
        if (this.resource !== target) return;
        this.releases = (res && res.releases) || [];
      } catch (e) {
        if (this.resource === target) this.releasesError = e.message;
      }
      if (this.resource === target) this.releasesLoading = false;
    },

    async rollbackTo(rel) {
      const target = this.resource;
      if (!(await askConfirm(`Roll ${target.name} on ${target.server} back to ${this.shortHash(rel.release)}?\n\nIt was deployed ${rel.deployed_at ? new Date(rel.deployed_at).toLocaleString() : '(date unknown)'}${rel.image ? ' from ' + rel.image : ''}. The running release is replaced by it.`))) return;
      this.actionLoading = true;
      try {
        const op = await api.post(`${this.appPath()}/rollback`, { to: rel.release });
        if (isOperation(op)) Alpine.store('router').navigate('operation-detail', { id: op.id });
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.actionLoading = false;
    },

    async loadSecrets() {
      const target = this.resource;
      this.secretsLoading = true;
      try {
        const res = await api.get(`${this.appPath()}/secrets`);
        if (this.resource !== target) return;
        this.secrets = Array.isArray(res) ? res : [];
      } catch (e) {
        if (this.resource === target) showToast(e.message, 'error');
      }
      if (this.resource === target) this.secretsLoading = false;
    },

    async addSecret() {
      const target = this.resource;
      if (!this.newSecretKey || !this.newSecretValue) return;
      try {
        await api.post(`${this.appPath()}/secrets`, { key: this.newSecretKey, value: this.newSecretValue });
        if (this.resource !== target) return;
        showToast('Secret set. Redeploy to apply it.', 'success');
        this.newSecretKey = '';
        this.newSecretValue = '';
        await this.loadSecrets();
      } catch (e) {
        if (this.resource === target) showToast(e.message, 'error');
      }
    },

    async deleteSecret(key) {
      const target = this.resource;
      if (!(await askConfirm(`Remove secret ${key}?\n\nContainers keep the old value in their environment until the app is redeployed.`))) return;
      try {
        await api.del(`${this.appPath()}/secrets/${encodeURIComponent(key)}`);
        if (this.resource !== target) return;
        showToast('Secret removed. Redeploy to drop it from the environment.', 'success');
        await this.loadSecrets();
      } catch (e) {
        if (this.resource === target) showToast(e.message, 'error');
      }
    },

    async loadBackups() {
      const target = this.resource;
      this.backupsLoading = true;
      this.backupsError = '';
      try {
        const res = await api.get(`${this.appPath()}/backups`);
        if (this.resource !== target) return;
        this.backups = res || null;
      } catch (e) {
        if (this.resource === target) this.backupsError = e.message;
      }
      if (this.resource === target) this.backupsLoading = false;
    },

    async runBackupNow() {
      const target = this.resource;
      this.backupSaving = true;
      try {
        const op = await api.post(`${this.appPath()}/backups/create`, {});
        if (this.resource !== target) return;
        if (isOperation(op)) Alpine.store('router').navigate('operation-detail', { id: op.id });
      } catch (e) {
        if (this.resource === target) showToast(e.message, 'error');
      }
      if (this.resource === target) this.backupSaving = false;
    },

    openBackupRestore(row) {
      this.backupRestore = { id: row.id, accessory: row.accessory || '', database: row.database || '', noBackup: false };
      this.backupRestoreConfirm = '';
    },

    // Restore replaces the app's live data: the confirmation is TYPING the
    // app name, not a generic OK.
    async confirmBackupRestore() {
      const target = this.resource;
      if (!this.backupRestore) return;
      if (this.backupRestoreConfirm !== target.name) {
        showToast(`Type ${target.name} to confirm the restore`, 'error');
        return;
      }
      this.backupSaving = true;
      try {
        const body = { id: this.backupRestore.id };
        if (this.backupRestore.accessory) body.accessory = this.backupRestore.accessory;
        if (this.backupRestore.database) body.database = this.backupRestore.database;
        if (this.backupRestore.noBackup) body.no_backup = true;
        const op = await api.post(`${this.appPath()}/backups/restore`, body);
        if (this.resource !== target) return;
        this.backupRestore = null;
        this.backupRestoreConfirm = '';
        if (isOperation(op)) Alpine.store('router').navigate('operation-detail', { id: op.id });
      } catch (e) {
        if (this.resource === target) showToast(e.message, 'error');
      }
      if (this.resource === target) this.backupSaving = false;
    },

    backupKindLabel(row) {
      if (row.kind !== 'accessory') return row.kind;
      return row.database ? `accessory ${row.accessory}, database ${row.database}` : `accessory ${row.accessory}`;
    },

    formatBytes(n) {
      if (!Number.isFinite(n) || n <= 0) return '0 B';
      const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
      let value = n, i = 0;
      while (value >= 1024 && i < units.length - 1) { value /= 1024; i++; }
      return `${value >= 10 || i === 0 ? Math.round(value) : value.toFixed(1)} ${units[i]}`;
    },

    // ── Settings fields (Web instances / Domain) ──
    // Both are top-level keys of the app's teploy.yml. The inputs patch the
    // YAML draft (so the operator reviews the diff); the commit is the
    // existing compare-and-swap Save. The CLI's own validation is the
    // authority — e.g. replicas cannot apply to static apps or apps with a
    // published/host ingress, and its refusal reason is surfaced on save.

    // topLevelYAML reads one top-level `key: value` scalar from a teploy.yml
    // body. Deliberately tiny: dash renders two known scalar keys, it does
    // not parse the config (the CLI does, at save and at deploy).
    topLevelYAML(body, key) {
      for (const line of String(body || '').split('\n')) {
        const m = line.match(new RegExp(`^${key}:\\s*(.*)$`));
        if (m) return m[1].trim().replace(/^['"]|['"]$/g, '');
      }
      return '';
    },

    resetSettingsFields() {
      this.settingsFields = {
        replicas: this.topLevelYAML(this.settingsDraft, 'replicas'),
        domain: this.topLevelYAML(this.settingsDraft, 'domain'),
      };
    },

    // applySettingsFields rewrites (or appends) the two top-level keys in
    // the draft. Empty input removes nothing — an emptied field keeps the
    // drafted key untouched; deleting a key stays a YAML edit.
    applySettingsFields() {
      if (!this.settings) return;
      let draft = String(this.settingsDraft || '');
      for (const [key, raw] of [['replicas', this.settingsFields.replicas], ['domain', this.settingsFields.domain]]) {
        const value = String(raw || '').trim();
        if (!value) continue;
        const re = new RegExp(`^${key}:.*$`, 'm');
        if (re.test(draft)) {
          draft = draft.replace(re, `${key}: ${value}`);
        } else {
          draft = draft.replace(/\n*$/, '\n') + `${key}: ${value}\n`;
        }
      }
      this.settingsDraft = draft;
      showToast('Draft updated. Review the YAML and Save.', 'success');
    },

    // Env keys this app's Teploy settings declare.
    declaredKeys() {
      const a = this.teployHome() ? this.configAuthority : null;
      return a && Array.isArray(a.declared_env_keys) ? a.declared_env_keys : [];
    },

    // A Teploy-home app: keys its server config declares under env: are
    // edited in Settings (the server refuses a competing env edit).
    teployHome() { return this.configHome() === 'teploy'; },

    // Declared keys this page must not edit directly.
    envKeyLocked(key) { return this.teployHome() && this.envKeySource(key) === 'settings'; },

    envKeySource(key) { return this.declaredKeys().includes(key) ? 'settings' : 'local'; },

    // Resource usage per container. Like drift, a failure here (older bundled
    // CLI without `stats --app`) hides the panel rather than breaking the page.
    async loadStats() {
      const target = this.resource;
      this.statsLoading = true;
      try {
        const value = await api.get(`${this.appPath()}/stats`);
        if (this.resource !== target) return; // F058: late response for a previous app
        this.stats = value || [];
      } catch (e) {
        if (this.resource === target) this.stats = [];
      }
      if (this.resource === target) this.statsLoading = false;
    },

    // Docker reports a stopped container as all-zero rather than omitting it;
    // showing those rows implies the app is idle when it is actually down.
    get liveStats() {
      return (this.stats || []).filter(s => s.memory_usage && !s.memory_usage.startsWith('0B /'));
    },

    // Drift is a separate SSH round trip, so it loads after the page rather
    // than blocking it. A failure here must not break the detail view — an
    // older bundled CLI simply has no `drift --app`.
    async loadDrift() {
      const target = this.resource;
      this.driftLoading = true;
      try {
        const value = await api.get(`${this.appPath()}/drift`);
        if (this.resource !== target) return; // F058
        this.drift = value;
      } catch (e) {
        if (this.resource === target) this.drift = { unavailable: true, error: e.message };
      }
      if (this.resource === target) this.driftLoading = false;
    },

    // On-demand only — deliberately NOT in init(). Unlike drift and stats,
    // which read recorded state, this actively probes the app and can sit
    // there for the CLI's full health timeout, so it runs when asked rather
    // than on every page load.
    //
    // An unhealthy verdict arrives as a non-2xx with a JSON body; that is an
    // answer, not a transport failure, so it renders as a result rather than
    // an error banner.
    async loadHealth() {
      const target = this.resource;
      this.healthLoading = true;
      try {
        const value = await api.get(`${this.appPath()}/health`);
        if (this.resource !== target) return; // F058
        this.health = value;
      } catch (e) {
        // The backend returns an unhealthy VERDICT as a normal payload, so
        // anything landing here is a transport/CLI failure — an older bundled
        // CLI with no `health --app`, or an unreachable server.
        if (this.resource === target) this.health = { healthy: false, error: e.message };
      }
      if (this.resource === target) this.healthLoading = false;
    },

    appPath() {
      const { server, name } = this.resource || Alpine.store('router').params;
      return `/api/apps/${encodeURIComponent(server)}/${encodeURIComponent(name)}`;
    },

    async loadStatus() {
      const target = this.resource;
      this.loading = true;
      try {
        const app = await api.get(`${this.appPath()}/status`);
        if (this.resource !== target) return; // route changed mid-flight (A50)
        this.app = app;
        this.loadError = null;
        this.loadedAt = new Date().toISOString();
      } catch (e) {
        // D07: a failed status read renders the error state with a retry —
        // the old path left the page blank below the back link (toast only).
        if (this.resource === target) this.loadError = `Could not load ${target.name}: ${e.message}`;
      }
      if (this.resource === target) this.loading = false;
    },

    // F058: every panel loader captures the resource identity at request
    // time and drops late responses — a delayed answer for app A used to
    // populate app B's panels after same-type navigation (only loadStatus
    // was guarded), and old rows fed wrong-resource action paths.
    // X03: the env panel has two shapes. With reveal.secrets the full
    // variable map loads and each value stays behind its click-to-show.
    // Without it the panel loads the METADATA variant (names only) — the
    // server would 403 the value read, and the table says so instead of
    // pretending empty values.
    async loadEnv() {
      const target = this.resource;
      if (!this.roleLoaded) await this.loadRole();
      try {
        if (this.canRevealSecrets()) {
          const value = await api.get(`${this.appPath()}/env`);
          if (this.resource !== target) return;
          this.envVars = value || [];
        } else {
          const res = await api.get(`${this.appPath()}/env/keys`);
          if (this.resource !== target) return;
          const keys = (res && res.keys) || [];
          this.envVars = keys.map(key => ({ key, restricted: true }));
        }
      } catch (e) {
        if (this.resource === target) showToast(e.message, 'error');
      }
    },

    async loadLog() {
      const target = this.resource;
      try {
        const value = await api.get(`${this.appPath()}/log`);
        if (this.resource !== target) return;
        this.deployLog = value || [];
      } catch (e) {
        if (this.resource === target) showToast(e.message, 'error');
      }
    },

    async loadAccessories() {
      const target = this.resource;
      try {
        const value = await api.get(`${this.appPath()}/accessories`);
        if (this.resource !== target) return;
        this.accessories = value || [];
      } catch (e) {
        if (this.resource === target) showToast(e.message, 'error');
      }
    },

    // ── KV ──
    //
    // Every method here is a fresh CLI invocation. Nothing about the store is
    // held between views, and a write is followed by a re-list rather than a
    // local edit — dash renders the CLI's answer, it does not keep its own.

    canEdit() { return this.role === null || this.role === 'admin' || this.role === 'editor'; },

    async loadRole() {
      // The endpoint answers explicitly for disabled auth; null (network
      // failure) still means "don't hide anything" — the server enforces.
      const me = await api.get('/api/auth/me').catch(() => null);
      this.role = authRole(me);
      this.caps = me ? authCaps(me) : null;
      this.roleLoaded = true;
    },

    kvQuery(extra) {
      const params = new URLSearchParams(extra || {});
      if (this.kvAccessory) params.set('accessory', this.kvAccessory);
      const q = params.toString();
      return q ? `?${q}` : '';
    },

    // `k in kvValues` on a plain object answers true for inherited members
    // (constructor, toString, hasOwnProperty) — an own-property check keeps
    // prototype-named keys from rendering as already revealed (A54).
    hasKvValue(key) { return Object.hasOwn(this.kvValues, key); },

    // Any scope change drops revealed values and aborts in-flight reads
    // (A54): a value revealed under one accessory must not display under
    // another.
    resetKvScope() {
      ++this.kvGeneration;
      this.kvValues = {};
      this.kvKeys = [];
      this.kvReadonly = new Set();
      this.kvLoading = false;
      this.kvError = '';
    },

    // TTL is a nonnegative integer or unset — parseInt's silent truncation
    // accepted "12abc" and fractional values (A54).
    parseTTL(raw) {
      if (raw === '' || raw === null || raw === undefined) return undefined;
      const ttl = Number(raw);
      if (!Number.isSafeInteger(ttl) || ttl < 0) throw new Error('TTL must be a nonnegative integer');
      return ttl;
    },

    async loadKv() {
      const generation = ++this.kvGeneration;
      const scope = `${this.appPath()}\n${this.kvAccessory}`;
      this.kvLoading = true;
      this.kvError = '';
      try {
        const res = await api.get(`${this.appPath()}/kv${this.kvQuery({ pattern: this.kvPattern || '*' })}`);
        if (generation !== this.kvGeneration || scope !== `${this.appPath()}\n${this.kvAccessory}`) {
          if (generation === this.kvGeneration) this.kvLoading = false;
          return;
        }
        this.kvKeys = (res && res.keys) || [];
        // Keys the store holds but this panel cannot operate on (see the
        // Readonly field in kv.go). Rendering them with live buttons meant
        // Reveal and Remove answered "invalid kv key" as a generic toast.
        this.kvReadonly = new Set((res && res.readonly) || []);
        // A fresh listing invalidates every revealed value: presence of the
        // key does not prove the revealed value is still current.
        this.kvValues = {};
      } catch (e) {
        if (generation !== this.kvGeneration) return;
        this.kvKeys = [];
        this.kvValues = {};
        this.kvReadonly = new Set();
        this.kvError = e.message;
      }
      if (generation === this.kvGeneration) this.kvLoading = false;
    },

    async revealKv(key) {
      const generation = this.kvGeneration;
      const scope = `${this.appPath()}\n${this.kvAccessory}`;
      try {
        const res = await api.get(`${this.appPath()}/kv/value${this.kvQuery({ key })}`);
        // Drop a response that raced a scope change or a newer listing.
        if (generation !== this.kvGeneration || scope !== `${this.appPath()}\n${this.kvAccessory}`) return;
        // An unset key is an answer, not a failure — render it as one.
        this.kvValues[key] = res && res.exists ? res.value : null;
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async setKv() {
      if (!this.newKvKey) return;
      let ttl;
      try { ttl = this.parseTTL(this.newKvTtl); }
      catch (e) { showToast(e.message, 'error'); return; }
      this.kvSaving = true;
      try {
        const body = { key: this.newKvKey, value: this.newKvValue, accessory: this.kvAccessory || 'nucleus' };
        if (ttl > 0) body.ttl = ttl;
        await api.post(`${this.appPath()}/kv`, body);
        showToast('Key set', 'success');
        this.newKvKey = '';
        this.newKvValue = '';
        this.newKvTtl = '';
        await this.loadKv();
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.kvSaving = false;
    },

    async delKv(key) {
      if (!(await askConfirm(`Delete ${key}?\n\nThis KV store is shared — anything else using this accessory loses the key too.`))) return;
      try {
        await api.del(`${this.appPath()}/kv${this.kvQuery({ key })}`);
        showToast('Key removed', 'success');
        await this.loadKv();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    // ── Git source / repository tab (server-authority D4) ──
    // The CLI is the authority for everything here: status is
    // `config source show --json`, the connect wizard writes the git:
    // block through the same CAS PUT the Settings editor uses, and the
    // key/host-key/register endpoints shell out to the CLI. Nothing is
    // stored dash-side.

    resetGitSource() {
      this.gitShow = null;
      this.gitShowLoading = false;
      this.gitShowError = '';
      this.gitTimer = null;
      this.gitStep = '';
      this.gitForm = {forge: 'github', repository: '', branch: 'main'};
      this.gitKeyInfo = null;
      this.gitHostKeys = null;
      this.gitExpectedFingerprint = '';
      this.gitRegister = null;
      this.gitBusy = false;
      this.gitError = '';
    },

    gitSourceConnected() {
      return !!(this.gitShow && this.gitShow.repository);
    },

    async loadGitSource() {
      if (!this.hasFeature('git_source') || !this.teployHome()) return;
      const target = this.resource;
      this.gitShowLoading = true;
      this.gitShowError = '';
      try {
        const [show, timer] = await Promise.all([
          api.get(`${this.appPath()}/source`),
          api.get(`${this.appPath()}/source/timer`).catch(() => null),
        ]);
        if (this.resource !== target) return; // F058
        this.gitShow = show || null;
        this.gitTimer = timer || null;
      } catch (e) {
        if (this.resource === target) this.gitShowError = e.message;
      }
      if (this.resource === target) this.gitShowLoading = false;
    },

    gitTimerMissing() {
      return !!(this.gitTimer && this.gitTimer.known && !this.gitTimer.installed);
    },

    async gitInstallTimer() {
      const target = this.resource;
      this.gitBusy = true;
      this.gitError = '';
      try {
        await api.post(`${this.appPath()}/source/install-timer`, {});
        if (this.resource !== target) return;
        showToast('Server poll timer installed', 'success');
        this.gitTimer = await api.get(`${this.appPath()}/source/timer`).catch(() => null);
      } catch (e) {
        if (this.resource === target) this.gitError = e.message;
      }
      if (this.resource === target) this.gitBusy = false;
    },

    // setGitBlock returns the config content with the git: block set to
    // (repository, branch): an existing top-level block (block or flow
    // style) is replaced in place, otherwise the block is appended. The
    // server's CAS PUT validates the result; anything unusual surfaces as
    // a config-invalid refusal the Settings editor can finish by hand.
    setGitBlock(content, repository, branch) {
      const block = `git:\n  repository: ${repository}\n  branch: ${branch}\n`;
      const lines = String(content || '').split('\n');
      const out = [];
      let i = 0, replaced = false;
      while (i < lines.length) {
        const line = lines[i];
        if (!replaced && (/^git\s*:(\s*(#.*)?)?$/.test(line) || /^git\s*:\s*\{.*\}\s*(#.*)?$/.test(line))) {
          out.push(block.replace(/\n$/, ''));
          replaced = true;
          // Consume the replaced block's indented body (block style only).
          if (!/\{.*\}/.test(line)) {
            i++;
            while (i < lines.length && (lines[i].trim() === '' || /^[ \t]/.test(lines[i]))) i++;
          } else {
            i++;
          }
          continue;
        }
        out.push(line);
        i++;
      }
      let next = out.join('\n');
      if (!replaced) next = next.trimEnd() + (next.trimEnd() ? '\n' : '') + block;
      if (!next.endsWith('\n')) next += '\n';
      return next;
    },

    // gitWriteConfig PUTs the git: block through the CAS config endpoint
    // (merge on conflict, --unprivileged for non-admins — the same path
    // the Settings editor uses). One merge retry: a concurrent edit that
    // the CLI merged key-by-key is saved against the merged commit.
    async gitWriteConfig(repository, branch) {
      let cfg = await api.get(`${this.appPath()}/config`);
      const put = (content, expect) => api.put(`${this.appPath()}/config`, {content, expect});
      try {
        return await put(this.setGitBlock(cfg.content, repository, branch), cfg.commit);
      } catch (e) {
        const merge = e.status === 409 && e.payload && e.payload.merge;
        if (merge && typeof merge.merged === 'string') {
          return await put(this.setGitBlock(merge.merged, repository, branch), merge.current);
        }
        throw e;
      }
    },

    gitConnectStart() {
      this.gitError = '';
      this.gitKeyInfo = null;
      this.gitHostKeys = null;
      this.gitExpectedFingerprint = '';
      this.gitRegister = null;
      this.gitStep = 'form';
    },

    gitCancelConnect() {
      this.gitStep = '';
      this.gitError = '';
    },

    // Step 1: write the git: block, then generate the deploy key on the
    // server (its private half never leaves the server).
    async gitConnectSubmit() {
      const target = this.resource;
      const {repository, branch} = this.gitForm;
      if (!repository || !branch) {
        this.gitError = 'Repository and branch are required';
        return;
      }
      this.gitBusy = true;
      this.gitError = '';
      try {
        await this.gitWriteConfig(repository.trim(), branch.trim());
        if (this.resource !== target) return;
        const key = await api.post(`${this.appPath()}/source/key`, {type: 'ssh'});
        if (this.resource !== target) return;
        this.gitKeyInfo = key || null;
        this.gitStep = 'hostkey';
      } catch (e) {
        if (this.resource === target) this.gitError = e.message;
      }
      if (this.resource === target) this.gitBusy = false;
    },

    // Step 2: pin the forge's SSH host key. Without an expected
    // fingerprint the pin is trust-on-first-use; the fingerprints are then
    // shown for confirmation, and a mismatch can be re-pinned against the
    // verified fingerprint.
    async gitPinHostKey(expected) {
      const target = this.resource;
      this.gitBusy = true;
      this.gitError = '';
      try {
        const body = {};
        if (expected) body.expected_fingerprint = expected.trim();
        const res = await api.post(`${this.appPath()}/source/host-key`, body);
        if (this.resource !== target) return;
        this.gitHostKeys = res || null;
        this.gitExpectedFingerprint = '';
      } catch (e) {
        if (this.resource === target) this.gitError = e.message;
      }
      if (this.resource === target) this.gitBusy = false;
    },

    // Confirmation gate: the pinned fingerprints must match what the forge
    // publishes before the webhook registration continues.
    async gitConfirmHostKeys() {
      const fingerprints = (this.gitHostKeys && this.gitHostKeys.host_key_fingerprints) || [];
      const question = `The forge's host keys are pinned:\n\n${fingerprints.join('\n')}\n\nVerify they match the fingerprints your forge publishes, then confirm to finish the connection.`;
      if (!(await askConfirm({ title: 'Check the forge host keys', message: question, confirmLabel: 'They match' }))) return;
      const target = this.resource;
      this.gitBusy = true;
      this.gitError = '';
      try {
        const res = await api.post(`${this.appPath()}/source/register`, {
          forge: this.gitForm.forge,
          repository: this.gitForm.repository.trim(),
          branch: this.gitForm.branch.trim(),
          webhook_base: window.location.origin,
          public_key: (this.gitKeyInfo && this.gitKeyInfo.public_key) || '',
        });
        if (this.resource !== target) return;
        this.gitRegister = res || null;
        this.gitStep = 'done';
      } catch (e) {
        if (this.resource === target) this.gitError = e.message;
      }
      if (this.resource === target) this.gitBusy = false;
    },

    async gitFinishConnect() {
      this.gitStep = '';
      this.gitRegister = null;
      await this.loadGitSource();
      await this.loadConfigAuthority();
    },

    // Retry: `trigger retry` clears a failed commit's retry budget and
    // polls immediately.
    async gitRetry() {
      const target = this.resource;
      if (!(await askConfirm(`Poll ${target.name} now? A commit that exhausted its retry budget is polled again.`))) return;
      this.gitBusy = true;
      this.gitError = '';
      try {
        const res = await api.post(`${this.appPath()}/source/retry`, {});
        if (this.resource !== target) return;
        showToast(res && res.admitted ? `Deployed ${this.shortHash(res.deployed_release || res.head)}` : `Poll: ${res && res.reason ? res.reason : 'done'}`, res && res.admitted ? 'success' : 'info');
        await this.loadGitSource();
        await this.loadStatus();
      } catch (e) {
        if (this.resource === target) this.gitError = e.message;
      }
      if (this.resource === target) this.gitBusy = false;
    },

    // Reset watermark (after a force-push): typed confirmation of the ref.
    async gitResetWatermark() {
      const ref = (this.gitShow && this.gitShow.trigger && this.gitShow.trigger.ref) || '';
      if (!ref) return;
      const ok = await askConfirm({ title: `Reset the watermark for ${ref}?`, typed: ref, danger: true, confirmLabel: 'Reset watermark',
        message: 'The next poll admits the CURRENT head even if it does not descend from the last admitted commit (needed after a force-push).' });
      if (!ok) return;
      const typed = ref;
      const target = this.resource;
      this.gitBusy = true;
      this.gitError = '';
      try {
        await api.post(`${this.appPath()}/source/reset-watermark`, {ref, confirm: typed.trim()});
        if (this.resource !== target) return;
        showToast('Watermark reset — the next poll admits the current head', 'success');
        await this.loadGitSource();
      } catch (e) {
        if (this.resource === target) this.gitError = e.message;
      }
      if (this.resource === target) this.gitBusy = false;
    },

    async switchTab(t) {
      this.tab = t;
      if (Alpine.store('router').page === 'app-detail') Alpine.store('router').setTab(t, 'general');
      if (t === 'env') await this.loadEnv();
      if (t === 'deploys') await this.loadLog();
      if (t === 'general') await this.loadAccessories();
      if (t === 'settings') await this.loadSettings();
      if (t === 'repository') await this.loadGitSource();
      if (t === 'history') await this.loadEvents();
      if (t === 'releases') await this.loadReleases();
      if (t === 'backups') await this.loadBackups();
      if (t === 'env' && this.hasFeature('secrets')) await this.loadSecrets();
      if (t === 'logs') this.$nextTick(() => this.$dispatch('start-logs'));
      // Lazy: an SSH round trip per open, never part of init().
      if (t === 'kv') {
        if (!this.roleLoaded) await this.loadRole();
        await this.loadKv();
      }
    },

    // Actions that interrupt traffic or replace the running release ask
    // first, naming the app, server and versions involved; start, lock and
    // ending maintenance are non-disruptive and run directly.
    actionConfirmation(action) {
      const app = this.app, where = `${app.name} on ${app.server}`;
      switch (action) {
        case 'stop': return `Stop ${where}?\n\nIt stops serving traffic until it is started again.`;
        case 'restart': return `Restart ${where}?\n\nRequests can fail briefly while its containers restart.`;
        case 'rollback': return `Roll back ${where}?\n\nThe running release ${this.shortHash(app.current_hash) || '(unknown)'} is replaced by ${app.previous_hash ? this.shortHash(app.previous_hash) : 'the previous release'}.`;
        case 'redeploy': return `Redeploy ${where}?\n\nA fresh deploy of the current release's image, with environment and secrets resolved again. This is how a secret or env edit reaches containers; requests can fail briefly while containers restart.`;
        case 'maintenance/on': return `Put ${where} into maintenance?\n\nVisitors see the maintenance page until maintenance is ended.`;
        default: return '';
      }
    },

    async doAction(action) {
      const target = this.resource;
      // Same stale-record fence as removeApp (A49): only act on the record
      // the page is displaying.
      if (!target || !this.app || this.app.name !== target.name || this.app.server !== target.server) return;
      const question = this.actionConfirmation(action);
      if (question && !(await askConfirm(question))) return;
      this.actionLoading = true;
      try {
        const result = await api.post(`${this.appPath()}/${action}`);
        // Long-running actions return a queued operation rather than a
        // finished result — hand off to the operation center so the user
        // watches it live instead of being told it already succeeded.
        if (isOperation(result)) {
          Alpine.store('router').navigate('operation-detail', { id: result.id });
        } else {
          showToast(`${action} successful`, 'success');
          await this.loadStatus();
        }
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.actionLoading = false;
    },

    async removeApp() {
      const target = this.resource;
      // The action must match the DISPLAYED record: a stale page whose data
      // has not (yet) loaded, or no longer matches the route, must not
      // submit anything (A49).
      if (!this.app || this.app.name !== target.name || this.app.server !== target.server) return;
      const form = await askForm({
        title: `Remove ${target.name} from ${target.server}?`,
        message: 'This stops and removes its containers, removes its route, and deletes its deploy state. Volumes and accessory data are preserved.',
        fields: [{ key: 'redirect', label: 'Redirect (optional)', type: 'url', placeholder: 'https://example.com', hint: 'Leave a permanent redirect to this URL in place of the app. Blank for none.' }],
        typed: target.name, danger: true, confirmLabel: 'Remove app',
      });
      if (!form) return; // cancelled
      const redirect = form.redirect || '';
      this.actionLoading = true;
      try {
        const op = await api.post(`/api/apps/${encodeURIComponent(target.server)}/${encodeURIComponent(target.name)}/remove`, { redirect: redirect.trim() });
        if (isOperation(op)) {
          Alpine.store('router').navigate('operation-detail', { id: op.id });
        } else {
          showToast(`Removed ${target.name}`, 'success');
          Alpine.store('router').navigate('projects');
        }
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.actionLoading = false;
    },

    async addEnvVar() {
      if (!this.newEnvKey) return;
      // A key this app's Teploy settings declares is changed in Settings —
      // never through a competing env edit the server would refuse.
      if (this.envKeyLocked(this.newEnvKey)) {
        showToast(`${this.newEnvKey} is set in this app's settings — change it in Settings`, 'error');
        return;
      }
      try {
        await api.post(`${this.appPath()}/env`, { key: this.newEnvKey, value: this.newEnvValue });
        showToast('Env var added', 'success');
        this.newEnvKey = '';
        this.newEnvValue = '';
        await this.loadEnv();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async deleteEnvVar(key) {
      if (this.envKeyLocked(key)) return; // read-only: owned by the source or the app's settings
      if (!(await askConfirm(`Delete ${key}?`))) return;
      try {
        await api.del(`${this.appPath()}/env/${key}`);
        showToast('Env var removed', 'success');
        await this.loadEnv();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    containerCount() {
      return (this.app?.containers || []).filter(c => c.State === 'running').length;
    },

    // ── Resource-page overview (D07 exemplar) ──
    // The general tab answers the resource questions in one place: current
    // release, freshness of the observation, and the most recent change.
    // All of it derives from the status payload already on the page.

    // Age of the observation behind the page, e.g. "4m ago"; empty when the
    // server did not stamp one (older CLI). Not a health claim: a fresh
    // observation of a stopped app is still fresh.
    observedAge() {
      const at = this.app?.observed_at;
      if (!at || String(at).startsWith('0001')) return '';
      const ms = Date.now() - new Date(at).getTime();
      if (isNaN(ms) || ms < 0) return '';
      return relTime(at);
    },

    observedWhen() {
      const at = this.app?.observed_at;
      if (!at || String(at).startsWith('0001')) return 'unknown';
      return relTime(at);
    },

    // The most recent change line: when this release landed and what it
    // replaced. deployed_at absent (never deployed / older CLI) says so
    // rather than guessing.
    lastChangeWhen() {
      const at = this.app?.deployed_at;
      if (!at || String(at).startsWith('0001')) return 'not recorded';
      return relTime(at);
    },

    shortHash(h) {
      return h ? String(h).slice(0, 12) : '';
    },

    formatWhen(iso) { return relTime(iso); },

    openRestoreTests() {
      Alpine.store('router').navigate('backups', { tab: 'restore-tests' });
    },

    accessoryName(containerName) {
      const prefix = `${this.app?.name || ''}-`;
      return containerName.startsWith(prefix) ? containerName.slice(prefix.length) : containerName;
    },

    // D05: accessory stop/start are DISTINCT operations, each with its own
    // confirmation stating its blast radius — a database stop and an app
    // restart are different agreements, and confirming them with the same
    // generic prompt is how the wrong one gets approved.
    async accessoryAction(accessory, action) {
      const name = this.accessoryName(accessory.name);
      if (action === 'stop') {
        if (!(await askConfirm(`Stop database ${name} on ${this.resource.server}?\n\nApps using ${name} lose their data connection until it is started again. In-flight queries abort. Persisted data is untouched.`))) return;
      } else if (action === 'start') {
        if (!(await askConfirm(`Start database ${name} on ${this.resource.server}?\n\nIt comes back empty-memory: connection pools and caches warm up from scratch. No data is changed.`))) return;
      }
      this.actionLoading = true;
      try {
        await api.post(`${this.appPath()}/accessories/${encodeURIComponent(name)}/${action}`);
        showToast(`${name} ${action} sent`, 'success');
        await this.loadAccessories();
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.actionLoading = false;
    },

    // Opens the D05 database-action inventory panel for one accessory,
    // fetching the server-side inventory (support status is the CLI's
    // command surface, not a client guess).
    async toggleDbActions(accessory) {
      if (this.dbActionsFor && this.dbActionsFor.id === accessory.id) {
        this.dbActionsFor = null;
        return;
      }
      this.dbActionsFor = accessory;
      this.dbActions = [];
      try {
        const data = await api.get(`${this.appPath()}/db-actions`);
        this.dbActions = (data && data.actions) || [];
      } catch (e) {
        showToast(e.message, 'error');
        this.dbActionsFor = null;
      }
    },
  }));

  // ── Log Viewer Component ──
  // SSE-only (A24/A32/A33): the server deleted its hand-written WebSocket
  // transport; EventSource is the single log path. Reconnects (with the
  // server re-sending the requested tail on each reconnect) are the
  // browser's built-in behavior — same-origin is enforced server-side.
  Alpine.data('logViewer', () => ({
    source: null,
    lines: [],
    process: 'web',
    lineCount: '100',
    paused: false,
    connected: false,
    autoScroll: true,

    init() {
      this.$el.addEventListener('start-logs', () => this.connect());
    },

    connect() {
      this.disconnect();
      this.lines = [];
      const { server, name } = Alpine.store('router').params;
      const url = `/api/logs/${encodeURIComponent(server)}/${encodeURIComponent(name)}` +
        `?process=${encodeURIComponent(this.process)}&lines=${this.lineCount}`;
      const source = new EventSource(url);
      this.source = source;
      source.onopen = () => { this.connected = true; };
      source.onerror = () => { this.connected = false; };
      // R57: the server frames complete logical lines as JSON `log` events
      // (arbitrary chunk boundaries no longer become fake lines) and
      // reports stream failures as an explicit `stream-error` event.
      source.addEventListener('log', e => {
        if (this.paused) return;
        let line;
        try { line = (JSON.parse(e.data) || {}).line; } catch { line = '[invalid log event]'; }
        if (typeof line !== 'string') return;
        this.lines.push(line);
        if (this.lines.length > 5000) this.lines = this.lines.slice(-2500);
        if (this.autoScroll) {
          this.$nextTick(() => {
            const viewer = this.$refs.logContent;
            if (viewer) viewer.scrollTop = viewer.scrollHeight;
          });
        }
      });
      source.addEventListener('stream-error', e => {
        let message = 'log stream failed';
        try { message = (JSON.parse(e.data) || {}).error || message; } catch {}
        this.lines.push(`[ ${message} ]`);
      });
    },

    disconnect() {
      if (this.source) { this.source.close(); this.source = null; }
      this.connected = false;
    },

    clear() { this.lines = []; },

    togglePause() { this.paused = !this.paused; },

    switchProcess(p) {
      this.process = p;
      this.connect();
    },

    destroy() { this.disconnect(); },
  }));

  // ── Restore Tests Page ──
  Alpine.data('restoreTestsPage', () => withAsyncLoad({
    tests: [],
    servers: [],
    loading: true,
    showCreateDialog: false,
    creating: false,
    running: null,
    refreshInterval: null,
    _loadGeneration: 0,
    newTest: {
      server: '',
      app: '',
      accessory: '',
      interval_hours: '24',
    },

    async init() {
      this._alive = true;
      await this.loadTests();
      await this.loadServers();
      if (!this._alive) return; // destroyed during load (A50)
      this.refreshInterval = setInterval(() => this.loadTests(), 30000);
    },

    destroy() {
      this._alive = false;
      this._loadGeneration++; // a response still in flight is stale on destroy
      if (this.refreshInterval) clearInterval(this.refreshInterval);
    },

    async loadTests() {
      const generation = ++this._loadGeneration;
      try {
        const data = await rawFetch.get('/api/restore-tests');
        if (!this._alive || generation !== this._loadGeneration) return;
        this.tests = data || [];
        this.loadError = null;
        this.loadedAt = new Date().toISOString();
      } catch (e) {
        // D07: failed refresh keeps the last list and reports it as stale;
        // failed first load is an error state, never "No restore tests yet".
        if (this._alive && generation === this._loadGeneration) {
          this.loadError = `Could not load restore tests: ${e.message}`;
        }
      }
      if (this._alive && generation === this._loadGeneration) this.loading = false;
    },

    async loadServers() {
      try {
        const raw = (await api.get('/api/servers').catch(() => ({}))) || {};
        this.servers = Array.isArray(raw)
          ? raw
          : Object.entries(raw).map(([name, server]) => ({ name, ...server }));
      } catch { this.servers = []; }
    },

    async createTest() {
      this.creating = true;
      try {
        const body = {
          id: randomID(),
          server: this.newTest.server,
          app: this.newTest.app.trim(),
          accessory: this.newTest.accessory.trim(),
          interval_hours: parseInt(this.newTest.interval_hours) || 24,
          enabled: true,
        };
        await rawFetch.post('/api/restore-tests', body);
        this.showCreateDialog = false;
        this.resetForm();
        await this.loadTests();
        showToast('Restore test created', 'success');
      } catch (e) {
        showToast(e.message || 'Failed to save restore test', 'error');
      }
      this.creating = false;
    },

    closeDialog() {
      this.showCreateDialog = false;
      this.resetForm();
    },

    async runNow(t) {
      this.running = t.id;
      try {
        // Downloads the backup and boots a scratch container — takes a while.
        const updated = await rawFetch.post('/api/restore-tests/' + t.id + '/run', {});
        showToast(updated.last_ok ? 'Backup verified: ' + (updated.last_metric || 'ok') : 'Verification FAILED', updated.last_ok ? 'success' : 'error');
        await this.loadTests();
      } catch (e) {
        showToast('Run failed to start', 'error');
      }
      this.running = null;
    },

    async toggleEnabled(t) {
      try {
        // Allowlist the configuration DTO. GET also carries read-only result
        // and delivery metadata, which strict POST decoding must reject.
        const config = {
          id: t.id, server: t.server, app: t.app, accessory: t.accessory,
          interval_hours: t.interval_hours,
          enabled: !t.enabled,
        };
        await rawFetch.post('/api/restore-tests', config);
        await this.loadTests();
        showToast(!t.enabled ? 'Restore test enabled' : 'Restore test disabled', 'success');
      } catch (e) {
        showToast('Failed to toggle restore test', 'error');
      }
    },

    async deleteTest(id) {
      if (!(await askConfirm('Delete this restore test?'))) return;
      try {
        await rawFetch.del('/api/restore-tests/' + id);
        await this.loadTests();
        showToast('Restore test deleted', 'success');
      } catch (e) {
        showToast('Failed to delete restore test', 'error');
      }
    },

    badgeClass(t) {
      if (!t.last_run_at || t.last_run_at.startsWith('0001')) return 'gray';
      return t.last_ok ? 'green' : 'red';
    },

    // ── Alert delivery status (D08) ──
    // Restore verdicts ride the same durable outbox as monitor transitions
    // (source-scoped); a failed notification for a verification result is
    // operationally silent without this chip.
    deliveryLabel(d) {
      if (!d) return '';
      if (d.status === 'dead_lettered') return 'delivery dead-lettered';
      if (d.status === 'pending') return d.attempts > 0 ? `delivery retrying (attempt ${d.attempts})` : 'delivery pending';
      return '';
    },

    // Only failure-ish states earn the warning chip; plain "delivered" is
    // history, not an alert.
    deliveryWarns(d) {
      return !!d && (d.status === 'dead_lettered' || (d.status === 'pending' && d.attempts > 0));
    },

    resetForm() {
      this.newTest = {
        server: '', app: '', accessory: '',
        interval_hours: '24',
      };
    },

    formatDate(d) { return relTime(d); },
  }));

  // ── Servers Page ──
  // D01 UI depth: cards merge the /api/servers config with /api/fleet's
  // per-server observation envelopes — freshness (fresh|stale|unknown), the
  // error of an unreachable host, its last-known app count, and the stable
  // envelope ID. Unreachable servers stay visible with their last-known
  // state instead of vanishing. Additive: if /api/fleet is unavailable the
  // cards render exactly as before, and /api/apps consumers are untouched.
  Alpine.data('serversPage', () => withAsyncLoad({
    servers: [],
    audits: {},
    loading: true,

    async init() {
      await this.load();
    },

    async load() {
      this.loading = true;
      try {
        // /api/servers returns a { name: {host, user} } map; the card x-for
        // keys on s.name, so flatten the map into an array with name. Without
        // this the keys are all undefined and Alpine's x-for crashes the page.
        // A failure here is the page's error state — swallowing it (the old
        // .catch(() => ({}))) painted a dead API as "No servers configured".
        const raw = (await api.get('/api/servers')) || {};
        // The fleet envelopes carry each server's truth; a failure here must
        // not take the page down (additive switch — D01): cards render
        // without freshness chrome instead.
        const [fleet, cleanup] = await Promise.all([
          api.get('/api/fleet').catch(() => null),
          api.get('/api/cleanup').catch(() => null),
        ]);
        this.audits = Object.fromEntries(arr(cleanup && cleanup.servers).map((row) => [row.server, row]));
        const observed = new Map(((fleet && fleet.servers) || []).map(env => [env.server, env]));
        const merged = (Array.isArray(raw) ? raw : Object.entries(raw).map(([name, s]) => ({ name, ...s })))
          .map(s => withObservation(s, observed.get(s.name)));
        // A server the fleet observed but the config list lacks (e.g. the
        // local-state fallback) stays visible — servers never vanish.
        for (const env of (fleet && fleet.servers) || []) {
          if (!merged.some(s => s.name === env.server)) {
            merged.push(withObservation({ name: env.server, host: env.host }, env));
          }
        }
        this.servers = merged;
        this.loadError = null;
        this.loadedAt = new Date().toISOString();
      } catch (e) {
        // D07: keep earlier cards and report them as stale; a failed first
        // load is an error state, not the "No servers configured" empty one.
        this.loadError = `Could not load servers: ${e.message}`;
      }
      this.loading = false;
    },

    freshnessLabel(s) {
      return ({ fresh: 'Fresh', stale: 'Stale', unknown: 'Unknown' })[s.freshness] || '';
    },
    // The card's cleanup line, from the server's last cached audit.
    cleanupLine(s) {
      const a = (this.audits || {})[s.name];
      if (!a) return '';
      if (a.state === 'never') return 'Cleanup: not audited yet';
      if (a.state === 'unreachable') return 'Cleanup: last audit could not reach it';
      const n = ((a.counts && a.counts.critical) || 0) + ((a.counts && a.counts.warning) || 0);
      const head = a.state === 'ok' ? 'Audited' : a.state === 'stale' ? 'Audit is stale' : 'Partly audited';
      return 'Cleanup: ' + head + (n ? ', ' + n + ' warning' + (n === 1 ? '' : 's') : ', no warnings') + (a.age_seconds != null ? ' (' + ageText(a.age_seconds) + ')' : '');
    },
    diskOf(s) {
      const a = (this.audits || {})[s.name];
      return a && a.disk ? a.disk : null;
    },

    // The dot reflects observation truth when the fleet answered, and the
    // legacy online flag otherwise.
    cardDotClass(s) {
      if (s.freshness === 'fresh') return 'online';
      if (s.freshness === 'stale') return 'unknown';
      if (s.freshness === 'unknown') return 'offline';
      return s.online ? 'online' : 'offline';
    },

    // One honest line under an unreachable server's error: how many apps it
    // had when last seen, and when that was.
    unreachableMeta(s) {
      const parts = [];
      if (s.appCount !== null && s.appCount !== undefined) {
        parts.push(`${s.appCount} app${s.appCount === 1 ? '' : 's'} (last known)`);
      }
      if (s.lastSuccessAt) parts.push(`last successful observation ${relTime(s.lastSuccessAt)}`);
      else parts.push('never observed successfully');
      return parts.join(' — ');
    },

    openServer(name) {
      Alpine.store('router').navigate('server-detail', { name });
    },
  }));

  // withObservation projects one fleet envelope onto a server card. No
  // envelope (fleet unavailable, or a config-only server): freshness is null
  // so the card renders no freshness or error chrome at all.
  function withObservation(server, env) {
    if (!env) return { ...server, freshness: null, error: '', appCount: null, lastSuccessAt: null };
    return {
      ...server,
      id: env.id,
      host: server.host || env.host,
      freshness: env.freshness || null,
      error: env.error || '',
      appCount: Array.isArray(env.apps) ? env.apps.length : 0,
      lastSuccessAt: env.last_success_at && !String(env.last_success_at).startsWith('0001') ? env.last_success_at : null,
    };
  }

  // ── Server Detail Page ──
  Alpine.data('serverDetailPage', () => withAsyncLoad({
    status: null,
    proxy: null,
    tab: 'overview',
    loading: true,
    apps: null,
    appsError: '',

    name: '', generation: 0, destroyed: false,
    routeIdentity() { const r = Alpine.store('router'); return r.page === 'server-detail' ? r.params.name : ''; },
    current(generation) { return !this.destroyed && generation === this.generation && this.name === this.routeIdentity(); },
    async init() {
      this.boundIdentity = this.routeIdentity();
      const initialLoad = this.bindRoute();
      this.routeEffect = Alpine.effect(() => {
        const identity = this.routeIdentity();
        if (identity !== this.boundIdentity) { this.boundIdentity = identity; this.bindRoute(); }
      });
      this.tabEffect = Alpine.effect(() => {
        const r = Alpine.store('router');
        if (r.page !== 'server-detail' || !this.name) return;
        const t = routeTab(r.params, SERVER_TABS, 'overview');
        if (t !== this.tab) queueMicrotask(() => this.switchTab(t));
      });
      await initialLoad;
    },
    destroy() { this.destroyed = true; this.generation++; if (this.routeEffect) Alpine.release(this.routeEffect); if (this.tabEffect) Alpine.release(this.tabEffect); this.status = null; this.proxy = null; },
    async bindRoute() {
      if (this.destroyed) return;
      this.generation++; this.name = this.routeIdentity(); this.status = null; this.proxy = null; this.tab = 'overview';
      if (this.name) await this.reload();
    },
    // The apps the last fleet sweep saw on this server (cached, no SSH), for
    // the "On this server" links. Null until read; a failed read says so.
    async loadApps() {
      const generation = this.generation, name = this.name;
      try {
        const fleet = await api.get('/api/fleet');
        if (!this.current(generation)) return;
        const env = arr(fleet && fleet.servers).find((e) => e.server === name);
        this.apps = env ? arr(env.apps).map((a) => ({ name: a.app || a.name, status: a.status, domain: a.domain })) : [];
        this.appsError = '';
      } catch (e) { if (this.current(generation)) this.appsError = e.message; }
    },
    async reload() {
      const generation = this.generation, name = this.name;
      if (!this.current(generation)) return;
      this.loading = true;
      this.loadApps();
      try {
        const status = await api.get(`/api/servers/${encodeURIComponent(name)}/status`);
        if (!this.current(generation)) return;
        this.status = status; this.loadError = null; this.loadedAt = new Date().toISOString();
      } catch (e) { if (this.current(generation)) this.loadError = `Could not load server status: ${e.message}`; }
      finally { if (this.current(generation)) this.loading = false; }
    },
    async switchTab(t) {
      if (!this.current(this.generation)) return;
      this.tab = t;
      Alpine.store('router').setTab(t, 'overview');
      if (t === 'proxy' && !this.proxy) await this.loadProxy();
    },
    async loadProxy() {
      const generation = this.generation, name = this.name;
      if (!this.current(generation)) return;
      try {
        const proxy = await api.get(`/api/servers/${encodeURIComponent(name)}/proxy`);
        if (this.current(generation)) this.proxy = proxy;
      } catch (e) { if (this.current(generation)) showToast(e.message, 'error'); }
    },

    parsePercent(s) {
      return parseInt(s) || 0;
    },

    barClass(pct) {
      if (pct < 60) return 'low';
      if (pct < 85) return 'medium';
      return 'high';
    },
  }));

  // ── Settings Page ──
  Alpine.data('settingsPage', () => ({
    tab: 'servers',
    servers: {},
    groups: [],
    registries: [],
    loading: true,
    // Add server form
    newServer: { name: '', host: '', user: 'root', role: 'app' },
    // Edit server form (null when not editing)
    editingServer: null,
    // Add registry form
    newReg: { server: '', username: '', password: '' },
    // Add group form
    newGroupName: '',
    // Change password form
    pw: { current: '', next: '', confirm: '', saving: false, error: '' },
    // MCP tokens
    mcpTokens: [],
    newMcpToken: { name: '', readOnly: 'false', expiresIn: '', servers: '', apps: '' },
    createdMcpToken: '',
    // Current user + team management
    me: { username: '', role: 'viewer' },
    users: [],
    dismissedLegacySecrets: '',
    newUser: { username: '', password: '', role: 'editor' },
    capabilityEditor: null,
    capabilityTokens: ['view.metadata', 'view.logs', 'reveal.secrets', 'execute.deploy', 'execute.mutate', 'restore.data', 'administer.credentials', 'administer.users'],
    // SSO principals (admin-only endpoint; empty when auth is off, since
    // /api/sso only exists with the session gate).
    ssoPrincipals: [],

    isAdmin() { return (this.me && this.me.role) === 'admin'; },

    // Legacy-profile accounts whose role preset does not include reveal.secrets
    // (viewers and editors): narrowing them to preset removes env/KV value
    // reads. Legacy admins are excluded because the admin preset grants
    // reveal.secrets.
    legacySecretsAccounts() {
      if (!this.isAdmin()) return [];
      return (this.users || []).filter(
        u => u && u.capability_profile === 'legacy'
          && u.role !== 'admin'
          && Array.isArray(u.capabilities)
          && u.capabilities.includes('reveal.secrets')
      );
    },
    legacySecretsFingerprint() {
      return this.legacySecretsAccounts().map(u => u.username).sort().join(',');
    },
    showLegacySecretsNotice() {
      const accounts = this.legacySecretsAccounts();
      if (accounts.length === 0) return false;
      return this.dismissedLegacySecrets !== this.legacySecretsFingerprint();
    },
    dismissLegacySecretsNotice() {
      const fp = this.legacySecretsFingerprint();
      this.dismissedLegacySecrets = fp;
      try { localStorage.setItem('teploy-dismiss-legacy-secrets', fp); } catch {}
    },

    setTab(t) {
      this.tab = t;
      if (Alpine.store('router').page === 'settings') Alpine.store('router').setTab(t, 'servers');
    },

    async init() {
      this.tab = routeTab(Alpine.store('router').params, SETTINGS_TABS, 'servers');
      this.tabEffect = Alpine.effect(() => {
        const r = Alpine.store('router');
        if (r.page !== 'settings') return;
        const t = routeTab(r.params, SETTINGS_TABS, 'servers');
        if (t !== this.tab) this.tab = t;
      });
      await this.loadAll();
    },
    destroy() { if (this.tabEffect) Alpine.release(this.tabEffect); },

    async loadAll() {
      this.loading = true;
      try {
        try { this.dismissedLegacySecrets = localStorage.getItem('teploy-dismiss-legacy-secrets') || ''; } catch {}
        this.me = await api.get('/api/auth/me').catch(() => ({ username: '', role: 'viewer' }));
        this.me = { username: (this.me && this.me.user && this.me.user.username) || '', role: authRole(this.me) || 'viewer' };
        const admin = this.isAdmin();
        // Admin-only endpoints are only fetched for admins — non-admins would
        // just get 403s. Groups (editor-writable) and the current user load for
        // everyone.
        // Notifications load in their own component (alertsSettings).
        const [servers, groups, registries, mcpTokens, users, sso] = await Promise.all([
          admin ? api.get('/api/config/servers').catch(() => ({})) : Promise.resolve({}),
          api.get('/api/groups').catch(() => []),
          admin ? api.get('/api/registries').catch(() => []) : Promise.resolve([]),
          admin ? api.get('/api/mcp-tokens').catch(() => []) : Promise.resolve([]),
          admin ? api.get('/api/users').catch(() => []) : Promise.resolve([]),
          admin ? api.get('/api/sso').catch(() => []) : Promise.resolve([]),
        ]);
        this.servers = servers || {};
        this.groups = groups || [];
        this.registries = registries || [];
        this.mcpTokens = mcpTokens || [];
        this.users = users || [];
        this.ssoPrincipals = sso || [];
        // A non-admin can't see the admin tabs; if the default landed on one,
        // move to a tab they can use.
        if (!admin && ['servers', 'notifications', 'registry', 'mcp', 'users', 'sso'].includes(this.tab)) {
          this.setTab('groups');
        }
        // Servers > Add server lands here with the add form focused.
        if (admin && this.tab === 'servers' && Alpine.store('router').params.add === 'server') {
          setTimeout(() => { const el = document.getElementById('new-server-name'); if (el) el.focus(); }, 0);
        }
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.loading = false;
    },

    async createUser() {
      if (!this.newUser.username || !this.newUser.password) return;
      try {
        await api.post('/api/users', {
          username: this.newUser.username,
          password: this.newUser.password,
          role: this.newUser.role,
        });
        showToast('User added', 'success');
        this.newUser = { username: '', password: '', role: 'editor' };
        this.users = await api.get('/api/users').catch(() => this.users);
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async changeRole(username, role) {
      try {
        await api.put(`/api/users/${encodeURIComponent(username)}`, { role });
        showToast(`${username} is now ${role}`, 'success');
        this.users = await api.get('/api/users').catch(() => this.users);
      } catch (e) {
        showToast(e.message, 'error');
        this.users = await api.get('/api/users').catch(() => this.users);
      }
    },

    async resetUserPassword(username) {
      const form = await askForm({ title: `New password for ${username}`, confirmLabel: 'Set password',
        fields: [{ key: 'password', label: 'Password', type: 'password', required: true, minLength: 8, hint: 'At least 8 characters.' }] });
      const pw = form && form.password;
      if (!pw) return;
      try {
        await api.post(`/api/users/${encodeURIComponent(username)}/password`, { password: pw });
        showToast('Password reset', 'success');
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async deleteUser(username) {
      if (!(await askConfirm(`Remove user ${username}? Any active sessions are ended immediately.`))) return;
      try {
        await api.del(`/api/users/${encodeURIComponent(username)}`);
        showToast('User removed', 'success');
        this.users = await api.get('/api/users').catch(() => []);
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    // A02 surface: durable session revocation — the epoch bump retires every
    // live session on its next request; the user simply signs in again.
    async revokeUserSessions(username) {
      if (!(await askConfirm(`Sign out ${username} everywhere? Active sessions end on their next request.`))) return;
      try {
        await api.post(`/api/users/${encodeURIComponent(username)}/revoke-sessions`);
        showToast(`Sessions for ${username} revoked`, 'success');
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    // X03: the explicit narrowing click — replaces a legacy account's
    // pre-matrix permissions with its role's preset. The confirm is the
    // explicit act; the server applies it to live sessions immediately.
    async narrowToPreset(username) {
      if (!(await askConfirm(`Narrow ${username} to its role's preset?\n\nPre-matrix permissions (including any env/KV value reads the old role allowed) are replaced by the preset for its current role. Active sessions pick up the change on their next request.`))) return;
      try {
        await api.post(`/api/users/${encodeURIComponent(username)}/narrow-to-preset`);
        showToast(`${username} narrowed to preset`, 'success');
        this.users = await api.get('/api/users').catch(() => this.users);
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    editCapabilities(user) {
      this.capabilityEditor = { username: user.username, capabilities: [...(user.capabilities || [])], saving: false };
    },

    async saveCapabilities() {
      const draft = this.capabilityEditor;
      if (!draft || draft.saving) return;
      draft.saving = true;
      try {
        await api.put(`/api/users/${encodeURIComponent(draft.username)}`, { capabilities: [...draft.capabilities] });
        this.users = await api.get('/api/users');
        this.capabilityEditor = null;
        showToast('Capabilities saved; active sessions use them immediately', 'success');
      } catch (e) { showToast(e.message, 'error'); }
      finally { draft.saving = false; }
    },

    async revokeSSO(p) {
      if (!(await askConfirm(`Sign out ${p.username || p.subject} everywhere? Active sessions end on their next request.`))) return;
      try {
        await api.post('/api/sso/revoke', { subject: p.subject });
        showToast('SSO sessions revoked', 'success');
        this.ssoPrincipals = await api.get('/api/sso').catch(() => this.ssoPrincipals);
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    // The subject is opaque (issuer-derived); show the short tail for
    // traceability without pretending it's a name.
    ssoSubjectTail(subject) {
      return subject.length > 24 ? '…' + subject.slice(-12) : subject;
    },

    fmtDate(d) {
      if (!d || String(d).startsWith('0001')) return 'never';
      return relTime(d);
    },

    parseScopeList(raw) {
      return String(raw || '').split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
    },

    isMcpTokenExpired(t) {
      if (!t) return false;
      if (t.expired) return true;
      if (!t.expires_at || String(t.expires_at).startsWith('0001')) return false;
      const ts = Date.parse(t.expires_at);
      return !isNaN(ts) && ts <= Date.now();
    },

    formatMcpExpiry(t) {
      if (!t || !t.expires_at || String(t.expires_at).startsWith('0001')) return 'no expiry';
      if (this.isMcpTokenExpired(t)) return 'expired';
      const ts = Date.parse(t.expires_at);
      if (isNaN(ts)) return String(t.expires_at);
      const diffSec = Math.max(0, Math.round((ts - Date.now()) / 1000));
      if (diffSec < 3600) return 'in <1h';
      if (diffSec < 86400) return `in ${Math.ceil(diffSec / 3600)}h`;
      const days = Math.ceil(diffSec / 86400);
      if (days <= 90) return `in ${days}d`;
      return new Date(ts).toLocaleDateString();
    },

    formatMcpScope(t) {
      const servers = Array.isArray(t && t.servers) ? t.servers : [];
      const apps = Array.isArray(t && t.apps) ? t.apps : [];
      if (servers.length === 0 && apps.length === 0) return 'all servers';
      const parts = [];
      if (servers.length > 0) parts.push('servers: ' + servers.join(', '));
      if (apps.length > 0) parts.push('apps: ' + apps.join(', '));
      return parts.join('; ');
    },

    async createMcpToken() {
      if (!this.newMcpToken.name) return;
      try {
        const payload = {
          name: this.newMcpToken.name,
          read_only: this.newMcpToken.readOnly === 'true',
        };
        if (this.newMcpToken.expiresIn) {
          payload.expires_in = this.newMcpToken.expiresIn;
        }
        const servers = this.parseScopeList(this.newMcpToken.servers);
        if (servers.length > 0) payload.servers = servers;
        const apps = this.parseScopeList(this.newMcpToken.apps);
        if (apps.length > 0) payload.apps = apps;
        const res = await api.post('/api/mcp-tokens', payload);
        this.createdMcpToken = res.token;
        this.newMcpToken = { name: '', readOnly: 'false', expiresIn: '', servers: '', apps: '' };
        this.mcpTokens = await api.get('/api/mcp-tokens').catch(() => this.mcpTokens);
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async deleteMcpToken(id) {
      if (!(await askConfirm('Revoke this token? Clients using it will lose access immediately.'))) return;
      try {
        await api.del(`/api/mcp-tokens/${encodeURIComponent(id)}`);
        this.createdMcpToken = '';
        this.mcpTokens = await api.get('/api/mcp-tokens').catch(() => []);
        showToast('Token revoked', 'success');
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    serverList() {
      return Object.entries(this.servers || {}).map(([name, s]) => ({ name, ...s }));
    },

    async addServer() {
      if (!this.newServer.name || !this.newServer.host) return;
      try {
        await api.post('/api/config/servers', this.newServer);
        showToast('Server added', 'success');
        this.newServer = { name: '', host: '', user: 'root', role: 'app' };
        await this.loadAll();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async deleteServer(name) {
      if (!(await askConfirm({ title: `Remove server ${name}?`, typed: name, danger: true, confirmLabel: 'Remove server',
        message: "This runs teploy server remove: the server leaves teploy's server list and Dash stops showing it." }))) return;
      try {
        await api.del(`/api/config/servers/${name}`);
        showToast('Server removed', 'success');
        await this.loadAll();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async createGroup() {
      if (!this.newGroupName) return;
      try {
        await api.post('/api/groups', { name: this.newGroupName });
        showToast('Group created', 'success');
        this.newGroupName = '';
        await this.loadAll();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async deleteGroup(name) {
      if (!(await askConfirm(`Delete group ${name}?`))) return;
      try {
        await api.del(`/api/groups/${encodeURIComponent(name)}`);
        showToast('Group deleted', 'success');
        await this.loadAll();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async renameGroup(oldName) {
      const form = await askForm({ title: 'Rename group', confirmLabel: 'Rename',
        fields: [{ key: 'name', label: 'Group name', value: oldName, required: true }] });
      const newName = form && form.name.trim();
      if (!newName || newName === oldName) return;
      try {
        await api.put(`/api/groups/${encodeURIComponent(oldName)}`, { name: newName });
        showToast('Group renamed', 'success');
        await this.loadAll();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    editServer(name) {
      const srv = this.servers[name] || {};
      this.editingServer = {
        originalName: name,
        name,
        host: srv.host || '',
        user: srv.user || 'root',
        role: srv.role || 'app',
      };
    },

    cancelEdit() {
      this.editingServer = null;
    },

    async saveEditServer() {
      const e = this.editingServer;
      if (!e || !e.name || !e.host) return;
      const original = this.servers[e.originalName] || {};
      try {
        // R52: the API requires rename and field updates as separate
        // requests, so a change to BOTH sequences them here — rename first
        // (carrying the unchanged fields), then the field update under the
        // new name. A failure mid-sequence surfaces with the surviving
        // identity already named in the toast, and loadAll() shows truth.
        if (e.name !== e.originalName) {
          await api.put(`/api/config/servers/${encodeURIComponent(e.originalName)}`, {
            name: e.name,
            host: original.host || e.host,
            user: original.user || 'root',
            role: original.role || 'app',
          });
          if (e.host !== (original.host || '') || e.user !== (original.user || 'root') || e.role !== (original.role || 'app')) {
            await api.put(`/api/config/servers/${encodeURIComponent(e.name)}`, {
              host: e.host, user: e.user, role: e.role,
            });
          }
        } else {
          await api.put(`/api/config/servers/${encodeURIComponent(e.originalName)}`, {
            name: e.name, host: e.host, user: e.user, role: e.role,
          });
        }
        showToast('Server updated', 'success');
        this.editingServer = null;
        await this.loadAll();
      } catch (err) {
        showToast(err.message, 'error');
        await this.loadAll();
      }
    },

    async addRegistry() {
      if (!this.newReg.server || !this.newReg.username) return;
      try {
        await api.post('/api/registries', this.newReg);
        showToast('Registry added', 'success');
        this.newReg = { server: '', username: '', password: '' };
        await this.loadAll();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async deleteRegistry(server) {
      if (!(await askConfirm(`Remove registry ${server}?`))) return;
      try {
        await api.del(`/api/registries/${encodeURIComponent(server)}`);
        showToast('Registry removed', 'success');
        await this.loadAll();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async changePassword() {
      this.pw.error = '';
      if (!this.pw.current) { this.pw.error = 'Current password is required.'; return; }
      if (this.pw.next.length < 8) { this.pw.error = 'New password must be at least 8 characters.'; return; }
      if (this.pw.next !== this.pw.confirm) { this.pw.error = 'New passwords do not match.'; return; }
      this.pw.saving = true;
      try {
        const resp = await fetch('/api/auth/password', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({
            current_password: this.pw.current,
            new_password: this.pw.next,
            confirm_password: this.pw.confirm,
          }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          this.pw.error = data.error || 'Password change failed.';
          this.pw.saving = false;
          return;
        }
        showToast('Password changed. Signing out...', 'success');
        setTimeout(() => { location.href = '/login'; }, 1200);
      } catch {
        this.pw.error = 'Network error — try again.';
        this.pw.saving = false;
      }
    },
  }));

  // ── Templates Page ──
  Alpine.data('sourcesPage', () => withAsyncLoad({
    loading: true,
    sources: [], selected: null, error: '', busy: false,
    generation: 0, listGeneration: 0, webhookSecret: '', destroyed: false,
    form: {forge: 'github', clone_url: '', default_branch: '', credential_ref: '', display_name: ''},
    alive(generation) { return !this.destroyed && generation === this.generation; },
    async init() { await this.load(); },
    destroy() { this.destroyed = true; this.generation++; this.listGeneration++; this.webhookSecret = ''; this.selected = null; this.form = {}; },
    async load() {
      if (this.destroyed) return false;
      const generation = ++this.listGeneration;
      const live = () => !this.destroyed && generation === this.listGeneration;
      this.loading = true;
      try {
        const sources = await api.get('/api/sources');
        if (!live()) return false;
        this.sources = sources; this.loadError = null; this.loadedAt = new Date().toISOString();
        return true;
      } catch (e) { if (live()) this.loadError = e.message; return false; }
      finally { if (live()) this.loading = false; }
    },
    async select(id) {
      if (this.destroyed) return null;
      const generation = ++this.generation;
      this.selected = null; this.webhookSecret = ''; this.error = '';
      try {
        const selected = await api.get(`/api/sources/${encodeURIComponent(id)}`);
        if (!this.alive(generation) || selected.id !== id) return null;
        this.selected = selected;
        return generation;
      } catch (e) { if (this.alive(generation)) this.error = e.message; return null; }
    },
    async create() {
      if (this.destroyed || this.busy) return;
      this.busy = true; this.error = ''; const generation = this.generation;
      try {
        const created = await api.post('/api/sources', {...this.form});
        if (!this.alive(generation)) return;
        if (!await this.load() || !this.alive(generation)) return;
        const selectedGeneration = await this.select(created.id);
        if (selectedGeneration === null || !this.alive(selectedGeneration) || this.selected?.id !== created.id) return;
        this.webhookSecret = created.webhook_secret || '';
        this.form = {forge: 'github', clone_url: '', default_branch: '', credential_ref: '', display_name: ''};
      } catch (e) { if (this.alive(generation)) this.error = e.message; }
      finally { if (!this.destroyed) this.busy = false; }
    },
    // Delete a registered source after the confirm dialog. Its webhook URL
    // stops accepting pushes; apps keep their git settings.
    async remove(src) {
      if (this.destroyed || this.busy) return;
      const label = src.display_name || src.clone_url;
      if (!(await askConfirm({ title: `Delete the git source ${label}?`, danger: true, confirmLabel: 'Delete source',
        message: 'Its webhook URL stops accepting pushes, so pushes no longer wake the apps that build from it. The repository itself is not touched.' }))) return;
      this.busy = true; this.error = '';
      try {
        await api.del(`/api/sources/${encodeURIComponent(src.id)}`);
        if (this.destroyed) return;
        if (this.selected && this.selected.id === src.id) { this.selected = null; this.webhookSecret = ''; this.generation++; }
        showToast('Git source deleted', 'success');
        await this.load();
      } catch (e) { if (!this.destroyed) this.error = e.message; }
      finally { if (!this.destroyed) this.busy = false; }
    },
    verdictLabel(v) {
      return { verified: 'Credentials verified', unverified: 'Not verified yet', degraded: 'Credentials failing', 'no-credential': 'No credentials' }[v] || v || '';
    },
    verdictClass(v) {
      return { verified: 'green', unverified: 'gray', degraded: 'red', 'no-credential': 'yellow' }[v] || 'gray';
    },
    webhookAbsolute(url) {
      if (!url || /^https?:/.test(url)) return url || '';
      return (typeof location !== 'undefined' && location.origin ? location.origin : '') + url;
    },

    async action(action) {
      if (this.destroyed || this.busy || !this.selected) return;
      this.busy = true; this.error = ''; this.webhookSecret = '';
      const id = this.selected.id, generation = this.generation;
      try {
        const result = await api.post(`/api/sources/${encodeURIComponent(id)}/${action}`, {});
        if (!this.alive(generation)) return;
        if (!await this.load() || !this.alive(generation)) return;
        const selectedGeneration = await this.select(id);
        if (selectedGeneration === null || !this.alive(selectedGeneration) || this.selected?.id !== id) return;
        this.webhookSecret = result.webhook_secret || '';
      } catch (e) { if (this.alive(generation)) this.error = e.message; }
      finally { if (!this.destroyed) this.busy = false; }
    },
  }));

  Alpine.data('templatesPage', () => withAsyncLoad({
    templates: [],
    serverList: [],
    selected: null,
    installing: false,
    loading: true,
    installForm: { domain: '', server: '', vars: {} },

    async init() {
      await this.load();
    },

    async load() {
      this.loading = true;
      try {
        const [tpls, servers] = await Promise.all([
          api.get('/api/templates'),
          // /api/servers is viewer-readable; /api/config/servers is admin-only
          // and left a 403-catch producing an empty dropdown for editors.
          api.get('/api/servers').catch(() => ({})),
        ]);
        this.templates = tpls || [];
        this.serverList = Object.keys(servers || {});
        this.loadError = null;
        this.loadedAt = new Date().toISOString();
      } catch (e) {
        // D07: a failed catalog read is an error state with a retry — it
        // must not paint as the "No templates available" empty state.
        this.loadError = `Could not load templates: ${e.message}`;
      }
      this.loading = false;
    },

    async installHome() {
      const caps = await api.get('/api/capabilities').catch(() => null);
      return caps && caps.features && caps.features.config_home ? { home: 'teploy' } : {};
    },

    selectTemplate(t) {
      this.selected = t;
      this.installForm = { domain: '', server: '', vars: {} };
    },

    async install() {
      if (!this.installForm.domain || !this.installForm.server) {
        showToast('Domain and server are required', 'error');
        return;
      }
      this.installing = true;
      try {
        const op = await api.post('/api/templates/install', {
          template: this.selected.name,
          domain: this.installForm.domain,
          server: this.installForm.server,
          vars: this.installForm.vars,
          // D05 version pin: empty (omitted server-side) on the current
          // unversioned catalog; the selected version otherwise. The
          // server re-verifies it against the catalog at submit — a moved
          // catalog answers 409 with the upgrade pointer, shown below.
          template_version: this.selected.version_state === 'versioned' ? this.selected.version : '',
          // Spec P2: installed apps get their settings in Teploy (generated
          // passwords go to the server's secret store, never into the
          // settings) when the CLI can.
          ...(await this.installHome()),
        });
        if (!isOperation(op)) throw new Error('Expected an operation response');
        // A queued operation is not a completed installation — drop the
        // (possibly secret) form vars and follow it live.
        this.installForm = { domain: '', server: '', vars: {} };
        this.selected = null;
        Alpine.store('router').navigate('operation-detail', { id: op.id });
      } catch (e) {
        showToast(e.message, 'error');
      } finally {
        this.installing = false;
      }
    },
  }));


  // Secret fields in the alert settings follow the A56 three-state pattern:
  // keep (omit the field entirely), replace (send the draft), or clear (send
  // an explicit empty string). GET never returns a secret, so "keep" is the
  // only way an edit preserves one.
  function applySecretMode(body, field, mode, draft) {
    if (mode === 'clear') { body[field] = ''; return; }
    if (mode === 'replace') {
      if (draft === '') throw new Error('Enter a replacement secret or switch back to Keep');
      body[field] = draft;
    }
  }

  const CHANNEL_TYPES = {
    ntfy: { label: 'ntfy', url: 'Topic URL', placeholder: 'https://ntfy.sh/your-private-topic',
      help: 'Server and topic, for example https://ntfy.sh/your-topic or your own ntfy server. Pick an unguessable topic name.' },
    slack: { label: 'Slack-compatible', url: 'Incoming webhook URL', placeholder: 'https://hooks.slack.com/services/T000/B000/XXXX',
      help: 'A Slack incoming webhook. Mattermost, Rocket.Chat and Google Chat incoming webhooks accept the same {"text": ...} body.' },
    discord: { label: 'Discord', url: 'Webhook URL', placeholder: 'https://discord.com/api/webhooks/123/abc',
      help: 'Channel settings > Integrations > Webhooks > New webhook > Copy URL.' },
    webhook: { label: 'Webhook', url: 'Receiver URL', placeholder: 'https://receiver.example.com/teploy',
      help: 'Receives the signed Event v2 JSON (X-Teploy-Signature, X-Teploy-Delivery). Slack and Discord URLs will not work here; use their channel types.' },
    ship: { label: 'Teploy Ship', url: 'Ship intake URL', placeholder: 'https://ship.example.com/api/incidents/intake/dash',
      help: 'Ship opens and closes incidents from these alerts. Use the same secret as SHIP_DASH_INTAKE_SECRET.' },
    email: { label: 'Email', url: '', placeholder: '', help: '' },
  };

  const HEARTBEAT_PRESETS = [
    { id: 'healthchecks', label: 'healthchecks.io', placeholder: 'https://hc-ping.com/your-check-uuid',
      help: 'Create a check with a period matching the ping interval; self-hosted Healthchecks uses https://your-instance/ping/<uuid>.' },
    { id: 'kuma', label: 'Uptime Kuma (push)', placeholder: 'https://kuma.example.com/api/push/<token>?status=up&msg=OK',
      help: 'Add a Push monitor in Uptime Kuma and paste its push URL. Run Kuma on a different host than Dash.' },
    { id: 'betterstack', label: 'Better Stack heartbeat', placeholder: 'https://uptime.betterstack.com/api/v1/heartbeat/<token>',
      help: 'Create a heartbeat in Better Stack Uptime with a period matching the ping interval.' },
    { id: 'cronitor', label: 'Cronitor', placeholder: 'https://cronitor.link/p/<api-key>/<monitor-key>',
      help: 'Create a heartbeat monitor in Cronitor and use its telemetry URL.' },
    { id: 'observe', label: 'Teploy Observe cron check-in', placeholder: 'https://observe.example.com/api/v1/checkin/<site-id>/<slug>',
      help: 'Only useful when Observe runs on a different host than Dash.' },
    { id: 'dash', label: 'Another Dash (push monitor)', placeholder: 'https://other-dash.example.com/api/push/<token>',
      help: 'Create a push monitor on the other Dash and paste its push URL: two Dash instances watch each other.' },
    { id: 'custom', label: 'Other URL', placeholder: 'https://...', help: 'Any receiver that alerts when GET requests stop arriving.' },
  ];

  // ── Settings > Notifications (Alerts v2) ──
  Alpine.data('alertsSettings', () => ({
    channels: [], heartbeats: [], publicURL: '', heartbeatInterval: 5,
    loadError: null, editor: null, saving: false, testing: '', testResults: {},
    newType: 'ntfy', hbPreset: 'healthchecks', hbDraft: { url: '', allow_internal: false },
    allKinds: ['incident_opened', 'incident_repeat', 'incident_recovered'],
    heartbeatPresets: HEARTBEAT_PRESETS,

    async init() { await this.load(); },

    async load() {
      try {
        const n = await api.get('/api/notifications');
        this.channels = n.channels || [];
        this.heartbeats = n.heartbeats || [];
        this.publicURL = n.public_url || '';
        this.heartbeatInterval = n.heartbeat_interval_minutes || 5;
        this.loadError = null;
      } catch (e) {
        this.loadError = `Could not load notification settings: ${e.message}`;
      }
    },

    typeLabel(t) { return (CHANNEL_TYPES[t] || { label: t }).label; },
    urlLabel(t) { return (CHANNEL_TYPES[t] || {}).url || 'URL'; },
    urlPlaceholder(t) { return (CHANNEL_TYPES[t] || {}).placeholder || ''; },
    urlHelp(t) { return (CHANNEL_TYPES[t] || {}).help || ''; },
    credentialURL(t) { return t === 'slack' || t === 'discord'; },
    kindLabel(k) { return { incident_opened: 'opened', incident_repeat: 'reminders', incident_recovered: 'recovered' }[k] || k; },
    formatDate(d) { return relTime(d); },

    channelHealthText(ch) {
      const h = ch.health;
      if (h && h.dead_lettered) return h.dead_lettered + ' failed';
      if (h && h.pending) return 'retrying';
      if (h && h.delivered) return 'delivering';
      return 'no deliveries yet';
    },
    channelHealthClass(ch) {
      const h = ch.health;
      if (h && h.dead_lettered) return 'red';
      if (h && h.pending) return 'yellow';
      if (h && h.delivered) return 'green';
      return '';
    },

    newChannel(type) {
      const suffix = Math.random().toString(16).slice(2, 8);
      this.editor = { isNew: true, id: `${type}-${suffix}`, type, name: '', url: '', urlSet: false, urlHint: '',
        secretSet: false, secretMode: 'replace', secretDraft: '', tokenSet: false, tokenMode: 'replace', tokenDraft: '',
        passSet: false, passMode: 'replace', passDraft: '', kinds: [], allow_internal: false,
        smtp_host: '', smtp_port: 587, smtp_user: '', email_to: '', email_from: '', smtp_allow_insecure: false };
    },

    editChannel(ch) {
      this.editor = { isNew: false, id: ch.id, type: ch.type, name: ch.name || '',
        url: this.credentialURL(ch.type) ? '' : (ch.url || ''), urlSet: !!ch.url_set, urlHint: ch.url_hint || '',
        secretSet: !!ch.secret_set, secretMode: ch.secret_set ? 'keep' : 'replace', secretDraft: '',
        tokenSet: !!ch.token_set, tokenMode: ch.token_set ? 'keep' : 'replace', tokenDraft: '',
        passSet: !!ch.smtp_pass_set, passMode: ch.smtp_pass_set ? 'keep' : 'replace', passDraft: '',
        kinds: [...(ch.kinds || [])], allow_internal: !!ch.allow_internal,
        smtp_host: ch.smtp_host || '', smtp_port: ch.smtp_port || 587, smtp_user: ch.smtp_user || '',
        email_to: ch.email_to || '', email_from: ch.email_from || '', smtp_allow_insecure: !!ch.smtp_allow_insecure };
    },

    toggleKind(k) {
      const e = this.editor;
      let kinds = e.kinds.length === 0 ? [...this.allKinds] : [...e.kinds];
      kinds = kinds.includes(k) ? kinds.filter(x => x !== k) : [...kinds, k];
      e.kinds = kinds.length === this.allKinds.length ? [] : kinds;
    },

    channelBody() {
      const e = this.editor;
      const body = { name: e.name, kinds: [...e.kinds] };
      if (e.type !== 'email') body.allow_internal = !!e.allow_internal;
      if (e.isNew) body.type = e.type;
      if (e.type === 'email') {
        Object.assign(body, { smtp_host: e.smtp_host, smtp_port: Number(e.smtp_port) || 0, smtp_user: e.smtp_user,
          email_to: e.email_to, email_from: e.email_from, smtp_allow_insecure: !!e.smtp_allow_insecure });
        applySecretMode(body, 'smtp_pass', e.passMode === 'replace' && e.passDraft === '' && !e.passSet ? 'keep' : e.passMode, e.passDraft);
        return body;
      }
      // A credential URL (Slack, Discord) left blank on edit keeps the stored one.
      if (e.url !== '' || !e.urlSet || !this.credentialURL(e.type)) body.url = e.url;
      if (e.type === 'webhook' || e.type === 'ship') {
        applySecretMode(body, 'secret', e.secretMode === 'replace' && e.secretDraft === '' && !e.secretSet && e.type === 'webhook' ? 'keep' : e.secretMode, e.secretDraft);
      }
      if (e.type === 'ntfy') {
        applySecretMode(body, 'token', e.tokenMode === 'replace' && e.tokenDraft === '' && !e.tokenSet ? 'keep' : e.tokenMode, e.tokenDraft);
      }
      return body;
    },

    async saveChannel() {
      if (!this.editor || this.saving) return;
      this.saving = true;
      try {
        const body = this.channelBody();
        await api.put(`/api/notifications/channels/${encodeURIComponent(this.editor.id)}`, body);
        const first = this.channels.filter(c => c.usable).length === 0;
        this.editor = null;
        showToast(first ? 'Channel saved. Anything already down is summarized in one message.' : 'Channel saved', 'success');
        await this.load();
      } catch (e) {
        showToast(e.message, 'error');
      } finally {
        this.saving = false;
      }
    },

    async deleteChannel(id) {
      if (!(await askConfirm('Delete this alert channel?'))) return;
      try {
        await api.del(`/api/notifications/channels/${encodeURIComponent(id)}`);
        showToast('Channel deleted', 'success');
        await this.load();
      } catch (e) { showToast(e.message, 'error'); }
    },

    async testChannel(id) {
      this.testing = id;
      try {
        const res = await api.post(`/api/notifications/channels/${encodeURIComponent(id)}/test`, {});
        this.testResults = { ...this.testResults, [id]: res };
        showToast(res.ok ? 'Test notification delivered' : 'Test failed: ' + res.error, res.ok ? 'success' : 'error');
      } catch (e) { showToast(e.message, 'error'); }
      finally { this.testing = ''; }
    },

    async saveSettings() {
      try {
        await api.post('/api/notifications', { public_url: this.publicURL || '', heartbeat_interval_minutes: Number(this.heartbeatInterval) || 0 });
        showToast('Saved', 'success');
        await this.load();
      } catch (e) { showToast(e.message, 'error'); }
    },

    preset() { return HEARTBEAT_PRESETS.find(p => p.id === this.hbPreset) || HEARTBEAT_PRESETS.at(-1); },
    presetPlaceholder() { return this.preset().placeholder; },
    presetHelp() { return this.preset().help; },
    applyPreset() { this.hbDraft.url = ''; },

    async addHeartbeat() {
      const url = (this.hbDraft.url || '').trim();
      if (!url) return;
      const id = `${this.hbPreset}-${Math.random().toString(16).slice(2, 8)}`;
      try {
        const saved = await api.put(`/api/notifications/heartbeats/${encodeURIComponent(id)}`, { name: this.preset().label, url, allow_internal: !!this.hbDraft.allow_internal });
        this.hbDraft = { url: '', allow_internal: false };
        if (saved && saved.warning) showToast(saved.warning, 'error');
        else showToast('Heartbeat receiver added', 'success');
        await this.load();
      } catch (e) { showToast(e.message, 'error'); }
    },

    async deleteHeartbeat(id) {
      if (!(await askConfirm('Remove this heartbeat receiver? It will alert when the pings stop, so pause or delete the check there too.'))) return;
      try {
        await api.del(`/api/notifications/heartbeats/${encodeURIComponent(id)}`);
        await this.load();
      } catch (e) { showToast(e.message, 'error'); }
    },

    async testHeartbeat(id) {
      try {
        const res = await api.post(`/api/notifications/heartbeats/${encodeURIComponent(id)}/test`, {});
        showToast(res.ok ? 'Ping delivered' : 'Ping failed: ' + (res.error || 'HTTP ' + res.status), res.ok ? 'success' : 'error');
        await this.load();
      } catch (e) { showToast(e.message, 'error'); }
    },
  }));

  // ── Monitors > Alerts panel (Alerts v2) ──
  Alpine.data('alertsPanel', () => ({
    incidents: { open: [], held: [] }, silences: [], deliveries: [], error: null,
    draft: { scope: 'all', target: '', reason: '', duration_minutes: 60 },
    refresh: null,

    async init() {
      await this.load();
      this.refresh = setInterval(() => this.load(), 30000);
    },
    destroy() { if (this.refresh) clearInterval(this.refresh); },

    async load() {
      try {
        const [incidents, silences, deliveries] = await Promise.all([
          api.get('/api/alerts/incidents'),
          api.get('/api/alerts/silences'),
          api.get('/api/alerts/deliveries'),
        ]);
        this.incidents = { open: incidents.open || [], held: incidents.held || [] };
        this.silences = silences || [];
        this.deliveries = deliveries.deliveries || [];
        this.error = null;
      } catch (e) {
        this.error = `Could not load alert state: ${e.message}`;
      }
    },

    silenceLabel(sl) {
      if (sl.scope === 'all') return 'Everything';
      return (sl.scope === 'app' ? 'App ' : 'Monitor ') + sl.target;
    },
    kindText(k) { return { incident_opened: 'Opened', incident_repeat: 'Reminder', incident_recovered: 'Recovered', summary: 'Summary', test: 'Test' }[k] || k; },
    deliveryClass(st) { return { delivered: 'green', pending: 'yellow', dead_lettered: 'red' }[st] || ''; },
    formatDate(d) { return relTime(d); },

    async addSilence() {
      const body = { scope: this.draft.scope, target: this.draft.scope === 'all' ? '' : (this.draft.target || '').trim(),
        reason: (this.draft.reason || '').trim(), duration_minutes: Number(this.draft.duration_minutes) || 60 };
      try {
        await api.post('/api/alerts/silences', body);
        this.draft = { scope: 'all', target: '', reason: '', duration_minutes: 60 };
        showToast('Silenced', 'success');
        await this.load();
      } catch (e) { showToast(e.message, 'error'); }
    },

    async removeSilence(id) {
      try {
        await api.del(`/api/alerts/silences/${encodeURIComponent(id)}`);
        await this.load();
      } catch (e) { showToast(e.message, 'error'); }
    },
  }));

  // ── Domains Page ──
  // One row per domain joining DNS, route, certificate and HTTP, naming the
  // first layer that fails. Reads the scheduled check's results; nothing here
  // runs a check. Every row shows how old its evidence is.
  Alpine.data('domainsPage', () => withAsyncLoad({
    rows: [],
    servers: [],
    cliSupported: true,
    minCLI: '',
    note: '',
    sweepError: '',
    lastSweepAt: '',
    loading: true,
    problemsOnly: false,
    refreshInterval: null,
    _loadGeneration: 0,

    async init() {
      await this.load();
      this.refreshInterval = setInterval(() => this.load(), 60000);
    },

    destroy() {
      clearInterval(this.refreshInterval);
      this._loadGeneration++;
    },

    async load() {
      const generation = ++this._loadGeneration;
      try {
        const data = await api.get('/api/domains');
        if (generation !== this._loadGeneration) return;
        this.rows = data.rows || [];
        this.servers = data.servers || [];
        this.cliSupported = !!data.cli_supported;
        this.minCLI = data.min_cli_version || '';
        this.note = data.note || '';
        this.sweepError = data.sweep_error || '';
        this.lastSweepAt = data.last_sweep_at || '';
        this.loadError = null;
        this.loadedAt = new Date().toISOString();
      } catch (e) {
        if (generation !== this._loadGeneration) return;
        this.loadError = `Could not load domains: ${e.message}`;
      }
      this.loading = false;
    },

    get visibleRows() {
      return this.problemsOnly ? this.rows.filter(r => r.overall !== 'ok' && r.overall !== 'na') : this.rows;
    },

    // Servers whose evidence is missing or partial stay named above the table,
    // so a silent gap cannot read as healthy.
    get troubledServers() {
      return this.servers.filter(s => s.state !== 'ok');
    },

    countBy(state) {
      return this.rows.filter(r => r.overall === state).length;
    },

    dotClass(state) {
      return { ok: 'green', warn: 'yellow', fail: 'red', unknown: 'gray', na: 'gray' }[state] || 'gray';
    },

    layerLabel(layer) {
      return layer ? ({ ok: 'OK', warn: 'Warning', fail: 'Failing', unknown: 'Unknown', na: 'n/a' }[layer.state] || 'Unknown') : 'Unknown';
    },

    firstFailingLabel(row) {
      return { dns: 'DNS', route: 'Route', cert: 'Certificate', http: 'HTTP' }[row.first_failing] || '';
    },

    ageLabel(seconds) {
      return seconds === undefined || seconds === null ? 'not checked' : ageText(seconds);
    },

    serverProblem(s) {
      if (s.state === 'unreachable') {
        return `${s.server} could not be checked${s.error ? ': ' + s.error : ''} (last good result: ${this.ageLabel(s.age_seconds)}).`;
      }
      const issues = (s.issues || []).map(i => i.scope + ': ' + i.message).join('; ');
      return `${s.server}: part of the evidence is missing${issues ? ' (' + issues + ')' : ''}. What it covers reads unknown.`;
    },
  }));

  // ── Protect my data ──
  // The steps of the simple setup. The Backblaze key and the recovery key are held in
  // memory here and nowhere else: closing the flow forgets them, and the recovery key
  // never leaves the browser. No getters in here: this object is spread into the page.
  function backupSetupComponent() {
    return {
      setupOpen: false,
      setupStep: 'check',
      setupBusy: false,
      setupError: '',
      setupScope: null,
      setupStepNames: [
        { id: 'check', label: 'Servers' },
        { id: 'storage', label: 'Storage' },
        { id: 'recovery', label: 'Recovery key' },
        { id: 'alerts', label: 'Alerts' },
        { id: 'turnon', label: 'Turn on' },
        { id: 'prove', label: 'Prove it' },
      ],
      setupServers: [],
      setupTicked: {},
      setupInstall: {},
      setupUpgrade: {},
      setupKey: { id: '', secret: '' },
      setupPassword: '',
      setupCheck: null,
      setupBucket: '',
      setupAccept: false,
      setupReplaceOK: false,
      setupAdv: { hide_days: '', empty_base: false, s3_managed: false, rotate: false },
      setupStorage: null,
      ownerForce: {},
      recoveryGen: null,
      recoveryProven: false,
      recoveryError: '',
      alertForm: { type: 'ntfy', url: '', smtp_host: '', smtp_port: 587, smtp_user: '', smtp_pass: '', email_to: '', email_from: '' },
      alertChannelId: '',
      alertTest: null,
      setupCoverage: null,
      setupSkipped: {},
      setupPolicy: { interval: '', preset: '', skip_volumes: false },
      turnOnResult: null,
      proofState: null,
      proofUnrecorded: null,
      retireFor: null,
      retireData: '',
      retireConfirm: '',

      setupSupported() { return !!(this.view && this.view.setup && this.view.setup.supported); },
      // A classical (X25519-only) owner key is not quantum-resistant; the page
      // nudges a rotation to a hybrid (age1pq1…) key.
      recoveryIsClassical() {
        const key = this.recovery && this.recovery.public_key;
        return !!key && !key.startsWith('age1pq1');
      },
      openRecoveryRotation() {
        this.recoveryRotateOpen = true;
        if (typeof this.setTab === 'function') this.setTab('setup');
        if (typeof this.$nextTick === 'function') {
          this.$nextTick(() => document.getElementById('recovery-key-card')?.scrollIntoView({ block: 'start', behavior: 'smooth' }));
        }
      },
      hasHandwritten() { return !!(this.view && this.view.handwritten && this.view.handwritten.length); },

      setupStateLabel(state) { return backupSetupStateLabel(state); },
      setupStateClass(state) { return backupSetupStateClass(state); },
      setupDone() { return !!(this.view && this.view.setup && backupSetupDone(this.view.setup.state)); },
      canBackUpNow(sv) {
        return ['waiting_first_backup', 'late', 'failing'].includes(sv.state);
      },

      // How this viewer confirms a sensitive step: password, none, or local_account when a
      // single sign-on session has no password here.
      reauthMode() {
        return (this.view && this.view.setup && this.view.setup.reauth) || 'none';
      },

      async dismissLeftover(keyId) {
        try {
          await api.post('/api/backups/setup/leftovers/dismiss', { key_id: keyId });
          await this.load();
        } catch (e) { showToast(e.message, 'error'); }
      },

      clearSetupSecrets() {
        this.setupKey = { id: '', secret: '' };
        this.setupPassword = '';
        this.recoveryGen = null;
        this.recoveryProven = false;
      },

      async openSetup(server) {
        this.setupOpen = true;
        this.setupError = '';
        this.setupScope = server || null;
        this.retireFor = null;
        const setup = this.view && this.view.setup;
        // Continue goes to the proof only when no server is still waiting to be set up.
        const unfinished = ((setup && setup.servers) || []).some(sv => sv.state === 'not_protected');
        if (!server && setup && setup.turned_on && !unfinished && !this.recovery.drill_passed_at) {
          this.setupStep = 'prove';
          return;
        }
        this.setupStep = 'check';
        await this.runPreflight();
      },
      openSetupAt(step) {
        this.setupOpen = true;
        this.setupError = '';
        this.setupStep = step;
      },
      async closeSetup() {
        // A key made and not saved opens nothing: its file must not be kept by mistake.
        if (this.recoveryGen && !(await askConfirm({ title: 'Close without saving the recovery key?', danger: true, confirmLabel: 'Close anyway',
          message: 'This recovery key was not saved to Dash, so no backup will use it. If you downloaded the file, it is no use: delete it.' }))) {
          return;
        }
        this.setupOpen = false;
        this.setupError = '';
        this.setupCheck = null;
        this.setupStorage = null;
        this.clearSetupSecrets();
      },

      selectedServers() {
        return Object.keys(this.setupTicked).filter(name => this.setupTicked[name]).sort();
      },

      async runPreflight(extra = {}) {
        this.setupBusy = true;
        this.setupError = '';
        try {
          const body = { ...extra };
          if (this.setupScope) body.servers = [this.setupScope];
          const data = await api.post('/api/backups/setup/preflight', body);
          this.setupServers = data.servers || [];
          const ticked = {};
          for (const sv of this.setupServers) {
            const earlier = this.setupTicked[sv.server];
            ticked[sv.server] = !sv.blocked && (earlier !== undefined ? earlier : (sv.selected || sv.server === this.setupScope));
          }
          this.setupTicked = ticked;
        } catch (e) { this.setupError = e.message; }
        this.setupBusy = false;
      },
      anyPrepareTicked() {
        return Object.values(this.setupInstall).some(Boolean) || Object.values(this.setupUpgrade).some(Boolean);
      },
      async prepareServers() {
        const names = o => Object.keys(o).filter(k => o[k]);
        const body = { install_tools: names(this.setupInstall), upgrade_binary: names(this.setupUpgrade) };
        this.setupInstall = {};
        this.setupUpgrade = {};
        await this.runPreflight(body);
      },
      // A ticked server still missing what a backup needs would only fail later.
      blockingNeeds() {
        const out = [];
        for (const sv of this.setupServers) {
          if (!this.setupTicked[sv.server]) continue;
          if ((sv.needs_tools || []).length) out.push(`${sv.server} needs ${sv.needs_tools.join(', ')}.`);
          if (sv.needs_upgrade) out.push(`${sv.server} needs a newer teploy.`);
        }
        return out;
      },
      serverFacts(sv) {
        const facts = [];
        if (sv.binary_version) facts.push(`teploy ${sv.binary_version}`);
        if (sv.free_bytes !== null && sv.free_bytes !== undefined) facts.push(`${this.bytesLabel(sv.free_bytes)} free`);
        if (sv.target_state === 'configured') facts.push(`backs up to ${sv.target_bucket || 'a bucket'}`);
        return facts.join(', ');
      },

      // Plain HTTP outside localhost and a tailnet: anyone on the path can read a key.
      insecurePage() {
        if (typeof location === 'undefined' || location.protocol !== 'http:') return false;
        const host = location.hostname || '';
        if (host === 'localhost' || host === '[::1]' || host.startsWith('127.') || host.endsWith('.ts.net')) return false;
        const m = /^100\.(\d+)\./.exec(host);
        return !(m && Number(m[1]) >= 64 && Number(m[1]) <= 127);
      },

      storageExtras() {
        const out = {};
        if (this.setupAdv.empty_base) out.empty_base = true;
        const days = Number(this.setupAdv.hide_days);
        if (days > 0) out.hide_days = days;
        return out;
      },
      async checkKey() {
        this.setupBusy = true;
        this.setupError = '';
        try {
          this.setupCheck = await api.post('/api/backups/setup/storage/check', {
            key_id: this.setupKey.id.trim(), application_key: this.setupKey.secret.trim(), bucket: this.setupBucket, ...this.storageExtras(),
          });
          this.setupAccept = false;
          // A key limited to certain buckets cannot create one.
          const buckets = this.setupCheck.buckets || [];
          if (!this.setupCheck.can_create_bucket && !this.setupBucket && buckets.length) this.setupBucket = buckets[0].name;
        } catch (e) {
          this.setupCheck = null;
          this.setupError = e.message;
        }
        this.setupBusy = false;
      },
      // With nothing chosen, the flow uses the bucket it suggested.
      chosenBucket() {
        if (!this.setupCheck) return null;
        const name = this.setupBucket || this.setupCheck.suggested_bucket;
        if (!name) return null;
        return (this.setupCheck.buckets || []).find(b => b.name === name) || null;
      },
      // A ticked server that has a target, or might: Dash cannot put its old key back.
      replaceConsentNeeded() {
        return this.setupServers.filter(sv => this.setupTicked[sv.server] && sv.target_state !== 'absent' && !sv.own_key).map(sv => sv.server);
      },
      canApplyStorage() {
        if (!this.setupCheck || (this.setupCheck.missing || []).length) return false;
        if (this.setupCheck.listing_error) return false;
        const b = this.chosenBucket();
        if (b && (b.refusals || []).length) return false;
        if (b && (b.warnings || []).length && !this.setupAccept) return false;
        if (this.replaceConsentNeeded().length && !this.setupReplaceOK) return false;
        return true;
      },
      async applyStorage() {
        if (!this.canApplyStorage()) return;
        this.setupBusy = true;
        this.setupError = '';
        try {
          this.setupStorage = await api.post('/api/backups/setup/storage/apply', {
            password: this.setupPassword, key_id: this.setupKey.id.trim(), application_key: this.setupKey.secret.trim(),
            bucket: this.setupBucket, servers: this.selectedServers(), accept_warnings: this.setupAccept, replace_configured: this.setupReplaceOK,
            s3_managed: this.setupAdv.s3_managed, rotate: this.setupAdv.rotate, ...this.storageExtras(),
          });
          this.setupPassword = '';
          if (this.setupStorage.all_ok) this.setupKey = { id: '', secret: '' };
          await this.load();
        } catch (e) { this.setupError = e.message; }
        this.setupBusy = false;
      },
      storageResultLine(r) {
        if (r.verified) return r.skipped ? 'is ready, as before.' : 'is ready.';
        if (r.skipped) return `was not set up: ${r.skipped}.`;
        if (r.key_kept && r.pushed) return `has the new key but did not answer on it. Dash kept every key. Try again. ${r.error || ''}`;
        if (r.key_kept) return `may or may not have the new key, because the push failed. Dash kept every key, so nothing it was using is lost. Try again. ${r.error || ''}`;
        return `did not get a key. ${r.error || ''}`;
      },
      async clearOwner(server, fingerprint) {
        this.setupError = '';
        try {
          await api.post('/api/backups/setup/owners', { server, fingerprint, force: !!this.ownerForce[fingerprint], password: this.setupPassword });
          this.setupPassword = '';
          showToast('Cleared the older machine\'s mark', 'success');
          for (const r of (this.setupStorage && this.setupStorage.servers) || []) {
            if (r.server === server) r.old_owners = (r.old_owners || []).filter(o => o.fingerprint !== fingerprint);
          }
        } catch (e) { this.setupError = e.message; }
      },
      afterStorage() {
        this.setupError = '';
        if (!this.recovery.public_key) { this.setupStep = 'recovery'; return; }
        this.afterRecovery();
      },
      afterRecovery() {
        this.setupError = '';
        if (this.view && this.view.setup && (this.view.setup.alerts_configured || this.view.setup.alerts_skipped)) {
          this.afterAlerts();
          return;
        }
        this.setupStep = 'alerts';
      },
      afterAlerts() {
        this.setupError = '';
        this.setupStep = 'turnon';
        this.loadCoverage();
      },

      // ── recovery key ──
      async ageLib() {
        if (globalThis.TeployAge) return globalThis.TeployAge;
        await new Promise((resolve, reject) => {
          const tag = document.createElement('script');
          tag.src = '/js/age.vendor.js';
          tag.onload = resolve;
          tag.onerror = () => reject(new Error('Could not load the key tools.'));
          document.head.appendChild(tag);
        });
        return globalThis.TeployAge;
      },
      recoveryFileText(identity, publicKey) {
        const s = (this.view && this.view.setup) || {};
        const st = this.setupStorage || {};
        return [
          '# Teploy backup recovery key. Keep this file away from your servers.',
          '# Without it, nobody can open your backups if a server is lost. Dash has no copy.',
          `# created: ${new Date().toISOString()}`,
          `# public key: ${publicKey}`,
          `# bucket: ${st.bucket || s.bucket || ''}`,
          `# endpoint: ${st.endpoint || s.endpoint || ''}`,
          `# base: ${st.base !== undefined ? st.base : (s.base || '')}`,
          identity,
          '',
        ].join('\n');
      },
      async generateRecovery(type = 'pq') {
        this.setupBusy = true;
        this.recoveryError = '';
        try {
          const age = await this.ageLib();
          const { identity, publicKey } = await age.generate(type);
          this.recoveryGen = { publicKey, fileText: this.recoveryFileText(identity, publicKey), fileName: 'teploy-recovery-key.txt' };
          this.recoveryProven = false;
        } catch (e) { this.recoveryError = e.message; }
        this.setupBusy = false;
      },
      downloadRecovery() {
        if (!this.recoveryGen) return;
        const url = URL.createObjectURL(new Blob([this.recoveryGen.fileText], { type: 'text/plain' }));
        const link = document.createElement('a');
        link.href = url;
        link.download = this.recoveryGen.fileName;
        document.body.appendChild(link);
        link.click();
        link.remove();
        // Revoking straight away can cancel the download in some browsers.
        setTimeout(() => URL.revokeObjectURL(url), 60000);
      },
      async recoveryFilePicked(event) {
        const file = event.target.files && event.target.files[0];
        if (!file || !this.recoveryGen) return;
        await this.checkRecoveryFile(await file.text());
        event.target.value = '';
      },
      async checkRecoveryFile(text) {
        this.recoveryError = '';
        this.recoveryProven = false;
        try {
          const age = await this.ageLib();
          const { identity } = age.parseIdentityFile(text);
          const publicKey = await age.derivePublic(identity);
          if (publicKey !== this.recoveryGen.publicKey) {
            this.recoveryError = 'This is a different key. Pick the file you just downloaded.';
            return;
          }
          this.recoveryProven = true;
        } catch (e) { this.recoveryError = e.message; }
      },
      async saveRecovery() {
        if (!this.recoveryGen || !this.recoveryProven) return;
        this.setupBusy = true;
        this.setupError = '';
        try {
          await api.post('/api/backups/setup/recovery', { password: this.setupPassword, public_key: this.recoveryGen.publicKey });
          this.setupPassword = '';
          this.recoveryGen = null;
          this.recoveryProven = false;
          await this.load();
          this.afterRecovery();
        } catch (e) { this.setupError = e.message; }
        this.setupBusy = false;
      },

      // ── alerts: the channel API the Settings page uses ──
      alertBody() {
        const f = this.alertForm;
        if (f.type === 'email') {
          const body = { type: 'email', name: 'Backups', kinds: [], smtp_host: f.smtp_host, smtp_port: Number(f.smtp_port) || 0,
            smtp_user: f.smtp_user, email_to: f.email_to, email_from: f.email_from, smtp_allow_insecure: false };
          if (f.smtp_pass) body.smtp_pass = f.smtp_pass;
          return body;
        }
        return { type: 'ntfy', name: 'Backups', kinds: [], url: f.url.trim(), allow_internal: false };
      },
      async saveAlert() {
        this.setupBusy = true;
        this.setupError = '';
        this.alertTest = null;
        try {
          if (!this.alertChannelId) this.alertChannelId = `${this.alertForm.type}-${Math.random().toString(16).slice(2, 8)}`;
          const body = this.alertBody();
          await api.put(`/api/notifications/channels/${encodeURIComponent(this.alertChannelId)}`, body);
          this.alertTest = await api.post(`/api/notifications/channels/${encodeURIComponent(this.alertChannelId)}/test`, {});
        } catch (e) { this.setupError = e.message; }
        this.setupBusy = false;
      },
      async skipAlerts() {
        try {
          await api.post('/api/backups/setup/alerts/skip', {});
          await this.load();
          this.afterAlerts();
        } catch (e) { this.setupError = e.message; }
      },

      // ── turn on ──
      async loadCoverage() {
        this.setupCoverage = null;
        this.turnOnResult = null;
        this.setupError = '';
        const servers = this.selectedServers();
        if (servers.length === 0) {
          this.setupError = 'Tick at least one server first.';
          this.setupStep = 'check';
          if (this.setupServers.length === 0) await this.runPreflight();
          return;
        }
        try {
          this.setupCoverage = await api.post('/api/backups/setup/coverage', { servers });
          this.setupPolicy.interval = this.setupPolicy.interval || this.setupCoverage.interval;
          this.setupPolicy.preset = this.setupPolicy.preset || this.setupCoverage.preset;
          // Start from what is saved, so setting up one server changes nothing else.
          this.setupPolicy.skip_volumes = this.setupCoverage.volumes === false;
        } catch (e) { this.setupError = e.message; }
      },
      isSkipped(server, name) {
        return !!(this.setupSkipped[server] && this.setupSkipped[server][name]);
      },
      setSkipped(server, name, skipped) {
        this.setupSkipped = { ...this.setupSkipped, [server]: { ...(this.setupSkipped[server] || {}), [name]: skipped } };
      },
      skipList() {
        const out = {};
        for (const [server, names] of Object.entries(this.setupSkipped)) {
          const list = Object.keys(names).filter(n => names[n]);
          if (list.length) out[server] = list;
        }
        return out;
      },
      coverageLine(item) {
        const what = item.kind === 'volumes' ? `${item.app || item.name} files` : `${item.name}${item.engine ? ' (' + item.engine + ')' : ''}`;
        return item.size_bytes ? `${what}, ${this.bytesLabel(item.size_bytes)}` : what;
      },
      async turnOn(start) {
        this.setupBusy = true;
        this.setupError = '';
        try {
          this.turnOnResult = await api.post('/api/backups/setup/turn-on', {
            password: this.setupPassword, servers: this.selectedServers(), start, skip: this.skipList(), interval: this.setupPolicy.interval,
            preset: this.setupPolicy.preset, skip_volumes: this.setupPolicy.skip_volumes,
          });
          this.setupPassword = '';
          await this.load();
        } catch (e) { this.setupError = e.message; }
        this.setupBusy = false;
      },
      turnOnLine(r) {
        if (r.skipped) return 'was skipped, as you chose.';
        if (!r.ok) return r.error || 'could not be turned on.';
        if (!r.run) return 'starts with its next scheduled run.';
        return ({
          started: 'is backing up now.', already_running: 'was already backing up.', finished: 'finished its backup.',
          failed: `could not start a backup: ${r.run.error || 'no reason given'}`,
        })[r.run.status] || r.run.status;
      },
      async backUpNow(server) {
        try {
          const data = await api.post('/api/backups/setup/run', { servers: [server] });
          const run = data.runs && data.runs[server];
          if (run && run.status === 'failed') showToast(run.error || 'The backup did not start', 'error');
          else showToast(`Backing up ${server}. This page refreshes as it goes.`, 'info');
          await this.load();
        } catch (e) { showToast(e.message, 'error'); }
      },

      // ── prove recovery ──
      async proofFilePicked(event) {
        const file = event.target.files && event.target.files[0];
        if (!file) return;
        await this.proveWith(await file.text());
        event.target.value = '';
      },
      async proveWith(text) {
        this.setupBusy = true;
        this.setupError = '';
        this.proofState = null;
        this.proofUnrecorded = null;
        let key = '';
        let start;
        let identity;
        // Each stage fails differently: a bad file, a backup Dash could not read, a key
        // that does not open it, and a result Dash could not record are not the same news.
        try {
          const age = await this.ageLib();
          ({ identity } = age.parseIdentityFile(text));
          start = await api.post('/api/backups/setup/proof/start', {});
          key = start.key;
        } catch (e) {
          this.setupError = e.message;
          this.setupBusy = false;
          return;
        }
        try {
          const raw = atob(start.data_base64);
          const bytes = new Uint8Array(raw.length);
          for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
          await (await this.ageLib()).decryptStart(identity, bytes);
        } catch (e) {
          await api.post('/api/backups/setup/proof/result', { key, passed: false, detail: e.message }).catch(() => {});
          this.setupError = 'This key did not open your backup. Check you picked the right file. If you have lost the file, you cannot read these backups.';
          this.setupBusy = false;
          return;
        }
        await this.recordProof(key);
        this.setupBusy = false;
      },
      async recordProof(key) {
        try {
          await api.post('/api/backups/setup/proof/result', { key, passed: true });
          this.proofUnrecorded = null;
          this.proofState = { passed: true, key };
          await this.load();
        } catch (e) {
          this.proofUnrecorded = { key };
          this.setupError = e.message;
        }
      },
      async retryProofRecord() {
        if (!this.proofUnrecorded) return;
        this.setupBusy = true;
        this.setupError = '';
        await this.recordProof(this.proofUnrecorded.key);
        this.setupBusy = false;
      },

      // ── retire a server ──
      beginRetire(server) {
        this.retireFor = server;
        this.retireData = '';
        this.retireConfirm = '';
        this.setupError = '';
      },
      async submitRetire() {
        if (!this.retireData) { this.setupError = 'Choose whether to keep or remove its backups.'; return; }
        this.setupBusy = true;
        this.setupError = '';
        try {
          const data = await api.post('/api/backups/setup/retire', {
            password: this.setupPassword, key_id: this.setupKey.id.trim(), application_key: this.setupKey.secret.trim(),
            server: this.retireFor, data: this.retireData, confirm: this.retireConfirm,
          });
          const notes = data.notes || [];
          showToast(notes.length ? notes.join(' ') : `${this.retireFor} is retired`, notes.length ? 'info' : 'success');
          this.retireFor = null;
          this.clearSetupSecrets();
          await this.load();
        } catch (e) { this.setupError = e.message; }
        this.setupBusy = false;
      },
    };
  }

  // ── Backups Page (plan P2) ──
  // Every database and volume across the fleet: coverage, encryption, restore
  // tests, and the configuration surfaces (storage once, recovery key, one
  // policy). Reads the slow sweep's cached view; Refresh asks for a new one.
  Alpine.data('backupsPage', () => withAsyncLoad({
    ...backupSetupComponent(),
    tab: 'coverage',
    view: null,
    loading: true,
    refreshInterval: null,
    _loadGeneration: 0,

    // storage connect form
    storage: { provider: 'b2', bucket: '', region: '', account_id: '', endpoint: '', base_prefix: '', access_key: '', secret_key: '', allow_internal: false, delete_refusal_ok: false },
    storageBusy: false,
    storageResult: null,
    rotateMode: false,

    // recovery key flow
    reauthPassword: '',
    keygenBusy: false,
    keygen: null,          // {public_key, private_key, file_text, file_name} shown ONCE
    recoveryRotateOpen: false,
    keyConfirmedBusy: false,
    drillOutput: '',
    drillBusy: false,

    // policy form
    policy: { interval: '1h', preset: 'standard', volumes: false, volume_max_gb: 0, window_start_hour: null, window_end_hour: null },
    policyBusy: false,
    policyResult: null,

    // per-row exclude / override dialogs
    excludeFor: null,
    excludeReason: '',
    overrideFor: null,
    override: { cron: '0 3 * * *', keep_last: 0, max_age_days: 0 },

    setTab(t) {
      this.tab = t;
      if (Alpine.store('router').page === 'backups') Alpine.store('router').setTab(t, 'coverage');
    },
    // The dash-owned tests from /api/backups, for the merged Restore tests table.
    automaticTests() { return (this.view && this.view.tests) || []; },

    async init() {
      this.tab = routeTab(Alpine.store('router').params, BACKUP_TABS, 'coverage');
      this.tabEffect = Alpine.effect(() => {
        const r = Alpine.store('router');
        if (r.page !== 'backups') return;
        const t = routeTab(r.params, BACKUP_TABS, 'coverage');
        if (t !== this.tab) this.tab = t;
      });
      await this.load();
      this.refreshInterval = setInterval(() => this.load(), 60000);
    },

    destroy() {
      clearInterval(this.refreshInterval);
      if (this.tabEffect) Alpine.release(this.tabEffect);
      this._loadGeneration++;
    },

    async load() {
      const generation = ++this._loadGeneration;
      try {
        const data = await api.get('/api/backups');
        if (generation !== this._loadGeneration) return;
        this.view = data;
        if (data.policy) {
          this.policy.interval = data.policy.interval || this.policy.interval;
          this.policy.preset = data.policy.preset || this.policy.preset;
          this.policy.volumes = !!data.policy.volumes;
          this.policy.volume_max_gb = data.policy.volume_max_gb || 0;
        }
        if (data.window) {
          this.policy.window_start_hour = data.window.start_hour;
          this.policy.window_end_hour = data.window.end_hour;
        }
        this.loadError = null;
        this.loadedAt = new Date().toISOString();
      } catch (e) {
        if (generation !== this._loadGeneration) return;
        this.loadError = `Could not load backups: ${e.message}`;
      }
      this.loading = false;
    },

    async refresh() {
      try {
        await api.post('/api/backups/refresh', {});
        showToast('Reading every server now — the page refreshes as evidence arrives', 'info');
      } catch (e) { showToast(e.message, 'error'); }
    },

    get rows() { return (this.view && this.view.rows) || []; },
    get servers() { return (this.view && this.view.servers) || []; },
    get tests() { return (this.view && this.view.tests) || []; },
    get checklist() { return (this.view && this.view.checklist) || []; },
    get recovery() { return (this.view && this.view.recovery) || {}; },
    get storageView() { return (this.view && this.view.storage) || null; },

    countBy(state) { return this.rows.filter(r => r.state === state).length; },

    coverageLabel(state) {
      return ({ covered: 'covered', stale: 'stale', failing: 'failing', uncovered: 'uncovered', excluded: 'excluded', adopted: 'adopted', unknown: 'unknown' })[state] || state;
    },

    coverageClass(state) {
      return ({ covered: 'green', adopted: 'green', excluded: 'gray', unknown: 'gray', stale: 'yellow', uncovered: 'yellow', failing: 'red' })[state] || 'gray';
    },

    ageLabel(seconds) {
      return seconds === undefined || seconds === null ? 'never' : ageText(seconds);
    },

    bytesLabel(bytes) {
      if (!bytes) return '—';
      const units = ['B', 'KB', 'MB', 'GB', 'TB'];
      let v = bytes, i = 0;
      while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
      return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
    },

    rowName(row) {
      if (row.app && row.accessory) return `${row.server} · ${row.app}/${row.accessory}`;
      return `${row.server} · ${row.name}`;
    },

    serverProblemLine(s) {
      if (s.state === 'ok') return '';
      if (s.state === 'unreachable') return `${s.server} could not be read${s.error ? ': ' + s.error : ''} — its rows read unknown, not healthy.`;
      return `${s.server}: ${s.error || 'the last status read is too old to trust'}.`;
    },

    // A server-level note worth showing above the table.
    serverNotes(s) {
      const notes = [];
      if (s.aws_cli_problem) notes.push(s.aws_cli_problem);
      if (s.target && s.target.configured && !s.target.reachable && s.target.error) notes.push(`backup target: ${s.target.error}`);
      if (s.heartbeat_note) notes.push(s.heartbeat_note);
      return notes;
    },

    async connectStorage() {
      this.storageBusy = true;
      try {
        const body = { ...this.storage, rotate: this.rotateMode };
        const data = await api.post('/api/backups/storage', body);
        this.storageResult = data;
        this.rotateMode = false;
        this.storage.access_key = '';
        this.storage.secret_key = '';
        showToast(data.all_ok ? 'Storage connected to every server' : 'Storage pushed; some servers did not verify — see the list', data.all_ok ? 'success' : 'info');
        await this.load();
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.storageBusy = false;
    },

    async generateKey(type = 'pq') {
      this.keygenBusy = true;
      try {
        this.keygen = await api.post('/api/backups/recovery-key/generate', { password: this.reauthPassword, type });
        this.reauthPassword = '';
        showToast('Key generated — it is shown once and stored nowhere', 'info');
      } catch (e) { showToast(e.message, 'error'); }
      this.keygenBusy = false;
    },

    async confirmKey() {
      if (!this.keygen) return;
      this.keyConfirmedBusy = true;
      try {
        const result = await api.post('/api/backups/recovery-key/confirm', { password: this.reauthPassword, public_key: this.keygen.public_key });
        if (!result.all_ok) {
          const failures = (result.servers || []).filter(server => !server.ok);
          showToast(failures.map(server => server.server + ': ' + server.error).join('; ') || 'No server accepted the recovery key.', 'error');
          this.keyConfirmedBusy = false;
          return;
        }
        this.keygen = null;
        this.reauthPassword = '';
        await this.load();
      } catch (e) { showToast(e.message, 'error'); }
      this.keyConfirmedBusy = false;
    },

    async submitDrill() {
      this.drillBusy = true;
      try {
        await api.post('/api/backups/recovery-key/drill', { output: this.drillOutput });
        this.drillOutput = '';
        showToast('Decrypt drill recorded', 'success');
        await this.load();
      } catch (e) { showToast(e.message, 'error'); }
      this.drillBusy = false;
    },

    async applyPolicy() {
      this.policyBusy = true;
      try {
        this.policyResult = await api.post('/api/backups/policy', {
          interval: this.policy.interval, preset: this.policy.preset,
          volumes: this.policy.volumes, volume_max_gb: Number(this.policy.volume_max_gb) || 0,
          window_start_hour: this.policy.window_start_hour, window_end_hour: this.policy.window_end_hour,
        });
        showToast(this.policyResult.all_ok ? 'Policy written to every server' : 'Policy written where it could be — see the list', this.policyResult.all_ok ? 'success' : 'info');
        await this.load();
      } catch (e) { showToast(e.message, 'error'); }
      this.policyBusy = false;
    },

    beginExclude(row) {
      this.excludeFor = row;
      this.excludeReason = '';
    },

    async submitExclude(excluded) {
      const row = this.excludeFor;
      if (!row || !row.exclude_name) return;
      try {
        await api.post('/api/backups/exclude', { server: row.server, name: row.exclude_name, excluded, reason: this.excludeReason });
        this.excludeFor = null;
        this.excludeReason = '';
        await this.load();
      } catch (e) { showToast(e.message, 'error'); }
    },

    beginOverride(row) {
      this.overrideFor = row;
      this.override = { cron: '0 3 * * *', keep_last: 0, max_age_days: 0 };
    },

    async submitOverride(remove) {
      const row = this.overrideFor;
      if (!row || !row.app) return;
      try {
        await api.post('/api/backups/override', { server: row.server, app: row.app, cron: this.override.cron,
          keep_last: Number(this.override.keep_last) || 0, max_age_days: Number(this.override.max_age_days) || 0, remove });
        this.overrideFor = null;
        await this.load();
      } catch (e) { showToast(e.message, 'error'); }
    },
  }));

  // The home page's one line about backups. Viewers see it too; the page it links to
  // says what they can do. A failed read shows nothing rather than a false alarm.
  // ── Home status (2026-11 rework) ──
  // What needs attention, what is running, and each server — built only from
  // the endpoints the other pages already read. Each source loads on its own
  // and keeps the loading / error / stale conventions: a source that failed
  // to load is named as unchecked, so a failure never reads as "nothing
  // wrong", and a failed refresh keeps the earlier data under a stale line.
  Alpine.data('homeStatus', () => ({
    sources: {
      incidents: { url: '/api/alerts/incidents', label: 'alerts', data: null, error: '', loading: true, loadedAt: null },
      domains: { url: '/api/domains', label: 'domains', data: null, error: '', loading: true, loadedAt: null },
      backups: { url: '/api/backups', label: 'backups', data: null, error: '', loading: true, loadedAt: null },
      operations: { url: '/api/operations', label: 'operations', data: null, error: '', loading: true, loadedAt: null },
      fleet: { url: '/api/fleet', label: 'servers', data: null, error: '', loading: true, loadedAt: null },
      cleanup: { url: '/api/cleanup', label: 'cleanup reports', data: null, error: '', loading: true, loadedAt: null },
    },
    refreshTimer: null,
    _alive: false,

    async init() {
      this._alive = true;
      this.refreshTimer = setInterval(() => { if (this._alive) this.loadAll(); }, 60000);
      await this.loadAll();
    },
    destroy() { this._alive = false; clearInterval(this.refreshTimer); },
    loadAll() { return Promise.all(Object.keys(this.sources).map((k) => this.loadOne(k))); },
    async loadOne(key) {
      const src = this.sources[key];
      if (!src.data) src.loading = true;
      try {
        const data = await api.get(src.url);
        if (!this._alive) return;
        src.data = data; src.error = ''; src.loadedAt = new Date().toISOString();
      } catch (e) {
        if (this._alive) src.error = e.message || String(e);
      } finally {
        if (this._alive) src.loading = false;
      }
    },

    anyLoading() { return Object.values(this.sources).some((s) => s.loading); },
    // Sources with no data at all because their load failed: unchecked.
    unchecked() { return Object.entries(this.sources).filter(([, s]) => !s.loading && s.error && !s.data).map(([key, s]) => ({ key, ...s })); },
    // Sources showing earlier data because the refresh failed.
    stale() { return Object.entries(this.sources).filter(([, s]) => s.error && s.data).map(([key, s]) => ({ key, ...s })); },

    // The oldest observation behind what is shown: the server sweep, the
    // domain sweep, the backup read; live sources count as read when loaded.
    oldestObservation() {
      const times = [];
      const f = this.sources.fleet.data, d = this.sources.domains.data, b = this.sources.backups.data;
      if (f && f.collected_at && !String(f.collected_at).startsWith('0001')) times.push(f.collected_at);
      if (d && d.last_sweep_at) times.push(d.last_sweep_at);
      if (b && b.last_sweep_at) times.push(b.last_sweep_at);
      for (const k of ['incidents', 'operations']) if (this.sources[k].loadedAt) times.push(this.sources[k].loadedAt);
      const valid = times.map((t) => Date.parse(t)).filter((t) => !isNaN(t));
      return valid.length ? new Date(Math.min(...valid)).toISOString() : '';
    },

    attention() {
      const rows = [];
      const inc = this.sources.incidents.data;
      const bk = this.sources.backups.data;
      const setup = bk && bk.setup;
      const setupRows = !!(setup && setup.supported);
      // What the rows further down will actually say, so an incident is only
      // left out when one of them names the same cause.
      const serverState = {};
      if (setupRows && setup.state === 'attention') {
        for (const sv of arr(setup.servers)) serverState[sv.server] = sv.state;
      }
      const beforeSetup = setupRows && setup.state === 'none';
      const rowState = {};
      for (const r of arr(bk && bk.rows)) rowState[r.server + '\n' + r.name] = r.state;
      for (const i of arr(inc && inc.open)) {
        // Backup incidents whose cause a row below already names are left
        // out: a failing or uncovered target has a backup row of its own
        // (before setup, the one "not protected yet" row stands for every
        // uncovered target), and an unreachable target or late backups show
        // as that server's "Protect my data" row when that is the state the
        // server reports. Anything else stays: missing tools, a rule this
        // page does not know, a database inside a covered target that the
        // engine cannot back up, late backups on a server whose row is about
        // something else. Every backup incident stands in when the backup
        // read itself is missing.
        if (i.source === 'backup' && bk) {
          const parts = String(i.key || '').split(':');
          const server = parts[1], kind = parts[2], state = rowState[server + '\n' + parts.slice(3).join(':')];
          if (kind === 'fail' && state === 'failing') continue;
          if (kind === 'uncovered' && (beforeSetup || state === 'uncovered')) continue;
          if (kind === 'target' && serverState[server] === 'unreachable') continue;
          if (kind === 'stale' && serverState[server] === 'late') continue;
        }
        rows.push({ key: 'inc:' + (i.key || i.id || i.name), level: i.severity === 'critical' ? 'bad' : 'warn',
          title: i.name + (i.source === 'monitor' || i.source === 'heartbeat' || !i.source ? ' is down' : ''),
          detail: i.message || 'open incident', at: i.started_at, verb: 'since',
          href: i.path || '/alerts' });
      }
      const fleet = this.sources.fleet.data;
      for (const sv of arr(fleet && fleet.servers)) {
        if (!sv.error) continue;
        rows.push({ key: 'srv:' + sv.server, level: 'bad', title: sv.server + ' is unreachable', detail: sv.error,
          at: sv.last_success_at && !String(sv.last_success_at).startsWith('0001') ? sv.last_success_at : '', verb: 'last read',
          href: '/servers/' + encodeURIComponent(sv.server) });
      }
      const dom = this.sources.domains.data;
      for (const r of arr(dom && dom.rows)) {
        const certWarn = r.cert && (r.cert.state === 'warn' || r.cert.state === 'fail');
        if (r.overall !== 'fail' && !certWarn) continue;
        rows.push({ key: 'dom:' + r.host, level: r.overall === 'fail' ? 'bad' : 'warn',
          title: r.host + (r.overall === 'fail' ? ' is failing' + (r.first_failing ? ' at ' + r.first_failing.toUpperCase() : '') : ': certificate needs attention'),
          detail: r.evidence || (r.cert && r.cert.detail) || '', at: '', href: '/domains' });
      }
      const unprotected = setupRows && !backupSetupDone(setup.state);
      if (unprotected && setup.state === 'attention') {
        // Name each server's cause instead of one generic line. Failing and
        // not-covered servers are named by the backup rows below.
        for (const sv of arr(setup.servers)) {
          const st = sv.state;
          if (backupSetupDone(st) || ['failing', 'not_covered', 'empty', 'all_skipped', 'not_protected',
            'waiting_first_backup', 'waiting_restore_test'].includes(st)) continue;
          rows.push({ key: 'protect:' + sv.server, level: backupSetupStateClass(st) === 'red' ? 'bad' : 'warn',
            title: 'Backups on ' + sv.server + ': ' + backupSetupStateLabel(st),
            detail: sv.detail || '', at: '', href: '/backups', action: 'See backups' });
        }
      } else if (unprotected) {
        rows.push({ key: 'protect', level: setup.state === 'none' ? 'warn' : 'bad', title: setup.headline || 'Your data is not fully protected',
          detail: '', at: '', href: '/backups', action: setup.state === 'none' ? 'Protect my data' : 'See backups' });
      }
      // Before backups are set up at all, every target is uncovered: the one
      // row above says so. After that, failing backups are named one by one
      // and uncovered targets are counted per server.
      const uncovered = {};
      for (const r of arr(bk && bk.rows)) {
        if (r.state === 'failing') {
          rows.push({ key: 'bk:' + r.server + '/' + r.name, level: 'bad', title: r.name + ' backup is failing',
            detail: r.last_error || (r.app ? r.app + ' on ' + r.server : r.server), at: r.last_good, verb: 'last good', href: '/backups' });
        } else if (r.state === 'uncovered' && !(unprotected && setup.state === 'none')) {
          (uncovered[r.server] = uncovered[r.server] || []).push(r.name);
        }
      }
      for (const [server, names] of Object.entries(uncovered)) {
        rows.push({ key: 'bk-uncovered:' + server, level: 'warn',
          title: names.length === 1 ? names[0] + ' on ' + server + ' is not backed up' : names.length + ' targets on ' + server + ' are not backed up',
          detail: names.length === 1 ? '' : names.slice(0, 3).join(', ') + (names.length > 3 ? ' and ' + (names.length - 3) + ' more' : ''),
          at: '', href: '/backups' });
      }
      const ops = this.sources.operations.data;
      const dayAgo = Date.now() - 86400 * 1000;
      for (const op of arr(ops)) {
        if (op.status !== 'failed' && op.status !== 'interrupted') continue;
        const at = Date.parse(op.finished_at || op.created_at);
        if (isNaN(at) || at < dayAgo) continue;
        rows.push({ key: 'op:' + op.id, level: 'bad', title: ((op.request && op.request.kind) || 'operation') + ' ' + (op.target || '') + ' ' + op.status,
          detail: op.error || '', at: op.finished_at || op.created_at, verb: '', href: '/operations/' + encodeURIComponent(op.id) });
      }
      return rows;
    },

    // Home stays a glance: the first rows, then a count behind one button.
    attentionLimit: 8,
    showAllAttention: false,
    attentionShown() {
      const rows = this.attention();
      return this.showAllAttention || rows.length <= this.attentionLimit ? rows : rows.slice(0, this.attentionLimit);
    },
    attentionHidden() { return this.showAllAttention ? 0 : Math.max(0, this.attention().length - this.attentionLimit); },

    running() {
      const live = ['queued', 'running', 'cancel_requested', 'stopping'];
      return arr(this.sources.operations.data).filter((op) => live.includes(op.status));
    },

    servers() {
      const fleet = this.sources.fleet.data;
      const cleanup = this.sources.cleanup.data;
      const audits = {};
      for (const row of arr(cleanup && cleanup.servers)) audits[row.server] = row;
      return arr(fleet && fleet.servers).map((sv) => ({
        name: sv.server, host: sv.host, error: sv.error || '', freshness: sv.freshness,
        apps: arr(sv.apps).length, audit: audits[sv.server] || null,
      }));
    },

    go(href, e) {
      if (e && (e.metaKey || e.ctrlKey || e.shiftKey || e.button === 1)) return;
      if (e) e.preventDefault();
      history.pushState({}, '', href);
      Alpine.store('router').restore();
    },
  }));

  // ── Cleanup Page (Slice 6) ──
  // What is left over on each server, from the CLI's read-only audit
  // (`teploy server audit --json`). Findings carry their evidence; a fix
  // button exists only where the CLI named the command, and a destructive
  // one asks for the finding's app or subject name typed — enforced by the
  // server, the dialog is just the prompt. Audits are slow (minutes), so a
  // run is a durable operation; the page shows the cached report with its
  // age while one runs.
  Alpine.data('cleanupPage', () => withAsyncLoad({
    loading: true,
    rows: [],
    detail: null,
    cliSupported: true,
    minCLI: '',
    note: '',
    discoveryError: '',
    showDismissed: false,
    confirmFinding: null, // the finding a destructive remedy is being confirmed for
    confirmText: '',
    auditBusy: '',
    remedyBusy: false,
    // Remedies whose operation has not finished; when one succeeds the page
    // offers a re-audit so the finding clears with evidence, not vibes.
    pending: [],
    finishedServers: [],
    refreshInterval: null,
    pollTimer: null,
    _loadGeneration: 0,
    detailId: '',
    _alive: false,

    // A server's report renders in the Cleanup tab of its server page.
    routeIdentity() { const r = Alpine.store('router'); return r.page === 'server-detail' && r.params.tab === 'cleanup' ? (r.params.name || '') : ''; },

    async init() {
      this._alive = true;
      this._bound = this.routeIdentity();
      this.routeEffect = Alpine.effect(() => {
        const identity = this.routeIdentity();
        if (identity !== this._bound) { this._bound = identity; this.load(); }
      });
      await this.load();
      this.refreshInterval = setInterval(() => { if (!this._alive) return; this.load(); this.pollPending(); }, 60000);
      this.pollTimer = setInterval(() => { if (!this._alive) return; this.pollPending(); }, 4000);
    },

    destroy() {
      this._alive = false;
      clearInterval(this.refreshInterval);
      clearInterval(this.pollTimer);
      this._loadGeneration++;
    },

    async load() {
      const generation = ++this._loadGeneration;
      const detailId = this.routeIdentity();
      try {
        const data = detailId
          ? await api.get('/api/cleanup/' + encodeURIComponent(detailId))
          : await api.get('/api/cleanup');
        if (generation !== this._loadGeneration) return;
        this.detail = detailId ? data : null;
        this.rows = detailId ? [] : (data.servers || []);
        this.cliSupported = !!data.cli_supported;
        this.minCLI = data.min_cli_version || '';
        this.note = data.note || '';
        this.discoveryError = data.discovery_error || '';
        this.loadError = null;
        this.loadedAt = new Date().toISOString();
      } catch (e) {
        if (generation !== this._loadGeneration) return;
        this.loadError = `Could not load the cleanup report: ${e.message}`;
      }
      this.loading = false;
    },

    async pollPending() {
      if (!this.pending.length) return;
      for (const p of [...this.pending]) {
        try {
          const op = await api.get('/api/operations/' + encodeURIComponent(p.opId));
          if (!['succeeded', 'failed', 'canceled', 'interrupted', 'already_committed'].includes(op.status)) continue;
          this.pending = this.pending.filter(x => x.opId !== p.opId);
          if (op.status === 'succeeded') {
            if (!this.finishedServers.includes(p.server)) this.finishedServers.push(p.server);
            showToast('Remedy finished — re-audit ' + p.server + ' to confirm the finding cleared', 'success');
          } else {
            showToast('Remedy ' + op.status + (op.error ? ': ' + op.error : ''), 'error');
          }
        } catch (e) { /* the operation read failed; retry on the next tick */ }
      }
      await this.load();
    },

    openServer(server) { Alpine.store('router').navigate('server-detail', { name: server, tab: 'cleanup' }); },

    async runAudit(server) {
      this.auditBusy = server;
      try {
        const op = await api.post('/api/cleanup/' + encodeURIComponent(server) + '/audit', {});
        if (isOperation(op)) showToast('Audit of ' + server + ' queued', 'success');
        await this.load();
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.auditBusy = '';
    },

    // The server re-checks the typed name; this only disables the button.
    confirmName(finding) { return finding.app || finding.subject; },
    openRemedy(finding) {
      if (!this.detail || !finding.remedy || !finding.remedy.runnable) return;
      if (finding.remedy.destructive) {
        this.confirmFinding = finding;
        this.confirmText = '';
        return;
      }
      this.runRemedy(finding, '');
    },
    async confirmRemedy() {
      const f = this.confirmFinding;
      if (!f) return;
      if (this.confirmText !== this.confirmName(f)) {
        showToast('Type ' + this.confirmName(f) + ' to confirm', 'error');
        return;
      }
      await this.runRemedy(f, this.confirmText);
    },
    async runRemedy(finding, confirmText) {
      if (!this.detail || this.remedyBusy) return;
      this.remedyBusy = true;
      try {
        const op = await api.post('/api/cleanup/' + encodeURIComponent(this.detail.server) + '/remedy',
          { id: finding.id, confirm: confirmText || undefined });
        if (isOperation(op)) {
          this.pending.push({ server: this.detail.server, opId: op.id, findingId: finding.id });
          showToast('Remedy queued', 'success');
        }
        this.confirmFinding = null;
        this.confirmText = '';
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.remedyBusy = false;
    },

    async dismiss(finding) { await this.setDismissal(finding, true); },
    async undismiss(finding) { await this.setDismissal(finding, false); },
    async setDismissal(finding, dismiss) {
      try {
        await api.post('/api/cleanup/' + encodeURIComponent(this.detail.server) + '/' + (dismiss ? 'dismiss' : 'undismiss'), { id: finding.id });
        await this.load();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    get visibleFindings() {
      const findings = (this.detail && this.detail.findings) || [];
      return this.showDismissed ? findings : findings.filter(f => !f.dismissed);
    },
    get dismissedFindings() {
      const findings = (this.detail && this.detail.findings) || [];
      return findings.filter(f => f.dismissed);
    },

    // An ok state means the audit completed, not that nothing was found:
    // it reads "Audited" with the open warning count.
    auditLabel(state, counts) {
      if (state !== 'ok') return this.stateLabel(state);
      const n = ((counts && counts.critical) || 0) + ((counts && counts.warning) || 0);
      return n ? `Audited — ${n} warning${n === 1 ? '' : 's'}` : 'Audited — no warnings';
    },
    detailCounts() {
      const counts = { critical: 0, warning: 0 };
      for (const f of (this.detail && this.detail.findings) || []) {
        if (!f.dismissed && (f.severity === 'critical' || f.severity === 'warning')) counts[f.severity]++;
      }
      return counts;
    },
    stateLabel(state) {
      return { ok: 'Audited', partial: 'Partially audited', unreachable: 'Unreachable', never: 'Not audited yet', stale: 'Report is stale' }[state] || state;
    },
    stateClass(state) {
      return { ok: 'green', partial: 'yellow', unreachable: 'red', never: 'gray', stale: 'gray' }[state] || 'gray';
    },
    severityClass(sev) {
      return { critical: 'red', warning: 'yellow', info: 'gray' }[sev] || 'gray';
    },
    kindLabel(kind) {
      return {
        stale_route: 'Stale route', empty_managed_region: 'Empty managed region',
        managed_route_dead_upstream: 'Dead upstream', orphan_state: 'Orphaned state',
        manual_route_dead_upstream: 'Hand-written route, dead upstream', manual_route_nonlocal_address: 'Route to a non-local address',
        versions_beyond_policy: 'Versions beyond policy', reclaimable_build_artifacts: 'Reclaimable build cache',
        large_writable_layer: 'Large writable layer', unmanaged_container: 'Unmanaged container',
        dangling_volumes: 'Dangling volumes', caddyfile_without_caddy: 'Caddyfile without Caddy',
        scheduler_missing: 'Scheduler missing', disk_pressure: 'Disk pressure',
      }[kind] || kind;
    },
    remedyLabel(finding) {
      const argv = finding.remedy && finding.remedy.argv;
      return argv ? argv.slice(1).join(' ') : '';
    },
    fmtBytes(n) {
      if (n === undefined || n === null) return '';
      const units = ['B', 'KB', 'MB', 'GB', 'TB'];
      let v = n, u = 0;
      while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
      return `${v >= 10 || u === 0 ? Math.round(v) : v.toFixed(1)} ${units[u]}`;
    },
    ageLabel(seconds) {
      return seconds === undefined || seconds === null ? 'never' : ageText(seconds);
    },
    countsSummary(row) {
      const c = row.counts || {};
      const parts = [];
      if (c.critical) parts.push(c.critical + ' critical');
      if (c.warning) parts.push(c.warning + ' warning');
      if (c.info) parts.push(c.info + ' info');
      if (c.dismissed) parts.push(c.dismissed + ' dismissed');
      return parts.length ? parts.join(', ') : 'no findings';
    },
  }));

  // ── Siblings Page (Programme B: discovery + Observe connect) ──
  Alpine.data('siblingsPage', () => withAsyncLoad({
    loading: true,
    servers: [],
    candidates: [],
    allowInternal: false,
    cliSupported: true,
    minCLI: '',
    note: '',
    sweepError: '',
    scanBusy: false,
    settingsBusy: false,
    // Observe connect (the one sibling with a deep flow).
    observeConnected: false,
    observeConnection: null,
    observeHintData: null,
    connectForm: { base_url: '', token: '', allow_internal: false },
    connectBusy: false,
    previewDoc: null,
    previewError: '',
    _loadGeneration: 0,
    _alive: false,

    async init() {
      this._alive = true;
      await this.load();
      await this.loadObserve();
      await this.loadTelemetry();
      this.refreshInterval = setInterval(() => { if (this._alive) { this.load(); this.loadObserve(); } }, 60000);
    },

    destroy() {
      this._alive = false;
      clearInterval(this.refreshInterval);
      this._loadGeneration++;
    },

    async load() {
      const generation = ++this._loadGeneration;
      try {
        const data = await api.get('/api/siblings');
        if (generation !== this._loadGeneration) return;
        this.servers = data.servers || [];
        this.candidates = data.candidates || [];
        this.allowInternal = !!data.allow_internal;
        this.cliSupported = !!data.cli_supported;
        this.minCLI = data.min_cli_version || '';
        this.note = data.note || '';
        this.sweepError = data.sweep_error || '';
        this.loadError = null;
        this.loadedAt = new Date().toISOString();
      } catch (e) {
        if (generation !== this._loadGeneration) return;
        this.loadError = `Could not load sibling discovery: ${e.message}`;
      }
      this.loading = false;
    },

    async loadObserve() {
      try {
        const data = await api.get('/api/observe');
        this.observeConnected = !!data.connected;
        this.observeConnection = data.connection || null;
        this.observeHintData = data.hint || null;
        this.telemetryApps = data.apps || [];
        if (!this.observeConnected && !this.connectForm.base_url && data.hint && data.hint.base_url) {
          this.connectForm.base_url = data.hint.base_url;
        }
      } catch (e) {
        // The connect card stays collapsed; the candidates table above
        // carries the page's main content.
      }
    },

    async rescan() {
      if (this.scanBusy) return;
      this.scanBusy = true;
      try {
        await api.post('/api/siblings/scan', {});
        showToast('Sibling sweep started — the page refreshes as it lands', 'success');
        setTimeout(() => { if (this._alive) this.load(); }, 4000);
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.scanBusy = false;
    },

    async setAllowInternal(value) {
      if (this.settingsBusy) return;
      this.settingsBusy = true;
      try {
        const data = await api.post('/api/siblings/settings', { allow_internal: value });
        this.allowInternal = !!data.allow_internal;
        showToast(value ? 'Internal addresses will be probed' : 'Internal addresses are no longer probed', 'success');
        await this.rescan();
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.settingsBusy = false;
    },

    // Step 1 of connect: read the discovery doc so the owner confirms the
    // instance identity BEFORE any token is sent.
    // Observe's create form, filled in. The admin still presses Create there.
    observeTokenURL() {
      const base = (this.previewDoc && this.previewDoc.dashboard_url) || this.connectForm.base_url;
      try {
        const u = new URL(base);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
        return u.origin + '/settings?tab=service-tokens&name=teploy-dash&scopes=sites:create,keys:mint';
      } catch { return ''; }
    },

    async previewObserve() {
      this.previewDoc = null;
      this.previewError = '';
      this.connectBusy = true;
      try {
        const url = '/api/observe/preview?url=' + encodeURIComponent(this.connectForm.base_url) +
          '&allow_internal=' + encodeURIComponent(!!this.connectForm.allow_internal);
        this.previewDoc = await api.get(url);
      } catch (e) {
        this.previewError = e.message;
      }
      this.connectBusy = false;
    },

    // Step 2: paste the token, confirm the instance the preview showed.
    // Dash re-checks the doc server-side; a doc that moved between preview
    // and connect refuses.
    async connectObserve() {
      if (!this.previewDoc) return;
      this.connectBusy = true;
      try {
        await api.post('/api/observe/connect', {
          base_url: this.connectForm.base_url,
          token: this.connectForm.token,
          confirm_instance_id: this.previewDoc.instance_id,
          allow_internal: !!this.connectForm.allow_internal,
        });
        this.connectForm.token = '';
        this.previewDoc = null;
        showToast('Connected to Observe', 'success');
        await this.loadObserve();
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.connectBusy = false;
    },

    async disconnectObserve() {
      this.connectBusy = true;
      try {
        const out = await api.del('/api/observe/connection');
        showToast((out && out.note) || 'Disconnected from Observe', 'info');
        await this.loadObserve();
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.connectBusy = false;
    },

    // ── per-app telemetry opt-in (plan first, approve, then apply) ──
    fleetApps: [],
    telemetryForm: { server: '', app: '' },
    telemetryPlan: null,
    telemetryPlanError: '',
    telemetryBusy: false,
    telemetryApplied: null,
    confirmDisable: null,
    disableBusy: false,

    async loadTelemetry() {
      try {
        const apps = await api.get('/api/apps');
        this.fleetApps = Array.isArray(apps) ? apps : [];
      } catch (e) {
        this.fleetApps = [];
      }
    },

    get appSuggestions() {
      return this.fleetApps.filter(a => !this.telemetryForm.server || a.server === this.telemetryForm.server);
    },

    async planTelemetry() {
      this.telemetryPlan = null;
      this.telemetryPlanError = '';
      this.telemetryApplied = null;
      this.telemetryBusy = true;
      try {
        const q = '?server=' + encodeURIComponent(this.telemetryForm.server) + '&app=' + encodeURIComponent(this.telemetryForm.app);
        this.telemetryPlan = await api.get('/api/observe/telemetry/plan' + q);
      } catch (e) {
        this.telemetryPlanError = e.message;
      }
      this.telemetryBusy = false;
    },

    async applyTelemetry() {
      if (!this.telemetryPlan) return;
      this.telemetryBusy = true;
      try {
        const out = await api.post('/api/observe/telemetry', {
          server: this.telemetryForm.server,
          app: this.telemetryForm.app,
          fingerprint: this.telemetryPlan.fingerprint,
        });
        this.telemetryApplied = out;
        this.telemetryPlan = null;
        this.telemetryForm = { server: '', app: '' };
        showToast('Telemetry wired — redeploy queued', 'success');
        await this.loadTelemetry();
      } catch (e) {
        showToast(e.message, 'error');
      }
      this.telemetryBusy = false;
    },

    openDisable(entry) { this.confirmDisable = entry; },
    async disableTelemetry() {
      const e = this.confirmDisable;
      if (!e) return;
      this.disableBusy = true;
      try {
        await api.post('/api/observe/telemetry/disable', { server: e.server, app: e.app });
        this.confirmDisable = null;
        showToast('Telemetry unwired — redeploy queued', 'success');
        await this.loadTelemetry();
      } catch (err) {
        showToast(err.message, 'error');
      }
      this.disableBusy = false;
    },

    envDisplay(entry) {
      return (entry.env_keys || []).concat((entry.secret_keys || []).map(k => k + ' (secret)')).join(', ');
    },

    serverStateLabel(state) {
      return { ok: 'Read complete', partial: 'Partially read', unreachable: 'Unreachable', never: 'Not swept yet' }[state] || state;
    },
    serverStateClass(state) {
      return { ok: 'green', partial: 'yellow', unreachable: 'red', never: 'gray' }[state] || 'gray';
    },
    probeLabel(state) {
      return {
        confirmed: 'Confirmed',
        found_not_discoverable: 'Found, not discoverable',
        unreachable: 'No answer',
        not_probeable: 'Not probeable from dash',
        blocked_internal: 'Blocked (internal)',
      }[state] || state;
    },
    probeClass(state) {
      return { confirmed: 'green', found_not_discoverable: 'yellow', unreachable: 'red', not_probeable: 'gray', blocked_internal: 'gray' }[state] || 'gray';
    },
    probeHint(candidate) {
      if (candidate.state === 'confirmed' && candidate.doc) {
        const bits = [candidate.doc.product + (candidate.doc.version ? ' ' + candidate.doc.version : '')];
        if (candidate.doc.instance_id) bits.push('instance ' + candidate.doc.instance_id.slice(0, 8) + '…');
        if (!candidate.doc.dashboard_url) bits.push('no dashboard URL published');
        if (!candidate.doc.ingest_url) bits.push('no ingest URL published');
        return bits.join(' · ');
      }
      return candidate.error || '';
    },
    ageLabel(seconds) {
      return seconds === undefined || seconds === null ? 'never' : ageText(seconds);
    },
  }));

  // ── Monitors Page ──
  Alpine.data('monitorsPage', () => withAsyncLoad({
    monitors: [],
    // Rule ids of monitors with an open incident (Alerts v2). Null when the
    // incidents could not be read: the dot then falls back to the last check.
    openIncidents: null,
    selectedMonitor: null,
    showCreateDialog: false,
    creating: false,
    loading: true,
    cliStatus: null,
    refreshInterval: null,
    testing: false,
    testResult: null,
    editingId: null,
    _loadGeneration: 0,
    // Detail is URL-bound (/monitors/:id): the route, not local state, says
    // which monitor is open, so refresh, Back/Forward and shared links land
    // on the same view. detailGeneration fences out a late response for a
    // monitor the route has already moved away from.
    detailId: '',
    detailGeneration: 0,
    detailError: null,
    detailLoading: false,
    newMonitor: {
      name: '',
      type: 'http',
      method: 'GET',
      target: '',
      interval: '60000',
      timeout: '10000',
      expected_status: '', // blank = any 2xx/3xx is healthy; a value = exact match
      allow_internal: false, // opt-in: allow this monitor to reach loopback/private/link-local/cloud-metadata targets
      // Alerts v2 policy: blank = the default (3 failures / 2 passes; push 1/1).
      fail_after: '', recover_after: '', repeat_every: '0',
      push_interval: '86400000', grace: '0',
    },
    // The push URL is fetched from the execute.mutate-gated endpoint; the
    // monitor list and detail never carry the token for viewers.
    pushPath: '',

    routeIdentity() { const r = Alpine.store('router'); return r.page === 'monitor-detail' ? (r.params.id || '') : ''; },

    async init() {
      this._alive = true;
      this.boundIdentity = this.routeIdentity();
      const initialDetail = this.bindRoute();
      this.routeEffect = Alpine.effect(() => {
        const identity = this.routeIdentity();
        if (identity !== this.boundIdentity) { this.boundIdentity = identity; this.bindRoute(); }
      });
      await this.loadMonitors();
      await this.loadCLIStatus();
      await initialDetail;
      if (!this._alive) return; // destroyed during load (A50)
      // The open monitor's stats/checks refresh with the list, so a detail
      // view left open never paints a stale UP/DOWN as current.
      this.refreshInterval = setInterval(() => { this.loadMonitors(); if (this.detailId) this.loadDetail(); }, 30000);
    },

    destroy() {
      this._alive = false;
      this._loadGeneration++; // a response still in flight is stale on destroy
      this.detailGeneration++;
      if (this.routeEffect) Alpine.release(this.routeEffect);
      if (this.refreshInterval) clearInterval(this.refreshInterval);
    },

    async bindRoute() {
      if (!this._alive) return;
      this.detailGeneration++;
      this.detailId = this.routeIdentity();
      this.selectedMonitor = null;
      this.detailError = null;
      this.testResult = null; // a test flash belongs to the monitor it ran on
      this.pushPath = ''; // a revealed push URL belongs to the monitor it was read for
      if (this.detailId) await this.loadDetail();
    },

    async loadDetail() {
      const generation = this.detailGeneration, id = this.detailId;
      if (!id) return;
      this.detailLoading = true;
      try {
        const detail = await rawFetch.get('/api/monitors/' + encodeURIComponent(id));
        if (!this._alive || generation !== this.detailGeneration) return;
        this.selectedMonitor = detail;
        this.detailError = null;
      } catch (e) {
        if (!this._alive || generation !== this.detailGeneration) return;
        // Keep an already-shown detail on a failed background refresh; a
        // failed first load is an error state, never the list.
        if (!this.selectedMonitor) this.detailError = `Could not load monitor "${id}": ${e.message}`;
      } finally {
        if (this._alive && generation === this.detailGeneration) this.detailLoading = false;
      }
    },

    openList() { Alpine.store('router').navigate('monitors'); },

    async loadMonitors() {
      const generation = ++this._loadGeneration;
      try {
        const [data, incidents] = await Promise.all([
          rawFetch.get('/api/monitors'),
          api.get('/api/alerts/incidents').catch(() => null),
        ]);
        if (!this._alive || generation !== this._loadGeneration) return;
        this.monitors = data || [];
        this.openIncidents = incidents ? arr(incidents.open).filter((i) => !i.source || i.source === 'monitor' || i.source === 'heartbeat').map((i) => i.rule_id) : null;
        this.loadError = null;
        this.loadedAt = new Date().toISOString();
      } catch (e) {
        // D07: the 30s poller keeps the last list on a failed refresh and
        // reports it as stale; a failed FIRST load is an error state, not
        // the "No monitors yet" empty state.
        if (this._alive && generation === this._loadGeneration) {
          this.loadError = `Could not load monitors: ${e.message}`;
        }
      }
      if (this._alive && generation === this._loadGeneration) this.loading = false;
    },

    async loadCLIStatus() {
      try {
        this.cliStatus = await rawFetch.get('/api/cli/status');
      } catch {}
    },

    async selectMonitor(id) {
      if (this.routeIdentity() === id) return this.loadDetail();
      Alpine.store('router').navigate('monitor-detail', { id });
      this.boundIdentity = this.routeIdentity();
      await this.bindRoute();
    },

    async createMonitor() {
      this.creating = true;
      try {
        const id = this.editingId || randomID();
        const push = this.newMonitor.type === 'push';
        const body = {
          id,
          name: this.newMonitor.name,
          type: this.newMonitor.type,
          method: this.newMonitor.type === 'http' ? this.newMonitor.method : '',
          target: push ? '' : this.newMonitor.target,
          interval: parseInt(push ? this.newMonitor.push_interval : this.newMonitor.interval) * 1000000,
          timeout: push ? 0 : parseInt(this.newMonitor.timeout) * 1000000,
          // Preserve the current enabled state on edit — saving an edit used
          // to silently re-enable a disabled monitor (A44).
          enabled: !!this.newMonitor.enabled,
          expected_status: push ? 0 : (parseInt(this.newMonitor.expected_status) || 0),
          allow_internal: !push && !!this.newMonitor.allow_internal,
          fail_after: parseInt(this.newMonitor.fail_after) || 0,
          recover_after: parseInt(this.newMonitor.recover_after) || 0,
          repeat_every: (parseInt(this.newMonitor.repeat_every) || 0) * 1000000,
          grace: push ? (parseInt(this.newMonitor.grace) || 0) * 1000000 : 0,
          // Fleet ownership fields round-trip so an edit keeps them.
          app: this.newMonitor.app || '',
          server: this.newMonitor.server || '',
          reachable: !!this.newMonitor.reachable,
        };
        await rawFetch.post('/api/monitors', body);
        const wasEdit = !!this.editingId;
        this.closeDialog();
        await this.loadMonitors();
        if (wasEdit && this.selectedMonitor?.monitor?.id === id) {
          await this.selectMonitor(id);
        }
        showToast(wasEdit ? 'Monitor updated' : 'Monitor created', 'success');
      } catch (e) {
        showToast(e.message || 'Failed to save monitor', 'error');
      }
      this.creating = false;
    },

    async deleteMonitor(id) {
      if (!(await askConfirm('Delete this monitor?'))) return;
      try {
        await rawFetch.del('/api/monitors/' + id);
        if (this.detailId === id) this.openList();
        await this.loadMonitors();
        showToast('Monitor deleted', 'success');
      } catch (e) {
        showToast('Failed to delete monitor', 'error');
      }
    },

    async toggleEnabled(m) {
      try {
        const updated = { ...m, enabled: !m.enabled };
        await rawFetch.post('/api/monitors', updated);
        // Refresh detail and list
        if (this.selectedMonitor?.monitor?.id === m.id) {
          await this.selectMonitor(m.id);
        }
        await this.loadMonitors();
        showToast(updated.enabled ? 'Monitor enabled' : 'Monitor disabled', 'success');
      } catch (e) {
        showToast('Failed to toggle monitor', 'error');
      }
    },

    async testMonitor(id) {
      this.testing = true;
      this.testResult = null;
      try {
        this.testResult = await rawFetch.post('/api/monitors/' + id + '/test', {});
      } catch (e) {
        showToast('Test failed to run', 'error');
      }
      this.testing = false;
    },

    // Separate create/close transitions so a canceled edit can't leak its ID
    // into a later "Add" (A44).
    openCreate() {
      this.editingId = null;
      this.resetForm();
      this.newMonitor.enabled = true;
      this.showCreateDialog = true;
    },

    closeDialog() {
      this.showCreateDialog = false;
      this.editingId = null;
      this.resetForm();
    },

    startEdit(m) {
      // Pre-fill the create dialog with existing values; creation is an
      // upsert. Keep the monitor's enabled state so saving the edit doesn't
      // re-enable it (A44).
      this.editingId = m.id;
      this.newMonitor = {
        name: m.name,
        type: m.type,
        method: m.method || 'GET',
        target: m.target,
        interval: String(m.interval / 1000000),
        timeout: String(m.timeout / 1000000),
        expected_status: m.expected_status || '',
        allow_internal: !!m.allow_internal,
        enabled: !!m.enabled,
        fail_after: m.fail_after || '',
        recover_after: m.recover_after || '',
        repeat_every: String((m.repeat_every || 0) / 1000000),
        push_interval: m.type === 'push' ? String(m.interval / 1000000) : '86400000',
        grace: m.type === 'push' ? String((m.grace || 0) / 1000000) : '0',
        app: m.app || '', server: m.server || '', reachable: !!m.reachable,
      };
      if (m.type === 'push') { this.newMonitor.interval = '60000'; this.newMonitor.timeout = '10000'; }
      this.showCreateDialog = true;
    },

    resetForm() {
      this.newMonitor = {
        name: '', type: 'http', method: 'GET', target: '',
        interval: '60000', timeout: '10000', expected_status: '', allow_internal: false,
        enabled: true, fail_after: '', recover_after: '', repeat_every: '0',
        push_interval: '86400000', grace: '0',
      };
    },

    // Push monitors: the ping URL is Dash's own origin + the secret path,
    // revealed on request by GET /api/monitors/{id}/push-url (editors only).
    pushURL() {
      return this.pushPath ? (location.origin || '') + this.pushPath : '';
    },

    async revealPushURL(m) {
      try {
        const res = await rawFetch.get('/api/monitors/' + encodeURIComponent(m.id) + '/push-url');
        this.pushPath = res.path || '';
      } catch (e) {
        showToast(e.message || 'You need edit access to see the push URL', 'error');
      }
    },

    async copyPushURL() {
      try { await navigator.clipboard.writeText(this.pushURL()); showToast('Push URL copied', 'success'); }
      catch { showToast('Copy failed; select the URL instead', 'error'); }
    },

    policyText(m) {
      const push = m.type === 'push';
      const fail = m.fail_after || (push ? 1 : 3), rec = m.recover_after || (push ? 1 : 2);
      let text = push
        ? `Expected every ${this.formatInterval(m.interval)} (grace ${this.formatInterval(m.grace || 0)}). `
        : '';
      text += `Alerts after ${fail} consecutive failure${fail === 1 ? '' : 's'}, recovers after ${rec} pass${rec === 1 ? '' : 'es'}`;
      if (m.repeat_every) text += `, reminds every ${this.formatInterval(m.repeat_every)}`;
      if (m.app) text += `. Fleet monitor for ${m.app}${m.server ? ' on ' + m.server : ''}`;
      return text + '.';
    },

    // The dot is the CURRENT state: red while an incident is open or the
    // newest check failed, green when the newest check passed, grey when
    // paused or not checked yet. The 24h uptime stays as text beside it.
    monitorState(m) {
      if (m.enabled === false) return 'paused';
      if (this.openIncidents && this.openIncidents.includes(m.id)) return 'down';
      const c = m.last_check;
      if (!c) return 'unknown';
      return c.status === 'up' ? 'up' : 'down';
    },
    getMonitorDot(m) {
      return { up: 'green', down: 'red', paused: 'gray', unknown: 'gray' }[this.monitorState(m)];
    },
    monitorStateLabel(m) {
      const c = m.last_check;
      const when = c ? ' (checked ' + relTime(c.checked_at) + ')' : '';
      return { up: 'Up now', down: 'Down now', paused: 'Paused', unknown: 'Not checked yet' }[this.monitorState(m)] + (this.monitorState(m) === 'paused' ? '' : when);
    },

    // ── Alert delivery status (D08) ──
    // The outbox exposes the last delivery per monitor: state, attempts,
    // the exact last failure, and the next retry. A failed notification is
    // operationally silent without this — the monitor page is where it must
    // be visible.
    deliveryLabel(d) {
      if (!d) return '';
      if (d.status === 'dead_lettered') return 'delivery dead-lettered';
      if (d.status === 'pending') return d.attempts > 0 ? `delivery retrying (attempt ${d.attempts})` : 'delivery pending';
      return '';
    },

    // Only failure-ish states earn the warning chip; plain "delivered" is
    // history, not an alert.
    deliveryWarns(d) {
      return !!d && (d.status === 'dead_lettered' || (d.status === 'pending' && d.attempts > 0));
    },

    formatInterval(ns) {
      const ms = ns / 1000000;
      if (ms >= 86400000 && ms % 86400000 === 0) return (ms / 86400000) + 'd';
      if (ms >= 3600000 && ms % 3600000 === 0) return (ms / 3600000) + 'h';
      if (ms >= 60000) return (ms / 60000) + 'm';
      return (ms / 1000) + 's';
    },

    // Response times come from the API as Go time.Duration (nanoseconds); the
    // UI shows them in ms, so divide by 1e6 (they were previously shown raw,
    // i.e. ~1e6x too large).
    fmtMs(ns) {
      if (ns === null || ns === undefined || ns === '') return '--';
      return Math.round(ns / 1000000) + 'ms';
    },

    formatDate(d) { return relTime(d); },
  }));

  // ── Homepage ──
  Alpine.data('homepagePage', () => withAsyncLoad({
    items: [],
    loading: true,
    editing: false,
    showForm: false,
    editingItem: null,
    form: { name: '', url: '', description: '', color: '#3b82f6' },
    colors: ['#3b82f6','#10b981','#f59e0b','#ef4444','#8b5cf6','#ec4899','#06d4c4','#f97316'],
    _dragId: null,
    _dragOverId: null,
    _didDrag: false,
    _etag: '', // R13: concurrency token for the shared shortcut list

    // Header-only links (Settings > Links, Home off) stay out of the grid but
    // remain in `items` so persisting order doesn't drop them.
    get visibleItems() { return this.items.filter(i => !i.hidden); },

    async init() {
      await this.load();
    },

    async load() {
      try {
        const meta = {};
        const raw = (await api.get('/api/homepage', {_meta: meta})) || [];
        this._etag = meta.etag || '';
        this.items = raw.map(i => ({ ...i, _faviconFailed: false }));
        this.loadError = null;
        this.loadedAt = new Date().toISOString();
      } catch(e) {
        // D07: a failed load keeps any earlier shortcuts on screen (stale)
        // and never renders as "No shortcuts yet".
        this.loadError = `Could not load shortcuts: ${e.message}`;
      }
      this.loading = false;
    },

    faviconUrl(url) { return faviconCandidates(url)[0] || ''; },

    // Advance to the next candidate path before giving up on an icon. See
    // faviconCandidates.
    faviconError(item, el) {
      const list = faviconCandidates(item.url);
      const next = list[(list.indexOf(el.getAttribute('src')) + 1)] || '';
      if (next) { el.setAttribute('src', next); return; }
      item._faviconFailed = true;
    },

    iconLetters(name) {
      return name.trim().split(/\s+/).slice(0, 2).map(w => w[0].toUpperCase()).join('');
    },

    openAdd() {
      this.editingItem = null;
      this.form = { name: '', url: '', description: '', color: '#3b82f6' };
      this.showForm = true;
    },

    openEdit(item) {
      this.editingItem = item.id;
      this.form = { name: item.name, url: item.url, description: item.description || '', color: item.color || '#3b82f6' };
      this.showForm = true;
    },

    cancelForm() {
      this.showForm = false;
      this.editingItem = null;
    },

    async saveForm() {
      const name = this.form.name.trim();
      const url  = this.form.url.trim();
      if (!name || !url) { showToast('Name and URL are required', 'error'); return; }
      // Build the candidate FIRST and persist it before publishing locally —
      // the old path replaced the record with only the form's fields (dropping
      // pinned/hidden/icon/dark_icon metadata) and closed the form even when
      // the save had failed (A45).
      const candidate = this.items.map(item => ({ ...item }));
      if (this.editingItem) {
        const idx = candidate.findIndex(item => item.id === this.editingItem);
        if (idx < 0) { showToast('Shortcut no longer exists — reload', 'error'); return; }
        candidate[idx] = { ...candidate[idx], name, url, description: this.form.description.trim(), color: this.form.color, _faviconFailed: false };
      } else {
        candidate.push({ id: Math.random().toString(36).slice(2), name, url, description: this.form.description.trim(), color: this.form.color, _faviconFailed: false });
      }
      try {
        await this.persistList(candidate);
        this.items = candidate;
        this.showForm = false;
        this.editingItem = null;
      } catch (e) {
        showToast(e.message, 'error'); // form stays open, list unchanged
      }
    },

    async remove(id) {
      const before = this.items;
      this.items = this.items.filter(i => i.id !== id);
      try {
        await this.persistList(this.items);
      } catch (e) {
        if (e.status !== 412 && e.status !== 428) this.items = before; // deletion did not commit — undo the optimistic view
      }
    },

    // persistList is the single writer; persist() kept for the drag path.
    // R13: the save carries the ETag the list was loaded under; a 412 means
    // another editor changed it first — reload instead of overwriting.
    async persistList(list) {
      const clean = list.map(({ _faviconFailed, ...i }) => i);
      const meta = {};
      try {
        await api.put('/api/homepage', clean, {headers: {'If-Match': this._etag}, _meta: meta});
      } catch (e) {
        if (e.status === 412 || e.status === 428) {
          showToast('Shortcuts were changed by someone else — reloading', 'error');
          await this.init();
        }
        throw e;
      }
      this._etag = meta.etag || this._etag;
      window.dispatchEvent(new CustomEvent('teploy:links-changed'));
    },

    async persist() {
      try {
        await this.persistList(this.items);
      } catch(e) {
        showToast(e.message, 'error');
      }
    },

    dragStart(id, event) {
      this._dragId = id;
      this._didDrag = false;
      event.dataTransfer.effectAllowed = 'move';
    },

    dragOver(id, event) {
      event.preventDefault();
      event.dataTransfer.dropEffect = 'move';
      if (id === this._dragId) return;
      if (id === this._dragOverId) return;
      this._dragOverId = id;
      this._didDrag = true;
      const from = this.items.findIndex(i => i.id === this._dragId);
      const to   = this.items.findIndex(i => i.id === id);
      if (from === -1 || to === -1) return;
      const moved = this.items.splice(from, 1)[0];
      this.items.splice(to, 0, moved);
    },

    dragEnd() {
      const moved = this._didDrag;
      this._dragId = null;
      this._dragOverId = null;
      this._didDrag = false;
      if (moved) this.persist();
    },
  }));

  // ── Settings > Links ──
  // Table view over the same /api/homepage list the Home grid edits, plus the
  // pin flag that puts a link in the header. Home keeps drag-ordering; this is
  // the surface for adding a service and deciding whether it earns header space.
  Alpine.data('linksSettings', () => ({
    items: [],
    editingId: null,
    role: null, // null = auth disabled (no /api/auth/me route)
    _etag: '', // R13: concurrency token for the shared shortcut list
    // `home` is the inverse of the stored `hidden` flag: the form asks what to
    // show, the record stores the exception.
    form: { name: '', url: '', description: '', color: '#3b82f6', icon: '', home: true, pinned: false, dark_icon: false },

    async init() {
      // The API makes links editor-writable; with --no-auth it enforces nothing
      // and the Home grid edits freely, so match that rather than showing a
      // read-only table on an install that has no roles at all.
      this.role = await api.get('/api/auth/me').then(authRole).catch(() => null);
      try {
        const meta = {};
        const raw = (await api.get('/api/homepage', {_meta: meta})) || [];
        this._etag = meta.etag || '';
        this.items = raw.map(i => ({ ...i, _faviconFailed: false }));
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    canEdit() { return this.role === null || this.role === 'admin' || this.role === 'editor'; },

    faviconUrl(url) { return faviconCandidates(url)[0] || ''; },

    // Advance to the next candidate path before giving up on an icon. See
    // faviconCandidates.
    faviconError(item, el) {
      const list = faviconCandidates(item.url);
      const next = list[(list.indexOf(el.getAttribute('src')) + 1)] || '';
      if (next) { el.setAttribute('src', next); return; }
      item._faviconFailed = true;
    },

    iconLetters(name) {
      return name.trim().split(/\s+/).slice(0, 2).map(w => w[0].toUpperCase()).join('');
    },

    edit(item) {
      this.editingId = item.id;
      this.form = {
        name: item.name, url: item.url, description: item.description || '', color: item.color || '#3b82f6',
        icon: item.icon || '', home: !item.hidden, pinned: !!item.pinned, dark_icon: !!item.dark_icon,
      };
    },

    cancel() {
      this.editingId = null;
      this.form = { name: '', url: '', description: '', color: '#3b82f6', icon: '', home: true, pinned: false, dark_icon: false };
    },

    // Candidate-first commit (A52): a failed save keeps BOTH the edit draft
    // and the committed list intact — the old path mutated the list up front,
    // swallowed the persist error, and cleared the form as if it had saved.
    buildCandidate(fields) {
      const candidate = this.items.map(item => ({ ...item }));
      if (this.editingId) {
        const idx = candidate.findIndex(item => item.id === this.editingId);
        if (idx < 0) throw new Error('Shortcut no longer exists; reload');
        candidate[idx] = { ...candidate[idx], ...fields };
      } else {
        candidate.push({ id: randomID(), ...fields });
      }
      return candidate;
    },

    async persistCandidate(candidate) {
      const clean = candidate.map(({ _faviconFailed, ...i }) => i);
      const meta = {};
      try {
        await api.put('/api/homepage', clean, {headers: {'If-Match': this._etag}, _meta: meta});
      } catch (e) {
        // R13: the list changed underneath this editor — reload rather than
        // overwrite, then surface the original conflict.
        if (e.status === 412 || e.status === 428) {
          const role = this.role;
          await this.init();
          this.role = role;
          showToast('Shortcuts were changed by someone else — list reloaded, retry your edit', 'error');
        }
        throw e;
      }
      this._etag = meta.etag || this._etag;
      this.items = candidate;
      window.dispatchEvent(new CustomEvent('teploy:links-changed'));
    },

    async save() {
      const name = this.form.name.trim();
      const url = this.form.url.trim();
      if (!name || !url) { showToast('Name and URL are required', 'error'); return; }
      const fields = {
        name, url,
        description: this.form.description.trim(),
        color: this.form.color,
        icon: this.form.icon.trim(),
        hidden: !this.form.home,
        pinned: this.form.pinned,
        dark_icon: this.form.dark_icon,
        _faviconFailed: false,
      };
      try {
        const candidate = this.buildCandidate(fields);
        await this.persistCandidate(candidate);
        this.cancel();
      } catch (e) {
        showToast(e.message, 'error');
      }
    },

    async toggle(item, field) {
      const before = item[field];
      item[field] = !before;
      try {
        await this.persistCandidate(this.items);
      } catch (e) {
        item[field] = before; // not committed — undo the optimistic toggle
        showToast(e.message, 'error');
      }
    },

    async remove(id) {
      const before = this.items;
      const candidate = this.items.filter(i => i.id !== id);
      try {
        await this.persistCandidate(candidate);
        if (this.editingId === id) this.cancel();
      } catch (e) {
        if (e.status !== 412 && e.status !== 428) this.items = before;
        showToast(e.message, 'error');
      }
    },
  }));
});
