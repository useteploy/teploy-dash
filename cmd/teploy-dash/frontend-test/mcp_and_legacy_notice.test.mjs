import { test } from 'node:test';
import assert from 'node:assert/strict';
import { harness, response } from './identity_harness.mjs';

function memoryStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => { map.set(k, String(v)); },
    removeItem: (k) => { map.delete(k); },
  };
}

test('Settings MCP UI: mint form sends optional expiry and server/app scope, and labels existing tokens as "no expiry"', async () => {
  const h = harness('/settings?tab=mcp');
  const html = h.readHTML();
  assert.ok(html.includes('id="mcp-token-expiry"'), 'MCP form must have expiry control');
  assert.ok(html.includes('id="mcp-token-servers"'), 'MCP form must have server scope input');
  assert.ok(html.includes('id="mcp-token-apps"'), 'MCP form must have app scope input');
  assert.ok(html.includes('formatMcpExpiry(t)'), 'MCP token table must render expiry label');
  assert.ok(html.includes('formatMcpScope(t)'), 'MCP token table must render scope label');

  const page = h.page('settingsPage');
  h.respond((url, options) => {
    if (url === '/api/mcp-tokens' && options.method === 'POST') {
      return response({ id: 'tok1', name: options.body.name, token: 'tpd_once_only' });
    }
    if (url === '/api/mcp-tokens') {
      return response([
        { id: 'old', name: 'legacy-ci', read_only: false, created_at: '2026-01-01T00:00:00Z', expired: false },
        { id: 'exp', name: 'expired-bot', read_only: true, created_at: '2026-01-01T00:00:00Z', expires_at: '2026-01-02T00:00:00Z', expired: true },
        { id: 'scoped', name: 'deploy-bot', read_only: false, created_at: '2026-12-01T00:00:00Z', expires_at: '2099-01-01T00:00:00Z', expired: false, servers: ['staging'], apps: ['prod/web'] },
      ]);
    }
    return response([]);
  });

  // 1) Plain mint: omits expiry/servers/apps.
  page.newMcpToken.name = 'plain-bot';
  await page.createMcpToken();
  const plainBody = h.requests.filter((r) => r.url === '/api/mcp-tokens' && r.method === 'POST').at(-1).body;
  assert.deepEqual(plainBody, { name: 'plain-bot', read_only: false });
  assert.equal(page.createdMcpToken, 'tpd_once_only');

  // 2) Scoped + expiring mint: sends expires_in, servers, and apps arrays, then resets form.
  page.newMcpToken = { name: 'deploy-bot', readOnly: 'false', expiresIn: '30d', servers: 'staging, dev', apps: 'prod/web\nprod/api' };
  await page.createMcpToken();
  const scopedBody = h.requests.filter((r) => r.url === '/api/mcp-tokens' && r.method === 'POST').at(-1).body;
  assert.deepEqual(scopedBody, {
    name: 'deploy-bot',
    read_only: false,
    expires_in: '30d',
    servers: ['staging', 'dev'],
    apps: ['prod/web', 'prod/api'],
  });
  assert.equal(page.newMcpToken.name, '');
  assert.equal(page.newMcpToken.expiresIn, '');
  assert.equal(page.newMcpToken.servers, '');
  assert.equal(page.newMcpToken.apps, '');

  // 3) Expiry and scope labels in the list.
  const [legacy, expired, scoped] = page.mcpTokens;
  assert.equal(page.formatMcpExpiry(legacy), 'no expiry');
  assert.equal(page.formatMcpExpiry(expired), 'expired');
  const futureLabel = page.formatMcpExpiry(scoped);
  assert.ok(futureLabel && futureLabel !== 'no expiry' && futureLabel !== 'expired', `unexpected future expiry label: ${futureLabel}`);

  assert.equal(page.formatMcpScope(legacy), 'all servers');
  const scopedLabel = page.formatMcpScope(scoped);
  assert.ok(scopedLabel.includes('staging') && scopedLabel.includes('prod/web'), `unexpected scope label: ${scopedLabel}`);
});

test('Settings legacy reveal.secrets notice: shown only when legacy accounts hold reveal.secrets and only to admins, dismissible, never auto-narrows', async () => {
  const h = harness('/settings');
  const html = h.readHTML();
  assert.ok(html.includes('showLegacySecretsNotice()'), 'Settings markup must render legacy reveal.secrets notice');
  assert.ok(html.includes('dismissLegacySecretsNotice()'), 'Notice must be dismissible');
  assert.ok(html.includes('narrowToPreset(u.username)'), 'Notice must link to narrow-to-preset');

  const storage = memoryStorage();
  globalThis.localStorage = storage;

  // Scenario 1: Admin with legacy viewer and legacy editor holding reveal.secrets,
  // plus a legacy admin (whose preset already includes reveal.secrets) and a preset viewer.
  let currentUsers = [
    { username: 'root', role: 'admin', capability_profile: 'legacy', capabilities: ['administer.credentials', 'administer.users', 'execute.deploy', 'execute.mutate', 'restore.data', 'reveal.secrets', 'view.logs', 'view.metadata'] },
    { username: 'oldviewer', role: 'viewer', capability_profile: 'legacy', capabilities: ['reveal.secrets', 'view.logs', 'view.metadata'] },
    { username: 'oldeditor', role: 'editor', capability_profile: 'legacy', capabilities: ['execute.deploy', 'execute.mutate', 'restore.data', 'reveal.secrets', 'view.logs', 'view.metadata'] },
    { username: 'newviewer', role: 'viewer', capability_profile: 'preset', capabilities: ['view.metadata'] },
  ];
  h.respond((url, options) => {
    if (url === '/api/auth/me') return response({ mode: 'local', user: { username: 'root', role: 'admin' } });
    if (url === '/api/users' && (!options.method || options.method === 'GET')) return response(currentUsers);
    if (url.endsWith('/narrow-to-preset') && options.method === 'POST') {
      const name = decodeURIComponent(url.split('/')[3]);
      currentUsers = currentUsers.map((u) => (u.username === name ? { ...u, capability_profile: 'preset', capabilities: ['view.metadata'] } : u));
      return response({ ok: true });
    }
    return response(url === '/api/config/servers' ? {} : []);
  });

  const adminPage = h.page('settingsPage');
  await adminPage.loadAll();

  // Must NEVER call narrow-to-preset automatically on load.
  assert.equal(h.requests.filter((r) => r.url.includes('narrow-to-preset')).length, 0);
  assert.deepEqual(adminPage.legacySecretsAccounts().map((u) => u.username), ['oldviewer', 'oldeditor']);
  assert.equal(adminPage.showLegacySecretsNotice(), true);

  // Dismissing hides the notice and remembers the fingerprint across reload.
  adminPage.dismissLegacySecretsNotice();
  assert.equal(adminPage.showLegacySecretsNotice(), false);

  const reloadedAdmin = h.page('settingsPage');
  await reloadedAdmin.loadAll();
  assert.equal(reloadedAdmin.showLegacySecretsNotice(), false, 'dismissed notice should stay hidden for the same accounts');

  // If another legacy account appears, the notice re-surfaces.
  currentUsers = [
    ...currentUsers,
    { username: 'anotherlegacy', role: 'viewer', capability_profile: 'legacy', capabilities: ['reveal.secrets', 'view.logs', 'view.metadata'] },
  ];
  const resurfacedAdmin = h.page('settingsPage');
  await resurfacedAdmin.loadAll();
  assert.equal(resurfacedAdmin.showLegacySecretsNotice(), true, 'notice must reappear when the affected legacy accounts change');

  // Narrowing each affected account explicitly via narrowToPreset clears the notice.
  globalThis.confirm = () => true;
  for (const name of ['oldviewer', 'oldeditor', 'anotherlegacy']) {
    await resurfacedAdmin.narrowToPreset(name);
  }
  assert.equal(resurfacedAdmin.legacySecretsAccounts().length, 0);
  assert.equal(resurfacedAdmin.showLegacySecretsNotice(), false, 'notice must vanish once only preset accounts and legacy admin remain');
});

test('Settings legacy reveal.secrets notice: never shown to non-admins or when no legacy non-admin holds reveal.secrets', async () => {
  // Non-admins (editor and viewer) must neither fetch /api/users nor see the notice.
  for (const role of ['viewer', 'editor']) {
    const h = harness('/settings');
    globalThis.localStorage = memoryStorage();
    h.respond((url) => {
      if (url === '/api/auth/me') return response({ mode: 'local', user: { username: role, role } });
      return response([]);
    });
    const page = h.page('settingsPage');
    await page.loadAll();
    assert.equal(h.requests.filter((r) => r.url === '/api/users').length, 0, `${role} must not fetch /api/users`);
    // Defense in depth: even if users were populated in state, non-admin never sees the notice.
    page.users = [{ username: 'oldviewer', role: 'viewer', capability_profile: 'legacy', capabilities: ['reveal.secrets', 'view.metadata'] }];
    assert.equal(page.showLegacySecretsNotice(), false, `${role} must never see legacy secrets notice`);
  }

  // Admin when all accounts are preset (or custom, or legacy admin only): notice hidden.
  const h2 = harness('/settings');
  globalThis.localStorage = memoryStorage();
  h2.respond((url) => {
    if (url === '/api/auth/me') return response({ mode: 'local', user: { username: 'admin', role: 'admin' } });
    if (url === '/api/users') {
      return response([
        { username: 'admin', role: 'admin', capability_profile: 'legacy', capabilities: ['reveal.secrets', 'administer.users'] },
        { username: 'viewer', role: 'viewer', capability_profile: 'preset', capabilities: ['view.metadata'] },
        { username: 'custom-sec', role: 'viewer', capability_profile: 'custom', capabilities: ['view.metadata', 'reveal.secrets'] },
      ]);
    }
    return response(url === '/api/config/servers' ? {} : []);
  });
  const adminPage = h2.page('settingsPage');
  await adminPage.loadAll();
  assert.equal(adminPage.showLegacySecretsNotice(), false, 'notice must not show when no non-admin legacy account holds reveal.secrets');

  // Auth disabled mode: /api/users fails, users is empty, notice hidden.
  const h3 = harness('/settings');
  globalThis.localStorage = memoryStorage();
  h3.respond((url) => {
    if (url === '/api/auth/me') return response({ mode: 'disabled', user: null });
    if (url === '/api/users') return response({ error: 'authentication is disabled' }, { raw: true, status: 400 });
    return response(url === '/api/config/servers' ? {} : []);
  });
  const noAuthPage = h3.page('settingsPage');
  await noAuthPage.loadAll();
  assert.equal(noAuthPage.showLegacySecretsNotice(), false);
});
