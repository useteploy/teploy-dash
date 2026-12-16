import {test} from 'node:test';
import assert from 'node:assert/strict';
import {harness} from './identity_harness.mjs';

// Audit D-1 (2026-12): URLs another system supplies (a sibling's discovery
// doc, a TEPLOY_NAV_* env var) are bound to href only through safeHttpURL,
// which admits absolute http(s) URLs and nothing else.

test('safeHttpURL admits absolute http(s) only', () => {
  harness('/');
  const safe = globalThis.window.safeHttpURL;
  assert.equal(typeof safe, 'function');
  for (const bad of ['javascript:alert(1)', 'JavaScript:alert(1)', ' javascript:alert(1)', 'java\tscript:alert(1)',
    'data:text/html,<script>alert(1)</script>', 'vbscript:x', '/relative', '//evil.example/x',
    'https://user:pass@evil.example/', '', null, undefined, 42]) {
    assert.equal(safe(bad), null, `accepted ${JSON.stringify(bad)}`);
  }
  assert.equal(safe('https://observe.example.org'), 'https://observe.example.org/');
  assert.equal(safe('http://10.0.0.5:3000/x?y#z'), 'http://10.0.0.5:3000/x?y#z');
});

test('discovery-sourced links bind href through safeHttpURL', () => {
  const html = harness('/').readHTML();
  // Product switcher: an entry without a safe URL is not even listed.
  assert.ok(html.includes('get siblings(){ return this.apps.filter(a=>safeHttpURL(a.url)) }'));
  assert.ok(html.includes('<a class="ps-item" :href="safeHttpURL(a.url)"'));
  assert.ok(!html.includes(':href="a.url"'));
  // Observe connection and siblings page.
  assert.ok(html.includes(':href="safeHttpURL(observeConnection.dashboard_url)"'));
  assert.ok(!html.includes(':href="observeConnection.dashboard_url"'));
  assert.ok(html.includes(':href="c.doc ? safeHttpURL(c.doc.dashboard_url) : null"'));
  assert.ok(html.includes(':href="safeHttpURL(c.base_url)"'));
});
