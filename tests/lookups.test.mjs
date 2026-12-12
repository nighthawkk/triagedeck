import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BUILTIN_PROVIDERS,
  isSafeHttpUrl,
  validateCustomProvider,
  buildLookupUrl,
  getProvidersForIoc,
} from '../extension/src/core/lookups.js';

test('isSafeHttpUrl rejects javascript, data, file, and chrome URLs', () => {
  assert.equal(isSafeHttpUrl('https://virustotal.com/gui/ip-address/1.1.1.1'), true);
  assert.equal(isSafeHttpUrl('http://localhost:8000/search?q=1.1.1.1'), true);
  assert.equal(isSafeHttpUrl('javascript:alert(1)'), false);
  assert.equal(isSafeHttpUrl('data:text/html,<script>alert(1)</script>'), false);
  assert.equal(isSafeHttpUrl('chrome://settings'), false);
  assert.equal(isSafeHttpUrl('file:///etc/passwd'), false);
});

test('validateCustomProvider validates template placeholder and scheme', () => {
  assert.equal(validateCustomProvider({ name: '', template: 'https://x.com/{encoded}' }).ok, false);
  assert.equal(validateCustomProvider({ name: 'Bad', template: 'https://x.com/static' }).ok, false);
  assert.equal(validateCustomProvider({ name: 'XSS', template: 'javascript:alert({encoded})' }).ok, false);

  const ok = validateCustomProvider({ name: 'Internal Splunk', template: 'https://splunk.corp/search?q={encoded}' });
  assert.equal(ok.ok, true);
  assert.equal(ok.provider.custom, true);
});

test('buildLookupUrl generates valid VirusTotal, NVD, and custom lookup URLs', () => {
  const vt = BUILTIN_PROVIDERS.find((p) => p.id === 'virustotal');
  assert.equal(
    buildLookupUrl(vt, { type: 'ipv4', value: '8.8.8.8' }),
    'https://www.virustotal.com/gui/ip-address/8.8.8.8'
  );
  assert.equal(
    buildLookupUrl(vt, { type: 'url', value: 'https://evil.com/a?x=1' }),
    'https://www.virustotal.com/gui/search/https%3A%2F%2Fevil.com%2Fa%3Fx%3D1'
  );

  const nvd = BUILTIN_PROVIDERS.find((p) => p.id === 'nvd');
  assert.equal(
    buildLookupUrl(nvd, { type: 'cve', value: 'CVE-2026-1001' }),
    'https://nvd.nist.gov/vuln/detail/CVE-2026-1001'
  );
  assert.equal(buildLookupUrl(nvd, { type: 'ipv4', value: '1.1.1.1' }), null);
});

test('getProvidersForIoc flags Pro providers as locked when not Pro', () => {
  const freeList = getProvidersForIoc('ipv4', { isPro: false });
  const vt = freeList.find((p) => p.id === 'virustotal');
  const gn = freeList.find((p) => p.id === 'greynoise');
  assert.equal(vt.locked, false);
  assert.equal(gn.locked, true);

  const proList = getProvidersForIoc('ipv4', { isPro: true });
  assert.equal(proList.find((p) => p.id === 'greynoise').locked, false);
});
