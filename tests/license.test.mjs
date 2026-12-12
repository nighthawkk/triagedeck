import test from 'node:test';
import assert from 'node:assert/strict';
import { CONFIG } from '../extension/src/core/config.js';
import {
  activateLicense,
  validateLicense,
  deactivateLicense,
  isProActive,
  getEffectiveLimits,
  LICENSE_STORAGE_KEY,
} from '../extension/src/core/license.js';

function createMemoryStorage() {
  const store = new Map();
  return {
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async set(key, value) {
      store.set(key, value);
    },
    async remove(key) {
      store.delete(key);
    },
  };
}

const TEST_CONFIG = {
  ...CONFIG,
  FREE_LAUNCH_MODE: false,
  POLAR_ORGANIZATION_ID: 'org_123',
  POLAR_BENEFIT_ID: 'ben_456',
};

test('activateLicense activates via Polar endpoint and caches granted state', async () => {
  const storage = createMemoryStorage();
  let calledUrl = '';

  const mockFetch = async (url) => {
    calledUrl = url;
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          id: 'act_999',
          license_key_id: 'lk_1',
          license_key: {
            key: 'TD-ABCD-1234-EFGH',
            display_key: 'TD-****-EFGH',
            status: 'granted',
            benefit_id: 'ben_456',
            expires_at: null,
          },
        };
      },
    };
  };

  const res = await activateLicense('TD-ABCD-1234-EFGH', {
    config: TEST_CONFIG,
    fetchImpl: mockFetch,
    storage,
  });

  assert.equal(res.ok, true);
  assert.equal(res.isPro, true);
  assert.equal(calledUrl, 'https://api.polar.sh/v1/customer-portal/license-keys/activate');

  const stored = await storage.get(LICENSE_STORAGE_KEY);
  assert.equal(stored.activationId, 'act_999');
  assert.equal(stored.status, 'granted');
});

test('activateLicense falls back to /validate when Polar returns 403 for unlimited activations', async () => {
  const storage = createMemoryStorage();
  const calls = [];

  const mockFetch = async (url) => {
    calls.push(url);
    if (url.endsWith('/activate')) {
      return {
        ok: false,
        status: 403,
        async json() {
          return { detail: 'License key activation is not enabled for this benefit' };
        },
      };
    }
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          key: 'TD-NO-ACT-LIMIT',
          status: 'granted',
          benefit_id: 'ben_456',
          expires_at: null,
        };
      },
    };
  };

  const res = await activateLicense('TD-NO-ACT-LIMIT', {
    config: TEST_CONFIG,
    fetchImpl: mockFetch,
    storage,
  });

  assert.equal(res.ok, true);
  assert.equal(res.isPro, true);
  assert.equal(calls.length, 2);
  assert.ok(calls[1].endsWith('/validate'));
});

test('validateLicense honors 7-day cache, offline grace, and 404 revocation', async () => {
  const storage = createMemoryStorage();
  const now = 1_700_000_000_000;
  await storage.set(LICENSE_STORAGE_KEY, {
    key: 'TD-KEY',
    status: 'granted',
    benefitId: 'ben_456',
    activationId: 'act_1',
    validatedAt: now - 1000,
  });

  // Within 7-day cache -> no fetch call needed
  let fetchCalled = false;
  const cached = await validateLicense({
    config: TEST_CONFIG,
    storage,
    nowMs: now,
    fetchImpl: async () => {
      fetchCalled = true;
      return {};
    },
  });
  assert.equal(cached.isPro, true);
  assert.equal(cached.cached, true);
  assert.equal(fetchCalled, false);

  // Forced validation when offline -> offlineGrace keeps Pro active
  const offline = await validateLicense({
    config: TEST_CONFIG,
    storage,
    force: true,
    nowMs: now,
    fetchImpl: async () => {
      throw new Error('Network down');
    },
  });
  assert.equal(offline.isPro, true);
  assert.equal(offline.offlineGrace, true);

  // Forced validation with 404 -> revokes license
  const revoked = await validateLicense({
    config: TEST_CONFIG,
    storage,
    force: true,
    nowMs: now,
    fetchImpl: async () => ({
      ok: false,
      status: 404,
      async json() {
        return { detail: 'License key revoked' };
      },
    }),
  });
  assert.equal(revoked.isPro, false);
  assert.equal(revoked.revoked, true);
  assert.equal(await storage.get(LICENSE_STORAGE_KEY), null);
});

test('deactivateLicense calls Polar /deactivate and removes local record', async () => {
  const storage = createMemoryStorage();
  await storage.set(LICENSE_STORAGE_KEY, {
    key: 'TD-KEY',
    status: 'granted',
    activationId: 'act_777',
  });

  let deactivated = false;
  await deactivateLicense({
    config: TEST_CONFIG,
    storage,
    fetchImpl: async (url) => {
      if (url.endsWith('/deactivate')) deactivated = true;
      return { ok: true, status: 204 };
    },
  });

  assert.equal(deactivated, true);
  assert.equal(await storage.get(LICENSE_STORAGE_KEY), null);
});

test('isProActive allows Local Dev Preview only when POLAR_ORGANIZATION_ID is empty and FREE_LAUNCH_MODE is false', () => {
  assert.equal(isProActive({ devPreviewPro: true }, { ...CONFIG, FREE_LAUNCH_MODE: false, POLAR_ORGANIZATION_ID: '' }), true);
  assert.equal(isProActive({ devPreviewPro: true }, TEST_CONFIG), false);
});

test('FREE_LAUNCH_MODE enables all Pro features and limits regardless of license state', () => {
  const freeLaunchConfig = { ...CONFIG, FREE_LAUNCH_MODE: true, POLAR_ORGANIZATION_ID: '' };
  assert.equal(isProActive({}, freeLaunchConfig), true);
  assert.equal(getEffectiveLimits({}, freeLaunchConfig), CONFIG.PRO_LIMITS);
});
