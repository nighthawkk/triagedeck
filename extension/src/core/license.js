/**
 * Polar.sh Customer Portal License Key client + 7-day offline cache + dev preview gate.
 * Uses Polar's unauthenticated public endpoints (no secret OAT shipped in extension).
 */

import { CONFIG } from './config.js';

export const LICENSE_STORAGE_KEY = 'triagedeck_license';
export const DEV_PREVIEW_STORAGE_KEY = 'triagedeck_dev_preview_pro';

function normalizeLicenseRecord(data, fallbackKey) {
  const keyObj = data?.license_key || data || {};
  const activationId = data?.id && data?.license_key_id
    ? data.id
    : (data?.activation?.id || data?.instance?.id || null);

  return {
    key: String(keyObj.key || fallbackKey || '').trim(),
    displayKey: keyObj.display_key || maskKey(keyObj.key || fallbackKey || ''),
    status: keyObj.status || data?.status || 'unknown',
    activationId,
    benefitId: keyObj.benefit_id || data?.benefit_id || null,
    expiresAt: keyObj.expires_at || data?.expires_at || null,
    validatedAt: Date.now(),
  };
}

function maskKey(key) {
  const clean = String(key || '').trim();
  if (clean.length <= 8) return clean;
  return `${clean.slice(0, 4)}••••${clean.slice(-4)}`;
}

function isRecordCurrentlyValid(record, config, nowMs = Date.now()) {
  if (!record || record.status !== 'granted') return false;
  if (config.POLAR_BENEFIT_ID && record.benefitId && record.benefitId !== config.POLAR_BENEFIT_ID) {
    return false;
  }
  if (record.expiresAt) {
    const expMs = Date.parse(record.expiresAt);
    if (Number.isFinite(expMs) && expMs <= nowMs) return false;
  }
  return true;
}

export function isProActive(state, config = CONFIG, nowMs = Date.now()) {
  if (config?.FREE_LAUNCH_MODE === true) {
    return true;
  }
  if (!config.POLAR_ORGANIZATION_ID && state?.devPreviewPro === true) {
    return true;
  }
  return isRecordCurrentlyValid(state?.license, config, nowMs);
}

export function getEffectiveLimits(state, config = CONFIG, nowMs = Date.now()) {
  return isProActive(state, config, nowMs) ? config.PRO_LIMITS : config.FREE_LIMITS;
}

async function polarPost(path, body, { config = CONFIG, fetchImpl = fetch } = {}) {
  const url = `${config.POLAR_API_BASE}${path}`;
  const res = await fetchImpl(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Polar-Version': config.POLAR_API_VERSION,
    },
    body: JSON.stringify(body),
  });

  let data = null;
  if (res.status !== 204) {
    try {
      data = await res.json();
    } catch {
      data = null;
    }
  }
  return { status: res.status, ok: res.ok, data };
}

/**
 * Activate a Polar.sh license key (automatically falls back to /validate when activation limits are off).
 */
export async function activateLicense(rawKey, { config = CONFIG, fetchImpl = fetch, storage, label = 'TriageDeck Chrome' } = {}) {
  const key = String(rawKey ?? '').trim();
  if (!key) {
    return { ok: false, isPro: false, error: 'Please enter a license key.' };
  }
  if (!config.POLAR_ORGANIZATION_ID) {
    return {
      ok: false,
      isPro: false,
      error: 'Store organization ID is not configured yet. Use Local Dev Preview in Settings to test Pro.',
    };
  }

  let res;
  try {
    res = await polarPost(
      '/customer-portal/license-keys/activate',
      {
        key,
        organization_id: config.POLAR_ORGANIZATION_ID,
        label,
      },
      { config, fetchImpl }
    );
  } catch (err) {
    return {
      ok: false,
      isPro: false,
      error: `Network error contacting license server: ${err?.message || 'offline'}`,
    };
  }

  // Per Polar docs: HTTP 403 may mean the benefit has no activation limit configured; validate directly instead.
  if (res.status === 403) {
    const detail = String(res.data?.detail || '').toLowerCase();
    const isLimitDisabled = !detail.includes('limit') && !detail.includes('revoked') && !detail.includes('expired') && !detail.includes('disabled');
    if (isLimitDisabled || detail.includes('activation') && detail.includes('not')) {
      const valPayload = {
        key,
        organization_id: config.POLAR_ORGANIZATION_ID,
        ...(config.POLAR_BENEFIT_ID ? { benefit_id: config.POLAR_BENEFIT_ID } : {}),
      };
      try {
        res = await polarPost('/customer-portal/license-keys/validate', valPayload, { config, fetchImpl });
      } catch (err) {
        return { ok: false, isPro: false, error: `Network error: ${err?.message || 'offline'}` };
      }
    }
  }

  if (!res.ok) {
    const msg = res.data?.detail || res.data?.error || `License check failed (HTTP ${res.status})`;
    return { ok: false, isPro: false, error: typeof msg === 'string' ? msg : 'Invalid or exhausted license key.' };
  }

  const record = normalizeLicenseRecord(res.data, key);
  if (!isRecordCurrentlyValid(record, config)) {
    return {
      ok: false,
      isPro: false,
      error: record.benefitId && config.POLAR_BENEFIT_ID && record.benefitId !== config.POLAR_BENEFIT_ID
        ? 'This license key belongs to a different product.'
        : `License key status is "${record.status}" or expired.`,
    };
  }

  if (storage) {
    await storage.set(LICENSE_STORAGE_KEY, record);
  }

  return { ok: true, isPro: true, license: record };
}

/**
 * Validate a cached license key. Honors 7-day TTL and offline grace on network failure.
 */
export async function validateLicense({ config = CONFIG, fetchImpl = fetch, storage, force = false, nowMs = Date.now() } = {}) {
  const existing = storage ? await storage.get(LICENSE_STORAGE_KEY) : null;
  if (!existing || !existing.key) {
    return { ok: false, isPro: false, license: null };
  }

  if (!config.POLAR_ORGANIZATION_ID) {
    return { ok: false, isPro: false, license: null };
  }

  const age = nowMs - (existing.validatedAt || 0);
  if (!force && isRecordCurrentlyValid(existing, config, nowMs) && age < config.LICENSE_REVALIDATE_MS) {
    return { ok: true, isPro: true, cached: true, license: existing };
  }

  const body = {
    key: existing.key,
    organization_id: config.POLAR_ORGANIZATION_ID,
    ...(existing.activationId ? { activation_id: existing.activationId } : {}),
    ...(config.POLAR_BENEFIT_ID ? { benefit_id: config.POLAR_BENEFIT_ID } : {}),
  };

  let res;
  try {
    res = await polarPost('/customer-portal/license-keys/validate', body, { config, fetchImpl });
  } catch {
    // Offline grace: do not lock out paying analysts during air-gapped or offline triage
    const validLocally = isRecordCurrentlyValid(existing, config, nowMs);
    return { ok: validLocally, isPro: validLocally, offlineGrace: true, license: existing };
  }

  if (!res.ok) {
    // 404 = unknown/revoked/disabled/expired per Polar docs
    if (storage) {
      await storage.remove(LICENSE_STORAGE_KEY);
    }
    return {
      ok: false,
      isPro: false,
      revoked: true,
      license: null,
      error: res.data?.detail || 'License is no longer active.',
    };
  }

  const updated = normalizeLicenseRecord(res.data, existing.key);
  updated.activationId = updated.activationId || existing.activationId || null;

  if (!isRecordCurrentlyValid(updated, config, nowMs)) {
    if (storage) {
      await storage.remove(LICENSE_STORAGE_KEY);
    }
    return { ok: false, isPro: false, revoked: true, license: null, error: 'License expired or revoked.' };
  }

  if (storage) {
    await storage.set(LICENSE_STORAGE_KEY, updated);
  }
  return { ok: true, isPro: true, cached: false, license: updated };
}

/**
 * Deactivate this browser installation (freeing an activation slot if used) and clear local license state.
 */
export async function deactivateLicense({ config = CONFIG, fetchImpl = fetch, storage } = {}) {
  const existing = storage ? await storage.get(LICENSE_STORAGE_KEY) : null;
  if (existing?.key && existing?.activationId && config.POLAR_ORGANIZATION_ID) {
    try {
      await polarPost(
        '/customer-portal/license-keys/deactivate',
        {
          key: existing.key,
          organization_id: config.POLAR_ORGANIZATION_ID,
          activation_id: existing.activationId,
        },
        { config, fetchImpl }
      );
    } catch {
      // Clear local license state even if offline
    }
  }
  if (storage) {
    await storage.remove(LICENSE_STORAGE_KEY);
  }
  return { ok: true, isPro: false };
}
