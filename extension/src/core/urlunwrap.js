/**
 * Offline security-gateway URL unwrapper:
 * Microsoft Defender Safe Links, Proofpoint URL Defense (v2 & v3),
 * Google redirects, Cisco/Barracuda/generic click redirectors.
 */

import { isSafeHttpUrl } from './lookups.js';

function decodeProofpointV2(encoded) {
  // Proofpoint v2 replaces '%' with '-' and '/' with '_'
  const restored = String(encoded || '')
    .replace(/-/g, '%')
    .replace(/_/g, '/');
  try {
    return decodeURIComponent(restored);
  } catch {
    return restored;
  }
}

function decodeProofpointV3(urlObj) {
  // Format: https://urldefense.com/v3/__https://evil.com/path__;!!org!hash$
  const full = urlObj.href;
  const match = full.match(/\/v3\/__(.+?)__;/i);
  if (!match) return null;
  let inner = match[1];
  // Proofpoint v3 sometimes leaves encoded chars or ** escapes; decode safely if percent-encoded
  if (/%[0-9a-fA-F]{2}/.test(inner) && /^https?%3A/i.test(inner)) {
    try {
      inner = decodeURIComponent(inner);
    } catch {
      // keep raw
    }
  }
  return inner;
}

function unwrapSingleLayer(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return null;
  }

  const host = parsed.hostname.toLowerCase();
  const path = parsed.pathname.toLowerCase();

  // 1. Microsoft Defender / O365 Safe Links
  if (host.endsWith('safelinks.protection.outlook.com') || host.endsWith('safelinks.protection.office365.us')) {
    const target = parsed.searchParams.get('url');
    if (target && isSafeHttpUrl(target)) {
      return { provider: 'Microsoft Safe Links', url: target };
    }
  }

  // 2. Proofpoint URL Defense v2 / v1
  if (host === 'urldefense.proofpoint.com' && (path.startsWith('/v2/url') || path.startsWith('/v1/url'))) {
    const u = parsed.searchParams.get('u');
    if (u) {
      const target = decodeProofpointV2(u);
      if (isSafeHttpUrl(target)) {
        return { provider: 'Proofpoint URL Defense v2', url: target };
      }
    }
  }

  // 3. Proofpoint URL Defense v3
  if ((host === 'urldefense.com' || host.endsWith('.urldefense.com')) && path.startsWith('/v3/')) {
    const target = decodeProofpointV3(parsed);
    if (target && isSafeHttpUrl(target)) {
      return { provider: 'Proofpoint URL Defense v3', url: target };
    }
  }

  // 4. Google Redirector
  if ((host === 'www.google.com' || host === 'google.com') && path === '/url') {
    const target = parsed.searchParams.get('q') || parsed.searchParams.get('url');
    if (target && isSafeHttpUrl(target)) {
      return { provider: 'Google Redirect', url: target };
    }
  }

  // 5. Cisco / Barracuda / Mimecast / generic redirect wrappers
  const knownRedirector =
    host.includes('secure-web.cisco.com') ||
    host.includes('linkprotect.cudasvc.com') ||
    host.includes('mimecastprotect.com') ||
    host.includes('safelinks') ||
    path.includes('/redirect') ||
    path.includes('/click');

  for (const paramName of ['url', 'u', 'target', 'dest', 'destination', 'redirect', 'redirect_url', 'next']) {
    const val = parsed.searchParams.get(paramName);
    if (!val) continue;
    let candidate = val.trim();
    if (/^https?%3a/i.test(candidate)) {
      try {
        candidate = decodeURIComponent(candidate);
      } catch {
        // ignore
      }
    }
    if (isSafeHttpUrl(candidate) && (knownRedirector || candidate !== rawUrl)) {
      let provider = 'URL Redirector';
      if (host.includes('cisco.com')) provider = 'Cisco Secure Web';
      else if (host.includes('cudasvc.com')) provider = 'Barracuda LinkProtect';
      else if (host.includes('mimecast')) provider = 'Mimecast URL Protect';
      return { provider, url: candidate };
    }
  }

  return null;
}

/**
 * Recursively unwrap wrapped security-gateway URLs (up to 3 layers).
 */
export function unwrapSecurityUrl(rawUrl, maxDepth = 3) {
  const original = String(rawUrl ?? '').trim();
  if (!isSafeHttpUrl(original)) {
    return { wrapped: false, original, unwrapped: original, provider: null, layers: [] };
  }

  let current = original;
  const layers = [];

  for (let i = 0; i < maxDepth; i += 1) {
    const next = unwrapSingleLayer(current);
    if (!next || next.url === current || !isSafeHttpUrl(next.url)) break;
    layers.push(next);
    current = next.url;
  }

  return {
    wrapped: layers.length > 0,
    original,
    unwrapped: current,
    provider: layers.length > 0 ? layers.map((l) => l.provider).join(' → ') : null,
    layers,
  };
}

/**
 * Scan raw text for wrapped URLs and return unwrapped destination details.
 */
export function unwrapAllUrlsInText(text) {
  const urlRegex = /\bhttps?:\/\/[^\s<>"'`]+/gi;
  const seen = new Set();
  const urls = [];

  for (const m of String(text ?? '').matchAll(urlRegex)) {
    const raw = m[0].replace(/[.,;:!?'")\]}>]+$/, '');
    if (seen.has(raw)) continue;
    seen.add(raw);
    const res = unwrapSecurityUrl(raw);
    if (res.wrapped) urls.push(res);
  }

  return { urls, count: urls.length };
}
