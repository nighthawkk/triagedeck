/**
 * Offline security & developer decoders: Base64, URL, Hex, HTML, JWT, Timestamp, CIDR, and Recipe Chains.
 */

import { defang, refang, isValidIPv4 } from './ioc.js';
import { unwrapSecurityUrl } from './urlunwrap.js';
import { decodePowerShell } from './powershell.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: false });

export function base64Encode(input) {
  const bytes = encoder.encode(String(input ?? ''));
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function base64Decode(input) {
  const raw = String(input ?? '').trim().replace(/\s+/g, '');
  if (!raw) return '';
  // Normalize URL-safe base64 and restore '=' padding
  let normalized = raw.replace(/-/g, '+').replace(/_/g, '/');
  const mod = normalized.length % 4;
  if (mod === 1) {
    throw new Error('Invalid Base64 length');
  }
  if (mod > 0) {
    normalized += '='.repeat(4 - mod);
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) {
    throw new Error('Invalid Base64 characters');
  }
  const bin = atob(normalized);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return decoder.decode(bytes);
}

export function urlEncode(input) {
  return encodeURIComponent(String(input ?? ''));
}

export function urlDecode(input) {
  const raw = String(input ?? '');
  try {
    return decodeURIComponent(raw.replace(/\+/g, ' '));
  } catch {
    throw new Error('Invalid percent-encoded URL sequence');
  }
}

export function hexEncode(input) {
  const bytes = encoder.encode(String(input ?? ''));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function hexDecode(input) {
  const cleaned = String(input ?? '')
    .trim()
    .replace(/0x/gi, '')
    .replace(/\\x/gi, '')
    .replace(/[\s:,-]+/g, '');
  if (!cleaned) return '';
  if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleaned)) {
    throw new Error('Invalid hex input (must be even number of hex digits)');
  }
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < cleaned.length; i += 2) {
    bytes[i / 2] = parseInt(cleaned.slice(i, i + 2), 16);
  }
  return decoder.decode(bytes);
}

const NAMED_HTML_ENTITIES = Object.freeze({
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: '\u00a0',
});

export function htmlEncode(input) {
  return String(input ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function htmlDecode(input) {
  return String(input ?? '').replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (full, entity) => {
    if (entity.startsWith('#x') || entity.startsWith('#X')) {
      const cp = parseInt(entity.slice(2), 16);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
    }
    if (entity.startsWith('#')) {
      const cp = parseInt(entity.slice(1), 10);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
    }
    const lower = entity.toLowerCase();
    return Object.prototype.hasOwnProperty.call(NAMED_HTML_ENTITIES, lower)
      ? NAMED_HTML_ENTITIES[lower]
      : full;
  });
}

export function formatRelativeTime(targetMs, nowMs = Date.now()) {
  const diffSec = Math.round((targetMs - nowMs) / 1000);
  const abs = Math.abs(diffSec);
  const suffix = diffSec >= 0 ? 'from now' : 'ago';
  if (abs < 60) return `${abs}s ${suffix}`;
  const mins = Math.floor(abs / 60);
  if (mins < 60) return `${mins}m ${abs % 60}s ${suffix}`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ${mins % 60}m ${suffix}`;
  const days = Math.floor(hrs / 24);
  if (days < 365) return `${days}d ${hrs % 24}h ${suffix}`;
  const years = (days / 365).toFixed(1);
  return `${years}y ${suffix}`;
}

export function inspectJwt(token, nowMs = Date.now()) {
  const raw = String(token ?? '').trim().replace(/^Bearer\s+/i, '');
  const parts = raw.split('.');
  if (parts.length !== 3) {
    throw new Error('JWT must contain 3 dot-separated segments (header.payload.signature)');
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(base64Decode(headerB64));
  } catch {
    throw new Error('Unable to parse JWT header JSON');
  }
  try {
    payload = JSON.parse(base64Decode(payloadB64));
  } catch {
    throw new Error('Unable to parse JWT payload JSON');
  }

  const warnings = [];
  const alg = String(header?.alg || 'missing');
  if (alg.toLowerCase() === 'none') {
    warnings.push({ level: 'danger', message: 'Insecure alg="none" — unsigned JWT accepted by vulnerable parsers.' });
  } else if (alg.toUpperCase().startsWith('HS')) {
    warnings.push({ level: 'info', message: `Symmetric algorithm (${alg}) — verify secret strength offline.` });
  }

  if (!sigB64) {
    warnings.push({ level: 'danger', message: 'Signature segment is empty.' });
  }

  const timestamps = {};
  for (const field of ['iat', 'nbf', 'exp']) {
    if (typeof payload?.[field] === 'number' && Number.isFinite(payload[field])) {
      const ms = payload[field] * 1000;
      timestamps[field] = {
        unix: payload[field],
        utc: new Date(ms).toISOString(),
        local: new Date(ms).toLocaleString(),
        relative: formatRelativeTime(ms, nowMs),
      };
    }
  }

  let isExpired = false;
  if (timestamps.exp) {
    isExpired = payload.exp * 1000 < nowMs;
    if (isExpired) {
      warnings.push({ level: 'warn', message: `Token expired (${timestamps.exp.relative}).` });
    }
  } else {
    warnings.push({ level: 'warn', message: 'No exp (expiration) claim present.' });
  }

  if (timestamps.nbf && payload.nbf * 1000 > nowMs) {
    warnings.push({ level: 'warn', message: `Token not valid yet (nbf: ${timestamps.nbf.relative}).` });
  }

  return {
    header,
    payload,
    signaturePresent: sigB64.length > 0,
    signaturePreview: sigB64 ? `${sigB64.slice(0, 18)}${sigB64.length > 18 ? '...' : ''}` : '(none)',
    isExpired,
    timestamps,
    warnings,
    verificationNote: 'Offline decode only — cryptographic signature not verified.',
  };
}

const FILETIME_EPOCH_DIFF = 116444736000000000n;
const WEBKIT_EPOCH_DIFF = 11644473600000000n;

export function parseTimestamp(input, nowMs = Date.now()) {
  const raw = String(input ?? '').trim();
  if (!raw) throw new Error('Enter a Unix, FILETIME, WebKit timestamp, or date string');

  let ms;
  let detectedFormat = 'date-string';

  if (/^\d{18}$/.test(raw)) {
    // Windows FILETIME / Active Directory pwdLastSet (100-ns intervals since 1601-01-01)
    const ticks = BigInt(raw);
    ms = Number((ticks - FILETIME_EPOCH_DIFF) / 10000n);
    detectedFormat = 'windows-filetime';
  } else if (/^\d{17}$/.test(raw)) {
    // Chrome / WebKit timestamp (microseconds since 1601-01-01)
    const us = BigInt(raw);
    ms = Number((us - WEBKIT_EPOCH_DIFF) / 1000n);
    detectedFormat = 'webkit-us';
  } else if (/^-?\d+(?:\.\d+)?$/.test(raw)) {
    const num = Number(raw);
    const absDigits = raw.replace(/^-/, '').split('.')[0].length;
    if (absDigits >= 13) {
      ms = Math.round(num);
      detectedFormat = 'unix-ms';
    } else {
      ms = Math.round(num * 1000);
      detectedFormat = 'unix-s';
    }
  } else {
    const parsed = Date.parse(raw);
    if (Number.isNaN(parsed)) {
      throw new Error('Unrecognized timestamp or date format');
    }
    ms = parsed;
  }

  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) {
    throw new Error('Timestamp is out of valid JS Date range');
  }

  const windowsFiletime = (BigInt(ms) * 10000n + FILETIME_EPOCH_DIFF).toString();

  return {
    detectedFormat,
    utc: d.toISOString(),
    local: d.toLocaleString(),
    unixSeconds: Math.floor(ms / 1000),
    unixMillis: ms,
    windowsFiletime,
    relative: formatRelativeTime(ms, nowMs),
  };
}

function ipToUint32(ip) {
  const [a, b, c, d] = ip.split('.').map(Number);
  return (((a << 24) >>> 0) + ((b << 16) >>> 0) + ((c << 8) >>> 0) + d) >>> 0;
}

function uint32ToIp(n) {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

export function calculateCidr(cidrInput, testIp = '') {
  const raw = String(cidrInput ?? '').trim();
  const match = raw.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
  if (!match) {
    throw new Error('Enter an IPv4 CIDR block like 192.168.1.0/24');
  }
  const [, ipStr, prefixStr] = match;
  if (!isValidIPv4(ipStr)) {
    throw new Error('Invalid IPv4 address in CIDR');
  }
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new Error('CIDR prefix must be between /0 and /32');
  }

  const ipInt = ipToUint32(ipStr);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const wildcard = (~mask) >>> 0;
  const networkInt = (ipInt & mask) >>> 0;
  const broadcastInt = (networkInt | wildcard) >>> 0;
  const totalAddresses = 2 ** (32 - prefix);

  let usableHosts;
  let firstUsable;
  let lastUsable;
  if (prefix === 32) {
    usableHosts = 1;
    firstUsable = uint32ToIp(networkInt);
    lastUsable = uint32ToIp(networkInt);
  } else if (prefix === 31) {
    usableHosts = 2; // RFC 3021 point-to-point
    firstUsable = uint32ToIp(networkInt);
    lastUsable = uint32ToIp(broadcastInt);
  } else {
    usableHosts = Math.max(0, totalAddresses - 2);
    firstUsable = uint32ToIp((networkInt + 1) >>> 0);
    lastUsable = uint32ToIp((broadcastInt - 1) >>> 0);
  }

  let containsResult = null;
  const trimmedTestIp = String(testIp ?? '').trim();
  if (trimmedTestIp) {
    if (!isValidIPv4(trimmedTestIp)) {
      containsResult = { valid: false, ip: trimmedTestIp, error: 'Invalid IPv4 address' };
    } else {
      const testInt = ipToUint32(trimmedTestIp);
      containsResult = {
        valid: true,
        ip: trimmedTestIp,
        contained: ((testInt & mask) >>> 0) === networkInt,
      };
    }
  }

  return {
    cidr: `${uint32ToIp(networkInt)}/${prefix}`,
    inputIp: ipStr,
    prefix,
    network: uint32ToIp(networkInt),
    broadcast: uint32ToIp(broadcastInt),
    subnetMask: uint32ToIp(mask),
    wildcardMask: uint32ToIp(wildcard),
    firstUsable,
    lastUsable,
    totalAddresses,
    usableHosts,
    containsResult,
  };
}

export function autoDetectInput(input) {
  const text = String(input ?? '').trim();
  if (!text) return [];
  const suggestions = [];

  if (/^(?:Bearer\s+)?[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(text)) {
    suggestions.push({ id: 'jwt', label: 'Inspect JWT', confidence: 'high' });
  }
  if ((text.match(/^(?:Received|From|Return-Path|Authentication-Results|Subject):/gim) || []).length >= 2) {
    suggestions.push({ id: 'email_header', label: 'Analyze Email Headers', confidence: 'high' });
  }
  if (/^https?:\/\/\S+$/i.test(text) && unwrapSecurityUrl(text).wrapped) {
    suggestions.push({ id: 'unwrap_url', label: 'Unwrap Security URL', confidence: 'high' });
  }
  if (/(?:^|\s)(?:powershell|pwsh)\b|(?:^|\s)[-/]e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=_-]{8,}/i.test(text)) {
    suggestions.push({ id: 'powershell', label: 'Decode PowerShell', confidence: 'high' });
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(text)) {
    suggestions.push({ id: 'cidr', label: 'CIDR Subnet Calc', confidence: 'high' });
  }
  if (/hxxps?|fxps?|\[\.\]|\[at\]|\[:\]/i.test(text)) {
    suggestions.push({ id: 'refang', label: 'Refang IOC', confidence: 'high' });
  }
  if (/^(?:\d{10}|\d{13}|\d{17}|\d{18})$/.test(text)) {
    suggestions.push({ id: 'timestamp', label: 'Parse Timestamp', confidence: 'high' });
  }
  if (/%[0-9a-fA-F]{2}/.test(text)) {
    suggestions.push({ id: 'url_decode', label: 'URL Decode', confidence: 'medium' });
  }
  if (/^(?:0x|\\x)?[0-9a-fA-F\s:]+$/.test(text) && text.replace(/0x|\\x|[\s:]/gi, '').length >= 8 && text.replace(/0x|\\x|[\s:]/gi, '').length % 2 === 0) {
    suggestions.push({ id: 'hex_decode', label: 'Hex Decode', confidence: 'medium' });
  }
  if (/^[A-Za-z0-9+/_-]{8,}={0,2}$/.test(text) && !/^[a-fA-F0-9]+$/.test(text)) {
    try {
      const psProbe = decodePowerShell(text);
      if (psProbe.encoding === 'utf-16le') {
        suggestions.push({ id: 'powershell', label: 'Decode PowerShell (UTF-16LE)', confidence: 'high' });
      }
      const decoded = base64Decode(text);
      if (decoded && /^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]+$/.test(decoded)) {
        suggestions.push({ id: 'base64_decode', label: 'Base64 Decode', confidence: 'medium' });
      }
    } catch {
      // ignore non-base64
    }
  }
  if (/&(?:#x?[0-9a-fA-F]+|amp|lt|gt|quot|apos|nbsp);/i.test(text)) {
    suggestions.push({ id: 'html_decode', label: 'HTML Decode', confidence: 'medium' });
  }

  return suggestions;
}

export const RECIPE_STEPS = Object.freeze([
  { id: 'url_decode', label: 'URL Decode', fn: urlDecode },
  { id: 'url_encode', label: 'URL Encode', fn: urlEncode },
  { id: 'base64_decode', label: 'Base64 Decode', fn: base64Decode },
  { id: 'base64_encode', label: 'Base64 Encode', fn: base64Encode },
  { id: 'powershell_decode', label: 'PowerShell -Enc Decode', fn: (v) => decodePowerShell(v).cleaned },
  { id: 'unwrap_url', label: 'Unwrap SafeLinks / Proofpoint', fn: (v) => unwrapSecurityUrl(v).unwrapped },
  { id: 'hex_decode', label: 'Hex Decode', fn: hexDecode },
  { id: 'hex_encode', label: 'Hex Encode', fn: hexEncode },
  { id: 'html_decode', label: 'HTML Decode', fn: htmlDecode },
  { id: 'html_encode', label: 'HTML Encode', fn: htmlEncode },
  { id: 'refang', label: 'Refang IOCs', fn: refang },
  { id: 'defang', label: 'Defang Text/IOCs', fn: (v) => defang(v, 'auto') },
]);

const STEP_MAP = new Map(RECIPE_STEPS.map((s) => [s.id, s]));

/**
 * Execute an ordered multi-step decoder/encoder recipe pipeline.
 */
export function runRecipe(input, stepIds = []) {
  let current = String(input ?? '');
  const trace = [];

  for (const stepId of stepIds) {
    const step = STEP_MAP.get(stepId);
    if (!step) {
      trace.push({ step: stepId, ok: false, preview: '', error: `Unknown step: ${stepId}` });
      return { ok: false, output: current, trace, error: `Unknown step: ${stepId}` };
    }
    try {
      current = step.fn(current);
      trace.push({
        step: stepId,
        label: step.label,
        ok: true,
        preview: current.slice(0, 120),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      trace.push({ step: stepId, label: step.label, ok: false, preview: '', error: msg });
      return { ok: false, output: current, trace, error: `${step.label}: ${msg}` };
    }
  }

  return { ok: true, output: current, trace };
}
