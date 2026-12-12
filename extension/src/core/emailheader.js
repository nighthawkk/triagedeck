/**
 * 100% Offline RFC 822 Phishing Email Header Analyzer:
 * Unfolds headers, checks SPF/DKIM/DMARC, detects From/Return-Path/Reply-To/display-name spoofing,
 * reconstructs chronological Received delivery hops with delays, and extracts IOCs.
 */

import { extractIOCs } from './ioc.js';

function unfoldHeaders(rawText) {
  const normalized = String(rawText ?? '').replace(/\r\n/g, '\n');
  // Stop at the first blank line if an entire .eml message was pasted
  const blankIdx = normalized.indexOf('\n\n');
  const headerBlock = blankIdx !== -1 ? normalized.slice(0, blankIdx) : normalized;
  return headerBlock.replace(/\n[ \t]+/g, ' ');
}

function parseHeaderLines(headerBlock) {
  const headers = [];
  for (const line of headerBlock.split('\n')) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim();
    if (!/^[A-Za-z0-9-]+$/.test(name)) continue;
    const value = line.slice(colon + 1).trim();
    headers.push({ name, lowerName: name.toLowerCase(), value });
  }
  return headers;
}

function extractEmailAddress(headerVal) {
  if (!headerVal) return null;
  const angleMatch = headerVal.match(/<([^<>\s@]+@[^<>\s@]+)>/);
  if (angleMatch) return angleMatch[1].toLowerCase();
  const bareMatch = headerVal.match(/\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/);
  return bareMatch ? bareMatch[1].toLowerCase() : null;
}

function extractDisplayName(headerVal) {
  if (!headerVal) return '';
  const idx = headerVal.indexOf('<');
  if (idx <= 0) return '';
  return headerVal.slice(0, idx).replace(/^["'\s]+|["'\s]+$/g, '');
}

function getDomain(email) {
  if (!email || !email.includes('@')) return null;
  return email.split('@')[1].toLowerCase();
}

function normalizeAuthStatus(raw) {
  const s = String(raw || '').toLowerCase();
  if (s === 'pass') return 'pass';
  if (s === 'fail' || s === 'hardfail' || s === 'permerror') return 'fail';
  if (s === 'softfail' || s === 'temperror' || s === 'neutral' || s === 'none') return 'warn';
  return 'none';
}

function parseAuthResults(headers) {
  const authHeaders = headers.filter(
    (h) => h.lowerName === 'authentication-results' || h.lowerName === 'arc-authentication-results'
  );
  const receivedSpf = headers.find((h) => h.lowerName === 'received-spf');

  const result = {
    spf: { status: 'none', detail: 'Not found' },
    dkim: { status: 'none', detail: 'Not found' },
    dmarc: { status: 'none', detail: 'Not found' },
  };

  for (const h of authHeaders) {
    for (const proto of ['spf', 'dkim', 'dmarc']) {
      if (result[proto].status !== 'none') continue;
      const re = new RegExp(`\\b${proto}=([a-zA-Z]+)(?:\\s*\\(([^)]*)\\))?`, 'i');
      const m = h.value.match(re);
      if (m) {
        result[proto] = {
          status: normalizeAuthStatus(m[1]),
          detail: m[2] ? `${m[1]} (${m[2]})` : m[1],
        };
      }
    }
  }

  if (result.spf.status === 'none' && receivedSpf) {
    const m = receivedSpf.value.match(/^(pass|fail|softfail|neutral|none|temperror|permerror)/i);
    if (m) {
      result.spf = {
        status: normalizeAuthStatus(m[1]),
        detail: `${m[1]} (Received-SPF)`,
      };
    }
  }

  return result;
}

function parseReceivedHop(rawVal) {
  const fromMatch = rawVal.match(/\bfrom\s+([^\s(]+(?:\s*\([^)]*\))?)/i);
  const byMatch = rawVal.match(/\bby\s+([^\s(;]+)/i);
  const ipMatch = rawVal.match(/(?:\[|\b)((?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F:]{1,4})(?:\]|\b)/);

  const semiIdx = rawVal.lastIndexOf(';');
  const datePart = semiIdx !== -1 ? rawVal.slice(semiIdx + 1).trim() : '';
  const parsedMs = datePart ? Date.parse(datePart) : NaN;

  return {
    from: fromMatch ? fromMatch[1].trim() : '—',
    by: byMatch ? byMatch[1].trim() : '—',
    ip: ipMatch ? ipMatch[1] : '',
    timestampMs: Number.isFinite(parsedMs) ? parsedMs : null,
    timestampUtc: Number.isFinite(parsedMs) ? new Date(parsedMs).toISOString() : (datePart || 'Unknown'),
    raw: rawVal,
  };
}

/**
 * Analyze raw email headers offline for auth checks, spoofing anomalies, delivery hops, and IOCs.
 */
export function analyzeEmailHeaders(rawText) {
  const text = String(rawText ?? '').trim();
  if (!text) {
    throw new Error('Paste raw email headers (.eml source) to analyze');
  }

  const unfolded = unfoldHeaders(text);
  const headers = parseHeaderLines(unfolded);
  if (!headers.length) {
    throw new Error('No valid RFC 822 headers found (expected lines like "From: ...")');
  }

  const firstVal = (name) => headers.find((h) => h.lowerName === name)?.value || '';

  const from = firstVal('from');
  const returnPath = firstVal('return-path');
  const replyTo = firstVal('reply-to');
  const to = firstVal('to');
  const subject = firstVal('subject');
  const date = firstVal('date');
  const messageId = firstVal('message-id');
  const originatingIp = firstVal('x-originating-ip') || firstVal('x-sender-ip');
  const scl = firstVal('x-ms-exchange-organization-scl') || firstVal('x-spam-status');

  const fromEmail = extractEmailAddress(from);
  const returnEmail = extractEmailAddress(returnPath);
  const replyEmail = extractEmailAddress(replyTo);
  const fromDomain = getDomain(fromEmail);
  const returnDomain = getDomain(returnEmail);
  const replyDomain = getDomain(replyEmail);
  const displayName = extractDisplayName(from);

  const auth = parseAuthResults(headers);
  const anomalies = [];

  if (auth.spf.status === 'fail') {
    anomalies.push({ level: 'danger', message: `SPF failed (${auth.spf.detail}) — sending server is not authorized.` });
  } else if (auth.spf.status === 'warn') {
    anomalies.push({ level: 'warn', message: `SPF did not pass cleanly (${auth.spf.detail}).` });
  }

  if (auth.dkim.status === 'fail') {
    anomalies.push({ level: 'danger', message: `DKIM failed (${auth.dkim.detail}) — signature invalid or message altered.` });
  }

  if (auth.dmarc.status === 'fail') {
    anomalies.push({ level: 'danger', message: `DMARC failed (${auth.dmarc.detail}) — sender alignment rejected.` });
  }

  if (auth.spf.status === 'none' && auth.dkim.status === 'none' && auth.dmarc.status === 'none') {
    anomalies.push({ level: 'warn', message: 'No Authentication-Results / SPF / DKIM / DMARC headers found.' });
  }

  if (fromDomain && returnDomain && fromDomain !== returnDomain) {
    anomalies.push({
      level: 'warn',
      message: `From domain (${fromDomain}) differs from Return-Path domain (${returnDomain}).`,
    });
  }

  if (fromEmail && replyEmail && fromEmail !== replyEmail) {
    const sameDomain = fromDomain && replyDomain && fromDomain === replyDomain;
    anomalies.push({
      level: sameDomain ? 'warn' : 'danger',
      message: `Reply-To (${replyEmail}) differs from From (${fromEmail}) — potential reply-hijack/BEC.`,
    });
  }

  const displayEmail = extractEmailAddress(displayName);
  if (displayEmail && fromEmail && displayEmail !== fromEmail) {
    anomalies.push({
      level: 'danger',
      message: `Display-name spoofing: "${displayName}" masks actual sender ${fromEmail}.`,
    });
  }

  // Received headers appear newest-first at top of email; reverse to show Hop 1 (origin) -> final server
  const receivedHeaders = headers.filter((h) => h.lowerName === 'received').reverse();
  const hops = [];
  let prevMs = null;

  receivedHeaders.forEach((h, idx) => {
    const parsed = parseReceivedHop(h.value);
    let delaySec = null;
    if (prevMs !== null && parsed.timestampMs !== null) {
      delaySec = Math.round((parsed.timestampMs - prevMs) / 1000);
      if (delaySec > 300) {
        anomalies.push({
          level: 'warn',
          message: `Large relay delay (${delaySec}s) at Hop ${idx + 1} (${parsed.by}).`,
        });
      }
    }
    if (parsed.timestampMs !== null) {
      prevMs = parsed.timestampMs;
    }
    hops.push({
      hop: idx + 1,
      from: parsed.from,
      by: parsed.by,
      ip: parsed.ip,
      timestampUtc: parsed.timestampUtc,
      delaySec,
      raw: parsed.raw,
    });
  });

  const extractedIocs = extractIOCs(text, { includePrivateIPs: true, unwrapLinks: true });

  return {
    summary: {
      from,
      fromEmail,
      returnPath,
      returnEmail,
      replyTo,
      replyEmail,
      to,
      subject,
      date,
      messageId,
      originatingIp,
      scl,
    },
    auth,
    anomalies,
    hops,
    headerCount: headers.length,
    extractedIocs,
  };
}
