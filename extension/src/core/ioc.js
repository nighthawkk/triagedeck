/**
 * Offline IOC refanging, defanging, private-IP classification, and extraction.
 */

import { unwrapSecurityUrl } from './urlunwrap.js';

const VALID_TLDS = new Set([
  // Generic & Legacy
  'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'info', 'biz', 'name', 'pro', 'coop', 'aero', 'museum',
  // Modern Tech / Security / Popular gTLDs
  'io', 'ai', 'app', 'dev', 'cloud', 'tech', 'xyz', 'top', 'site', 'online', 'store', 'shop', 'club',
  'vip', 'work', 'click', 'link', 'live', 'news', 'blog', 'wiki', 'space', 'world', 'zone', 'systems',
  'network', 'security', 'digital', 'solutions', 'services', 'support', 'email', 'software', 'tools',
  'agency', 'studio', 'media', 'center', 'company', 'group', 'team', 'codes', 'run', 'sh', 'gg', 'tv',
  'me', 'cc', 'co', 'ws', 'bz', 'nu', 'tk', 'ml', 'ga', 'cf', 'gq', 'pw', 'su', 'onion', 'bit',
  'icu', 'cfd', 'sbs', 'cyou', 'quest', 'lat', 'bond', 'rest', 'bar', 'fun', 'lol', 'wtf', 'ooo',
  'win', 'bid', 'loan', 'trade', 'date', 'faith', 'review', 'party', 'stream', 'download', 'racing',
  'host', 'press', 'website', 'page', 'today', 'life', 'one', 'pro', 'plus', 'win', 'bet', 'casino',
  // Country-code TLDs
  'us', 'uk', 'ca', 'au', 'de', 'fr', 'nl', 'be', 'ch', 'at', 'it', 'es', 'pt', 'pl', 'cz', 'sk',
  'se', 'no', 'dk', 'fi', 'is', 'ie', 'ru', 'ua', 'by', 'kz', 'uz', 'ro', 'bg', 'hu', 'gr', 'tr',
  'il', 'ae', 'sa', 'ir', 'iq', 'in', 'pk', 'bd', 'lk', 'cn', 'tw', 'hk', 'jp', 'kr', 'sg', 'my',
  'th', 'vn', 'id', 'ph', 'nz', 'za', 'ng', 'ke', 'eg', 'ma', 'br', 'ar', 'cl', 'mx', 'pe', 'uy',
  'eu', 'asia', 'ly', 'to', 'im', 'fm', 'am', 'st', 'cx', 'tf', 'la', 'mn', 'gs', 'vc', 'sc', 'mu',
  're', 'yt', 'pm', 'wf', 'vu', 'fj', 'ki', 'nr', 'sb', 'tk', 'tv', 'hk', 'mo',
]);

// Explicit blocklist of file extensions that also collide with ccTLDs/gTLDs or commonly look like domains
const BLOCKED_FILE_EXTENSIONS = new Set([
  'exe', 'dll', 'js', 'ts', 'mjs', 'cjs', 'py', 'rb', 'go', 'rs', 'java', 'class', 'php', 'asp', 'aspx',
  'jsp', 'json', 'xml', 'yaml', 'yml', 'toml', 'ini', 'cfg', 'conf', 'env', 'log', 'txt', 'md', 'csv',
  'tsv', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp',
  'ico', 'bmp', 'mp3', 'mp4', 'avi', 'mkv', 'wav', 'tar', 'gz', 'bz2', 'xz', '7z', 'rar', 'iso', 'img',
  'dmg', 'deb', 'rpm', 'msi', 'apk', 'ps1', 'bat', 'cmd', 'vbs', 'css', 'scss', 'html', 'htm', 'sql',
  'db', 'sqlite', 'bak', 'tmp', 'swp', 'lock', 'map', 'sh', 'pl', 'c', 'cpp', 'h', 'hpp', 'cs', 'vb',
  'swift', 'kt', 'jar', 'war', 'ear', 'bin', 'dat', 'sys', 'drv', 'ocx', 'scr', 'pif', 'lnk', 'reg',
  'vbe', 'jse', 'wsf', 'wsh', 'hta', 'chm', 'eml', 'msg', 'ics', 'crt', 'cer', 'pem', 'key', 'pfx',
  'p12', 'pub', 'ppk', 'ovpn', 'pcap', 'pcapng', 'har', 'evtx', 'dmp', 'zip', 'mov', 'pyw', 'pyc',
  'so', 'dylib', 'elf', 'pdb', 'csproj', 'sln', 'gradle', 'properties',
]);

/**
 * Convert defanged IOCs back into standard syntax.
 */
export function refang(text) {
  if (!text || typeof text !== 'string') return '';
  return text
    .replace(/\bhxxps(?=\s*(?:\[:\]|:)\s*(?:\/\/|\[\/\]\[\/\])|s?:\/\/)/gi, 'https')
    .replace(/\bhxxp(?=\s*(?:\[:\]|:)\s*(?:\/\/|\[\/\]\[\/\])|:\/\/)/gi, 'http')
    .replace(/\bhxxps/gi, 'https')
    .replace(/\bhxxp/gi, 'http')
    .replace(/\bfxps/gi, 'ftps')
    .replace(/\bfxp/gi, 'ftp')
    .replace(/\[:\/\/\]|\(:\/\/\)|\{:\/\/\}/g, '://')
    .replace(/\\\[\.\\\]|\[\.\s*\]|\(\.\s*\)|\{\.\s*\}|\[dot\]|\(dot\)/gi, '.')
    .replace(/\[:\]|\(:\)|\{:\}/g, ':')
    .replace(/\[\/\]|\(\/\)/g, '/')
    .replace(/\[@\]|\(@\)|\{@\}|\[at\]|\(at\)/gi, '@');
}

/**
 * Defang an IOC value by type for safe sharing in tickets, chat, or reports.
 */
export function defang(value, type = 'auto') {
  if (!value || typeof value !== 'string') return '';
  const clean = value.trim();

  if (type === 'hash' || type === 'md5' || type === 'sha1' || type === 'sha256' || type === 'cve' || type === 'mitre') {
    return clean;
  }

  if (type === 'url' || (type === 'auto' && /^(?:https?|ftp):\/\//i.test(clean))) {
    const schemeMatch = clean.match(/^(https?|ftp):\/\/([^/?#]+)(.*)$/i);
    if (!schemeMatch) {
      return clean
        .replace(/^https/i, 'hxxps')
        .replace(/^http/i, 'hxxp')
        .replace(/^ftp/i, 'fxp')
        .replace('://', '[:]//');
    }
    const [, scheme, authority, rest] = schemeMatch;
    const defangedScheme = scheme
      .replace(/^https$/i, 'hxxps')
      .replace(/^http$/i, 'hxxp')
      .replace(/^ftps$/i, 'fxps')
      .replace(/^ftp$/i, 'fxp');
    // Defang dots in authority (preserving port and brackets if IPv6)
    const defangedAuthority = authority.includes(':') && authority.startsWith('[')
      ? authority.replace(/:/g, '[:]')
      : authority.replace(/\./g, '[.]');
    return `${defangedScheme}[:]//${defangedAuthority}${rest}`;
  }

  if (type === 'email' || (type === 'auto' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean))) {
    const atIdx = clean.lastIndexOf('@');
    if (atIdx !== -1) {
      const local = clean.slice(0, atIdx);
      const host = clean.slice(atIdx + 1).replace(/\./g, '[.]');
      return `${local}[at]${host}`;
    }
  }

  if (type === 'ipv6' || (type === 'auto' && isValidIPv6(clean))) {
    return clean.replace(/:/g, '[:]');
  }

  if (type === 'ipv4' || type === 'domain' || type === 'auto') {
    return clean.replace(/\./g, '[.]');
  }

  return clean;
}

export function isValidIPv4(ip) {
  if (typeof ip !== 'string') return false;
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    const num = Number(part);
    if (num < 0 || num > 255) return false;
  }
  return true;
}

export function isPrivateIPv4(ip) {
  if (!isValidIPv4(ip)) return false;
  const [a, b] = ip.split('.').map(Number);
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return false;
}

function parseIPv6Groups(raw) {
  if (typeof raw !== 'string') return null;
  let ip = raw.trim().replace(/^\[|\]$/g, '');
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);
  if (!ip.includes(':')) return null;

  // Must not contain invalid characters
  if (!/^[0-9a-fA-F:.]+$/.test(ip)) return null;

  // Handle IPv4-mapped suffix like ::ffff:192.168.1.1
  let embeddedV4 = null;
  const lastColon = ip.lastIndexOf(':');
  const tail = ip.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (!isValidIPv4(tail)) return null;
    const octs = tail.split('.').map(Number);
    embeddedV4 = [
      (octs[0] << 8) | octs[1],
      (octs[2] << 8) | octs[3],
    ];
    ip = ip.slice(0, lastColon + 1) + '0:0';
  }

  const dblParts = ip.split('::');
  if (dblParts.length > 2) return null;

  const parseSegs = (str) => {
    if (!str) return [];
    const segs = str.split(':');
    const out = [];
    for (const s of segs) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(s)) return null;
      out.push(parseInt(s, 16));
    }
    return out;
  };

  let groups;
  if (dblParts.length === 2) {
    const left = parseSegs(dblParts[0]);
    const right = parseSegs(dblParts[1]);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill(0), ...right];
  } else {
    groups = parseSegs(ip);
    if (!groups || groups.length !== 8) return null;
  }

  if (embeddedV4) {
    groups[6] = embeddedV4[0];
    groups[7] = embeddedV4[1];
  }
  return groups;
}

export function isValidIPv6(ip) {
  return parseIPv6Groups(ip) !== null;
}

export function isPrivateIPv6(ip) {
  const g = parseIPv6Groups(ip);
  if (!g) return false;
  const allZeroExceptLast = g.slice(0, 7).every((x) => x === 0);
  // :: (unspecified) and ::1 (loopback)
  if (allZeroExceptLast && (g[7] === 0 || g[7] === 1)) return true;
  // IPv4-mapped ::ffff:a.b.c.d
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    const v4 = `${(g[6] >> 8) & 0xff}.${g[6] & 0xff}.${(g[7] >> 8) & 0xff}.${g[7] & 0xff}`;
    return isPrivateIPv4(v4);
  }
  // fc00::/7 Unique Local Address
  if ((g[0] & 0xfe00) === 0xfc00) return true;
  // fe80::/10 Link-local
  if ((g[0] & 0xffc0) === 0xfe80) return true;
  // ff00::/8 Multicast
  if ((g[0] & 0xff00) === 0xff00) return true;
  return false;
}

function isValidDomainCandidate(candidate) {
  if (!candidate || candidate.length > 253) return false;
  const lower = candidate.toLowerCase();
  if (isValidIPv4(lower)) return false;
  const labels = lower.split('.');
  if (labels.length < 2) return false;

  const tld = labels[labels.length - 1];
  if (BLOCKED_FILE_EXTENSIONS.has(tld)) return false;
  if (!VALID_TLDS.has(tld)) return false;

  for (const label of labels) {
    if (!label || label.length > 63) return false;
    if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)) return false;
  }
  return true;
}

function cleanTrailingUrlPunctuation(rawUrl) {
  let url = rawUrl.replace(/[.,;:!?'"]+$/, '');
  // Strip unmatched trailing brackets/parens
  while (url.endsWith(')') && (url.match(/\(/g)?.length || 0) < (url.match(/\)/g)?.length || 0)) {
    url = url.slice(0, -1);
  }
  while (url.endsWith(']') && (url.match(/\[/g)?.length || 0) < (url.match(/\]/g)?.length || 0)) {
    url = url.slice(0, -1);
  }
  while (url.endsWith('>') || url.endsWith('}')) {
    url = url.slice(0, -1);
  }
  return url;
}

function hasDigitAndHexLetter(str) {
  return /\d/.test(str) && /[a-fA-F]/.test(str);
}

/**
 * Extract, deduplicate, and classify IOCs from raw or defanged text.
 * @param {string} rawText
 * @param {{ includePrivateIPs?: boolean, unwrapLinks?: boolean }} [options]
 */
export function extractIOCs(rawText, options = {}) {
  const { includePrivateIPs = true, unwrapLinks = true } = options;
  const text = refang(rawText || '');

  const map = new Map();

  const addItem = (type, value, extra = {}) => {
    const key = `${type}:${value}`;
    const existing = map.get(key);
    if (existing) {
      existing.count += 1;
      if (extra.unwrappedFrom && !existing.unwrappedFrom) {
        existing.unwrappedFrom = extra.unwrappedFrom;
      }
      return;
    }
    map.set(key, {
      id: key,
      type,
      value,
      defanged: defang(value, type),
      count: 1,
      isPrivate: Boolean(extra.isPrivate),
      ...(extra.unwrappedFrom ? { unwrappedFrom: extra.unwrappedFrom } : {}),
    });
  };

  // 1. CVEs & MITRE ATT&CK Technique IDs (from full text)
  const cveRegex = /\bCVE-\d{4}-\d{4,7}\b/gi;
  for (const m of text.matchAll(cveRegex)) {
    addItem('cve', m[0].toUpperCase());
  }

  const mitreRegex = /\bT1\d{3}(?:\.\d{3})?\b/gi;
  for (const m of text.matchAll(mitreRegex)) {
    addItem('mitre', m[0].toUpperCase());
  }

  // 2. Hashes (SHA256, SHA1, MD5) — non-overlapping boundaries, require digit + hex alpha
  const sha256Regex = /(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])/g;
  for (const m of text.matchAll(sha256Regex)) {
    if (hasDigitAndHexLetter(m[0])) addItem('sha256', m[0].toLowerCase());
  }

  const sha1Regex = /(?<![a-fA-F0-9])[a-fA-F0-9]{40}(?![a-fA-F0-9])/g;
  for (const m of text.matchAll(sha1Regex)) {
    if (hasDigitAndHexLetter(m[0])) addItem('sha1', m[0].toLowerCase());
  }

  const md5Regex = /(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])/g;
  for (const m of text.matchAll(md5Regex)) {
    if (hasDigitAndHexLetter(m[0])) addItem('md5', m[0].toLowerCase());
  }

  // 3. URLs (strip paths/queries into working text for domain extraction so /payload.sh isn't a domain)
  const urlRegex = /\b(?:https?|ftps?):\/\/[^\s<>"'`]+/gi;
  let textForHosts = '';
  let lastIdx = 0;

  for (const m of text.matchAll(urlRegex)) {
    const idx = m.index ?? 0;
    textForHosts += text.slice(lastIdx, idx);

    const cleanedUrl = cleanTrailingUrlPunctuation(m[0]);
    lastIdx = idx + cleanedUrl.length;

    let parsed = null;
    try {
      parsed = new URL(cleanedUrl);
    } catch {
      parsed = null;
    }

    if (parsed && parsed.hostname) {
      // Normalize scheme + host lowercase while keeping path/query/hash exact
      const normUrl = cleanedUrl.replace(
        /^(https?|ftps?):\/\/([^/?#]+)/i,
        (_, sc, auth) => `${sc.toLowerCase()}://${auth.toLowerCase()}`
      );
      addItem('url', normUrl);

      // Leave only the hostname in textForHosts so domain/IP extraction captures it cleanly once
      const rawHost = parsed.hostname.replace(/^\[|\]$/g, '');
      textForHosts += ` ${rawHost} `;

      if (unwrapLinks) {
        const unwrapped = unwrapSecurityUrl(normUrl);
        if (unwrapped.wrapped && unwrapped.unwrapped) {
          let destParsed = null;
          try {
            destParsed = new URL(unwrapped.unwrapped);
          } catch {
            destParsed = null;
          }
          if (destParsed && destParsed.hostname) {
            const normDest = unwrapped.unwrapped.replace(
              /^(https?|ftps?):\/\/([^/?#]+)/i,
              (_, sc, auth) => `${sc.toLowerCase()}://${auth.toLowerCase()}`
            );
            addItem('url', normDest, { unwrappedFrom: unwrapped.provider });
            const destHost = destParsed.hostname.replace(/^\[|\]$/g, '');
            textForHosts += ` ${destHost} `;
          }
        }
      }
    } else {
      textForHosts += ' ';
    }
  }
  textForHosts += text.slice(lastIdx);

  // 4. Emails (from textForHosts)
  const emailRegex = /\b[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/g;
  for (const m of textForHosts.matchAll(emailRegex)) {
    const email = m[0].toLowerCase();
    const host = m[1].toLowerCase();
    if (isValidDomainCandidate(host)) {
      addItem('email', email);
    }
  }

  // 5. IPv4
  const ipv4Regex = /(?<![\d.vV])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\d.])/g;
  for (const m of textForHosts.matchAll(ipv4Regex)) {
    const ip = m[0];
    if (isValidIPv4(ip)) {
      const priv = isPrivateIPv4(ip);
      if (includePrivateIPs || !priv) {
        addItem('ipv4', ip, { isPrivate: priv });
      }
    }
  }

  // 6. IPv6
  const ipv6CandidateRegex = /(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:\.\d{1,3}){0,3}(?![0-9a-fA-F:])/g;
  for (const m of textForHosts.matchAll(ipv6CandidateRegex)) {
    const candidate = m[0];
    if (isValidIPv6(candidate)) {
      const normalized = candidate.toLowerCase();
      const priv = isPrivateIPv6(normalized);
      if (includePrivateIPs || !priv) {
        addItem('ipv6', normalized, { isPrivate: priv });
      }
    }
  }

  // 7. Domains
  const domainRegex = /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b/g;
  for (const m of textForHosts.matchAll(domainRegex)) {
    const dom = m[0].toLowerCase();
    if (isValidDomainCandidate(dom)) {
      addItem('domain', dom);
    }
  }

  const TYPE_ORDER = ['ipv4', 'ipv6', 'domain', 'url', 'sha256', 'sha1', 'md5', 'cve', 'mitre', 'email'];
  const items = Array.from(map.values()).sort((a, b) => {
    const ta = TYPE_ORDER.indexOf(a.type);
    const tb = TYPE_ORDER.indexOf(b.type);
    if (ta !== tb) return ta - tb;
    return b.count - a.count || a.value.localeCompare(b.value);
  });

  const counts = {
    total: items.length,
    ipv4: 0,
    ipv6: 0,
    domain: 0,
    url: 0,
    md5: 0,
    sha1: 0,
    sha256: 0,
    cve: 0,
    mitre: 0,
    email: 0,
  };
  for (const item of items) {
    counts[item.type] = (counts[item.type] || 0) + 1;
  }

  return { items, counts };
}
