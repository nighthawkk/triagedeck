/**
 * Offline PowerShell -EncodedCommand (UTF-16LE / UTF-8) & command-line deobfuscator.
 */

import { extractIOCs } from './ioc.js';

const SUSPICIOUS_PATTERNS = [
  { regex: /\b(?:iex|invoke-expression)\b/i, level: 'danger', label: 'Invoke-Expression (IEX) dynamic code execution' },
  { regex: /\b(?:downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|iwr|start-bitstransfer)\b/i, level: 'danger', label: 'Network payload download cradle' },
  { regex: /\b(?:amsiutils|amsiinitfailed|amsiscanbuffer)\b/i, level: 'danger', label: 'AMSI bypass indicator' },
  { regex: /\b(?:frombase64string|memorystream|gzipstream|deflateStream)\b/i, level: 'warn', label: 'In-memory Base64 / compressed stage' },
  { regex: /(?:\s|^)-(?:w|win|windowstyle)\s+(?:hidden|1)\b/i, level: 'warn', label: 'Hidden window execution' },
  { regex: /(?:\s|^)-(?:ep|exec|executionpolicy)\s+bypass\b/i, level: 'warn', label: 'ExecutionPolicy Bypass' },
  { regex: /\b(?:certutil|mshta|rundll32|regsvr32|bitsadmin|vssadmin|wmic|cmstp|installutil|msbuild)(?:\.exe)?\b/i, level: 'danger', label: 'LOLBin / administrative binary referenced' },
  { regex: /\b(?:schtasks|sc\.exe|new-service|reg\s+add|hkcu:\\|hklm:\\)\b/i, level: 'warn', label: 'Persistence / registry modification indicator' },
  { regex: /\b(?:invoke-mimikatz|sekurlsa|lsass|comsvcs\.dll|ntdsutil)\b/i, level: 'danger', label: 'Credential dumping indicator' },
];

function decodeBase64ToBytes(b64Raw) {
  let normalized = String(b64Raw ?? '')
    .trim()
    .replace(/^['"]|['"]$/g, '')
    .replace(/\s+/g, '')
    .replace(/-/g, '+')
    .replace(/_/g, '/');

  if (!normalized) throw new Error('Empty Base64 payload');
  const mod = normalized.length % 4;
  if (mod === 1) throw new Error('Invalid Base64 length');
  if (mod > 0) normalized += '='.repeat(4 - mod);

  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) {
    throw new Error('Input does not contain valid Base64 characters');
  }

  const bin = atob(normalized);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function isLikelyUtf16Le(bytes) {
  if (bytes.length < 4) return false;
  let zeroOdd = 0;
  let pairs = 0;
  const limit = bytes.length - (bytes.length % 2);
  for (let i = 1; i < limit; i += 2) {
    pairs += 1;
    if (bytes[i] === 0) zeroOdd += 1;
  }
  return pairs > 0 && zeroOdd / pairs >= 0.4;
}

function cleanPowerShellScript(rawText) {
  return String(rawText ?? '')
    .replace(/\0+$/g, '')
    // Strip PowerShell obfuscation backticks except valid escape chars (`n, `r, `t, `0, `a, `b, `f, `v, `', `", `$, ``)
    .replace(/`(?![nrt0abfv'"$`])/gi, '')
    // Collapse basic string concatenation ('ht'+'tps://...')
    .replace(/'\s*\+\s*'/g, '')
    .replace(/"\s*\+\s*"/g, '')
    .trim();
}

export function extractEncodedCommandBlob(input) {
  const text = String(input ?? '').trim();
  if (!text) return null;

  // Match powershell/pwsh -e / -ec / -enc / -encodedcommand <base64>
  const cmdMatch = text.match(
    /(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+(['"]?)([A-Za-z0-9+/=_-]{8,})\1/i
  );
  if (cmdMatch) {
    return { blob: cmdMatch[2], fromCommandFlag: true };
  }

  // Raw base64 fallback if entire input looks like base64
  const compact = text.replace(/\s+/g, '');
  if (/^[A-Za-z0-9+/=_-]{12,}$/.test(compact)) {
    return { blob: compact, fromCommandFlag: false };
  }

  return null;
}

/**
 * Decode and deobfuscate PowerShell -EncodedCommand (UTF-16LE / UTF-8) or plain command-line text.
 */
export function decodePowerShell(input) {
  const rawInput = String(input ?? '').trim();
  if (!rawInput) {
    throw new Error('Paste a PowerShell command line or -EncodedCommand Base64 string');
  }

  const extracted = extractEncodedCommandBlob(rawInput);
  let encoding = 'plain-text';
  let encodedBlob = null;
  let decodedRaw = rawInput;

  if (extracted) {
    try {
      const bytes = decodeBase64ToBytes(extracted.blob);
      encodedBlob = extracted.blob;
      if (isLikelyUtf16Le(bytes)) {
        const evenLen = bytes.length - (bytes.length % 2);
        decodedRaw = new TextDecoder('utf-16le').decode(bytes.subarray(0, evenLen));
        encoding = 'utf-16le';
      } else {
        decodedRaw = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
        encoding = 'utf-8';
      }
    } catch (err) {
      if (extracted.fromCommandFlag) {
        throw new Error(`Failed to decode -EncodedCommand Base64: ${err?.message || err}`);
      }
      // Fall back to command-line cleanup if user pasted plain obfuscated PowerShell
      decodedRaw = rawInput;
      encoding = 'plain-text';
    }
  }

  const cleaned = cleanPowerShellScript(decodedRaw);
  const flags = [];
  for (const rule of SUSPICIOUS_PATTERNS) {
    if (rule.regex.test(cleaned)) {
      flags.push({ level: rule.level, label: rule.label });
    }
  }

  const extractedIocs = extractIOCs(cleaned, { includePrivateIPs: true, unwrapLinks: true });

  return {
    ok: true,
    encoding,
    encodedBlob,
    decodedRaw: decodedRaw.replace(/\0+$/g, ''),
    cleaned,
    flags,
    extractedIocs,
  };
}
