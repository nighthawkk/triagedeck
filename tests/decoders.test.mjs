import test from 'node:test';
import assert from 'node:assert/strict';
import {
  base64Encode,
  base64Decode,
  urlEncode,
  urlDecode,
  hexEncode,
  hexDecode,
  htmlEncode,
  htmlDecode,
  inspectJwt,
  parseTimestamp,
  calculateCidr,
  autoDetectInput,
  runRecipe,
} from '../extension/src/core/decoders.js';

test('Base64 roundtrip supports UTF-8 and unpadded URL-safe input', () => {
  const text = 'hello cyber 🔒 world';
  const b64 = base64Encode(text);
  assert.equal(base64Decode(b64), text);

  // URL-safe without padding
  const urlSafe = base64Encode('a?b>c').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  assert.equal(base64Decode(urlSafe), 'a?b>c');
});

test('URL, Hex, and HTML encode/decode work safely', () => {
  assert.equal(urlDecode(urlEncode('https://a.com/?q=hello world&x=1')), 'https://a.com/?q=hello world&x=1');
  assert.throws(() => urlDecode('%E0%A4%A'), /Invalid percent-encoded/);

  assert.equal(hexDecode('0x48 0x65 0x6c 0x6c 0x6f'), 'Hello');
  assert.equal(hexDecode(hexEncode('TriageDeck')), 'TriageDeck');
  assert.throws(() => hexDecode('abc'), /even number/);

  const raw = '<script>alert("xss")</script> & \'test\'';
  assert.equal(htmlDecode(htmlEncode(raw)), raw);
  assert.equal(htmlDecode('&#x41;&#66;'), 'AB');
});

test('inspectJwt parses claims, flags alg=none and expired tokens', () => {
  const b64u = (obj) => base64Encode(JSON.stringify(obj)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const now = 1_700_000_000_000;
  const jwt = `${b64u({ alg: 'none', typ: 'JWT' })}.${b64u({ sub: 'user1', iat: 1_699_990_000, exp: 1_699_999_000 })}.`;

  const info = inspectJwt(`Bearer ${jwt}`, now);
  assert.equal(info.header.alg, 'none');
  assert.equal(info.payload.sub, 'user1');
  assert.equal(info.isExpired, true);
  assert.equal(info.signaturePresent, false);
  assert.ok(info.warnings.some((w) => w.message.includes('alg="none"')));
  assert.ok(info.warnings.some((w) => w.message.includes('expired')));
});

test('parseTimestamp handles seconds, milliseconds, and ISO strings', () => {
  const now = 1_700_000_100_000;
  const fromSec = parseTimestamp('1700000000', now);
  assert.equal(fromSec.detectedFormat, 'unix-s');
  assert.equal(fromSec.unixSeconds, 1700000000);
  assert.equal(fromSec.utc, '2023-11-14T22:13:20.000Z');

  const fromMs = parseTimestamp('1700000000000', now);
  assert.equal(fromMs.detectedFormat, 'unix-ms');
  assert.equal(fromMs.unixSeconds, 1700000000);

  const fromIso = parseTimestamp('2023-11-14T22:13:20Z', now);
  assert.equal(fromIso.unixSeconds, 1700000000);
});

test('calculateCidr computes network, broadcast, usable range, and membership', () => {
  const res = calculateCidr('192.168.10.42/24', '192.168.10.200');
  assert.equal(res.cidr, '192.168.10.0/24');
  assert.equal(res.network, '192.168.10.0');
  assert.equal(res.broadcast, '192.168.10.255');
  assert.equal(res.subnetMask, '255.255.255.0');
  assert.equal(res.wildcardMask, '0.0.0.255');
  assert.equal(res.firstUsable, '192.168.10.1');
  assert.equal(res.lastUsable, '192.168.10.254');
  assert.equal(res.usableHosts, 254);
  assert.equal(res.containsResult.contained, true);

  const outside = calculateCidr('10.0.0.0/8', '11.0.0.1');
  assert.equal(outside.containsResult.contained, false);

  const slash32 = calculateCidr('8.8.8.8/32');
  assert.equal(slash32.usableHosts, 1);
  assert.equal(slash32.firstUsable, '8.8.8.8');
});

test('autoDetectInput and runRecipe execute chained decoding', () => {
  const b64 = base64Encode('hxxps[:]//evil[.]com');
  const encoded = urlEncode(b64);

  const suggestions = autoDetectInput(encoded);
  assert.ok(suggestions.some((s) => s.id === 'url_decode'));

  const result = runRecipe(encoded, ['url_decode', 'base64_decode', 'refang']);
  assert.equal(result.ok, true);
  assert.equal(result.output, 'https://evil.com');
  assert.equal(result.trace.length, 3);
});

test('parseTimestamp converts 18-digit Windows FILETIME and 17-digit WebKit timestamps', () => {
  // 2023-11-14T22:13:20.000Z => 1700000000s => FILETIME 133444736000000000
  const ft = parseTimestamp('133444736000000000');
  assert.equal(ft.detectedFormat, 'windows-filetime');
  assert.equal(ft.utc, '2023-11-14T22:13:20.000Z');
  assert.equal(ft.unixSeconds, 1700000000);

  // WebKit microseconds (17 digits): 13344473600000000
  const wk = parseTimestamp('13344473600000000');
  assert.equal(wk.detectedFormat, 'webkit-us');
  assert.equal(wk.utc, '2023-11-14T22:13:20.000Z');

  assert.ok(autoDetectInput('133444736000000000').some((s) => s.id === 'timestamp'));
  assert.ok(autoDetectInput('powershell -enc SQBFAFgA').some((s) => s.id === 'powershell'));
});

