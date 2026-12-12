import test from 'node:test';
import assert from 'node:assert/strict';
import {
  refang,
  defang,
  isValidIPv4,
  isPrivateIPv4,
  isValidIPv6,
  isPrivateIPv6,
  extractIOCs,
} from '../extension/src/core/ioc.js';

test('refang handles hxxp, fxp, brackets, parens, and [at]', () => {
  assert.equal(refang('hxxps[:]//evil[.]example[.]com/login'), 'https://evil.example.com/login');
  assert.equal(refang('hXXp://198[.]51[.]100[.]22/drop.bin'), 'http://198.51.100.22/drop.bin');
  assert.equal(refang('fxp://files(.)bad-domain{.}xyz/a'), 'ftp://files.bad-domain.xyz/a');
  assert.equal(refang('phish[at]evil[.]org'), 'phish@evil.org');
  assert.equal(refang('2001[:]db8[:][:]1'), '2001:db8::1');
});

test('defang formats each IOC type cleanly', () => {
  assert.equal(defang('198.51.100.42', 'ipv4'), '198[.]51[.]100[.]42');
  assert.equal(defang('2001:db8::1', 'ipv6'), '2001[:]db8[:][:]1');
  assert.equal(defang('evil.example.com', 'domain'), 'evil[.]example[.]com');
  assert.equal(defang('https://evil.example.com/a.exe', 'url'), 'hxxps[:]//evil[.]example[.]com/a.exe');
  assert.equal(defang('user.name@evil.org', 'email'), 'user.name[at]evil[.]org');
  assert.equal(defang('CVE-2026-1234', 'cve'), 'CVE-2026-1234');
});

test('IPv4 validation and RFC1918/private classification', () => {
  assert.equal(isValidIPv4('192.168.1.1'), true);
  assert.equal(isValidIPv4('256.1.1.1'), false);
  assert.equal(isValidIPv4('192.168.01.1'), false);

  assert.equal(isPrivateIPv4('10.0.0.1'), true);
  assert.equal(isPrivateIPv4('172.16.5.4'), true);
  assert.equal(isPrivateIPv4('172.32.0.1'), false);
  assert.equal(isPrivateIPv4('192.168.100.5'), true);
  assert.equal(isPrivateIPv4('127.0.0.1'), true);
  assert.equal(isPrivateIPv4('169.254.169.254'), true);
  assert.equal(isPrivateIPv4('100.64.0.1'), true);
  assert.equal(isPrivateIPv4('8.8.8.8'), false);
  assert.equal(isPrivateIPv4('198.51.100.1'), false);
});

test('IPv6 validation and private classification rejects HH:MM:SS timestamps', () => {
  assert.equal(isValidIPv6('14:05:35'), false);
  assert.equal(isValidIPv6('2001:db8::1'), true);
  assert.equal(isValidIPv6('::1'), true);
  assert.equal(isValidIPv6('fe80::1ff:fe23:4567:890a'), true);

  assert.equal(isPrivateIPv6('::1'), true);
  assert.equal(isPrivateIPv6('::'), true);
  assert.equal(isPrivateIPv6('fe80::1'), true);
  assert.equal(isPrivateIPv6('fc00::1'), true);
  assert.equal(isPrivateIPv6('fd12:3456:789a::1'), true);
  assert.equal(isPrivateIPv6('2001:4860:4860::8888'), false);
});

test('extractIOCs deduplicates, avoids overlapping hashes and filename false positives', () => {
  const sample = `
    Incident Ticket #4921 at 14:22:09 UTC:
    Saw callback from 10.10.20.30 to hxxps[:]//c2[.]evil-ops[.]io/uploads/payload.sh?v=1.2.3.4
    Also checked version v1.2.3.4 and readme.md, config.json, malware.zip, archive.py, server.exe.
    Secondary C2: 198.51.100.44 and 198[.]51[.]100[.]44 and 2001:4860:4860::8888.
    Phish sender: support[at]verify-login[.]xyz
    Vuln: cve-2025-44321
    SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    MD5: d41d8cd98f00b204e9800998ecf8427e
    All-numeric 32 chars (should NOT be MD5): 12345678901234567890123456789012
  `;

  const res = extractIOCs(sample, { includePrivateIPs: true });
  const valuesByType = (t) => res.items.filter((i) => i.type === t).map((i) => i.value);

  assert.deepEqual(valuesByType('cve'), ['CVE-2025-44321']);
  assert.deepEqual(valuesByType('sha256'), ['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']);
  // SHA256 must NOT spawn overlapping sha1/md5, and all-numeric 32 chars must NOT match md5
  assert.deepEqual(valuesByType('sha1'), []);
  assert.deepEqual(valuesByType('md5'), ['d41d8cd98f00b204e9800998ecf8427e']);

  assert.deepEqual(valuesByType('url'), ['https://c2.evil-ops.io/uploads/payload.sh?v=1.2.3.4']);
  assert.deepEqual(valuesByType('email'), ['support@verify-login.xyz']);

  // Filename extensions & v1.2.3.4 must NOT leak as domains or IPs
  const domains = valuesByType('domain');
  assert.ok(domains.includes('c2.evil-ops.io'));
  assert.ok(domains.includes('verify-login.xyz'));
  assert.equal(domains.includes('payload.sh'), false);
  assert.equal(domains.includes('readme.md'), false);
  assert.equal(domains.includes('config.json'), false);
  assert.equal(domains.includes('malware.zip'), false);
  assert.equal(domains.includes('archive.py'), false);
  assert.equal(domains.includes('server.exe'), false);

  const ipv4s = valuesByType('ipv4');
  assert.deepEqual(ipv4s.sort(), ['10.10.20.30', '198.51.100.44']);
  const pub = res.items.find((i) => i.value === '198.51.100.44');
  assert.equal(pub.count, 2);
  assert.equal(pub.isPrivate, false);

  const priv = res.items.find((i) => i.value === '10.10.20.30');
  assert.equal(priv.isPrivate, true);

  assert.deepEqual(valuesByType('ipv6'), ['2001:4860:4860::8888']);
});

test('extractIOCs respects includePrivateIPs=false', () => {
  const res = extractIOCs('10.0.0.5 192.168.1.1 ::1 8.8.8.8', { includePrivateIPs: false });
  assert.equal(res.counts.total, 1);
  assert.equal(res.items[0].value, '8.8.8.8');
});

test('extractIOCs extracts MITRE ATT&CK IDs and auto-unwraps SafeLinks URLs', () => {
  const text = `Observed T1059.001 and t1566 via https://nam10.safelinks.protection.outlook.com/?url=https%3A%2F%2Fbad-phish.example.org%2Flogin`;
  const res = extractIOCs(text, { unwrapLinks: true });
  const mitre = res.items.filter((i) => i.type === 'mitre').map((i) => i.value);
  assert.deepEqual(mitre.sort(), ['T1059.001', 'T1566']);

  const unwrapped = res.items.find((i) => i.value === 'https://bad-phish.example.org/login');
  assert.ok(unwrapped);
  assert.equal(unwrapped.unwrappedFrom, 'Microsoft Safe Links');
  assert.ok(res.items.some((i) => i.type === 'domain' && i.value === 'bad-phish.example.org'));
});

