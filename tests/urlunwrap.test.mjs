import test from 'node:test';
import assert from 'node:assert/strict';
import { unwrapSecurityUrl, unwrapAllUrlsInText } from '../extension/src/core/urlunwrap.js';

test('unwrapSecurityUrl unwraps Microsoft Safe Links', () => {
  const safeLink =
    'https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Fphish.evil-login.xyz%2Fauth%3Fid%3D9&data=05';
  const res = unwrapSecurityUrl(safeLink);
  assert.equal(res.wrapped, true);
  assert.equal(res.provider, 'Microsoft Safe Links');
  assert.equal(res.unwrapped, 'https://phish.evil-login.xyz/auth?id=9');
});

test('unwrapSecurityUrl unwraps Proofpoint v2 and v3', () => {
  const ppV2 =
    'https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.example.org_drop_payload.html&d=DwMFAg';
  const resV2 = unwrapSecurityUrl(ppV2);
  assert.equal(resV2.wrapped, true);
  assert.equal(resV2.provider, 'Proofpoint URL Defense v2');
  assert.equal(resV2.unwrapped, 'https://evil.example.org/drop/payload.html');

  const ppV3 =
    'https://urldefense.com/v3/__https://login-check.bad-site.io/reset?t=1__;!!Abc123!xyz$';
  const resV3 = unwrapSecurityUrl(ppV3);
  assert.equal(resV3.wrapped, true);
  assert.equal(resV3.provider, 'Proofpoint URL Defense v3');
  assert.equal(resV3.unwrapped, 'https://login-check.bad-site.io/reset?t=1');
});

test('unwrapSecurityUrl unwraps Google redirect and nested wrappers', () => {
  const innerGoogle = encodeURIComponent('https://www.google.com/url?q=https://final-c2.example.net/a');
  const nested = `https://na01.safelinks.protection.outlook.com/?url=${innerGoogle}&data=01`;

  const res = unwrapSecurityUrl(nested);
  assert.equal(res.wrapped, true);
  assert.equal(res.layers.length, 2);
  assert.equal(res.unwrapped, 'https://final-c2.example.net/a');
});

test('unwrapSecurityUrl rejects unsafe schemes inside wrapped parameters', () => {
  const xss = 'https://nam12.safelinks.protection.outlook.com/?url=javascript%3Aalert(1)';
  const res = unwrapSecurityUrl(xss);
  assert.equal(res.wrapped, false);
  assert.equal(res.unwrapped, xss);
});

test('unwrapAllUrlsInText finds and unwraps multiple wrapped URLs', () => {
  const text = 'Click https://www.google.com/url?q=https://alpha.example.com and https://safe.example.org';
  const res = unwrapAllUrlsInText(text);
  assert.equal(res.count, 1);
  assert.equal(res.urls[0].unwrapped, 'https://alpha.example.com');
});
