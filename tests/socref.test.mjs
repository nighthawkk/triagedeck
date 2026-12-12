import test from 'node:test';
import assert from 'node:assert/strict';
import { SOC_REF_CATEGORIES, SOC_REF_ITEMS, searchSocRef } from '../extension/src/core/socref.js';

test('socref contains all 29 Sysmon events and curated Windows/MITRE/LOLBin entries', () => {
  const sysmonCount = SOC_REF_ITEMS.filter((i) => i.cat === 'sysmon').length;
  assert.equal(sysmonCount, 29);
  assert.ok(SOC_REF_CATEGORIES.length >= 5);
  assert.ok(SOC_REF_ITEMS.length >= 100);
});

test('searchSocRef ranks exact ID matches first and filters by category', () => {
  const ev4625 = searchSocRef('4625');
  assert.equal(ev4625[0].id, '4625');

  const sysmon19 = searchSocRef('Sysmon 19', 'sysmon');
  assert.equal(sysmon19[0].id, 'Sysmon 19');
  assert.ok(sysmon19[0].title.includes('WmiEvent'));

  const certutil = searchSocRef('certutil', 'lolbin');
  assert.equal(certutil[0].id, 'certutil.exe');

  const logon10 = searchSocRef('10', 'logon_type');
  assert.equal(logon10[0].id, 'Logon 10');
});
