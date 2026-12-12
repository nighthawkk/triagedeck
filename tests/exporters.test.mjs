import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildSplunkQuery,
  buildKqlQuery,
  buildElasticQuery,
  buildCrowdStrikeQuery,
  buildCaseNotes,
  exportMarkdownReport,
  exportCsv,
  exportJson,
} from '../extension/src/core/exporters.js';

const SAMPLE_ITEMS = [
  { type: 'ipv4', value: '198.51.100.10', defanged: '198[.]51[.]100[.]10', isPrivate: false, count: 2 },
  { type: 'domain', value: 'evil.example.com', defanged: 'evil[.]example[.]com', isPrivate: false, count: 1 },
  { type: 'sha256', value: 'a'.repeat(63) + '1', defanged: 'a'.repeat(63) + '1', isPrivate: false, count: 1 },
  { type: 'url', value: 'https://evil.example.com/a"b', defanged: 'hxxps[:]//evil[.]example[.]com/a"b', isPrivate: false, count: 1 },
];

test('SIEM queries escape quotes and support field overrides', () => {
  const spl = buildSplunkQuery(SAMPLE_ITEMS, { ip: 'client_ip' });
  assert.ok(spl.includes('client_ip IN ("198.51.100.10")'));
  assert.ok(spl.includes('query IN ("evil.example.com")'));
  assert.ok(spl.includes('a\\"b'));

  const kql = buildKqlQuery(SAMPLE_ITEMS);
  assert.ok(kql.includes('let iocs = dynamic(['));
  assert.ok(kql.includes('has_any (iocs)'));

  const elastic = buildElasticQuery(SAMPLE_ITEMS);
  assert.ok(elastic.includes('source.ip: ("198.51.100.10")'));
  assert.ok(elastic.includes('dns.question.name: ("evil.example.com")'));
});

test('Markdown report outputs defanged indicators table', () => {
  const md = exportMarkdownReport(SAMPLE_ITEMS, { source: 'Case #99', timestamp: '2026-12-10T00:00:00Z' });
  assert.ok(md.includes('Case #99'));
  assert.ok(md.includes('`198[.]51[.]100[.]10`'));
  assert.ok(md.includes('`evil[.]example[.]com`'));
});

test('CSV export prevents spreadsheet formula injection', () => {
  const dangerous = [
    { type: 'domain', value: '=CMD("calc")', defanged: '=CMD("calc")', isPrivate: false, count: 1 },
    { type: 'domain', value: '+1234', defanged: '+1234', isPrivate: false, count: 1 },
  ];
  const csv = exportCsv(dangerous);
  assert.ok(csv.includes('"\'=CMD(""calc"")"'));
  assert.ok(csv.includes("'+1234"));
});

test('JSON export produces valid structured payload', () => {
  const raw = exportJson(SAMPLE_ITEMS, { source: 'UnitTest' });
  const parsed = JSON.parse(raw);
  assert.equal(parsed.tool, 'TriageDeck');
  assert.equal(parsed.total, 4);
  assert.equal(parsed.indicators[0].value, '198.51.100.10');
});

test('CrowdStrike FQL and 5 Ws Case Notes format correctly', () => {
  const cs = buildCrowdStrikeQuery(SAMPLE_ITEMS);
  assert.ok(cs.includes('in(field="RemoteAddressIP4", values=["198.51.100.10"])'));
  assert.ok(cs.includes('in(field="DomainName", values=["evil.example.com"])'));

  const withMitre = [
    ...SAMPLE_ITEMS,
    { type: 'mitre', value: 'T1059.001', defanged: 'T1059.001', isPrivate: false, count: 1 },
  ];
  const notes = buildCaseNotes(
    withMitre,
    {
      caseId: 'INC-777',
      verdict: 'Confirmed True Positive',
      severity: 'Critical',
      hostUser: 'WS-04 / alice',
      summary: 'Encoded PowerShell beaconed to C2.',
      actions: ['Isolated host in EDR'],
      timestamp: '2026-12-10T00:00:00Z',
    },
    { includeAttribution: true }
  );
  assert.ok(notes.includes('INC-777'));
  assert.ok(notes.includes('Confirmed True Positive'));
  assert.ok(notes.includes('`T1059.001`'));
  assert.ok(notes.includes('`198[.]51[.]100[.]10`'));
  assert.ok(notes.includes('_Triaged locally with TriageDeck_'));
});

