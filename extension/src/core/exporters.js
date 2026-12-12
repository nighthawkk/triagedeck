/**
 * SIEM query generators (Splunk SPL, Microsoft Sentinel KQL, Elastic KQL)
 * and triage report exporters (Markdown, CSV with formula-injection protection, JSON).
 */

export const DEFAULT_FIELD_MAP = Object.freeze({
  splunk: {
    ip: 'src_ip,dest_ip',
    domain: 'query,dest_host',
    url: 'url',
    hash: 'file_hash,sha256,md5',
    cve: 'cve',
    email: 'src_user,recipient',
  },
  kql: {
    tables: 'DeviceNetworkEvents, CommonSecurityLog, DnsEvents, DeviceFileEvents, EmailEvents',
    ip: 'RemoteIP, SourceIP, DestinationIP',
    domain: 'RemoteUrl, Name',
    url: 'RemoteUrl, Url',
    hash: 'SHA256, SHA1, MD5',
    cve: 'VulnerabilityId',
    email: 'SenderFromAddress, RecipientEmailAddress',
  },
  elastic: {
    ip: 'source.ip,destination.ip',
    domain: 'dns.question.name,url.domain',
    url: 'url.full',
    hash: 'file.hash.sha256,file.hash.sha1,file.hash.md5',
    cve: 'vulnerability.id',
    email: 'email.from.address,email.to.address',
  },
  crowdstrike: {
    ip: 'RemoteAddressIP4,LocalAddressIP4',
    domain: 'DomainName',
    url: 'Url',
    hash: 'SHA256HashData,MD5HashData',
    cve: 'cve',
    email: 'EmailAddress',
  },
});

function escapeDoubleQuoted(str) {
  return String(str ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"');
}

function escapeSingleQuoted(str) {
  return String(str ?? '').replace(/'/g, "''");
}

function splitFields(str, fallback) {
  const raw = String(str ?? fallback ?? '');
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => /^[a-zA-Z0-9_.-]+$/.test(s));
}

function groupByCategory(items) {
  const groups = { ip: [], domain: [], url: [], hash: [], cve: [], email: [], mitre: [] };
  for (const item of items) {
    if (item.type === 'ipv4' || item.type === 'ipv6') groups.ip.push(item.value);
    else if (item.type === 'domain') groups.domain.push(item.value);
    else if (item.type === 'url') groups.url.push(item.value);
    else if (item.type === 'md5' || item.type === 'sha1' || item.type === 'sha256') groups.hash.push(item.value);
    else if (item.type === 'cve') groups.cve.push(item.value);
    else if (item.type === 'email') groups.email.push(item.value);
    else if (item.type === 'mitre') groups.mitre.push(item.value);
  }
  return groups;
}

export function buildSplunkQuery(items = [], fieldOverrides = {}) {
  if (!items.length) return '// No IOCs selected for Splunk SPL query.';
  const fields = { ...DEFAULT_FIELD_MAP.splunk, ...fieldOverrides };
  const groups = groupByCategory(items);
  const clauses = [];

  for (const [cat, values] of Object.entries(groups)) {
    if (!values.length || cat === 'mitre') continue;
    const fieldList = splitFields(fields[cat], DEFAULT_FIELD_MAP.splunk[cat]);
    const quoted = values.map((v) => `"${escapeDoubleQuoted(v)}"`).join(', ');
    for (const f of fieldList) {
      clauses.push(`${f} IN (${quoted})`);
    }
  }

  if (!clauses.length) return '// No compatible IOCs or field names.';
  return `index=*\n(\n  ${clauses.join(' OR\n  ')}\n)`;
}

export function buildKqlQuery(items = [], fieldOverrides = {}) {
  if (!items.length) return '// No IOCs selected for Sentinel / Defender KQL query.';
  const fields = { ...DEFAULT_FIELD_MAP.kql, ...fieldOverrides };
  const groups = groupByCategory(items);
  const queryable = items.filter((i) => i.type !== 'mitre');
  if (!queryable.length) return '// No network/file/email IOCs selected for Sentinel / Defender KQL query.';

  const lines = [];
  const allValues = queryable.map((i) => `'${escapeSingleQuoted(i.value)}'`);
  lines.push(`let iocs = dynamic([${allValues.join(', ')}]);`);

  const tableList = splitFields(fields.tables, DEFAULT_FIELD_MAP.kql.tables);
  const checkFields = [];
  for (const cat of ['ip', 'domain', 'url', 'hash', 'cve', 'email']) {
    if (groups[cat].length > 0) {
      checkFields.push(...splitFields(fields[cat], DEFAULT_FIELD_MAP.kql[cat]));
    }
  }
  const uniqueFields = Array.from(new Set(checkFields));

  lines.push(`union isfuzzy=true ${tableList.join(', ')}`);
  if (uniqueFields.length === 1) {
    lines.push(`| where ${uniqueFields[0]} has_any (iocs)`);
  } else if (uniqueFields.length > 1) {
    lines.push(`| where ${uniqueFields.map((f) => `${f} has_any (iocs)`).join(' or ')}`);
  }
  lines.push('| take 100');
  return lines.join('\n');
}

export function buildElasticQuery(items = [], fieldOverrides = {}) {
  if (!items.length) return '# No IOCs selected for Elastic KQL query.';
  const fields = { ...DEFAULT_FIELD_MAP.elastic, ...fieldOverrides };
  const groups = groupByCategory(items);
  const clauses = [];

  for (const [cat, values] of Object.entries(groups)) {
    if (!values.length || cat === 'mitre') continue;
    const fieldList = splitFields(fields[cat], DEFAULT_FIELD_MAP.elastic[cat]);
    const formattedValues = values.map((v) => `"${escapeDoubleQuoted(v)}"`).join(' or ');
    for (const f of fieldList) {
      clauses.push(`${f}: (${formattedValues})`);
    }
  }

  return clauses.length ? clauses.join(' or\n') : '# No compatible IOCs or field names.';
}

export function buildCrowdStrikeQuery(items = [], fieldOverrides = {}) {
  if (!items.length) return '// No IOCs selected for CrowdStrike Falcon LogScale / FQL.';
  const fields = { ...DEFAULT_FIELD_MAP.crowdstrike, ...fieldOverrides };
  const groups = groupByCategory(items);
  const clauses = [];

  for (const [cat, values] of Object.entries(groups)) {
    if (!values.length || cat === 'mitre') continue;
    const fieldList = splitFields(fields[cat], DEFAULT_FIELD_MAP.crowdstrike[cat]);
    const quoted = values.map((v) => `"${escapeDoubleQuoted(v)}"`).join(', ');
    for (const f of fieldList) {
      clauses.push(`in(field="${f}", values=[${quoted}])`);
    }
  }

  return clauses.length ? clauses.join('\n| or ') : '// No compatible IOCs or field names.';
}

export function exportMarkdownReport(items = [], meta = {}) {
  const generatedAt = meta.timestamp || new Date().toISOString();
  const source = meta.source || 'Manual / Active Tab';
  const lines = [
    '## IOC Triage Summary',
    `- **Generated:** ${generatedAt}`,
    `- **Source:** ${source}`,
    `- **Total Indicators:** ${items.length}`,
    '',
  ];

  if (!items.length) {
    lines.push('_No indicators extracted._');
    return lines.join('\n');
  }

  lines.push('| Type | Indicator (Defanged) | Notes | Count |');
  lines.push('| :--- | :--- | :--- | ---: |');
  for (const item of items) {
    const safeVal = String(item.defanged || item.value).replace(/\|/g, '\\|');
    const note = item.unwrappedFrom
      ? `Unwrapped (${item.unwrappedFrom})`
      : item.isPrivate
        ? 'Private/Reserved IP'
        : 'External';
    lines.push(`| \`${item.type.toUpperCase()}\` | \`${safeVal}\` | ${note} | ${item.count ?? 1} |`);
  }

  if (meta.includeAttribution) {
    lines.push('');
    lines.push('_Triaged locally with TriageDeck_');
  }
  return lines.join('\n');
}

export function buildCaseNotes(items = [], caseInfo = {}, options = {}) {
  const {
    caseId = 'INC-0001',
    verdict = 'Escalate to Tier 2',
    severity = 'High',
    hostUser = 'Not specified',
    summary = 'Observed suspicious activity requiring investigation.',
    actions = [],
    timestamp = new Date().toISOString(),
  } = caseInfo;

  const mitreIds = items.filter((i) => i.type === 'mitre').map((i) => i.value);
  const indicators = items.filter((i) => i.type !== 'mitre');

  const lines = [
    `## SOC Triage Notes — ${caseId}`,
    `- **Timestamp (UTC):** ${timestamp}`,
    `- **Verdict:** ${verdict}`,
    `- **Severity:** ${severity}`,
    `- **Who / Where (Host & User):** ${hostUser || 'Not specified'}`,
    '',
    '### What Happened (5 Ws Summary)',
    summary || 'Observed suspicious activity requiring investigation.',
    '',
  ];

  if (mitreIds.length) {
    lines.push(`### MITRE ATT&CK Techniques`);
    lines.push(mitreIds.map((t) => `- \`${t}\``).join('\n'));
    lines.push('');
  }

  lines.push('### Containment & Next Actions');
  if (actions && actions.length) {
    actions.forEach((a) => lines.push(`- [x] ${a}`));
  } else {
    lines.push('- [ ] Review indicators and confirm scope in SIEM/EDR');
  }
  lines.push('');

  lines.push(`### Observed IOCs (Defanged — ${indicators.length})`);
  if (!indicators.length) {
    lines.push('_None extracted._');
  } else {
    lines.push('| Type | Indicator (Defanged) | Context |');
    lines.push('| :--- | :--- | :--- |');
    for (const item of indicators) {
      const safeVal = String(item.defanged || item.value).replace(/\|/g, '\\|');
      const ctx = item.unwrappedFrom
        ? `Unwrapped (${item.unwrappedFrom})`
        : item.isPrivate
          ? 'Private/Internal'
          : 'External';
      lines.push(`| \`${item.type.toUpperCase()}\` | \`${safeVal}\` | ${ctx} |`);
    }
  }

  if (options.includeAttribution) {
    lines.push('');
    lines.push('_Triaged locally with TriageDeck_');
  }
  return lines.join('\n');
}

function sanitizeCsvCell(val) {
  let str = String(val ?? '');
  // Neutralize Excel/Sheets CSV formula injection
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function exportCsv(items = [], options = {}) {
  const { defanged = true } = options;
  const header = ['type', 'indicator', 'raw_value', 'defanged_value', 'is_private', 'count'];
  const rows = [header.join(',')];
  for (const item of items) {
    const primary = defanged ? (item.defanged || item.value) : item.value;
    rows.push(
      [
        sanitizeCsvCell(item.type),
        sanitizeCsvCell(primary),
        sanitizeCsvCell(item.value),
        sanitizeCsvCell(item.defanged || item.value),
        sanitizeCsvCell(Boolean(item.isPrivate)),
        sanitizeCsvCell(item.count ?? 1),
      ].join(',')
    );
  }
  return rows.join('\n');
}

export function exportJson(items = [], meta = {}) {
  const counts = {};
  for (const item of items) {
    counts[item.type] = (counts[item.type] || 0) + 1;
  }
  return JSON.stringify(
    {
      tool: 'TriageDeck',
      generatedAt: meta.timestamp || new Date().toISOString(),
      source: meta.source || 'Manual / Active Tab',
      total: items.length,
      counts,
      indicators: items.map((item) => ({
        type: item.type,
        value: item.value,
        defanged: item.defanged || item.value,
        isPrivate: Boolean(item.isPrivate),
        count: item.count ?? 1,
      })),
    },
    null,
    2
  );
}
