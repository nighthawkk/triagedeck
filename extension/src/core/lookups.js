/**
 * Threat intelligence providers and safe custom lookup URL builder.
 */

export const BUILTIN_PROVIDERS = Object.freeze([
  // Free Tier (4 providers)
  {
    id: 'virustotal',
    name: 'VirusTotal',
    tier: 'free',
    supportedTypes: ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256'],
    buildTemplate: (ioc) => {
      if (ioc.type === 'ipv4' || ioc.type === 'ipv6') {
        return `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(ioc.value)}`;
      }
      if (ioc.type === 'domain') {
        return `https://www.virustotal.com/gui/domain/${encodeURIComponent(ioc.value)}`;
      }
      if (ioc.type === 'url') {
        return `https://www.virustotal.com/gui/search/${encodeURIComponent(ioc.value)}`;
      }
      return `https://www.virustotal.com/gui/file/${encodeURIComponent(ioc.value)}`;
    },
  },
  {
    id: 'abuseipdb',
    name: 'AbuseIPDB',
    tier: 'free',
    supportedTypes: ['ipv4', 'ipv6'],
    template: 'https://www.abuseipdb.com/check/{encoded}',
  },
  {
    id: 'shodan',
    name: 'Shodan',
    tier: 'free',
    supportedTypes: ['ipv4', 'ipv6', 'domain'],
    buildTemplate: (ioc) =>
      ioc.type === 'domain'
        ? `https://www.shodan.io/search?query=${encodeURIComponent(`hostname:${ioc.value}`)}`
        : `https://www.shodan.io/host/${encodeURIComponent(ioc.value)}`,
  },
  {
    id: 'nvd',
    name: 'NVD (NIST CVE)',
    tier: 'free',
    supportedTypes: ['cve'],
    template: 'https://nvd.nist.gov/vuln/detail/{encoded}',
  },
  {
    id: 'mitre_attack',
    name: 'MITRE ATT&CK',
    tier: 'free',
    supportedTypes: ['mitre'],
    buildTemplate: (ioc) => {
      const path = ioc.value.split('.').map((p) => encodeURIComponent(p)).join('/');
      return `https://attack.mitre.org/techniques/${path}/`;
    },
  },

  // Pro Tier (6 additional built-in providers + custom URLs)
  {
    id: 'urlscan',
    name: 'URLScan.io',
    tier: 'pro',
    supportedTypes: ['domain', 'ipv4', 'url'],
    buildTemplate: (ioc) => {
      if (ioc.type === 'domain') return `https://urlscan.io/domain/${encodeURIComponent(ioc.value)}`;
      if (ioc.type === 'ipv4') return `https://urlscan.io/ip/${encodeURIComponent(ioc.value)}`;
      return `https://urlscan.io/search/#${encodeURIComponent(ioc.value)}`;
    },
  },
  {
    id: 'greynoise',
    name: 'GreyNoise',
    tier: 'pro',
    supportedTypes: ['ipv4'],
    template: 'https://viz.greynoise.io/ip/{encoded}',
  },
  {
    id: 'otx',
    name: 'AlienVault OTX',
    tier: 'pro',
    supportedTypes: ['ipv4', 'domain', 'md5', 'sha1', 'sha256', 'cve'],
    buildTemplate: (ioc) => {
      if (ioc.type === 'ipv4') return `https://otx.alienvault.com/indicator/ip/${encodeURIComponent(ioc.value)}`;
      if (ioc.type === 'domain') return `https://otx.alienvault.com/indicator/domain/${encodeURIComponent(ioc.value)}`;
      if (ioc.type === 'cve') return `https://otx.alienvault.com/indicator/cve/${encodeURIComponent(ioc.value)}`;
      return `https://otx.alienvault.com/indicator/file/${encodeURIComponent(ioc.value)}`;
    },
  },
  {
    id: 'talos',
    name: 'Cisco Talos',
    tier: 'pro',
    supportedTypes: ['ipv4', 'domain'],
    template: 'https://talosintelligence.com/reputation_center/lookup?search={encoded}',
  },
  {
    id: 'malwarebazaar',
    name: 'MalwareBazaar',
    tier: 'pro',
    supportedTypes: ['md5', 'sha1', 'sha256'],
    template: 'https://bazaar.abuse.ch/browse.php?search={encoded}',
  },
  {
    id: 'threatfox',
    name: 'ThreatFox',
    tier: 'pro',
    supportedTypes: ['ipv4', 'domain', 'md5', 'sha1', 'sha256'],
    template: 'https://threatfox.abuse.ch/browse.php?search=ioc%3A{encoded}',
  },
]);

/**
 * Ensure a URL strictly uses http: or https: protocol (prevents javascript:, data:, chrome:, file: injection).
 */
export function isSafeHttpUrl(urlString) {
  if (!urlString || typeof urlString !== 'string') return false;
  try {
    const parsed = new URL(urlString.trim());
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

/**
 * Validate a custom provider template string (must be http(s) and include {value} or {encoded}).
 */
export function validateCustomProvider({ name, template, supportedTypes }) {
  const cleanName = String(name ?? '').trim();
  const cleanTemplate = String(template ?? '').trim();
  if (!cleanName) {
    return { ok: false, error: 'Provider name is required' };
  }
  if (!cleanTemplate.includes('{value}') && !cleanTemplate.includes('{encoded}')) {
    return { ok: false, error: 'Template must include {encoded} or {value}' };
  }
  const testUrl = cleanTemplate.replace(/\{encoded\}|\{value\}/g, '1.1.1.1');
  if (!isSafeHttpUrl(testUrl)) {
    return { ok: false, error: 'URL must start with https:// or http://' };
  }
  const types = Array.isArray(supportedTypes) && supportedTypes.length > 0
    ? supportedTypes
    : ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'cve', 'email'];
  return {
    ok: true,
    provider: {
      id: `custom_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      name: cleanName,
      tier: 'pro',
      custom: true,
      supportedTypes: types,
      template: cleanTemplate,
    },
  };
}

/**
 * Build a validated lookup URL for a given provider + IOC object.
 */
export function buildLookupUrl(provider, ioc) {
  if (!provider || !ioc || !ioc.value) return null;
  if (Array.isArray(provider.supportedTypes) && !provider.supportedTypes.includes(ioc.type)) {
    return null;
  }

  let candidate = null;
  if (typeof provider.buildTemplate === 'function') {
    candidate = provider.buildTemplate(ioc);
  } else if (typeof provider.template === 'string') {
    const encoded = encodeURIComponent(ioc.value);
    candidate = provider.template
      .replace(/\{encoded\}/g, encoded)
      .replace(/\{value\}/g, ioc.value);
  }

  return isSafeHttpUrl(candidate) ? candidate : null;
}

/**
 * Return matching providers for an IOC type, filtered by enabled IDs and optional Pro lock info.
 */
export function getProvidersForIoc(iocType, { customProviders = [], disabledIds = [], isPro = false } = {}) {
  const disabledSet = new Set(disabledIds);
  const all = [...BUILTIN_PROVIDERS, ...(isPro ? customProviders : [])];
  return all
    .filter((p) => !disabledSet.has(p.id) && p.supportedTypes.includes(iocType))
    .map((p) => ({
      ...p,
      locked: p.tier === 'pro' && !isPro,
    }));
}
