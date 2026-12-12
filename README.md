# TriageDeck — Cyber & IT IOC Workbench

A local-first **Chrome Manifest V3 Side Panel** extension built for SOC analysts, IT admins, incident responders, pentesters, and developers.

## What It Does

1. **Extract, Unwrap & Defang Workbench**
   - Scan the active webpage (`activeTab` + `scripting` on click only), paste raw ticket/alert text, or right-click selected text.
   - Automatically **unwraps email security gateway links** (Microsoft Defender Safe Links, Proofpoint v2/v3, Mimecast, Google, Cisco, Barracuda) with a toggleable `UNWRAPPED` badge.
   - Refangs `hxxp`, `[.]`, `[:]`, `[at]`, extracts & deduplicates **IPv4, IPv6, Domains, URLs, MD5, SHA1, SHA256, CVEs, MITRE ATT&CK IDs (`T1xxx`/`T1xxx.xxx`), and Emails**, tags RFC1918/loopback/link-local IPs, and filters common filename false positives (`.exe`, `.json`, `.py`, `.zip`, `.sh`, etc.).
   - 1-click **Defang/Raw toggle**, copy single/selected/all, and **Threat Intel Lookups** (Free — 5 providers: VirusTotal, AbuseIPDB, Shodan, NVD, MITRE ATT&CK; Pro: URLScan, GreyNoise, AlienVault OTX, Cisco Talos, MalwareBazaar, ThreatFox + unlimited Custom Lookup URLs).
2. **Offline Security Decoders & Deobfuscators**
   - Auto-detects encoded payloads and runs **PowerShell `-EncodedCommand` (UTF-16LE / UTF-8) Deobfuscator** (with LOLBin & download-cradle flagging), **Email Link Unwrapper**, **Base64, URL, Hex, HTML Entity, Defang/Refang**, **JWT Inspector** (claims + expiry & `alg="none"` warnings), **Timestamp Converter** (Unix sec/ms, ISO-8601, **18-digit Windows FILETIME**, and **17-digit Chrome WebKit** timestamps), and **IPv4 CIDR Subnet Calculator** (with IP containment tester).
   - **Pro Pipeline:** Chain multiple steps (`URL Decode → Base64 Decode → PowerShell`) and save custom recipes.
3. **SOC Triage Workbench (`SOC` Tab)**
   - **Offline RFC 822 Phishing Email Header Analyzer:** Inspects SPF/DKIM/DMARC verdicts, flags `From` / `Return-Path` / `Reply-To` / display-name spoofing anomalies, maps chronological `Received` relay hops with delays, and extracts all IOCs in one click.
   - **Searchable Offline SOC Reference Cheat Sheet:** Filterable library of Windows Security/System/PowerShell Event IDs, all 29 Sysmon Event IDs, Windows Logon Types, MITRE ATT&CK techniques, and LOLBins with triage tips.
4. **SIEM Queries & 5 Ws Case Notes**
   - Converts extracted IOCs into **Splunk SPL**, **Microsoft Sentinel/Defender KQL**, **Elastic/Kibana KQL**, **CrowdStrike Falcon LogScale / FQL**, structured **5 Ws Case Escalation / Closure Notes** (with toggleable attribution footer), **Markdown** reports, formula-injection-safe **CSV**, or **JSON**.
   - Free tier handles up to 3 IOCs per query/export; **Pro ($15 one-time)** unlocks unlimited IOCs and custom SIEM field mappings.

## Local Development & Testing

```bash
# Run unit tests (38 tests across IOC, URL unwrap, PowerShell, email headers, SOC ref, decoders, lookups, exporters, and Polar licensing)
npm test

# Validate manifest, CSP/XSS hygiene, tests, and create dist/triagedeck-v1.1.0.zip
npm run package
```

### Load Unpacked in Chrome

1. Open `chrome://extensions` in Chrome (or Chromium/Edge/Brave).
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select `/home/antigravity/triagedeck/extension`.
4. Click the TriageDeck toolbar icon (or press `Alt+Shift+T`) to open the Side Panel.

### Testing Pro Locally

While `POLAR_ORGANIZATION_ID` is empty in `extension/src/core/config.js`, the **Settings** tab displays a **Local Dev Preview Mode** toggle so you can test every Pro feature before publishing. Once you insert your Polar.sh Organization ID, that dev switch automatically disappears.

## Store & Launch Assets

See the [`store/`](./store) directory:
- [`store/PRIVACY_POLICY.md`](./store/PRIVACY_POLICY.md)
- [`store/CHROME_WEB_STORE_LISTING.md`](./store/CHROME_WEB_STORE_LISTING.md)
- [`store/LAUNCH_CHECKLIST.md`](./store/LAUNCH_CHECKLIST.md)
