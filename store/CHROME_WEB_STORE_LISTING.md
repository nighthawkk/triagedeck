# Chrome Web Store Listing Copy — TriageDeck (v1.1.0 Free Launch)

> All fields below match `extension/manifest.json` and the live v1.1.0 extension (`FREE_LAUNCH_MODE: true`, zero host permissions).

## Extension Name *(36 / 75 chars max)*
`TriageDeck — Cyber & IT IOC Workbench`

## Short Summary *(122 / 132 chars max — matches manifest description)*
`Local-first SOC side panel: unwrap links, deobfuscate PowerShell, parse headers, lookup threat intel & build SIEM queries.`

## Category
`Productivity` *(Secondary recommendation: `Developer Tools`)*

## Full Description

Stop juggling 10 browser tabs every time an alert, phishing email, or ticket hits your queue. **TriageDeck** is a fast, **100% free and offline-capable** Chrome Side Panel workbench built for Tier 1/Tier 2 SOC analysts, incident responders, IT admins, and security engineers.

### ⚡ EXTRACT, UNWRAP & DEFANG IOCs IN ONE CLICK
- Click **Scan Active Tab**, right-click any highlighted text, or paste raw logs/emails/alerts directly into the Side Panel.
- Automatically **unwraps email security gateway links** (Microsoft Defender Safe Links, Proofpoint v2/v3, Mimecast, Google, Cisco, Barracuda) with an `UNWRAPPED` badge so you triage the real destination immediately.
- Instantly extracts & deduplicates **IPv4, IPv6, Domains, URLs, MD5, SHA1, SHA256, CVEs, MITRE ATT&CK IDs (`T1xxx`/`T1xxx.xxx`), and Emails**.
- Automatically refangs `hxxp`, `[.]`, `[:]`, `[at]` on ingest and toggles **Defanged** display ON/OFF for safe ticket sharing.
- Automatically tags **RFC1918 / loopback / link-local IPs** (with a 1-click *Hide Private* filter) and blocks common file-extension false positives (`.exe`, `.json`, `.py`, `.zip`, `.ps1`, etc.).

### 🔍 ONE-CLICK THREAT INTEL LOOKUPS (11 BUILT-IN + UNLIMITED CUSTOM URLs)
- **All 11 built-in providers unlocked free:** VirusTotal, AbuseIPDB, Shodan, NVD (NIST CVE), MITRE ATT&CK, URLScan.io, GreyNoise, AlienVault OTX, Cisco Talos, MalwareBazaar, and ThreatFox.
- **Batch Lookup:** Open up to 15 selected IOC lookups in one click.
- **Custom Lookup Templates:** Add unlimited internal URLs for your own Splunk, Jira, MISP, OpenCTI, or Kibana dashboards using `{encoded}` or `{value}`.

### 🛠️ OFFLINE ANALYST DECODERS, POWERSHELL DEOBFUSCATOR & RECIPES
- **Auto-Detect:** Automatically recognizes PowerShell `-EncodedCommand` blobs, wrapped security URLs, raw email headers, JWTs, CIDRs, Base64, Hex, URL-encoding, Unix/FILETIME/WebKit timestamps, and defanged IOCs.
- **PowerShell Deobfuscator:** Decodes UTF-16LE and UTF-8 `-EncodedCommand` scripts, strips backtick/concatenation obfuscation, extracts embedded IOCs, and flags suspicious LOLBins & download cradles offline.
- **Timestamps & Forensics:** Converts Unix sec/ms, ISO-8601, **18-digit Windows FILETIME** (AD/NTFS), and **17-digit Chrome/WebKit** timestamps.
- **Core Decoders & Pipeline:** Base64 (URL-safe aware), URL, Hex, HTML Entities, Email Link Unwrapper, Defang/Refang, **JWT Inspector** (`alg=none` & expiry warnings), **IPv4 CIDR Calculator** (with live *IP-in-subnet* tester), plus saved **Multi-Step Decoder Pipelines**.

### 📧 OFFLINE EMAIL HEADER ANALYZER & SOC CHEAT SHEET
- **RFC 822 Phishing Header Analyzer:** Parses **SPF, DKIM, DMARC** verdicts, alerts on `From` / `Return-Path` / `Reply-To` / display-name spoofing mismatches, reconstructs chronological `Received` hops with relay delays, and extracts all header IOCs in one click — 100% locally without uploading sensitive `.eml` headers.
- **Searchable Offline SOC Reference:** Instant cheat sheet covering Windows Security/System/PowerShell Event IDs, all 29 Sysmon Event IDs, Windows Logon Types, MITRE ATT&CK techniques, and LOLBins with triage tips.

### 📊 SIEM QUERIES, CROWDSTRIKE FQL & 5 Ws CASE NOTES
- Instantly convert unlimited extracted or selected IOCs into ready-to-run **Splunk SPL**, **Microsoft Sentinel / Defender KQL**, **Elastic / Kibana KQL**, **CrowdStrike Falcon LogScale / FQL** (all with customizable field mappings), structured **5 Ws Case Escalation / Closure Notes**, **Markdown Incident Reports**, formula-injection-safe **CSV**, or **JSON**.

### 🔒 PRIVACY & ZERO-TRUST BY DESIGN
- **100% Client-Side & Free:** All IOC parsing, email header analysis, PowerShell deobfuscation, decoding, and query generation run offline in your browser — no accounts, no paywalls, no ads.
- **Minimal Permissions:** Uses `activeTab` + `scripting` only when you click *Scan Active Tab* or a context menu option — **zero `<all_urls>` permission**, **zero host permissions**, and no background page scraping.
- **Zero Telemetry:** Zero analytics or tracking; external tabs open only when you click a Threat Intel provider.

---

## Store Media Kit Checklist (`store/cws-assets/`)

- `01-extract-unwrap-iocs.png` (`1280×800`, opaque RGB PNG)
- `02-powershell-deobfuscator.png` (`1280×800`, opaque RGB PNG)
- `03-offline-email-headers.png` (`1280×800`, opaque RGB PNG)
- `04-siem-queries-case-notes.png` (`1280×800`, opaque RGB PNG)
- `05-light-mode-soc-ref.png` (`1280×800`, opaque RGB PNG)
- `promo-small-440x280.png` (`440×280`, opaque RGB PNG — **Upload to Small promo tile**)
- `promo-marquee-1400x560.png` (`1400×560`, opaque RGB PNG — **Upload to Marquee promo tile**)

---

## Chrome Web Store Privacy Practices Tab — Copy-Paste Justifications

- **Single Purpose Description:**
  > TriageDeck is a local-first cybersecurity and IT triage side panel that extracts and defangs indicators of compromise (IOCs), unwraps security redirect links, deobfuscates PowerShell, analyzes RFC 822 email headers offline, provides an offline SOC reference cheat sheet, opens user-chosen threat intelligence lookups, and exports SIEM queries and case notes.

- **`sidePanel` justification:**
  > Displays the TriageDeck workbench alongside the user's current ticket, blog, or web console without covering page content or losing state across tabs.

- **`activeTab` justification:**
  > Allows the user to explicitly scan the currently focused webpage for IOCs only when they click "Scan Active Tab" or the right-click context menu action.

- **`scripting` justification:**
  > Reads `document.body.innerText` from the active tab solely upon explicit user click so TriageDeck can extract IP addresses, domains, hashes, URLs, CVEs, and MITRE ATT&CK IDs locally without requesting `<all_urls>` or any install-time host permissions.

- **`contextMenus` justification:**
  > Adds right-click options ("Extract IOCs in TriageDeck", "Decode Selection in TriageDeck", "Scan Page for IOCs in TriageDeck") to send highlighted text directly to the side panel.

- **`storage` justification:**
  > Persists user preferences (light/dark theme, enabled lookup buttons, custom lookup templates, custom SIEM field mappings, and saved decoder recipes) strictly locally inside `chrome.storage.local`.

- **Remote Code certification:**
  > Select **No, I am not using remote code**. All JavaScript, HTML, CSS, reference databases, and parsers are bundled inside the extension ZIP package.

- **Data Usage Disclosures (Privacy Practices Tab):**
  - Check **"I do not collect or use user data"** (no personal data, browsing history, clipboard contents, email headers, or IOC data leaves the user's device; the extension declares zero host permissions).
