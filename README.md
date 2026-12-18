<div align="center">

<img src="store/cws-assets/store-icon-128x128.png" width="92" alt="TriageDeck Logo" />

# TriageDeck

**Local-first Chrome Manifest V3 Side Panel workbench for SOC analysts, incident responders, and security engineers.**

[![Install on Chrome Web Store](https://img.shields.io/badge/Chrome%20Web%20Store-Install%20Free-22d3ee?style=flat-square&logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/ghdilheldmllkffgpllpjgenallcamld)
![Chrome MV3](https://img.shields.io/badge/Chrome-Manifest%20V3-22d3ee?style=flat-square&logo=googlechrome&logoColor=white)
![100% Free & Offline](https://img.shields.io/badge/Price-100%25%20Free%20%26%20Offline-10b981?style=flat-square)
![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero-0ea5e9?style=flat-square)
![Host Permissions](https://img.shields.io/badge/Host%20Permissions-None%20(Zero%20%3Call__urls%3E)-10b981?style=flat-square)
![Tests](https://img.shields.io/badge/Unit%20Tests-39%20Passing-22c55e?style=flat-square)
![Themes](https://img.shields.io/badge/Theme-Dark%20%26%20Light-334155?style=flat-square)

[Live Demo](#-live-demo) · [Features](#-soc-pain-points-solved) · [Screenshots](#-screenshots) · [Threat Intel](#-threat-intel-lookups) · [Privacy Audit](#-zero-trust-security--permission-audit) · [Install & Dev](#-install--local-development)

</div>

---

Stop juggling 10 browser tabs every time a phishing email, PowerShell alert, or ticket hits your queue. **TriageDeck** sits cleanly inside Chrome's Side Panel (`Alt+Shift+T`) and processes everything **100% offline in your browser** — no accounts, no paywalls, no ads, and zero telemetry.

---

## 🎬 Live Demo

<div align="center">
  <img src="demo/triagedeck-demo.gif" width="840" alt="TriageDeck v1.1.0 Dark Mode Workflow Demo" />
</div>

<p align="center">
  <b>Full HD 1280×720 Videos:</b>&nbsp;
  <a href="https://github.com/nighthawkk/triagedeck/raw/main/demo/triagedeck-demo.mp4">Dark Mode Demo (.mp4)</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/nighthawkk/triagedeck/raw/main/demo/triagedeck-demo-light.mp4">Light Mode Demo (.mp4)</a>
</p>

<details>
<summary>☀️ <b>Watch Light Mode Demo (GIF)</b></summary>

<div align="center">
  <br />
  <img src="demo/triagedeck-demo-light.gif" width="840" alt="TriageDeck v1.1.0 Light Mode Workflow Demo" />
</div>

</details>

---

## 🛠️ SOC Pain Points Solved

| Workflow | What TriageDeck Does Offline |
| :--- | :--- |
| **1. Extract, Unwrap & Defang** | Scans active tabs on click (`activeTab`), pasted tickets, or right-click selections; refangs `hxxp`/`[.]`/`[at]`; deduplicates **IPv4, IPv6, Domains, URLs, MD5/SHA1/SHA256, CVEs, MITRE ATT&CK IDs (`T1xxx`), and Emails**; auto-unwraps **Safe Links, Proofpoint v2/v3, Mimecast, Google, Cisco, and Barracuda** URLs with an `UNWRAPPED` badge; tags RFC1918/private IPs and filters file-extension false positives (`.exe`, `.py`, `.zip`, `.json`). |
| **2. PowerShell Deobfuscator** | Decodes **UTF-16LE & UTF-8 `-EncodedCommand`** blobs, collapses backtick & string-concat obfuscation, extracts embedded IOCs, and highlights risky primitives (`IEX`, download cradles, and LOLBins). |
| **3. Offline Email Header Analyzer** | Analyzes raw RFC 822 `.eml` headers without uploading sensitive emails: displays **SPF, DKIM, and DMARC** status pills, flags `From` / `Return-Path` / `Reply-To` / display-name spoofing anomalies, maps chronological `Received` hops with relay delays, and extracts header IOCs in one click. |
| **4. Offline SOC Ref Cheat Sheet** | Instant local search & category filter across **Windows Security/System/PowerShell Event IDs**, all **29 Sysmon Event IDs**, **Windows Logon Types**, **MITRE ATT&CK** techniques, and **LOLBins** with triage tips. |
| **5. Forensic Timestamps & Decoders** | Auto-detects **18-digit Windows FILETIME**, **17-digit Chrome/WebKit**, Unix sec/ms, and ISO-8601 timestamps; includes Base64, URL, Hex, HTML Entities, **JWT Inspector** (`alg=none` & expiry warnings), **IPv4 CIDR Calculator** (live IP containment check), and multi-step **Decoder Pipelines**. |
| **6. SIEM Queries & 5 Ws Case Notes** | One-click query builder for **Splunk SPL**, **Microsoft Sentinel / Defender KQL**, **Elastic / Kibana KQL**, **CrowdStrike Falcon LogScale / FQL** (with customizable field mappings), plus a live **5 Ws Case Escalation / Closure Notes** generator, Markdown reports, formula-safe CSV, and JSON. |

---

## 📸 Screenshots

<table>
  <tr>
    <td width="50%" align="center">
      <b>Extract, Safe Links Unwrap & 11 Threat Lookups</b><br /><br />
      <img src="store/cws-assets/01-extract-unwrap-iocs.png" alt="Extract and Unwrap IOCs" />
    </td>
    <td width="50%" align="center">
      <b>Offline PowerShell -EncodedCommand Deobfuscator</b><br /><br />
      <img src="store/cws-assets/02-powershell-deobfuscator.png" alt="PowerShell Deobfuscator" />
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <b>100% Offline RFC 822 Phishing Header Forensics</b><br /><br />
      <img src="store/cws-assets/03-offline-email-headers.png" alt="Offline Email Header Analyzer" />
    </td>
    <td width="50%" align="center">
      <b>SIEM Queries (Splunk/KQL/FQL) & 5 Ws Case Notes</b><br /><br />
      <img src="store/cws-assets/04-siem-queries-case-notes.png" alt="SIEM Queries and Case Notes" />
    </td>
  </tr>
</table>

<p align="center">
  <b>Light Mode &amp; Offline Searchable SOC Reference (Windows Event IDs · Sysmon 1–29 · MITRE · LOLBins)</b><br /><br />
  <img src="store/cws-assets/05-light-mode-soc-ref.png" width="760" alt="Light Mode SOC Reference" />
</p>

---

## 🔍 Threat Intel Lookups

All **11 built-in Threat Intel providers** and custom templates are **unlocked for free** — tabs open only when you click them:

- **Built-in:** VirusTotal · AbuseIPDB · Shodan · NVD (NIST CVE) · MITRE ATT&CK · URLScan.io · GreyNoise · AlienVault OTX · Cisco Talos · MalwareBazaar · ThreatFox
- **Batch Lookup:** Open up to 15 selected IOC lookups in one click.
- **Custom Templates:** Add internal URLs for Splunk, Jira, MISP, OpenCTI, or Kibana using `{encoded}` or `{value}`.

---

## 🔒 Zero-Trust Security & Permission Audit

TriageDeck declares **zero host permissions** (`<all_urls>` is never requested) and collects **zero user data**:

| Permission | Purpose | Scope |
| :--- | :--- | :--- |
| `sidePanel` | Opens TriageDeck alongside tickets/consoles | Browser UI only |
| `activeTab` | Scans the current page **only** when clicked | Explicit click / context menu only |
| `scripting` | Reads `document.body.innerText` on explicit scan | Client-side parsing only |
| `contextMenus` | Right-click shortcuts (`Extract`, `Decode`, `Scan Page`) | Highlighted selection only |
| `storage` | Saves theme, provider toggles, field maps, and recipes | Local `chrome.storage.local` |

Read the full policy: **[https://nighthawkk.github.io/triagedeck/privacy.html](https://nighthawkk.github.io/triagedeck/privacy.html)**

---

## 🚀 Install & Local Development

### Install from Chrome Web Store *(Recommended)*

[![Install TriageDeck on Chrome Web Store](https://img.shields.io/badge/Install%20from-Chrome%20Web%20Store-22d3ee?style=for-the-badge&logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/ghdilheldmllkffgpllpjgenallcamld)

> Click **Add to Chrome**, then click the TriageDeck toolbar icon or press **`Alt+Shift+T`** to open the Side Panel.

### Load Unpacked in Chrome / Brave / Edge *(Developer Mode)*

```bash
git clone https://github.com/nighthawkk/triagedeck.git
```

1. Open `chrome://extensions` and enable **Developer mode** (top right).
2. Click **Load unpacked** and select the `triagedeck/extension` folder.
3. Click the TriageDeck toolbar icon or press **`Alt+Shift+T`** to open the Side Panel.

### Run Tests & Build Store ZIP

```bash
cd triagedeck

# Run unit test suite (39 tests across IOC, URL unwrap, PowerShell, headers, SOC Ref, decoders, lookups, exporters)
npm test

# Validate manifest limits, MV3 CSP, JS syntax, XSS hygiene, run tests, and build dist/triagedeck-v1.1.0.zip
npm run package
```

---

## 📁 Project Resources & Support

- **Overview & Docs:** [nighthawkk.github.io/triagedeck](https://nighthawkk.github.io/triagedeck/)
- **Store Listing & Launch Assets:** [`store/`](./store) · [`store/CHROME_WEB_STORE_LISTING.md`](./store/CHROME_WEB_STORE_LISTING.md) · [`store/LAUNCH_CHECKLIST.md`](./store/LAUNCH_CHECKLIST.md)
- **Support & Feedback:** [GitHub Issues](https://github.com/nighthawkk/triagedeck/issues) · [akdapunk@gmail.com](mailto:akdapunk@gmail.com)
