# Privacy Policy for TriageDeck

**Effective Date:** December 18, 2026

TriageDeck ("the Extension") is a 100% free, local-first cybersecurity and IT indicator-of-compromise (IOC) workbench built for Chrome's Side Panel. We designed TriageDeck so your incident tickets, phishing emails, PowerShell scripts, logs, tokens, and browsing activity stay strictly on your device.

## 1. Data We Do Not Collect
- TriageDeck **does not** collect, transmit, sell, or store your browsing history, page contents, clipboard contents, extracted IOCs, unwrapped URLs, raw email headers, deobfuscated scripts, JWTs, or generated SIEM queries on any external server.
- TriageDeck uses **zero analytics**, **zero telemetry**, **zero user accounts**, and **zero third-party tracking SDKs**.
- TriageDeck declares **zero install-time host permissions** (`<all_urls>` is never requested at install time; no background scraping occurs).

## 2. How Permissions Are Used
- **`activeTab` and `scripting`:** Used **only** when you explicitly click **"Scan Active Tab"** or select **"Scan Page for IOCs in TriageDeck"** from the right-click context menu. Visible page text is parsed entirely inside your browser and is never uploaded anywhere.
- **`optional_host_permissions` (`http://*/*` and `https://*/*`):** Never granted at install time. Requested only on demand if you click **"Scan Active Tab"** after switching browser tabs while the Side Panel remains open, or if you explicitly enable **"1-Click Scan Access"** inside Settings. You can revoke this runtime permission at any time from Settings or Chrome's extension details page.
- **`sidePanel` and `contextMenus`:** Used to display the TriageDeck workbench in Chrome's Side Panel and provide right-click shortcuts for highlighted text.
- **`storage`:** Stores your local UI preferences (light/dark theme, enabled Threat Intel lookup buttons, custom lookup URL templates, custom SIEM field mappings, and saved decoder recipes) strictly inside Chrome's local storage (`chrome.storage.local`).

## 3. Local-First Processing & User-Initiated External Links
- All core triage engines — including IOC extraction/defanging, Safe Links / Proofpoint URL unwrapping, UTF-16LE PowerShell deobfuscation, RFC 822 phishing email header analysis, Windows/Sysmon/MITRE offline reference lookup, JWT inspection, CIDR math, CrowdStrike/Splunk/Sentinel/Elastic query building, and 5 Ws Case Notes — execute **100% offline inside your browser**.
- **User-Initiated Threat Intel Lookups:** TriageDeck opens an external URL **only** when you click a lookup button (e.g., VirusTotal, AbuseIPDB, Shodan, NVD, MITRE ATT&CK, URLScan.io, GreyNoise, AlienVault OTX, Cisco Talos, MalwareBazaar, ThreatFox, or a custom URL you configured). Clicking a lookup button simply opens that provider's web search URL in a new browser tab, governed by that provider's own privacy policy.

## 4. Data Retention & Deletion
All settings live locally on your device inside `chrome.storage.local`. You can remove all saved preferences at any time by clearing extension storage or uninstalling TriageDeck from Chrome.

## 5. Contact
For privacy questions or support, contact: **akdapunk@gmail.com**
