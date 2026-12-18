# Chrome Web Store Listing — Copy-Paste Ready (TriageDeck v1.1.0)

> Every dashboard field below is wrapped in its own `text` code block so you can **1-click Copy** and paste straight into the Chrome Web Store Developer Console.

---

## 1. Store Listing Tab

### Extension Name *(36 / 75 chars)*
```text
TriageDeck — Cyber & IT IOC Workbench
```

### Short Summary *(122 / 132 chars)*
```text
Local-first SOC side panel: unwrap links, deobfuscate PowerShell, parse headers, lookup threat intel & build SIEM queries.
```

### Category
```text
Productivity
```

### Language
```text
English
```

### Full Description *(Plain text formatted specifically for Chrome Web Store)*
```text
TriageDeck is a free, local-first Chrome Side Panel workbench built for security analysts, incident responders, and IT administrators. Instead of switching between multiple browser tabs or pasting sensitive logs into external websites, you can extract indicators, deobfuscate scripts, analyze email headers, and prepare investigation queries directly inside your browser.

Extract, Unwrap, and Defang Indicators
• Scan the currently active tab on click, paste raw alert text or tickets, or right-click highlighted text to inspect indicators immediately.
• Automatically extract and deduplicate IPv4 addresses, IPv6 addresses, domains, URLs, file hashes, vulnerability IDs (CVEs), adversary technique IDs, and email addresses.
• Unwrap protected redirect links from common email security gateways so you can see the underlying destination URL right away.
• Defang and refang indicators safely for incident tickets, flag private or loopback IP ranges, and filter out common executable or script filenames.

Threat Intelligence Lookups
• Open any extracted indicator directly in your choice of 11 built-in public threat intelligence and vulnerability web portals on click.
• Open selected indicators across your preferred lookup site in batches of up to 15 tabs.
• Add unlimited custom lookup URL templates for your team's internal dashboards or ticketing systems.

Offline Security Decoders and PowerShell Deobfuscation
• Automatically detect encoded blobs, PowerShell commands, protected redirect URLs, email headers, JSON Web Tokens (JWTs), IPv4 subnets, and timestamps.
• Decode UTF-16LE and UTF-8 Base64-encoded PowerShell scripts offline, clean up backticks and concatenated strings, extract embedded indicators, and flag risky download or execution commands.
• Convert Unix timestamps, ISO dates, 18-digit Windows file timestamps, and 17-digit browser timestamps in one view.
• Inspect JWT claims and expiration warnings, compute IPv4 CIDR ranges with live IP containment checks, and chain multi-step decoder pipelines.

Offline Email Header Analyzer and Security Reference
• Analyze raw email headers completely offline to review sender authentication verdicts (SPF, DKIM, and DMARC), spot reply-to or domain spoofing mismatches, trace delivery hops with relay delays, and extract embedded indicators.
• Search a curated offline reference covering common Windows security event IDs, system monitoring event IDs, logon types, adversary technique IDs, and commonly abused administrative binaries.

Query Builders and Investigation Notes
• Convert selected or extracted indicators into ready-to-run search syntax for popular SIEM and EDR query languages (SPL, KQL, and FQL) with customizable field names.
• Build structured incident handover notes using a guided form, or export indicators as formatted Markdown tables, formula-safe CSV files, or JSON.

Privacy First by Design
• 100% client-side processing: indicator parsing, script decoding, header analysis, and query generation happen locally inside your browser.
• Minimal permissions: page text is read only when you click Scan Active Tab or choose a right-click menu action, with zero install-time host permissions or background scraping.
• Zero telemetry: no analytics, no tracking, and no accounts required. External lookup websites open only when you click a lookup button.
```

### Official Homepage URL
```text
https://nighthawkk.github.io/triagedeck/
```

### Support URL
```text
https://github.com/nighthawkk/triagedeck/issues
```

### Developer / Support Email
```text
akdapunk@gmail.com
```

---

## 2. Graphic Assets (`store/cws-assets/`)

- **Store Icon (`128×128` RGBA PNG, 96×96 artwork + 16px transparent padding):** `store/cws-assets/store-icon-128x128.png`
- **Screenshots (`1280×800` RGB PNG, upload all 5):**
  1. `store/cws-assets/01-extract-unwrap-iocs.png`
  2. `store/cws-assets/02-powershell-deobfuscator.png`
  3. `store/cws-assets/03-offline-email-headers.png`
  4. `store/cws-assets/04-siem-queries-case-notes.png`
  5. `store/cws-assets/05-light-mode-soc-ref.png`
- **Small Promo Tile (`440×280` RGB PNG):** `store/cws-assets/promo-small-440x280.png`
- **Marquee Promo Tile (`1400×560` RGB PNG):** `store/cws-assets/promo-marquee-1400x560.png`

---

## 3. Privacy Practices Tab

### Single Purpose Description
```text
TriageDeck is a local-first cybersecurity and IT triage side panel that extracts and defangs indicators of compromise (IOCs), unwraps security redirect links, deobfuscates PowerShell, analyzes RFC 822 email headers offline, provides an offline SOC reference cheat sheet, opens user-chosen threat intelligence lookups, and exports SIEM queries and case notes.
```

### `sidePanel` Justification
```text
Displays the TriageDeck workbench alongside the user's current ticket, blog, or web console without covering page content or losing state across tabs.
```

### `activeTab` Justification
```text
Allows the user to explicitly scan the currently focused webpage for IOCs only when they click "Scan Active Tab" or trigger the right-click context menu action.
```

### `scripting` Justification
```text
Reads visible document.body.innerText from the active browser tab (including accessible subframes) solely upon explicit user click ("Scan Active Tab" or right-click menu) so TriageDeck can extract technical indicators locally inside the browser without declaring install-time host permissions.
```

### Optional Host Permissions Justification (`http://*/*` and `https://*/*`)
```text
TriageDeck declares zero install-time host_permissions so users are never prompted for broad website access on installation. Because Chrome's Side Panel stays open when an analyst switches between browser tabs without re-clicking the toolbar icon, activeTab alone does not follow tab switches inside an already-open Side Panel. Declaring http://*/* and https://*/* strictly under optional_host_permissions allows TriageDeck to prompt for runtime webpage read permission only when the user explicitly clicks "Scan Active Tab" on a tab lacking activeTab access, or when the user enables 1-Click Scan Access in Settings. No background scripts access webpages automatically, no page contents are transmitted off-device, and users can revoke the optional permission at any time from Settings.
```

### `contextMenus` Justification
```text
Adds right-click options ("Extract IOCs in TriageDeck", "Decode Selection in TriageDeck", "Scan Page for IOCs in TriageDeck") to send highlighted text directly to the side panel.
```

### `storage` Justification
```text
Persists user preferences (light/dark theme, enabled lookup buttons, custom lookup templates, custom SIEM field mappings, and saved decoder recipes) strictly locally inside chrome.storage.local.
```

### Remote Code Certification
```text
No, I am not using remote code. All JavaScript, HTML, CSS, reference databases, and parsers are bundled inside the uploaded extension ZIP package.
```

### Data Usage Disclosures
```text
Select: "I do not collect or use user data" (No personal data, browsing history, clipboard contents, email headers, or IOC data leaves the user's device; the extension declares zero install-time host permissions and reads page text only on explicit user click.)
```

### Privacy Policy URL
```text
https://nighthawkk.github.io/triagedeck/privacy.html
```
