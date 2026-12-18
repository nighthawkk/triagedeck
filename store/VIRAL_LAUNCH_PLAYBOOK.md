# TriageDeck v1.1.0 — Viral Launch Playbook (Zero Ad Spend)

> Every post below is formatted in a **1-click Copy `text` code block** tailored for security practitioners (zero hype, zero fluff, full transparency on offline processing and zero host permissions). All **Chrome Web Store** links are pre-filled and ready to copy-paste!

---

## 1. Peak Launch Timing (India IST + US/EU Security Overlap)

Security engineers & SOC analysts browse social feeds between shift handovers and morning triage queues:
- **Best Days:** **Tuesday, Wednesday, or Thursday** (avoid Friday afternoons and weekends for technical launches).
- **Golden Window:** **6:30 PM – 8:30 PM IST** (`8:00 AM – 10:00 AM EST` / `1:00 PM – 3:00 PM UTC`) — catches Europe afternoon + US East Coast morning login wave simultaneously.
- **Sequencing Over 5 Days:**
  - **Day 1 (Tue):** LinkedIn native video + `r/blueteamsec`
  - **Day 2 (Wed):** Hacker News (`Show HN`) + X / InfoSec Mastodon thread
  - **Day 3 (Thu):** `r/cybersecurity` + `tl;dr sec` newsletter submission
  - **Day 4 (Fri):** `r/sysadmin` + `r/netsecstudents` + `Awesome-*` GitHub PRs
  - **Day 5 (Tue Week 2):** Product Hunt + Edge Add-ons announcement post

---

## 2. Copy-Paste Community Launch Posts

### A. Reddit — `r/blueteamsec` *(High-Trust Practitioner Post — Best Conversion)*

**Title:**
```text
I built a free, zero-telemetry Chrome Side Panel to replace 10 triage tabs (Safe Links unwrap, UTF-16LE PowerShell decoder, offline email header forensics, CrowdStrike/Sentinel/Splunk builders)
```

**Body:**
```text
Tier 1/2 triage keeps pulling us into sketchy web tools with telemetry or juggling 10 browser tabs just to unwrap a Safe Links URL, decode a PowerShell `-EncodedCommand`, inspect phishing headers, or format indicators for Sentinel/Splunk/CrowdStrike.

So I built **TriageDeck** — a 100% free, open-source, offline-first Chrome Manifest V3 Side Panel (`Alt+Shift+T`) with **zero host permissions** (`<all_urls>` is never requested) and **zero telemetry**.

What runs completely locally inside your browser:
1. Extract, Unwrap & Defang: Scans the active tab (`activeTab` on click only), pasted alerts, or right-click selections -> refangs `hxxp`/`[.]`/`[at]`, deduplicates IPv4/IPv6/domains/URLs/hashes/CVEs/MITRE IDs (`T1xxx`), tags private RFC1918 IPs, filters `.exe`/`.py`/`.json` filename false positives, and automatically unwraps Microsoft Safe Links, Proofpoint v2/v3, Mimecast, Cisco, Google, and Barracuda links.
2. PowerShell Deobfuscator: Decodes UTF-16LE & UTF-8 `-EncodedCommand` blobs, collapses backticks/string concat, extracts embedded IOCs, and flags IEX / download cradles / LOLBins.
3. Offline RFC 822 Phishing Header Analyzer: Parses SPF/DKIM/DMARC verdicts, flags `From` / `Return-Path` / `Reply-To` spoofing mismatches, reconstructs chronological `Received` hops + relay delays, and extracts header IOCs without uploading confidential emails.
4. Offline SOC Ref Cheat Sheet: Instant search across Windows Security/System/PowerShell Event IDs, all 29 Sysmon Event IDs, Logon Types, MITRE ATT&CK techniques, and LOLBins with triage tips.
5. Timestamps & Decoders: 18-digit Windows FILETIME, 17-digit Chrome WebKit, Unix/ISO, JWT Inspector (`alg=none`/expiry warnings), IPv4 CIDR subnet tester, and multi-step decoder pipelines.
6. SIEM Builders & 5 Ws Case Notes: One-click Splunk SPL, Sentinel/Defender KQL, Elastic KQL, CrowdStrike Falcon LogScale/FQL (customizable fields), plus live 5 Ws Case Notes / Markdown / CSV / JSON exports.

Built-in 11 Threat Intel buttons (VirusTotal, AbuseIPDB, Shodan, NVD, MITRE ATT&CK, URLScan, GreyNoise, OTX, Talos, MalwareBazaar, ThreatFox + custom internal template URLs) only open tabs when you click them.

Chrome Web Store: https://chromewebstore.google.com/detail/ghdilheldmllkffgpllpjgenallcamld
Source & Permission Audit (GitHub): https://github.com/nighthawkk/triagedeck

Would genuinely appreciate feedback from fellow blue teamers — what Event IDs, decoders, or SIEM formats should I add in v1.2?
```

---

### B. Reddit — `r/cybersecurity` *(Problem-Focused + Open Source Transparency)*

**Title:**
```text
Built a local-first Chrome Side Panel for SOC triage because pasting internal phishing headers and PowerShell payloads into random websites is terrifying
```

**Body:**
```text
Every incident responder has had that moment: you get a phish or EDR alert with a base64 UTF-16LE PowerShell blob, a Proofpoint/Safe Links URL, and raw `.eml` headers — and half the online decoders either log inputs, wrap telemetry, or sit behind slow ad-heavy pages.

I built **TriageDeck** (open source, 100% free, Chrome Manifest V3 Side Panel) so sensitive alert data stays strictly inside Chrome:

• Zero `<all_urls>` or install-time host permissions (`activeTab` runs only when you press Scan)
• Auto-unwraps Safe Links, Proofpoint v2/v3, Mimecast, Google, Cisco & Barracuda URLs
• Offline UTF-16LE PowerShell `-EncodedCommand` decoder + LOLBin risk flags
• Offline RFC 822 Email Header Analyzer (SPF/DKIM/DMARC + spoofing alerts + `Received` hops)
• Searchable offline SOC cheat sheet (Windows Event IDs, Sysmon 1–29, Logon Types, MITRE ATT&CK, LOLBins)
• 18-digit Windows FILETIME & 17-digit WebKit timestamp converter + JWT / CIDR calculator
• Instant Splunk SPL, Microsoft Sentinel KQL, Elastic KQL, CrowdStrike FQL & 5 Ws Case Notes export

Chrome Web Store: https://chromewebstore.google.com/detail/ghdilheldmllkffgpllpjgenallcamld
GitHub (audit permissions & run tests yourself): https://github.com/nighthawkk/triagedeck

Happy to hear what breaks or what workflow slows down your Tier 1 / Tier 2 queue most.
```

---

### C. Reddit — `r/sysadmin` & `r/netsecstudents` *(Admin/Study Utility Focus)*

**Title:**
```text
[Free Open-Source Tool] TriageDeck: Local Chrome side panel for AD FILETIME conversion, CIDR math, PowerShell -enc decoding & Windows/Sysmon Event IDs lookup
```

**Body:**
```text
Put together a lightweight Chrome/Edge Side Panel (`Alt+Shift+T`) aimed at sysadmins, IT helpdesk escalations, and blue-team students who deal with suspicious emails, logs, and subnets every week:

• Convert 18-digit Active Directory Windows FILETIME & Unix timestamps cleanly
• Quick IPv4 CIDR subnet calculator with live "is IP inside subnet?" tester
• Decode `-EncodedCommand` UTF-16LE PowerShell alerts and unwrap Safe Links / Proofpoint redirects locally
• Searchable offline reference for Windows Event IDs (`4624`, `4625`, `4688`, etc.), all 29 Sysmon events, Logon Types, MITRE IDs, and LOLBins
• Inspect raw phishing email headers offline (SPF/DKIM/DMARC + Return-Path / Reply-To spoofing checks)

Zero telemetry, zero accounts, zero `<all_urls>` permissions. Everything runs client-side.

Install: https://chromewebstore.google.com/detail/ghdilheldmllkffgpllpjgenallcamld
Source code: https://github.com/nighthawkk/triagedeck
```

---

### D. LinkedIn *(Upload `demo/triagedeck-demo.mp4` natively — DO NOT put links in post body!)*

**Main Post Body:**
```text
SOC analysts shouldn't need 10 open browser tabs (or sketchy telemetry-heavy web decoders) just to triage a single phishing alert.

Over the past week I built TriageDeck — a 100% free, local-first Chrome Side Panel workbench built specifically around Tier 1 / Tier 2 triage bottlenecks:

⚡ Unwrap Microsoft Safe Links, Proofpoint, Mimecast & Cisco URLs in 1 click (with defang display)
💻 Decode UTF-16LE PowerShell `-EncodedCommand` payloads & flag LOLBins offline
📧 Analyze raw RFC 822 email headers locally (SPF/DKIM/DMARC, Reply-To spoofing & relay hops)
📚 Search Windows Event IDs, all 29 Sysmon events, MITRE ATT&CK & LOLBins offline
⏱️ Convert 18-digit Windows FILETIME, WebKit & Unix timestamps + JWT/CIDR checks
📊 Generate Splunk SPL, Sentinel KQL, Elastic KQL, CrowdStrike FQL & 5 Ws Case Notes

Privacy-first architecture:
✅ Zero telemetry or analytics
✅ Zero <all_urls> or background host permissions
✅ 100% client-side execution inside the browser

Install link & open-source GitHub repo in the first comment 👇

What's the #1 repetitive copy-paste step that slows down your SOC shift?

#SOC #BlueTeam #CyberSecurity #DFIR #IncidentResponse #ThreatIntel #ChromeExtension
```

**First Comment *(Post immediately after publishing so LinkedIn doesn't throttle reach)*:**
```text
🔗 Chrome Web Store (100% Free): https://chromewebstore.google.com/detail/ghdilheldmllkffgpllpjgenallcamld
💻 Open-Source Code & Permission Audit (GitHub): https://github.com/nighthawkk/triagedeck
📄 Privacy Policy: https://nighthawkk.github.io/triagedeck/privacy.html
```

---

### E. Hacker News — `Show HN`

**Title (`<= 80 chars`):**
```text
Show HN: TriageDeck – Zero-telemetry Chrome side panel for SOC alert triage
```

**URL:**
```text
https://github.com/nighthawkk/triagedeck
```

**Maker First Comment *(Post right after submitting)*:**
```text
Hi HN — I built TriageDeck because triaging security tickets usually meant bouncing between 8–10 tabs: unwrapping Safe Links/Proofpoint URLs, decoding UTF-16LE PowerShell `-EncodedCommand` payloads, checking raw `.eml` headers for SPF/DKIM/DMARC spoofing, looking up Windows/Sysmon Event IDs, converting 18-digit AD FILETIME timestamps, and building Splunk/KQL/CrowdStrike queries.

Architecture constraints I held strictly:
1. 100% offline processing for every parser, decoder, email analyzer, reference DB, and SIEM exporter (vanilla ES modules, zero bundler, zero external runtime dependencies).
2. Zero `<all_urls>` or install-time host permissions — `activeTab` + `scripting` only trigger on an explicit user click or context-menu action, and strict DOM helpers prevent any unsafe sinks (enforced by automated tests + packaging checks).
3. Zero telemetry, zero analytics, and 100% free. Threat intel lookup tabs (VirusTotal, AbuseIPDB, Shodan, NVD, MITRE, URLScan, etc.) only open when explicitly clicked.

Chrome Web Store listing: https://chromewebstore.google.com/detail/ghdilheldmllkffgpllpjgenallcamld
39 unit tests + build/hygiene script (`npm test && npm run package`) are in the repo. Would love feedback from security folks and Chrome extension devs!
```

---

### F. X / InfoSec Mastodon (`infosec.exchange`) — 4-Post Thread

**Post 1 *(Attach `demo/triagedeck-demo.mp4` or `.gif`)*:**
```text
Built TriageDeck — a 100% free, local-first Chrome Side Panel workbench so SOC analysts can stop juggling 10 tabs per alert.

Zero telemetry. Zero <all_urls> host permissions. Runs 100% offline inside Chrome (Alt+Shift+T).

Watch the 35s workflow 🧵👇

🔗 https://chromewebstore.google.com/detail/ghdilheldmllkffgpllpjgenallcamld
💻 https://github.com/nighthawkk/triagedeck
```

**Post 2 *(Attach `store/cws-assets/02-powershell-deobfuscator.png`)*:**
```text
1/ Unwrap Microsoft Safe Links / Proofpoint / Mimecast URLs automatically & decode obfuscated UTF-16LE PowerShell `-EncodedCommand` payloads locally.

Flags IEX cradles & LOLBins (certutil, mshta, rundll32) and pulls embedded IOCs in one click — nothing leaves your browser.
```

**Post 3 *(Attach `store/cws-assets/03-offline-email-headers.png`)*:**
```text
2/ Never paste confidential `.eml` phishing headers into sketchy web tools again.

TriageDeck parses SPF/DKIM/DMARC, catches Return-Path & Reply-To BEC spoofing, maps chronological Received hops + relay delays, and extracts header IOCs 100% offline.
```

**Post 4 *(Attach `store/cws-assets/04-siem-queries-case-notes.png`)*:**
```text
3/ Wrap up tickets fast:
• Offline searchable Windows Event IDs, all 29 Sysmon events & MITRE ATT&CK cheat sheet
• 18-digit AD FILETIME + WebKit timestamps + JWT/CIDR tools
• One-click Splunk SPL, Sentinel KQL, Elastic KQL, CrowdStrike FQL & 5 Ws Case Notes

Star/audit the code: https://github.com/nighthawkk/triagedeck
```

---

### G. Product Hunt Submission Copy

**Tagline *(58 / 60 chars)*:**
```text
Local-first Chrome side panel for rapid SOC alert triage
```

**Short Description *(248 / 260 chars)*:**
```text
Stop juggling 10 tabs per incident. TriageDeck is a 100% free, zero-telemetry Chrome Side Panel to unwrap Safe Links, decode PowerShell, inspect phishing headers offline, search Windows/Sysmon/MITRE docs, and export Splunk/Sentinel/CrowdStrike queries.
```

**Maker Comment:**
```text
Hey Product Hunt! 👋

SOC analysts, IT admins, and incident responders lose hours every week copying IOCs across 10 browser tabs — unwrapping Defender Safe Links, decoding `-EncodedCommand` PowerShell payloads, pasting confidential phishing headers into external websites, looking up Event IDs, and hand-writing Splunk/KQL queries.

I built **TriageDeck** as a 100% free, local-first Chrome Manifest V3 Side Panel (`Alt+Shift+T`) with **zero host permissions**, **zero analytics**, and **39 automated unit tests**:

• Auto-unwrap Safe Links, Proofpoint v2/v3, Mimecast, Google, Cisco & Barracuda URLs
• Offline UTF-16LE PowerShell deobfuscator & LOLBin detector
• 100% offline RFC 822 email header analyzer (SPF/DKIM/DMARC & spoofing checks)
• Instant offline SOC Ref cheat sheet (Windows Event IDs, Sysmon 1–29, MITRE ATT&CK, LOLBins)
• 18-digit Windows FILETIME & WebKit timestamp converter + JWT / IPv4 CIDR tools
• One-click Splunk SPL, Microsoft Sentinel KQL, Elastic KQL, CrowdStrike FQL & 5 Ws Case Notes

Live Demo Video, GitHub Source, and Light + Dark Modes are ready out of the box. Would love your feedback!
```

---

## 3. Anti-Spam & Mod-Friendly Checklist (Before Posting on Reddit)

- Do **not** spam identical posts to 5 subreddits in 10 minutes — space posts across Days 1–4.
- Keep `GitHub` source link alongside the Chrome Web Store link in every security community post (`r/blueteamsec` & `r/cybersecurity` trust tools they can inspect).
- Highlight **zero `<all_urls>` permission** and **no remote code** in the first 3 lines — security mods flag opaque extensions immediately without that context.
- Engage authentically in comments and ask *"what Event ID / SIEM dialect should I add next?"* to trigger feedback-driven upvotes.

---

## 4. High-Leverage Free Organic Multipliers

1. **Publish on Microsoft Edge Add-ons (`$0` Fee):**
   - Many enterprise SOC teams running Microsoft Sentinel / Defender use Edge as their corporate browser.
   - Submit the exact same `dist/triagedeck-v1.1.0.zip` and `store/cws-assets/` images at [partner.microsoft.com/dashboard/microsoftedge](https://partner.microsoft.com/dashboard/microsoftedge).
2. **Submit to Curated Blue-Team Newsletters & GitHub Lists:**
   - **tl;dr sec** (Clint Gibler) — submit link + 2-sentence pitch for Chrome MV3 zero-telemetry SOC triage extension.
   - Submit PRs to GitHub `Awesome-SOC`, `Awesome-Incident-Response`, and `Awesome-Threat-Intelligence` lists once Chrome Web Store URL is live.
   - Share in legitimate study/blue-team communities (LetsDefend, TryHackMe, Black Hills InfoSec / Antisyphon Discord tool-share channels where permitted).
3. **Built-In Ticket Viral Loop:**
   - The **5 Ws Case Notes** and **Markdown Report** exports include a toggleable `_Triaged locally with TriageDeck_` footer — every time a Tier 1 analyst pastes triage notes into Jira, ServiceNow, or Slack, teammates see and ask for the extension.
4. **When to Flip On Monetization (`v1.2`):**
   - Wait until you hit **~500–1,000+ weekly active users** and **10+ 5-star store reviews** so free word-of-mouth compounds first.
   - Keep **100% of core triage free forever** (Extract, Unwrap, PowerShell, Headers, SOC Ref, Single Decoders, basic SIEM queries), and optionally gate team/power extras (unlimited bulk SIEM queries, custom SIEM field overrides, saved multi-step pipelines, 15-tab batch lookups) via Polar.sh (`$15` lifetime, `FREE_LAUNCH_MODE: false` in `extension/src/core/config.js`).
