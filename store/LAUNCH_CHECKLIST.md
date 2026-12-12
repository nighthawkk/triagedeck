# TriageDeck v1.1.0 — Chrome Web Store Launch Checklist

Follow these steps in order to publish **TriageDeck v1.1.0 (100% Free & Local-First Launch)** to the Chrome Web Store with **zero backend servers** and **zero host permissions**.

---

## Phase 1: Public Privacy Policy (`nighthawkk.github.io`)

Chrome Web Store requires a public HTTPS Privacy Policy URL on the Privacy Practices tab. Fastest `$0` option using GitHub Pages:

1. Support email (`akdapunk@gmail.com`) is already configured in `docs/privacy.html` and `store/PRIVACY_POLICY.md`.
2. Push this repository (with the `docs/` folder) to the public GitHub repo `https://github.com/nighthawkk/triagedeck`.
3. On GitHub, verify **Settings → Pages**:
   - **Source:** `Deploy from a branch`
   - **Branch:** `main` → Folder: **`/docs`** → click **Save**.
4. Verify your live HTTPS Privacy Policy URL loads cleanly:
   `https://nighthawkk.github.io/triagedeck/privacy.html`

---

## Phase 2: Verify Build Archive & Media Kit (Already Generated!)

- **Upload ZIP:** `dist/triagedeck-v1.1.0.zip` (built cleanly by `npm run package` — Manifest V3, 122-char description, zero host permissions, all 39 tests passing).
- **Store Images (`store/cws-assets/`):**
  - **Store Icon (`128×128`, 96×96 artwork + 16px transparent padding):** `store-icon-128x128.png`
  - **Screenshots (5 / 5 max, `1280×800`, 24-bit opaque RGB PNG):**
    1. `01-extract-unwrap-iocs.png` — Active Tab Scan + Safe Links `UNWRAPPED` + `MITRE` badge
    2. `02-powershell-deobfuscator.png` — Offline UTF-16LE PowerShell Deobfuscator & risk flags
    3. `03-offline-email-headers.png` — Offline RFC 822 Phishing Header Forensics (SPF/DKIM/DMARC & Hops)
    4. `04-siem-queries-case-notes.png` — CrowdStrike FQL + 5 Ws Escalation Case Notes
    5. `05-light-mode-soc-ref.png` — Light Mode + Offline Searchable SOC Reference (`certutil` / Event IDs)
  - **Promotional Images (24-bit opaque RGB PNG):**
    - Small promo tile (`440×280`): `promo-small-440x280.png`
    - Marquee promo tile (`1400×560`): `promo-marquee-1400x560.png`

---

## Phase 3: Submit to Chrome Web Store Developer Console (~15–20 mins)

1. Go to the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole) (**\$5 one-time** Google developer registration fee if creating a new account).
2. Click **+ New Item** and upload **`dist/triagedeck-v1.1.0.zip`**.
3. Fill out the **Store Listing** tab using [`store/CHROME_WEB_STORE_LISTING.md`](./CHROME_WEB_STORE_LISTING.md):
   - Paste **Description** (Full Description) and pick category **Productivity** (and language **English**).
   - Upload **`store-icon-128x128.png`** as the **Store icon**.
   - Upload all **5 screenshots** from `store/cws-assets/01-...png` through `05-...png`.
   - Upload **`promo-small-440x280.png`** (Small promo tile) and **`promo-marquee-1400x560.png`** (Marquee promo tile).
   - Add **Official Homepage URL** (`https://nighthawkk.github.io/triagedeck/`) and **Support URL** (`https://github.com/nighthawkk/triagedeck/issues`).
4. Fill out the **Privacy Practices** tab using [`store/CHROME_WEB_STORE_LISTING.md`](./CHROME_WEB_STORE_LISTING.md):
   - Paste **Single Purpose Description** and individual permission justifications (`sidePanel`, `activeTab`, `scripting`, `contextMenus`, `storage`).
   - Certify **No, I am not using remote code**.
   - Select **"I do not collect or use user data"**.
   - Paste your live **Privacy Policy URL** (`https://nighthawkk.github.io/triagedeck/privacy.html`).
5. Click **Save Draft → Submit for Review** (extensions with zero host permissions and no `<all_urls>` typically review in ~1–3 business days).

---

## Phase 4: Viral Launch After Approval

1. Share your **TriageDeck Store Link + 15-second demo GIF** (`demo/triagedeck-demo.gif`) across `r/cybersecurity`, `r/blueteamsec`, `r/sysadmin`, LinkedIn (`#SOC #BlueTeam #DFIR`), InfoSec Mastodon, and Hacker News (**Show HN**) framing around *100% free, zero-telemetry MV3 side panel with zero host permissions*.
2. Highlight the built-in viral hook: `_Triaged locally with TriageDeck_` attribution footer in 5 Ws Case Notes & Markdown reports gets shared automatically inside team Jira/ServiceNow tickets!

---

## Optional Future Upgrade: Re-Enabling Polar.sh Pro (`$15` One-Time) in v1.2

Once TriageDeck gains strong organic adoption and reviews, monetizing Tier-2 power features takes ~15 minutes:
1. Create your Polar.sh product + License Keys benefit (`Prefix: TD-`).
2. In `extension/src/core/config.js`, set `FREE_LAUNCH_MODE: false` and fill `POLAR_ORGANIZATION_ID`, `POLAR_BENEFIT_ID`, and `POLAR_CHECKOUT_URL`.
3. In `extension/manifest.json`, restore `"optional_host_permissions": ["https://api.polar.sh/*"]`.
4. Bump version to `1.2.0`, update Store Listing & Privacy Policy, and run `npm run package`.
