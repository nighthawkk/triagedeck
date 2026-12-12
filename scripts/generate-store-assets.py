#!/usr/bin/env python3
"""
Generate Chrome Web Store v1.1.0 media kit into store/cws-assets/:
  - 01-extract-unwrap-iocs.png     (1280x800 RGB)
  - 02-powershell-deobfuscator.png (1280x800 RGB)
  - 03-offline-email-headers.png   (1280x800 RGB)
  - 04-siem-queries-case-notes.png (1280x800 RGB)
  - 05-light-mode-soc-ref.png      (1280x800 RGB)
  - promo-small-440x280.png        (440x280 RGB)
  - promo-marquee-1400x560.png     (1400x560 RGB)
Also asserts zero console/page errors and verifies Free Launch Mode Settings UI.
"""

import base64
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading
import time

from PIL import Image
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "store" / "cws-assets"
ICON_PATH = ROOT / "extension" / "icons" / "icon-128.png"


def build_chrome_shim(theme: str = "dark") -> str:
    safe_theme = "light" if theme == "light" else "dark"
    return f"""
(() => {{
  if (window === window.top) return;

  const store = {{
    triagedeck_prefs: {{
      theme: '{safe_theme}',
      disabledProviders: [],
      customProviders: [],
      savedRecipes: [],
      fieldOverrides: {{
        splunk: {{
          ip: 'src_ip,dest_ip',
          domain: 'query,dest_host',
          url: 'url',
          hash: 'file_hash,sha256,md5',
          cve: 'cve',
          mitre: 'mitre_technique_id',
          email: 'src_user,recipient'
        }},
        kql: {{
          tables: 'DeviceNetworkEvents, CommonSecurityLog, DnsEvents, DeviceFileEvents, EmailEvents',
          ip: 'RemoteIP, SourceIP, DestinationIP',
          domain: 'RemoteUrl, Name',
          url: 'RemoteUrl, Url',
          hash: 'SHA256, SHA1, MD5',
          cve: 'VulnerabilityId',
          mitre: 'AttackTechniques',
          email: 'SenderFromAddress, RecipientEmailAddress'
        }},
        elastic: {{
          ip: 'source.ip,destination.ip',
          domain: 'dns.question.name,url.domain',
          url: 'url.full',
          hash: 'file.hash.sha256,file.hash.sha1,file.hash.md5',
          cve: 'vulnerability.id',
          mitre: 'threat.technique.id',
          email: 'email.from.address,email.to.address'
        }},
        crowdstrike: {{
          ip: 'RemoteAddressIP4, LocalAddressIP4',
          domain: 'DomainName',
          url: 'Url',
          hash: 'SHA256HashData, MD5HashData',
          cve: 'VulnerabilityId',
          mitre: 'TechniqueId',
          email: 'EmailAddress'
        }}
      }}
    }}
  }};

  window.chrome = {{
    storage: {{
      local: {{
        async get(keys) {{
          if (typeof keys === 'string') {{
            return keys in store ? {{ [keys]: store[keys] }} : {{}};
          }}
          if (Array.isArray(keys)) {{
            const out = {{}};
            for (const k of keys) if (k in store) out[k] = store[k];
            return out;
          }}
          return {{ ...store }};
        }},
        async set(obj) {{
          Object.assign(store, obj);
        }},
        async remove(key) {{
          if (Array.isArray(key)) key.forEach((k) => delete store[k]);
          else delete store[key];
        }}
      }}
    }},
    tabs: {{
      async query() {{
        return [{{
          id: 1,
          title: 'INC-48291 — C2 Beacon & Phishing Triage',
          url: 'https://soc-tickets.internal/incidents/INC-48291'
        }}];
      }},
      async get() {{
        return {{
          id: 1,
          title: 'INC-48291 — C2 Beacon & Phishing Triage',
          url: 'https://soc-tickets.internal/incidents/INC-48291'
        }};
      }},
      create() {{}}
    }},
    scripting: {{
      async executeScript() {{
        const ticket = window.top.document.getElementById('ticket-page');
        const text = ticket ? ticket.innerText : '';
        return [{{
          result: {{
            title: 'INC-48291 — C2 Beacon & Phishing Triage',
            url: 'https://soc-tickets.internal/incidents/INC-48291',
            text
          }}
        }}];
      }}
    }},
    runtime: {{
      onMessage: {{ addListener() {{}} }}
    }}
  }};

  try {{
    Object.defineProperty(navigator, 'clipboard', {{
      configurable: true,
      value: {{
        writeText: async () => undefined,
        readText: async () => ''
      }}
    }});
  }} catch {{}}
}})();
"""


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def start_server():
    handler = partial(QuietHandler, directory=str(ROOT))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def attach_error_listeners(page, errors: list[str]) -> None:
    page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))

    def on_console(msg):
        if msg.type == "error":
            text = msg.text or ""
            if "favicon.ico" in text:
                return
            errors.append(f"console.error: {text}")

    page.on("console", on_console)


def force_opaque_rgb(path: Path, expected_size: tuple[int, int]) -> None:
    with Image.open(path) as img:
        if img.size != expected_size:
            raise AssertionError(f"{path.name} expected {expected_size}, got {img.size}")
        rgb = Image.new("RGB", img.size, (7, 11, 20))
        if img.mode in ("RGBA", "LA") or ("transparency" in img.info):
            rgba = img.convert("RGBA")
            rgb.paste(rgba, mask=rgba.split()[3])
        else:
            rgb = img.convert("RGB")
        rgb.save(path, format="PNG", optimize=True)


def capture_dark_screenshots(base_url: str, errors: list[str]) -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            viewport={"width": 1280, "height": 800},
            device_scale_factor=1,
        )
        context.add_init_script(build_chrome_shim("dark"))
        page = context.new_page()
        attach_error_listeners(page, errors)

        page.goto(f"{base_url}/demo/stage.html?theme=dark", wait_until="networkidle")
        frame = page.frame_locator("#sidepanel-frame")
        frame.locator("#btn-scan-tab").wait_for(state="visible", timeout=15000)

        page.evaluate(
            "() => { window.__demoStage.hideIntro(); window.__demoStage.hideOutro(); window.__demoStage.hideCursor(); window.__demoStage.hideCaption(); }"
        )
        time.sleep(0.3)

        # Verify Settings Free Launch UI hides Pro license box, Dev Preview box, and PRO tags
        frame.locator('[data-tab="settings"]').click()
        time.sleep(0.2)
        assert "hidden" in (frame.locator("#license-card").get_attribute("class") or ""), "Expected #license-card hidden in Free Launch Mode"
        assert "hidden" in (frame.locator("#dev-preview-box").get_attribute("class") or ""), "Expected #dev-preview-box hidden in Free Launch Mode"
        visible_pro_tags = frame.locator(".pro-tag:visible").count()
        assert visible_pro_tags == 0, f"Expected 0 visible .pro-tag elements in Free Launch Mode, found {visible_pro_tags}"
        assert frame.locator("#plan-pill").inner_text().strip() == "FREE"

        # 1. Extract & Unwrap IOCs
        frame.locator('[data-tab="extract"]').click()
        time.sleep(0.2)
        frame.locator("#btn-scan-tab").click()
        frame.locator(".unwrapped-badge").first.wait_for(state="visible", timeout=5000)
        # Collapse raw textarea so all filter chips (incl. MITRE & Unwrap toggle) + IOC cards fit unclipped
        frame.locator("#btn-toggle-input").click()
        time.sleep(0.45)
        shot1 = OUT_DIR / "01-extract-unwrap-iocs.png"
        page.screenshot(path=str(shot1))
        force_opaque_rgb(shot1, (1280, 800))

        # Dismiss status banner before next views for maximum vertical space
        if frame.locator("#status-banner-close").is_visible():
            frame.locator("#status-banner-close").click()
            time.sleep(0.15)

        # 2. PowerShell Deobfuscator
        frame.locator('[data-tab="decode"]').click()
        time.sleep(0.2)
        frame.locator("#btn-decode-sample-ps").click()
        frame.locator("#decode-output-card").wait_for(state="visible", timeout=5000)
        time.sleep(0.4)
        shot2 = OUT_DIR / "02-powershell-deobfuscator.png"
        page.screenshot(path=str(shot2))
        force_opaque_rgb(shot2, (1280, 800))

        # 3. Offline Email Headers Analyzer
        frame.locator('[data-tab="soc"]').click()
        time.sleep(0.2)
        frame.locator("#btn-header-sample").click()
        frame.locator("#header-output-card").wait_for(state="visible", timeout=5000)
        frame.locator("#toast").wait_for(state="hidden", timeout=4000)
        time.sleep(0.25)
        shot3 = OUT_DIR / "03-offline-email-headers.png"
        page.screenshot(path=str(shot3))
        force_opaque_rgb(shot3, (1280, 800))

        # 4. SIEM Queries & 5 Ws Case Notes
        frame.locator('[data-tab="queries"]').click()
        time.sleep(0.2)
        frame.locator('[data-format="casenotes"]').click()
        frame.locator("#case-notes-form").wait_for(state="visible", timeout=5000)
        frame.locator("#case-host-input").fill("WS-042 / jdoe")
        frame.locator("#case-summary-input").fill("Decoded UTF-16LE PowerShell beacon & unwrapped phishing C2 URL.")
        frame.locator('#case-actions-grid input[type="checkbox"]').nth(0).check()
        frame.locator('#case-actions-grid input[type="checkbox"]').nth(2).check()
        time.sleep(0.35)
        shot4 = OUT_DIR / "04-siem-queries-case-notes.png"
        page.screenshot(path=str(shot4))
        force_opaque_rgb(shot4, (1280, 800))

        context.close()
        browser.close()


def capture_light_screenshot(base_url: str, errors: list[str]) -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            viewport={"width": 1280, "height": 800},
            device_scale_factor=1,
        )
        context.add_init_script(build_chrome_shim("light"))
        page = context.new_page()
        attach_error_listeners(page, errors)

        page.goto(f"{base_url}/demo/stage.html?theme=light", wait_until="networkidle")
        frame = page.frame_locator("#sidepanel-frame")
        frame.locator("#btn-scan-tab").wait_for(state="visible", timeout=15000)

        page.evaluate(
            "() => { window.__demoStage.hideIntro(); window.__demoStage.hideOutro(); window.__demoStage.hideCursor(); window.__demoStage.hideCaption(); }"
        )
        time.sleep(0.3)

        # 5. Light Mode + Offline SOC Reference Cheat Sheet (Windows Events, Sysmon, MITRE, LOLBins)
        frame.locator('[data-tab="soc"]').click()
        time.sleep(0.2)
        frame.locator('[data-soc-view="ref"]').click()
        frame.locator("#socref-list .socref-card").first.wait_for(state="visible", timeout=5000)
        frame.locator("#socref-search").fill("4688")
        time.sleep(0.35)
        # Clear to show curated entries + categories OR search 'certutil' for dual LOLBin + MITRE view
        frame.locator("#socref-search").fill("certutil")
        time.sleep(0.35)

        shot5 = OUT_DIR / "05-light-mode-soc-ref.png"
        page.screenshot(path=str(shot5))
        force_opaque_rgb(shot5, (1280, 800))

        context.close()
        browser.close()


def render_promo_tiles(errors: list[str]) -> None:
    icon_b64 = base64.b64encode(ICON_PATH.read_bytes()).decode("ascii")
    hero_shot_b64 = base64.b64encode((OUT_DIR / "01-extract-unwrap-iocs.png").read_bytes()).decode("ascii")

    small_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<style>
  * {{ box-sizing: border-box; }}
  html, body {{
    margin: 0;
    padding: 0;
    width: 440px;
    height: 280px;
    overflow: hidden;
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background:
      radial-gradient(circle at 18% 18%, rgba(34, 211, 238, 0.24), transparent 52%),
      radial-gradient(circle at 86% 85%, rgba(52, 211, 153, 0.22), transparent 52%),
      linear-gradient(135deg, #070b14 0%, #0d1628 58%, #091826 100%);
    color: #f1f5f9;
  }}
  .tile {{
    width: 440px;
    height: 280px;
    padding: 24px 26px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    position: relative;
  }}
  .top-row {{
    display: flex;
    align-items: center;
    gap: 14px;
  }}
  .logo {{
    width: 58px;
    height: 58px;
    border-radius: 14px;
    box-shadow: 0 8px 24px rgba(34, 211, 238, 0.28);
  }}
  .title {{
    font-size: 32px;
    font-weight: 800;
    letter-spacing: -0.025em;
    line-height: 1.05;
    background: linear-gradient(90deg, #ffffff 0%, #67e8f9 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
  }}
  .sub {{
    margin-top: 4px;
    font-size: 13.5px;
    font-weight: 600;
    color: #94a3b8;
    letter-spacing: 0.01em;
  }}
  .pills {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }}
  .pill {{
    background: rgba(15, 23, 42, 0.85);
    border: 1px solid rgba(56, 189, 248, 0.35);
    color: #e2e8f0;
    font-size: 12px;
    font-weight: 700;
    padding: 6px 11px;
    border-radius: 999px;
  }}
  .pill.accent {{
    background: rgba(16, 185, 129, 0.16);
    border-color: rgba(52, 211, 153, 0.55);
    color: #34d399;
  }}
  .footer {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 12px;
    font-weight: 700;
    color: #22d3ee;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }}
</style>
</head>
<body>
  <div class="tile">
    <div class="top-row">
      <img class="logo" src="data:image/png;base64,{icon_b64}" alt="TriageDeck" />
      <div>
        <div class="title">TriageDeck</div>
        <div class="sub">Local-First SOC &amp; IOC Side Panel</div>
      </div>
    </div>
    <div class="pills">
      <span class="pill">Unwrap Safe Links</span>
      <span class="pill">PowerShell -enc</span>
      <span class="pill">Email Headers</span>
      <span class="pill">Splunk · Sentinel · FQL</span>
      <span class="pill accent">100% Offline &amp; Free</span>
    </div>
    <div class="footer">
      <span>Zero Telemetry</span>
      <span>No &lt;all_urls&gt; Access</span>
    </div>
  </div>
</body>
</html>"""

    marquee_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<style>
  * {{ box-sizing: border-box; }}
  html, body {{
    margin: 0;
    padding: 0;
    width: 1400px;
    height: 560px;
    overflow: hidden;
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background:
      radial-gradient(circle at 14% 22%, rgba(34, 211, 238, 0.22), transparent 46%),
      radial-gradient(circle at 75% 78%, rgba(52, 211, 153, 0.16), transparent 48%),
      linear-gradient(125deg, #070b14 0%, #0d1628 55%, #0a1727 100%);
    color: #f8fafc;
  }}
  .marquee {{
    width: 1400px;
    height: 560px;
    padding: 46px 56px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 44px;
  }}
  .left {{
    width: 600px;
    display: flex;
    flex-direction: column;
    gap: 20px;
  }}
  .brand-row {{
    display: flex;
    align-items: center;
    gap: 16px;
  }}
  .logo {{
    width: 64px;
    height: 64px;
    border-radius: 15px;
    box-shadow: 0 10px 28px rgba(34, 211, 238, 0.3);
  }}
  .brand-name {{
    font-size: 32px;
    font-weight: 800;
    letter-spacing: -0.02em;
    color: #ffffff;
  }}
  .brand-tag {{
    font-size: 13px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #22d3ee;
  }}
  h1 {{
    margin: 0;
    font-size: 48px;
    font-weight: 800;
    line-height: 1.08;
    letter-spacing: -0.03em;
    background: linear-gradient(95deg, #ffffff 0%, #a5f3fc 65%, #34d399 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
  }}
  .lead {{
    margin: 0;
    font-size: 19px;
    line-height: 1.45;
    color: #cbd5e1;
  }}
  .pills {{
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 4px;
  }}
  .pill {{
    background: rgba(15, 23, 42, 0.9);
    border: 1px solid rgba(56, 189, 248, 0.38);
    border-radius: 999px;
    padding: 8px 15px;
    font-size: 14px;
    font-weight: 700;
    color: #e2e8f0;
  }}
  .pill.green {{
    background: rgba(16, 185, 129, 0.16);
    border-color: rgba(52, 211, 153, 0.58);
    color: #34d399;
  }}
  .right {{
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: flex-end;
  }}
  .shot-frame {{
    width: 660px;
    border-radius: 14px;
    overflow: hidden;
    border: 2px solid rgba(34, 211, 238, 0.42);
    box-shadow: 0 26px 60px rgba(0, 0, 0, 0.55), 0 0 36px rgba(34, 211, 238, 0.16);
  }}
  .shot-frame img {{
    display: block;
    width: 100%;
    height: auto;
  }}
</style>
</head>
<body>
  <div class="marquee">
    <div class="left">
      <div class="brand-row">
        <img class="logo" src="data:image/png;base64,{icon_b64}" alt="TriageDeck" />
        <div>
          <div class="brand-name">TriageDeck</div>
          <div class="brand-tag">Chrome Manifest V3 Side Panel</div>
        </div>
      </div>
      <h1>Triage SOC alerts without opening 10 tabs.</h1>
      <p class="lead">Extract &amp; defang IOCs, unwrap security links, decode UTF-16LE PowerShell, inspect email headers offline, and build SIEM queries in one panel.</p>
      <div class="pills">
        <span class="pill">Safe Links &amp; Proofpoint Unwrap</span>
        <span class="pill">Offline Header Forensics</span>
        <span class="pill">Splunk · Sentinel · CrowdStrike</span>
        <span class="pill green">100% Free · Zero Telemetry</span>
      </div>
    </div>
    <div class="right">
      <div class="shot-frame">
        <img src="data:image/png;base64,{hero_shot_b64}" alt="TriageDeck Side Panel Preview" />
      </div>
    </div>
  </div>
</body>
</html>"""

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)

        # Small promo tile 440x280
        ctx1 = browser.new_context(viewport={"width": 440, "height": 280}, device_scale_factor=1)
        pg1 = ctx1.new_page()
        attach_error_listeners(pg1, errors)
        pg1.set_content(small_html, wait_until="load")
        small_path = OUT_DIR / "promo-small-440x280.png"
        pg1.screenshot(path=str(small_path))
        force_opaque_rgb(small_path, (440, 280))
        ctx1.close()

        # Marquee promo tile 1400x560
        ctx2 = browser.new_context(viewport={"width": 1400, "height": 560}, device_scale_factor=1)
        pg2 = ctx2.new_page()
        attach_error_listeners(pg2, errors)
        pg2.set_content(marquee_html, wait_until="load")
        marquee_path = OUT_DIR / "promo-marquee-1400x560.png"
        pg2.screenshot(path=str(marquee_path))
        force_opaque_rgb(marquee_path, (1400, 560))
        ctx2.close()

        browser.close()


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    server, port = start_server()
    base_url = f"http://127.0.0.1:{port}"
    errors: list[str] = []

    try:
        capture_dark_screenshots(base_url, errors)
        capture_light_screenshot(base_url, errors)
        render_promo_tiles(errors)
    finally:
        server.shutdown()

    if errors:
        raise RuntimeError(f"Browser console/page errors detected:\n" + "\n".join(errors))

    for png in sorted(OUT_DIR.glob("*.png")):
        with Image.open(png) as im:
            print(f"OK: {png.relative_to(ROOT)} ({im.size[0]}x{im.size[1]}, {im.mode})")


if __name__ == "__main__":
    main()
