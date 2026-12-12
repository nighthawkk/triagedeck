#!/usr/bin/env python3
"""
Record TriageDeck product demo video (1280x720 MP4 + 960px GIF)
and capture 1280x800 Chrome Web Store screenshots using Playwright + ffmpeg.
Supports --theme dark | light | both.
"""

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = ROOT / "demo"
SHOTS_DIR = ROOT / "store" / "screenshots"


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
    permissions: {{
      async contains() {{ return true; }},
      async request() {{ return true; }}
    }},
    runtime: {{
      onMessage: {{ addListener() {{}} }}
    }}
  }};

  // Override clipboard writeText so headless demos trigger real copy toast without browser prompts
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


def move_and_click(page, frame, selector, pause_after=0.8, move_ms=420, pre_click_js=None):
    locator = frame.locator(selector)
    locator.wait_for(state="visible", timeout=10000)
    locator.scroll_into_view_if_needed()
    time.sleep(0.08)

    el_box = locator.bounding_box()
    if not el_box:
        raise RuntimeError(f"Could not resolve bounding box for {selector}")

    # frame_locator.bounding_box() already returns coordinates in top-level viewport space
    cx = el_box["x"] + el_box["width"] / 2
    cy = el_box["y"] + el_box["height"] / 2

    page.evaluate(
        "([x, y, d]) => window.__demoStage.moveCursor(x, y, d)",
        [cx - 4, cy - 2, move_ms],
    )
    time.sleep(move_ms / 1000.0 + 0.06)

    if pre_click_js:
        page.evaluate(pre_click_js)

    page.evaluate("([x, y]) => window.__demoStage.clickPulse(x, y)", [cx, cy])
    locator.click()
    time.sleep(pause_after)


def move_and_type(page, frame, selector, text, pause_after=0.4, move_ms=360):
    locator = frame.locator(selector)
    locator.wait_for(state="visible", timeout=10000)
    locator.scroll_into_view_if_needed()
    time.sleep(0.08)

    el_box = locator.bounding_box()
    if not el_box:
        raise RuntimeError(f"Could not resolve bounding box for {selector}")

    cx = el_box["x"] + el_box["width"] / 2
    cy = el_box["y"] + el_box["height"] / 2

    page.evaluate(
        "([x, y, d]) => window.__demoStage.moveCursor(x, y, d)",
        [cx - 4, cy - 2, move_ms],
    )
    time.sleep(move_ms / 1000.0 + 0.05)
    page.evaluate("([x, y]) => window.__demoStage.clickPulse(x, y)", [cx, cy])
    locator.click()
    locator.fill("")
    locator.type(text, delay=45)
    time.sleep(pause_after)


def record_video_and_encode(base_url, theme: str):
    DEMO_DIR.mkdir(parents=True, exist_ok=True)
    suffix = "-light" if theme == "light" else ""
    mp4_path = DEMO_DIR / f"triagedeck-demo{suffix}.mp4"
    gif_path = DEMO_DIR / f"triagedeck-demo{suffix}.gif"
    shim_script = build_chrome_shim(theme)

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                viewport={"width": 1280, "height": 720},
                device_scale_factor=1,
                record_video_dir=str(tmp),
                record_video_size={"width": 1280, "height": 720},
            )
            context.add_init_script(shim_script)
            page = context.new_page()

            page.goto(f"{base_url}/demo/stage.html?theme={theme}", wait_until="networkidle")
            frame = page.frame_locator("#sidepanel-frame")
            frame.locator("#btn-scan-tab").wait_for(state="visible", timeout=15000)

            # Settle + Intro Card (~2.8s raw, 0.5s trimmed -> ~2.3s visible intro)
            time.sleep(2.8)
            page.evaluate("() => window.__demoStage.hideIntro()")
            time.sleep(0.5)

            # SCENE 1: Extract, Safe Links Unwrap & Defang
            page.evaluate(
                "() => window.__demoStage.setCaption('STEP 1', 'One-click tab scan, Safe Links unwrap & defang — zero <all_urls>')"
            )
            move_and_click(
                page,
                frame,
                "#btn-scan-tab",
                pause_after=1.2,
                move_ms=440,
                pre_click_js="() => window.__demoStage.scanFlash()",
            )
            move_and_click(page, frame, "#btn-toggle-input", pause_after=0.95)
            move_and_click(page, frame, "#btn-copy-all", pause_after=0.85)

            # SCENE 2: Offline PowerShell Deobfuscator
            page.evaluate(
                "() => window.__demoStage.setCaption('STEP 2', 'Offline PowerShell -EncodedCommand (UTF-16LE) deobfuscator & LOLBin flags')"
            )
            move_and_click(page, frame, '[data-tab="decode"]', pause_after=0.4)
            move_and_click(page, frame, "#btn-decode-sample-ps", pause_after=2.0)

            # SCENE 3: Offline RFC 822 Email Headers & Searchable SOC Ref
            page.evaluate(
                "() => window.__demoStage.setCaption('STEP 3', 'Offline RFC 822 email header forensics & searchable SOC Ref cheat sheet')"
            )
            move_and_click(page, frame, '[data-tab="soc"]', pause_after=0.4)
            move_and_click(page, frame, "#btn-header-sample", pause_after=2.0)
            move_and_click(page, frame, '[data-soc-view="ref"]', pause_after=0.45)
            move_and_type(page, frame, "#socref-search", "certutil", pause_after=1.4)

            # SCENE 4: SIEM Queries & 5 Ws Case Notes
            page.evaluate(
                "() => window.__demoStage.setCaption('STEP 4', 'Generate CrowdStrike FQL, Sentinel KQL & 5 Ws Case Notes in one click')"
            )
            move_and_click(page, frame, '[data-tab="queries"]', pause_after=0.45)
            move_and_click(page, frame, '[data-format="crowdstrike"]', pause_after=1.4)
            move_and_click(page, frame, '[data-format="casenotes"]', pause_after=1.5)
            move_and_click(page, frame, "#btn-query-copy", pause_after=0.9)

            # SCENE 5: Outro Card
            page.evaluate(
                "() => { window.__demoStage.hideCursor(); window.__demoStage.hideCaption(); window.__demoStage.showOutro(); }"
            )
            time.sleep(2.9)

            raw_video_path = Path(page.video.path())
            context.close()
            browser.close()

        # Encode crisp 1280x720 H.264 MP4
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-ss",
                "0.5",
                "-i",
                str(raw_video_path),
                "-c:v",
                "libx264",
                "-preset",
                "slow",
                "-crf",
                "21",
                "-pix_fmt",
                "yuv420p",
                "-r",
                "30",
                "-movflags",
                "+faststart",
                str(mp4_path),
            ],
            check=True,
        )

        # Two-pass palette-optimized 800px GIF sized safely under GitHub's 10MB Camo limit
        palette_path = tmp / "palette.png"
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-i",
                str(mp4_path),
                "-vf",
                "fps=10,scale=800:-1:flags=lanczos,palettegen=max_colors=128:stats_mode=diff",
                "-frames:v",
                "1",
                "-update",
                "1",
                str(palette_path),
            ],
            check=True,
        )
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-i",
                str(mp4_path),
                "-i",
                str(palette_path),
                "-lavfi",
                "fps=10,scale=800:-1:flags=lanczos[x];[x][1:v]paletteuse=dither=bayer:bayer_scale=3",
                str(gif_path),
            ],
            check=True,
        )


def capture_store_screenshots(base_url, theme: str):
    SHOTS_DIR.mkdir(parents=True, exist_ok=True)
    shim_script = build_chrome_shim(theme)
    names = (
        ("04-light-extract-ioc.png", "05-light-decode-jwt-cidr.png", "06-light-siem-queries.png")
        if theme == "light"
        else ("01-extract-ioc.png", "02-decode-jwt-cidr.png", "03-siem-queries.png")
    )

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            viewport={"width": 1280, "height": 800},
            device_scale_factor=1,
        )
        context.add_init_script(shim_script)
        page = context.new_page()

        page.goto(f"{base_url}/demo/stage.html?theme={theme}", wait_until="networkidle")
        frame = page.frame_locator("#sidepanel-frame")
        frame.locator("#btn-scan-tab").wait_for(state="visible", timeout=15000)

        page.evaluate(
            "() => { window.__demoStage.hideIntro(); window.__demoStage.hideOutro(); window.__demoStage.hideCursor(); window.__demoStage.hideCaption(); }"
        )
        time.sleep(0.35)

        # Screenshot 1: Extract IOC tab
        frame.locator("#btn-scan-tab").click()
        time.sleep(0.5)
        page.screenshot(path=str(SHOTS_DIR / names[0]))

        # Screenshot 2: Decode tab (JWT Inspector)
        frame.locator('[data-tab="decode"]').click()
        time.sleep(0.25)
        frame.locator("#btn-decode-sample-jwt").click()
        time.sleep(0.45)
        page.screenshot(path=str(SHOTS_DIR / names[1]))

        # Screenshot 3: Queries tab (Sentinel KQL)
        frame.locator('[data-tab="queries"]').click()
        time.sleep(0.25)
        frame.locator('[data-format="kql"]').click()
        time.sleep(0.45)
        page.screenshot(path=str(SHOTS_DIR / names[2]))

        context.close()
        browser.close()


def main():
    parser = argparse.ArgumentParser(description="Record TriageDeck demo videos and screenshots")
    parser.add_argument(
        "--theme",
        choices=["dark", "light", "both"],
        default="dark",
        help="Theme variant to record (default: dark)",
    )
    parser.add_argument(
        "--skip-screenshots",
        action="store_true",
        help="Skip regenerating store/screenshots (keep existing screenshots untouched)",
    )
    args = parser.parse_args()

    if not shutil.which("ffmpeg"):
        raise RuntimeError("ffmpeg not found on PATH")

    themes = ["dark", "light"] if args.theme == "both" else [args.theme]

    server, port = start_server()
    base_url = f"http://127.0.0.1:{port}"
    try:
        print(f"Serving workspace at {base_url}")
        for theme in themes:
            print(f"[{theme}] Recording live demo video and encoding MP4 + GIF...")
            record_video_and_encode(base_url, theme)
            if not args.skip_screenshots:
                print(f"[{theme}] Capturing 1280x800 Chrome Web Store screenshots...")
                capture_store_screenshots(base_url, theme)
        print("Done!")
    finally:
        server.shutdown()


if __name__ == "__main__":
    main()
