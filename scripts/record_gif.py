"""Record docs/media/how-it-works.gif from the "How it works" tab.

    uv run python scripts/record_gif.py [scenario-id ...]

Needs Playwright with Chromium (MCPSHIELD_CHROMIUM may point at a binary) and
ffmpeg on PATH.
"""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import uvicorn
from playwright.sync_api import sync_playwright

from mcpshield.audit.log import AuditLog
from mcpshield.config import parse_config
from mcpshield.dashboard.app import DashboardState, create_app
from mcpshield.store import StateStore

OUT = Path(__file__).resolve().parent.parent / "docs" / "media" / "how-it-works.gif"
FPS = 10


def main() -> None:
    scenarios = sys.argv[1:] or ["02-tool-poisoning"]
    tmp = Path(tempfile.mkdtemp())
    state = DashboardState(parse_config({"upstreams": {}}, environ={}), AuditLog(tmp / "a.db"), StateStore(tmp / "s.db"), token="rec")
    srv = uvicorn.Server(uvicorn.Config(create_app(state), port=18797, log_level="warning"))
    threading.Thread(target=srv.run, daemon=True).start()
    while not srv.started:
        time.sleep(0.05)
    exe = os.environ.get("MCPSHIELD_CHROMIUM") or (sorted(glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell"))) or [None])[-1]
    frames = tmp / "frames"
    frames.mkdir()
    n = 0
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=exe)
        # bypass_csp: Playwright evaluates strings in the page; the dashboard's CSP forbids eval
        page = b.new_page(viewport={"width": 1280, "height": 900}, device_scale_factor=1, bypass_csp=True, color_scheme="dark")
        page.goto("http://127.0.0.1:18797/how?token=rec")
        page.wait_for_function("Number(document.getElementById('how').dataset.loaded) > 0")
        box = page.locator(".how-stage").bounding_box()
        assert box is not None
        clip = {"x": box["x"], "y": box["y"], "width": box["width"], "height": min(box["height"], 760)}
        for sid in scenarios:
            page.evaluate(f"window.mcpshieldHow.select({sid!r})")
            page.evaluate("document.getElementById('speed').value = 3; document.getElementById('speed').dispatchEvent(new Event('input'))")
            page.evaluate("window.mcpshieldHow.play()")
            while page.evaluate("window.mcpshieldHow.state") != "ended":
                page.screenshot(path=str(frames / f"{n:05d}.png"), clip=clip)
                n += 1
                time.sleep(1 / FPS)
            for _ in range(FPS * 2):  # hold the last frame
                page.screenshot(path=str(frames / f"{n:05d}.png"), clip=clip)
                n += 1
        b.close()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    palette = tmp / "palette.png"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(FPS), "-i", str(frames / "%05d.png"), "-vf", "scale=900:-1:flags=lanczos,palettegen=max_colors=128", str(palette)], check=True)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(FPS), "-i", str(frames / "%05d.png"), "-i", str(palette), "-lavfi", "scale=900:-1:flags=lanczos[x];[x][1:v]paletteuse=dither=bayer:bayer_scale=4", str(OUT)], check=True)
    shutil.rmtree(tmp, ignore_errors=True)  # the frames
    print(f"wrote {OUT} ({OUT.stat().st_size // 1024} KiB, {n} frames)")


if __name__ == "__main__":
    main()
