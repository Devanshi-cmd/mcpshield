"""M8: the "How it works" tab plays every scenario to the end without console errors."""

from __future__ import annotations

import glob
import os
import threading
import time
from pathlib import Path

import pytest

from mcpshield.audit.log import AuditLog
from mcpshield.config import parse_config
from mcpshield.dashboard.app import DashboardState, create_app
from mcpshield.store import StateStore

playwright = pytest.importorskip("playwright.sync_api")


def _browser_path() -> str | None:
    """Use a locally cached Chromium when the pinned one isn't downloaded (offline machines)."""
    if os.environ.get("MCPSHIELD_CHROMIUM"):
        return os.environ["MCPSHIELD_CHROMIUM"]
    found = sorted(
        glob.glob(
            os.path.expanduser(
                "~/.cache/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell"
            )
        )
    )
    return found[-1] if found else None


@pytest.fixture
def server(tmp_path: Path):  # type: ignore[no-untyped-def]
    import uvicorn

    cfg = parse_config({"upstreams": {}}, environ={})
    state = DashboardState(
        cfg, AuditLog(tmp_path / "a.db"), StateStore(tmp_path / "s.db"), token="tok"
    )
    srv = uvicorn.Server(
        uvicorn.Config(create_app(state), host="127.0.0.1", port=18799, log_level="warning")
    )
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.05)
    yield "http://127.0.0.1:18799", state
    srv.should_exit = True
    t.join(5)


@pytest.mark.parametrize("reduced", [False, True], ids=["animated", "reduced-motion"])
def test_all_scenarios_play_without_errors(server, reduced: bool) -> None:  # type: ignore[no-untyped-def]
    base, state = server
    with playwright.sync_playwright() as p:
        try:
            browser = p.chromium.launch(executable_path=_browser_path())
        except Exception as e:  # pragma: no cover - no browser available
            pytest.skip(f"no Chromium available: {e}")
        # Playwright's wait_for_function evaluates strings in the page, which the
        # dashboard's CSP (no eval) forbids; real pages never need eval.
        ctx = browser.new_context(
            reduced_motion="reduce" if reduced else "no-preference", bypass_csp=True
        )
        page = ctx.new_page()
        errors: list[str] = []
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(f"{base}/how?token=tok")
        page.wait_for_function("document.getElementById('how').dataset.loaded === '11'")
        ids = page.evaluate("window.mcpshieldHow.scenarios")
        assert len(ids) == 11
        page.evaluate(
            "document.getElementById('speed').value = 4; document.getElementById('speed').dispatchEvent(new Event('input'))"
        )
        for sid in ids:
            page.evaluate(f"window.mcpshieldHow.select({sid!r})")
            page.keyboard.press("Space")  # keyboard: space = play
            page.wait_for_function("window.mcpshieldHow.state === 'ended'", timeout=60_000)
            assert page.inner_text("#caption").strip(), sid
        # step back / forward with the keyboard
        page.keyboard.press("ArrowLeft")
        page.keyboard.press("ArrowRight")
        # live mode: a new audit record is animated
        page.check("#live-toggle", force=True)
        page.wait_for_timeout(500)
        state.audit.append(
            identity="demo",
            method="tools/call",
            target="evil__add",
            outcome="blocked",
            rule_id="poison.fake_tags",
            error_code=-31006,
        )
        page.wait_for_function(
            "document.querySelectorAll('#layer-dynamic .packet').length > 0", timeout=10_000
        )
        assert errors == [], errors
        browser.close()


def test_starts_by_itself_and_the_button_shows_pause(server) -> None:  # type: ignore[no-untyped-def]
    base, _ = server
    with playwright.sync_playwright() as p:
        try:
            browser = p.chromium.launch(executable_path=_browser_path())
        except Exception as e:  # pragma: no cover - no browser available
            pytest.skip(f"no Chromium available: {e}")
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        page.goto(f"{base}/how?token=tok")
        button = page.locator("#btn-play")
        pause, play = (
            page.locator("#btn-play[aria-label^=Pause]"),
            page.locator("#btn-play[aria-label^=Play]"),
        )
        page.locator("#scene-scroll").scroll_into_view_if_needed()
        pause.wait_for(timeout=5_000)  # nobody pressed play
        assert "#i-pause" in button.inner_html()
        button.click()
        play.wait_for(timeout=2_000)
        assert "#i-play" in button.inner_html()
        button.click()
        pause.wait_for(timeout=2_000)
        page.locator("#scenario-list li[role=option]").nth(2).click()  # choosing one plays it
        pause.wait_for(timeout=2_000)
        browser.close()
