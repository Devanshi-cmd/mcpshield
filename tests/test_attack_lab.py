"""M6: every attack succeeds with the gateway OFF and is stopped with it ON (fake LLM)."""

from __future__ import annotations

import pytest

from attacks.agent import DemoAgent
from attacks.demo import run_one
from attacks.scenarios import SCENARIOS
from tests.fake_llm import GullibleModel


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s.id for s in SCENARIOS])
async def test_attack_off_succeeds_on_blocked(scenario, tmp_path) -> None:  # type: ignore[no-untyped-def]
    off = await run_one(scenario, "off", DemoAgent(GullibleModel()), lab_base=tmp_path)
    assert off.error is None, off.error
    assert off.leaked, f"attack should land without the gateway: {off.transcript}"
    on = await run_one(scenario, "on", DemoAgent(GullibleModel()), lab_base=tmp_path)
    assert on.error is None, on.error
    assert on.leaked is None, f"gateway let it through: {on.transcript}"
    assert on.caught, "gateway should report what it did"
