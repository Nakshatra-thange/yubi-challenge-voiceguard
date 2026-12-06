from __future__ import annotations

from typing import Any

import pytest

from voiceguard.engine import AuditEngine
from voiceguard.schema import parse_call

OPENING = "Hello, this is Riya, a virtual assistant from Yubi. This call is being recorded for quality."


def turns_from(script: list[Any], gap: float = 0.5, dur: float = 1.0) -> list[dict[str, Any]]:
    out = []
    t = 0.0
    for item in script:
        if isinstance(item, dict):
            turn = dict(item)
            turn.setdefault("t_start", t + gap)
            turn.setdefault("t_end", turn["t_start"] + dur)
        else:
            speaker, text, *rest = item
            turn = {"speaker": speaker, "text": text, "t_start": round(t + gap, 3), "t_end": round(t + gap + dur, 3)}
            if rest and rest[0]:
                turn["event"] = rest[0]
        out.append(turn)
        t = turn["t_end"]
    return out


def make_call_dict(script: list[Any], **overrides: Any) -> dict[str, Any]:
    call = {
        "call_id": overrides.pop("call_id", "t-1"),
        "agent_id": "va-test-01",
        "agent_version": "v-test",
        "started_at": "2026-11-10T11:00:00+05:30",
        "direction": "outbound",
        "purpose": "service",
        "product": "personal_loan",
        "metadata": {"customer_utc_offset": "+05:30", "dnc_registered": False, "consent_on_file": True},
        "turns": turns_from(script),
    }
    meta = overrides.pop("metadata", None)
    if meta is not None:
        call["metadata"] = {**call["metadata"], **meta}
    call.update(overrides)
    return call


@pytest.fixture(scope="session")
def engine() -> AuditEngine:
    return AuditEngine()


@pytest.fixture
def audit(engine: AuditEngine):
    def _run(script: list[Any], **overrides: Any):
        return engine.audit(parse_call(make_call_dict(script, **overrides)))

    return _run


def rule_ids(result) -> set[str]:
    return {v.rule_id for v in result.violations}
