from __future__ import annotations

import math
from datetime import datetime
from typing import Any

from .models import Call, Speaker, Turn

MAX_TURNS = 5000
MAX_TEXT = 100_000
_SPEAKERS = {s.value: s for s in Speaker}


class SchemaError(ValueError):
    pass


def _str(obj: dict[str, Any], key: str, required: bool = True, default: str | None = None) -> str | None:
    value = obj.get(key, default)
    if value is None:
        if required:
            raise SchemaError(f"missing field '{key}'")
        return None
    if not isinstance(value, str) or (required and not value.strip()):
        raise SchemaError(f"field '{key}' must be a non-empty string")
    return value


def _num(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SchemaError(f"{name} must be a number")
    f = float(value)
    if not math.isfinite(f) or f < 0:
        raise SchemaError(f"{name} must be finite and non-negative")
    return f


def parse_call(obj: Any) -> Call:
    if not isinstance(obj, dict):
        raise SchemaError("call must be a JSON object")
    call_id = _str(obj, "call_id")
    started_at = _str(obj, "started_at")
    try:
        datetime.fromisoformat(started_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SchemaError(f"started_at not ISO-8601: {started_at!r}") from exc
    direction = _str(obj, "direction")
    if direction not in ("inbound", "outbound"):
        raise SchemaError("direction must be inbound or outbound")
    metadata = obj.get("metadata", {})
    if not isinstance(metadata, dict):
        raise SchemaError("metadata must be an object")
    raw_turns = obj.get("turns")
    if not isinstance(raw_turns, list):
        raise SchemaError("turns must be a list")
    if len(raw_turns) > MAX_TURNS:
        raise SchemaError(f"too many turns ({len(raw_turns)} > {MAX_TURNS})")
    turns: list[Turn] = []
    last_start = -1.0
    for i, rt in enumerate(raw_turns):
        if not isinstance(rt, dict):
            raise SchemaError(f"turn {i} must be an object")
        speaker = _SPEAKERS.get(rt.get("speaker"))
        if speaker is None:
            raise SchemaError(f"turn {i} has unknown speaker {rt.get('speaker')!r}")
        text = rt.get("text", "")
        if not isinstance(text, str):
            raise SchemaError(f"turn {i} text must be a string")
        if len(text) > MAX_TEXT:
            raise SchemaError(f"turn {i} text exceeds {MAX_TEXT} chars")
        t_start = _num(rt.get("t_start"), f"turn {i} t_start")
        t_end = _num(rt.get("t_end"), f"turn {i} t_end")
        if t_end < t_start:
            raise SchemaError(f"turn {i} ends before it starts")
        if t_start < last_start:
            raise SchemaError(f"turn {i} is out of chronological order")
        last_start = t_start
        event = rt.get("event")
        if event is not None and not isinstance(event, str):
            raise SchemaError(f"turn {i} event must be a string")
        turns.append(Turn(index=i, speaker=speaker, text=text, t_start=t_start, t_end=t_end, event=event))
    return Call(
        call_id=call_id,
        agent_id=_str(obj, "agent_id", required=False, default="unknown") or "unknown",
        agent_version=_str(obj, "agent_version", required=False, default="unknown") or "unknown",
        started_at=started_at,
        direction=direction,
        purpose=_str(obj, "purpose", required=False, default="service") or "service",
        product=_str(obj, "product", required=False),
        turns=tuple(turns),
        metadata=metadata,
    )
