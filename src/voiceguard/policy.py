from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from .models import Severity
from .normalize import normalize_phrase


class PolicyError(ValueError):
    pass


class PhraseMatcher:
    __slots__ = ("phrases", "_regex", "_token_counts")

    def __init__(self, phrases: list[str]) -> None:
        normalized = sorted({normalize_phrase(p) for p in phrases if normalize_phrase(p)}, key=len, reverse=True)
        self.phrases = tuple(normalized)
        if normalized:
            body = "|".join(re.escape(p).replace(r"\ ", " ") for p in normalized)
            self._regex = re.compile(rf"(?<![a-z0-9])(?:{body})(?![a-z0-9])")
        else:
            self._regex = None

    def __bool__(self) -> bool:
        return self._regex is not None

    def search(self, text: str) -> bool:
        return self._regex is not None and self._regex.search(text) is not None

    def finditer(self, text: str) -> list[tuple[int, int, str]]:
        if self._regex is None:
            return []
        return [(m.start(), m.end(), m.group(0)) for m in self._regex.finditer(text)]


@dataclass(frozen=True)
class Policy:
    raw: dict[str, Any]
    policy_hash: str

    @property
    def policy_id(self) -> str:
        return self.raw["policy_id"]

    @property
    def version(self) -> str:
        return self.raw["version"]

    @property
    def rules(self) -> list[dict[str, Any]]:
        return self.raw["rules"]

    @property
    def weights(self) -> dict[Severity, float]:
        return {Severity[k]: float(v) for k, v in self.raw["severity_weights"].items()}

    def rule(self, rule_id: str) -> dict[str, Any]:
        for r in self.rules:
            if r["id"] == rule_id:
                return r
        raise KeyError(rule_id)


_REQUIRED_TOP = ("policy_id", "version", "severity_weights", "negators", "sales_cues", "products", "rules")


def validate_policy(raw: dict[str, Any]) -> None:
    for key in _REQUIRED_TOP:
        if key not in raw:
            raise PolicyError(f"policy missing key: {key}")
    seen: set[str] = set()
    for rule in raw["rules"]:
        for key in ("id", "kind", "category", "severity"):
            if key not in rule:
                raise PolicyError(f"rule missing key {key}: {rule}")
        if rule["id"] in seen:
            raise PolicyError(f"duplicate rule id: {rule['id']}")
        seen.add(rule["id"])
        if rule["severity"] not in Severity.__members__:
            raise PolicyError(f"unknown severity {rule['severity']} in {rule['id']}")
        for pattern in rule.get("patterns", []):
            try:
                re.compile(pattern)
            except re.error as exc:
                raise PolicyError(f"bad pattern in {rule['id']}: {exc}") from exc
    for sev in Severity.__members__:
        w = raw["severity_weights"].get(sev)
        if w is None or not 0.0 <= float(w) < 1.0:
            raise PolicyError(f"severity weight for {sev} must be in [0, 1)")
    ordered = [raw["severity_weights"][s.name] for s in sorted(Severity)]
    if ordered != sorted(ordered):
        raise PolicyError("severity weights must be monotonic")
    for name, product in raw["products"].items():
        if float(product["rate_min"]) > float(product["rate_max"]):
            raise PolicyError(f"product {name} has rate_min > rate_max")


def policy_from_dict(raw: dict[str, Any]) -> Policy:
    validate_policy(raw)
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return Policy(raw=raw, policy_hash=digest)


def load_policy(path: str | Path | None = None) -> Policy:
    if path is None:
        text = resources.files("voiceguard.policies").joinpath("default.json").read_text(encoding="utf-8")
    else:
        text = Path(path).read_text(encoding="utf-8")
    return policy_from_dict(json.loads(text))
