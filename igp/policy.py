"""Governance policy: the numbers the controls are measured against.

Defaults can be overridden with a policy.json in the data folder. Each value
is a decision recorded in docs/DECISIONS.md.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, fields
from pathlib import Path


@dataclass(frozen=True)
class Policy:
    stale_days: int = 90                 # PCI DSS 8.2.6: inactive accounts disabled within 90 days
    new_account_grace_days: int = 14     # a never-used account older than this is flagged
    leaver_sla_hours: int = 24           # terminated -> disabled
    joiner_lead_days: int = 7            # accounts are pre-staged (disabled) up to 7 days before start
    certification_interval_days: int = 90  # quarterly; PCI DSS 7.2.4 asks for at least every six months
    business_hours: tuple[int, int] = (7, 19)  # privileged changes outside these hours get flagged
    fallback_reviewer: str = ""         # reviews access for people with no manager; blank = IT's manager

    @classmethod
    def load(cls, folder: str | Path) -> "Policy":
        path = Path(folder) / "policy.json"
        if not path.exists():
            return cls()
        raw = json.loads(path.read_text(encoding="utf-8"))
        known = {f.name for f in fields(cls)}
        unknown = set(raw) - known
        if unknown:
            raise ValueError(f"Unknown policy keys: {sorted(unknown)}")
        if "business_hours" in raw:
            raw["business_hours"] = tuple(raw["business_hours"])
        return cls(**raw)

    def as_dict(self) -> dict:
        return asdict(self)
