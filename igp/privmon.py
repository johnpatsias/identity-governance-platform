"""Privileged access monitoring.

Two independent checks, so one catches what the other misses:
  1. Events: every add to a privileged group (4728 global, 4732 domain local,
     4756 universal) must match an approved change ticket. Removals
     (4729/4733/4757) are recorded too.
  2. Drift: current privileged membership from the AD export is compared with
     the approved baseline plus approved changes. This still catches an add
     if the event log rolled over or auditing was off.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import timedelta

from .data import Dataset, SecurityEvent, admin_owner, parse_ts
from .policy import Policy

ADD_EVENTS = {4728: "global", 4732: "domain local", 4756: "universal"}
REMOVE_EVENTS = {4729: "global", 4733: "domain local", 4757: "universal"}
TIER0 = {"Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators"}
APPROVAL_WINDOW = timedelta(days=14)


@dataclass
class PrivAlert:
    kind: str        # unapproved_add | unapproved_remove | unapproved_member | baseline_missing
    severity: str
    group: str
    member: str
    when: str
    actor: str
    detail: str

    def as_dict(self) -> dict:
        return asdict(self)


def _approved(ds: Dataset, group: str, member: str, action: str, at=None) -> str | None:
    """Return the ticket that approves this change, if any."""
    for c in ds.approved_changes:
        if (c["Group"].lower(), c["Member"].lower(), c["Action"].lower()) != (group.lower(), member.lower(), action):
            continue
        if at is None:
            return c["Ticket"]
        approved_on = parse_ts(c.get("ApprovedOn"))
        if approved_on is None or approved_on <= at <= approved_on + APPROVAL_WINDOW:
            return c["Ticket"]
    return None


def _flags(ev: SecurityEvent, policy: Policy) -> list[str]:
    flags = []
    start, end = policy.business_hours
    if not (start <= ev.time.hour < end) or ev.time.weekday() >= 5:
        flags.append("outside business hours")
    if admin_owner(ev.actor) is None:
        flags.append(f"made from day-to-day account {ev.actor}")
    return flags


def event_alerts(ds: Dataset, policy: Policy | None = None) -> tuple[list[PrivAlert], list[dict]]:
    """Return (alerts, all privileged changes with their approval status)."""
    policy = policy or Policy()
    alerts, changes = [], []
    for ev in ds.events:
        if ev.group not in ds.privileged_groups:
            continue
        if ev.event_id in ADD_EVENTS:
            action = "add"
        elif ev.event_id in REMOVE_EVENTS:
            action = "remove"
        else:
            continue
        ticket = _approved(ds, ev.group, ev.target, action, ev.time)
        flags = _flags(ev, policy)
        changes.append({"time": f"{ev.time:%Y-%m-%d %H:%M}", "event_id": ev.event_id, "action": action,
                        "group": ev.group, "member": ev.target, "actor": ev.actor,
                        "ticket": ticket or "", "flags": flags})
        if ticket:
            continue
        sev = ("critical" if ev.group in TIER0 else "high") if action == "add" else "medium"
        detail = f"Event {ev.event_id}: no approved change ticket"
        if flags:
            detail += "; " + "; ".join(flags)
        alerts.append(PrivAlert(f"unapproved_{action}", sev, ev.group, ev.target,
                                f"{ev.time:%Y-%m-%d %H:%M}", ev.actor, detail))
    return alerts, changes


def expected_membership(ds: Dataset) -> set[tuple[str, str]]:
    expected = {(r["Group"].lower(), r["Member"].lower()) for r in ds.privileged_baseline}
    for c in sorted(ds.approved_changes, key=lambda c: c.get("ApprovedOn", "")):
        key = (c["Group"].lower(), c["Member"].lower())
        if c["Action"].lower() == "add":
            expected.add(key)
        elif c["Action"].lower() == "remove":
            expected.discard(key)
    return expected


def drift(ds: Dataset) -> list[PrivAlert]:
    expected = expected_membership(ds)
    actual = {(g.lower(), a.sam.lower()): (g, a) for a in ds.accounts for g in a.groups
              if g in ds.privileged_groups}
    alerts = []
    for key, (group, acct) in sorted(actual.items()):
        if key not in expected:
            sev = "critical" if group in TIER0 else "high"
            alerts.append(PrivAlert("unapproved_member", sev, group, acct.sam, "", "",
                                    "Current member is not in the approved baseline or any approved change"))
    names = {g.lower(): g for g in ds.privileged_groups}
    for g, m in sorted(expected - set(actual)):
        alerts.append(PrivAlert("baseline_missing", "low", names.get(g, g), m, "", "",
                                "Approved member no longer present; update the baseline"))
    return alerts


def summary(ds: Dataset) -> dict:
    holders = {a.sam for a in ds.accounts if a.enabled and set(a.groups) & ds.privileged_groups}
    enabled = [a for a in ds.accounts if a.enabled]
    return {"privileged_accounts": len(holders), "enabled_accounts": len(enabled),
            "privileged_share": round(len(holders) / len(enabled), 3) if enabled else 0.0,
            "holders": sorted(holders)}
