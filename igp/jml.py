"""Joiner / mover / leaver: compare HR (source of truth) with AD and plan the changes.

The output is a dry-run plan. Nothing is changed here; powershell/Invoke-JmlPlan.ps1
applies an approved plan and writes the audit log.
"""

from __future__ import annotations

import statistics
from dataclasses import asdict, dataclass, field
from datetime import timedelta

from .data import Account, Dataset, Employee, admin_owner, admin_names
from .policy import Policy

DISABLED_OU = "OU=Disabled,OU=Lakeside"


@dataclass
class Action:
    action: str          # CREATE | MOVE | DISABLE | REVIEW
    sam: str
    name: str
    reason: str
    employee_id: str = ""
    target_ou: str = ""
    groups_add: list[str] = field(default_factory=list)
    groups_remove: list[str] = field(default_factory=list)
    enable_on: str = ""
    department: str = ""
    overdue_hours: float | None = None

    def as_dict(self) -> dict:
        return asdict(self)


def _match(ds: Dataset) -> tuple[dict[str, Account], list[Account]]:
    """Map employee_id -> account. Match on EmployeeID first, then SamAccountName."""
    by_id = {a.employee_id: a for a in ds.accounts if a.employee_id and not a.is_admin_account}
    by_sam = {a.sam.lower(): a for a in ds.accounts}
    matched: dict[str, Account] = {}
    for e in ds.employees:
        acct = by_id.get(e.employee_id) or by_sam.get(e.sam.lower())
        if acct:
            matched[e.employee_id] = acct
    used = {a.sam.lower() for a in matched.values()}
    hr_sams = {e.sam.lower() for e in ds.employees}
    unmatched = []
    for a in ds.accounts:
        if a.sam.lower() in used or a.sam.lower() in ds.exclusions:
            continue
        if a.is_admin_account and admin_owner(a.sam).lower() in hr_sams:
            continue  # admin account tied to a person; handled with its owner
        unmatched.append(a)
    return matched, unmatched


def _role_groups(ds: Dataset, dept: str) -> list[str]:
    role = ds.role_matrix.get(dept)
    if role is None:
        raise KeyError(f"No role defined for department {dept!r}; add it to role_matrix.csv")
    return role["groups"]


def plan(ds: Dataset, policy: Policy | None = None) -> list[Action]:
    policy = policy or Policy()
    matched, unmatched = _match(ds)
    actions: list[Action] = []
    by_sam = {a.sam.lower(): a for a in ds.accounts}

    for e in ds.employees:
        acct = matched.get(e.employee_id)
        if e.status in ("Active", "Leave"):
            if acct is None:
                if e.hire_date and e.hire_date - ds.as_of <= timedelta(days=policy.joiner_lead_days):
                    actions.append(Action("CREATE", e.sam, e.name, "New hire in HR with no AD account",
                                          e.employee_id, ds.role_matrix[e.department]["ou"],
                                          groups_add=_role_groups(ds, e.department),
                                          enable_on=e.hire_date.strftime("%Y-%m-%d"), department=e.department))
                continue
            started = e.hire_date is None or e.hire_date <= ds.as_of
            if e.status == "Active" and not acct.enabled and started:
                actions.append(Action("REVIEW", acct.sam, e.name, "Active in HR but disabled in AD; manager to confirm access is still needed",
                                      e.employee_id))
            if acct.department != e.department:
                old = set(_role_groups(ds, acct.department)) if acct.department in ds.role_matrix else set()
                new = set(_role_groups(ds, e.department))
                actions.append(Action("MOVE", acct.sam, e.name,
                                      f"Department changed from {acct.department or '(none)'} to {e.department}",
                                      e.employee_id, ds.role_matrix[e.department]["ou"],
                                      groups_add=sorted(new - set(acct.groups)),
                                      groups_remove=sorted((old - new) & set(acct.groups)), department=e.department))
        elif e.status == "Terminated":
            candidates = [acct] + [by_sam.get(n.lower()) for n in admin_names(e.sam)]
            linked = [a for a in candidates if a and a.enabled]
            for a in linked:
                overdue = None
                if e.term_date:
                    overdue = round((ds.as_of - e.term_date).total_seconds() / 3600, 1)
                actions.append(Action("DISABLE", a.sam, e.name, "Terminated in HR, still enabled in AD",
                                      e.employee_id, DISABLED_OU, groups_remove=sorted(a.groups),
                                      overdue_hours=overdue))

    # Inactive accounts (PCI DSS 8.2.6): disable anything enabled and unused past the limit
    planned = {x.sam.lower() for x in actions}
    for a in ds.accounts:
        if not a.enabled or a.sam.lower() in ds.exclusions or a.sam.lower() in planned:
            continue
        last = a.last_logon or a.created
        if last and (ds.as_of - last).days >= policy.stale_days:
            actions.append(Action("DISABLE", a.sam, a.display_name,
                                  f"No sign-in for {(ds.as_of - last).days} days (limit {policy.stale_days})",
                                  a.employee_id, DISABLED_OU, groups_remove=sorted(a.groups)))
            planned.add(a.sam.lower())

    for a in unmatched:
        if a.sam.lower() in planned:
            continue
        if a.enabled:
            actions.append(Action("REVIEW", a.sam, a.display_name,
                                  "Enabled account with no HR record (orphan or shared)"))
    order = {"DISABLE": 0, "CREATE": 1, "MOVE": 2, "REVIEW": 3}
    return sorted(actions, key=lambda x: (order[x.action], -(x.overdue_hours or 0), x.sam))


@dataclass
class DeprovisioningMetrics:
    leavers: int
    disabled_on_time: int
    disabled_late: int
    still_enabled: int
    median_hours: float | None
    max_hours: float | None
    sla_hours: int

    @property
    def on_time_rate(self) -> float:
        return self.disabled_on_time / self.leavers if self.leavers else 1.0

    def as_dict(self) -> dict:
        d = asdict(self)
        d["on_time_rate"] = round(self.on_time_rate, 3)
        return d


def deprovisioning_metrics(ds: Dataset, policy: Policy | None = None) -> DeprovisioningMetrics:
    """Hours from HR termination to the 4725 (account disabled) event."""
    policy = policy or Policy()
    disabled_at = {}
    for ev in ds.events:
        if ev.event_id == 4725:
            disabled_at.setdefault(ev.target.lower(), ev.time)
    leavers: list[Employee] = [e for e in ds.employees if e.status == "Terminated" and e.term_date]
    hours, on_time, late, open_ = [], 0, 0, 0
    for e in leavers:
        t = disabled_at.get(e.sam.lower())
        acct = ds.account(e.sam)
        if t is None:
            if acct is not None and acct.enabled:
                open_ += 1
                continue
            continue  # disabled before the log window; no timing evidence
        h = (t - e.term_date).total_seconds() / 3600
        hours.append(h)
        if h <= policy.leaver_sla_hours:
            on_time += 1
        else:
            late += 1
    return DeprovisioningMetrics(len(leavers), on_time, late, open_,
                                 round(statistics.median(hours), 1) if hours else None,
                                 round(max(hours), 1) if hours else None, policy.leaver_sla_hours)
