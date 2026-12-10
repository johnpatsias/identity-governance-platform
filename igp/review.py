"""Account hygiene checks (the Access Review Tool's checks, extended with HR context)."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import timedelta

from .data import Dataset, admin_owner
from .policy import Policy

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
GENERIC = re.compile(r"(front ?desk|reception|shared|temp|scanner|nurse|billing|kiosk|test|guest|user\d*)",
                     re.IGNORECASE)
IGNORED_GROUPS = {"Domain Users"}


@dataclass
class Finding:
    check: str
    severity: str
    sam: str
    detail: str
    items: list[str] = field(default_factory=list)  # groups involved, when relevant

    def as_dict(self) -> dict:
        return asdict(self)


def run(ds: Dataset, policy: Policy | None = None) -> list[Finding]:
    policy = policy or Policy()
    out: list[Finding] = []
    hr_by_sam = {e.sam.lower(): e for e in ds.employees}
    hr_by_id = {e.employee_id: e for e in ds.employees}

    for a in ds.accounts:
        key = a.sam.lower()
        if key in ds.exclusions:
            continue
        owner_key = (admin_owner(a.sam) or a.sam).lower()
        emp = hr_by_id.get(a.employee_id) if a.employee_id and not a.is_admin_account else None
        emp = emp or hr_by_sam.get(owner_key)

        if a.enabled:
            if emp is None:
                out.append(Finding("orphan_account", "high", a.sam, "Enabled, no matching HR record"))
                if GENERIC.search(a.sam) or GENERIC.search(a.display_name):
                    out.append(Finding("shared_or_generic", "high", a.sam,
                                       "Name looks shared or generic; actions can't be tied to one person"))
            elif emp.status == "Terminated":
                when = emp.term_date.strftime("%Y-%m-%d") if emp.term_date else "unknown date"
                out.append(Finding("terminated_enabled", "critical", a.sam, f"Terminated {when}, still enabled"))
                if emp.term_date and a.last_logon and a.last_logon > emp.term_date:
                    out.append(Finding("logon_after_termination", "critical", a.sam,
                                       f"Signed in {a.last_logon:%Y-%m-%d %H:%M}, after termination"))

            if a.last_logon is None:
                if a.created and ds.as_of - a.created > timedelta(days=policy.new_account_grace_days):
                    out.append(Finding("never_logged_on", "medium", a.sam,
                                       f"Created {a.created:%Y-%m-%d}, never signed in"))
            else:
                idle = (ds.as_of - a.last_logon).days
                if idle >= policy.stale_days:
                    out.append(Finding("stale_account", "high" if idle >= 180 else "medium", a.sam,
                                       f"No sign-in for {idle} days (limit {policy.stale_days})"))

            if a.password_never_expires:
                out.append(Finding("password_never_expires", "medium", a.sam, "PasswordNeverExpires is set"))

            priv = sorted(set(a.groups) & ds.privileged_groups)
            if priv and not a.is_admin_account:
                out.append(Finding("privileged_daily_account", "high", a.sam,
                                   f"Day-to-day account holds {', '.join(priv)}; use a separate adm- account", priv))

            if emp is not None and emp.status != "Terminated" and not a.is_admin_account:
                role = ds.role_matrix.get(emp.department)
                if role is not None:
                    extra = sorted(set(a.groups) - set(role["groups"]) - IGNORED_GROUPS)
                    # A pending department move is the JML engine's job, not entitlement creep
                    if a.department != emp.department and a.department in ds.role_matrix:
                        extra = [g for g in extra if g not in ds.role_matrix[a.department]["groups"]]
                    if extra:
                        sev = "high" if set(extra) & ds.privileged_groups else "medium"
                        out.append(Finding("excess_entitlement", sev, a.sam,
                                           f"Groups beyond the {emp.department} role: {', '.join(extra)}", extra))
        else:
            leftover = sorted(set(a.groups) - IGNORED_GROUPS)
            prestaged = emp is not None and emp.status == "Active" and emp.hire_date and emp.hire_date > ds.as_of
            if leftover and not prestaged:
                out.append(Finding("disabled_with_groups", "low", a.sam,
                                   f"Disabled but still in {', '.join(leftover)}"))

    return sorted(out, key=lambda f: (SEVERITY_ORDER[f.severity], f.check, f.sam))
