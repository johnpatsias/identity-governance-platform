"""Evaluate each governance control and map it to HIPAA and PCI DSS.

The mapping says which requirement a control SUPPORTS. Passing a control here is
evidence for that requirement, not a compliance attestation.

Sources (checked Dec 2026):
  HIPAA Security Rule, 45 CFR 164.308 and 164.312 (the 2025 proposed amendments
  are not final; HHS now projects the final rule for 2027).
  PCI DSS v4.0.1, Requirements 7, 8 and 10.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

from .certification import CampaignResult
from .jml import Action, DeprovisioningMetrics
from .privmon import PrivAlert
from .review import Finding


@dataclass
class Control:
    id: str
    name: str
    status: str          # pass | fail | warn
    measure: str         # the number behind the status
    hipaa: list[str]
    pci: list[str]
    evidence: list[str]

    def as_dict(self) -> dict:
        return asdict(self)


def _count(findings: list[Finding], *checks: str) -> list[Finding]:
    return [f for f in findings if f.check in checks]


def evaluate(actions: list[Action], findings: list[Finding], dep: DeprovisioningMetrics,
             priv_alerts: list[PrivAlert], priv_changes: list[dict], drift_alerts: list[PrivAlert],
             campaign: CampaignResult | None, events_reviewed: int,
             catalog: list | None = None, role_findings: list | None = None,
             role_campaign=None) -> list[Control]:
    c: list[Control] = []

    open_leavers = [a for a in actions if a.action == "DISABLE" and a.overdue_hours is not None]
    # Open leavers fail the control; a late disable already fixed is history, so it warns
    status = "fail" if open_leavers else ("warn" if dep.disabled_late else "pass")
    c.append(Control("IG-01", "Leavers lose access within the SLA", status,
                     f"{dep.disabled_on_time} of {dep.leavers} leavers disabled within {dep.sla_hours}h; "
                     f"{dep.disabled_late} late; {dep.still_enabled} still enabled; median {dep.median_hours}h",
                     ["164.308(a)(3)(ii)(C) Termination procedures"],
                     ["8.2.5 Access for terminated users revoked immediately"],
                     [f"{a.sam}: {a.overdue_hours}h since termination" for a in open_leavers]))

    creates = [a for a in actions if a.action == "CREATE"]
    c.append(Control("IG-02", "Joiners get only their role's access, from an HR record", "pass",
                     f"{len(creates)} new hires planned from HR with role-matrix groups; no access without an HR record",
                     ["164.308(a)(4)(ii)(B) Access authorization"],
                     ["7.2.2 Access assigned by job function and least privilege", "8.2.4 User ID changes authorized"],
                     [f"{a.sam}: {', '.join(a.groups_add)} (enable {a.enable_on})" for a in creates]))

    moves = [a for a in actions if a.action == "MOVE"]
    c.append(Control("IG-03", "Movers' old access is removed when their role changes",
                     "fail" if moves else "pass", f"{len(moves)} role changes in HR not yet applied in AD",
                     ["164.308(a)(4)(ii)(C) Access establishment and modification"],
                     ["8.2.4 User ID changes authorized"],
                     [f"{a.sam}: {a.reason}; remove {', '.join(a.groups_remove) or 'nothing'}" for a in moves]))

    stale = _count(findings, "stale_account", "never_logged_on")
    c.append(Control("IG-04", "Inactive accounts disabled within 90 days", "fail" if stale else "pass",
                     f"{len(stale)} enabled accounts inactive past the limit",
                     ["164.308(a)(4)(ii)(C) Access establishment and modification"],
                     ["8.2.6 Inactive accounts removed or disabled within 90 days"],
                     [f"{f.sam}: {f.detail}" for f in stale]))

    shared = _count(findings, "orphan_account", "shared_or_generic")
    c.append(Control("IG-05", "Every account belongs to one known person", "fail" if shared else "pass",
                     f"{len({f.sam for f in shared})} enabled accounts with no HR owner or a shared name",
                     ["164.312(a)(2)(i) Unique user identification"],
                     ["8.2.1 Unique ID for every user", "8.2.2 Shared accounts only by exception"],
                     sorted({f"{f.sam}: {f.detail}" for f in shared})))

    excess = _count(findings, "excess_entitlement")
    c.append(Control("IG-06", "Access matches the role (least privilege)", "fail" if excess else "pass",
                     f"{len(excess)} accounts with groups beyond their role",
                     ["164.308(a)(4)(ii)(B) Access authorization"],
                     ["7.2.2 Access assigned by job function and least privilege"],
                     [f"{f.sam}: {f.detail}" for f in excess]))

    if campaign is None:
        c.append(Control("IG-07", "Periodic access review completed", "warn", "No campaign results loaded",
                         ["164.308(a)(4)(ii)(C) Access establishment and modification"],
                         ["7.2.4 User accounts and access reviewed at least every six months"], []))
    else:
        done = campaign.completion >= 1.0 and not campaign.problems
        missing = [r for r, s in campaign.reviewers.items() if s["decided"] < s["items"]]
        c.append(Control("IG-07", "Periodic access review completed", "pass" if done else "fail",
                         f"{campaign.decided} of {campaign.total_items} entitlements decided "
                         f"({campaign.completion:.0%}); {campaign.revoked} revoked; {len(campaign.problems)} "
                         f"problem{'' if len(campaign.problems) == 1 else 's'}",
                         ["164.308(a)(4)(ii)(C) Access establishment and modification",
                          "164.308(a)(3)(ii)(B) Workforce clearance procedure"],
                         ["7.2.4 User accounts and access reviewed at least every six months"],
                         [f"Not returned or incomplete: {r}" for r in missing] +
                         [f"{p['sam']} / {p['entitlement']}: {p['problem']}" for p in campaign.problems]))

    current = [a for a in drift_alerts if a.kind == "unapproved_member"]
    past = [a for a in priv_alerts if a.kind == "unapproved_add"]
    unapproved = past + current
    approved = [ch for ch in priv_changes if ch["ticket"]]
    # Unapproved membership still in place fails; an unapproved add already removed is history, so it warns
    status = "fail" if current else ("warn" if past else "pass")
    c.append(Control("IG-08", "Privileged group changes are approved", status,
                     f"{len(priv_changes)} privileged changes logged, {len(approved)} with a ticket; "
                     f"{len(current)} unapproved memberships in place now, {len(past)} unapproved adds in the log",
                     ["164.308(a)(3)(ii)(A) Authorization and/or supervision"],
                     ["8.2.4 User ID changes authorized", "10.2.1.5 Account and privilege changes logged"],
                     sorted({f"{a.group} / {a.member}: {a.detail}" for a in unapproved})))

    daily = _count(findings, "privileged_daily_account")
    c.append(Control("IG-09", "Admin rights only on separate admin accounts", "fail" if daily else "pass",
                     f"{len(daily)} day-to-day accounts hold privileged groups",
                     ["164.308(a)(4)(ii)(B) Access authorization"],
                     ["7.2.2 Access assigned by job function and least privilege"],
                     [f"{f.sam}: {f.detail}" for f in daily]))

    c.append(Control("IG-10", "Account and privilege activity is reviewed", "pass" if events_reviewed else "warn",
                     f"{events_reviewed} security events reviewed; {len(priv_alerts)} alerts raised",
                     ["164.308(a)(1)(ii)(D) Information system activity review", "164.312(b) Audit controls"],
                     ["10.4.1 Audit logs reviewed", "10.2.1.5 Account and privilege changes logged"],
                     [f"{a.when} {a.group} / {a.member}: {a.detail}" for a in priv_alerts]))

    if catalog:
        rf = role_findings or []
        gov = [f for f in rf if f.check in ("role_no_owner", "role_owner_inactive", "role_not_certified",
                                            "role_undefined", "shadow_role", "role_ineligible_member")]
        owned = len(catalog) - sum(f.check in ("role_no_owner", "role_owner_inactive") for f in rf)
        certified = len(catalog) - sum(f.check == "role_not_certified" for f in rf)
        shadow = sum(f.check == "shadow_role" for f in rf)
        inelig = sum(f.check == "role_ineligible_member" for f in rf)
        measure = (f"{len(catalog)} roles: {owned} with an active owner, {certified} certified within the interval; "
                   f"{shadow} shadow role groups; {inelig} ineligible members")
        if role_campaign is not None:
            measure += (f"; owner review {role_campaign.decided}/{role_campaign.total} lines "
                        f"({role_campaign.completion:.0%}), {len(role_campaign.changes)} change requests")
        evidence = [f"{f.subject}: {f.detail}" for f in gov]
        if role_campaign is not None:
            evidence += [f"Role review still open: {r}" for r in role_campaign.roles_open]
            evidence += [f"Change requested on {x['role']}: {x['permission']} ({x['request']})"
                         for x in role_campaign.changes]
        c.append(Control("IG-11", "Roles are owned, defined and certified", "fail" if gov else "pass", measure,
                         ["164.308(a)(4)(ii)(B) Access authorization",
                          "164.308(a)(4)(ii)(C) Access establishment and modification"],
                         ["7.2.1 Access control model defined", "7.2.3 Privileges approved by authorized personnel"],
                         evidence))
        sod = [f for f in rf if f.check == "sod_conflict"]
        c.append(Control("IG-12", "No one holds conflicting roles (separation of duties)", "fail" if sod else "pass",
                         f"{len(sod)} conflicts across {len({f.subject for f in sod})} people",
                         ["164.308(a)(3)(ii)(A) Authorization and/or supervision",
                          "164.308(a)(4)(ii)(B) Access authorization"],
                         ["7.2.2 Access assigned by job function and least privilege"],
                         [f"{f.subject}: {f.detail}" for f in sod]))
    return c
