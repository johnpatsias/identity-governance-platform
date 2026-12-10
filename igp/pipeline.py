"""Run every check over one dataset and return a single result dict."""

from __future__ import annotations

from pathlib import Path

from . import certification, controls, jml, privmon, review, roles
from .data import load
from .policy import Policy


def run(data_dir: str | Path, campaign: str | None = None, returned_dir: str | Path | None = None,
        org: str = "Lakeside Family Clinic (fictional lab)", campaign_data: str | Path | None = None) -> dict:
    """campaign_data: the snapshot the campaign was generated from (defaults to data_dir)."""
    data_dir = Path(data_dir)
    ds = load(data_dir)
    policy = Policy.load(data_dir)

    plan = jml.plan(ds, policy)
    dep = jml.deprovisioning_metrics(ds, policy)
    findings = review.run(ds, policy)
    alerts, changes = privmon.event_alerts(ds, policy)
    drift = privmon.drift(ds)

    camp = None
    if campaign and returned_dir and Path(returned_dir).exists():
        if campaign_data and Path(campaign_data) != data_dir:
            cds = load(campaign_data)
            cpol = Policy.load(campaign_data)
            camp = certification.collect(cds, review.run(cds, cpol), campaign, returned_dir, cpol)
        else:
            camp = certification.collect(ds, findings, campaign, returned_dir, policy)

    # Role governance
    catalog, sod = roles.load_catalog(data_dir)
    role_camp = None
    if catalog and campaign and returned_dir and Path(returned_dir).exists():
        cdir = Path(campaign_data) if campaign_data else data_dir
        cds = load(cdir)
        ccat, _ = roles.load_catalog(cdir)
        role_camp = roles.collect(cds, ccat, campaign, returned_dir,
                                  certification.fallback_reviewer(cds, Policy.load(cdir)))
        roles.apply_campaign(catalog, role_camp)
    role_findings = roles.check(ds, catalog, sod, policy)

    if camp:
        # Drop revocations already applied (e.g. when reporting after remediation)
        current = {a.sam.lower(): set(a.groups) for a in ds.accounts if a.enabled}
        for act in camp.revocations:
            act.groups_remove = [g for g in act.groups_remove if g in current.get(act.sam.lower(), set())]
        camp.revocations = [act for act in camp.revocations if act.groups_remove]

    ctrl = controls.evaluate(plan, findings, dep, alerts, changes, drift, camp, len(ds.events),
                             catalog, role_findings, role_camp)
    unapproved = {(a.group, a.member) for a in drift if a.kind == "unapproved_member"}
    psum = privmon.summary(ds)

    return {
        "org": org,
        "as_of": f"{ds.as_of:%Y-%m-%d %H:%M}",
        "campaign": campaign,
        "policy": policy.as_dict(),
        "kpis": {
            "controls_total": len(ctrl),
            "controls_passed": sum(c.status == "pass" for c in ctrl),
            "enabled_accounts": psum["enabled_accounts"],
            "privileged_accounts": psum["privileged_accounts"],
            "leaver_on_time_rate": dep.on_time_rate,
            "leaver_sla_hours": dep.sla_hours,
            "median_hours_to_disable": dep.median_hours,
            "unapproved_privileged": len(unapproved),
            "certification_completion": camp.completion if camp else 0.0,
            "planned_actions": len(plan) + (len(camp.revocations) if camp else 0),
            "findings": len(findings),
            "role_findings": len(role_findings),
            "sod_conflicts": sum(f.check == "sod_conflict" for f in role_findings),
            "roles_certified": len(catalog) - sum(f.check == "role_not_certified" for f in role_findings),
            "roles_total": len(catalog),
        },
        "controls": [c.as_dict() for c in ctrl],
        "jml_plan": [a.as_dict() for a in plan] + ([a.as_dict() for a in camp.revocations] if camp else []),
        "deprovisioning": dep.as_dict(),
        "findings": [f.as_dict() for f in findings],
        "privileged_changes": changes,
        "privileged_alerts": [a.as_dict() for a in alerts],
        "privileged_drift": [a.as_dict() for a in drift],
        "privileged_summary": psum,
        "certification": camp.as_dict() if camp else None,
        "roles": [{"role": r.name, "group": r.group, "owner": r.owner, "risk": r.risk,
                   "eligible": r.eligible, "last_certified": f"{r.last_certified:%Y-%m-%d}" if r.last_certified else "",
                   "members": len({p for p, rs in roles.holdings(ds, catalog).items() if r.name in rs}),
                   "permissions": r.permissions} for r in catalog],
        "role_findings": [f.as_dict() for f in role_findings],
        "role_certification": role_camp.as_dict() if role_camp else None,
    }
