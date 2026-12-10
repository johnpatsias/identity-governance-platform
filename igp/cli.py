"""Command line entry point.

  python -m igp sample  data/sample                     build the fictional lab dataset
  python -m igp plan    data/sample  -o out/jml_plan.json   dry-run JML plan for Invoke-JmlPlan.ps1
  python -m igp certify data/sample  --campaign 2026Q4 -o out/campaign   reviewer CSVs
  python -m igp report  data/sample  --campaign 2026Q4 --returned data/sample/cert_decisions -o out
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import certification, jml, report, review
from .data import load
from .pipeline import run
from .policy import Policy


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="igp", description="Identity governance platform (lab)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sample"); s.add_argument("out", nargs="?", default="data/sample")
    s = sub.add_parser("plan"); s.add_argument("data"); s.add_argument("-o", "--out", default="out/jml_plan.json")
    s = sub.add_parser("certify"); s.add_argument("data"); s.add_argument("--campaign", required=True)
    s.add_argument("-o", "--out", default="out/campaign")
    s = sub.add_parser("report"); s.add_argument("data"); s.add_argument("--campaign")
    s.add_argument("--returned"); s.add_argument("-o", "--out", default="out")
    s = sub.add_parser("demo", help="sample -> before report -> remediate -> after report")
    s.add_argument("-o", "--out", default="out")
    a = p.parse_args(argv)

    if a.cmd == "sample":
        from .sample import build, simulate_decisions
        build(Path(a.out))
        simulate_decisions(Path(a.out), "2026Q4")
        simulate_decisions(Path(a.out), "2026Q4", final=True)
        print(f"Sample dataset written to {a.out}")
    elif a.cmd == "plan":
        ds, pol = load(a.data), Policy.load(a.data)
        actions = jml.plan(ds, pol)
        out = Path(a.out); out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"as_of": f"{ds.as_of:%Y-%m-%d %H:%M}",
                                   "actions": [x.as_dict() for x in actions]}, indent=2), encoding="utf-8")
        for x in actions:
            print(f"{x.action:8} {x.sam:14} {x.reason}")
        print(f"\n{len(actions)} actions written to {out} (dry run; nothing changed)")
    elif a.cmd == "certify":
        ds, pol = load(a.data), Policy.load(a.data)
        paths = certification.generate(ds, review.run(ds, pol), a.campaign, a.out, pol)
        for r, path in paths.items():
            print(f"{r:14} {path}")
    elif a.cmd == "report":
        result = run(a.data, a.campaign, a.returned)
        paths = report.write(result, a.out)
        k = result["kpis"]
        print(f"Controls passing: {k['controls_passed']}/{k['controls_total']}")
        for c in result["controls"]:
            print(f"  {c['id']} {c['status'].upper():4} {c['name']}: {c['measure']}")
        print(f"Report: {paths['html']}")
    elif a.cmd == "demo":
        demo(Path(a.out))
    return 0


def _it_admin(ds) -> str:
    """The first IT admin's adm- account: changes are made from the tiered admin account."""
    it = next(e for e in ds.employees if e.department == "IT" and e.status == "Active")
    return f"adm-{it.sam}"


def update_role_catalog(before_data: Path, after_data: Path, campaign: str, returned: Path) -> list[dict]:
    """Catalog changes after the role review: reassign roles whose owner left, record certification dates.

    Permission change requests (e.g. mask a column) are written to role_change_requests.csv
    for the system owner (the SQL Server project), not applied here.
    """
    import csv as _csv

    from . import roles
    ds = load(before_data)
    catalog, _ = roles.load_catalog(after_data)
    fallback = certification.fallback_reviewer(ds, Policy.load(before_data))
    result = roles.collect(ds, roles.load_catalog(before_data)[0], campaign, returned, fallback)
    active = {e.sam.lower() for e in ds.employees if e.status in ("Active", "Leave")}
    changes = []
    for r in catalog:
        if r.owner.lower() not in active:
            changes.append({"role": r.name, "change": f"owner {r.owner} -> {fallback}", "why": "owner left"})
            r.owner = fallback
    roles.apply_campaign(catalog, result)
    roles.write_catalog(catalog, after_data)
    with open(after_data / "role_change_requests.csv", "w", newline="", encoding="utf-8") as fh:
        w = _csv.DictWriter(fh, fieldnames=["role", "system", "permission", "request", "by"])
        w.writeheader()
        w.writerows(result.changes)
    return changes


def demo(out: Path) -> dict:
    """End-to-end lab run with before/after numbers."""
    from datetime import timedelta

    from . import simulate
    from .sample import build, simulate_decisions

    before_data, after_data = out / "data_before", out / "data_after"
    build(before_data)
    simulate_decisions(before_data, "2026Q4")
    simulate_decisions(before_data, "2026Q4", final=True)
    certification.generate(load(before_data), review.run(load(before_data)), "2026Q4", out / "campaign_sent")
    from . import roles as _roles
    _cat, _ = _roles.load_catalog(before_data)
    _roles.generate(load(before_data), _cat, "2026Q4", out / "campaign_sent",
                    certification.fallback_reviewer(load(before_data), Policy()))

    before = run(before_data, "2026Q4", before_data / "cert_decisions")
    report.write(before, out / "before")

    # Remediate: JML plan + revocations from the completed (escalated) review
    final = run(before_data, "2026Q4", before_data / "cert_decisions_final")
    ds = load(before_data)
    simulate.apply(before_data, after_data, final["jml_plan"], operator=_it_admin(ds),
                   ticket="CHG-1100", start=ds.as_of + timedelta(hours=1), privileged=ds.privileged_groups)
    update_role_catalog(before_data, after_data, "2026Q4", before_data / "cert_decisions_final")
    after = run(after_data, "2026Q4", before_data / "cert_decisions_final", campaign_data=before_data)
    report.write(after, out / "after")

    keys = ["controls_passed", "findings", "unapproved_privileged", "planned_actions",
            "certification_completion", "privileged_accounts", "role_findings", "sod_conflicts"]
    print(f"{'measure':28} {'before':>8} {'after':>8}")
    for k in keys:
        b, a = before["kpis"][k], after["kpis"][k]
        if isinstance(b, float):
            b, a = f"{b:.0%}", f"{a:.0%}"
        print(f"{k:28} {b!s:>8} {a!s:>8}")
    print("\nAfter remediation:")
    for c in after["controls"]:
        print(f"  {c['id']} {c['status'].upper():4} {c['measure']}")
    comparison = {"before": before["kpis"], "after": after["kpis"],
                  "before_controls": {c["id"]: c["status"] for c in before["controls"]},
                  "after_controls": {c["id"]: c["status"] for c in after["controls"]}}
    import json as _json
    (out / "before_after.json").write_text(_json.dumps(comparison, indent=2), encoding="utf-8")
    return comparison


if __name__ == "__main__":
    sys.exit(main())
