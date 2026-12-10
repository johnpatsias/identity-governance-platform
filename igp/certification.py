"""Access certification: managers confirm or revoke each person's access.

generate()  builds one CSV per reviewer with every entitlement of their staff,
            pre-marked with a suggestion from the hygiene checks.
collect()   reads the returned CSVs, checks them, and turns revocations into
            JML actions. It also produces the evidence record (who decided
            what, when, and a SHA-256 of each returned file).
"""

from __future__ import annotations

import csv
import hashlib
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .data import Dataset, admin_owner, parse_ts
from .jml import Action
from .policy import Policy
from .review import Finding

FIELDS = ["Campaign", "Reviewer", "SamAccountName", "Name", "Department", "Entitlement", "Privileged",
          "Suggested", "Why", "Decision", "Comment", "ReviewedOn"]
ACCOUNT_LEVEL = {"terminated_enabled", "orphan_account", "shared_or_generic", "logon_after_termination"}


def fallback_reviewer(ds: Dataset, policy: Policy) -> str:
    if policy.fallback_reviewer:
        return policy.fallback_reviewer
    it = [e for e in ds.employees if e.department == "IT" and e.status == "Active" and e.manager]
    return it[0].manager if it else "governance-owner"


def build_rows(ds: Dataset, findings: list[Finding], campaign: str, policy: Policy | None = None) -> list[dict]:
    policy = policy or Policy()
    fallback = fallback_reviewer(ds, policy)
    hr = {e.sam.lower(): e for e in ds.employees}
    by_sam: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_sam[f.sam.lower()].append(f)

    rows = []
    for a in sorted(ds.accounts, key=lambda a: a.sam.lower()):
        if not a.enabled or a.sam.lower() in ds.exclusions:
            continue
        owner = hr.get((admin_owner(a.sam) or a.sam).lower())
        reviewer = owner.manager if owner and owner.manager else fallback
        if reviewer.lower() == a.sam.lower() or (owner and reviewer.lower() == owner.sam.lower()):
            reviewer = fallback  # nobody certifies their own access
        fs = by_sam.get(a.sam.lower(), [])
        account_issue = next((f for f in fs if f.check in ACCOUNT_LEVEL), None)
        excess = set()
        for f in fs:
            if f.check in ("excess_entitlement", "privileged_daily_account"):
                excess.update(f.items)
        for g in a.groups:
            if account_issue:
                suggested, why = "Revoke", account_issue.detail
            elif g in excess:
                suggested, why = "Revoke", "Not part of this person's role"
            else:
                suggested, why = "Keep", ""
            rows.append({"Campaign": campaign, "Reviewer": reviewer, "SamAccountName": a.sam,
                         "Name": owner.name if owner else a.display_name,
                         "Department": owner.department if owner else a.department, "Entitlement": g,
                         "Privileged": "Yes" if g in ds.privileged_groups else "No",
                         "Suggested": suggested, "Why": why, "Decision": "", "Comment": "", "ReviewedOn": ""})
    return rows


def generate(ds: Dataset, findings: list[Finding], campaign: str, out_dir: str | Path,
             policy: Policy | None = None) -> dict[str, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    per: dict[str, list[dict]] = defaultdict(list)
    for r in build_rows(ds, findings, campaign, policy):
        per[r["Reviewer"]].append(r)
    paths = {}
    for reviewer, rows in sorted(per.items()):
        p = out_dir / f"{campaign}_{reviewer}.csv"
        with open(p, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=FIELDS)
            w.writeheader()
            w.writerows(rows)
        paths[reviewer] = p
    return paths


@dataclass
class CampaignResult:
    campaign: str
    total_items: int
    decided: int
    kept: int
    revoked: int
    reviewers: dict[str, dict]
    problems: list[dict] = field(default_factory=list)
    revocations: list[Action] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)

    @property
    def completion(self) -> float:
        return self.decided / self.total_items if self.total_items else 1.0

    def as_dict(self) -> dict:
        d = asdict(self)
        d["completion"] = round(self.completion, 3)
        return d


def collect(ds: Dataset, findings: list[Finding], campaign: str, returned_dir: str | Path,
            policy: Policy | None = None) -> CampaignResult:
    expected = build_rows(ds, findings, campaign, policy)
    key = lambda r: (r["SamAccountName"].lower(), r["Entitlement"].lower())  # noqa: E731
    expected_by_key = {key(r): r for r in expected}
    reviewers: dict[str, dict] = {}
    for r in expected:
        st = reviewers.setdefault(r["Reviewer"], {"items": 0, "decided": 0, "returned": False, "reviewed_on": ""})
        st["items"] += 1

    decided: dict[tuple, dict] = {}
    problems, evidence = [], []
    for path in sorted(Path(returned_dir).glob(f"{campaign}_*.csv")):
        if path.name.startswith(f"{campaign}_roles_"):
            continue  # role-owner certification files are read by roles.collect
        data = path.read_bytes()
        evidence.append({"file": path.name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
        with open(path, newline="", encoding="utf-8-sig") as fh:
            for r in csv.DictReader(fh):
                k = key(r)
                exp = expected_by_key.get(k)
                if exp is None:
                    problems.append({"file": path.name, "sam": r["SamAccountName"], "entitlement": r["Entitlement"],
                                     "problem": "Row not in this campaign (added or edited by hand)"})
                    continue
                if r["Reviewer"] != exp["Reviewer"]:
                    problems.append({"file": path.name, "sam": r["SamAccountName"], "entitlement": r["Entitlement"],
                                     "problem": f"Decided by {r['Reviewer']}, assigned to {exp['Reviewer']}"})
                    continue
                decision = (r.get("Decision") or "").strip().title()
                if not decision:
                    continue
                if decision not in ("Keep", "Revoke"):
                    problems.append({"file": path.name, "sam": r["SamAccountName"], "entitlement": r["Entitlement"],
                                     "problem": f"Decision must be Keep or Revoke, got {r['Decision']!r}"})
                    continue
                if exp["Suggested"] == "Revoke" and decision == "Keep" and not (r.get("Comment") or "").strip():
                    problems.append({"file": path.name, "sam": r["SamAccountName"], "entitlement": r["Entitlement"],
                                     "problem": "Kept against a Revoke suggestion with no reason given"})
                decided[k] = {**exp, "Decision": decision, "Comment": r.get("Comment", ""),
                              "ReviewedOn": r.get("ReviewedOn", "")}
                st = reviewers[exp["Reviewer"]]
                st["returned"] = True
                st["decided"] += 1
                when = parse_ts(r.get("ReviewedOn"))
                if when and (not st["reviewed_on"] or f"{when:%Y-%m-%d %H:%M}" > st["reviewed_on"]):
                    st["reviewed_on"] = f"{when:%Y-%m-%d %H:%M}"

    revoke_by_sam: dict[str, list[str]] = defaultdict(list)
    names = {}
    for r in decided.values():
        if r["Decision"] == "Revoke":
            revoke_by_sam[r["SamAccountName"]].append(r["Entitlement"])
            names[r["SamAccountName"]] = r["Name"]
    actions = [Action("REVOKE", sam, names[sam], f"Revoked in access review {campaign}",
                      groups_remove=sorted(gs)) for sam, gs in sorted(revoke_by_sam.items())]

    kept = sum(1 for r in decided.values() if r["Decision"] == "Keep")
    return CampaignResult(campaign, len(expected), len(decided), kept, len(decided) - kept,
                          reviewers, problems, actions, evidence)
