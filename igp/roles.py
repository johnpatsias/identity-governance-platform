"""Role governance: review the roles themselves, not just who holds them.

Inputs (data folder):
  roles.csv             Role, Group, Owner, RiskTier, Eligible, LastCertified, Description
                        Eligible = HR departments (semicolon list), "adm" (admin accounts only)
                        or "sealed" (break-glass accounts only)
  role_permissions.csv  Role, System, Permission, Access, DataClass
  sod_rules.csv         RuleID, RoleA, RoleB, Severity, Why     (RoleB "*" = any non-privileged staff role)

Checks:
  - every role has an owner who is still employed
  - every role was certified by its owner within the interval
  - members are eligible for the role (job, admin-only, sealed-only)
  - no person holds two roles that conflict (separation of duties), counting
    their daily and adm- accounts together
  - no "shadow roles": GG-Role-* / GG-Priv-* groups in AD that aren't in the catalog

Role certification: each owner gets one file listing what their roles grant
and confirms each line or asks for a change.
"""

from __future__ import annotations

import csv
import hashlib
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import timedelta
from pathlib import Path

from .data import Dataset, admin_owner, parse_ts
from .policy import Policy

ROLE_PREFIXES = ("GG-Role-", "GG-Priv-")
CERT_FIELDS = ["Campaign", "Reviewer", "Role", "RiskTier", "Members", "System", "Permission", "Access",
               "DataClass", "Decision", "Comment", "ReviewedOn"]


@dataclass
class Role:
    name: str
    group: str
    owner: str
    risk: str
    eligible: list[str]
    last_certified: object
    description: str
    permissions: list[dict] = field(default_factory=list)


@dataclass
class RoleFinding:
    check: str
    severity: str
    subject: str     # role name or person
    detail: str

    def as_dict(self) -> dict:
        return asdict(self)


def _rows(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def load_catalog(folder: str | Path) -> tuple[list[Role], list[dict]]:
    folder = Path(folder)
    if not (folder / "roles.csv").exists():
        return [], []
    perms = defaultdict(list)
    if (folder / "role_permissions.csv").exists():
        for r in _rows(folder / "role_permissions.csv"):
            perms[r["Role"]].append(r)
    roles = [Role(r["Role"], r["Group"], r["Owner"].strip(), r["RiskTier"],
                  [e.strip() for e in r["Eligible"].split(";") if e.strip()],
                  parse_ts(r.get("LastCertified")), r.get("Description", ""), perms[r["Role"]])
             for r in _rows(folder / "roles.csv")]
    sod = _rows(folder / "sod_rules.csv") if (folder / "sod_rules.csv").exists() else []
    return roles, sod


def _person(sam: str) -> str:
    return (admin_owner(sam) or sam).lower()


def holdings(ds: Dataset, roles: list[Role]) -> dict[str, dict[str, list[str]]]:
    """person -> role -> accounts that give them the role (enabled accounts only)."""
    by_group = {r.group.lower(): r for r in roles}
    out: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for a in ds.accounts:
        if not a.enabled:
            continue
        for g in a.groups:
            role = by_group.get(g.lower())
            if role:
                out[_person(a.sam)][role.name].append(a.sam)
    return out


def check(ds: Dataset, roles: list[Role], sod: list[dict], policy: Policy | None = None) -> list[RoleFinding]:
    policy = policy or Policy()
    out: list[RoleFinding] = []
    if not roles:
        return out
    hr = {e.sam.lower(): e for e in ds.employees}
    active = {s for s, e in hr.items() if e.status in ("Active", "Leave")}
    catalog_groups = {r.group.lower() for r in roles}
    held = holdings(ds, roles)
    members = defaultdict(set)
    for person, rs in held.items():
        for role in rs:
            members[role].add(person)

    for r in roles:
        if not r.owner:
            out.append(RoleFinding("role_no_owner", "high", r.name, "No owner named"))
        elif r.owner.lower() not in active:
            out.append(RoleFinding("role_owner_inactive", "high", r.name,
                                   f"Owner {r.owner} is no longer employed; nobody is accountable for this role"))
        if r.last_certified is None or ds.as_of - r.last_certified > timedelta(days=policy.certification_interval_days):
            when = f"{r.last_certified:%Y-%m-%d}" if r.last_certified else "never"
            out.append(RoleFinding("role_not_certified", "medium", r.name,
                                   f"Last certified {when}; limit {policy.certification_interval_days} days"))
        if not r.permissions:
            out.append(RoleFinding("role_undefined", "medium", r.name, "No permissions documented for this role"))
        if not members[r.name] and r.risk != "privileged":
            out.append(RoleFinding("role_empty", "low", r.name, "No enabled members; retire it or confirm it's needed"))

    # Eligibility
    movers = {e.sam.lower() for e in ds.employees
              if (a := ds.account(e.sam)) is not None and a.department and a.department != e.department}
    for person, rs in sorted(held.items()):
        emp = hr.get(person)
        for role_name, accts in rs.items():
            r = next(x for x in roles if x.name == role_name)
            for acct in accts:
                is_adm = admin_owner(acct) is not None
                if "sealed" in r.eligible:
                    if not acct.lower().startswith("bg-"):
                        out.append(RoleFinding("role_ineligible_member", "critical", acct,
                                               f"{r.name} is for sealed break-glass accounts only"))
                elif "adm" in r.eligible:
                    if not is_adm:
                        out.append(RoleFinding("role_ineligible_member", "high", acct,
                                               f"{r.name} may only be held by an adm- account"))
                elif emp is None:
                    continue  # orphans are reported by the account checks
                elif emp.department not in r.eligible and person not in movers:
                    out.append(RoleFinding("role_ineligible_member", "medium", acct,
                                           f"{r.name} is not for {emp.department} staff"))

    # Separation of duties, per person (daily + adm- accounts together)
    for person, rs in sorted(held.items()):
        names = set(rs)
        for rule in sod:
            a, b = rule["RoleA"], rule["RoleB"]
            if a not in names:
                continue
            others = names - {a}
            staff_roles = {x.name for x in roles if x.risk != "privileged"}
            hit = sorted(others & staff_roles) if b == "*" else ([b] if b in names else [])
            for other in hit:
                accts = sorted(set(rs[a]) | set(rs[other]))
                out.append(RoleFinding("sod_conflict", rule["Severity"], person,
                                       f"{rule['RuleID']}: holds {a} and {other} ({', '.join(accts)}). {rule['Why']}"))

    # Shadow roles
    shadow = defaultdict(list)
    for acct in ds.accounts:
        for g in acct.groups:
            if g.startswith(ROLE_PREFIXES) and g.lower() not in catalog_groups:
                shadow[g].append(acct.sam)
    for g, accts in sorted(shadow.items()):
        out.append(RoleFinding("shadow_role", "medium", g,
                               f"Not in the role catalog, so nobody owns or reviews it; held by {', '.join(sorted(accts))}"))

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(out, key=lambda f: (order[f.severity], f.check, f.subject))


# ---------- role certification ----------

def _reviewer(ds: Dataset, role: Role, fallback: str) -> str:
    hr = {e.sam.lower(): e for e in ds.employees}
    owner = hr.get(role.owner.lower())
    return role.owner if owner and owner.status in ("Active", "Leave") else fallback


def build_rows(ds: Dataset, roles: list[Role], campaign: str, fallback: str) -> list[dict]:
    held = holdings(ds, roles)
    counts = defaultdict(int)
    for rs in held.values():
        for r in rs:
            counts[r] += 1
    rows = []
    for r in roles:
        reviewer = _reviewer(ds, r, fallback)
        for p in r.permissions or [{"System": "", "Permission": "(no permissions documented)", "Access": "",
                                    "DataClass": ""}]:
            rows.append({"Campaign": campaign, "Reviewer": reviewer, "Role": r.name, "RiskTier": r.risk,
                         "Members": counts[r.name], "System": p["System"], "Permission": p["Permission"],
                         "Access": p["Access"], "DataClass": p["DataClass"], "Decision": "", "Comment": "",
                         "ReviewedOn": ""})
    return rows


def generate(ds: Dataset, roles: list[Role], campaign: str, out_dir: str | Path, fallback: str) -> dict[str, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    per = defaultdict(list)
    for r in build_rows(ds, roles, campaign, fallback):
        per[r["Reviewer"]].append(r)
    paths = {}
    for reviewer, rows in sorted(per.items()):
        p = out_dir / f"{campaign}_roles_{reviewer}.csv"
        with open(p, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=CERT_FIELDS)
            w.writeheader()
            w.writerows(rows)
        paths[reviewer] = p
    return paths


@dataclass
class RoleCampaign:
    campaign: str
    total: int
    decided: int
    confirmed: int
    changes: list[dict]
    roles_certified: dict[str, str]      # role -> last decision time
    roles_open: list[str]
    problems: list[dict]
    evidence: list[dict]

    @property
    def completion(self) -> float:
        return self.decided / self.total if self.total else 1.0

    def as_dict(self) -> dict:
        d = asdict(self)
        d["completion"] = round(self.completion, 3)
        return d


def collect(ds: Dataset, roles: list[Role], campaign: str, returned_dir: str | Path, fallback: str) -> RoleCampaign:
    expected = build_rows(ds, roles, campaign, fallback)
    key = lambda r: (r["Role"], r["System"], r["Permission"])  # noqa: E731
    exp = {key(r): r for r in expected}
    decided, problems, evidence = {}, [], []
    for path in sorted(Path(returned_dir).glob(f"{campaign}_roles_*.csv")):
        data = path.read_bytes()
        evidence.append({"file": path.name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
        with open(path, newline="", encoding="utf-8-sig") as fh:
            for r in csv.DictReader(fh):
                e = exp.get(key(r))
                if e is None:
                    problems.append({"file": path.name, "role": r["Role"], "problem": "Line not in this campaign"})
                    continue
                if r["Reviewer"] != e["Reviewer"]:
                    problems.append({"file": path.name, "role": r["Role"],
                                     "problem": f"Decided by {r['Reviewer']}, assigned to {e['Reviewer']}"})
                    continue
                d = (r.get("Decision") or "").strip().title()
                if not d:
                    continue
                if d not in ("Confirm", "Change"):
                    problems.append({"file": path.name, "role": r["Role"],
                                     "problem": f"Decision must be Confirm or Change, got {r['Decision']!r}"})
                    continue
                if d == "Change" and not (r.get("Comment") or "").strip():
                    problems.append({"file": path.name, "role": r["Role"], "problem": "Change requested with no detail"})
                decided[key(r)] = {**e, "Decision": d, "Comment": r.get("Comment", ""),
                                   "ReviewedOn": r.get("ReviewedOn", "")}
    by_role = defaultdict(list)
    for r in expected:
        by_role[r["Role"]].append(decided.get(key(r)))
    certified, open_ = {}, []
    for role, ds_ in by_role.items():
        if all(ds_):
            certified[role] = max(d["ReviewedOn"] for d in ds_)
        else:
            open_.append(role)
    changes = [{"role": d["Role"], "system": d["System"], "permission": d["Permission"], "request": d["Comment"],
                "by": d["Reviewer"]} for d in decided.values() if d["Decision"] == "Change"]
    confirmed = sum(1 for d in decided.values() if d["Decision"] == "Confirm")
    return RoleCampaign(campaign, len(expected), len(decided), confirmed, changes, certified, sorted(open_),
                        problems, evidence)


def apply_campaign(roles: list[Role], result: RoleCampaign) -> None:
    """Record certification dates from a completed role campaign onto the catalog."""
    for r in roles:
        when = parse_ts(result.roles_certified.get(r.name))
        if when and (r.last_certified is None or when > r.last_certified):
            r.last_certified = when


def write_catalog(roles: list[Role], folder: str | Path) -> None:
    with open(Path(folder) / "roles.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["Role", "Group", "Owner", "RiskTier", "Eligible", "LastCertified",
                                           "Description"])
        w.writeheader()
        for r in roles:
            w.writerow({"Role": r.name, "Group": r.group, "Owner": r.owner, "RiskTier": r.risk,
                        "Eligible": ";".join(r.eligible),
                        "LastCertified": f"{r.last_certified:%Y-%m-%d}" if r.last_certified else "",
                        "Description": r.description})
