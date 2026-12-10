"""Build the fictional "Lakeside Family Clinic" lab dataset.

Follows the healthcare capstone's shared clinic spec (domain lakeside.lab, OU tree,
GG-Role-* / GG-Priv-* groups, first.last and adm-first.last names). Everything is
invented, and the data is deterministic (fixed seed, fixed as-of date) so the
tests and the report give the same numbers on every run.

Planted conditions, so each control has something to find:
  joiners      3 new hires in HR with no AD account yet
  movers       2 staff whose HR department changed but AD still has the old role
  leavers      3 terminated people still enabled in AD, incl. temp.contractor, who
               signed in after termination; 6 others were disabled (5 within 24h, 1 at 52h)
  orphans      3 enabled AD accounts with no HR record (frontdesk is shared)
  stale        4 active staff who haven't signed in for 90+ days
  creep        3 staff holding role groups their job doesn't grant (one is GG-Priv-SQLAdmin)
  privileged   2 unapproved adds (Domain Admins at 02:14 from a daily account,
               GG-Priv-SQLAdmin with no ticket), 2 approved adds, 1 approved removal
"""

from __future__ import annotations

import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

AS_OF = datetime(2026, 12, 1, 9, 0)
DOMAIN_DN = "DC=lakeside,DC=lab"
DC = "DC01.lakeside.lab"

FIRST = ["Ana", "Ben", "Carla", "David", "Elena", "Frank", "Grace", "Hector", "Iris", "Jorge", "Kara",
         "Luis", "Maya", "Nate", "Olga", "Pablo", "Quinn", "Rosa", "Sam", "Tina", "Uma", "Victor", "Wendy",
         "Xavier", "Yara", "Zoe", "Alma", "Bruno", "Celia", "Dario", "Eva", "Felix", "Gina", "Hugo", "Ines",
         "Jon", "Lena", "Mario", "Nina", "Omar", "Paula", "Raul", "Sara", "Tomas", "Vera", "Will"]
LAST = ["Alvarez", "Baker", "Castro", "Diaz", "Evans", "Flores", "Garcia", "Hughes", "Ibarra", "Jensen",
        "Klein", "Morales", "Nguyen", "Ortiz", "Perez", "Quintero", "Reyes", "Santos", "Torres", "Ueda",
        "Vargas", "Walsh", "Young", "Zamora", "Abbott", "Brooks", "Cruz", "Duarte", "Ellis"]

STAFF_OU = "OU=Staff,OU=Lakeside"
# Department -> (OU relative to the domain, role groups, job title, headcount)
DEPARTMENTS = {
    "FrontDesk": (f"OU=FrontDesk,{STAFF_OU}", ["GG-Role-FrontDesk"], "Patient Services Rep", 8),
    "Nursing": (f"OU=Nursing,{STAFF_OU}", ["GG-Role-Nurse"], "Registered Nurse", 10),
    "Providers": (f"OU=Providers,{STAFF_OU}", ["GG-Role-Provider"], "Physician", 9),
    "Billing": (f"OU=Billing,{STAFF_OU}", ["GG-Role-Billing"], "Billing Specialist", 6),
    "Management": (f"OU=Management,{STAFF_OU}", ["GG-Role-PracticeMgr"], "Practice Manager", 2),
    "IT": ("OU=IT,OU=Lakeside", [], "IT Administrator", 3),  # daily IT accounts get no role; IT works from adm-
}
ADMINS_OU = "OU=Admins,OU=IT,OU=Lakeside"
DISABLED_OU = "OU=Disabled,OU=Lakeside"

PRIVILEGED_GROUPS = ["Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
                     "Backup Operators", "GG-Priv-BreakGlass", "GG-Priv-SQLAdmin"]


def _fmt(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d %H:%M") if dt else ""


def build(out_dir: Path) -> None:
    rng = random.Random(20261210)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    used: set[str] = set()
    names = [(f, l) for f in FIRST for l in LAST]
    rng.shuffle(names)
    hr: list[dict] = []
    emp_id = 1000

    def person(dept: str, first: str | None = None, last: str | None = None, sam: str | None = None,
               title: str | None = None) -> dict:
        nonlocal emp_id
        emp_id += 1
        if first is None:
            first, last = names.pop()
        if sam is None:
            base = f"{first}.{last}".lower()
            sam, n = base, 2
            while sam in used:
                sam, n = f"{base}{n}", n + 1
        used.add(sam)
        return {"EmployeeID": f"E{emp_id}", "FirstName": first, "LastName": last, "SamAccountName": sam,
                "Department": dept, "Title": title or DEPARTMENTS[dept][2], "Manager": "", "Status": "Active",
                "HireDate": AS_OF - timedelta(days=rng.randint(200, 2400)), "TermDate": None}

    for dept, (_, _, _, count) in DEPARTMENTS.items():
        for _ in range(count):
            hr.append(person(dept))
    # Scenario people from the clinic spec (section 6)
    maria = person("FrontDesk", "Maria", "Lopez", "maria.lopez")
    shah = person("Providers", "Kevin", "Shah", "dr.kevin.shah")
    contractor = person("Billing", "Temp", "Contractor", "temp.contractor", "Billing Contractor")
    hr += [maria, shah, contractor]

    by_dept = {d: [p for p in hr if p["Department"] == d] for d in DEPARTMENTS}
    admin, ops = by_dept["Management"]
    admin["Title"], ops["Title"] = "Practice Administrator", "Operations Manager"
    md = by_dept["Providers"][0]
    md["Title"] = "Medical Director"
    managers = {"FrontDesk": ops["SamAccountName"], "Billing": admin["SamAccountName"],
                "Nursing": ops["SamAccountName"], "Providers": md["SamAccountName"],
                "IT": ops["SamAccountName"], "Management": admin["SamAccountName"]}
    for p in hr:
        p["Manager"] = managers[p["Department"]]
    admin["Manager"] = ""          # top of the org chart
    md["Manager"] = admin["SamAccountName"]

    def ad_row(p: dict) -> dict:
        ou, groups, _, _ = DEPARTMENTS[p["Department"]]
        return {"SamAccountName": p["SamAccountName"], "DisplayName": f'{p["FirstName"]} {p["LastName"]}',
                "EmployeeID": p["EmployeeID"], "Enabled": "True", "Department": p["Department"],
                "Title": p["Title"], "Manager": p["Manager"],
                "DistinguishedName": f'CN={p["FirstName"]} {p["LastName"]},{ou},{DOMAIN_DN}',
                "WhenCreated": _fmt(p["HireDate"] - timedelta(hours=rng.randint(2, 30))),
                "LastLogonDate": _fmt(AS_OF - timedelta(days=rng.randint(0, 6), hours=rng.randint(0, 20))),
                "PasswordLastSet": _fmt(AS_OF - timedelta(days=rng.randint(1, 80))),
                "PasswordNeverExpires": "False", "MemberOf": ";".join(groups)}

    ad = [ad_row(p) for p in hr]
    ad_by = {r["SamAccountName"]: r for r in ad}

    def plain(sam: str, disp: str, ou: str, groups: str, created_days: int, logon: datetime | None,
              never_expires: bool = True) -> dict:
        row = {"SamAccountName": sam, "DisplayName": disp, "EmployeeID": "", "Enabled": "True",
               "Department": "", "Title": "", "Manager": "", "DistinguishedName": f"CN={disp},{ou},{DOMAIN_DN}",
               "WhenCreated": _fmt(AS_OF - timedelta(days=created_days)), "LastLogonDate": _fmt(logon),
               "PasswordLastSet": _fmt(AS_OF - timedelta(days=min(created_days, 300))),
               "PasswordNeverExpires": str(never_expires), "MemberOf": groups}
        ad.append(row)
        return row

    # IT: separate adm- accounts. Two are domain admins, the third is the DBA.
    it = by_dept["IT"]
    adm = [f"adm-{p['SamAccountName']}" for p in it]
    for p, sam, groups in zip(it, adm, ["GG-Role-ITAdmin;Domain Admins;Administrators",
                                        "GG-Role-ITAdmin;Domain Admins;Administrators",
                                        "GG-Role-ITAdmin;GG-Priv-SQLAdmin"]):
        plain(sam, f'{p["FirstName"]} {p["LastName"]} (admin)', ADMINS_OU, groups, 600,
              AS_OF - timedelta(hours=rng.randint(2, 40)), never_expires=False)
    # Sealed break-glass accounts: never used, reviewed separately (exclusion list)
    for n in (1, 2):
        plain(f"bg-emergency-0{n}", f"Break Glass 0{n}", ADMINS_OU, "GG-Priv-BreakGlass", 400, None)
    plain("svc-backup", "Backup Service", "OU=ServiceAccounts,OU=Lakeside", "Backup Operators", 900,
          AS_OF - timedelta(hours=8))

    # Movers: HR has the new department, AD still has the old role
    mover1, mover2 = by_dept["FrontDesk"][3], by_dept["Nursing"][5]
    for m, new_dept, title in ((mover1, "Billing", "Billing Specialist"),
                               (mover2, "Management", "Clinical Operations Manager")):
        m["Department"], m["Title"], m["Manager"] = new_dept, title, managers[new_dept]

    # Entitlement creep, one of them privileged
    ad_by[by_dept["FrontDesk"][1]["SamAccountName"]]["MemberOf"] += ";GG-Role-Billing"
    ad_by[by_dept["Billing"][2]["SamAccountName"]]["MemberOf"] += ";GG-Role-PracticeMgr"
    dba_creep = by_dept["Billing"][4]["SamAccountName"]
    ad_by[dba_creep]["MemberOf"] += ";GG-Priv-SQLAdmin"

    # Stale: active staff, no sign-in for 90+ days
    for p, days in ((by_dept["Nursing"][2], 131), (by_dept["Providers"][4], 97),
                    (by_dept["Billing"][1], 210), (by_dept["FrontDesk"][7], 92)):
        ad_by[p["SamAccountName"]]["LastLogonDate"] = _fmt(AS_OF - timedelta(days=days))
    ad_by[by_dept["Providers"][2]["SamAccountName"]]["PasswordNeverExpires"] = "True"

    # Leavers handled: disabled, groups removed, in OU=Disabled. Hours to disable come from the log.
    # Former staff, on top of the spec's current headcount
    def former(dept: str) -> dict:
        p = person(dept)
        p["Manager"] = managers[dept]
        hr.append(p)
        row = ad_row(p)
        ad.append(row)
        ad_by[p["SamAccountName"]] = row
        return p

    leavers_done = [former(d) for d in ("Nursing", "FrontDesk", "Billing", "Nursing", "Providers", "FrontDesk")]
    hours_to_disable = [1.5, 3, 4, 6, 20, 52]
    departed_owner = leavers_done[0]["SamAccountName"]   # owns the Nurse role in the catalog, has left
    for p in leavers_done:
        p["Status"] = "Terminated"
        p["TermDate"] = AS_OF - timedelta(days=rng.randint(10, 80), hours=rng.randint(0, 6))
        row = ad_by[p["SamAccountName"]]
        row.update({"Enabled": "False", "MemberOf": "", "LastLogonDate": _fmt(p["TermDate"] - timedelta(hours=3)),
                    "DistinguishedName": row["DistinguishedName"].split(",OU=")[0] + f",{DISABLED_OU},{DOMAIN_DN}"})
    # Leavers missed: still enabled. temp.contractor is the spec's late-leaver case.
    leavers_missed = [(contractor, 41), (former("Nursing"), 6), (former("FrontDesk"), 2)]
    for p, days in leavers_missed:
        p["Status"] = "Terminated"
        p["TermDate"] = AS_OF - timedelta(days=days, hours=4)
        ad_by[p["SamAccountName"]]["LastLogonDate"] = _fmt(p["TermDate"] - timedelta(hours=2))
    ad_by["temp.contractor"]["LastLogonDate"] = _fmt(contractor["TermDate"] + timedelta(days=12, hours=19))

    by_dept["Nursing"][6]["Status"] = "Leave"  # on leave: stays enabled, not flagged

    # Joiners: start within the next week, no AD account yet
    for dept in ("Nursing", "FrontDesk", "Billing"):
        p = person(dept)
        p["Manager"] = managers[dept]
        p["HireDate"] = AS_OF + timedelta(days=rng.randint(1, 6))
        hr.append(p)

    # Orphans with no HR record; frontdesk is a shared login
    plain("frontdesk", "Front Desk", f"OU=FrontDesk,{STAFF_OU}", "GG-Role-FrontDesk", 1500,
          AS_OF - timedelta(hours=5))
    plain("billing.temp", "Billing Temp", f"OU=Billing,{STAFF_OU}", "GG-Role-Billing", 500,
          AS_OF - timedelta(days=15))
    plain("old.scanner", "Old Scanner", f"OU=FrontDesk,{STAFF_OU}", "GG-Role-FrontDesk", 900,
          AS_OF - timedelta(days=300))

    # Shadow role: a role-style group someone created outside the catalog
    shadow_holder = by_dept["FrontDesk"][2]["SamAccountName"]
    ad_by[shadow_holder]["MemberOf"] += ";GG-Role-Referrals"

    # Unapproved Domain Admins add: a billing user's daily account, at 02:14
    rogue = by_dept["Billing"][0]["SamAccountName"]
    ad_by[rogue]["MemberOf"] += ";Domain Admins"

    # ---- Security log (exported) ----
    events: list[dict] = []
    rid = 880000

    def ev(when: datetime, eid: int, actor: str, target: str, group: str = "") -> None:
        nonlocal rid
        rid += 1
        events.append({"TimeCreated": _fmt(when), "EventID": eid, "RecordId": rid, "Computer": DC,
                       "SubjectUserName": actor, "TargetUserName": target, "GroupName": group})

    for p, hours in zip(leavers_done, hours_to_disable):
        t = p["TermDate"] + timedelta(hours=hours)
        ev(t, 4725, adm[0], p["SamAccountName"])
        for g in DEPARTMENTS[p["Department"]][1]:
            ev(t + timedelta(minutes=1), 4729, adm[0], p["SamAccountName"], g)
    ev(AS_OF - timedelta(days=21, hours=-5), 4728, adm[0], "svc-backup", "Backup Operators")
    ev(AS_OF - timedelta(days=9, hours=-5), 4728, adm[0], adm[1], "Schema Admins")    # approved, temporary
    ev(AS_OF - timedelta(days=9, hours=-6), 4729, adm[0], adm[1], "Schema Admins")
    ev(AS_OF - timedelta(days=30), 4728, adm[2], dba_creep, "GG-Priv-SQLAdmin")         # no ticket
    ev(AS_OF - timedelta(days=3, hours=6, minutes=46), 4728, it[1]["SamAccountName"], rogue, "Domain Admins")
    events.sort(key=lambda e: e["TimeCreated"])

    approved_changes = [
        {"Ticket": "CHG-1042", "Group": "Backup Operators", "Member": "svc-backup", "Action": "add",
         "ApprovedBy": ops["SamAccountName"], "ApprovedOn": _fmt(AS_OF - timedelta(days=22))},
        {"Ticket": "CHG-1051", "Group": "Schema Admins", "Member": adm[1], "Action": "add",
         "ApprovedBy": ops["SamAccountName"], "ApprovedOn": _fmt(AS_OF - timedelta(days=10))},
        {"Ticket": "CHG-1051", "Group": "Schema Admins", "Member": adm[1], "Action": "remove",
         "ApprovedBy": ops["SamAccountName"], "ApprovedOn": _fmt(AS_OF - timedelta(days=10))},
    ]
    baseline = [{"Group": g, "Member": a, "Ticket": "CHG-0901"} for a in adm[:2]
                for g in ("Domain Admins", "Administrators")]
    baseline += [{"Group": "GG-Priv-SQLAdmin", "Member": adm[2], "Ticket": "CHG-0902"},
                 {"Group": "GG-Priv-BreakGlass", "Member": "bg-emergency-01", "Ticket": "CHG-0903"},
                 {"Group": "GG-Priv-BreakGlass", "Member": "bg-emergency-02", "Ticket": "CHG-0903"},
                 {"Group": "Backup Operators", "Member": "svc-backup", "Ticket": "CHG-1042"}]

    def write(name: str, rows: list[dict], fields: list[str]) -> None:
        with open(out_dir / name, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=fields)
            w.writeheader()
            for r in rows:
                w.writerow({k: r.get(k, "") for k in fields})

    write("hr_roster.csv", [{**p, "HireDate": p["HireDate"].strftime("%Y-%m-%d"), "TermDate": _fmt(p["TermDate"])}
                            for p in hr],
          ["EmployeeID", "FirstName", "LastName", "SamAccountName", "Department", "Title", "Manager", "Status",
           "HireDate", "TermDate"])
    write("ad_export.csv", ad, ["SamAccountName", "DisplayName", "EmployeeID", "Enabled", "Department", "Title",
                                "Manager", "DistinguishedName", "WhenCreated", "LastLogonDate", "PasswordLastSet",
                                "PasswordNeverExpires", "MemberOf"])
    write("role_matrix.csv", [{"Department": d, "OU": v[0], "Groups": ";".join(v[1])} for d, v in DEPARTMENTS.items()],
          ["Department", "OU", "Groups"])
    write("security_events.csv", events, ["TimeCreated", "EventID", "RecordId", "Computer", "SubjectUserName",
                                          "TargetUserName", "GroupName"])
    write("approved_changes.csv", approved_changes, ["Ticket", "Group", "Member", "Action", "ApprovedBy", "ApprovedOn"])
    write("privileged_baseline.csv", baseline, ["Group", "Member", "Ticket"])
    (out_dir / "privileged_groups.txt").write_text("\n".join(PRIVILEGED_GROUPS) + "\n", encoding="utf-8")
    (out_dir / "exclusions.txt").write_text(
        "# Reviewed separately: service accounts and sealed break-glass accounts\n"
        "svc-backup\nbg-emergency-01\nbg-emergency-02\n", encoding="utf-8")
    (out_dir / "as_of.txt").write_text(_fmt(AS_OF) + "\n", encoding="utf-8")

    # What was planted, so tests and docs can name it (not read by the engine)
    import json
    scenario = {
        "joiners": [p["SamAccountName"] for p in hr if p["HireDate"] > AS_OF],
        "movers": [mover1["SamAccountName"], mover2["SamAccountName"]],
        "leavers_missed": [p["SamAccountName"] for p, _ in leavers_missed],
        "leavers_done": [p["SamAccountName"] for p in leavers_done],
        "orphans": ["frontdesk", "billing.temp", "old.scanner"],
        "stale": [r["SamAccountName"] for r in ad if r["Enabled"] == "True" and r["LastLogonDate"]
                  and (AS_OF - datetime.strptime(r["LastLogonDate"], "%Y-%m-%d %H:%M")).days >= 90],
        "stale_92_days": by_dept["FrontDesk"][7]["SamAccountName"],
        "rogue_domain_admin": rogue, "rogue_actor": it[1]["SamAccountName"],
        "sql_admin_creep": dba_creep, "shadow_role_holder": shadow_holder, "departed_role_owner": departed_owner,
        "sod_frontdesk_billing": by_dept["FrontDesk"][1]["SamAccountName"],
        "sod_billing_practicemgr": by_dept["Billing"][2]["SamAccountName"], "it_staff": [p["SamAccountName"] for p in it], "admin_accounts": adm,
    }
    # ---- Role catalog ----
    roles = [
        ("FrontDesk", "GG-Role-FrontDesk", ops["SamAccountName"], "standard", "FrontDesk", "2026-08-15",
         "Check-in, scheduling, demographics"),
        ("Nurse", "GG-Role-Nurse", departed_owner, "elevated", "Nursing", "2026-09-10",
         "Clinical charting for the care team"),
        ("Provider", "GG-Role-Provider", md["SamAccountName"], "elevated", "Providers", "2026-09-10",
         "Clinical charting for the care team"),
        ("Billing", "GG-Role-Billing", admin["SamAccountName"], "elevated", "Billing", "2026-09-10",
         "Claims and payments"),
        ("PracticeMgr", "GG-Role-PracticeMgr", admin["SamAccountName"], "elevated", "Management", "2026-09-10",
         "Aggregate reporting"),
        ("ITAdmin", "GG-Role-ITAdmin", ops["SamAccountName"], "privileged", "adm", "2026-09-10",
         "Server and workstation administration, no PHI by default"),
        ("SQLAdmin", "GG-Priv-SQLAdmin", ops["SamAccountName"], "privileged", "adm", "2026-06-01",
         "sysadmin on SQL01, audited"),
        ("BreakGlass", "GG-Priv-BreakGlass", admin["SamAccountName"], "privileged", "sealed", "2026-09-10",
         "Emergency unfiltered chart access; every use alerts"),
    ]
    write("roles.csv", [dict(zip(["Role", "Group", "Owner", "RiskTier", "Eligible", "LastCertified", "Description"], r))
                        for r in roles],
          ["Role", "Group", "Owner", "RiskTier", "Eligible", "LastCertified", "Description"])
    perms = [  # from the clinic spec, sections 3 and 4
        ("FrontDesk", "SQL01 LakesideEHR", "role_frontdesk: read patient demographics", "read", "PII"),
        ("FrontDesk", "SQL01 LakesideEHR", "role_frontdesk: read encounter schedule fields", "read", "PHI"),
        ("FrontDesk", "SQL01 LakesideEHR", "role_frontdesk: write scheduling", "write", "PHI"),
        ("FrontDesk", "SQL01 LakesideEHR", "SSN, income and coverage masked", "masked", "PII"),
        ("Nurse", "SQL01 LakesideEHR", "role_clinical: read clinical.* for own care-team patients (row-level security)", "read", "PHI"),
        ("Nurse", "SQL01 LakesideEHR", "role_clinical: write notes and orders", "write", "PHI"),
        ("Provider", "SQL01 LakesideEHR", "role_clinical: read clinical.* for own care-team patients (row-level security)", "read", "PHI"),
        ("Provider", "SQL01 LakesideEHR", "role_clinical: write notes and orders", "write", "PHI"),
        ("Billing", "SQL01 LakesideEHR", "role_billing: read billing.*", "read", "Financial"),
        ("Billing", "SQL01 LakesideEHR", "role_billing: read patient billing fields incl. full birth date", "read", "PII"),
        ("Billing", "SQL01 LakesideEHR", "role_billing: write claims", "write", "Financial"),
        ("Billing", "SQL01 LakesideEHR", "Diagnosis text masked except codes", "masked", "PHI"),
        ("PracticeMgr", "SQL01 LakesideEHR", "role_reporting: read aggregate views, no full SSN", "read", "PHI (aggregate)"),
        ("ITAdmin", "DC01, SQL01, WS01-02", "Local and server administration", "admin", "System"),
        ("ITAdmin", "SQL01 LakesideEHR", "No PHI read by default", "none", "PHI"),
        ("SQLAdmin", "SQL01", "sysadmin, every action in SQL Server Audit", "admin", "PHI"),
        ("BreakGlass", "SQL01 LakesideEHR", "role_breakglass: read clinical.* unfiltered; Wazuh alert level 12 on use", "read", "PHI"),
    ]
    write("role_permissions.csv", [dict(zip(["Role", "System", "Permission", "Access", "DataClass"], p)) for p in perms],
          ["Role", "System", "Permission", "Access", "DataClass"])
    sod = [
        ("SOD-01", "FrontDesk", "Billing", "high",
         "One person could register a patient visit and post its payment, hiding a skimmed copay."),
        ("SOD-02", "Billing", "PracticeMgr", "medium",
         "One person could post write-offs and approve the reports that should catch them."),
        ("SOD-03", "SQLAdmin", "*", "critical",
         "A DBA who also works in the data could change records and the audit trail that shows it."),
        ("SOD-04", "BreakGlass", "*", "critical",
         "Break-glass must stay on sealed accounts; on a person's account every chart is open with no alert context."),
    ]
    write("sod_rules.csv", [dict(zip(["RuleID", "RoleA", "RoleB", "Severity", "Why"], s)) for s in sod],
          ["RuleID", "RoleA", "RoleB", "Severity", "Why"])

    (out_dir / "scenario.json").write_text(json.dumps(scenario, indent=2) + "\n", encoding="utf-8")


def simulate_decisions(folder: Path, campaign: str, final: bool = False) -> None:
    """Fill in managers' returned review files the way real reviewers tend to.

    - Most reviewers accept the suggestions and finish.
    - One reviewer keeps a suggested revoke with no reason (rubber-stamping).
    - One reviewer (the Medical Director) never returns the file.
    With final=True (after escalation): the Medical Director returns the file and
    the rubber-stamped keep gets a written reason. Written to cert_decisions_final/.
    """
    from . import certification, review
    from .data import load

    folder = Path(folder)
    ds = load(folder)
    findings = review.run(ds)
    rows = certification.build_rows(ds, findings, campaign)
    reviewers = sorted({r["Reviewer"] for r in rows})
    md = next(e.sam for e in ds.employees if e.title == "Medical Director")
    out = folder / ("cert_decisions_final" if final else "cert_decisions")
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.csv"):
        old.unlink()
    stamp = 0
    # The first reviewer with a non-privileged revoke suggestion rubber-stamps it
    rubber_stamper = next(r["Reviewer"] for r in rows if r["Suggested"] == "Revoke" and r["Privileged"] == "No"
                          and r["Reviewer"] != md)
    for i, reviewer in enumerate(reviewers):
        if reviewer == md and not final:
            continue
        mine = [dict(r) for r in rows if r["Reviewer"] == reviewer]
        rubber = reviewer == rubber_stamper
        for r in mine:
            stamp += 1
            r["ReviewedOn"] = _fmt(AS_OF - timedelta(days=4) + timedelta(minutes=3 * stamp))
            if r["Suggested"] == "Revoke" and rubber and r["Privileged"] == "No":
                r["Decision"] = "Keep"   # kept against the suggestion
                if final:
                    r["Comment"] = "Covers month-end close for Billing until Q1; re-review then"
                rubber = False
            else:
                r["Decision"] = r["Suggested"]
        with open(out / f"{campaign}_{reviewer}.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=certification.FIELDS)
            w.writeheader()
            w.writerows(mine)

    # Role owners certify what each role grants. The Medical Director doesn't return
    # the Provider role until escalation; Billing's owner asks to mask full birth dates.
    from . import roles as roles_mod
    catalog, _ = roles_mod.load_catalog(folder)
    fallback = certification.fallback_reviewer(ds, certification.Policy())
    role_rows = roles_mod.build_rows(ds, catalog, campaign, fallback)
    for reviewer in sorted({r["Reviewer"] for r in role_rows}):
        if reviewer == md and not final:
            continue
        mine = [dict(r) for r in role_rows if r["Reviewer"] == reviewer]
        for r in mine:
            stamp += 1
            r["ReviewedOn"] = _fmt(AS_OF - timedelta(days=3) + timedelta(minutes=3 * stamp))
            if r["Role"] == "Billing" and "birth date" in r["Permission"]:
                r["Decision"] = "Change"
                r["Comment"] = "Billing needs year of birth for eligibility checks only; mask the full date"
            else:
                r["Decision"] = "Confirm"
        with open(out / f"{campaign}_roles_{reviewer}.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=roles_mod.CERT_FIELDS)
            w.writeheader()
            w.writerows(mine)


if __name__ == "__main__":
    import sys
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "data/sample")
    build(target)
    simulate_decisions(target, "2026Q4")
    simulate_decisions(target, "2026Q4", final=True)
