import csv

from igp import certification, roles
from igp.data import load


def _setup(d):
    ds = load(d)
    catalog, sod = roles.load_catalog(d)
    return ds, catalog, sod


def _by(findings, check):
    return [f for f in findings if f.check == check]


def test_catalog_matches_clinic_spec(sample_dir):
    _, catalog, sod = _setup(sample_dir)
    groups = {r.group for r in catalog}
    assert {"GG-Role-FrontDesk", "GG-Role-Nurse", "GG-Role-Provider", "GG-Role-Billing", "GG-Role-PracticeMgr",
            "GG-Role-ITAdmin", "GG-Priv-SQLAdmin", "GG-Priv-BreakGlass"} == groups
    assert all(r.permissions for r in catalog), "every role documents what it grants"
    assert {s["RuleID"] for s in sod} == {"SOD-01", "SOD-02", "SOD-03", "SOD-04"}


def test_role_owner_who_left_is_flagged(sample_dir, scenario):
    ds, catalog, sod = _setup(sample_dir)
    found = _by(roles.check(ds, catalog, sod), "role_owner_inactive")
    assert [f.subject for f in found] == ["Nurse"]
    assert scenario["departed_role_owner"] in found[0].detail


def test_sod_conflicts_found_per_person(sample_dir, scenario):
    ds, catalog, sod = _setup(sample_dir)
    conflicts = {f.subject: f.detail for f in _by(roles.check(ds, catalog, sod), "sod_conflict")}
    assert set(conflicts) == {scenario["sod_frontdesk_billing"], scenario["sod_billing_practicemgr"],
                              scenario["sql_admin_creep"]}
    assert conflicts[scenario["sql_admin_creep"]].startswith("SOD-03")


def test_sod_counts_daily_and_admin_accounts_together(work_dir, scenario):
    # Give a nurse an adm- account holding SQLAdmin: the person now holds Nurse + SQLAdmin
    path = work_dir / "ad_export.csv"
    rows = list(csv.DictReader(open(path, encoding="utf-8")))
    nurse = next(r for r in rows if r["MemberOf"] == "GG-Role-Nurse" and r["Enabled"] == "True")
    adm = dict(nurse, SamAccountName="adm-" + nurse["SamAccountName"], EmployeeID="",
               MemberOf="GG-Role-ITAdmin;GG-Priv-SQLAdmin")
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows + [adm])
    ds, catalog, sod = _setup(work_dir)
    hit = [f for f in _by(roles.check(ds, catalog, sod), "sod_conflict") if f.subject == nurse["SamAccountName"]]
    assert hit and "SQLAdmin and Nurse" in hit[0].detail


def test_privileged_role_combinations_are_not_sod_conflicts(sample_dir):
    ds, catalog, sod = _setup(sample_dir)
    # The DBA's adm- account holds ITAdmin + SQLAdmin: both admin roles, expected
    assert not any("ITAdmin" in f.detail for f in _by(roles.check(ds, catalog, sod), "sod_conflict"))


def test_eligibility_admin_only_and_sealed_roles(sample_dir, scenario):
    ds, catalog, sod = _setup(sample_dir)
    inelig = {f.subject: f.detail for f in _by(roles.check(ds, catalog, sod), "role_ineligible_member")}
    assert "adm- account" in inelig[scenario["sql_admin_creep"]]
    assert not any(s.startswith("bg-") for s in inelig), "sealed accounts are eligible for BreakGlass"
    assert not set(scenario["movers"]) & set(inelig), "pending moves are reported by JML, not here"


def test_shadow_role_group_is_found(sample_dir, scenario):
    ds, catalog, sod = _setup(sample_dir)
    shadow = _by(roles.check(ds, catalog, sod), "shadow_role")
    assert [f.subject for f in shadow] == ["GG-Role-Referrals"]
    assert scenario["shadow_role_holder"] in shadow[0].detail


def test_role_certification_routes_and_records(sample_dir):
    ds, catalog, _ = _setup(sample_dir)
    fallback = certification.fallback_reviewer(ds, certification.Policy())
    rows = roles.build_rows(ds, catalog, "2026Q4", fallback)
    nurse_reviewers = {r["Reviewer"] for r in rows if r["Role"] == "Nurse"}
    assert nurse_reviewers == {fallback}, "a role whose owner left goes to the fallback reviewer"
    partial = roles.collect(ds, catalog, "2026Q4", sample_dir / "cert_decisions", fallback)
    assert partial.roles_open == ["Provider"] and partial.completion < 1
    assert len(partial.changes) == 1 and "birth" in partial.changes[0]["permission"]
    final = roles.collect(ds, catalog, "2026Q4", sample_dir / "cert_decisions_final", fallback)
    assert final.completion == 1 and not final.roles_open and not final.problems
    assert all(len(e["sha256"]) == 64 for e in final.evidence)


def test_role_change_without_detail_is_a_problem(work_dir):
    ds, catalog, _ = _setup(work_dir)
    path = sorted((work_dir / "cert_decisions_final").glob("2026Q4_roles_*.csv"))[0]
    rows = list(csv.DictReader(open(path, encoding="utf-8")))
    rows[0]["Decision"], rows[0]["Comment"] = "Change", ""
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=roles.CERT_FIELDS)
        w.writeheader()
        w.writerows(rows)
    fallback = certification.fallback_reviewer(ds, certification.Policy())
    res = roles.collect(ds, catalog, "2026Q4", work_dir / "cert_decisions_final", fallback)
    assert any(p["problem"] == "Change requested with no detail" for p in res.problems)


def test_person_review_ignores_role_files(sample_dir):
    ds = load(sample_dir)
    from igp import review
    res = certification.collect(ds, review.run(ds), "2026Q4", sample_dir / "cert_decisions_final")
    assert not any("_roles_" in e["file"] for e in res.evidence)
