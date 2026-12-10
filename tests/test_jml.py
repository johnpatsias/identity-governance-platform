import csv
from datetime import timedelta

from igp import jml
from igp.data import load
from igp.policy import Policy


def _plan(d):
    return jml.plan(load(d))


def _by(actions, kind):
    return {a.sam: a for a in actions if a.action == kind}


def test_terminated_but_enabled_accounts_are_disabled_first(sample_dir, scenario):
    actions = _plan(sample_dir)
    disables = [a for a in actions if a.overdue_hours is not None]
    assert len(disables) == 3
    assert actions[0].action == "DISABLE"
    assert actions[0].sam == "temp.contractor"  # the spec's late leaver, most overdue
    assert {a.sam for a in disables} == set(scenario["leavers_missed"])
    # Most overdue first
    assert [a.overdue_hours for a in disables] == sorted((a.overdue_hours for a in disables), reverse=True)
    for a in disables:
        assert a.target_ou == jml.DISABLED_OU
        assert a.groups_remove, "a leaver keeps no groups"


def test_new_hires_get_exactly_their_role_groups(sample_dir):
    ds = load(sample_dir)
    creates = _by(jml.plan(ds), "CREATE")
    assert len(creates) == 3
    for a in creates.values():
        emp = next(e for e in ds.employees if e.sam == a.sam)
        assert a.groups_add == ds.role_matrix[emp.department]["groups"]
        assert a.enable_on == emp.hire_date.strftime("%Y-%m-%d")


def test_hires_beyond_the_lead_window_are_not_created_yet(sample_dir):
    ds = load(sample_dir)
    later = ds.as_of + timedelta(days=30)
    for e in ds.employees:
        if not ds.account(e.sam) and e.status == "Active":
            e.hire_date = later
    assert not _by(jml.plan(ds, Policy(joiner_lead_days=7)), "CREATE")


def test_movers_lose_old_role_groups_and_gain_new(sample_dir):
    moves = _by(_plan(sample_dir), "MOVE")
    assert len(moves) == 2
    for a in moves.values():
        assert a.groups_remove, "old-role access must be removed"
        assert "GG-Staff" not in a.groups_remove, "groups shared by both roles stay"
        assert not set(a.groups_add) & set(a.groups_remove)


def test_orphan_accounts_go_to_review_not_auto_disable(sample_dir):
    actions = _plan(sample_dir)
    reviews = _by(actions, "REVIEW")
    assert {"frontdesk", "billing.temp"} <= set(reviews)  # old.scanner is stale, so it's disabled instead
    # Service and sealed break-glass accounts on the exclusion list are never touched
    assert not {a.sam for a in actions} & {"svc-backup", "bg-emergency-01", "bg-emergency-02"}


def test_inactive_accounts_are_disabled_past_policy_limit(sample_dir):
    stale = {a.sam for a in _plan(sample_dir) if a.action == "DISABLE" and "No sign-in" in a.reason}
    assert len(stale) == 5  # 4 staff + the old scanner account
    looser = {a.sam for a in jml.plan(load(sample_dir), Policy(stale_days=200))
              if a.action == "DISABLE" and "No sign-in" in a.reason}
    assert looser < stale


def test_admin_account_of_a_leaver_is_disabled_too(work_dir):
    path = work_dir / "hr_roster.csv"
    rows = list(csv.DictReader(open(path, encoding="utf-8")))
    it = next(r for r in rows if r["Department"] == "IT")
    it["Status"], it["TermDate"] = "Terminated", "2026-11-30 17:00"
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    disabled = {a.sam for a in _plan(work_dir) if a.action == "DISABLE"}
    assert {it["SamAccountName"], "adm-" + it["SamAccountName"]} <= disabled


def test_deprovisioning_metrics(sample_dir):
    m = jml.deprovisioning_metrics(load(sample_dir))
    assert (m.leavers, m.disabled_on_time, m.disabled_late, m.still_enabled) == (9, 5, 1, 3)
    assert m.median_hours == 5.0
    assert m.max_hours == 52.0
