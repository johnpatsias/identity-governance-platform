from collections import Counter

from igp import privmon, review
from igp.data import load
from igp.policy import Policy


def test_planted_conditions_are_all_found(sample_dir):
    found = Counter(f.check for f in review.run(load(sample_dir)))
    assert found["terminated_enabled"] == 3
    assert found["logon_after_termination"] == 1
    assert found["orphan_account"] == 3
    assert found["stale_account"] == 5
    assert found["excess_entitlement"] == 5  # incl. the shadow GG-Role-Referrals group
    assert found["privileged_daily_account"] == 2


def test_pending_move_is_not_reported_as_entitlement_creep(sample_dir):
    creep = {f.sam for f in review.run(load(sample_dir)) if f.check == "excess_entitlement"}
    ds = load(sample_dir)
    movers = {a.sam for a in ds.accounts for e in ds.employees
              if e.sam == a.sam and e.department != a.department}
    assert movers and not (creep & movers)


def test_stale_threshold_follows_policy(sample_dir, scenario):
    ds = load(sample_dir)
    looser = {f.sam for f in review.run(ds, Policy(stale_days=95)) if f.check == "stale_account"}
    default = {f.sam for f in review.run(ds) if f.check == "stale_account"}
    assert default - looser == {scenario["stale_92_days"]}


def test_excluded_service_accounts_are_skipped(sample_dir):
    excluded = {"svc-backup", "bg-emergency-01", "bg-emergency-02"}
    assert not {f.sam for f in review.run(load(sample_dir))} & excluded


def test_unapproved_privileged_adds_alert_and_approved_ones_do_not(sample_dir):
    alerts, changes = privmon.event_alerts(load(sample_dir))
    adds = {(a.group, a.member): a for a in alerts if a.kind == "unapproved_add"}
    assert len(adds) == 2
    da = next(a for (g, _), a in adds.items() if g == "Domain Admins")
    assert da.severity == "critical"
    assert "outside business hours" in da.detail and "day-to-day account" in da.detail
    assert sum(1 for c in changes if c["ticket"]) == 3


def test_add_outside_the_approval_window_is_unapproved(work_dir):
    ds = load(work_dir)
    for c in ds.approved_changes:
        c["ApprovedOn"] = "2025-01-01 09:00"  # stale ticket can't be reused
    alerts, _ = privmon.event_alerts(ds)
    assert len([a for a in alerts if a.kind == "unapproved_add"]) == 4  # the 2 approved adds now fail too
    assert len([a for a in alerts if a.kind == "unapproved_remove"]) == 1


def test_drift_catches_membership_even_without_events(sample_dir, scenario):
    ds = load(sample_dir)
    ds.events = []  # log rolled over
    drift = privmon.drift(ds)
    assert {(a.group, a.member) for a in drift if a.kind == "unapproved_member"} == {
        ("Domain Admins", scenario["rogue_domain_admin"]), ("GG-Priv-SQLAdmin", scenario["sql_admin_creep"])}


def test_approved_temporary_membership_is_not_drift(sample_dir):
    drift = privmon.drift(load(sample_dir))
    assert not [a for a in drift if a.group == "Schema Admins"]
