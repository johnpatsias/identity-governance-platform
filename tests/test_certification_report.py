import csv
import json
from datetime import timedelta

from igp import certification, review
from igp.cli import demo
from igp.data import load
from igp.pipeline import run
from igp.report import render


def _rows(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _write(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=certification.FIELDS)
        w.writeheader()
        w.writerows(rows)


def test_nobody_reviews_their_own_access(sample_dir):
    ds = load(sample_dir)
    rows = certification.build_rows(ds, review.run(ds), "T")
    assert rows
    assert all(r["Reviewer"].lower() != r["SamAccountName"].lower() for r in rows)
    assert all("adm-" + r["Reviewer"].lower() != r["SamAccountName"].lower() for r in rows)


def test_risky_entitlements_are_pre_marked_revoke(sample_dir, scenario):
    ds = load(sample_dir)
    rows = certification.build_rows(ds, review.run(ds), "T")
    revoke = {(r["SamAccountName"], r["Entitlement"]) for r in rows if r["Suggested"] == "Revoke"}
    assert (scenario["rogue_domain_admin"], "Domain Admins") in revoke
    assert (scenario["sql_admin_creep"], "GG-Priv-SQLAdmin") in revoke


def test_incomplete_campaign_and_rubber_stamp_are_reported(sample_dir):
    ds = load(sample_dir)
    res = certification.collect(ds, review.run(ds), "2026Q4", sample_dir / "cert_decisions")
    assert 0 < res.completion < 1
    assert [p["problem"] for p in res.problems] == ["Kept against a Revoke suggestion with no reason given"]
    assert any(not s["returned"] for s in res.reviewers.values())
    assert len(res.evidence) == len(res.reviewers) - 1 and all(len(e["sha256"]) == 64 for e in res.evidence)


def test_completed_campaign_turns_revokes_into_actions(sample_dir, scenario):
    ds = load(sample_dir)
    res = certification.collect(ds, review.run(ds), "2026Q4", sample_dir / "cert_decisions_final")
    assert res.completion == 1 and not res.problems
    acts = {a.sam: a for a in res.revocations}
    assert "Domain Admins" in acts[scenario["rogue_domain_admin"]].groups_remove
    assert sum(len(a.groups_remove) for a in res.revocations) == res.revoked


def test_tampered_rows_are_rejected(work_dir):
    # Access campaign file (not a role-owner file); sorted so the pick is the same on every OS.
    path = sorted(p for p in (work_dir / "cert_decisions_final").glob("*.csv") if "_roles_" not in p.name)[0]
    rows = _rows(path)
    rows[0]["Reviewer"] = "someone-else"
    rows[1]["Decision"] = "Maybe"
    extra = dict(rows[2]); extra["Entitlement"] = "GG-Added-By-Hand"; extra["Decision"] = "Keep"
    _write(path, rows + [extra])
    ds = load(work_dir)
    res = certification.collect(ds, review.run(ds), "2026Q4", work_dir / "cert_decisions_final")
    problems = " | ".join(p["problem"] for p in res.problems)
    assert "assigned to" in problems
    assert "must be Keep or Revoke" in problems
    assert "not in this campaign" in problems
    assert res.completion < 1


def test_report_escapes_untrusted_text(work_dir):
    result = run(work_dir, "2026Q4", work_dir / "cert_decisions")
    result["findings"][0]["detail"] = "<script>alert(1)</script>"
    html = render(result)
    assert "<script>" not in html and "&lt;script&gt;" in html


def test_before_state_fails_expected_controls(sample_dir):
    result = run(sample_dir, "2026Q4", sample_dir / "cert_decisions")
    status = {c["id"]: c["status"] for c in result["controls"]}
    assert status == {"IG-01": "fail", "IG-02": "pass", "IG-03": "fail", "IG-04": "fail", "IG-05": "fail",
                      "IG-06": "fail", "IG-07": "fail", "IG-08": "fail", "IG-09": "fail", "IG-10": "pass",
                      "IG-11": "fail", "IG-12": "fail"}
    for c in result["controls"]:
        assert c["hipaa"] and c["pci"], f"{c['id']} needs a mapping"


def test_end_to_end_remediation_closes_findings(tmp_path):
    cmp = demo(tmp_path)
    after = cmp["after_controls"]
    # Late leavers and the 02:14 add are history: they can only improve to "warn"
    assert after.pop("IG-01") == "warn" and after.pop("IG-08") == "warn"
    assert set(after.values()) == {"pass"}
    assert cmp["after"]["unapproved_privileged"] == 0
    assert cmp["after"]["certification_completion"] == 1
    assert (tmp_path / "after" / "governance_report.html").exists()
    assert json.loads((tmp_path / "before_after.json").read_text())["before"]["controls_passed"] == 2
    # The remediation run left an audit trail for every change
    audit = _rows(tmp_path / "data_after" / "jml_audit_log.csv")
    assert len(audit) >= 20 and all(r["Ticket"] == "CHG-1100" for r in audit)


def test_sample_is_deterministic(tmp_path):
    from igp.sample import build
    build(tmp_path / "a"); build(tmp_path / "b")
    for name in ("hr_roster.csv", "ad_export.csv", "security_events.csv"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()
    assert load(tmp_path / "a").as_of + timedelta(0) == load(tmp_path / "b").as_of
