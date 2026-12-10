"""Apply a plan to the lab's AD export, without a domain controller.

This is the lab stand-in for powershell/Invoke-JmlPlan.ps1: it makes the same
changes to the exported CSV and writes the Windows events those changes would
log, so the "after" report can be measured the same way as the "before".
"""

from __future__ import annotations

import csv
import json
import shutil
from datetime import datetime, timedelta
from pathlib import Path

from .data import parse_ts

GROUP_EVENT = {"Administrators": (4732, 4733)}  # domain local; everything else here is global or universal
UNIVERSAL: set[str] = set()  # the lab's GG- groups are global


def _remove_event(group: str) -> int:
    if group in GROUP_EVENT:
        return GROUP_EVENT[group][1]
    return 4757 if group in UNIVERSAL else 4729


def _add_event(group: str) -> int:
    if group in GROUP_EVENT:
        return GROUP_EVENT[group][0]
    return 4756 if group in UNIVERSAL else 4728


def to_wazuh(row: dict) -> dict:
    """One audit row in the JSON shape Wazuh's logcollector reads (clinic spec section 5)."""
    return {"igp": {"time": row["Time"], "operator": row["Operator"], "ticket": row["Ticket"],
                    "action": row["Action"], "account": row["Account"], "result": row["Result"],
                    "reason": row["Reason"],
                    "groups_removed": [g for g in row["Removed"].split(";") if g],
                    "groups_added": [g for g in row["Added"].split(";") if g]}}


def apply(before: Path, after: Path, actions: list[dict], operator: str, ticket: str,
          start: datetime, privileged: set[str], resolve_reviews: bool = True) -> list[dict]:
    """Copy `before` to `after` and apply the actions. Returns the audit log rows."""
    before, after = Path(before), Path(after)
    if after.exists():
        shutil.rmtree(after)
    shutil.copytree(before, after, ignore=shutil.ignore_patterns("cert_decisions*"))

    with open(after / "ad_export.csv", newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        fields = reader.fieldnames
        rows = list(reader)
    with open(after / "security_events.csv", newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        ev_fields = reader.fieldnames
        events = list(reader)
    with open(after / "approved_changes.csv", newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        ch_fields = reader.fieldnames
        changes = list(reader)

    by_sam = {r["SamAccountName"].lower(): r for r in rows}
    t = start
    rec = max(int(e["RecordId"]) for e in events) if events else 900000
    audit: list[dict] = []

    def log(eid: int, target: str, group: str = "") -> None:
        nonlocal t, rec
        t += timedelta(minutes=2)
        rec += 1
        events.append({"TimeCreated": f"{t:%Y-%m-%d %H:%M}", "EventID": eid, "RecordId": rec,
                       "Computer": "DC01.lakeside.lab", "SubjectUserName": operator,
                       "TargetUserName": target, "GroupName": group})

    def approve(group: str, member: str, action: str) -> None:
        if group in privileged:
            changes.append({"Ticket": ticket, "Group": group, "Member": member, "Action": action,
                            "ApprovedBy": "change-board", "ApprovedOn": f"{start:%Y-%m-%d %H:%M}"})

    for a in actions:
        kind, sam = a["action"], a["sam"]
        row = by_sam.get(sam.lower())
        if kind == "REVIEW":
            if not (resolve_reviews and row and "no HR record" in a["reason"]):
                continue
            kind = "DISABLE"  # IT owner confirmed nobody owns it
            a = {**a, "groups_remove": sorted(g for g in row["MemberOf"].split(";") if g)}
        if kind == "CREATE":
            if row:
                continue
            enable_on = parse_ts(a.get("enable_on"))
            row = {f: "" for f in fields}
            row.update({"SamAccountName": sam, "DisplayName": a["name"], "EmployeeID": a.get("employee_id", ""), "Department": a.get("department", ""),
                        "Enabled": "True" if enable_on and enable_on <= start else "False",
                        "DistinguishedName": f"CN={a['name']},{a['target_ou']},DC=lakeside,DC=lab",
                        "WhenCreated": f"{t:%Y-%m-%d %H:%M}", "PasswordNeverExpires": "False",
                        "MemberOf": ";".join(a["groups_add"])})
            rows.append(row)
            by_sam[sam.lower()] = row
            log(4720, sam)
            for g in a["groups_add"]:
                log(_add_event(g), sam, g)
        elif row is None:
            continue
        elif kind in ("DISABLE", "MOVE", "REVOKE"):
            groups = [g for g in row["MemberOf"].split(";") if g]
            for g in a.get("groups_remove", []):
                if g in groups:
                    groups.remove(g)
                    approve(g, sam, "remove")
                    log(_remove_event(g), sam, g)
            for g in a.get("groups_add", []):
                if g not in groups:
                    groups.append(g)
                    log(_add_event(g), sam, g)
            row["MemberOf"] = ";".join(groups)
            if kind == "DISABLE":
                row["Enabled"] = "False"
                row["DistinguishedName"] = row["DistinguishedName"].split(",")[0] + ",OU=Disabled,OU=Lakeside,DC=lakeside,DC=lab"
                log(4725, sam)
            if kind == "MOVE":
                row["Department"] = a["department"]
        audit.append({"Time": f"{t:%Y-%m-%d %H:%M}", "Operator": operator, "Ticket": ticket,
                      "Action": kind, "Account": sam, "Result": "Applied", "Reason": a["reason"],
                      "Removed": ";".join(a.get("groups_remove", [])), "Added": ";".join(a.get("groups_add", []))})

    for name, data, fl in (("ad_export.csv", rows, fields), ("security_events.csv", events, ev_fields),
                           ("approved_changes.csv", changes, ch_fields)):
        with open(after / name, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=fl)
            w.writeheader()
            w.writerows(data)
    with open(after / "jml_audit_log.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["Time", "Operator", "Ticket", "Action", "Account", "Result", "Reason",
                                           "Removed", "Added"])
        w.writeheader()
        w.writerows(audit)
    with open(after / "igp_audit.jsonl", "w", encoding="utf-8") as fh:
        for r in audit:
            fh.write(json.dumps(to_wazuh(r)) + "\n")
    (after / "as_of.txt").write_text(f"{t + timedelta(minutes=5):%Y-%m-%d %H:%M}\n", encoding="utf-8")
    return audit
