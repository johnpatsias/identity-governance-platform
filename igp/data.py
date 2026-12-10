"""Load the platform's inputs into plain dataclasses.

Inputs are CSV so they can come from anywhere: the HR system's export, the
PowerShell AD export (powershell/Export-IdentityData.ps1) and the Windows
Security log export. Nothing here talks to AD directly.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

TS_FORMATS = ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d")


def admin_owner(sam: str) -> str | None:
    """Daily account name behind a separate admin account: adm-first.last (or first.last-adm)."""
    s = sam.strip()
    if s.lower().startswith("adm-"):
        return s[4:]
    if s.lower().endswith("-adm"):
        return s[:-4]
    return None


def admin_names(sam: str) -> list[str]:
    """Admin account names a person could have, under either convention."""
    return [f"adm-{sam}", f"{sam}-adm"]


def parse_ts(value: str | None) -> datetime | None:
    value = (value or "").strip()
    if not value:
        return None
    for fmt in TS_FORMATS:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    raise ValueError(f"Unrecognised timestamp: {value!r}")


def _split(value: str) -> list[str]:
    return [g.strip() for g in (value or "").split(";") if g.strip()]


def _bool(value: str) -> bool:
    return (value or "").strip().lower() in {"true", "1", "yes"}


@dataclass
class Employee:
    employee_id: str
    first: str
    last: str
    sam: str
    department: str
    title: str
    manager: str
    status: str  # Active | Leave | Terminated
    hire_date: datetime | None
    term_date: datetime | None

    @property
    def name(self) -> str:
        return f"{self.first} {self.last}"


@dataclass
class Account:
    sam: str
    display_name: str
    employee_id: str
    enabled: bool
    department: str
    title: str
    manager: str
    dn: str
    created: datetime | None
    last_logon: datetime | None
    password_last_set: datetime | None
    password_never_expires: bool
    groups: list[str] = field(default_factory=list)

    @property
    def is_admin_account(self) -> bool:
        return admin_owner(self.sam) is not None


@dataclass
class SecurityEvent:
    time: datetime
    event_id: int
    record_id: str
    computer: str
    actor: str
    target: str
    group: str


@dataclass
class Dataset:
    as_of: datetime
    employees: list[Employee]
    accounts: list[Account]
    role_matrix: dict[str, dict]  # department -> {"ou": str, "groups": [..]}
    privileged_groups: set[str]
    exclusions: set[str]
    events: list[SecurityEvent]
    approved_changes: list[dict]
    privileged_baseline: list[dict]

    def account(self, sam: str) -> Account | None:
        return next((a for a in self.accounts if a.sam.lower() == sam.lower()), None)


def _rows(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def _lines(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")}


def load(folder: str | Path, as_of: datetime | None = None) -> Dataset:
    folder = Path(folder)
    if as_of is None:
        as_of_file = folder / "as_of.txt"
        as_of = parse_ts(as_of_file.read_text().strip()) if as_of_file.exists() else datetime.now()

    employees = [Employee(r["EmployeeID"], r["FirstName"], r["LastName"], r["SamAccountName"].strip(),
                          r["Department"], r["Title"], r["Manager"], r["Status"],
                          parse_ts(r["HireDate"]), parse_ts(r["TermDate"]))
                 for r in _rows(folder / "hr_roster.csv")]
    accounts = [Account(r["SamAccountName"].strip(), r["DisplayName"], r.get("EmployeeID", ""),
                        _bool(r["Enabled"]), r.get("Department", ""), r.get("Title", ""),
                        r.get("Manager", ""), r.get("DistinguishedName", ""),
                        parse_ts(r.get("WhenCreated")), parse_ts(r.get("LastLogonDate")),
                        parse_ts(r.get("PasswordLastSet")), _bool(r.get("PasswordNeverExpires", "")),
                        _split(r.get("MemberOf", "")))
                for r in _rows(folder / "ad_export.csv")]
    roles = {r["Department"]: {"ou": r["OU"], "groups": _split(r["Groups"])}
             for r in _rows(folder / "role_matrix.csv")}
    events_path = folder / "security_events.csv"
    events = [SecurityEvent(parse_ts(r["TimeCreated"]), int(r["EventID"]), r.get("RecordId", ""),
                            r.get("Computer", ""), r.get("SubjectUserName", ""),
                            r.get("TargetUserName", ""), r.get("GroupName", ""))
              for r in (_rows(events_path) if events_path.exists() else [])]
    approved = _rows(folder / "approved_changes.csv") if (folder / "approved_changes.csv").exists() else []
    baseline = _rows(folder / "privileged_baseline.csv") if (folder / "privileged_baseline.csv").exists() else []

    return Dataset(as_of, employees, accounts, roles, _lines(folder / "privileged_groups.txt"),
                   {s.lower() for s in _lines(folder / "exclusions.txt")}, events, approved, baseline)
