# Identity Governance Platform (lab)

Joiner/mover/leaver automation, quarterly access reviews, role governance, privileged access monitoring
and a compliance report for a small healthcare practice running Active Directory. It grows two earlier tools,
the **Delegated User Manager** (role-based AD account management) and the **Access Review Tool**
(account hygiene checks), into one governance loop.

Runs against **Lakeside Family Clinic**, a fictional clinic shared with the healthcare security capstone
(`lakeside.lab`). All names and data are invented.

![Architecture](docs/img/architecture.png)

## What it does

| Part | What it does | Control |
|---|---|---|
| Joiner / mover / leaver | Compares the HR roster with AD and writes a dry-run plan: create (disabled until the start date), move role, disable. Measures hours from termination to the 4725 "account disabled" event. | IG-01 to IG-04 |
| Account hygiene | Orphan and shared accounts, stale accounts, terminated-but-enabled, sign-in after termination, groups beyond the role, admin rights on a daily account. | IG-04 to IG-06, IG-09 |
| Access certification | One review file per manager, pre-marked Keep or Revoke. Nobody reviews their own access. Rejects edited or reassigned rows, flags a "keep" against a revoke suggestion with no reason, and records a SHA-256 of every returned file. Revocations go back into the plan. | IG-07 |
| Privileged monitoring | Every add to a privileged group (4728/4732/4756) must match an approved change ticket made within 14 days before it. Flags after-hours changes and changes made from daily accounts. A drift check against the approved baseline catches adds the log missed. | IG-08, IG-10 |
| Role governance | A role catalog: every role's owner, risk tier, who is eligible and what it grants (AD group plus the clinic's SQL roles). Flags roles whose owner left, roles not certified in 90 days, ineligible members, shadow roles (`GG-Role-*` groups nobody catalogued) and separation-of-duties conflicts per person, counting a person's daily and `adm-` accounts together. Role owners certify each permission line every quarter or request a change. | IG-11, IG-12 |
| Compliance report | 12 controls, each with a number, pass / warn / fail, and the HIPAA Security Rule and PCI DSS v4.0.1 requirements it supports. HTML for people, JSON for tools. | all |
| PowerShell runner | Applies a reviewed plan from an `adm-` account. Guardrails: staff OU only, never grants a privileged group, never runs REVIEW items, can only disable `adm-` accounts, new accounts start disabled with a random 20-character password. Dry run by default. | |
| Audit log | Every change, dry run and blocked attempt goes to `logs/jml_audit_log.csv` and `logs/igp_audit.jsonl` (JSON lines a SIEM can ingest). | IG-10 |
| Incident containment | `Disable-IgpAccount.ps1` disables one account during an incident with the same guardrails and log. Used by the capstone's insider-snooping runbook. | |

## Results on the lab data

The sample has planted problems (3 leavers still enabled, one of them signing in 12 days after
termination; a Domain Admins add at 02:14 from a daily account with no ticket; a billing user holding
SQL sysadmin; shared and orphan accounts; stale accounts; role changes never applied). One
command runs the whole loop and measures before and after the same way:

```
python -m igp demo -o examples
```

| Measure | Before | After |
|---|---|---|
| Controls passing (of 12) | 2 | 10 (2 warn, 0 fail) |
| Account findings | 26 | 1 |
| Role findings (owners, eligibility, shadow roles, SoD) | 8 | 0 |
| Separation-of-duties conflicts | 3 | 0 |
| Unapproved privileged memberships | 2 | 0 |
| Accounts holding privileged groups | 8 | 6 |
| Access review completion | 84% | 100% |
| Leavers still enabled | 3 | 0 |
| Changes waiting in the plan | 25 | 4 (stale accounts: manager to confirm) |

IG-01 (leaver SLA) and IG-08 (privileged approvals) end on **warn**, not pass: the late disables and the
unapproved 02:14 add are fixed but stay in the evidence. See decision D12.

| Before | After |
|---|---|
| ![Report before remediation](docs/img/report_before.png) | ![Report after remediation](docs/img/report_after.png) |

### Role review

![Role catalog and findings before remediation](docs/img/roles_before.png)

The separation-of-duties rules (`sod_rules.csv`):

| Rule | Roles | Why it's a conflict |
|---|---|---|
| SOD-01 | Front Desk + Billing | One person could register a visit and post its payment, hiding a skimmed copay. |
| SOD-02 | Billing + Practice Manager | One person could post write-offs and approve the reports that should catch them. |
| SOD-03 | SQL Admin + any staff role | A DBA who also works in the data could change records and the audit trail that shows it. |
| SOD-04 | Break-Glass + any staff role | Break-glass stays on sealed accounts, so every use stands out. |

The role owners' review also produced one change request: Billing's owner asked to mask full birth dates
down to the year. It goes to `role_change_requests.csv` for the database owner (the SQL Server project)
instead of being applied here.

## Compliance mapping

The report says which requirement each control **supports**. A pass is evidence, not an attestation.

| Control | HIPAA (45 CFR) | PCI DSS v4.0.1 |
|---|---|---|
| IG-01 Leavers lose access within the SLA | 164.308(a)(3)(ii)(C) | 8.2.5 |
| IG-02 Joiners get only their role's access | 164.308(a)(4)(ii)(B) | 7.2.2, 8.2.4 |
| IG-03 Movers' old access removed | 164.308(a)(4)(ii)(C) | 8.2.4 |
| IG-04 Inactive accounts disabled within 90 days | 164.308(a)(4)(ii)(C) | 8.2.6 |
| IG-05 Every account belongs to one person | 164.312(a)(2)(i) | 8.2.1, 8.2.2 |
| IG-06 Least privilege | 164.308(a)(4)(ii)(B) | 7.2.2 |
| IG-07 Periodic access review | 164.308(a)(4)(ii)(C), (a)(3)(ii)(B) | 7.2.4 |
| IG-08 Privileged changes approved | 164.308(a)(3)(ii)(A) | 8.2.4, 10.2.1.5 |
| IG-09 Admin rights on separate accounts | 164.308(a)(4)(ii)(B) | 7.2.2 |
| IG-10 Account activity reviewed | 164.308(a)(1)(ii)(D), 164.312(b) | 10.4.1, 10.2.1.5 |
| IG-11 Roles owned, defined and certified | 164.308(a)(4)(ii)(B), (C) | 7.2.1, 7.2.3 |
| IG-12 Separation of duties | 164.308(a)(3)(ii)(A), (a)(4)(ii)(B) | 7.2.2 |

HIPAA citations are to the current Security Rule; HHS's proposed amendments (Jan 2025) are not final
and are now projected for 2027.

## Run it

Python 3.10+, standard library only.

```
python -m igp sample data/sample                     # build the fictional dataset
python -m igp plan    data/sample -o out/jml_plan.json   # dry-run plan
python -m igp certify data/sample --campaign 2026Q4 -o out/campaign   # manager review files
python -m igp report  data/sample --campaign 2026Q4 --returned data/sample/cert_decisions -o out
python -m igp demo -o examples                       # whole loop, before and after
```

On a domain (Windows PowerShell 5.1 or 7, RSAT ActiveDirectory module):

```
.\powershell\Export-IdentityData.ps1 -OutDir C:\igp\data -Days 90      # read-only
python -m igp plan C:\igp\data -o C:\igp\out\jml_plan.json
.\powershell\Invoke-JmlPlan.ps1 -PlanPath C:\igp\out\jml_plan.json -Ticket CHG-1100          # dry run
.\powershell\Invoke-JmlPlan.ps1 -PlanPath C:\igp\out\jml_plan.json -Ticket CHG-1100 -Apply   # from an adm- account
.\powershell\Disable-IgpAccount.ps1 -SamAccountName maria.lopez -Ticket INC-0001 -Reason "IR-01" [-Apply]
```

Edit `powershell/igp.config.psd1` for your domain and `policy.json` in the data folder for the thresholds.

## Tests

```
python -m pytest -q                                  # 35 tests
pwsh -File powershell/tests/Invoke-SmokeTests.ps1    # 24 checks, no Pester needed
Invoke-Pester powershell/tests                       # Pester 5 version of the same checks
```

The Python tests cover every planted condition, each guardrail, the role checks (owner who left,
SoD across daily and admin accounts, sealed and admin-only roles, shadow roles, role-owner review), tampered review files, HTML escaping,
determinism of the sample, and the full before/after run. The PowerShell tests cover the runner's
guardrails, password generation, the SIEM log format and Security-event parsing. They don't need a
domain controller; the AD calls themselves are exercised in the Hyper-V lab.

## Layout

```
igp/            engine: data, jml, review, roles, certification, privmon, controls, report, simulate, cli
powershell/     IgpAd.psm1 (guardrails), Export-IdentityData, Invoke-JmlPlan, Disable-IgpAccount, tests/
data/sample/    fictional Lakeside dataset (regenerate with `python -m igp sample`)
examples/       output of `python -m igp demo`: reports, review files, audit logs
docs/           architecture diagram, DECISIONS.md (design decisions and what validation caught)
```

## Limits

- Lab project: the HR feed is a CSV, and approvals are a CSV standing in for a ticketing system.
- `LastLogonDate` is AD's replicated `lastLogonTimestamp`, which can lag up to about 14 days. That's fine
  for a 90-day rule, not for forensics.
- Role checks read AD group membership; the SQL permissions in the catalog are documented, not read
  from SQL Server. Pulling them from `sys.database_role_members` and comparing is the next step.
- Nested group membership isn't expanded yet; the next step is resolving nested groups so that a
  privileged group inside a role group is caught.
