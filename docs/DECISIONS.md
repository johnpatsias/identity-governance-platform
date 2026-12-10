# Design decisions

Each decision has the reason, the alternative that was turned down, and its status.
**Status "proposed"** means it's the default in the code and still needs the owner's sign-off.
Change a number in `policy.json` (data folder) and the tests and report follow it.

| # | Decision | Why | Alternative turned down | Status |
|---|---|---|---|---|
| D1 | **HR is the source of truth.** No account exists without an HR record; department in HR decides role groups. | Joiner/mover/leaver can only be automated if one system says who works here and in what job. AD drifts; HR is what payroll depends on. | Treat AD as truth and ask managers. Doesn't scale and never catches leavers. | proposed |
| D2 | **Leavers disabled within 24 hours** of HR termination (`leaver_sla_hours`). | PCI DSS 8.2.5 says "immediately"; 24h is a measurable target a small IT team can hit, and the report shows every breach in hours. | Same-day manual tickets: no number to measure. | proposed |
| D3 | **Inactive 90 days → disable** (`stale_days`). | PCI DSS 8.2.6 sets 90 days. Using it for every account keeps one rule. | 30 days: too many false hits for staff on rotation. | proposed |
| D4 | **Quarterly access review** (`certification_interval_days` = 90). | PCI DSS 7.2.4 requires at least every six months; quarterly gives a re-check before an auditor's window closes. | Annual: a whole year of unnoticed creep. | proposed |
| D5 | **Privileged = Domain/Enterprise/Schema Admins, Administrators, Backup Operators, GG-Priv-\*.** | The groups that can read all ePHI or take over the domain. Matches the capstone clinic spec. | Only Domain Admins: misses SQL sysadmin and break-glass. | proposed |
| D6 | **Admin rights only on separate `adm-` accounts.** Daily accounts never hold a privileged group. | A phished daily account then can't take the domain. | One account per person with rights: the common breach path. | proposed |
| D7 | **The engine is read-only; changes go through a dry-run plan** that a person reads before `-Apply`. | Automation that can disable 40 accounts by mistake needs a human checkpoint. | Auto-apply on a schedule: one bad HR export locks out the clinic. | proposed |
| D8 | **The runner can't grant privileged groups, can't touch accounts outside the staff OU, and can only disable `adm-` accounts.** | Limits what a bad plan file, or a stolen runner account, can do. Privileged adds go through a change ticket. | Run as Domain Admin with no checks. | proposed |
| D9 | **Orphan and shared accounts go to REVIEW, not auto-disable.** | A shared front-desk login may be in use right now; disabling it mid-shift stops check-in. A person decides and replaces it with named accounts. (Orphans that are also 90+ days idle are disabled under D3.) | Auto-disable all orphans. | proposed |
| D10 | **Two checks for privileged access: event alerts and membership drift.** | Events show who and when; drift still catches an add if the log rolled over or auditing was off. | Events only. | proposed |
| D11 | **Nobody certifies their own access; a "keep" against a revoke suggestion needs a written reason.** | Separation of duties, and it makes rubber-stamping visible in the evidence. | Free-form review. | proposed |
| D12 | **A late disable or an unapproved add that's already fixed shows WARN, not PASS.** | History stays in the evidence; fixing it today doesn't erase that it happened. | Pass once fixed. | proposed |
| D14 | **Every role has a named owner** (the manager accountable for that job), and a role whose owner leaves goes to the fallback reviewer and is flagged until it's reassigned. | Somebody has to say "yes, nurses still need write access to orders". IT can't answer that. | IT owns all roles. | proposed |
| D15 | **Four separation-of-duties rules** (Front Desk + Billing, Billing + Practice Manager, SQL Admin + any staff role, Break-Glass + any staff role), checked per **person**, not per account. | A conflict split across someone's daily and adm- accounts is still a conflict. The four pairs are where a small clinic's fraud and snooping risk actually sits. | A long generic SoD matrix nobody maintains. | proposed |
| D16 | **Role owners certify each permission line, not the whole role**, and a "Change" needs a written request. Change requests go to the system owner rather than being applied by this tool. | Line-level answers catch the one permission that's too wide (e.g. full birth dates for Billing). The database is the SQL project's to change. | One checkbox per role. | proposed |
| D17 | **`GG-Role-*` / `GG-Priv-*` groups not in the catalog are "shadow roles"** and flagged. | A role created outside the catalog has no owner and is never reviewed. | Ignore unknown groups. | proposed |
| D13 | **Audit log in JSON Lines** (`igp_audit.jsonl`) plus CSV. | Wazuh reads JSON natively (capstone SOC lab); CSV is for people. | CSV only. | agreed with the capstone spec |

## What validation caught during the build

| Found by | Problem | Fix |
|---|---|---|
| Drift check on the sample | An approved temporary change was modeled on a group the admin already belonged to, so the "remove" also removed their standing membership from the expected list and raised a false critical alert. | Modeled the temporary change on Schema Admins (where it belongs); test `test_approved_temporary_membership_is_not_drift`. |
| Before/after run | Pre-staged joiner accounts (created disabled before the start date) were flagged as "active in HR but disabled" and "disabled but still in groups". | Both checks now skip people whose start date is in the future. |
| PowerShell smoke test | An empty group list was written to the Wazuh log as `null` instead of `[]`, which would break a decoder expecting an array. | Fixed in `ConvertTo-IgpAuditJson`; covered by the smoke and Pester tests. |
| Test review | A test expected 3 alerts after expiring every ticket; the correct answer is 4 adds + 1 removal. The test was wrong, not the code. | Test corrected with the reasoning in a comment. |
| Role tests | The SoD rule "SQL Admin + any role" flagged the DBA's own adm- account for holding IT Admin too: two admin roles, which is expected. | "Any role" now means any non-privileged staff role; `test_privileged_role_combinations_are_not_sod_conflicts`. |
| Role tests | Role-owner review files share a folder with the managers' files, and the people review would have read them as tampered rows. | The people review skips `*_roles_*` files; `test_person_review_ignores_role_files`. |
| Report check | Unescaped text in a finding could inject HTML into the report. | Every value is escaped; `test_report_escapes_untrusted_text`. |
