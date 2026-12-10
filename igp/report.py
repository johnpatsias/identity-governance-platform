"""Write the compliance report: one self-contained HTML file (no scripts) plus JSON."""

from __future__ import annotations

import json
from html import escape
from pathlib import Path

CSS = """
:root{--ink:#1d2433;--muted:#5b6476;--line:#dde1e8;--bg:#f6f7f9;--pass:#1f7a4d;--fail:#b3261e;--warn:#8a5a00}
*{box-sizing:border-box}body{font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--ink);
margin:0;background:var(--bg)}main{max-width:1100px;margin:0 auto;padding:32px 24px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 10px;padding-top:8px;border-top:1px solid var(--line)}
.sub{color:var(--muted);margin:0 0 20px}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.tile{background:#fff;border:1px solid var(--line);border-radius:8px;padding:14px}
.tile b{display:block;font-size:26px;font-variant-numeric:tabular-nums}.tile span{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);font-size:14px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#eef0f4;font-weight:600}td:first-child,th:first-child{white-space:nowrap}td.num{font-variant-numeric:tabular-nums}
.st{font-weight:700;text-transform:uppercase;font-size:12px;letter-spacing:.04em}
.pass{color:var(--pass)}.fail{color:var(--fail)}.warn{color:var(--warn)}
.critical{color:var(--fail);font-weight:700}.high{color:var(--fail)}.medium{color:var(--warn)}.low{color:var(--muted)}
ul.ev{margin:4px 0 0 18px;padding:0;color:var(--muted);font-size:13px}code{font-size:12px}
.note{color:var(--muted);font-size:13px}
"""


def _t(rows: list[list], head: list[str], classes: list[str] | None = None) -> str:
    h = "".join(f"<th>{escape(x)}</th>" for x in head)
    body = []
    for r in rows:
        cells = []
        for i, v in enumerate(r):
            cls = (classes or [""] * len(r))[i]
            cells.append(f'<td class="{cls}">{v}</td>')
        body.append("<tr>" + "".join(cells) + "</tr>")
    return f"<table><thead><tr>{h}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def render(result: dict) -> str:
    e = escape
    k = result["kpis"]
    tiles = [
        (f'{k["controls_passed"]}/{k["controls_total"]}', "controls passing"),
        (str(k["enabled_accounts"]), "enabled accounts reviewed"),
        (f'{k["leaver_on_time_rate"]:.0%}', f'leavers disabled within {k["leaver_sla_hours"]}h'),
        (f'{k["median_hours_to_disable"]}h', "median time to disable"),
        (str(k["unapproved_privileged"]), "unapproved privileged memberships"),
        (f'{k["certification_completion"]:.0%}', "access review completion"),
        (str(k["planned_actions"]), "changes in the JML plan"),
    ]
    parts = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
             f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
             f"<title>Identity governance report: {e(result['org'])}</title><style>{CSS}</style></head><body><main>",
             f"<h1>Identity governance report</h1><p class='sub'>{e(result['org'])} · as of {e(result['as_of'])}"
             f" · campaign {e(result.get('campaign') or 'none')}</p>",
             "<div class='tiles'>" + "".join(f"<div class='tile'><b>{e(v)}</b><span>{e(l)}</span></div>"
                                              for v, l in tiles) + "</div>"]

    rows = []
    for c in result["controls"]:
        ev = "".join(f"<li>{e(x)}</li>" for x in c["evidence"][:8])
        more = f"<li>… {len(c['evidence']) - 8} more</li>" if len(c["evidence"]) > 8 else ""
        rows.append([f"<b>{e(c['id'])}</b>", f"{e(c['name'])}<ul class='ev'>{ev}{more}</ul>",
                     f"<span class='st {c['status']}'>{e(c['status'])}</span>", e(c["measure"]),
                     "<br>".join(e(x) for x in c["hipaa"]), "<br>".join(e(x) for x in c["pci"])])
    parts += ["<h2>Controls</h2>",
              "<p class='note'>Each control lists the HIPAA Security Rule and PCI DSS v4.0.1 requirements it "
              "supports. A pass is evidence toward a requirement, not a compliance attestation.</p>",
              _t(rows, ["ID", "Control", "Status", "Measure", "HIPAA (45 CFR)", "PCI DSS v4.0.1"])]

    rows = [[e(a["action"]), f"<code>{e(a['sam'])}</code>", e(a["name"]), e(a["reason"]),
             e(", ".join(a["groups_add"])), e(", ".join(a["groups_remove"])),
             e("" if a["overdue_hours"] is None else f"{a['overdue_hours']}h")] for a in result["jml_plan"]]
    parts += ["<h2>Joiner / mover / leaver plan (dry run)</h2>",
              "<p class='note'>HR is the source of truth. Apply with <code>Invoke-JmlPlan.ps1</code> after review; "
              "every change is written to the audit log.</p>",
              _t(rows, ["Action", "Account", "Name", "Why", "Add", "Remove", "Since termination"])]

    rows = [[e(c["time"]), e(str(c["event_id"])), e(c["action"]), e(c["group"]), f"<code>{e(c['member'])}</code>",
             f"<code>{e(c['actor'])}</code>", e(c["ticket"]) if c["ticket"] else "<span class='fail'>none</span>",
             e("; ".join(c["flags"]))] for c in result["privileged_changes"]]
    parts += ["<h2>Privileged group changes</h2>", _t(rows, ["Time", "Event", "Action", "Group", "Member", "By",
                                                            "Ticket", "Flags"])]
    rows = [[f"<span class='{a['severity']}'>{e(a['severity'])}</span>", e(a["kind"]), e(a["group"]),
             f"<code>{e(a['member'])}</code>", e(a["detail"])] for a in result["privileged_drift"]]
    if rows:
        parts += ["<p class='note'>Membership drift (current AD membership vs. approved baseline):</p>",
                  _t(rows, ["Severity", "Kind", "Group", "Member", "Detail"])]

    camp = result.get("certification")
    if camp:
        rows = [[f"<code>{e(r)}</code>", f"{s['decided']}/{s['items']}",
                 "yes" if s["returned"] else "<span class='fail'>no</span>", e(s["reviewed_on"])]
                for r, s in camp["reviewers"].items()]
        parts += [f"<h2>Access review {e(camp['campaign'])}</h2>",
                  f"<p>{camp['decided']} of {camp['total_items']} entitlements decided; "
                  f"{camp['kept']} kept, {camp['revoked']} revoked.</p>",
                  _t(rows, ["Reviewer", "Decided", "Returned", "Last decision"])]
        if camp["problems"]:
            rows = [[e(p["file"]), f"<code>{e(p['sam'])}</code>", e(p["entitlement"]), e(p["problem"])]
                    for p in camp["problems"]]
            parts += ["<p class='note'>Problems found in returned files:</p>",
                      _t(rows, ["File", "Account", "Entitlement", "Problem"])]
        rows = [[e(x["file"]), f"<code>{e(x['sha256'])}</code>", e(str(x["bytes"]))] for x in camp["evidence"]]
        parts += ["<p class='note'>Evidence: SHA-256 of each returned decision file.</p>",
                  _t(rows, ["File", "SHA-256", "Bytes"])]

    if result.get("roles"):
        rows = []
        for r in result["roles"]:
            perms = "".join(f"<li>{e(p['Permission'])} <span class='note'>({e(p['DataClass'])})</span></li>"
                            for p in r["permissions"])
            rows.append([f"<b>{e(r['role'])}</b><br><code>{e(r['group'])}</code>", e(r["risk"]),
                         f"<code>{e(r['owner'])}</code>", e(str(r["members"])), e(r["last_certified"]),
                         e(", ".join(r["eligible"])), f"<ul class='ev'>{perms}</ul>"])
        parts += ["<h2>Role catalog</h2>",
                  "<p class='note'>Each role has an owner who certifies what it grants. Eligible: HR departments, "
                  "adm (admin accounts only) or sealed (break-glass accounts only).</p>",
                  _t(rows, ["Role", "Risk", "Owner", "Members", "Certified", "Eligible", "Grants"])]
        if result["role_findings"]:
            rows = [[f"<span class='{f['severity']}'>{e(f['severity'])}</span>", e(f["check"]),
                     f"<code>{e(f['subject'])}</code>", e(f["detail"])] for f in result["role_findings"]]
            parts += ["<p class='note'>Role findings:</p>", _t(rows, ["Severity", "Check", "Role / person", "Detail"])]
        rc = result.get("role_certification")
        if rc:
            parts.append(f"<p>Role owner review {e(rc['campaign'])}: {rc['decided']} of {rc['total']} lines decided "
                         f"({rc['completion']:.0%}); open: {e(', '.join(rc['roles_open']) or 'none')}.</p>")
            if rc["changes"]:
                rows = [[e(c["role"]), e(c["permission"]), e(c["request"]), f"<code>{e(c['by'])}</code>"]
                        for c in rc["changes"]]
                parts += ["<p class='note'>Change requests from role owners (sent to the system owner):</p>",
                          _t(rows, ["Role", "Permission", "Request", "By"])]

    rows = [[f"<span class='{f['severity']}'>{e(f['severity'])}</span>", e(f["check"]),
             f"<code>{e(f['sam'])}</code>", e(f["detail"])] for f in result["findings"]]
    parts += ["<h2>Account findings</h2>", _t(rows, ["Severity", "Check", "Account", "Detail"])]

    rows = [[e(k2), f"<code>{e(json.dumps(v))}</code>"] for k2, v in result["policy"].items()]
    parts += ["<h2>Policy values</h2>", _t(rows, ["Setting", "Value"]),
              "<p class='note'>Fictional lab data. Generated by identity-governance-platform.</p></main></body></html>"]
    return "\n".join(parts)


def write(result: dict, out_dir: str | Path) -> dict[str, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    html_path, json_path = out_dir / "governance_report.html", out_dir / "governance_report.json"
    html_path.write_text(render(result), encoding="utf-8")
    json_path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    return {"html": html_path, "json": json_path}
