"""Report renderers: JSON, Markdown, standalone HTML and SARIF 2.1.0 (GitHub code scanning)."""
from __future__ import annotations

import html
import json

from . import __version__
from .models import ScanResult

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def to_json(r: ScanResult) -> str:
    return json.dumps(r.to_dict(), indent=2)


def _status(f) -> str:
    return "present in current code" if f.is_current else "removed from code but still in Git history"


def to_markdown(r: ScanResult) -> str:
    s = r.summary()
    lines = [f"# SecretScan report", "", f"**Target:** `{r.target}`  ",
             f"**Risk score:** {s['risk_score']}/100 (grade {s['grade']})  ",
             f"**Findings:** {s['total']}  |  **Files scanned:** {r.files_scanned}  |  "
             f"**Commits scanned:** {r.commits_scanned}", "", "| Severity | Count |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in reversed(list(s["by_severity"].items()))]
    lines += ["", "## Findings", ""]
    if not r.findings:
        lines.append("No secrets detected.")
    for i, f in enumerate(r.findings, 1):
        lines += [f"### {i}. [{f.severity.upper()}] {f.rule_name}", "",
                  f"- **Location:** `{f.path}:{f.line}`", f"- **Risk score:** {f.risk_score}",
                  f"- **Status:** {_status(f)}", f"- **Value:** `{f.secret_masked}`",
                  f"- **Snippet:** `{f.snippet}`"]
        if f.commit:
            lines.append(f"- **Introduced:** `{f.commit[:8]}` by {f.author} on {f.date}")
        lines += [f"- **Fix:** {f.remediation}", ""]
    from .scoring import remediation_plan
    lines += ["## Remediation plan", ""]
    lines += [f"{i}. {step}" for i, step in enumerate(remediation_plan(r.findings), 1)]
    return "\n".join(lines) + "\n"


def to_html(r: ScanResult) -> str:
    e = html.escape
    s = r.summary()
    rows = "".join(
        f"<tr><td class='{e(f.severity)}'>{e(f.severity)}</td><td>{e(f.rule_name)}</td>"
        f"<td><code>{e(f.path)}:{f.line}</code></td><td><code>{e(f.secret_masked)}</code></td>"
        f"<td>{f.risk_score}</td><td>{e(_status(f))}</td></tr>" for f in r.findings)
    from .scoring import remediation_plan
    plan = "".join(f"<li>{e(step)}</li>" for step in remediation_plan(r.findings))
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><title>SecretScan report</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#101828}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #d0d5dd;padding:.5rem;text-align:left}}
.critical,.high{{color:#c8102e;font-weight:600}}.medium{{color:#9a6700;font-weight:600}}.low{{color:#3b6ea5}}</style>
<h1>SecretScan report</h1><p>Target: <code>{e(r.target)}</code><br>Risk score <b>{s['risk_score']}/100</b>
(grade {s['grade']}) &middot; {s['total']} findings &middot; {r.files_scanned} files &middot; {r.commits_scanned} commits</p>
<table><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Value</th><th>Risk</th><th>Status</th></tr>{rows}</table>
<h2>Remediation plan</h2><ol>{plan}</ol></html>"""


def to_sarif(r: ScanResult) -> str:
    rules = {f.rule_id: f for f in r.findings}
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "SecretScan", "version": __version__, "rules": [
                {"id": rid, "name": f.rule_name, "shortDescription": {"text": f.rule_name},
                 "help": {"text": f.remediation}} for rid, f in rules.items()]}},
            "results": [{
                "ruleId": f.rule_id, "level": SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.rule_name} ({f.secret_masked}) - {_status(f)}."},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path},
                                                    "region": {"startLine": f.line}}}],
                "partialFingerprints": {"secretscan/v1": f.fingerprint},
            } for f in r.findings],
        }],
    }
    return json.dumps(doc, indent=2)


RENDERERS = {"json": to_json, "md": to_markdown, "html": to_html, "sarif": to_sarif}


def render(r: ScanResult, fmt: str) -> str:
    return RENDERERS[fmt](r)
