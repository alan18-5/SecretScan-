"""Risk scoring: severity sets the base, context moves it up or down (0-100)."""
from __future__ import annotations

import re

from .models import Finding
from .rules import SEVERITIES

BASE = {"low": 20, "medium": 45, "high": 70, "critical": 90}
_LOW_VALUE_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|fixtures?|examples?|docs?|samples?|mocks?)(/|$)|\.(md|rst|txt)$|\.(example|sample|template)$",
    re.I)
_HIGH_VALUE_PATH = re.compile(r"(^|/)\.env(\.|$)|id_rsa|\.pem$|credentials|secrets?\.", re.I)


def score_finding(f: Finding) -> int:
    score = BASE[f.severity]
    if _LOW_VALUE_PATH.search(f.path):
        score -= 20  # probably a fixture or documentation sample
    if _HIGH_VALUE_PATH.search(f.path):
        score += 5
    if f.is_current:
        score += 10  # still readable by anyone with access to the repo
    score += min(5, int(max(0.0, f.entropy - 3.5) * 3))
    return max(0, min(100, score))


def repo_score(findings: list[Finding]) -> int:
    if not findings:
        return 0
    scores = sorted((f.risk_score for f in findings), reverse=True)
    return min(100, scores[0] + min(15, 2 * (len(scores) - 1)))


def grade(score: int) -> str:
    for limit, letter in ((1, "A"), (20, "B"), (45, "C"), (70, "D")):
        if score < limit:
            return letter
    return "F"


def summarize(findings: list[Finding]) -> dict:
    by_sev = {s: 0 for s in SEVERITIES}
    for f in findings:
        by_sev[f.severity] += 1
    score = repo_score(findings)
    return {
        "total": len(findings), "by_severity": by_sev, "risk_score": score, "grade": grade(score),
        "history_only": sum(1 for f in findings if not f.is_current),
    }


def remediation_plan(findings: list[Finding]) -> list[str]:
    if not findings:
        return ["No secrets detected. Keep scanning on every commit."]
    names = sorted({f.rule_name for f in findings})
    shown = ", ".join(names[:6]) + ("…" if len(names) > 6 else "")
    steps = [f"Revoke and rotate every exposed credential ({shown}). Treat all of them as compromised, "
             "even the ones already deleted from the code."]
    if any(f.commit for f in findings):
        steps.append("Remove the secrets from Git history with `git filter-repo --replace-text expressions.txt`, "
                     "force-push all branches, and ask collaborators to re-clone. If the repository was ever "
                     "public, ask GitHub Support to purge cached views and forks.")
    steps += [
        "Move secrets to environment variables or a secrets manager (GitHub Actions secrets, AWS Secrets "
        "Manager, Vault) and add local files such as .env to .gitignore.",
        "Review the provider's audit logs for use of the exposed credentials between the first commit date "
        "and the rotation.",
        "Prevent repeats: install the SecretScan pre-commit hook and enable GitHub push protection.",
    ]
    return steps
