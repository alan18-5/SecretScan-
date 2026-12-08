from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    path: str
    line: int
    secret_masked: str  # the raw secret is never stored or reported
    snippet: str  # the source line with the secret masked
    fingerprint: str
    entropy: float = 0.0
    commit: str | None = None
    author: str | None = None
    date: str | None = None
    is_current: bool = True  # still present in the working tree / HEAD
    risk_score: int = 0
    remediation: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    kind: str  # path | repo | upload | staged
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    commits_scanned: int = 0
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished_at: str | None = None

    def finish(self) -> "ScanResult":
        from .scoring import score_finding

        for f in self.findings:
            f.risk_score = score_finding(f)
        self.findings.sort(key=lambda f: (-f.risk_score, f.path, f.line))
        self.finished_at = datetime.now(timezone.utc).isoformat()
        return self

    def summary(self) -> dict:
        from .scoring import summarize

        return summarize(self.findings)

    def to_dict(self) -> dict:
        from .scoring import remediation_plan

        return {
            "target": self.target, "kind": self.kind, "started_at": self.started_at,
            "finished_at": self.finished_at, "files_scanned": self.files_scanned,
            "commits_scanned": self.commits_scanned, "summary": self.summary(),
            "remediation_plan": remediation_plan(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }
