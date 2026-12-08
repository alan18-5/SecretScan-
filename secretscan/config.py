"""Scanner configuration, optionally loaded from .secretscan.yml."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .rules import BUILTIN_RULES, ROTATE, SEVERITIES, Rule

CONFIG_NAMES = (".secretscan.yml", ".secretscan.yaml")


@dataclass
class Config:
    rules: list[Rule] = field(default_factory=lambda: list(BUILTIN_RULES))
    entropy: bool = True
    allow_paths: list[str] = field(default_factory=list)
    allow_regexes: list[re.Pattern] = field(default_factory=list)
    allow_fingerprints: set[str] = field(default_factory=set)
    max_file_bytes: int = 1_000_000

    @classmethod
    def default(cls) -> "Config":
        return cls()

    @classmethod
    def load(cls, path: str | Path) -> "Config":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        cfg = cls(entropy=bool(data.get("entropy", True)))
        for raw in data.get("rules", []):
            sev = raw.get("severity", "medium")
            if sev not in SEVERITIES:
                raise ValueError(f"rule {raw.get('id')!r}: severity must be one of {SEVERITIES}")
            rx = re.compile(raw["regex"])
            cfg.rules.append(Rule(
                id=raw["id"], name=raw.get("name", raw["id"]), pattern=rx, severity=sev,
                remediation=raw.get("remediation", ROTATE),
                keywords=tuple(k.lower() for k in raw.get("keywords", [])),
                group=1 if rx.groups else 0, min_entropy=float(raw.get("min_entropy", 0.0))))
        allow = data.get("allowlist", {}) or {}
        cfg.allow_paths = list(allow.get("paths", []))
        cfg.allow_regexes = [re.compile(r) for r in allow.get("regexes", [])]
        cfg.allow_fingerprints = set(allow.get("fingerprints", []))
        return cfg

    @classmethod
    def discover(cls, root: str | Path) -> "Config":
        for name in CONFIG_NAMES:
            candidate = Path(root) / name
            if candidate.is_file():
                return cls.load(candidate)
        return cls.default()
