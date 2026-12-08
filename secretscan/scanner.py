"""Core scanning engine: lines -> findings. Used by the CLI, hooks, history scan and API."""
from __future__ import annotations

import fnmatch
import hashlib
import io
import os
import zipfile
from pathlib import Path

from .config import Config
from .entropy import high_entropy_tokens, shannon
from .models import Finding, ScanResult
from .rules import KNOWN_FAKE, is_placeholder

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
             "dist", "build", ".next", "target"}
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "cargo.lock",
              "go.sum", "composer.lock", "pipfile.lock"}
SKIP_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".pdf", ".zip", ".gz", ".tar",
                 ".woff", ".woff2", ".ttf", ".mp3", ".mp4", ".so", ".dll", ".exe", ".pyc", ".class",
                 ".jar", ".min.js", ".map")
IGNORE_MARKER = "secretscan:ignore"
MAX_LINE = 4000

ZIP_MAX_ENTRIES = 2000
ZIP_MAX_MEMBER = 2_000_000
ZIP_MAX_TOTAL = 50_000_000


def mask(secret: str) -> str:
    if len(secret) < 12:
        return "*" * len(secret)
    return secret[:4] + "*" * min(len(secret) - 4, 12)


def fingerprint(rule_id: str, secret: str, path: str) -> str:
    return hashlib.sha256(f"{rule_id}|{secret}|{path}".encode()).hexdigest()[:16]


class Scanner:
    def __init__(self, config: Config | None = None):
        self.config = config or Config.default()

    # ---- filtering -------------------------------------------------------
    def path_ignored(self, path: str) -> bool:
        parts = path.replace("\\", "/").split("/")
        if any(p in SKIP_DIRS for p in parts[:-1]):
            return True
        name = parts[-1].lower()
        if name in SKIP_NAMES or name.endswith(SKIP_SUFFIXES):
            return True
        return any(fnmatch.fnmatch(path, g) for g in self.config.allow_paths)

    def _line_allowed(self, line: str) -> bool:
        return any(rx.search(line) for rx in self.config.allow_regexes)

    # ---- line / text -----------------------------------------------------
    def scan_line(self, line: str, path: str, lineno: int) -> list[Finding]:
        if IGNORE_MARKER in line or self._line_allowed(line):
            return []
        line = line[:MAX_LINE]
        low = line.lower()
        out: list[Finding] = []
        spans: list[tuple[int, int]] = []

        def add(rule_id, name, severity, remediation, span, secret, ent):
            fp = fingerprint(rule_id, secret, path)
            if fp in self.config.allow_fingerprints:
                return
            masked = mask(secret)
            snippet = (line[:span[0]] + masked + line[span[1]:]).strip()[:200]
            spans.append(span)
            out.append(Finding(rule_id=rule_id, rule_name=name, severity=severity, path=path,
                               line=lineno, secret_masked=masked, snippet=snippet, fingerprint=fp,
                               entropy=round(ent, 2), remediation=remediation))

        for rule in self.config.rules:
            if rule.keywords and not any(k in low for k in rule.keywords):
                continue
            for m in rule.pattern.finditer(line):
                secret = m.group(rule.group)
                if not secret or secret in KNOWN_FAKE:
                    continue
                if rule.generic and is_placeholder(secret):
                    continue
                span = m.span(rule.group)
                if rule.generic and any(span[0] < b and a < span[1] for a, b in spans):
                    continue  # a specific rule already reported this value; don't double-count
                ent = shannon(secret)
                if ent < rule.min_entropy:
                    continue
                add(rule.id, rule.name, rule.severity, rule.remediation, span, secret, ent)

        if self.config.entropy and len(line) <= 1000:
            for s, e, tok, ent in high_entropy_tokens(line):
                if tok in KNOWN_FAKE or any(s < b and a < e for a, b in spans):
                    continue
                add("high-entropy-string", "High-entropy string", "medium",
                    "This looks like a randomly generated value. If it is a credential, rotate it and move it "
                    "to a secrets manager; if it is not, add it to the allowlist in .secretscan.yml.",
                    (s, e), tok, ent)
        return out

    def scan_text(self, text: str, path: str) -> list[Finding]:
        found: list[Finding] = []
        for i, line in enumerate(text.splitlines(), 1):
            found.extend(self.scan_line(line, path, i))
        return found

    def scan_bytes(self, data: bytes, path: str) -> list[Finding]:
        if len(data) > self.config.max_file_bytes or b"\0" in data[:8000]:
            return []
        return self.scan_text(data.decode("utf-8", "replace"), path)

    # ---- files / directories ---------------------------------------------
    def scan_dir(self, root: str | Path) -> ScanResult:
        root = Path(root).resolve()
        result = ScanResult(target=str(root), kind="path")
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                full = Path(dirpath) / name
                rel = full.relative_to(root).as_posix()
                if full.is_symlink() or self.path_ignored(rel):
                    continue
                try:
                    if full.stat().st_size > self.config.max_file_bytes:
                        continue
                    data = full.read_bytes()
                except OSError:
                    continue
                result.files_scanned += 1
                result.findings.extend(self.scan_bytes(data, rel))
        return result.finish()


def _safe_name(name: str) -> str:
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    return "/".join(parts) or "upload"


def scan_upload(files: list[tuple[str, bytes]], scanner: Scanner) -> ScanResult:
    """Scan uploaded files; .zip archives are read in memory (never extracted to disk)."""
    result = ScanResult(target=", ".join(_safe_name(n) for n, _ in files)[:200], kind="upload")
    for name, data in files:
        name = _safe_name(name)
        if zipfile.is_zipfile(io.BytesIO(data)):
            _scan_zip(data, name, scanner, result)
        elif not scanner.path_ignored(name):
            result.files_scanned += 1
            result.findings.extend(scanner.scan_bytes(data, name))
    return result.finish()


def _scan_zip(data: bytes, archive: str, scanner: Scanner, result: ScanResult) -> None:
    total = 0
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist()[:ZIP_MAX_ENTRIES]:
            path = _safe_name(info.filename)
            if info.is_dir() or scanner.path_ignored(path) or info.file_size > ZIP_MAX_MEMBER:
                continue
            with zf.open(info) as fh:  # bounded read guards against forged sizes (zip bombs)
                blob = fh.read(ZIP_MAX_MEMBER + 1)
            total += len(blob)
            if len(blob) > ZIP_MAX_MEMBER or total > ZIP_MAX_TOTAL:
                break
            result.files_scanned += 1
            result.findings.extend(scanner.scan_bytes(blob, f"{archive}:{path}"))
