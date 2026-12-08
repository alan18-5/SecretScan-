"""Command line interface: scan, scan-staged, install-hook, rules."""
from __future__ import annotations

import argparse
import os
import stat
import sys
from pathlib import Path

from . import __version__
from .config import Config
from .gitscan import scan_repo, scan_staged
from .models import ScanResult
from .report import RENDERERS, render
from .rules import SEVERITIES, SEVERITY_RANK, rule_catalog
from .scanner import Scanner

COLOR = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[34m"}
RESET = "\033[0m"
HOOK = """#!/bin/sh
# Installed by `secretscan install-hook`
if ! command -v secretscan >/dev/null 2>&1; then
  echo "secretscan not found on PATH; skipping secret scan" >&2
  exit 0
fi
exec secretscan scan-staged --fail-on medium
"""


def _print_table(result: ScanResult, use_color: bool) -> None:
    s = result.summary()
    for f in result.findings:
        tag = f"[{f.severity.upper()}]"
        tag = f"{COLOR[f.severity]}{tag}{RESET}" if use_color else tag
        where = "" if f.is_current else " (history only)"
        commit = f"  commit {f.commit[:8]}" if f.commit else ""
        print(f"{tag} {f.risk_score:>3}  {f.rule_id:<26} {f.path}:{f.line}  {f.secret_masked}{commit}{where}")
    print(f"\n{s['total']} finding(s) | risk {s['risk_score']}/100 (grade {s['grade']}) | "
          f"{result.files_scanned} files, {result.commits_scanned} commits scanned", file=sys.stderr)


def _emit(result: ScanResult, fmt: str, output: str | None) -> None:
    if fmt == "table" and not output:
        _print_table(result, sys.stdout.isatty())
        return
    text = render(result, "md" if fmt == "table" else fmt)
    if output:
        Path(output).write_text(text, encoding="utf-8")
        print(f"Report written to {output}", file=sys.stderr)
    else:
        print(text)


def _exit_code(result: ScanResult, fail_on: str) -> int:
    if fail_on == "never":
        return 0
    limit = SEVERITY_RANK[fail_on]
    return 1 if any(SEVERITY_RANK[f.severity] >= limit for f in result.findings) else 0


def _scanner(args, root: str) -> Scanner:
    cfg = Config.load(args.config) if args.config else Config.discover(root)
    if args.no_entropy:
        cfg.entropy = False
    return Scanner(cfg)


def cmd_scan(args) -> int:
    scanner = _scanner(args, args.target if not args.target.startswith("https://") else ".")
    is_url = args.target.startswith("https://")
    if is_url or args.history:
        result = scan_repo(args.target, scanner, history=True, branch=args.branch,
                           max_commits=args.max_commits, token=os.getenv("SECRETSCAN_TOKEN"))
    else:
        result = scanner.scan_dir(args.target)
    _emit(result, args.format, args.output)
    return _exit_code(result, args.fail_on)


def cmd_staged(args) -> int:
    result = scan_staged(_scanner(args, "."))
    if result.findings:
        _print_table(result, sys.stdout.isatty())
        print("\nCommit blocked. Remove the secret and rotate it if it was ever pushed.\n"
              "False positive? Add `secretscan:ignore` to the line or use .secretscan.yml.", file=sys.stderr)
    return _exit_code(result, args.fail_on)


def cmd_install_hook(args) -> int:
    git_dir = Path(args.repo) / ".git"
    if not git_dir.is_dir():
        print(f"{args.repo} is not a Git repository root", file=sys.stderr)
        return 2
    hook = git_dir / "hooks" / "pre-commit"
    if hook.exists() and not args.force:
        print(f"{hook} already exists (use --force to overwrite)", file=sys.stderr)
        return 2
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(HOOK)
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Installed pre-commit hook at {hook}")
    return 0


def cmd_rules(_args) -> int:
    for r in rule_catalog():
        print(f"{r['severity']:<9} {r['id']:<28} {r['name']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secretscan", description="Find leaked secrets in code and Git history.")
    p.add_argument("--version", action="version", version=f"secretscan {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--config", help="path to .secretscan.yml (default: auto-discover)")
        sp.add_argument("--no-entropy", action="store_true", help="disable entropy detection")
        sp.add_argument("--fail-on", choices=[*SEVERITIES, "never"], default="medium",
                        help="exit 1 if a finding at or above this severity exists")

    s = sub.add_parser("scan", help="scan a directory, local repo or https repo URL")
    s.add_argument("target", nargs="?", default=".")
    s.add_argument("--history", action="store_true", help="scan the full Git history (target must be a repo)")
    s.add_argument("--branch")
    s.add_argument("--max-commits", type=int)
    s.add_argument("--format", choices=["table", *RENDERERS], default="table")
    s.add_argument("-o", "--output")
    common(s)
    s.set_defaults(func=cmd_scan)

    st = sub.add_parser("scan-staged", help="scan staged changes (for pre-commit)")
    common(st)
    st.set_defaults(func=cmd_staged)

    ih = sub.add_parser("install-hook", help="install a Git pre-commit hook")
    ih.add_argument("--repo", default=".")
    ih.add_argument("--force", action="store_true")
    ih.set_defaults(func=cmd_install_hook)

    r = sub.add_parser("rules", help="list built-in rules")
    r.set_defaults(func=cmd_rules)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:  # surface a clean error instead of a traceback
        print(f"secretscan: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
