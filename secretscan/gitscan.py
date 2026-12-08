"""Git history scanning with GitPython.

Instead of checking out every commit, we stream `git log -p -U0` once and scan only the lines
each commit *added*. That finds secrets that were committed and later deleted.
"""
from __future__ import annotations

import re
import shutil
import sys
import tempfile
from collections.abc import Iterable, Iterator
from pathlib import Path

from git import Repo

from .models import Finding, ScanResult
from .scanner import Scanner

MARK = "\x1e"
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
MAX_DIFF_LINE = 5000


def iter_added_lines(stream: Iterable[str]) -> Iterator[tuple[dict, str, int, str]]:
    """Parse unified-diff output. Yields (commit_meta, path, line_number, text) for added lines."""
    meta: dict = {}
    path: str | None = None
    lineno = 0
    in_header = False
    for raw in stream:
        line = raw.rstrip("\n")
        if line.startswith(MARK):  # commit marker from --format
            hexsha, rest = line[1:].split("|", 1)
            author, date = rest.rsplit("|", 1)
            meta = {"commit": hexsha, "author": author, "date": date}
            path, in_header = None, False
            continue
        if line.startswith("diff --git"):
            in_header, path = True, None
            continue
        if in_header:
            if line.startswith("+++ "):
                target = line[4:]
                path = None if target == "/dev/null" else (target[2:] if target.startswith("b/") else target)
            elif HUNK.match(line):
                in_header = False
                lineno = int(HUNK.match(line).group(1))
            continue
        m = HUNK.match(line)
        if m:
            lineno = int(m.group(1))
        elif path and line.startswith("+") and len(line) <= MAX_DIFF_LINE:
            yield meta, path, lineno, line[1:]
            lineno += 1


def _stream(proc) -> Iterator[str]:
    for raw in proc.stdout:
        yield raw.decode("utf-8", "replace")
    proc.wait()


def scan_history(scanner: Scanner, repo: Repo, *, branch: str | None = None,
                 max_commits: int | None = None, since: str | None = None) -> ScanResult:
    result = ScanResult(target=repo.working_tree_dir or repo.git_dir, kind="repo")
    args = ["--reverse", "--no-merges", "-p", "-U0", "--no-color", "--no-ext-diff",
            "--diff-filter=AM", f"--format={MARK}%H|%an|%aI"]
    args.append(branch if branch else "--all")
    if max_commits:
        args += ["-n", str(max_commits)]
    if since:
        args.append(f"--since={since}")

    commits: set[str] = set()
    seen: dict[str, Finding] = {}
    for meta, path, lineno, text in iter_added_lines(_stream(repo.git.log(*args, as_process=True))):
        commits.add(meta["commit"])
        if scanner.path_ignored(path):
            continue
        for f in scanner.scan_line(text, path, lineno):
            if f.fingerprint not in seen:  # --reverse => first sighting is the introducing commit
                f.commit, f.author, f.date = meta["commit"], meta["author"], meta["date"]
                seen[f.fingerprint] = f
    result.commits_scanned = len(commits)
    result.findings = list(seen.values())
    return result


def scan_repo(source: str, scanner: Scanner, *, history: bool = True, branch: str | None = None,
              max_commits: int | None = None, since: str | None = None,
              token: str | None = None) -> ScanResult:
    """Scan a local repo path or an https clone URL. Clones into a temp dir that is always removed."""
    tmp: str | None = None
    repo: Repo | None = None
    try:
        if source.startswith("https://"):
            tmp = tempfile.mkdtemp(prefix="secretscan-")
            url = source.replace("https://", f"https://x-access-token:{token}@", 1) if token else source
            clone_kwargs: dict = {"env": {"GIT_TERMINAL_PROMPT": "0"}, "multi_options": ["--no-tags"]}
            if sys.platform != "win32":
                clone_kwargs["kill_after_timeout"] = 300
            repo = Repo.clone_from(url, tmp, **clone_kwargs)
        else:
            repo = Repo(source)
        workdir = repo.working_tree_dir
        current = scanner.scan_dir(workdir)  # working tree == HEAD for a fresh clone
        if not history:
            current.target, current.kind = source, "repo"
            return current
        result = scan_history(scanner, repo, branch=branch, max_commits=max_commits, since=since)
        result.target = source
        live = {f.fingerprint for f in current.findings}
        merged = {f.fingerprint: f for f in result.findings}
        for fp, f in merged.items():
            f.is_current = fp in live
        for f in current.findings:  # e.g. introduced inside a merge commit
            merged.setdefault(f.fingerprint, f)
        result.findings = list(merged.values())
        result.files_scanned = current.files_scanned
        return result.finish()
    finally:
        if repo is not None:
            repo.close()
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def scan_staged(scanner: Scanner, repo_path: str = ".") -> ScanResult:
    """Scan only what is about to be committed (used by the pre-commit hook)."""
    repo = Repo(repo_path, search_parent_directories=True)
    proc = repo.git.diff("--cached", "-U0", "--no-color", "--no-ext-diff", "--diff-filter=ACM",
                         as_process=True)
    result = ScanResult(target=str(Path(repo.working_tree_dir)), kind="staged")
    files: set[str] = set()
    for _, path, lineno, text in iter_added_lines(_stream(proc)):
        if scanner.path_ignored(path):
            continue
        files.add(path)
        result.findings.extend(scanner.scan_line(text, path, lineno))
    result.files_scanned = len(files)
    return result.finish()
