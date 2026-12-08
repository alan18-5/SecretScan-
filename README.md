# SecretScan

Find leaked secrets in source code **and in the full Git history**, score the risk, and tell the developer exactly how to fix it. Runs as a CLI, a Git pre-commit hook, a GitHub Action, or a web app.

```
$ secretscan scan . --history
[CRITICAL]  91  aws-access-key-id    config.py:1  AKIA************  commit 327c0d13 (history only)
1 finding(s) | risk 91/100 (grade F) | 1 files, 2 commits scanned
```

The key above was deleted in the next commit, so a normal file scan reports nothing. SecretScan still finds it, because anyone who cloned the repo can too.

## Features

| Requirement | How it works |
|---|---|
| API keys, tokens, passwords, private keys | 20 built-in rules (AWS, GitHub, GitLab, Slack, Stripe, Google, OpenAI, Anthropic, SendGrid, JWT, DB URLs, PEM keys, hard-coded passwords, `.env` secrets) |
| Entire Git history | `git log -p -U0` streamed through GitPython; only *added* lines are scanned, so cost is proportional to the diff size, not commits x files |
| Regex + entropy + custom rules | Provider regexes, a Shannon-entropy detector with length-aware thresholds, and YAML rules in `.secretscan.yml` |
| Severity + risk score | Severity sets a base score (0-100). Context adjusts it: still in HEAD, `.env`/`.pem` paths, test/doc paths, entropy. Repo-level grade A-F |
| Reports + remediation | JSON, Markdown, HTML, and **SARIF** (shows up in GitHub's Security tab). Ordered remediation plan: rotate, purge history, move to a secrets manager |
| Pre-commit / GitHub Action | `secretscan install-hook`, `.pre-commit-hooks.yaml`, and a composite `action.yml` |
| Web app | FastAPI + React + SQLite/PostgreSQL, Docker Compose |

## Quick start

```bash
pip install -e ".[api,dev]"

secretscan scan .                          # current files
secretscan scan . --history                # every commit on every branch
secretscan scan https://github.com/o/r     # clone to a temp dir, scan, delete
secretscan scan . --format html -o report.html
secretscan install-hook                    # block commits that contain secrets
```

Exit code is `1` when a finding meets `--fail-on` (default `medium`), so it works in CI.

### Web app

```bash
# backend (SQLite)                         # frontend (dev server proxies /api)
uvicorn secretscan.api.main:app --reload   cd frontend && npm install && npm run dev
# or everything with PostgreSQL:
docker compose up --build                  # http://localhost:8000
```

### GitHub Action

```yaml
- uses: actions/checkout@v4
  with: { fetch-depth: 0 }          # needed for history scanning
- uses: your-user/secretscan@v1
  with: { fail-on: high }
```

### pre-commit framework

```yaml
repos:
  - repo: https://github.com/your-user/secretscan
    rev: v0.1.0
    hooks: [{ id: secretscan }]
```

## Configuration

See [`.secretscan.example.yml`](.secretscan.example.yml) for custom rules and allowlists. Suppress a single line with `secretscan:ignore` in a comment.

## Architecture

```
            +-----------+   +-----------+   +--------------+
 CLI / hook | scanner   |<--| rules.py  |   | entropy.py   |
 Action ----|  .scan_line|<--| config.py |   +--------------+
 API -------+-----+-----+
                  |  Finding
        +---------+----------+
        | gitscan.py          |   git log -p stream -> added lines -> scanner
        | scoring.py          |   severity + context -> 0-100, grade, plan
        | report.py           |   json | md | html | sarif
        +---------------------+
              FastAPI (api/) -> SQLAlchemy -> SQLite | PostgreSQL  <- React UI
```

## Security design decisions

SecretScan handles sensitive data, so it is built defensively:

- **Raw secrets are never stored or returned.** Findings keep a masked preview and a SHA-256 fingerprint (used for de-duplication and allowlisting).
- **SSRF guard** on repository URLs: https only, no embedded credentials, host must not resolve to a private/loopback/link-local address. Local path scanning is off unless `SECRETSCAN_ALLOW_LOCAL=1`.
- **Zip uploads are read in memory**, never extracted (no zip-slip), with entry-count and bounded-read limits (zip bombs).
- **Argument-injection safe:** branch names are validated and URLs must start with `https://`.
- **Report XSS:** HTML output is escaped and served with a restrictive `Content-Security-Policy`.
- **Optional access tokens** are used for the clone only, scrubbed from error messages, and never persisted.
- **GitHub Action inputs** are passed through environment variables, not interpolated into shell.

## Known limitations

- A moved or renamed file is reported as "history only" because fingerprints include the path.
- Entropy detection is heuristic; tune it with the allowlist or `--no-entropy`.
- Merge-commit-only changes are covered by the working-tree scan, not the history scan.
- A leaked secret must be **rotated**; deleting it from history alone is not enough.

## Roadmap ideas

Secret *validation* (check whether a key is still live, safely), baseline files for legacy repos, GitHub App / webhook mode with PR comments, async job queue (Celery/RQ) for very large repos, auth + multi-user projects.

## Tests

```bash
pytest -q     # 16 tests: rules, entropy, history, staged diffs, zip safety, scoring, reports, API
```
