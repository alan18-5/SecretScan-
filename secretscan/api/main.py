"""FastAPI backend: start scans, store results, serve reports and the React UI."""
from __future__ import annotations

import ipaddress
import os
import re
import socket
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from fastapi import BackgroundTasks, Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import __version__
from ..config import Config
from ..gitscan import scan_repo
from ..models import Finding, ScanResult
from ..report import RENDERERS, render
from ..rules import rule_catalog
from ..scanner import Scanner, scan_upload
from ..scoring import remediation_plan
from .db import FindingRow, ScanRow, SessionLocal, init_db

MAX_FILE = 5_000_000
MAX_TOTAL = 25_000_000
ALLOW_LOCAL = os.getenv("SECRETSCAN_ALLOW_LOCAL") == "1"  # off by default: the API must not read server paths
MEDIA = {"json": "application/json", "md": "text/markdown", "html": "text/html",
         "sarif": "application/sarif+json"}

init_db()
app = FastAPI(title="SecretScan", version=__version__)
app.add_middleware(CORSMiddleware, allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:5173").split(","),
                   allow_methods=["*"], allow_headers=["*"])


def get_db():
    with SessionLocal() as db:
        yield db


class RepoScanRequest(BaseModel):
    url: str = Field(min_length=8, max_length=300)
    history: bool = True
    branch: str | None = Field(default=None, max_length=100, pattern=r"^[\w./][\w./-]*$")
    max_commits: int | None = Field(default=None, ge=1, le=100_000)
    token: str | None = Field(default=None, max_length=200, repr=False)  # used once, never stored


# ---- helpers --------------------------------------------------------------
def _assert_public_https(url: str) -> None:
    """Basic SSRF guard: https only, and the host must not resolve to a private/loopback address."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise HTTPException(400, "Use a plain https:// repository URL (credentials go in the token field).")
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443)
    except socket.gaierror:
        raise HTTPException(400, "Could not resolve the repository host.")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            raise HTTPException(400, "Repository host must be publicly reachable.")


def _save(db: Session, row: ScanRow, result: ScanResult) -> None:
    row.status, row.finished_at = "completed", datetime.now(timezone.utc)
    s = result.summary()
    row.summary, row.risk_score, row.grade = s, s["risk_score"], s["grade"]
    row.files_scanned, row.commits_scanned = result.files_scanned, result.commits_scanned
    row.findings = [FindingRow(**f.to_dict()) for f in result.findings]
    db.commit()


def _result_from_row(row: ScanRow) -> ScanResult:
    fields = Finding.__dataclass_fields__
    findings = [Finding(**{k: getattr(f, k) for k in fields}) for f in row.findings]
    return ScanResult(target=row.target, kind=row.kind, findings=findings, files_scanned=row.files_scanned,
                      commits_scanned=row.commits_scanned, started_at=row.created_at.isoformat(),
                      finished_at=row.finished_at.isoformat() if row.finished_at else None)


def _scan_out(row: ScanRow, detail: bool = False) -> dict:
    out = {"id": row.id, "target": row.target, "kind": row.kind, "status": row.status,
           "created_at": row.created_at.isoformat(), "risk_score": row.risk_score, "grade": row.grade,
           "files_scanned": row.files_scanned, "commits_scanned": row.commits_scanned,
           "summary": row.summary or {}, "error": row.error}
    if detail:
        result = _result_from_row(row)
        out["findings"] = [f.to_dict() for f in result.findings]
        out["remediation_plan"] = remediation_plan(result.findings)
    return out


def _run_repo_scan(scan_id: int, req: dict) -> None:
    with SessionLocal() as db:
        row = db.get(ScanRow, scan_id)
        row.status = "running"
        db.commit()
        try:
            result = scan_repo(req["url"], Scanner(Config.default()), history=req["history"],
                               branch=req["branch"], max_commits=req["max_commits"], token=req["token"])
            _save(db, row, result)
        except Exception as exc:
            msg = str(exc)
            if req["token"]:
                msg = msg.replace(req["token"], "***")  # never leak the token into the DB or API
            row.status, row.error = "failed", msg[:500]
            row.finished_at = datetime.now(timezone.utc)
            db.commit()


# ---- routes ---------------------------------------------------------------
@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__}


@app.get("/api/rules")
def rules():
    return rule_catalog()


@app.post("/api/scans/repo", status_code=202)
def create_repo_scan(req: RepoScanRequest, tasks: BackgroundTasks, db: Session = Depends(get_db)):
    is_local = ALLOW_LOCAL and not req.url.startswith("https://") and Path(req.url).is_dir()
    if not is_local:
        _assert_public_https(req.url)
    row = ScanRow(target=req.url, kind="repo")
    db.add(row)
    db.commit()
    tasks.add_task(_run_repo_scan, row.id, req.model_dump())
    return _scan_out(row)


@app.post("/api/scans/upload")
async def create_upload_scan(files: list[UploadFile] = File(...), db: Session = Depends(get_db)):
    blobs, total = [], 0
    for f in files:
        data = await f.read(MAX_FILE + 1)
        total += len(data)
        if len(data) > MAX_FILE or total > MAX_TOTAL:
            raise HTTPException(413, "Upload too large (5 MB per file, 25 MB total).")
        blobs.append((f.filename or "upload", data))
    result = scan_upload(blobs, Scanner(Config.default()))
    row = ScanRow(target=result.target, kind="upload", status="running")
    db.add(row)
    _save(db, row, result)
    return _scan_out(row)


@app.get("/api/scans")
def list_scans(db: Session = Depends(get_db)):
    rows = db.scalars(select(ScanRow).order_by(ScanRow.id.desc()).limit(50)).all()
    return [_scan_out(r) for r in rows]


def _get_or_404(db: Session, scan_id: int) -> ScanRow:
    row = db.get(ScanRow, scan_id)
    if not row:
        raise HTTPException(404, "Scan not found")
    return row


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    return _scan_out(_get_or_404(db, scan_id), detail=True)


@app.get("/api/scans/{scan_id}/report")
def get_report(scan_id: int, format: str = "md", db: Session = Depends(get_db)):
    if format not in RENDERERS:
        raise HTTPException(400, f"format must be one of {sorted(RENDERERS)}")
    row = _get_or_404(db, scan_id)
    headers = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
               "X-Content-Type-Options": "nosniff"}
    return Response(render(_result_from_row(row), format), media_type=MEDIA[format], headers=headers)


@app.delete("/api/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    db.delete(_get_or_404(db, scan_id))
    db.commit()


_dist = Path(os.getenv("SECRETSCAN_FRONTEND_DIR", "frontend/dist"))
if _dist.is_dir():  # present inside the Docker image
    app.mount("/", StaticFiles(directory=_dist, html=True), name="web")
