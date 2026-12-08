import { useCallback, useEffect, useState } from "react";

async function handle(r) {
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    const detail = Array.isArray(body.detail) ? "Check the form values and try again." : body.detail;
    throw new Error(detail || `Request failed (${r.status})`);
  }
  return r.status === 204 ? null : r.json();
}
const api = {
  list: () => fetch("/api/scans").then(handle),
  get: (id) => fetch(`/api/scans/${id}`).then(handle),
  repo: (body) =>
    fetch("/api/scans/repo", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then(handle),
  upload: (files) => {
    const fd = new FormData();
    files.forEach((f) => fd.append("files", f));
    return fetch("/api/scans/upload", { method: "POST", body: fd }).then(handle);
  },
  remove: (id) => fetch(`/api/scans/${id}`, { method: "DELETE" }).then(handle),
};

const SEVERITIES = ["critical", "high", "medium", "low"];
const label = (s) => s[0].toUpperCase() + s.slice(1);

function Redacted({ value }) {
  const shown = value.replace(/\*+$/, "");
  const hidden = value.length - shown.length;
  return (
    <code className="val" title="The full value is never stored">
      {shown}
      {hidden > 0 && <span className="bar" style={{ width: `${Math.min(hidden, 14) * 0.62}em` }} />}
    </code>
  );
}

function NewScan({ onCreated }) {
  const [mode, setMode] = useState("repo");
  const [url, setUrl] = useState("");
  const [token, setToken] = useState("");
  const [files, setFiles] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const scan = mode === "repo" ? await api.repo({ url: url.trim(), history: true, token: token || null }) : await api.upload(files);
      onCreated(scan);
      setUrl("");
      setToken("");
      setFiles([]);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const ready = mode === "repo" ? url.trim().startsWith("https://") : files.length > 0;
  return (
    <form className="panel" onSubmit={submit}>
      <div className="tabs" role="tablist">
        {[["repo", "Repository"], ["upload", "Upload files"]].map(([k, t]) => (
          <button type="button" role="tab" aria-selected={mode === k} key={k} onClick={() => setMode(k)}>{t}</button>
        ))}
      </div>
      {mode === "repo" ? (
        <>
          <label>Repository URL
            <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://github.com/owner/repo" />
          </label>
          <label>Access token for private repos (optional)
            <input type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" />
          </label>
          <p className="hint">Scans every commit on every branch, including secrets that were later deleted.</p>
        </>
      ) : (
        <>
          <label>Files or a .zip archive
            <input type="file" multiple onChange={(e) => setFiles([...e.target.files])} />
          </label>
          <p className="hint">Archives are read in memory and never extracted to disk.</p>
        </>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      <button className="primary" disabled={!ready || busy}>{busy ? "Scanning…" : "Start scan"}</button>
    </form>
  );
}

function ScanList({ scans, selected, onSelect }) {
  if (!scans.length) return <p className="empty">No scans yet. Scan a repository or upload files to begin.</p>;
  return (
    <ul className="scans">
      {scans.map((s) => (
        <li key={s.id}>
          <button className={s.id === selected ? "active" : ""} onClick={() => onSelect(s.id)}>
            <span className="target">{s.target}</span>
            <span className="meta">
              {s.status === "completed" ? `${s.summary.total} finding${s.summary.total === 1 ? "" : "s"} · grade ${s.grade}` : s.status}
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}

function Finding({ f }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <tr className="row" onClick={() => setOpen(!open)} tabIndex={0} onKeyDown={(e) => e.key === "Enter" && setOpen(!open)} aria-expanded={open}>
        <td><span className={`sev ${f.severity}`}>{label(f.severity)}</span></td>
        <td>{f.rule_name}{!f.is_current && <span className="badge">In history only</span>}</td>
        <td><code>{f.path}:{f.line}</code></td>
        <td><Redacted value={f.secret_masked} /></td>
        <td className="num">{f.risk_score}</td>
      </tr>
      {open && (
        <tr className="detail"><td colSpan={5}>
          <p><b>Code:</b> <code>{f.snippet}</code></p>
          {f.commit && <p><b>Introduced:</b> <code>{f.commit.slice(0, 8)}</code> by {f.author} on {new Date(f.date).toLocaleDateString()}</p>}
          <p><b>How to fix:</b> {f.remediation}</p>
        </td></tr>
      )}
    </>
  );
}

function ScanDetail({ scan }) {
  const [filter, setFilter] = useState("all");
  if (scan.status === "queued" || scan.status === "running")
    return <p className="empty">Scanning {scan.target}… large histories can take a minute.</p>;
  if (scan.status === "failed")
    return <p className="error">Scan failed: {scan.error || "unknown error"}</p>;
  const sev = scan.summary.by_severity;
  const findings = (scan.findings || []).filter((f) => filter === "all" || f.severity === filter);
  return (
    <section>
      <header className="head">
        <div>
          <h2>{scan.target}</h2>
          <p className="hint">{scan.files_scanned} files{scan.commits_scanned ? ` · ${scan.commits_scanned} commits` : ""} scanned</p>
        </div>
        <div className={`score g${scan.grade}`} aria-label={`Risk score ${scan.risk_score} out of 100, grade ${scan.grade}`}>
          <b>{scan.risk_score}</b><span>Grade {scan.grade}</span>
        </div>
      </header>
      <div className="dist" role="img" aria-label="Findings by severity">
        {SEVERITIES.map((s) => sev[s] > 0 && <i key={s} className={s} style={{ flex: sev[s] }} title={`${sev[s]} ${s}`} />)}
      </div>
      <div className="filters">
        {["all", ...SEVERITIES].map((s) => (
          <button key={s} className={filter === s ? "on" : ""} onClick={() => setFilter(s)}>
            {label(s)}{s !== "all" && ` ${sev[s]}`}
          </button>
        ))}
        <span className="grow" />
        {["md", "html", "json", "sarif"].map((f) => (
          <a key={f} href={`/api/scans/${scan.id}/report?format=${f}`} target="_blank" rel="noreferrer">Download .{f}</a>
        ))}
      </div>
      {findings.length ? (
        <table>
          <thead><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Value</th><th className="num">Risk</th></tr></thead>
          <tbody>{findings.map((f) => <Finding key={f.id ?? f.fingerprint} f={f} />)}</tbody>
        </table>
      ) : <p className="empty">No findings match this filter.</p>}
      <h3>What to do next</h3>
      <ol className="plan">{scan.remediation_plan.map((s, i) => <li key={i}>{s}</li>)}</ol>
    </section>
  );
}

export default function App() {
  const [scans, setScans] = useState([]);
  const [selected, setSelected] = useState(null);
  const [detail, setDetail] = useState(null);

  const refresh = useCallback(async () => {
    const list = await api.list().catch(() => []);
    setScans(list);
    return list;
  }, []);

  useEffect(() => { refresh(); }, [refresh]);
  useEffect(() => {
    if (selected == null) return setDetail(null);
    let alive = true;
    const load = async () => {
      const d = await api.get(selected).catch(() => null);
      if (alive) setDetail(d);
      if (alive && d && (d.status === "queued" || d.status === "running")) { setTimeout(load, 2000); refresh(); }
      else refresh();
    };
    load();
    return () => { alive = false; };
  }, [selected, refresh]);

  const created = (scan) => { setSelected(scan.id); refresh(); };
  const remove = async () => { await api.remove(selected); setSelected(null); refresh(); };

  return (
    <div className="shell">
      <aside>
        <h1>SecretScan</h1>
        <NewScan onCreated={created} />
        <h3>Recent scans</h3>
        <ScanList scans={scans} selected={selected} onSelect={setSelected} />
      </aside>
      <main>
        {detail ? (
          <>
            <ScanDetail scan={detail} />
            <button className="link danger" onClick={remove}>Delete this scan</button>
          </>
        ) : <p className="empty big">Select a scan to see what leaked, where it was introduced, and how to fix it.</p>}
      </main>
    </div>
  );
}
