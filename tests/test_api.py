import io
import zipfile

from fastapi.testclient import TestClient

from secretscan.api.main import app

GH = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5"
client = TestClient(app)


def test_upload_scan_and_report():
    r = client.post("/api/scans/upload", files=[("files", ("a.env", f"API_TOKEN={GH}\n".encode()))])
    assert r.status_code == 200
    scan = r.json()
    assert scan["status"] == "completed" and scan["summary"]["total"] >= 1
    detail = client.get(f"/api/scans/{scan['id']}").json()
    assert detail["findings"][0]["rule_id"] == "github-pat" and GH not in str(detail)
    for fmt in ("json", "md", "html", "sarif"):
        assert client.get(f"/api/scans/{scan['id']}/report?format={fmt}").status_code == 200
    assert client.delete(f"/api/scans/{scan['id']}").status_code == 204
    assert client.get(f"/api/scans/{scan['id']}").status_code == 404


def test_repo_scan_rejects_unsafe_urls():
    for url in ("http://github.com/a/b", "https://localhost/a/b", "https://127.0.0.1/x", "file:///etc"):
        assert client.post("/api/scans/repo", json={"url": url}).status_code in (400, 422)
    assert client.post("/api/scans/repo", json={"url": "https://github.com/a/b", "branch": "--upload-pack=x"}).status_code == 422
