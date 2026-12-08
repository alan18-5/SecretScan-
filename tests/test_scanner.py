import subprocess

from git import Repo

from secretscan.config import Config
from secretscan.gitscan import scan_repo, scan_staged
from secretscan.scanner import Scanner, scan_upload

# Fake credentials are assembled at runtime so this file never trips secret scanners itself.
AWS = "AKIA" + "QYLPMN5HHWXKZ7RT"
GH = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5"
PEM = "-----BEGIN RSA PRIVATE" + " KEY-----"
RANDOM = "k3Jf9Zq1LmW8xT4vB7nC2yH6dR5sGp0A"


def ids(findings):
    return {f.rule_id for f in findings}


def test_provider_rules():
    s = Scanner()
    assert "aws-access-key-id" in ids(s.scan_text(f'key = "{AWS}"', "a.py"))
    assert "github-pat" in ids(s.scan_text(f"token: {GH}", "a.yml"))
    assert "private-key" in ids(s.scan_text(PEM, "id_rsa"))


def test_secret_is_masked_never_stored():
    f = Scanner().scan_text(f'k = "{AWS}"', "a.py")[0]
    assert AWS not in f.snippet and AWS not in f.secret_masked
    assert f.secret_masked.startswith("AKIA")


def test_generic_password_and_placeholders():
    s = Scanner()
    assert "generic-secret-assignment" in ids(s.scan_text('DB_PASSWORD = "Xk9#mQ2$vL7pZr"', "settings.py"))
    assert not s.scan_text('password = "changeme123"', "settings.py")
    assert not s.scan_text('api_key = "${API_KEY_FROM_ENV}"', "settings.py")


def test_entropy_detection_and_hash_noise():
    s = Scanner()
    assert "high-entropy-string" in ids(s.scan_text(f'x = "{RANDOM}"', "a.py"))
    assert not s.scan_text("commit 3f786850e387550fdab836ed7e6dc881de23001b", "log.txt")
    assert not s.scan_text('"integrity": "sha512-' + RANDOM + '"', "p.json")


def test_inline_ignore_allowlist_and_known_fakes():
    cfg = Config.default()
    cfg.allow_paths = ["fixtures/*"]
    s = Scanner(cfg)
    assert not s.scan_text(f'k = "{AWS}"  # secretscan:ignore', "a.py")
    assert not s.path_ignored("src/a.py") and s.path_ignored("fixtures/x.py")
    assert not Scanner().scan_text('aws_key = "AKIAIOSFODNN7EXAMPLE"', "a.py")


def test_custom_rule_from_yaml(tmp_path):
    (tmp_path / ".secretscan.yml").write_text(
        "rules:\n  - id: acme\n    name: Acme token\n    regex: 'acme_([a-z0-9]{16})'\n    severity: high\n")
    s = Scanner(Config.discover(tmp_path))
    assert "acme" in ids(s.scan_text("t = acme_abcdefgh12345678", "a.py"))


def test_scan_dir_skips_binaries_and_vendor(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(f'k="{AWS}"')
    (tmp_path / "blob.bin").write_bytes(b"\0" + AWS.encode())
    (tmp_path / "app.py").write_text(f'k="{AWS}"')
    r = Scanner().scan_dir(tmp_path)
    assert [f.path for f in r.findings] == ["app.py"]


def _repo(tmp_path):
    repo = Repo.init(tmp_path)
    with repo.config_writer() as cw:
        cw.set_value("user", "name", "Dev")
        cw.set_value("user", "email", "dev@example.com")
    return repo


def test_history_finds_deleted_secret(tmp_path):
    repo = _repo(tmp_path)
    f = tmp_path / "config.py"
    f.write_text(f'AWS_KEY = "{AWS}"\n')
    repo.index.add(["config.py"])
    first = repo.index.commit("add config")
    f.write_text('AWS_KEY = os.environ["AWS_KEY"]\n')
    repo.index.add(["config.py"])
    repo.index.commit("remove secret")

    res = scan_repo(str(tmp_path), Scanner())
    hits = [x for x in res.findings if x.rule_id == "aws-access-key-id"]
    assert len(hits) == 1
    assert hits[0].is_current is False
    assert hits[0].commit == first.hexsha and hits[0].line == 1
    assert res.commits_scanned == 2
    # a secret that is still in HEAD is flagged as current and scores higher
    f.write_text(f'AWS_KEY = "{AWS}"\n')
    res2 = scan_repo(str(tmp_path), Scanner())
    assert next(x for x in res2.findings if x.rule_id == "aws-access-key-id").is_current is True


def test_staged_scan(tmp_path):
    repo = _repo(tmp_path)
    (tmp_path / "ok.py").write_text("print('hi')\n")
    (tmp_path / "bad.py").write_text(f"a = 1\nk = '{GH}'\n")
    repo.index.add(["ok.py", "bad.py"])
    res = scan_staged(Scanner(), str(tmp_path))
    assert [(f.path, f.line) for f in res.findings] == [("bad.py", 2)]


def test_upload_zip_is_read_in_memory():
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../etc/app.env", f"API_TOKEN={GH}\n")
    res = scan_upload([("repo.zip", buf.getvalue())], Scanner())
    assert res.findings and ".." not in res.findings[0].path


def test_cli_exit_codes(tmp_path):
    from secretscan.cli import main
    (tmp_path / "a.py").write_text(f'k="{AWS}"')
    assert main(["scan", str(tmp_path), "--fail-on", "high"]) == 1
    assert main(["scan", str(tmp_path), "--fail-on", "never"]) == 0


def test_specific_rule_suppresses_generic_duplicate():
    found = Scanner().scan_text(f"API_TOKEN={GH}", "app.env")
    assert [f.rule_id for f in found] == ["github-pat"]


def test_scan_repo_https_clone_kwargs(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import secretscan.gitscan as gs

    source_repo = _repo(tmp_path / "src")
    (tmp_path / "src" / "a.py").write_text("x = 1\n")
    source_repo.index.add(["a.py"])
    source_repo.index.commit("init")

    calls = []
    orig_clone = Repo.clone_from

    def fake_clone(url, to_path, **kwargs):
        calls.append(kwargs)
        assert "kill_after_timeout" not in kwargs or gs.sys.platform != "win32"
        return orig_clone(str(tmp_path / "src"), to_path)

    monkeypatch.setattr(gs.Repo, "clone_from", staticmethod(fake_clone))
    monkeypatch.setattr(gs, "sys", SimpleNamespace(platform="win32"))
    res_win = scan_repo("https://github.com/example/repo", Scanner())
    assert "kill_after_timeout" not in calls[-1]
    assert res_win.commits_scanned == 1

    monkeypatch.setattr(gs, "sys", SimpleNamespace(platform="linux"))
    res_linux = scan_repo("https://github.com/example/repo", Scanner())
    assert calls[-1]["kill_after_timeout"] == 300
    assert res_linux.commits_scanned == 1
