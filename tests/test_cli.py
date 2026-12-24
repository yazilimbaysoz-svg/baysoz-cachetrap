import json
import subprocess
import sys
from pathlib import Path


def run(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "baysoz_cachetrap", *args],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=False,
    )


def test_version_contains_branding():
    repo = Path(__file__).resolve().parents[1]
    r = run("--version", cwd=repo)
    assert r.returncode == 0
    assert "Baysöz Labs" in r.stdout
    assert "baysozlabs@proton.me" in r.stdout


def test_help_contains_branding():
    repo = Path(__file__).resolve().parents[1]
    r = run("--help", cwd=repo)
    assert r.returncode == 0
    assert "Baysöz Labs" in r.stdout
    assert "baysozlabs@proton.me" in r.stdout


def test_scan_detects_deception(tmp_path: Path):
    repo = Path(__file__).resolve().parents[1]
    inp = tmp_path / "ex.json"
    inp.write_text(
        json.dumps(
            [
                {
                    "name": "victim",
                    "url": "https://app.example.com/account/profile.css",
                    "request_headers": {"Cookie": "sessionid=secret"},
                    "status_code": 200,
                    "response_headers": {
                        "Content-Type": "text/html",
                        "Cache-Control": "public, max-age=600",
                    },
                }
            ]
        ),
        encoding="utf-8",
    )
    r = run("scan", "--input", str(inp), "--format", "json", cwd=repo)
    assert r.returncode == 2
    data = json.loads(r.stdout)
    assert data["author"] == "Baysöz Labs"
    assert data["decisions"][0]["verdict"] == "fail"
    ids = {f["rule_id"] for f in data["decisions"][0]["findings"]}
    assert "CT001" in ids


def test_scan_allows_safe(tmp_path: Path):
    repo = Path(__file__).resolve().parents[1]
    inp = tmp_path / "ex.json"
    inp.write_text(
        json.dumps(
            [
                {
                    "name": "ok",
                    "url": "https://app.example.com/account/profile",
                    "request_headers": {"Cookie": "sessionid=secret"},
                    "status_code": 200,
                    "response_headers": {
                        "Content-Type": "text/html",
                        "Cache-Control": "no-store",
                    },
                }
            ]
        ),
        encoding="utf-8",
    )
    r = run("scan", "--input", str(inp), "--format", "json", cwd=repo)
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data["decisions"][0]["verdict"] == "pass"


def test_witness_sarif():
    repo = Path(__file__).resolve().parents[1]
    r = run("witness", "--format", "sarif", cwd=repo)
    assert r.returncode == 2
    data = json.loads(r.stdout)
    assert data["version"] == "2.1.0"
    driver = data["runs"][0]["tool"]["driver"]
    assert driver["name"] == "baysoz-cachetrap"
    assert driver["organization"] == "Baysöz Labs"
    assert len(data["runs"][0]["results"]) >= 5


def test_policy_template_is_valid():
    repo = Path(__file__).resolve().parents[1]
    r = run("policy-template", cwd=repo)
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert "cacheable_extensions" in data
    assert data["disallow_authenticated_public_cache"] is True
