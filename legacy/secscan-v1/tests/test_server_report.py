import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from secscan.report import COMMENT_MARKER, to_markdown, to_sarif
from secscan.scanner import scan
from secscan.server import create_app

DEMO_WS = Path(__file__).resolve().parents[1] / "demo"


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(DEMO_WS, cache_dir=str(tmp_path), offline=True))


def test_sarif_and_markdown():
    r = scan(DEMO_WS / "sample-shop", ["app/orders.py", "app/config.py"])
    sarif = json.loads(to_sarif(r))
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    assert len(run["results"]) == len(r.findings)
    assert {res["ruleId"] for res in run["results"]} <= {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    md = to_markdown(r)
    assert md.startswith(COMMENT_MARKER) and "차단" in md
    assert "Shop-Adm1n-2026!" not in md  # 비밀값은 리포트에 노출되지 않음


def test_demo_scan_history_reports_bench(client):
    shop = next(s for s in client.get("/api/sources").json() if s["id"] == "demo-sample-shop")
    assert shop["kind"] == "demo" and shop["preset_changed"] and not shop["deletable"]
    assert "app/orders.py" in client.get("/api/sources/demo-sample-shop").json()["files"]

    res = client.post("/api/scan", json={"source_id": "demo-sample-shop", "changed_files": shop["preset_changed"], "intel": False})
    assert res.status_code == 200
    data = res.json()
    assert data["mode"] == "selective" and data["gate"]["passed"] is False
    assert client.get("/api/scans").json()[0]["scan_id"] == data["scan_id"]

    for fmt, needle in (("md", COMMENT_MARKER), ("sarif", '"2.1.0"'), ("json", '"scan_id"')):
        rep = client.get(f"/api/scans/{data['scan_id']}/report", params={"format": fmt})
        assert rep.status_code == 200 and needle in rep.text
        assert "attachment" in rep.headers["content-disposition"]
    assert client.get(f"/api/scans/{data['scan_id']}/report", params={"format": "exe"}).status_code == 422

    full = client.post("/api/scan", json={"source_id": "demo-sample-shop", "changed_files": None, "intel": False}).json()
    assert full["mode"] == "full" and full["files_scanned"] > data["files_scanned"]

    bench = client.post("/api/bench", json={"source_id": "demo-sample-shop", "changed_files": shop["preset_changed"], "repeat": 1})
    assert bench.status_code == 200 and bench.json()["consistent"]
    assert client.delete("/api/sources/demo-sample-shop").status_code == 400


def test_unknown_source_404(client):
    for sid in ("nope", "../", "demo-..", "demo-../../etc"):
        assert client.post("/api/scan", json={"source_id": sid, "intel": False}).status_code == 404


def test_folder_upload_filters_and_strips_root(client):
    files = [
        ("myproj/src/app.py", b'os.system("ping " + host)\n'),
        ("myproj/node_modules/x/index.js", b"exec(cmd)\n"),
        ("myproj/logo.png", b"\x89PNG"),
        ("myproj/../../evil.py", b"print(1)\n"),
        ("myproj/.env", b"API_TOKEN=abcdef123456\n"),
    ]
    res = client.post("/api/sources/upload",
                      files=[("files", (Path(p).name, data)) for p, data in files],
                      data={"paths": [p for p, _ in files], "name": "myproj"})
    assert res.status_code == 200, res.text
    src = res.json()
    assert src["kind"] == "upload" and src["files"] == [".env", "src/app.py"]

    scan_res = client.post("/api/scan", json={"source_id": src["id"], "intel": False}).json()
    assert {f["cwe"] for f in scan_res["findings"]} == {"CWE-78", "CWE-798"}

    assert client.delete(f"/api/sources/{src['id']}").status_code == 200
    assert client.get(f"/api/sources/{src['id']}").status_code == 404


def test_zip_upload_blocks_zip_slip(client, tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("repo-main/app/db.py", 'cur.execute(f"SELECT {x}")\n')
        zf.writestr("../../outside.py", "print('escape')\n")
        zf.writestr("/abs/path.py", "print('abs')\n")
        zf.writestr("repo-main/README.md", "hello")
    res = client.post("/api/sources/upload", files=[("files", ("repo.zip", buf.getvalue()))])
    assert res.status_code == 200, res.text
    assert res.json()["files"] == ["app/db.py"]  # GitHub ZIP의 최상위 폴더(repo-main/)는 벗겨진다
    assert not (tmp_path.parent / "outside.py").exists()

    bad = client.post("/api/sources/upload", files=[("files", ("x.zip", b"not a zip"))])
    assert bad.status_code == 400


def test_upload_without_code_files(client):
    res = client.post("/api/sources/upload", files=[("files", ("a.png", b"x"))], data={"paths": ["a.png"]})
    assert res.status_code == 400 and "스캔할 수 있는 파일" in res.json()["detail"]


def test_snippet(client):
    res = client.post("/api/sources/snippet", json={"filename": "snippet.js", "code": "el.innerHTML = q;"})
    assert res.status_code == 200
    data = client.post("/api/scan", json={"source_id": res.json()["id"], "intel": False}).json()
    assert [f["cwe"] for f in data["findings"]] == ["CWE-79"]
    assert client.post("/api/sources/snippet", json={"filename": "notes.txt", "code": "x"}).status_code == 400
    assert client.post("/api/sources/snippet", json={"filename": "../x.py", "code": "x"}).status_code == 400


@pytest.mark.parametrize("url", [
    "http://github.com/a/b",
    "https://evil.example.com/a/b",
    "https://user:pw@github.com/a/b",
    "https://github.com:8443/a/b",
    "https://github.com/a",
    "file:///etc/passwd",
    "https://github.com/a/b?x=1",
    "ext::sh -c touch% /tmp/pwned",
])
def test_git_url_validation(client, url):
    res = client.post("/api/sources/git", json={"url": url})
    assert res.status_code == 400


def test_git_ref_validation(client):
    res = client.post("/api/sources/git", json={"url": "https://github.com/a/b", "branch": "--upload-pack=evil"})
    assert res.status_code == 400
