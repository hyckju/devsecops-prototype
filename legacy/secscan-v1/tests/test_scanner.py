from pathlib import Path

from secscan.bench import generate_repo, run_bench
from secscan.cli import main
from secscan.models import ThreatInfo
from secscan.scanner import apply_threat_intel, iter_repo_files, scan

DEMO = Path(__file__).resolve().parents[1] / "demo" / "sample-shop"


def _repo(tmp_path):
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "a.py").write_text('os.system("rm " + p)\n', encoding="utf-8")
    (tmp_path / "src" / "b.py").write_text('cur.execute(f"SELECT {x}")\n', encoding="utf-8")
    (tmp_path / "src" / "clean.py").write_text("print('hi')\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text("exec(cmd)\n", encoding="utf-8")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "v.py").write_text('os.system("x" + y)\n', encoding="utf-8")
    (tmp_path / "README.md").write_text("os.system(cmd)\n", encoding="utf-8")
    return tmp_path


def test_full_scan_walks_repo_and_skips_excluded(tmp_path):
    root = _repo(tmp_path)
    assert iter_repo_files(root, ("vendor",)) == ["src/a.py", "src/b.py", "src/clean.py"]
    r = scan(root, exclude=("vendor",))
    assert r.mode == "full"
    assert {f.file for f in r.findings} == {"src/a.py", "src/b.py"}


def test_selective_scans_only_changed_files(tmp_path):
    root = _repo(tmp_path)
    r = scan(root, ["src/b.py", "./src/clean.py", "src/deleted.py", "README.md"])
    assert r.mode == "selective"
    assert r.files_scanned == 2
    assert [f.file for f in r.findings] == ["src/b.py"]
    assert any("제외" in n for n in r.notes)


def test_selective_rejects_paths_outside_repo(tmp_path):
    root = _repo(tmp_path / "repo")
    (tmp_path / "outside.py").write_text('os.system("a" + b)\n', encoding="utf-8")
    r = scan(root, ["../outside.py"])
    assert r.files_scanned == 0 and r.findings == []


def test_empty_changed_list_scans_nothing(tmp_path):
    r = scan(_repo(tmp_path), [])
    assert r.mode == "selective" and r.files_scanned == 0 and r.passed


def test_gate_threshold(tmp_path):
    root = _repo(tmp_path)
    assert not scan(root, fail_on="critical").passed  # CWE-78 = critical
    assert scan(root, ["src/b.py"], fail_on="critical").passed  # CWE-89 = high
    assert scan(root, fail_on="none").passed


def test_threat_intel_escalation():
    r = scan(DEMO, ["app/views.py", "app/orders.py"], fail_on="none")
    intel = {
        "CWE-79": ThreatInfo(cwe="CWE-79", source="live", kev_recent=6),
        "CWE-89": ThreatInfo(cwe="CWE-89", source="live", kev_recent=1, avg_cvss=6.0),
    }
    apply_threat_intel(r.findings, intel)
    xss = [f for f in r.findings if f.cwe == "CWE-79"]
    sqli = [f for f in r.findings if f.cwe == "CWE-89"]
    assert all(f.severity == "high" and f.base_severity == "medium" and "KEV" in f.escalation_reason for f in xss)
    assert all(f.severity == "high" and f.escalation_reason is None for f in sqli)


def test_demo_detects_all_five_cwes_and_no_safe_code():
    r = scan(DEMO)
    assert {f.cwe for f in r.findings} == {"CWE-89", "CWE-79", "CWE-22", "CWE-78", "CWE-798"}
    assert not [f for f in r.findings if f.file == "app/safe_orders.py"]
    assert not r.passed


def test_bench_selective_is_consistent(tmp_path):
    changed = generate_repo(tmp_path, files=300, changed=10)
    b = run_bench(tmp_path, changed, repeat=1)
    assert b["full"]["files"] == 300 and b["selective"]["files"] == 10
    assert b["consistent"]
    assert b["noise_filtered"] >= 0


def test_cli_exit_codes_and_reports(tmp_path, capsys):
    root = _repo(tmp_path / "repo")
    out = tmp_path / "out"
    code = main(["scan", str(root), "--no-intel", "--changed-files", "src/b.py", "--fail-on", "high",
                 "--sarif", str(out / "r.sarif"), "--markdown", str(out / "r.md"), "--json", str(out / "r.json")])
    assert code == 1
    assert (out / "r.sarif").is_file() and (out / "r.json").is_file()
    assert "CWE-89" in (out / "r.md").read_text(encoding="utf-8")
    assert main(["scan", str(root), "--no-intel", "--changed-files", "src/clean.py"]) == 0
    assert main(["scan", str(tmp_path / "missing"), "--no-intel"]) == 2
