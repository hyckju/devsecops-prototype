import asyncio
import sys

from app.integrations.nvd import client as nvd
from app.utils.proc import run_cmd


def test_run_cmd_decodes_utf8_output():
    proc = run_cmd([sys.executable, "-c", "import sys; sys.stdout.buffer.write('검사 ✓'.encode('utf-8'))"],
                   capture_output=True, text=True)
    assert proc.returncode == 0 and proc.stdout == "검사 ✓"


def test_run_cmd_resolves_executable_via_path():
    proc = run_cmd(["python", "-c", "print(1)"], capture_output=True, text=True)
    assert proc.stdout.strip() == "1"


def _cve(cve_id, published):
    return {"cve": {"id": cve_id, "published": published, "descriptions": [{"lang": "en", "value": "d"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]}}}


class FakeResponse:
    def __init__(self, data):
        self._data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self._data


def _fake_client(responses, seen):
    class FakeAsyncClient:
        def __init__(self, *a, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url, params=None, headers=None):
            seen.append(params)
            return FakeResponse(responses.pop(0))

    return FakeAsyncClient


def test_nvd_prefers_recent_cves_newest_first(monkeypatch):
    seen = []
    recent = {"vulnerabilities": [_cve("CVE-2026-1", "2026-07-01T00:00:00"), _cve("CVE-2026-3", "2026-09-01T00:00:00"),
                                  _cve("CVE-2026-2", "2026-08-01T00:00:00")]}
    monkeypatch.setattr(nvd.httpx, "AsyncClient", _fake_client([recent], seen))
    result = asyncio.run(nvd.NVDClient().search_cve_by_cwe_id("CWE-89", results_per_page=2))
    assert [c["cve_id"] for c in result] == ["CVE-2026-3", "CVE-2026-2"]
    assert "pubStartDate" in seen[0] and seen[0]["cweId"] == "CWE-89"


def test_nvd_falls_back_to_unbounded_query_when_no_recent(monkeypatch):
    seen = []
    old = {"vulnerabilities": [_cve("CVE-2002-0999", "2002-01-01T00:00:00")]}
    monkeypatch.setattr(nvd.httpx, "AsyncClient", _fake_client([{"vulnerabilities": []}, old], seen))
    result = asyncio.run(nvd.NVDClient().search_cve_by_cwe_id("CWE-89"))
    assert [c["cve_id"] for c in result] == ["CVE-2002-0999"]
    assert "pubStartDate" not in seen[1]
