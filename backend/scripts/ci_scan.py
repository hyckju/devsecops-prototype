"""CI/CD용 비대화형 파이프라인 실행기.

원본 API(/api/v1/pipelines)로 파이프라인을 만들고 끝날 때까지 진행 상황을 출력한 뒤,
PR 코멘트용 Markdown과 JSON 결과를 쓰고 차단 기준에 따라 종료 코드를 돌려준다.
표준 라이브러리만 사용 — 서버가 같은 러너(A안)든 외부(B안)든 --server 주소만 바꾸면 된다.

사용 예:
    python scripts/ci_scan.py --repo-url https://github.com/owner/repo --ref <commit-sha> \
        --cwe CWE-89,CWE-79 --fail-on high --out-md report.md --out-json result.json

종료 코드: 0 = 통과(또는 리포트만), 1 = 차단 기준 이상 취약점, 2 = 파이프라인 실패/오류/시간 초과
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ALL_CWES = ["CWE-89", "CWE-79", "CWE-22", "CWE-918", "CWE-78", "CWE-798"]
DEFAULT_FIELDS = ["cve_id", "cwe", "cvss_score", "description"]
SEVERITIES = ["critical", "high", "medium", "low", "info"]
STEP_LABEL = {"clone": "Clone", "install": "Install", "test": "Test", "security_scan": "Security Scan",
              "build": "Build", "report": "Report"}
STEP_ORDER = list(STEP_LABEL)
CWE_LABEL = {"CWE-89": "SQL Injection", "CWE-79": "XSS", "CWE-22": "Path Traversal", "CWE-918": "SSRF",
             "CWE-78": "Command Injection", "CWE-798": "Hardcoded Credentials"}
SEV_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "info": "⬜"}
COMMENT_MARKER = "<!-- devsecops-pipeline-report -->"
EXIT_OK, EXIT_BLOCKED, EXIT_ERROR = 0, 1, 2


class ApiError(RuntimeError):
    pass


def log(msg: str) -> None:
    print(msg, flush=True)


def request(server: str, method: str, path: str, body: dict | None = None, timeout: float = 30) -> object:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(server.rstrip("/") + path, data=data, method=method,
                                 headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (사용자가 지정한 서버)
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        raise ApiError(f"{method} {path} → HTTP {exc.code}: {detail[:500]}") from None
    except urllib.error.URLError as exc:
        raise ApiError(f"{method} {path} → 서버 연결 실패: {exc.reason}") from None


def wait_for_server(server: str, seconds: int) -> None:
    deadline = time.monotonic() + seconds
    while True:
        try:
            request(server, "GET", "/health", timeout=5)
            return
        except ApiError:
            if time.monotonic() > deadline:
                raise
            time.sleep(1)


def rel_path(path: str | None) -> str:
    """서버 작업 폴더(.../pipeline_<id>_xxx/<repo>_<id>/) 접두어를 떼고 저장소 기준 경로로."""
    if not path:
        return ""
    m = re.search(r"pipeline_[0-9a-f]{8}_[^/]+/[^/]+/(.*)$", path.replace("\\", "/"))
    return m.group(1) if m else path


def run_pipeline(args: argparse.Namespace) -> tuple[dict, list[dict]]:
    body = {"github_url": args.repo_url, "selected_cwe_ids": args.cwe, "selected_cve_fields": args.fields}
    if args.ref:
        body["ref"] = args.ref
    pipeline = request(args.server, "POST", "/api/v1/pipelines/", body)
    pid = pipeline["id"]
    log(f"파이프라인 시작: {pid}  ({args.repo_url}{' @ ' + args.ref if args.ref else ''})")
    log(f"검사 CWE: {', '.join(args.cwe)}  ·  표시 항목: {', '.join(args.fields)}")

    printed: set[str] = set()
    deadline = time.monotonic() + args.timeout
    while True:
        detail = request(args.server, "GET", f"/api/v1/pipelines/{pid}")
        for step in detail.get("steps") or []:
            key = step["type"]
            if key in printed:
                continue
            printed.add(key)
            idx = STEP_ORDER.index(key) + 1 if key in STEP_ORDER else "?"
            msg = (step.get("error") or step.get("log") or "").strip().splitlines()
            reason = f"  — {msg[0][:160]}" if msg and step["status"] != "success" else ""
            log(f"  [{idx}/6] {STEP_LABEL.get(key, key):<14} {step['status']}{reason}")
        if detail["status"] in ("success", "failed", "cancelled"):
            break
        if time.monotonic() > deadline:
            raise TimeoutError(f"파이프라인이 {args.timeout}초 안에 끝나지 않았습니다 (id={pid}).")
        time.sleep(args.poll)

    vulns: list[dict] = []
    if any(s["type"] == "security_scan" and s["status"] == "success" for s in detail.get("steps") or []):
        vulns = request(args.server, "GET", f"/api/v1/pipelines/{pid}/vulnerabilities")  # type: ignore[assignment]
    return detail, vulns


def blocking(vulns: list[dict], fail_on: str) -> list[dict]:
    if fail_on == "none":
        return []
    threshold = SEVERITIES.index(fail_on)
    return [v for v in vulns if v.get("severity") in SEVERITIES and SEVERITIES.index(v["severity"]) <= threshold]


def _md(s: object) -> str:
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ").replace("`", "'")


def build_markdown(detail: dict, vulns: list[dict], args: argparse.Namespace, blocked: list[dict],
                   max_rows: int = 30) -> str:
    steps = {s["type"]: s for s in detail.get("steps") or []}
    report = (steps.get("report") or {}).get("metadata") or {}
    fields = set(report.get("selected_cve_fields") or args.fields)
    counts = {s: sum(1 for v in vulns if v.get("severity") == s) for s in SEVERITIES}
    status = detail["status"]

    if status != "success":
        headline = f"❌ **파이프라인 실패** — 아래 단계 로그를 확인하세요"
    elif blocked:
        headline = f"⛔ **차단** — `{args.fail_on}` 이상 {len(blocked)}건"
    elif args.fail_on == "none":
        headline = f"ℹ️ **리포트 모드** — 취약점 {len(vulns)}건 (차단 기준 미설정)"
    else:
        headline = f"✅ **통과** — `{args.fail_on}` 이상 취약점 없음"

    commit = detail.get("commit_sha") or ""
    out = [COMMENT_MARKER, "## 🔒 DevSecOps 보안 파이프라인 결과", "", headline, ""]
    out.append(f"커밋 `{commit[:7]}` · 검사 CWE {', '.join(report.get('selected_cwe_ids') or args.cwe)}")
    out.append("")

    out += ["| 단계 | " + " | ".join(STEP_LABEL[t] for t in STEP_ORDER) + " |",
            "|---|" + "---|" * len(STEP_ORDER),
            "| 상태 | " + " | ".join(_step_badge(steps.get(t)) for t in STEP_ORDER) + " |", ""]
    failed = [s for s in steps.values() if s["status"] == "failed"]
    for s in failed:
        out += [f"> ❌ **{STEP_LABEL.get(s['type'], s['type'])}**: {_md((s.get('error') or s.get('log') or '')[:400])}", ""]

    if status == "success":
        out += ["| " + " | ".join(f"{SEV_ICON[s]} {s}" for s in SEVERITIES) + " |",
                "|" + "---|" * len(SEVERITIES),
                "| " + " | ".join(str(counts[s]) for s in SEVERITIES) + " |", ""]

        errors, na = report.get("cwe_scan_errors") or {}, report.get("cwe_not_applicable") or {}
        cwe_counts: dict[str, int] = {}
        for v in vulns:
            c = (v.get("detected_cwe") or (v.get("cwe") or "").split(":")[0]).upper()
            cwe_counts[c] = cwe_counts.get(c, 0) + 1
        out += ["<details><summary>CWE별 검사 결과</summary>", "", "| CWE | 유형 | 결과 |", "|---|---|---|"]
        for c in report.get("selected_cwe_ids") or args.cwe:
            if c in na:
                res = "해당 없음 (Java 전용 룰 · Java 파일 없음)"
            elif c in errors:
                res = f"⚠️ 검사 실패: {_md(errors[c][:120])}"
            elif cwe_counts.get(c):
                res = f"**{cwe_counts[c]}건**"
            else:
                res = "탐지 안 됨"
            out.append(f"| {c} | {CWE_LABEL.get(c, c)} | {res} |")
        out += ["", "</details>", ""]

    if vulns:
        cols = ["심각도", "내용", "위치"]
        if "cwe" in fields:
            cols.append("CWE")
        if "cve_id" in fields:
            cols.append("관련 CVE")
        if "cvss_score" in fields:
            cols.append("CVSS")
        if "kev_listed" in fields:
            cols.append("KEV")
        out += ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
        for v in vulns[:max_rows]:
            cwe = v.get("detected_cwe") or (v.get("cwe") or "").split(":")[0]
            row = [f"{SEV_ICON.get(v['severity'], '')} {v['severity']}", _md(v.get("title"))[:120],
                   f"`{_md(rel_path(v.get('file_path')))}:{v.get('line_number') or ''}`"]
            if "cwe" in fields:
                row.append(f"[{cwe}]({v['mitre_link']})" if v.get("mitre_link") else _md(cwe) or "-")
            if "cve_id" in fields:
                row.append(f"[{v['cve_id']}]({v['nvd_link']})" if v.get("nvd_link") else "-")
            if "cvss_score" in fields:
                row.append(f"{v['cvss_score']:.1f}" if v.get("cvss_score") is not None else "-")
            if "kev_listed" in fields:
                row.append("🔥 KEV" if v.get("kev_listed") else "-")
            out.append("| " + " | ".join(row) + " |")
        if len(vulns) > max_rows:
            out.append(f"\n외 {len(vulns) - max_rows}건은 아티팩트의 JSON 결과를 확인하세요.")
        out.append("")

        detailed = [v for v in vulns[:max_rows] if v.get("suggestion") or v.get("code_snippet")]
        if detailed:
            out += ["<details><summary>코드 및 AI 수정 제안</summary>", ""]
            for v in detailed:
                out.append(f"**{v['severity']}** `{_md(rel_path(v.get('file_path')))}:{v.get('line_number') or ''}` — {_md(v.get('title'))[:120]}")
                if v.get("code_snippet"):
                    out += ["```", str(v["code_snippet"]).strip()[:800], "```"]
                if v.get("suggestion"):
                    out.append(f"🤖 {v['suggestion']}")
                if "description" in fields and v.get("cve_description"):
                    out.append(f"> 관련 CVE 설명: {_md(v['cve_description'])[:300]}")
                out.append("")
            out += ["</details>", ""]
        out.append("<sub>심각도는 같은 CWE의 최근 NVD CVE 중 하나를 연결해 그 CVSS 점수로 정합니다. "
                   "연결된 CVE는 이 코드 자체의 CVE가 아니라 동일 유형의 최근 사례입니다.</sub>")
    elif status == "success":
        out.append("🎉 탐지된 취약점이 없습니다.")
    out += ["", f"<sub>pipeline `{detail['id']}`</sub>"]
    return "\n".join(out)


def _step_badge(step: dict | None) -> str:
    if not step:
        return "-"
    return {"success": "✅", "skipped": "⏭️ 건너뜀", "failed": "❌"}.get(step["status"], step["status"])


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="DevSecOps 파이프라인 CI 실행기")
    ap.add_argument("--server", default=os.getenv("DEVSECOPS_SERVER", "http://127.0.0.1:8000"))
    ap.add_argument("--repo-url", required=True, help="검사할 저장소 URL")
    ap.add_argument("--ref", default=None, help="검사할 브랜치/커밋 SHA (CI에서는 PR head SHA)")
    ap.add_argument("--cwe", default=",".join(ALL_CWES), help="쉼표 구분 CWE 목록 (기본: 6종 전체)")
    ap.add_argument("--fields", default=",".join(DEFAULT_FIELDS), help="리포트 CVE 표시 항목 1~4개")
    ap.add_argument("--fail-on", default="none", choices=["none", *SEVERITIES[:-1]],
                    help="이 심각도 이상이 있으면 종료 코드 1 (기본 none = 리포트만)")
    ap.add_argument("--timeout", type=int, default=1800, help="파이프라인 최대 대기 시간(초)")
    ap.add_argument("--poll", type=float, default=3.0, help="상태 조회 간격(초)")
    ap.add_argument("--wait-server", type=int, default=60, help="서버 기동 대기 시간(초)")
    ap.add_argument("--out-md", help="PR 코멘트용 Markdown 저장 경로")
    ap.add_argument("--out-json", help="파이프라인 상세 + 취약점 JSON 저장 경로")
    args = ap.parse_args(argv)
    args.cwe = [c.strip().upper() for c in args.cwe.split(",") if c.strip()]
    args.fields = [f.strip() for f in args.fields.split(",") if f.strip()]
    unknown = [c for c in args.cwe if c not in ALL_CWES]
    if unknown:
        ap.error(f"지원하지 않는 CWE: {', '.join(unknown)} (지원: {', '.join(ALL_CWES)})")
    if not 1 <= len(args.fields) <= 4:
        ap.error("--fields 는 1~4개여야 합니다.")
    return args


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = parse_args(argv)
    try:
        wait_for_server(args.server, args.wait_server)
        detail, vulns = run_pipeline(args)
    except (ApiError, TimeoutError) as exc:
        log(f"오류: {exc}")
        if args.out_md:
            with open(args.out_md, "w", encoding="utf-8") as fh:
                fh.write(f"{COMMENT_MARKER}\n## 🔒 DevSecOps 보안 파이프라인 결과\n\n❌ **실행 오류**: {_md(exc)}\n")
        return EXIT_ERROR

    blocked = blocking(vulns, args.fail_on) if detail["status"] == "success" else []
    markdown = build_markdown(detail, vulns, args, blocked)
    if args.out_md:
        with open(args.out_md, "w", encoding="utf-8") as fh:
            fh.write(markdown)
    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as fh:
            json.dump({"pipeline": detail, "vulnerabilities": vulns}, fh, ensure_ascii=False, indent=2)
    summary_path = os.getenv("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(markdown + "\n")

    counts = {s: sum(1 for v in vulns if v.get("severity") == s) for s in SEVERITIES}
    log(f"결과: {detail['status']} · 취약점 {len(vulns)}건 " + " ".join(f"{s}={n}" for s, n in counts.items()))
    if detail["status"] != "success":
        return EXIT_ERROR
    if blocked:
        log(f"차단: {args.fail_on} 이상 {len(blocked)}건")
        return EXIT_BLOCKED
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
