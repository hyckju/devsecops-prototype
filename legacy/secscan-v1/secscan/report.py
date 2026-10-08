"""결과 출력: 콘솔 텍스트 / PR 코멘트용 Markdown / JSON / SARIF 2.1.0."""

from __future__ import annotations

import json

from secscan import __version__
from secscan.cwe import CATALOG
from secscan.models import ScanResult
from secscan.rules import RULES

SEV_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}
SEV_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "info": "⬜"}
MODE_LABEL = {"selective": "선택적 분석 (변경 파일만)", "full": "전수 분석"}
COMMENT_MARKER = "<!-- secscan-report -->"


def to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), ensure_ascii=False, indent=2)


def to_text(result: ScanResult) -> str:
    c = result.counts
    lines = [
        f"SecScan {__version__} | {MODE_LABEL[result.mode]} | 파일 {result.files_scanned}개 | {result.elapsed_ms:.0f} ms",
        "심각도: " + "  ".join(f"{SEV_LABEL[s]} {n}" for s, n in c.items() if s != "info"),
        "",
    ]
    for f in result.findings:
        esc = f"  (상향: {f.base_severity}→{f.severity})" if f.escalation_reason else ""
        lines.append(f"[{SEV_LABEL[f.severity]:8}] {f.cwe:8} {f.file}:{f.line}  {f.message}{esc}")
        lines.append(f"           {f.snippet}")
    if result.threat_intel:
        lines += ["", "실시간 위협 정보 (NVD/KEV):"]
        for cwe, t in result.threat_intel.items():
            cvss = f"평균 CVSS {t.avg_cvss}" if t.avg_cvss is not None else "CVSS 정보 없음"
            lines.append(
                f"  {cwe:8} 최근 {t.window_days}일 CVE {t.recent_cve_count}건, {cvss}, "
                f"KEV 누적 {t.kev_total}건/최근 180일 {t.kev_recent}건  [{t.source}]"
            )
    for n in result.notes:
        lines.append(f"참고: {n}")
    gate = "통과" if result.passed else f"차단 — {result.fail_on} 이상 {len(result.blocking)}건"
    lines += ["", f"보안 게이트(fail-on={result.fail_on}): {gate}"]
    return "\n".join(lines)


def _md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("`", "'")


def to_markdown(result: ScanResult, max_rows: int = 50) -> str:
    c = result.counts
    gate = "✅ **통과**" if result.passed else f"⛔ **차단** — `{result.fail_on}` 이상 {len(result.blocking)}건"
    out = [
        COMMENT_MARKER,
        "## 🔒 SecScan 보안 검사 결과",
        "",
        f"{gate} · {MODE_LABEL[result.mode]} · 파일 {result.files_scanned}개 · {result.elapsed_ms:.0f} ms",
        "",
        "| " + " | ".join(f"{SEV_ICON[s]} {s}" for s in c if s != "info") + " |",
        "|" + "---|" * (len(c) - 1),
        "| " + " | ".join(str(n) for s, n in c.items() if s != "info") + " |",
        "",
    ]
    if result.findings:
        out += ["| 심각도 | CWE | 위치 | 내용 |", "|---|---|---|---|"]
        for f in result.findings[:max_rows]:
            sev = f"{SEV_ICON[f.severity]} {f.severity}"
            if f.escalation_reason:
                sev += f" ⬆️ ({f.base_severity}→)"
            out.append(f"| {sev} | {f.cwe} | `{_md_escape(f.file)}:{f.line}` | {_md_escape(f.message)} |")
        if len(result.findings) > max_rows:
            out.append(f"\n외 {len(result.findings) - max_rows}건은 JSON/SARIF 리포트를 확인하세요.")
        out += ["", "<details><summary>상세 내용 및 수정 권고</summary>", ""]
        for f in result.findings[:max_rows]:
            info = CATALOG[f.cwe]
            out += [
                f"#### {SEV_ICON[f.severity]} {f.cwe} {info.name_ko} — `{_md_escape(f.file)}:{f.line}`",
                "```",
                f.snippet,
                "```",
            ]
            if f.escalation_reason:
                out.append(f"> ⬆️ 실시간 위협 정보로 심각도 상향: {f.escalation_reason}")
            src = "🤖 AI 권고" if f.remediation_source == "ai" else "📘 권고"
            out += [f"**{src}**", "", f.remediation, ""]
        out += ["</details>", ""]
    else:
        out += ["탐지된 취약점이 없습니다.", ""]
    if result.threat_intel:
        out += ["<details><summary>실시간 위협 정보 (NVD · CISA KEV)</summary>", "",
                "| CWE | 최근 CVE | 평균/최대 CVSS | KEV 누적 / 최근 180일 | 출처 |", "|---|---|---|---|---|"]
        for cwe, t in result.threat_intel.items():
            cvss = f"{t.avg_cvss} / {t.max_cvss}" if t.avg_cvss is not None else "-"
            out.append(f"| {cwe} | {t.recent_cve_count}건 ({t.window_days}일) | {cvss} | {t.kev_total} / {t.kev_recent} | {t.source} |")
        out.append("")
        for cwe, t in result.threat_intel.items():
            if t.top_cves:
                refs = ", ".join(f"[{v['id']}]({v['url']}){' 🔥KEV' if v['kev'] else ''}" for v in t.top_cves[:3])
                out.append(f"- **{cwe}** 최근 주요 CVE: {refs}")
        out += ["", "</details>", ""]
    if result.notes:
        out += [f"> {n}" for n in result.notes] + [""]
    out.append(f"<sub>SecScan {__version__} · scan `{result.scan_id}`</sub>")
    return "\n".join(out)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def to_sarif(result: ScanResult) -> str:
    rule_ids = sorted({f.rule_id for f in result.findings})
    by_id = {r.id: r for r in RULES}
    rules = []
    for rid in rule_ids:
        r = by_id[rid]
        info = CATALOG[r.cwe]
        rules.append({
            "id": rid,
            "name": rid.replace(".", "_"),
            "shortDescription": {"text": f"{r.cwe} {info.name}"},
            "fullDescription": {"text": r.message},
            "help": {"text": info.remediation, "markdown": info.remediation},
            "properties": {"tags": ["security", r.cwe, info.name]},
        })
    results = [{
        "ruleId": f.rule_id,
        "ruleIndex": rule_ids.index(f.rule_id),
        "level": _SARIF_LEVEL[f.severity],
        "message": {"text": f"{f.message} ({f.cwe}, {f.severity})"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": f.file, "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": f.line},
        }}],
        "partialFingerprints": {"secscan/v1": f.fingerprint},
        "properties": {"security-severity": _SARIF_SCORE[f.severity], "cwe": f.cwe},
    } for f in result.findings]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "SecScan",
                "version": __version__,
                "informationUri": "https://github.com/",
                "rules": rules,
            }},
            "results": results,
            "properties": {"scanMode": result.mode, "filesScanned": result.files_scanned},
        }],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2)
