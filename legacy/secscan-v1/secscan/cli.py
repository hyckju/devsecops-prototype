"""명령행 인터페이스.

    python -m secscan scan <경로> [--diff-base origin/main | --changed-files a.py,b.js] [--fail-on high]
    python -m secscan bench <경로> --changed-files-from <목록파일>
    python -m secscan gen-demo <출력경로> --files 2000
    python -m secscan serve --workspace demo

종료 코드: 0 = 게이트 통과, 1 = 게이트 차단(취약점 발견), 2 = 실행 오류
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from secscan import __version__, report
from secscan.models import SEVERITY_ORDER


def _read_list(path: str) -> list[str]:
    return [ln.strip() for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")]


def _changed_from_args(args: argparse.Namespace) -> list[str] | None:
    if args.changed_files:
        return [c for c in args.changed_files.split(",") if c.strip()]
    if args.changed_files_from:
        return _read_list(args.changed_files_from)
    if getattr(args, "diff_base", None):
        from secscan.gitdiff import changed_files_from_git

        return changed_files_from_git(Path(args.path), args.diff_base)
    return None


def _add_target_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("path", help="스캔할 저장소 경로")
    g = p.add_argument_group("선택적 분석 (지정하지 않으면 전수 분석)")
    g.add_argument("--changed-files", help="쉼표로 구분한 변경 파일 목록")
    g.add_argument("--changed-files-from", metavar="FILE", help="변경 파일 목록 파일(줄 단위)")
    p.add_argument("--exclude", action="append", default=[], metavar="DIR", help="제외할 경로(반복 가능)")


def cmd_scan(args: argparse.Namespace) -> int:
    from secscan.scanner import scan

    changed = _changed_from_args(args)
    intel = None
    if not args.no_intel:
        from secscan.threat_intel import ThreatIntel

        intel = ThreatIntel(args.cache_dir, offline=args.offline, window_days=args.window_days)
    advisor = None
    if args.ai:
        from secscan.ai import Advisor

        advisor = Advisor(model=args.ai_model, max_findings=args.ai_max)

    result = scan(args.path, changed, exclude=tuple(args.exclude), fail_on=args.fail_on,
                  threat_intel=intel, advisor=advisor)

    rendered = {"text": report.to_text, "json": report.to_json, "markdown": report.to_markdown}[args.format](result)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    for path, fn in ((args.json, report.to_json), (args.markdown, report.to_markdown), (args.sarif, report.to_sarif)):
        if path:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text(fn(result), encoding="utf-8")
    if args.out:
        print(report.to_text(result).splitlines()[-1])
    return 0 if result.passed else 1


def cmd_bench(args: argparse.Namespace) -> int:
    from secscan.bench import run_bench

    changed = _changed_from_args(args)
    if not changed:
        default = Path(args.path) / ".secscan-changed"
        if not default.is_file():
            print("--changed-files 또는 --changed-files-from 이 필요합니다.", file=sys.stderr)
            return 2
        changed = _read_list(str(default))
    r = run_bench(Path(args.path), changed, repeat=args.repeat, exclude=tuple(args.exclude))
    if args.json_out:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0
    print(f"반복 {r['repeat']}회 중앙값 (위협정보/AI 제외, 엔진 순수 시간)")
    print(f"  전수 분석   : {r['full']['median_ms']:>9.1f} ms  파일 {r['full']['files']:>6}개  탐지 {r['full']['findings']}건")
    print(f"  선택적 분석 : {r['selective']['median_ms']:>9.1f} ms  파일 {r['selective']['files']:>6}개  탐지 {r['selective']['findings']}건")
    print(f"  → {r['speedup']}배 빠름, 시간 {r['time_reduction_pct']}% 절감, PR과 무관한 알림 {r['noise_filtered']}건 제거")
    print(f"  → 변경 파일 내 탐지 결과 전수 분석과 일치: {'예' if r['consistent'] else '아니오'}")
    return 0


def cmd_gen_demo(args: argparse.Namespace) -> int:
    from secscan.bench import generate_repo

    picked = generate_repo(Path(args.out), files=args.files, changed=args.changed, vuln_ratio=args.vuln_ratio)
    print(f"{args.out}: 파일 {args.files}개 생성, 변경 파일 {len(picked)}개 → {Path(args.out) / '.secscan-changed'}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from secscan.server import create_app

    app = create_app(Path(args.workspace), cache_dir=args.cache_dir, offline=args.offline)
    print(f"대시보드: http://{args.host}:{args.port}  (workspace={Path(args.workspace).resolve()})")
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="secscan", description="실시간 CVE 반영 + 선택적 분석 CI/CD 보안 스캐너")
    ap.add_argument("--version", action="version", version=f"secscan {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="보안 스캔 실행")
    _add_target_args(s)
    s.add_argument("--diff-base", metavar="REF", help="git base...HEAD 변경 파일만 스캔 (예: origin/main)")
    s.add_argument("--fail-on", choices=[*reversed(SEVERITY_ORDER), "none"], default="high", help="이 심각도 이상이면 종료코드 1 (기본 high)")
    s.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    s.add_argument("--out", help="--format 결과를 파일로 저장")
    s.add_argument("--json", help="JSON 리포트 추가 저장 경로")
    s.add_argument("--markdown", help="Markdown(PR 코멘트) 리포트 추가 저장 경로")
    s.add_argument("--sarif", help="SARIF 리포트 추가 저장 경로 (GitHub Code Scanning)")
    s.add_argument("--no-intel", action="store_true", help="NVD/KEV 위협 정보 조회 끄기")
    s.add_argument("--offline", action="store_true", help="네트워크 없이 캐시만 사용")
    s.add_argument("--window-days", type=int, default=14, help="NVD 최근 CVE 조회 기간(일, 최대 120)")
    s.add_argument("--cache-dir", default=".secscan-cache")
    s.add_argument("--ai", action="store_true", help="Claude로 원인 분석·수정 코드 생성 (ANTHROPIC_API_KEY 필요)")
    s.add_argument("--ai-model", default="claude-opus-5")
    s.add_argument("--ai-max", type=int, default=10, help="AI 권고 최대 건수")
    s.set_defaults(func=cmd_scan)

    b = sub.add_parser("bench", help="선택적 vs 전수 분석 속도 비교")
    _add_target_args(b)
    b.add_argument("--repeat", type=int, default=3)
    b.add_argument("--json", dest="json_out", action="store_true", help="JSON으로 출력")
    b.set_defaults(func=cmd_bench)

    g = sub.add_parser("gen-demo", help="벤치마크용 합성 저장소 생성")
    g.add_argument("out")
    g.add_argument("--files", type=int, default=2000)
    g.add_argument("--changed", type=int, default=20)
    g.add_argument("--vuln-ratio", type=float, default=0.05)
    g.set_defaults(func=cmd_gen_demo)

    v = sub.add_parser("serve", help="웹 대시보드 실행")
    v.add_argument("--workspace", default="demo", help="스캔 대상 저장소들이 있는 디렉터리")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8000)
    v.add_argument("--cache-dir", default=".secscan-cache")
    v.add_argument("--offline", action="store_true")
    v.set_defaults(func=cmd_serve)
    return ap


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            # 파이프/CI 로그로 나갈 때 로캘(cp949 등) 대신 UTF-8로 출력
            stream.reconfigure(encoding=None if stream.isatty() else "utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2
