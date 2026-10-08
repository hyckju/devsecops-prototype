"""LLM(Claude) 기반 취약점 원인 분석·수정 방안 생성 (선택 기능).

`--ai` 옵션을 켰고 anthropic SDK와 자격증명(ANTHROPIC_API_KEY 등)이 있을 때만 동작한다.
실패하거나 거절되면 해당 finding은 CWE 템플릿 권고를 그대로 유지한다.
비용 절감을 위해 선택적 분석으로 줄어든 finding에만, 심각도 순 상위 N개, 동일 룰+코드는 1회만 호출한다.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from secscan.cwe import CATALOG
from secscan.models import Finding

DEFAULT_MODEL = "claude-opus-5"
CONTEXT_LINES = 6

SYSTEM_PROMPT = (
    "당신은 CI/CD 파이프라인에 연동된 시큐어 코딩 리뷰어입니다. 정적 분석기가 찾은 취약점 후보 하나와 "
    "주변 코드를 받습니다. 한국어로, 개발자가 PR 코멘트에서 바로 읽고 고칠 수 있게 답하세요.\n"
    "형식:\n"
    "**원인**: 1~2문장\n"
    "**수정 방법**: 1~3문장\n"
    "```<언어>\n수정된 코드(해당 부분만)\n```\n"
    "오탐으로 판단되면 첫 줄에 '오탐 가능성:'으로 시작해 이유를 적으세요. 전체 200단어 이내."
)


def _context(root: Path, f: Finding) -> str:
    if f.cwe == "CWE-798":
        return f.snippet  # 비밀값 원문은 외부로 보내지 않는다 (마스킹된 스니펫만)
    try:
        lines = (root / f.file).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return f.snippet
    lo, hi = max(f.line - 1 - CONTEXT_LINES, 0), min(f.line + CONTEXT_LINES, len(lines))
    return "\n".join(f"{'>' if i + 1 == f.line else ' '} {i + 1:4d} | {lines[i]}" for i in range(lo, hi))


class Advisor:
    def __init__(self, model: str = DEFAULT_MODEL, max_findings: int = 10, workers: int = 4):
        self.model = model
        self.max_findings = max_findings
        self.workers = workers
        self._client = None
        self.error: str | None = None
        try:
            import anthropic

            self._client = anthropic.Anthropic()
        except Exception as exc:  # SDK 미설치 또는 자격증명 없음
            self.error = f"AI 권고 비활성화: {type(exc).__name__}: {exc}"

    def _ask(self, root: Path, f: Finding) -> str | None:
        cwe = CATALOG[f.cwe]
        prompt = (
            f"취약점: {f.cwe} {cwe.name} ({cwe.name_ko}) / 룰: {f.rule_id}\n"
            f"파일: {f.file}:{f.line}\n탐지 사유: {f.message}\n\n코드:\n{_context(root, f)}"
        )
        resp = self._client.beta.messages.create(
            model=self.model,
            max_tokens=2000,
            system=SYSTEM_PROMPT,
            output_config={"effort": "low"},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            messages=[{"role": "user", "content": prompt}],
        )
        if resp.stop_reason == "refusal":
            return None
        text = "".join(b.text for b in resp.content if b.type == "text").strip()
        return text or None

    def enrich(self, findings: list[Finding], root: Path) -> list[str]:
        if self._client is None:
            return [self.error] if self.error else []
        import anthropic

        groups: dict[tuple[str, str], list[Finding]] = {}
        for f in findings:  # findings는 이미 심각도 순 정렬
            groups.setdefault((f.rule_id, f.snippet.strip()), []).append(f)
        selected = list(groups.values())[: self.max_findings]

        def run(group: list[Finding]) -> tuple[list[Finding], str | None, str | None]:
            try:
                return group, self._ask(root, group[0]), None
            except anthropic.AuthenticationError:
                return group, None, "인증 실패(ANTHROPIC_API_KEY 확인)"
            except anthropic.RateLimitError:
                return group, None, "요청 한도 초과"
            except anthropic.APIStatusError as exc:
                return group, None, f"API 오류 {exc.status_code}"
            except anthropic.APIConnectionError:
                return group, None, "API 연결 실패"
            except TypeError:  # 자격증명을 찾지 못하면 SDK가 요청 시점에 TypeError를 낸다
                return group, None, "자격증명 없음(ANTHROPIC_API_KEY 또는 `ant auth login` 필요)"
            except Exception as exc:  # AI는 선택 기능 — 어떤 오류도 스캔을 깨뜨리지 않는다
                return group, None, f"{type(exc).__name__}"

        errors: set[str] = set()
        done = 0
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            for group, text, err in pool.map(run, selected):
                if err:
                    errors.add(err)
                if text:
                    done += 1
                    for f in group:
                        f.remediation, f.remediation_source = text, "ai"
        notes = [f"AI 권고 생성 {done}/{len(selected)}건 (모델 {self.model})"]
        if len(groups) > len(selected):
            notes.append(f"AI 권고는 상위 {self.max_findings}건만 생성, 나머지는 템플릿 권고")
        notes.extend(f"AI 권고 일부 실패: {e}" for e in sorted(errors))
        return notes
