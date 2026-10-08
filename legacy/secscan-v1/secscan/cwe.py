"""스캔 대상 CWE 5종 카탈로그 (이슈 #10: CWE-918 제외, CWE-798 공식 포함)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CweInfo:
    id: str
    name: str
    name_ko: str
    base_severity: str
    remediation: str


CATALOG: dict[str, CweInfo] = {
    c.id: c
    for c in [
        CweInfo(
            "CWE-89",
            "SQL Injection",
            "SQL 인젝션",
            "high",
            "문자열 연결/포매팅으로 쿼리를 만들지 말고 파라미터 바인딩(Prepared Statement, "
            "`cursor.execute(sql, params)`, `?`/`$1` 플레이스홀더)이나 ORM 쿼리 빌더를 사용하세요.",
        ),
        CweInfo(
            "CWE-79",
            "Cross-Site Scripting",
            "크로스 사이트 스크립팅(XSS)",
            "medium",
            "사용자 입력을 HTML에 넣기 전에 컨텍스트에 맞게 이스케이프하세요. `innerHTML` 대신 "
            "`textContent`, 템플릿 자동 이스케이프(Jinja2 `render_template`, React JSX)를 사용하고 "
            "`|safe`/`Markup`/`dangerouslySetInnerHTML` 사용을 피하세요.",
        ),
        CweInfo(
            "CWE-22",
            "Path Traversal",
            "경로 조작",
            "high",
            "사용자 입력으로 파일 경로를 만들지 마세요. 불가피하면 파일명만 허용 목록으로 검증하고, "
            "`realpath`/`Path.resolve()`로 정규화한 뒤 허용된 기준 디렉터리 하위인지 확인하세요.",
        ),
        CweInfo(
            "CWE-78",
            "OS Command Injection",
            "OS 명령어 인젝션",
            "critical",
            "셸을 거치는 실행(`os.system`, `shell=True`, `child_process.exec`, `Runtime.exec(String)`)을 "
            "피하고, 인자를 리스트로 전달하는 API(`subprocess.run([...])`, `execFile`, `ProcessBuilder(List)`)"
            "와 입력 허용 목록 검증을 사용하세요.",
        ),
        CweInfo(
            "CWE-798",
            "Hard-coded Credentials",
            "하드코딩된 자격증명",
            "high",
            "비밀값을 소스/설정 파일에서 제거하고 환경변수나 시크릿 매니저(GitHub Secrets, Vault 등)로 "
            "주입하세요. 이미 커밋된 값은 유출된 것으로 간주하고 즉시 폐기·재발급(rotate)하세요.",
        ),
    ]
}

SUPPORTED_CWES = tuple(CATALOG)
