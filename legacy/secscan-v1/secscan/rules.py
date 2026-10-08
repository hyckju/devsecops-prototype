"""내장 탐지 룰 (정규식 기반 라인 매칭).

프로토타입은 외부 도구 없이 동작하도록 경량 정규식 룰을 사용한다. 데이터 흐름(taint) 분석이 아니므로
오탐/미탐이 있을 수 있으며, 운영 단계에서는 Semgrep 등 SAST 엔진으로 교체/병행하는 것을 전제로 한다.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

PY, JS, JAVA, CONFIG = "python", "javascript", "java", "config"
CODE = frozenset({PY, JS, JAVA})
ALL = frozenset({PY, JS, JAVA, CONFIG})


@dataclass(frozen=True)
class Rule:
    id: str
    cwe: str
    languages: frozenset[str]
    pattern: re.Pattern[str]
    message: str
    severity: str | None = None  # None이면 CWE 기본 심각도
    secret: bool = False  # 스니펫의 비밀값을 마스킹
    skip_comments: bool = True


def _r(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


_SQL_VERB = r"(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE)\b"

RULES: list[Rule] = [
    # ---------------- CWE-89 SQL Injection ----------------
    Rule("sqli.py.fstring-execute", "CWE-89", frozenset({PY}),
         _r(r"""\.(?:execute|executemany|executescript|raw)\s*\(\s*f["']"""),
         "f-string으로 만든 SQL을 바로 실행합니다."),
    Rule("sqli.py.format-execute", "CWE-89", frozenset({PY}),
         _r(r"""\.(?:execute|executemany|raw)\s*\(\s*["'][^"']*["']\s*(?:%\s*[\w(]|\.format\s*\()"""),
         "% / .format()으로 포매팅한 SQL을 실행합니다."),
    Rule("sqli.py.fstring-query", "CWE-89", frozenset({PY}),
         _r(r"""f["']\s*""" + _SQL_VERB + r"""[^"']*\{""", re.I),
         "f-string 보간으로 SQL 쿼리를 구성합니다."),
    Rule("sqli.js.template-query", "CWE-89", frozenset({JS}),
         _r(r"""`\s*""" + _SQL_VERB + r"""[^`]*\$\{""", re.I),
         "템플릿 리터럴 보간으로 SQL 쿼리를 구성합니다."),
    Rule("sqli.java.concat-execute", "CWE-89", frozenset({JAVA}),
         _r(r"""\.(?:executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery)\s*\([^;]*["']\s*\+"""),
         "문자열 연결로 만든 SQL을 실행합니다."),
    Rule("sqli.any.concat-query", "CWE-89", CODE,
         _r(r"""(?:"\s*""" + _SQL_VERB + r"""[^"]*"|'\s*""" + _SQL_VERB + r"""[^']*')\s*\+\s*[\w(]""", re.I),
         "문자열 연결(+)로 SQL 쿼리를 구성합니다."),

    # ---------------- CWE-79 XSS ----------------
    Rule("xss.js.inner-html", "CWE-79", frozenset({JS}),
         _r(r"""\.(?:innerHTML|outerHTML)\s*\+?=\s*(?!\s*["'][^"'`$+]*["']\s*;?\s*$)"""),
         "innerHTML/outerHTML에 동적 값을 대입합니다."),
    Rule("xss.js.document-write", "CWE-79", frozenset({JS}),
         _r(r"""\bdocument\.write(?:ln)?\s*\("""),
         "document.write()로 HTML을 출력합니다."),
    Rule("xss.js.insert-adjacent", "CWE-79", frozenset({JS}),
         _r(r"""\.insertAdjacentHTML\s*\("""),
         "insertAdjacentHTML()로 HTML을 삽입합니다."),
    Rule("xss.js.dangerously-set", "CWE-79", frozenset({JS}),
         _r(r"""dangerouslySetInnerHTML"""),
         "React dangerouslySetInnerHTML을 사용합니다."),
    Rule("xss.js.send-html", "CWE-79", frozenset({JS}),
         _r(r"""\bres\.(?:send|write|end)\s*\(\s*(?:`[^`]*<\w[^`]*\$\{|["'][^"']*<\w[^"']*["']\s*\+)"""),
         "요청 값을 포함한 HTML 문자열을 응답으로 보냅니다."),
    Rule("xss.py.render-template-string", "CWE-79", frozenset({PY}),
         _r(r"""\brender_template_string\s*\(\s*(?!\)|["'][^"']*["']\s*[,)])"""),
         "동적 문자열을 render_template_string()으로 렌더링합니다(SSTI/XSS)."),
    Rule("xss.py.mark-safe", "CWE-79", frozenset({PY}),
         _r(r"""\b(?:Markup|mark_safe)\s*\(\s*(?:f["']|[^)"']*\+|[^)]*\.format\s*\()"""),
         "동적 문자열을 Markup/mark_safe로 이스케이프 해제합니다."),
    Rule("xss.py.return-html-fstring", "CWE-79", frozenset({PY}),
         _r(r"""\breturn\s+f["'][^"']*<\w[^"']*\{"""),
         "보간된 값을 포함한 HTML을 그대로 반환합니다."),
    Rule("xss.java.writer-print", "CWE-79", frozenset({JAVA}),
         _r(r"""getWriter\(\)\s*\.\s*(?:print|println|write)\s*\([^;]*(?:getParameter|\+)"""),
         "요청 파라미터를 이스케이프 없이 응답에 출력합니다."),

    # ---------------- CWE-22 Path Traversal ----------------
    Rule("path.py.open-dynamic", "CWE-22", frozenset({PY}),
         _r(r"""(?<![\w.])open\s*\(\s*(?:f["'][^"']*\{|[^,)]*\+|[^,)]*request\.)"""),
         "동적으로 구성한 경로로 파일을 엽니다."),
    Rule("path.py.send-file", "CWE-22", frozenset({PY}),
         _r(r"""\bsend_file\s*\(\s*(?:f["']|[^,)]*\+|[^,)]*request\.)"""),
         "동적 경로를 send_file()로 전송합니다."),
    Rule("path.py.join-request", "CWE-22", frozenset({PY}),
         _r(r"""os\.path\.join\s*\([^)]*request\.(?:args|form|values|json|GET|POST)"""),
         "요청 값을 os.path.join()에 그대로 사용합니다."),
    Rule("path.js.fs-dynamic", "CWE-22", frozenset({JS}),
         _r(r"""\bfs\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync)\s*\([^)]*(?:req\.|\+|\$\{)"""),
         "요청 값/동적 문자열로 파일 시스템에 접근합니다."),
    Rule("path.js.send-file", "CWE-22", frozenset({JS}),
         _r(r"""\bres\.(?:sendFile|download)\s*\([^)]*(?:req\.|\+|\$\{)"""),
         "요청 값으로 만든 경로의 파일을 전송합니다."),
    Rule("path.java.file-dynamic", "CWE-22", frozenset({JAVA}),
         _r(r"""new\s+File(?:InputStream|Reader|OutputStream|Writer)?\s*\([^;]*(?:getParameter|\+\s*\w)"""),
         "요청 값/문자열 연결로 파일 경로를 구성합니다."),
    Rule("path.java.paths-get", "CWE-22", frozenset({JAVA}),
         _r(r"""Paths\.get\s*\([^;]*(?:getParameter|\+\s*\w)"""),
         "요청 값/문자열 연결로 Path를 구성합니다."),

    # ---------------- CWE-78 Command Injection ----------------
    Rule("cmd.py.os-system", "CWE-78", frozenset({PY}),
         _r(r"""\bos\.(?:system|popen)\s*\(\s*(?!["'][^"']*["']\s*\))"""),
         "동적 문자열을 os.system/os.popen으로 셸 실행합니다."),
    Rule("cmd.py.shell-true", "CWE-78", frozenset({PY}),
         _r(r"""\bsubprocess\.\w+\s*\([^)]*shell\s*=\s*True"""),
         "subprocess를 shell=True로 실행합니다."),
    Rule("cmd.js.exec", "CWE-78", frozenset({JS}),
         _r(r"""(?:child_process\.|(?<![.\w]))(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[^,)]*\+|[A-Za-z_$][\w$.]*\s*[,)])"""),
         "동적 명령 문자열을 child_process.exec로 셸 실행합니다."),
    Rule("cmd.js.spawn-shell", "CWE-78", frozenset({JS}),
         _r(r"""\bspawn(?:Sync)?\s*\([^)]*shell\s*:\s*true"""),
         "spawn을 shell:true 옵션으로 실행합니다."),
    Rule("cmd.java.runtime-exec", "CWE-78", frozenset({JAVA}),
         _r(r"""Runtime\.getRuntime\(\)\s*\.\s*exec\s*\(\s*(?!["'][^"']*["']\s*\))"""),
         "동적 문자열을 Runtime.exec()로 실행합니다."),
    Rule("cmd.java.process-builder", "CWE-78", frozenset({JAVA}),
         _r(r"""new\s+ProcessBuilder\s*\([^;]*(?:\+\s*\w|getParameter|"(?:sh|bash|cmd(?:\.exe)?)"\s*,\s*"(?:-c|/c)")"""),
         "셸/동적 인자로 ProcessBuilder를 생성합니다."),

    # ---------------- CWE-798 Hard-coded Credentials ----------------
    Rule("secret.private-key", "CWE-798", ALL,
         _r(r"""-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"""),
         "개인 키가 파일에 포함되어 있습니다.", severity="critical", secret=True, skip_comments=False),
    Rule("secret.aws-access-key", "CWE-798", ALL,
         _r(r"""\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"""),
         "AWS 액세스 키로 보이는 값이 있습니다.", severity="critical", secret=True, skip_comments=False),
    Rule("secret.token-format", "CWE-798", ALL,
         _r(r"""\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-ant-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35})\b"""),
         "알려진 서비스 토큰 형식의 값이 있습니다.", severity="critical", secret=True, skip_comments=False),
    Rule("secret.assignment", "CWE-798", ALL,
         _r(r"""(?i)\b[\w-]*?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|private[_-]?key)[\w-]*["']?\s*[:=]\s*["']([^"'\s]{6,})["']"""),
         "자격증명으로 보이는 값이 코드에 하드코딩되어 있습니다.", secret=True),
    Rule("secret.env-assignment", "CWE-798", frozenset({CONFIG}),
         _r(r"""(?i)^\s*(?:export\s+)?[A-Z0-9_.-]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY)[A-Z0-9_.-]*\s*[=:]\s*([^\s"'#$]{6,})\s*$"""),
         "설정 파일에 자격증명 값이 평문으로 들어 있습니다.", secret=True, skip_comments=False),
]

# 명백한 자리표시자는 하드코딩 자격증명으로 보지 않는다.
_PLACEHOLDER = re.compile(
    r"(?i)^(?:x+|\*+|\.+|<.*>|\{.*\}|\$\{.*\}|%\(.*\)s|changeme_placeholder|your[_-].*|example.*|dummy.*|"
    r"placeholder.*|replace[_-]?me.*|todo|none|null|undefined|test|password|secret)$"
)
_SECRET_VALUE_RULES = {"secret.assignment", "secret.env-assignment"}


def is_placeholder(rule: Rule, match: re.Match[str]) -> bool:
    if rule.id not in _SECRET_VALUE_RULES or not match.groups():
        return False
    return bool(_PLACEHOLDER.match(match.group(1)))


def rules_for(language: str) -> list[Rule]:
    return [r for r in RULES if language in r.languages]
