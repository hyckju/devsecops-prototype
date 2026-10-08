# SecScan — 실시간 CVE 반영 · 선택적 분석 CI/CD 보안 파이프라인 (경량 프로토타입)

> 2026 C-리빙랩 · 팀 **수호당** · 작품명 「실시간 CVE 취약점 반영 및 선택적 분석을 통한 효율적인 CI/CD 보안 파이프라인 아키텍처」

PR에서 **바뀐 파일만** 검사하고(선택적 분석), **NVD 최신 CVE와 CISA KEV(실제 악용 중인 취약점)** 동향을
심각도 판단에 반영해, 기준 이상이면 **배포를 자동 차단**하는 CI/CD 보안 게이트의 시연용 프로토타입입니다.
본 서비스(`dev-sec-ops-pipeline`, FastAPI + PostgreSQL + Semgrep)의 핵심 개념을 외부 의존성 없이 단일 패키지로 재구성했습니다.

## 계획서 항목 ↔ 구현

| 계획서(신청서 세부일정) | 프로토타입 구현 | 위치 |
|---|---|---|
| 6월 NVD REST API 연동 + 로컬 캐싱 | NVD CVE API 2.0 CWE별 최근 CVE 조회, CISA KEV 연동, SQLite 캐시(TTL 24h, 실패 시 만료 캐시 대체) | `secscan/threat_intel.py` |
| 7월 CWE 기반 분석 + 필터링 | CWE별 탐지 룰(Python/JS/Java/설정파일), 선택적 분석(변경 파일만 스캔) | `secscan/rules.py`, `secscan/scanner.py` |
| 8월 주요 5종 취약점 + 속도 최적화 | CWE-89·79·22·78·798 (이슈 #10: 918 제외), 선택적 vs 전수 벤치마크(이슈 #11) | `secscan/cwe.py`, `secscan/bench.py` |
| 9월 LLM 연동 | Claude로 원인 분석·수정 코드 생성 (선택, 실패 시 템플릿 권고) | `secscan/ai.py` |
| 10월 GitHub Actions 통합 | PR diff → 스캔 → PR 코멘트 → SARIF 업로드 → 게이트 차단 | `.github/workflows/secscan.yml` |
| 11월 실증(탐지 정확도·속도) / 경진대회 | 웹 대시보드, 합성 대형 저장소 생성기, 벤치마크 | `secscan/server.py`, `secscan gen-demo` |
| (Phase 5 선택) SARIF 출력 | SARIF 2.1.0 (GitHub Code Scanning 호환) | `secscan/report.py` |

## 동작 흐름

```
PR 생성 ─▶ git diff base...HEAD ─▶ 변경 파일만 스캔 (선택적 분석)
                                        │
                                        ▼
                         CWE 5종 룰 매칭 → finding 목록
                                        │
          NVD 최근 CVE / CISA KEV ─────▶│ 심각도 보정 (실제 악용 추세면 한 단계 상향)
          (SQLite 캐시, 24h)             │
                                        ▼
                          (선택) Claude 수정 권고
                                        │
                                        ▼
            Markdown PR 코멘트 · SARIF · JSON ─▶ 게이트: fail-on 이상이면 exit 1 → 머지 차단
```

**심각도 보정 규칙** (`secscan/scanner.py`): 해당 CWE가 최근 180일 동안 CISA KEV에 5건 이상 새로
등재됐거나, 최근 NVD CVE의 평균 CVSS가 9.0 이상이면 기본 심각도를 한 단계 올립니다. 근거는 리포트에 함께 표시됩니다.

## 웹으로 사용하기 (권장)

**`run-dashboard.bat` 더블클릭** → 브라우저에서 http://127.0.0.1:8000 이 열립니다.
(처음 실행 시 가상환경과 의존성을 자동 설치합니다. 수동 실행: `python -m secscan serve`)

1. **코드 가져오기**
   - 📁 **폴더·ZIP** — 프로젝트 폴더나 ZIP을 끌어다 놓기. 코드·설정 파일만 올라가고 `node_modules`·`.git` 등은 자동 제외
   - 🔗 **Git 저장소** — 공개 저장소 주소 입력. *비교 기준 브랜치*를 넣으면 PR처럼 바뀐 파일이 자동 선택됨
   - 📝 **코드 붙여넣기** — 코드 조각을 붙여넣고 바로 검사
   - 🧪 **데모** — 시연용 취약 앱 / 2,000파일 합성 저장소
2. **검사 범위** — 전체 검사, 또는 파일 목록에서 체크한 "변경된 파일만"(선택적 분석)
3. **검사 실행** — 차단 기준·위협 정보·AI 제안 선택 후 실행. 결과는 심각도 카드를 눌러 필터링하고,
   행을 누르면 코드와 수정 방법이 펼쳐집니다. **PR 코멘트 복사** 및 Markdown / SARIF / JSON 다운로드 지원.

가져온 코드는 `.secscan-cache/uploads/`에 저장되며 24시간 후(또는 30개 초과 시) 자동 삭제되고, 서버를 다시 켜면 비워집니다.
Git 가져오기 허용 호스트는 환경변수 `SECSCAN_GIT_HOSTS`(쉼표 구분)로 바꿀 수 있습니다.

## 빠른 시작 (CLI)

```bash
python -m venv .venv
.venv/Scripts/activate            # Windows  (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt   # CLI만 쓸 거면 설치 불필요 (표준 라이브러리만 사용)

# 1) 데모 앱 전수 분석 (NVD/KEV 실시간 조회 포함 — 첫 실행은 NVD 호출 한도 때문에 30~60초)
python -m secscan scan demo/sample-shop

# 2) PR에서 바뀐 파일만 선택적 분석 + 리포트 저장
python -m secscan scan demo/sample-shop --changed-files-from demo/sample-shop/.secscan-changed \
    --markdown reports/pr.md --sarif reports/pr.sarif --json reports/pr.json

# 3) git 저장소에서 base 브랜치 대비 변경분만
python -m secscan scan . --diff-base origin/main

# 4) 선택적 vs 전수 속도 비교 (합성 2,000파일 저장소)
python -m secscan gen-demo demo/large-repo --files 2000 --changed 20
python -m secscan bench demo/large-repo

# 5) 웹 대시보드 (Windows는 run-dashboard.bat 더블클릭)
python -m secscan serve --workspace demo      # http://127.0.0.1:8000
```

주요 옵션: `--fail-on critical|high|medium|low|none`(기본 high) · `--offline`(캐시만) · `--no-intel` ·
`--window-days 14` · `--exclude DIR` · `--ai`(Claude 권고, `ANTHROPIC_API_KEY` 필요) ·
환경변수 `NVD_API_KEY`(있으면 NVD 호출 한도 10배).

종료 코드: `0` 통과 · `1` 차단(기준 이상 취약점) · `2` 실행 오류.

오탐 억제: 해당 줄에 `# secscan:ignore` 또는 `// secscan:ignore` 주석.

## 측정 결과 (로컬, 2026-09-23)

| 항목 | 전수 분석 | 선택적 분석 |
|---|---|---|
| 합성 저장소 2,000파일 / 변경 20파일 | 2,229 ms · 탐지 107건 | 22.5 ms · 탐지 3건 |
| 결과 | | **약 99배 빠름**, PR과 무관한 알림 104건 제거, 변경 파일 내 탐지는 전수와 **일치** |

위협 정보 조회는 첫 실행 약 43초(NVD 무키 한도 30초당 5회), 캐시 적중 시 0.4초. 실제 기업 저장소 기준 수치는 11월 테스트베드 실증에서 측정합니다.

## GitHub Actions 연동

`.github/workflows/secscan.yml`을 대상 저장소에 복사하고 `secscan/` 패키지를 함께 두거나
`pip install git+<이 저장소>`로 설치하면 됩니다. PR마다:

1. `--diff-base origin/<base>`로 변경 파일만 스캔
2. PR 코멘트 작성/갱신 (`gh pr comment --edit-last`)
3. SARIF를 Code Scanning에 업로드 (저장소 설정에서 켜져 있을 때)
4. `high` 이상 발견 시 job 실패 → 브랜치 보호 규칙으로 머지 차단

`NVD_API_KEY`는 저장소 Secrets에 등록하면 사용됩니다. 캐시는 `actions/cache`로 실행 간 재사용됩니다.

## 구조

```
secscan/
  cli.py            명령행 (scan / bench / gen-demo / serve)
  scanner.py        파일 수집, 선택적 분석, 룰 매칭, 심각도 보정
  rules.py          CWE 5종 탐지 룰 (정규식)
  cwe.py            CWE 카탈로그 + 수정 권고 템플릿
  threat_intel.py   NVD + CISA KEV + SQLite 캐시
  ai.py             Claude 수정 권고 (선택)
  report.py         text / Markdown / JSON / SARIF
  bench.py          벤치마크 + 합성 저장소 생성
  server.py         FastAPI 대시보드 API
  sources.py        웹 소스 관리 (업로드 · ZIP · Git · 붙여넣기)
  static/index.html 대시보드 UI
demo/sample-shop/   의도적으로 취약한 시연용 앱 (가짜 자격증명)
tests/              pytest (72개)
```

## 한계와 다음 단계

- 탐지는 **줄 단위 정규식**이라 데이터 흐름(taint)을 추적하지 않습니다 → 오탐/미탐 가능. 본 서비스처럼 Semgrep 룰팩과 병행·교체하는 것을 전제로 합니다.
- 선택적 분석은 **사전 필터**(변경 파일만 읽음) 방식입니다. 파일 간(cross-file) 취약점은 놓칠 수 있어, 야간 전수 스캔(`push` to main)과 병행을 권장합니다.
- 비밀값은 리포트·AI 요청 모두에서 마스킹되며, CWE-798 finding은 주변 코드를 외부로 보내지 않습니다.
- 웹 대시보드는 로컬/사내망용(기본 127.0.0.1)이며 **인증이 없습니다**. 외부에 공개하려면 로그인·업로드 용량 제한·격리된 실행 환경이 먼저 필요합니다.
- 업로드는 경로 조작(zip-slip, `../`, 절대경로)을 막고 스캔 가능한 형식만 저장합니다. Git은 https 공개 저장소·허용 호스트만, 리다이렉트/다른 프로토콜 차단.

## 테스트

```bash
python -m pytest -q
```
