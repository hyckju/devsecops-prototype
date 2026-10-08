# DevSecOps 보안 파이프라인 — 웹 프로토타입

원본 [`NekoNyangYee/dev-sec-ops-pipeline`](https://github.com/NekoNyangYee/dev-sec-ops-pipeline) 의 `backend/`를 그대로 가져와,
**설치 없이 Windows에서 바로 실행**되도록 보정하고 **웹 화면**을 붙인 버전입니다.
API·단계 구성·검사 로직은 원본과 같으며, 원본 CLI(`backend/scripts/scan.py`)도 이 서버에 그대로 붙습니다.

## 실행

**`run-web.bat` 더블클릭** → 브라우저에서 http://127.0.0.1:8000 이 열립니다.

- 필요: Python 3.11+, Git
- 첫 실행 시 가상환경과 의존성(semgrep 포함)을 자동 설치합니다 (수 분).
- API 문서: http://127.0.0.1:8000/docs

수동 실행:

```powershell
python -m venv .venv
.venv\Scripts\pip install -r backend\requirements.txt
.venv\Scripts\python -m uvicorn app.main:app --app-dir backend --port 8000
```

원본 대화형 CLI (서버를 켠 상태에서): `.venv\Scripts\python backend\scripts\scan.py`

## 사용 흐름 (원본과 동일)

1. GitHub 저장소 주소 입력
2. 검사할 CWE 선택 — SQL Injection(89) · XSS(79) · Path Traversal(22) · SSRF(918) · Command Injection(78) · 하드코딩 자격증명(798)
3. 리포트에 표시할 CVE 정보 1~4개 선택 — CVE ID · CWE · CVSS · 설명 · KEV · CPE
4. 파이프라인 6단계가 백그라운드로 실행되고, 화면에서 단계별 진행을 실시간으로 확인
   `Clone → Install → Test → Security Scan → Build → Report`
   웹 화면에서는 Install · Test · Build 도 실제로 실행합니다. 파이썬 저장소는 검사마다 작업 폴더 안에 만든 격리 가상환경(`.ci-venv`)에
   의존성과 pytest·build를 설치해 테스트와 빌드를 돌리므로 서버 환경은 건드리지 않습니다. 설치나 테스트가 실패하면 파이프라인이 `failed`로 끝납니다(보안 검사·리포트는 계속 진행).
   ⚠️ 대상 저장소의 코드(설치 스크립트·테스트)가 이 PC에서 실행되므로 믿을 수 있는 저장소만 검사하세요. 끄려면 `backend/.env`에 `CI_STEPS_ENABLED=false`.
5. 결과: 심각도 요약, CWE별 검사 결과, 취약점 목록(심각도·CWE·최소 CVSS·KEV 필터, 정렬), 텍스트 리포트 복사/다운로드

보안 검사 단계는 CWE마다 **NVD CVE 조회 → Semgrep 룰팩 스캔 → CVE 매핑(CVSS로 심각도 결정) → (키가 있으면) Claude 수정 제안** 순서로 진행합니다.

## 배포 (CD, 웹 화면)

웹 화면에서 **"테스트·보안 검사를 통과하면 이 PC에 배포"**를 켜고 실행하면 Build 다음에 6단계 Deploy가 돕니다 (API: 요청에 `"deploy": true`).

- **CI 게이트**: 설치·테스트·빌드·보안 검사 중 하나라도 실패하면 배포하지 않음
- **보안 게이트**: `high` 이상 취약점이 있으면 배포 차단 → 파이프라인 `failed` (`backend/.env`의 `DEPLOY_BLOCK_SEVERITY`로 조정, `none`이면 차단 안 함)
- **배포 방식**: FastAPI(`app = FastAPI()`)·Flask(`app = Flask(...)`) 앱을 찾아 `backend/deployments/<저장소>/` 에 복사, 전용 가상환경에 설치 후 `127.0.0.1:9000`부터 비어 있는 포트로 실행
- **무중단 교체**: 새 버전이 응답하는 걸 확인한 뒤에만 같은 저장소의 이전 버전을 종료. 새 버전이 뜨지 않으면 이전 버전이 계속 서비스됨
- **관리**: 왼쪽 "배포된 앱"에서 주소 확인·중지 (API: `GET/DELETE /api/v1/deployments/`)
- 지금은 파이썬 웹 앱만 지원하고, 이 PC 안에서만 접속됩니다(127.0.0.1). 서버를 꺼도 배포된 앱은 계속 실행되니 다 쓰면 중지하세요.

## CI/CD 연동 (GitHub Actions)

PR이 올라올 때마다 **Actions 러너 안에서 이 백엔드를 띄워** 검사하고, 결과를 PR 코멘트로 남기는 방식입니다 (외부 서버 불필요).

```
PR 생성/갱신 → Actions
  1. 백엔드 설치·실행 (러너 안, 임시 SQLite)
  2. POST /api/v1/pipelines/  { github_url, ref: PR head SHA, CWE, CVE 표시 항목 }
  3. 6단계 진행 로그 출력 (2~3초 간격 조회)
  4. PR 코멘트 작성/갱신 + Job Summary + 아티팩트(report.md, result.json, 서버 로그)
  5. 보안 게이트: fail-on 이상이면 job 실패 → 브랜치 보호 규칙으로 머지 차단
```

**대상 저장소에 적용**: [`examples/devsecops.yml`](examples/devsecops.yml)을 `.github/workflows/`에 복사하고 `<OWNER>`를 이 저장소를 올린 계정으로 바꿉니다.

```yaml
- uses: <OWNER>/devsecops-prototype@main
  with:
    fail-on: none            # 리포트만 (기본). high 로 바꾸면 high 이상에서 job 실패
    nvd-api-key: ${{ secrets.NVD_API_KEY }}
```

| 입력 | 기본값 | 설명 |
|---|---|---|
| `cwe-ids` | 6종 전체 | 검사할 CWE |
| `cve-fields` | `cve_id,cwe,cvss_score,description` | 리포트 표시 항목 1~4개 |
| `fail-on` | `none` | `critical`·`high`·`medium`·`low` 중 하나로 차단 기준 설정 |
| `nvd-api-key` | 없음 | 권장 (NVD 호출 한도) |
| `anthropic-api-key` | 없음 | AI 수정 제안 |
| `comment` | `true` | PR 코멘트 작성/갱신 (같은 코멘트를 계속 갱신) |

- 비공개 저장소도 `github-token`(기본 `GITHUB_TOKEN`)으로 clone합니다. 토큰은 URL이 아닌 헤더로 전달되어 로그에 남지 않습니다.
- 포크에서 온 PR은 코멘트 권한이 없어 Job Summary와 아티팩트로만 결과가 남습니다.
- 다른 CI나 외부 서버(B안)에서는 `backend/scripts/ci_scan.py --server <주소> --repo-url ... --ref ...`를 직접 실행하면 됩니다 (표준 라이브러리만 사용, 종료 코드 0 통과 · 1 차단 · 2 실패).
- 이 저장소의 [`.github/workflows/ci.yml`](.github/workflows/ci.yml)은 백엔드 테스트 후 같은 액션으로 자기 자신을 검사합니다.

## 원본 대비 변경 사항

동작 방식은 유지하고, 실행 불가·오동작 부분만 고쳤습니다.

| 구분 | 원본 | 변경 | 파일 |
|---|---|---|---|
| DB | PostgreSQL 필수 | 기본 SQLite 파일(`backend/mirae_naeil.db`), `.env`의 `DATABASE_URL`로 PostgreSQL 사용 가능 | `core/config.py`, `db/session.py`, `db/models/*`, `cve_service.py` |
| 진행 상황 | 파이프라인 전체가 트랜잭션 하나 → 끝날 때까지 조회 시 `pending`/`running`만 보임 | 스텝마다 커밋, 요청 커밋 후 백그라운드 시작 | `pipeline_service.py`, `pipeline_runner.py` |
| Windows 콘솔 | 콘솔 출력(✓ 등) 인코딩 오류로 파이프라인이 `running` 상태로 **멈춤** | 출력 실패가 실행을 막지 않게, 서버 출력 UTF-8 | `pipeline_runner.py`, `main.py` |
| Windows 실행 | `npm` 등 `.cmd` 실행 파일·cp949 출력 디코딩 실패 | 실행 파일 경로 해석, UTF-8 디코딩 | `utils/proc.py` (각 스텝·semgrep runner에서 사용) |
| semgrep 찾기 | PATH에 있어야 함 | 가상환경 `Scripts/`도 탐색 | `integrations/semgrep/runner.py` |
| 최신 CVE | 기간 조건 없이 조회 → NVD가 **오래된 순(2000년대 CVE)** 반환 | 최근 120일 CVE를 최신순으로, 없으면 원본 방식 | `integrations/nvd/client.py` |
| 검사 실패 표시 | semgrep 실패 CWE도 리포트에 "Not detected"로 표시 | "Scan error"로 구분, 전부 실패하면 스텝 실패 | `security_scan_step.py`, `report_step.py` |
| Java 전용 룰 | CWE-22·918은 `p/java` 전용 → Java 파일 없는 저장소에서 항상 실패(→ "Not detected") | Java 파일이 없으면 "N/A (Java only)" | `semgrep_service.py`, `security_scan_step.py` |
| KEV·CPE | 리포트 항목은 있으나 값을 채우는 코드가 없어 항상 빈 값 | 매칭 CVE의 CPE, CISA KEV 여부 채움 | `semgrep_service.py`, `security_scan_step.py` |
| AI 제안 | 텍스트 리포트에만 남음 | API 응답 `suggestion` 필드로도 제공 | `pipeline_runner.py`, `schemas/vulnerability.py` |
| 서버 재시작 | 실행 중이던 파이프라인이 영원히 `running` | 시작 시 `failed`로 정리 | `main.py` |
| 웹 화면 | 없음 (CLI · /docs) | `/` 단일 페이지 (원본 API만 사용) | `app/web/index.html` |
| 검사 대상 커밋 | 항상 기본 브랜치만 clone | 선택 필드 `ref`(브랜치·태그·커밋 SHA·`refs/pull/N/head`) — CI에서 PR 커밋 검사 | `schemas/pipeline.py`, `clone_step.py` |
| CI 실행기 | 대화형 CLI(`scan.py`)만 있음 | 비대화형 `ci_scan.py` + 컴포지트 액션 `action.yml` | `scripts/ci_scan.py`, `action.yml` |

API는 **기존 필드를 바꾸지 않고** 요청에 선택 필드 `ref`, 응답에 `suggestion`·`cpe_list`만 추가했고, 리포트 스텝 metadata에 선택 항목·CWE별 결과를 함께 저장합니다.

## 알아둘 점 (원본 설계)

- **CVE 연결 방식**: 탐지된 코드와 CVE를 1:1로 대조하지 않고, **같은 CWE의 최근 CVE 목록에서 순서대로 하나를 연결**해 그 CVSS로 심각도를 정합니다.
  그래서 같은 코드라도 NVD 데이터가 바뀌면 심각도가 달라질 수 있습니다. 화면에는 "동일 유형의 최근 사례"로 표시합니다.
- **CWE-22 · CWE-918**은 Java 룰팩(`p/java`)만 사용하므로 Python·JS 저장소는 검사되지 않습니다(N/A).
- NVD API 키가 없으면 호출 한도(30초당 5회) 때문에 CWE를 많이 고르면 느리거나 일부 조회가 실패할 수 있습니다 → `backend/.env`에 `NVD_API_KEY`.
- 인증이 없으므로 로컬(127.0.0.1)에서만 사용하세요.

## 테스트

```powershell
cd backend
..\.venv\Scripts\python -m pytest -q
```

## 이전 프로토타입

처음 만든 독자 구현(정규식 엔진·선택적 분석·업로드 기능)은 `legacy/secscan-v1/`에 보관되어 있습니다. 필요 없으면 폴더째 삭제해도 됩니다.
