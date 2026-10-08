"""배포 스텝 (CD): CI와 보안 게이트를 통과했을 때만 이 PC에 앱을 배포한다."""

import asyncio
import logging
from datetime import datetime, timezone

from app.core.config import settings
from app.core.constants import StepStatus
from app.services.pipeline.step_executor import StepResult

logger = logging.getLogger(__name__)

_STEP_TYPE = "deploy"
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def blocking_vulnerabilities(vulnerabilities: list[dict], block_on: str) -> list[dict]:
    """block_on 이상 심각도의 취약점 목록. block_on이 none이면 차단하지 않는다."""
    limit = _SEVERITY_RANK.get((block_on or "none").lower())
    if limit is None:
        return []
    return [v for v in vulnerabilities if _SEVERITY_RANK.get(str(v.get("severity", "")).lower(), 9) <= limit]


class DeployStep:
    async def run(self, context: dict) -> StepResult:
        started_at = datetime.now(tz=timezone.utc)

        def result(status: StepStatus, log: str = "", error: str = "", metadata: dict | None = None) -> StepResult:
            return StepResult(type=_STEP_TYPE, status=status, log=log, error=error, metadata=metadata or {},
                              started_at=started_at, finished_at=datetime.now(tz=timezone.utc))

        # ── 1. CI 게이트: 앞 단계가 실패했으면 배포하지 않는다 ──────────────
        statuses = {s.type: s.status for s in context.get("_step_result_objects", [])}
        failed = [t for t in ("install", "test", "security_scan", "build") if statuses.get(t) == StepStatus.FAILED]
        if failed:
            return result(StepStatus.SKIPPED, log=f"앞 단계 실패({', '.join(failed)})로 배포하지 않았습니다.")
        if statuses.get("security_scan") != StepStatus.SUCCESS:
            return result(StepStatus.SKIPPED, log="보안 검사가 완료되지 않아 배포하지 않았습니다.")

        # ── 2. 보안 게이트: 기준 이상 취약점이 있으면 배포 차단 ──────────────
        block_on = settings.DEPLOY_BLOCK_SEVERITY
        blocking = blocking_vulnerabilities(context.get("vulnerabilities", []), block_on)
        if blocking:
            counts: dict[str, int] = {}
            for v in blocking:
                counts[v.get("severity", "?")] = counts.get(v.get("severity", "?"), 0) + 1
            summary = ", ".join(f"{k} {n}건" for k, n in counts.items())
            return result(
                StepStatus.FAILED,
                error=f"보안 게이트: {block_on} 이상 취약점({summary})이 있어 배포를 차단했습니다.",
                metadata={"blocked": True, "blocking_count": len(blocking)},
            )

        if context.get("language") != "python":
            return result(StepStatus.SKIPPED, log=f"자동 배포는 파이썬 웹 앱(FastAPI·Flask)만 지원합니다 (감지된 언어: {context.get('language')}).")

        # ── 3. 배포 ────────────────────────────────────────────────────────
        from app.services.deployment.local_deployer import DeployError, deploy

        try:
            dep, log = await asyncio.to_thread(
                deploy,
                context.get("repo_path", ""),
                context.get("github_url", ""),
                context.get("pipeline_id", ""),
                context.get("commit_sha"),
            )
        except DeployError as exc:
            return result(StepStatus.FAILED, error=str(exc))
        return result(StepStatus.SUCCESS, log=log, metadata={"url": dep.url, "open_url": dep.open_url, "port": dep.port, "entry": dep.entry, "key": dep.key})
