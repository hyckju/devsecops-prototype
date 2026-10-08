import asyncio

from fastapi import APIRouter, HTTPException, status

from app.services.deployment.local_deployer import list_deployments, stop_deployment

router = APIRouter()


@router.get("/")
async def get_deployments() -> list[dict]:
    """이 PC에 배포돼 있는 앱 목록 (running: 지금 응답 중인지)."""
    return await asyncio.to_thread(list_deployments)


@router.delete("/{key}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_deployment(key: str) -> None:
    """배포된 앱을 중지하고 배포 폴더를 정리한다."""
    if not await asyncio.to_thread(stop_deployment, key):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Deployment {key} not found")
