from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

from sec_score import __version__
from sec_score.api.progress_stream import assessment_event_stream
from sec_score.api.schemas import AssessRequest, AssessResponse, HealthResponse
from sec_score.api.service import get_stored_report, run_security_assessment
from sec_score.api.store import ReportStore
from sec_score.config import Settings
from sec_score.logging_config import get_logger
from sec_score.rules.support_matrix import SUPPORT_MATRIX_URL, support_matrix_payload

router = APIRouter(tags=["security-check"])
logger = get_logger("sec_score.api.routes")


def _store(request: Request) -> ReportStore:
    return request.app.state.report_store


def _base_url(request: Request) -> str:
    return str(request.base_url).rstrip("/")


def _settings(request: Request) -> Settings:
    return request.app.state.settings


@router.get("/health", response_model=HealthResponse)
def health_check(request: Request) -> HealthResponse:
    settings = _settings(request)
    started_at = getattr(request.app.state, "started_at", time.time())
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=__version__,
        environment=settings.environment,
        uptime_seconds=round(time.time() - started_at, 2),
        supported_runtime_range="7.1.7–7.3.2",
        support_matrix_url=SUPPORT_MATRIX_URL,
    )


@router.get("/support-matrix")
def support_matrix() -> dict[str, object]:
    return support_matrix_payload()


@router.post("/assess/stream")
async def assess_deployment_stream(request: Request, body: AssessRequest) -> StreamingResponse:
    store = _store(request)
    base_url = _base_url(request)
    return StreamingResponse(
        assessment_event_stream(body, store, base_url=base_url),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("/assess/file/stream")
async def assess_uploaded_file_stream(
    request: Request,
    deployment_file: UploadFile = File(..., description="CM deployment export JSON"),
    cluster: str | None = Form(default=None),
    target_version: str | None = Form(default=None),
    customer_id: str | None = Form(default=None),
) -> StreamingResponse:
    raw = await deployment_file.read()
    try:
        deployment: dict[str, Any] = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON deployment file") from exc

    if not isinstance(deployment, dict):
        raise HTTPException(status_code=400, detail="Deployment JSON must be an object")

    body = AssessRequest(
        deployment=deployment,
        cluster=cluster,
        target_version=target_version,
        customer_id=customer_id,
    )
    return await assess_deployment_stream(request, body)


@router.post("/assess", response_model=AssessResponse)
async def assess_deployment(request: Request, body: AssessRequest) -> AssessResponse:
    store = _store(request)
    base_url = _base_url(request)
    request_id = getattr(request.state, "request_id", None)
    try:
        response = await asyncio.to_thread(
            run_security_assessment,
            body,
            store,
            base_url=base_url,
            request_id=request_id,
        )
        logger.info(
            "assessment completed",
            extra={
                "request_id": request_id,
                "report_id": response.report_id,
                "cluster_count": response.overall.cluster_count,
            },
        )
        return response
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/assess/file", response_model=AssessResponse)
async def assess_uploaded_file(
    request: Request,
    deployment_file: UploadFile = File(..., description="CM deployment export JSON"),
    cluster: str | None = Form(default=None),
    target_version: str | None = Form(default=None),
    customer_id: str | None = Form(default=None),
) -> AssessResponse:
    raw = await deployment_file.read()
    try:
        deployment: dict[str, Any] = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON deployment file") from exc

    if not isinstance(deployment, dict):
        raise HTTPException(status_code=400, detail="Deployment JSON must be an object")

    body = AssessRequest(
        deployment=deployment,
        cluster=cluster,
        target_version=target_version,
        customer_id=customer_id,
    )
    return await assess_deployment(request, body)


@router.get("/reports/{report_id}", response_class=HTMLResponse)
def preview_report(request: Request, report_id: str) -> HTMLResponse:
    store = _store(request)
    try:
        report = get_stored_report(store, report_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return HTMLResponse(content=report.html)


@router.get("/reports/{report_id}/download")
def download_report(request: Request, report_id: str) -> Response:
    store = _store(request)
    try:
        report = get_stored_report(store, report_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(
        content=report.html,
        media_type="text/html",
        headers={"Content-Disposition": f'attachment; filename="{report.filename}"'},
    )


@router.get("/reports/{report_id}/results")
def report_results(request: Request, report_id: str) -> JSONResponse:
    store = _store(request)
    try:
        report = get_stored_report(store, report_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return JSONResponse(
        {
            "reportId": report.report_id,
            "cmVersion": report.cm_version,
            "ruleListVersion": report.rule_list_version,
            "clusters": report.results,
        }
    )
