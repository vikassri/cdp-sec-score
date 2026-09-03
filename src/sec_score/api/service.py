from __future__ import annotations

from typing import Any, Optional

import requests

from sec_score.api.schemas import AssessRequest, AssessResponse, CmConnection, OverallSummary
from sec_score.api.store import ReportStore, StoredReport
from sec_score.cm_fetch import fetch_deployment_json
from sec_score.engine import load_rules, run_assessment
from sec_score.html_report import render_html
from sec_score.progress import ProgressCallback, emit_progress
from sec_score.logging_config import get_logger
from sec_score.rules.version import REPORT_TITLE, check_cm_runtime_compatibility, extract_cm_manager_version, resolve_runtime_version

logger = get_logger("sec_score.api.service")


def _fetch_deployment_from_cm(cm: CmConnection) -> dict[str, Any]:
    return fetch_deployment_json(
        cm.cm_url,
        cm.cm_user,
        cm.cm_password,
        api_version=cm.cm_api_version,
        verify_tls=not cm.cm_insecure,
    )


def _build_overall(clusters_data: list[dict[str, Any]]) -> OverallSummary:
    total_pts = sum(c["totalScore"] for c in clusters_data)
    max_pts = sum(c["maximumScore"] for c in clusters_data)
    pct = f"{int((total_pts * 100.0) / max_pts)}%" if max_pts > 0 else "0%"
    return OverallSummary(
        total_score=total_pts,
        maximum_score=max_pts,
        percentage=pct,
        pass_rate_float=round((total_pts * 100.0) / max_pts, 2) if max_pts > 0 else 0.0,
        cluster_count=len(clusters_data),
        rules_executed=sum(c["executedResultsCount"] for c in clusters_data),
        failed_total=sum(c["failedCount"] for c in clusters_data),
        fatal_total=sum(c["fatalFailedCount"] for c in clusters_data),
    )


def run_security_assessment(
    request: AssessRequest,
    store: ReportStore,
    *,
    base_url: str = "",
    on_progress: ProgressCallback | None = None,
    request_id: str | None = None,
) -> AssessResponse:
    log_extra = {"request_id": request_id} if request_id else {}
    if request.cm is not None:
        emit_progress(on_progress, "fetch", "Fetching deployment from Cloudera Manager")
        logger.info("fetching deployment from CM", extra=log_extra)
        try:
            deployment = _fetch_deployment_from_cm(request.cm)
        except requests.exceptions.RequestException as exc:
            raise ValueError(f"Failed to fetch deployment from CM: {exc}") from exc
        except RuntimeError as exc:
            raise ValueError(str(exc)) from exc
    else:
        emit_progress(on_progress, "load", "Loading uploaded deployment JSON")
        deployment = request.deployment or {}

    emit_progress(on_progress, "prepare", "Resolving CM and runtime versions")
    try:
        runtime_version = resolve_runtime_version(deployment, request.target_version, request.cluster)
        cm_manager = extract_cm_manager_version(deployment)
    except ValueError as exc:
        raise ValueError(str(exc)) from exc

    warnings: list[str] = []
    if runtime_version and not runtime_version.is_supported_runtime():
        warnings.append(
            f"Cloudera Runtime {runtime_version.as_str()} is outside supported range 7.1.7–7.3.2; "
            "results may not match your release."
        )
    compat = check_cm_runtime_compatibility(cm_manager, runtime_version)
    if not compat.is_compatible:
        warnings.append(compat.message)

    emit_progress(on_progress, "load", "Loading security rules")
    rules = load_rules(None)
    summaries = run_assessment(
        deployment,
        rules,
        sec_inspector=request.sec_inspector,
        cluster_name_filter=request.cluster,
        customer_id=request.customer_id,
        target_version=request.target_version,
        on_progress=on_progress,
    )

    if not summaries:
        warnings.append("No cluster results produced. Check deployment data and cluster filter.")

    clusters_data = [summary.to_json_obj() for summary in summaries]
    cm_version_str = cm_manager.as_str() if cm_manager else None
    runtime_version_str = runtime_version.as_str() if runtime_version else None
    rule_list_version = rules.rule_list_version
    emit_progress(on_progress, "report", "Generating HTML report")
    html = render_html(
        summaries,
        title=REPORT_TITLE,
        cm_version=cm_version_str,
        runtime_version=runtime_version_str,
    )
    stored = store.save(
        html,
        clusters_data,
        cm_version=cm_version_str,
        rule_list_version=rule_list_version,
    )
    logger.info(
        "report stored",
        extra={
            **log_extra,
            "report_id": stored.report_id,
            "cluster_count": len(clusters_data),
        },
    )

    prefix = base_url.rstrip("/")
    return AssessResponse(
        report_id=stored.report_id,
        cm_version=cm_version_str,
        runtime_version=runtime_version_str,
        rule_list_version=rule_list_version,
        clusters=clusters_data,
        overall=_build_overall(clusters_data),
        preview_url=f"{prefix}/api/v1/reports/{stored.report_id}",
        download_url=f"{prefix}/api/v1/reports/{stored.report_id}/download",
        results_url=f"{prefix}/api/v1/reports/{stored.report_id}/results",
        warnings=warnings,
    )


def get_stored_report(store: ReportStore, report_id: str) -> StoredReport:
    report = store.get(report_id)
    if report is None:
        raise KeyError(f"Report {report_id} not found or expired")
    return report
