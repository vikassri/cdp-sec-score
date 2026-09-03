from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field, model_validator

from sec_score.cm_fetch import DEFAULT_API_VERSION


class CmConnection(BaseModel):
    cm_url: str = Field(..., description="Cloudera Manager base URL, e.g. https://cm-host:7183")
    cm_user: str = Field(..., min_length=1)
    cm_password: str = Field(..., min_length=1)
    cm_insecure: bool = Field(default=False, description="Skip TLS certificate verification")
    cm_api_version: str = Field(default=DEFAULT_API_VERSION)


class AssessRequest(BaseModel):
    deployment: Optional[dict[str, Any]] = Field(
        default=None,
        description="CM deployment export JSON object",
    )
    cm: Optional[CmConnection] = Field(
        default=None,
        description="Fetch deployment live from Cloudera Manager",
    )
    cluster: Optional[str] = Field(
        default=None,
        description="Comma-separated cluster names to score",
    )
    target_version: Optional[str] = Field(
        default=None,
        description="Override Cloudera Runtime version for rule selection (e.g. 7.3.1)",
    )
    customer_id: Optional[str] = None
    sec_inspector: Optional[dict[str, Any]] = None

    @model_validator(mode="after")
    def validate_source(self) -> AssessRequest:
        has_deployment = self.deployment is not None
        has_cm = self.cm is not None
        if has_deployment == has_cm:
            raise ValueError("Provide exactly one of 'deployment' or 'cm'")
        return self


class OverallSummary(BaseModel):
    total_score: int
    maximum_score: int
    percentage: str
    pass_rate_float: float
    cluster_count: int
    rules_executed: int
    failed_total: int
    fatal_total: int


class AssessResponse(BaseModel):
    report_id: str
    cm_version: Optional[str] = None
    runtime_version: Optional[str] = None
    rule_list_version: Optional[str] = None
    clusters: list[dict[str, Any]]
    overall: OverallSummary
    preview_url: str
    download_url: str
    results_url: str
    warnings: list[str] = Field(default_factory=list)


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    environment: str
    uptime_seconds: float
    supported_runtime_range: str
    support_matrix_url: str
