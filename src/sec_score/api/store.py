from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from threading import Lock
from typing import Any, Optional


@dataclass
class StoredReport:
    report_id: str
    html: str
    results: list[dict[str, Any]]
    cm_version: Optional[str]
    rule_list_version: Optional[str]
    created_at: float
    filename: str


class ReportStore:
    def __init__(self, ttl_seconds: int = 3600) -> None:
        self._ttl_seconds = ttl_seconds
        self._reports: dict[str, StoredReport] = {}
        self._lock = Lock()

    def _purge_expired(self) -> None:
        cutoff = time.time() - self._ttl_seconds
        expired = [rid for rid, report in self._reports.items() if report.created_at < cutoff]
        for rid in expired:
            del self._reports[rid]

    def save(
        self,
        html: str,
        results: list[dict[str, Any]],
        *,
        cm_version: Optional[str] = None,
        rule_list_version: Optional[str] = None,
    ) -> StoredReport:
        report_id = uuid.uuid4().hex
        stamp = time.strftime("%Y%m%d-%H%M%S")
        filename = f"cloudera-security-check-{stamp}.html"
        report = StoredReport(
            report_id=report_id,
            html=html,
            results=results,
            cm_version=cm_version,
            rule_list_version=rule_list_version,
            created_at=time.time(),
            filename=filename,
        )
        with self._lock:
            self._purge_expired()
            self._reports[report_id] = report
        return report

    def get(self, report_id: str) -> Optional[StoredReport]:
        with self._lock:
            self._purge_expired()
            return self._reports.get(report_id)
