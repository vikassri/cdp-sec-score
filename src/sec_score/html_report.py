from __future__ import annotations

import json
from datetime import datetime

from jinja2 import Environment, PackageLoader, select_autoescape

from sec_score.models import ResultsSummary


def render_html(
    summaries: list[ResultsSummary],
    title: str = "Cloudera Security Check",
    cm_version: str | None = None,
    runtime_version: str | None = None,
) -> str:
    env = Environment(
        loader=PackageLoader("sec_score", "templates"),
        autoescape=select_autoescape(["html", "xml"]),
    )
    tmpl = env.get_template("report.html")
    clusters_data = [s.to_json_obj() for s in summaries]
    total_pts = sum(c["totalScore"] for c in clusters_data)
    max_pts = sum(c["maximumScore"] for c in clusters_data)
    overall_pct = f"{int((total_pts * 100.0) / max_pts)}%" if max_pts > 0 else "0%"
    overall = {
        "totalScore": total_pts,
        "maximumScore": max_pts,
        "percentage": overall_pct,
        "passRateFloat": round((total_pts * 100.0) / max_pts, 2) if max_pts > 0 else 0.0,
        "clusterCount": len(clusters_data),
        "rulesExecuted": sum(c["executedResultsCount"] for c in clusters_data),
        "failedTotal": sum(c["failedCount"] for c in clusters_data),
        "fatalTotal": sum(c["fatalFailedCount"] for c in clusters_data),
    }
    if not cm_version and clusters_data:
        cm_version = clusters_data[0].get("cmVersion")
    if not runtime_version and clusters_data:
        runtime_version = clusters_data[0].get("runtimeVersion")
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M")
    return tmpl.render(
        title=title,
        cm_version=cm_version,
        runtime_version=runtime_version,
        clusters=clusters_data,
        clusters_json=json.dumps(clusters_data, indent=2),
        overall=overall,
        generated_at=generated_at,
    )
