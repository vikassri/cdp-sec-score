from __future__ import annotations

import json
from importlib import resources
from typing import Any, Optional
from xml.etree.ElementTree import Element

import elementpath
from lxml import etree as lxml_etree

from sec_score.json_xml import build_security_xml
from sec_score.models import Result, ResultsSummary, Rule, RuleList, build_result
from sec_score.xml_fix import fix_xml_issues

CLUSTER_NAME_VAR = "clusterName"
CLUSTER_LIST_XPATH_DEFAULT = "/Security/deployment/ObjectNode/clusters[services/type='HDFS']/name"
TIMESTAMP_XPATH = "/Security/deployment/ObjectNode/timestamp"
CLUSTER_DISPLAYNAME_XPATH = "/Security/deployment/ObjectNode/clusters[name=$clusterName]/displayName"
CLUSTER_VERSION_XPATH = "/Security/deployment/ObjectNode/clusters[name=$clusterName]/version"
CLUSTER_FULLVERSION_XPATH = "/Security/deployment/ObjectNode/clusters[name=$clusterName]/fullVersion"


def _ctx_vars(cluster_name: str) -> dict[str, Any]:
    return {CLUSTER_NAME_VAR: cluster_name}


def _xpath_effective_bool(
    root: Element,
    expr: str,
    variables: dict[str, Any],
) -> bool:
    r = elementpath.select(root, expr, variables=variables)
    if isinstance(r, bool):
        return r
    if isinstance(r, (int, float)):
        return r != 0
    if isinstance(r, list):
        return len(r) > 0
    return r is not None


def _xpath_score_int(
    root: Element,
    expr: str,
    variables: dict[str, Any],
) -> int:
    r = elementpath.select(root, expr, variables=variables)
    if isinstance(r, list):
        if not r:
            return 0
        r = r[0]
    if r is None:
        return 0
    s = str(r).strip()
    if not s:
        return 0
    return int(float(s))


def _extract_rule_strings(
    root: Element,
    expr: str,
    variables: dict[str, Any],
) -> list[str]:
    if not _xpath_effective_bool(root, expr, variables):
        return [""]
    r = elementpath.select(root, expr, variables=variables)
    if isinstance(r, bool):
        return [str(r).lower()] if r else [""]
    if not isinstance(r, list):
        s = str(r).strip() if r is not None else ""
        return [s] if s else [""]
    parts: list[str] = []
    for node in r:
        if hasattr(node, "tag"):
            t = getattr(node, "text", None) or ""
            parts.append(str(t).strip() if t else node.tag)
        else:
            parts.append(str(node))
    return [", ".join(parts)] if parts else [""]


def execute_rule(root: Element, rule: Rule, cluster_name: str) -> Optional[Result]:
    variables = _ctx_vars(cluster_name)
    try:
        if rule.pre_condition_xpath:
            if not _xpath_effective_bool(root, rule.pre_condition_xpath, variables):
                return None
        score = _xpath_score_int(root, rule.score, variables)
        rule_ok = _xpath_effective_bool(root, rule.rule_xpath, variables)
        passed = rule_ok ^ rule.fail_on_true
        result_strings: list[str] = []
        result_strings.extend(_extract_rule_strings(root, rule.rule_xpath, variables))
        for ox in rule.output_x_paths:
            result_strings.extend(_extract_rule_strings(root, ox, variables))
        return build_result(rule, passed, score, result_strings)
    except Exception:
        return None


def _xpath_string(root: Element, expr: str, variables: Optional[dict[str, Any]] = None) -> str:
    variables = variables or {}
    r = elementpath.select(root, expr, variables=variables)
    if isinstance(r, list):
        if not r:
            return ""
        r = r[0]
    if r is None:
        return ""
    if hasattr(r, "text") and r.text:
        return str(r.text).strip()
    return str(r).strip()


def _cluster_name_xpaths(specific: Optional[str]) -> str:
    if not specific:
        return CLUSTER_LIST_XPATH_DEFAULT
    names = [x.strip() for x in specific.split(",") if x.strip()]
    inner = "','".join(names)
    return f"/Security/deployment/ObjectNode/clusters/name[text()=('{inner}')]"


def parse_security_root(xml_bytes: bytes) -> Element:
    """Parse fixed XML; use lxml for resilient parsing."""
    return lxml_etree.fromstring(xml_bytes)


def run_assessment(
    deployment: dict[str, Any],
    rules: RuleList,
    sec_inspector: dict[str, Any] | None = None,
    cluster_name_filter: Optional[str] = None,
    customer_id: Optional[str] = None,
) -> list[ResultsSummary]:
    raw = build_security_xml(deployment, sec_inspector)
    fixed = fix_xml_issues(raw)
    root = parse_security_root(fixed.encode("utf-8"))

    cluster_xpath = _cluster_name_xpaths(cluster_name_filter)
    raw_clusters = elementpath.select(root, cluster_xpath, variables={})
    if raw_clusters is None:
        cluster_ctxs = []
    elif isinstance(raw_clusters, list):
        cluster_ctxs = raw_clusters
    else:
        cluster_ctxs = [raw_clusters]

    deployment_ts = _xpath_string(root, TIMESTAMP_XPATH)
    summaries: list[ResultsSummary] = []

    for item in cluster_ctxs:
        if hasattr(item, "text") and item.text is not None:
            cname = str(item.text).strip()
        else:
            cname = str(item).strip()
        if not cname:
            continue
        variables = _ctx_vars(cname)
        rs = ResultsSummary(
            cluster_name=cname,
            cluster_display_name=_xpath_string(root, CLUSTER_DISPLAYNAME_XPATH, variables),
            version=_xpath_string(root, CLUSTER_VERSION_XPATH, variables),
            full_version=_xpath_string(root, CLUSTER_FULLVERSION_XPATH, variables),
            deployment_timestamp=deployment_ts,
            rule_list_version=rules.rule_list_version,
            customer_id=customer_id,
        )
        for rule in rules.rule_list:
            res = execute_rule(root, rule, cname)
            if res is not None:
                rs.add_result(res)
        summaries.append(rs)
    return summaries


def load_rules(path: Optional[str]) -> RuleList:
    if path:
        with open(path, encoding="utf-8") as f:
            return RuleList.from_dict(json.load(f))
    text = resources.files("sec_score.rules").joinpath("default-rules.json").read_text(encoding="utf-8")
    return RuleList.from_dict(json.loads(text))


def load_json_obj(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        data: Any = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data
