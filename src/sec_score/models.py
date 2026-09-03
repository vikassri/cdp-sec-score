from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    from sec_score.rules.version import CmVersion


def _coerce_score(v: Any) -> str:
    if v is None:
        return "0"
    if isinstance(v, (int, float)):
        return str(int(v))
    return str(v)


def _parse_bool(v: Any, default: bool = False) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("true", "1", "yes"):
            return True
        if s in ("false", "0", "no", ""):
            return False
        return default
    if v is None:
        return default
    return bool(v)


@dataclass
class Rule:
    """Matches sec-score / Jackson Rule DTO JSON shape."""

    rule_xpath: str
    description: str = ""
    id: int = 0
    level: int = 0
    service: str = ""
    fatal: bool = False
    pass_message: str = ""
    error_message: str = ""
    documentation: str = ""
    score: str = "0"
    fail_on_true: bool = False
    pre_condition_xpath: Optional[str] = None
    categories: list[str] = field(default_factory=list)
    output_x_paths: list[str] = field(default_factory=list)
    min_cm_version: Optional[str] = None
    max_cm_version: Optional[str] = None
    min_runtime_version: Optional[str] = None
    max_runtime_version: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Rule:
        return cls(
            id=int(d.get("id", 0)),
            pre_condition_xpath=d.get("preConditionXPath"),
            rule_xpath=d.get("ruleXPath") or "",
            level=int(d.get("level", 0)),
            description=d.get("description") or "",
            service=d.get("service") or "",
            fatal=_parse_bool(d.get("fatal")),
            error_message=d.get("errorMessage") or "",
            pass_message=d.get("passMessage") or "",
            documentation=d.get("documentation") or "",
            score=_coerce_score(d.get("score", 0)),
            fail_on_true=_parse_bool(d.get("failOnTrue")),
            categories=list(d.get("categories") or []),
            output_x_paths=list(d.get("outputXPaths") or []),
            min_cm_version=d.get("minCmVersion"),
            max_cm_version=d.get("maxCmVersion"),
            min_runtime_version=d.get("minRuntimeVersion") or d.get("minCmVersion"),
            max_runtime_version=d.get("maxRuntimeVersion") or d.get("maxCmVersion"),
        )


@dataclass
class RuleList:
    rule_list_version: Optional[str]
    rule_list: list[Rule]

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> RuleList:
        rules = [Rule.from_dict(x) for x in d.get("ruleList", [])]
        return cls(rule_list_version=d.get("ruleListVersion"), rule_list=rules)

    def filter_for_version(self, version: "CmVersion") -> RuleList:
        from sec_score.rules.version import rule_applies_to_version

        filtered = [
            rule
            for rule in self.rule_list
            if rule.id != 95
            and rule_applies_to_version(
                rule.min_runtime_version,
                rule.max_runtime_version,
                version,
            )
        ]
        return RuleList(rule_list_version=self.rule_list_version, rule_list=filtered)


@dataclass
class Result:
    rule_id: int
    description: str
    service: str
    level: int
    score: int
    is_fatal: bool
    pass_: bool
    message: str
    documentation: str
    categories: list[str]
    rule_sha1: str
    rule_xpath: str

    def to_json_obj(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "description": self.description,
            "service": self.service,
            "level": self.level,
            "score": self.score,
            "fatal": self.is_fatal,
            "pass": self.pass_,
            "message": self.message,
            "documentation": self.documentation,
            "categories": self.categories,
            "ruleSha1": self.rule_sha1,
            "ruleXpath": self.rule_xpath,
        }


def build_result(rule: Rule, passed: bool, evaluated_score: int, result_strings: list[str]) -> Result:
    tmpl_ok = rule.pass_message or ""
    tmpl_bad = rule.error_message or ""
    fmt = tmpl_ok if passed else tmpl_bad
    try:
        message = fmt.format(*result_strings)
    except (IndexError, KeyError):
        message = fmt

    return Result(
        rule_id=rule.id,
        description=rule.description,
        service=rule.service,
        level=rule.level,
        score=evaluated_score,
        is_fatal=rule.fatal,
        pass_=passed,
        message=message,
        documentation=rule.documentation,
        categories=list(rule.categories),
        rule_sha1=hashlib.sha1(rule.rule_xpath.encode("utf-8")).hexdigest(),
        rule_xpath=rule.rule_xpath,
    )


@dataclass
class ResultsSummary:
    cluster_name: str
    cluster_display_name: str
    version: str
    full_version: str
    deployment_timestamp: str
    rule_list_version: Optional[str]
    cm_version: Optional[str] = None
    runtime_version: Optional[str] = None
    customer_id: Optional[str] = None
    result_list: list[Result] = field(default_factory=list)
    total_score: int = 0
    maximum_score: int = 0
    has_fatal_failures: bool = False

    def add_result(self, res: Result) -> None:
        self.result_list.append(res)
        self.maximum_score += res.score
        if res.pass_:
            self.total_score += res.score
        elif res.is_fatal:
            self.has_fatal_failures = True

    def percentage(self) -> str:
        if self.maximum_score <= 0:
            return "0%"
        return f"{int((self.total_score * 100.0) / self.maximum_score)}%"

    def pass_rate_float(self) -> float:
        if self.maximum_score <= 0:
            return 0.0
        return (self.total_score * 100.0) / self.maximum_score

    def to_json_obj(self) -> dict[str, Any]:
        passed_count = sum(1 for r in self.result_list if r.pass_)
        failed_count = len(self.result_list) - passed_count
        fatal_failed_count = sum(1 for r in self.result_list if not r.pass_ and r.is_fatal)
        return {
            "clusterName": self.cluster_name,
            "clusterDisplayName": self.cluster_display_name,
            "version": self.version,
            "fullVersion": self.full_version,
            "deploymentTimestamp": self.deployment_timestamp,
            "ruleListVersion": self.rule_list_version,
            "cmVersion": self.cm_version,
            "runtimeVersion": self.runtime_version,
            "customerId": self.customer_id,
            "resultList": [r.to_json_obj() for r in self.result_list],
            "totalScore": self.total_score,
            "maximumScore": self.maximum_score,
            "hasFatalFailures": self.has_fatal_failures,
            "percentage": self.percentage(),
            "passRateFloat": round(self.pass_rate_float(), 2),
            "executedResultsCount": len(self.result_list),
            "passedCount": passed_count,
            "failedCount": failed_count,
            "fatalFailedCount": fatal_failed_count,
        }
