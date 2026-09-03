from __future__ import annotations

from sec_score.models import Result, Rule, RuleList, build_result
from sec_score.rules.support_matrix import SUPPORT_MATRIX_URL
from sec_score.rules.version import ProductVersion, check_cm_runtime_compatibility


def find_compatibility_rule(rules: RuleList) -> Rule | None:
    for rule in rules.rule_list:
        if rule.id == 95:
            return rule
    return None


def build_compatibility_result(
    rules: RuleList,
    cm_manager: ProductVersion | None,
    runtime: ProductVersion | None,
) -> Result | None:
    rule = find_compatibility_rule(rules)
    if rule is None:
        return None

    outcome = check_cm_runtime_compatibility(cm_manager, runtime)
    cm_label = cm_manager.as_str() if cm_manager else "unknown"
    runtime_label = runtime.as_str() if runtime else "unknown"
    result_strings = [cm_label, runtime_label]

    passed = outcome.is_compatible
    message = outcome.message if passed else outcome.message
    if not passed and outcome.recommended_cm:
        message = f"{message} Recommended CM: {outcome.recommended_cm}."

    evaluated = build_result(rule, passed, int(rule.score), result_strings)
    return Result(
        rule_id=evaluated.rule_id,
        description="Cloudera Manager / Runtime compatibility (support matrix)",
        service=evaluated.service,
        level=evaluated.level,
        score=evaluated.score,
        is_fatal=evaluated.is_fatal,
        pass_=passed,
        message=message,
        documentation=SUPPORT_MATRIX_URL,
        categories=["Cloudera Manager", "Compatibility"],
        rule_sha1=evaluated.rule_sha1,
        rule_xpath=evaluated.rule_xpath,
    )
