"""Version profiles and migration helpers for CDP security rules."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sec_score.rules.doc_links import (
    hue_home_directory_permissions_url,
    keytrustee_kms_acl_url,
    normalize_documentation_url,
    os_requirements_url,
    resolve_rule_documentation,
    security_overview_url,
    SUPPORT_MATRIX_URL,
)
from sec_score.rules.version import ProductVersion

DEFAULT_PROFILE = "7.1.7-7.3.2"


@dataclass(frozen=True)
class MigrationProfile:
    key: str
    doc_release: str
    runtime_min: str
    runtime_max: str
    rule_list_version: str
    description: str

    @property
    def runtime_min_tuple(self) -> tuple[int, int, int]:
        parsed = ProductVersion.parse(self.runtime_min)
        if parsed is None:
            raise ValueError(f"Invalid runtime_min in profile {self.key!r}")
        return parsed.as_tuple()

    @property
    def runtime_max_tuple(self) -> tuple[int, int, int]:
        parsed = ProductVersion.parse(self.runtime_max)
        if parsed is None:
            raise ValueError(f"Invalid runtime_max in profile {self.key!r}")
        return parsed.as_tuple()


def doc_release_for_runtime(runtime_label: str) -> str:
    parsed = ProductVersion.parse(runtime_label)
    if parsed is None:
        raise ValueError(f"Invalid runtime label: {runtime_label!r}")
    if parsed.major == 7 and parsed.minor >= 3:
        return "7.3.2"
    return "7.1.9"


MIGRATION_PROFILES: dict[str, MigrationProfile] = {
    "7.1.7": MigrationProfile(
        key="7.1.7",
        doc_release="7.1.9",
        runtime_min="7.1.7",
        runtime_max="7.1.7",
        rule_list_version="cdp-private-cloud-base-7.1.7",
        description="CDP Private Cloud Base 7.1.7",
    ),
    "7.1.8": MigrationProfile(
        key="7.1.8",
        doc_release="7.1.9",
        runtime_min="7.1.8",
        runtime_max="7.1.8",
        rule_list_version="cdp-private-cloud-base-7.1.8",
        description="CDP Private Cloud Base 7.1.8",
    ),
    "7.1.9": MigrationProfile(
        key="7.1.9",
        doc_release="7.1.9",
        runtime_min="7.1.9",
        runtime_max="7.1.9",
        rule_list_version="cdp-private-cloud-base-7.1.9",
        description="CDP Private Cloud Base 7.1.9",
    ),
    "7.3.1": MigrationProfile(
        key="7.3.1",
        doc_release="7.3.2",
        runtime_min="7.3.1",
        runtime_max="7.3.1",
        rule_list_version="cdp-private-cloud-base-7.3.1",
        description="Cloudera Runtime 7.3.1",
    ),
    "7.3.2": MigrationProfile(
        key="7.3.2",
        doc_release="7.3.2",
        runtime_min="7.3.2",
        runtime_max="7.3.2",
        rule_list_version="cdp-private-cloud-base-7.3.2",
        description="Cloudera Runtime 7.3.2",
    ),
    DEFAULT_PROFILE: MigrationProfile(
        key=DEFAULT_PROFILE,
        doc_release="7.3.2",
        runtime_min="7.1.7",
        runtime_max="7.3.2",
        rule_list_version="cdp-private-cloud-base-7.1.7-7.3.2",
        description="CDP Private Cloud Base 7.1.7 through 7.3.2",
    ),
}


def resolve_profile(
    profile_key: str | None = None,
    *,
    runtime_min: str | None = None,
    runtime_max: str | None = None,
    doc_release: str | None = None,
) -> MigrationProfile:
    if profile_key:
        key = profile_key.strip()
        if key not in MIGRATION_PROFILES:
            known = ", ".join(sorted(MIGRATION_PROFILES))
            raise ValueError(f"Unknown profile {key!r}. Choose one of: {known}")
        base = MIGRATION_PROFILES[key]
        if not any((runtime_min, runtime_max, doc_release)):
            return base
        return MigrationProfile(
            key=base.key,
            doc_release=doc_release or base.doc_release,
            runtime_min=runtime_min or base.runtime_min,
            runtime_max=runtime_max or base.runtime_max,
            rule_list_version=base.rule_list_version,
            description=base.description,
        )

    if runtime_min or runtime_max or doc_release:
        min_label = runtime_min or "7.1.7"
        max_label = runtime_max or min_label
        release = doc_release or doc_release_for_runtime(max_label)
        if min_label == max_label:
            version_slug = min_label
        else:
            version_slug = f"{min_label}-{max_label}"
        return MigrationProfile(
            key=version_slug,
            doc_release=release,
            runtime_min=min_label,
            runtime_max=max_label,
            rule_list_version=f"cdp-private-cloud-base-{version_slug}",
            description=f"CDP Private Cloud Base {version_slug}",
        )

    return MIGRATION_PROFILES[DEFAULT_PROFILE]


def rule_specific_documentation(doc_release: str) -> dict[int, str]:
    return {
        95: SUPPORT_MATRIX_URL,
        127: hue_home_directory_permissions_url(doc_release),
        140: keytrustee_kms_acl_url(),
        141: keytrustee_kms_acl_url(),
        151: os_requirements_url(doc_release),
        152: os_requirements_url(doc_release),
    }


def documentation_for_rule(rule_id: int | None, doc_release: str, url: str | None, rule: dict[str, Any] | None = None) -> str | None:
    if rule is not None:
        return resolve_rule_documentation(rule, doc_release)
    if rule_id in rule_specific_documentation(doc_release):
        return rule_specific_documentation(doc_release)[rule_id]
    return normalize_documentation_url(url, rule_id=rule_id, doc_release=doc_release)


def _blob(rule: dict[str, Any]) -> str:
    import json

    return json.dumps(rule, sort_keys=True)


def should_drop_rule(rule: dict[str, Any]) -> bool:
    desc = rule.get("description") or ""
    blob = _blob(rule)
    if desc == "CDH CVE Check":
        return True
    if "SPARK2 CVE" in desc or "CDSW CVE" in desc or desc == "KAFKA CVE Check":
        return True
    if "KeyTrustee Server CVE" in desc:
        return True
    if "version='CDH5'" in blob or "version='CDH6'" in blob:
        return True
    if "SPARK2_ON_YARN" in blob:
        return True
    if "product='SPARK2'" in blob:
        return True
    if "ACCUMULO16" in blob or rule.get("service") == "Accumulo":
        return True
    return False


def _rule_runtime_tuple(rule: dict[str, Any]) -> tuple[int, int, int] | None:
    for key in ("minRuntimeVersion", "maxRuntimeVersion", "minCmVersion", "maxCmVersion"):
        label = rule.get(key)
        if isinstance(label, str) and label.strip():
            parsed = ProductVersion.parse(label.strip())
            if parsed is not None:
                return parsed.as_tuple()
    return None


def rule_in_profile(rule: dict[str, Any], profile: MigrationProfile) -> bool:
    runtime_tuple = _rule_runtime_tuple(rule)
    if runtime_tuple is None:
        return True
    return profile.runtime_min_tuple <= runtime_tuple <= profile.runtime_max_tuple


def patch_rule(rule: dict[str, Any], profile: MigrationProfile) -> dict[str, Any]:
    rid = rule.get("id")
    doc_release = profile.doc_release

    if "documentation" in rule:
        rule["documentation"] = documentation_for_rule(rid, doc_release, rule.get("documentation"), rule)

    if rid == 73 and isinstance(rule.get("ruleXPath"), str):
        rule["ruleXPath"] = rule["ruleXPath"].replace(
            "(number(tokenize(text(),'\\.')[1])=6)]",
            "(number(tokenize(text(),'\\.')[1])>=7)]",
        )

    if rid == 95:
        rule["description"] = "Cloudera Manager / Runtime compatibility (support matrix)"
        rule["passMessage"] = "Cloudera Manager supports the cluster runtime per the official support matrix."
        rule["errorMessage"] = (
            "Cloudera Manager may not support this Cloudera Runtime version. "
            "See the Cloudera Manager support matrix."
        )
        rule["ruleXPath"] = "true()"
        rule["documentation"] = SUPPORT_MATRIX_URL
        rule["categories"] = ["Cloudera Manager", "Compatibility"]

    if rid in (149, 150) and isinstance(rule.get("preConditionXPath"), str):
        rule["preConditionXPath"] = rule["preConditionXPath"].replace(
            "(number(tokenize(text(),'\\.')[1])>=6)]",
            "(number(tokenize(text(),'\\.')[1])>=7)]",
        )
    if rid in (149, 150) and rule.get("documentation") in ("", None):
        rule["documentation"] = security_overview_url(doc_release)

    return rule


def migrate_rule_payload(
    data: dict[str, Any],
    profile: MigrationProfile,
    *,
    drop_out_of_scope: bool = False,
) -> dict[str, Any]:
    rules: list[dict[str, Any]] = data.get("ruleList", [])
    kept: list[dict[str, Any]] = []
    for rule in rules:
        if should_drop_rule(rule):
            continue
        if drop_out_of_scope and not rule_in_profile(rule, profile):
            continue
        kept.append(patch_rule(dict(rule), profile))

    migrated = dict(data)
    migrated["ruleList"] = kept
    migrated["ruleListVersion"] = profile.rule_list_version
    migrated["_comment"] = (
        f"Ruleset aligned to {profile.description}. "
        f"Documentation release segment: {profile.doc_release}. "
        "Legacy CDH 5–6, SPARK2-only, Accumulo, and obsolete parcel CVE checks removed. "
        "Optional minRuntimeVersion/maxRuntimeVersion per rule gate version-specific checks."
    )
    migrated["migrationProfile"] = {
        "profile": profile.key,
        "docRelease": profile.doc_release,
        "runtimeMin": profile.runtime_min,
        "runtimeMax": profile.runtime_max,
    }
    return migrated
