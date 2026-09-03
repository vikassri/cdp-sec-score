"""Version parsing for Cloudera Manager and Cloudera Runtime."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional

from sec_score.rules.support_matrix import (
    CM_TO_RUNTIME,
    MATRIX_DOC_URL,
    RUNTIME_MIN_CM,
    SUPPORTED_RUNTIME_MAX,
    SUPPORTED_RUNTIME_MIN,
    CompatibilityResult,
)

REPORT_TITLE = "Cloudera Security Check"

_VERSION_PREFIX_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)")
_SP_RE = re.compile(r"\bSP\s*(\d+)\b", re.IGNORECASE)
_CHF_RE = re.compile(r"\bCHF\s*(\d+)\b", re.IGNORECASE)


@dataclass(frozen=True, order=True)
class ProductVersion:
    major: int
    minor: int
    patch: int
    service_pack: int = 0
    hotfix: int = 0
    raw: str = ""

    @classmethod
    def parse(cls, raw: str | None) -> Optional[ProductVersion]:
        if not raw or not str(raw).strip():
            return None
        text = str(raw).strip()
        match = _VERSION_PREFIX_RE.match(text)
        if not match:
            parts = text.split(".")
            if len(parts) < 2:
                return None
            try:
                major = int(parts[0])
                minor = int(parts[1])
                patch = int(re.match(r"(\d+)", parts[2]).group(1)) if len(parts) > 2 else 0
            except (ValueError, AttributeError):
                return None
        else:
            major = int(match.group(1))
            minor = int(match.group(2))
            patch = int(match.group(3))

        sp_match = _SP_RE.search(text)
        chf_match = _CHF_RE.search(text)
        service_pack = int(sp_match.group(1)) if sp_match else 0
        hotfix = int(chf_match.group(1)) if chf_match else 0
        return cls(
            major=major,
            minor=minor,
            patch=patch,
            service_pack=service_pack,
            hotfix=hotfix,
            raw=text,
        )

    def as_tuple(self) -> tuple[int, int, int]:
        return (self.major, self.minor, self.patch)

    def as_str(self) -> str:
        if self.raw:
            return self.raw
        base = f"{self.major}.{self.minor}.{self.patch}"
        if self.service_pack:
            return f"{base} SP{self.service_pack}"
        return base

    def family_key(self) -> str:
        """Runtime family key used in support matrix lookups (e.g. 7.3.1)."""
        return f"{self.major}.{self.minor}.{self.patch}"

    def cm_line_key(self) -> str:
        """CM line key (major.minor.patch of CM, e.g. 7.13.1)."""
        return f"{self.major}.{self.minor}.{self.patch}"

    def is_supported_runtime(self) -> bool:
        return SUPPORTED_RUNTIME_MIN <= self.as_tuple() <= SUPPORTED_RUNTIME_MAX

    def matches_label(self, label: str) -> bool:
        parsed = ProductVersion.parse(label)
        if parsed is None:
            return False
        if self.as_tuple() != parsed.as_tuple():
            return False
        if parsed.service_pack and self.service_pack != parsed.service_pack:
            return False
        return True

    def runtime_at_least(self, minimum_label: str) -> bool:
        minimum = ProductVersion.parse(minimum_label)
        if minimum is None:
            return True
        if self.as_tuple() > minimum.as_tuple():
            return True
        if self.as_tuple() < minimum.as_tuple():
            return False
        return self.service_pack >= minimum.service_pack


# Backward-compatible alias used across the codebase.
CmVersion = ProductVersion


def extract_cm_manager_version(deployment: dict[str, Any]) -> Optional[ProductVersion]:
    version_info = deployment.get("versionInfo")
    if not isinstance(version_info, dict):
        return None
    return ProductVersion.parse(version_info.get("version"))


def extract_cluster_runtime_version(deployment: dict[str, Any], cluster_name: str | None = None) -> Optional[ProductVersion]:
    clusters = deployment.get("clusters")
    if not isinstance(clusters, list) or not clusters:
        return None
    selected = clusters
    if cluster_name:
        names = {n.strip() for n in cluster_name.split(",") if n.strip()}
        selected = [c for c in clusters if isinstance(c, dict) and c.get("name") in names]
        if not selected:
            selected = clusters
    for cluster in selected:
        if not isinstance(cluster, dict):
            continue
        for key in ("fullVersion", "version"):
            parsed = ProductVersion.parse(cluster.get(key))
            if parsed is not None:
                return parsed
    return None


def resolve_runtime_version(
    deployment: dict[str, Any],
    override: str | None = None,
    cluster_name: str | None = None,
) -> Optional[ProductVersion]:
    if override:
        parsed = ProductVersion.parse(override)
        if parsed is None:
            raise ValueError(f"Invalid --target-version: {override!r} (expected e.g. 7.3.1 or 7.1.7 SP3)")
        return parsed
    return extract_cluster_runtime_version(deployment, cluster_name)


def resolve_cm_manager_version(
    deployment: dict[str, Any],
    override: str | None = None,
) -> Optional[ProductVersion]:
    if override:
        parsed = ProductVersion.parse(override)
        if parsed is None:
            raise ValueError(f"Invalid CM version override: {override!r}")
        return parsed
    return extract_cm_manager_version(deployment)


def rule_applies_to_version(
    min_version: str | None,
    max_version: str | None,
    target: ProductVersion,
) -> bool:
    if min_version:
        minimum = ProductVersion.parse(min_version)
        if minimum and target.as_tuple() < minimum.as_tuple():
            return False
    if max_version:
        maximum = ProductVersion.parse(max_version)
        if maximum and target.as_tuple() > maximum.as_tuple():
            return False
    return True


def docs_release_segment(runtime: ProductVersion) -> str:
    if runtime.major == 7 and runtime.minor == 3:
        return "7.3.2"
    if runtime.major == 7 and runtime.minor == 1:
        return "7.1.9"
    return "7.1.9"


def _runtime_supported_by_cm(cm: ProductVersion, runtime: ProductVersion) -> bool:
    labels = CM_TO_RUNTIME.get(cm.cm_line_key())
    if not labels:
        return cm.major >= 7 and cm.minor >= 13
    for label in labels:
        if runtime.matches_label(label):
            return True
        label_parsed = ProductVersion.parse(label)
        if label_parsed and runtime.as_tuple() == label_parsed.as_tuple():
            if label_parsed.service_pack == 0 or runtime.service_pack >= label_parsed.service_pack:
                return True
    return False


def check_cm_runtime_compatibility(
    cm: ProductVersion | None,
    runtime: ProductVersion | None,
) -> CompatibilityResult:
    if cm is None or runtime is None:
        return CompatibilityResult(
            is_compatible=True,
            message="CM or runtime version not present in deployment export; compatibility check skipped.",
        )

    if _runtime_supported_by_cm(cm, runtime):
        return CompatibilityResult(
            is_compatible=True,
            message=(
                f"Cloudera Manager {cm.as_str()} supports Cloudera Runtime {runtime.as_str()} "
                f"per the Cloudera Support Matrix."
            ),
            recommended_cm=cm.as_str(),
        )

    family = f"{runtime.major}.{runtime.minor}"
    recommended = RUNTIME_MIN_CM.get(runtime.family_key()) or RUNTIME_MIN_CM.get(family)
    if recommended:
        return CompatibilityResult(
            is_compatible=False,
            message=(
                f"Cloudera Manager {cm.as_str()} may not support Cloudera Runtime {runtime.as_str()}. "
                f"Recommended minimum CM for this runtime: {recommended}. "
                f"Verify at supportmatrix.cloudera.com."
            ),
            recommended_cm=recommended,
        )

    return CompatibilityResult(
        is_compatible=False,
        message=(
            f"Cloudera Manager {cm.as_str()} compatibility with runtime {runtime.as_str()} "
            f"could not be verified. Check supportmatrix.cloudera.com."
        ),
    )


def compatibility_doc_url() -> str:
    from sec_score.rules.support_matrix import SUPPORT_MATRIX_URL

    return SUPPORT_MATRIX_URL
