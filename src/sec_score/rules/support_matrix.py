"""
Cloudera support matrix data for cdp-sec-score.

Primary interactive source:
  https://supportmatrix.cloudera.com/

CM ↔ Runtime compatibility pairs are derived from Cloudera documentation and
cross-checked against the Support Matrix product catalogs (Cloudera Manager,
CDP Private Cloud Base).
"""

from __future__ import annotations

from dataclasses import dataclass

# Official interactive support matrix (product compatibility only; no EoS).
SUPPORT_MATRIX_URL = "https://supportmatrix.cloudera.com/"

# Static CM ↔ Runtime matrix (docs + supportmatrix product lines).
DOCS_MATRIX_URL = (
    "https://docs.cloudera.com/cdp-private-cloud-base/7.3.2/"
    "cdp-private-cloud-base-installation/topics/cm-cdh-compatibility.html"
)

# Backward-compatible alias used in reports/rules.
MATRIX_DOC_URL = SUPPORT_MATRIX_URL

# Cloudera Runtime (CDP Private Cloud Base) versions covered by security rules.
SUPPORTED_RUNTIME_MIN = (7, 1, 7)
SUPPORTED_RUNTIME_MAX = (7, 3, 2)

# Product version catalogs from https://supportmatrix.cloudera.com/ (2026-03).
PRODUCT_CATALOG: dict[str, tuple[str, ...]] = {
    "Cloudera Manager": (
        "7.13.2 SP1",
        "7.13.2",
        "7.13.1",
        "7.11.3",
        "7.10.1",
        "7.9.5",
        "7.8.1",
        "7.7.3",
        "7.7.1",
        "7.6.7",
        "7.6.5",
        "7.6.1",
        "7.5.5",
        "7.5.4",
        "7.4.4",
        "7.3.1",
        "7.2.4",
        "7.1.4",
        "7.1.3",
        "7.1.2",
        "7.1.1",
    ),
    "CDP Private Cloud Base": (
        "7.3.2 SP1",
        "7.3.2",
        "7.3.1 SP3",
        "7.3.1 SP2",
        "7.3.1 SP1",
        "7.3.1",
        "7.1.9 SP2",
        "7.1.9 SP1",
        "7.1.9",
        "7.1.8",
        "7.1.7 SP3",
        "7.1.7 SP2",
        "7.1.7 SP1",
        "7.1.7",
        "7.1.6",
        "7.1.5",
        "7.1.4",
        "7.1.3",
        "7.1.2",
        "7.1.1",
    ),
    "CDP Private Cloud Data Services": (
        "1.5.5 SP3",
        "1.5.5 SP2",
        "1.5.5 SP1",
        "1.5.5",
        "1.5.4 SP2",
        "1.5.4 SP1",
        "1.5.4",
        "1.5.3",
        "1.5.2",
        "1.5.1",
        "1.5.0",
    ),
    "Cloudera Flow Management": (
        "4.12.0",
        "4.11.0",
        "4.10.0",
        "4.0.0",
        "2.1.7",
        "2.1.6",
        "2.0.4",
    ),
    "Cloudera Streaming Analytics": (
        "1.17.1",
        "1.17.0",
        "1.16.0",
        "1.15.2",
        "1.14.0",
        "1.13.6",
        "1.11.3",
        "1.10.0",
    ),
}

OPERATING_SYSTEM_CATALOG: dict[str, tuple[str, ...]] = {
    "RHEL": (
        "9.7",
        "9.6",
        "9.5",
        "9.4",
        "9.3",
        "9.2",
        "9.1",
        "8.10",
        "8.9",
        "8.8",
        "8.7",
        "8.6",
        "8.4",
        "8.2",
        "7.9",
        "7.8",
        "7.7",
        "7.6",
        "7.5",
        "7.4",
        "7.3",
        "7.2",
    ),
    "Rocky Linux": (
        "9.7",
        "9.6",
        "9.5",
        "9.4",
        "9.3",
        "9.1",
        "8.10",
    ),
    "CentOS": (
        "8.4",
        "8.2",
        "7.9",
        "7.8",
        "7.7",
        "7.6",
        "7.5",
        "7.4",
        "7.3",
        "7.2",
    ),
    "Oracle Linux": (
        "9.7",
        "9.6",
        "9.5",
        "9.4",
        "9.3",
        "9.2",
        "9.1",
        "8.10",
        "8.9",
        "8.8",
        "8.7",
        "8.6",
        "8.4",
        "8.2",
        "7.9",
        "7.8",
        "7.7",
        "7.6",
    ),
    "Ubuntu": (
        "24.04",
        "22.04",
        "20.04",
        "18.04",
    ),
    "SLES": (
        "15SP7",
        "15SP6",
        "15SP5",
        "15SP4",
        "12SP5",
    ),
}

# CM version line → supported Cloudera Runtime release labels (prefix match).
CM_TO_RUNTIME: dict[str, tuple[str, ...]] = {
    "7.13.2": (
        "7.3.2 SP1",
        "7.3.2",
        "7.3.1 SP3",
        "7.3.1 SP2",
        "7.3.1 SP1",
        "7.3.1",
        "7.1.9 SP2",
        "7.1.9 SP1",
    ),
    "7.13.1": (
        "7.3.1 SP3",
        "7.3.1 SP2",
        "7.3.1 SP1",
        "7.3.1",
        "7.1.9 SP2",
        "7.1.9 SP1",
        "7.1.9",
        "7.1.8",
        "7.1.7 SP3",
        "7.1.7 SP2",
        "7.1.7 SP1",
        "7.1.7",
    ),
    "7.11.3": (
        "7.1.9 SP2",
        "7.1.9 SP1",
        "7.1.9",
        "7.1.8",
        "7.1.7 SP3",
        "7.1.7 SP2",
        "7.1.7 SP1",
        "7.1.7",
    ),
    "7.6.7": (
        "7.1.7 SP2",
        "7.1.7 SP1",
        "7.1.7",
    ),
    "7.6.1": (
        "7.1.7 SP1",
        "7.1.7",
    ),
    "7.4.4": (
        "7.1.7",
    ),
}

RUNTIME_MIN_CM: dict[str, str] = {
    "7.3.2": "7.13.2",
    "7.3.1": "7.13.1",
    "7.1.9": "7.11.3",
    "7.1.8": "7.13.1",
    "7.1.7": "7.4.4",
}

# OS minimum runtime requirements (supportmatrix + deploy guides).
OS_RUNTIME_REQUIREMENTS: tuple[dict[str, str], ...] = (
    {
        "os_match": "RHEL 9",
        "min_runtime": "7.1.9",
        "note": "RHEL 9 requires CDP Private Cloud Base 7.1.9 or newer (Cloudera Support Matrix).",
    },
    {
        "os_match": "Rocky 9",
        "min_runtime": "7.1.9",
        "note": "Rocky Linux 9 requires CDP 7.1.9 or newer (Cloudera Support Matrix).",
    },
    {
        "os_match": "Ubuntu 22.04",
        "min_runtime": "7.1.9",
        "note": "Ubuntu 22.04 LTS requires CDP 7.1.9 or newer (Cloudera Support Matrix).",
    },
    {
        "os_match": "Ubuntu 24.04",
        "min_runtime": "7.3.1",
        "note": "Ubuntu 24.04 requires a recent CDP 7.3.x runtime; verify in Support Matrix.",
    },
    {
        "os_match": "Ubuntu 20.04",
        "min_runtime": "7.1.7",
        "note": "Ubuntu 20.04 LTS supported from CDP 7.1.7 (Cloudera Support Matrix).",
    },
)


@dataclass(frozen=True)
class CompatibilityResult:
    is_compatible: bool
    message: str
    recommended_cm: str | None = None
    reference_url: str = SUPPORT_MATRIX_URL


def support_matrix_payload() -> dict[str, object]:
    return {
        "source": SUPPORT_MATRIX_URL,
        "docsMatrix": DOCS_MATRIX_URL,
        "supportedRuntimeRange": "7.1.7–7.3.2",
        "productCatalog": PRODUCT_CATALOG,
        "operatingSystems": OPERATING_SYSTEM_CATALOG,
        "cmToRuntime": CM_TO_RUNTIME,
        "runtimeMinCm": RUNTIME_MIN_CM,
        "osRuntimeRequirements": list(OS_RUNTIME_REQUIREMENTS),
        "disclaimer": (
            "Product compatibility only; End of Support (EoS) information is not included. "
            "Use the interactive Support Matrix for full cross-product queries."
        ),
    }
