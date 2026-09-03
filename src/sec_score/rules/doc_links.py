"""Canonical Cloudera documentation URLs for security rules."""

from __future__ import annotations

import re
from typing import Any, Callable

from sec_score.rules.version import ProductVersion, docs_release_segment

DOCS_HOST = "docs.cloudera.com"
SUPPORT_MATRIX_URL = "https://supportmatrix.cloudera.com/"
DEFAULT_DOC_RELEASE = "7.3.2"
LEGACY_DOC_RELEASE = "7.1.9"

_DOCS_BASE = f"https://{DOCS_HOST}/cdp-private-cloud-base"
_RUNTIME_BASE = f"https://{DOCS_HOST}/runtime"


def _base_release(release: str | None = None) -> str:
    return release or DEFAULT_DOC_RELEASE


def _doc_url(release: str, path: str) -> str:
    if path.startswith("http"):
        return path
    if path.startswith("runtime/"):
        return f"https://{DOCS_HOST}/{path}"
    return f"{_DOCS_BASE}/{release}/{path}"


def security_overview_url(release: str | None = None) -> str:
    segment = _base_release(release)
    return _doc_url(segment, "cdp-security-overview/topics/security-overview-intro-cdp.html")


def os_requirements_url(release: str | None = None) -> str:
    segment = _base_release(release)
    return _doc_url(segment, "cdp-private-cloud-base-installation/topics/cdpdc-os-requirements.html")


def cm_runtime_compatibility_url(release: str | None = None) -> str:
    segment = _base_release(release)
    return _doc_url(segment, "cdp-private-cloud-base-installation/topics/cm-cdh-compatibility.html")


def keytrustee_kms_acl_url(release: str | None = None) -> str:
    _ = release
    return (
        "https://docs.cloudera.com/cdp-private-cloud-upgrade/latest/upgrade-cdh/"
        "topics/cm-kt-kms-operations-not-supported-by-ranger-kms.html"
    )


def hue_home_directory_permissions_url(release: str | None = None) -> str:
    segment = _base_release(release)
    return _doc_url(segment, "securing-hue/topics/hue-change-user-directory-permissions.html")


def hdfs_configuration_properties_url(release: str | None = None) -> str:
    _ = release
    return _doc_url(LEGACY_DOC_RELEASE, "configuration-properties/topics/cm_props_cdh710_hdfs.html")


def distcp_rpc_protection_url(release: str | None = None) -> str:
    segment = _base_release(release)
    if segment.startswith("7.3"):
        runtime_segment = "7.3.2"
    elif segment.startswith("7.1"):
        runtime_segment = "7.1.9"
    else:
        runtime_segment = "latest"
    return f"{_RUNTIME_BASE}/{runtime_segment}/scaling-namespaces/topics/hdfs-distcp-configure-rpc-protection.html"


_CATEGORY_DOC_PATH: dict[str, str] = {
    "Wire encryption": "security-encrypting-data-in-transit/index.html",
    "Authentication": "security-kerberos-authentication/index.html",
    "Authorization": "security-ranger-authorization/index.html",
    "Audit": "security-ranger-auditing/index.html",
    "Encryption at rest": "security-encrypting-data-at-rest/index.html",
    "Operating system": "cdp-private-cloud-base-installation/topics/cdpdc-os-requirements.html",
    "Compatibility": SUPPORT_MATRIX_URL,
    "Cloudera Manager": "howto-security.html",
    "Lineage": "howto-security-ranger.html",
    "Debug Interfaces": "security-how-to-guides/index.html",
    "Ephemeral on-disk encryption": "security-navigator-encrypt/index.html",
    "High Availability": "howto-security.html",
    "miscellaneous": "howto-security.html",
    "Metadata": "howto-security-ranger.html",
}

_SERVICE_CATEGORY_DOC_PATH: dict[str, dict[str, str]] = {
    "Hue": {
        "Wire encryption": "securing-hue/index.html",
        "Authorization": "securing-hue/index.html",
        "Authentication": "securing-hue/index.html",
    },
    "Hive": {
        "Authorization": "securing-hive/index.html",
        "Authentication": "securing-hive/index.html",
        "Wire encryption": "securing-hive/index.html",
    },
    "Ranger": {
        "Authorization": "howto-security-ranger.html",
        "Audit": "howto-security-ranger.html",
        "Wire encryption": "howto-security-ranger.html",
        "Authentication": "howto-security-ranger.html",
    },
    "Apache Atlas": {
        "Authorization": "howto-security-ranger.html",
        "Lineage": "howto-security-ranger.html",
        "Audit": "security-ranger-auditing/index.html",
    },
    "HDFS": {
        "Encryption at rest": (
            "security-encrypting-data-at-rest/topics/cm-security-configure-cdp-services-for-hdfs-encryption.html"
        ),
        "Authorization": "security-ranger-authorization/index.html",
    },
    "KMS": {
        "Encryption at rest": "security-ranger-kms/index.html",
        "Authorization": "security-ranger-kms/index.html",
        "Wire encryption": "security-ranger-kms/index.html",
        "Authentication": "security-ranger-kms/index.html",
    },
    "KTS": {
        "Encryption at rest": "security-encrypting-data-at-rest/index.html",
        "Authorization": keytrustee_kms_acl_url(),
    },
    "Cloudera Manager": {
        "Wire encryption": "security-encrypting-data-in-transit/topics/cm-security-guide-ssl-certs.html",
        "Authentication": "security-kerberos-authentication/index.html",
        "Authorization": "security-authorization/index.html",
    },
    "Cloudera Management Services": {
        "Wire encryption": "security-encrypting-data-in-transit/index.html",
        "Audit": "security-ranger-auditing/index.html",
    },
    "Kafka": {
        "Authorization": "security-ranger-authorization/index.html",
        "Wire encryption": "security-encrypting-data-in-transit/index.html",
    },
    "HBase": {
        "Authorization": "security-ranger-authorization/index.html",
        "Wire encryption": "security-encrypting-data-in-transit/index.html",
    },
    "Impala": {
        "Authorization": "security-ranger-authorization/index.html",
        "Authentication": "security-kerberos-authentication/index.html",
        "Wire encryption": "security-encrypting-data-in-transit/index.html",
    },
    "Spark": {
        "Wire encryption": "security-encrypting-data-in-transit/index.html",
        "Authentication": "security-kerberos-authentication/index.html",
    },
    "YARN": {
        "Wire encryption": "security-encrypting-data-in-transit/index.html",
    },
    "ZooKeeper": {
        "Authentication": "security-kerberos-authentication/index.html",
        "Wire encryption": "security-encrypting-data-in-transit/index.html",
    },
    "Solr": {
        "Authorization": "security-ranger-authorization/index.html",
        "Wire encryption": "security-encrypting-data-in-transit/index.html",
    },
    "Oozie": {
        "Authentication": "security-kerberos-authentication/index.html",
        "Wire encryption": "security-encrypting-data-in-transit/index.html",
    },
    "Kudu": {
        "Authorization": "security-ranger-authorization/index.html",
        "Wire encryption": "security-encrypting-data-in-transit/index.html",
    },
    "Ozone": {
        "Encryption at rest": "security-encrypting-data-at-rest/index.html",
        "Authorization": "security-ranger-authorization/index.html",
    },
    "CDSW": {
        "Wire encryption": "howto-security.html",
        "Authentication": "security-kerberos-authentication/index.html",
    },
    "Schema Registry": {
        "Wire encryption": "security-encrypting-data-in-transit/index.html",
        "Authorization": "security-ranger-authorization/index.html",
    },
    "KeyValue Store Indexer": {
        "Authorization": "security-ranger-authorization/index.html",
    },
    "General": {
        "miscellaneous": "howto-security.html",
    },
}

_RULE_ID_DOC_PATH: dict[int, str | Callable[[str | None], str]] = {
    19: distcp_rpc_protection_url,
    20: hdfs_configuration_properties_url,
    95: SUPPORT_MATRIX_URL,
    127: hue_home_directory_permissions_url,
    140: keytrustee_kms_acl_url,
    141: keytrustee_kms_acl_url,
    151: os_requirements_url,
    152: os_requirements_url,
}


def rule_specific_documentation(doc_release: str | None = None) -> dict[int, str]:
    release = _base_release(doc_release)
    resolved: dict[int, str] = {}
    for rule_id, path in _RULE_ID_DOC_PATH.items():
        if callable(path):
            resolved[rule_id] = path(release)
        else:
            resolved[rule_id] = path
    return resolved


RULE_SPECIFIC_DOCUMENTATION: dict[int, str] = rule_specific_documentation()


def _primary_category(rule: dict[str, Any]) -> str | None:
    categories = rule.get("categories")
    if not isinstance(categories, list) or not categories:
        return None
    for category in categories:
        if isinstance(category, str) and category.strip():
            return category.strip()
    return None


def resolve_rule_documentation(rule: dict[str, Any], doc_release: str | None = None) -> str:
    release = _base_release(doc_release)
    rule_id = rule.get("id")
    if isinstance(rule_id, int):
        rule_docs = rule_specific_documentation(release)
        if rule_id in rule_docs:
            return rule_docs[rule_id]

    service = str(rule.get("service") or "").strip()
    category = _primary_category(rule)
    if service and category:
        service_paths = _SERVICE_CATEGORY_DOC_PATH.get(service, {})
        path = service_paths.get(category)
        if path:
            return _doc_url(release, path)

    if category and category in _CATEGORY_DOC_PATH:
        return _doc_url(release, _CATEGORY_DOC_PATH[category])

    if service in _SERVICE_CATEGORY_DOC_PATH:
        first_path = next(iter(_SERVICE_CATEGORY_DOC_PATH[service].values()))
        return _doc_url(release, first_path)

    return security_overview_url(release)


def assign_documentation_urls(
    rules: list[dict[str, Any]],
    *,
    doc_release: str | None = None,
) -> list[tuple[int, str, str]]:
    changes: list[tuple[int, str, str]] = []
    for rule in rules:
        rule_id = rule.get("id")
        current = rule.get("documentation")
        if not isinstance(rule_id, int):
            continue
        resolved = resolve_rule_documentation(rule, doc_release)
        if resolved and resolved != current:
            changes.append((rule_id, str(current or ""), resolved))
            rule["documentation"] = resolved
    return changes


_OBSOLETE_EXACT: dict[str, str] = {
    (
        "https://docs.cloudera.com/cdp-private-cloud-base/7.1.9/"
        "cdp-security-overview/topics/cm-security-overview.html"
    ): security_overview_url(),
    (
        "https://docs.cloudera.com/cdp-private-cloud-base/7.1.9/"
        "cdp-security-overview/topics/cm-security-patch-overview.html"
    ): keytrustee_kms_acl_url(),
    (
        "https://docs.cloudera.com/cdp-private-cloud-base/7.1.9/"
        "cdp-deploy-guide/cm-requirements.html"
    ): os_requirements_url(),
    (
        "https://my.cloudera.com/knowledge/"
        "Hardcoded-755-Permissions-in-HDFS-Ignores-umask-Setting-home?id=73602"
    ): hue_home_directory_permissions_url(),
    (
        "https://docs.cloudera.com/runtime/latest/scaling-namespaces/topics/"
        "hdfs-distcp-configure-rpc-protection.html"
    ): distcp_rpc_protection_url(),
}

_OBSOLETE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"^https://docs\.cloudera\.com/cdp-private-cloud-base/[^/]+/"
            r"cdp-security-overview/topics/cm-security-overview\.html$"
        ),
        security_overview_url(),
    ),
    (
        re.compile(
            r"^https://docs\.cloudera\.com/cdp-private-cloud-base/[^/]+/"
            r"cdp-security-overview/topics/cm-security-patch-overview\.html$"
        ),
        keytrustee_kms_acl_url(),
    ),
    (
        re.compile(
            r"^https://docs\.cloudera\.com/cdp-private-cloud-base/[^/]+/"
            r"cdp-deploy-guide/cm-requirements\.html$"
        ),
        os_requirements_url(),
    ),
    (
        re.compile(r"^https://my\.cloudera\.com/knowledge/.*$"),
        hue_home_directory_permissions_url(),
    ),
    (
        re.compile(
            r"^https://docs\.cloudera\.com/runtime/latest/scaling-namespaces/topics/"
            r"hdfs-distcp-configure-rpc-protection\.html$"
        ),
        distcp_rpc_protection_url(),
    ),
    (
        re.compile(r"^https://(www\.)?cloudera\.com/documentation/.*$"),
        security_overview_url(),
    ),
    (
        re.compile(r"^https://community\.cloudera\.com/.*$"),
        security_overview_url(),
    ),
]


def _rewrite_release_segment(url: str, doc_release: str) -> str:
    return re.sub(
        r"(https://docs\.cloudera\.com/cdp-private-cloud-base/)[^/]+/",
        rf"\g<1>{doc_release}/",
        url,
        count=1,
    )


def normalize_documentation_url(
    url: str | None,
    *,
    rule_id: int | None = None,
    runtime: ProductVersion | None = None,
    doc_release: str | None = None,
    rule: dict[str, Any] | None = None,
) -> str | None:
    if rule is not None:
        return resolve_rule_documentation(rule, doc_release)

    if not url or not isinstance(url, str):
        return url
    cleaned = url.strip()
    if not cleaned:
        return cleaned

    release = doc_release
    if release is None and runtime is not None:
        release = docs_release_segment(runtime)
    rule_docs = rule_specific_documentation(release)

    if rule_id in rule_docs:
        return rule_docs[rule_id]

    if cleaned in _OBSOLETE_EXACT:
        replacement = _OBSOLETE_EXACT[cleaned]
        if release is not None and replacement.startswith(_DOCS_BASE):
            return _rewrite_release_segment(replacement, release)
        return replacement

    for pattern, replacement in _OBSOLETE_PATTERNS:
        if pattern.match(cleaned):
            target_release = release or DEFAULT_DOC_RELEASE
            if replacement.startswith(_DOCS_BASE):
                rewritten = _rewrite_release_segment(replacement, target_release)
                if runtime is not None and "/runtime/" in rewritten:
                    segment = docs_release_segment(runtime)
                    if segment.startswith("7.3"):
                        rewritten = rewritten.replace("/runtime/7.3.2/", f"/runtime/{segment}/", 1)
                    elif segment.startswith("7.1"):
                        rewritten = rewritten.replace("/runtime/7.3.2/", f"/runtime/{segment}/", 1)
                return rewritten
            return replacement

    if release is not None and cleaned.startswith(_DOCS_BASE):
        return _rewrite_release_segment(cleaned, release)

    return cleaned


def documentation_urls_for_rules(rules: list[dict]) -> list[str]:
    urls: list[str] = []
    for rule in rules:
        doc = rule.get("documentation")
        if isinstance(doc, str) and doc.strip():
            urls.append(doc.strip())
    return urls
