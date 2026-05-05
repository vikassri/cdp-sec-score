#!/usr/bin/env python3
"""
Migrate default-rules.json for CDP Private Cloud Base / CM 7.1.9+.
- Drops CDH 5/6-only, SPARK2, Accumulo, and legacy parcel CVE rules.
- Updates CM version rule and selected XPaths for CDP 7.x.
- Rewrites documentation links to CDP 7.1.9 security docs.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

CDP_SECURITY_OVERVIEW = (
    "https://docs.cloudera.com/cdp-private-cloud-base/7.1.9/"
    "cdp-security-overview/topics/cm-security-overview.html"
)
CDP_SECURITY_ADVISORIES = (
    "https://docs.cloudera.com/cdp-private-cloud-base/7.1.9/"
    "cdp-security-overview/topics/cm-security-patch-overview.html"
)
CDP_DEPLOY_REQUIREMENTS = (
    "https://docs.cloudera.com/cdp-private-cloud-base/7.1.9/"
    "cdp-deploy-guide/cm-requirements.html"
)

RULE_FILE = Path(__file__).resolve().parent.parent / "src/sec_score/rules/default-rules.json"


def _blob(rule: dict[str, Any]) -> str:
    return json.dumps(rule, sort_keys=True)


def should_drop(rule: dict[str, Any]) -> bool:
    desc = rule.get("description") or ""
    b = _blob(rule)
    if desc == "CDH CVE Check":
        return True
    if "SPARK2 CVE" in desc or "CDSW CVE" in desc or desc == "KAFKA CVE Check":
        return True
    if "KeyTrustee Server CVE" in desc:
        return True
    if "version='CDH5'" in b or "version='CDH6'" in b:
        return True
    if "SPARK2_ON_YARN" in b:
        return True
    if "product='SPARK2'" in b:
        return True
    if "ACCUMULO16" in b or rule.get("service") == "Accumulo":
        return True
    return False


def fix_documentation(url: str | None) -> str | None:
    if not url or not isinstance(url, str):
        return url
    u = url.strip()
    if "community.cloudera.com" in u:
        if "TSB" in u.upper():
            return CDP_SECURITY_ADVISORIES
        return CDP_SECURITY_OVERVIEW
    if "docs.cloudera.com/cdp-private-cloud-base" in u:
        return u
    if "cloudera.com/documentation" in u:
        return CDP_SECURITY_OVERVIEW
    if u.startswith("http://archive.cloudera.com"):
        return CDP_SECURITY_OVERVIEW
    if "documentation/kafka" in u:
        return CDP_SECURITY_OVERVIEW
    if "data-science-workbench" in u:
        return CDP_SECURITY_OVERVIEW
    if "issues.apache.org" in u:
        return CDP_SECURITY_OVERVIEW
    if "force.com" in u:
        return CDP_SECURITY_ADVISORIES
    return u


def patch_rule(rule: dict[str, Any]) -> dict[str, Any]:
    rid = rule.get("id")
    if "documentation" in rule:
        rule["documentation"] = fix_documentation(rule.get("documentation"))
    if rid == 73 and isinstance(rule.get("ruleXPath"), str):
        rule["ruleXPath"] = rule["ruleXPath"].replace(
            "(number(tokenize(text(),'\\.')[1])=6)]",
            "(number(tokenize(text(),'\\.')[1])>=7)]",
        )
    if rid == 95:
        rule["description"] = "Cloudera Manager version (7.1.9 minimum)"
        rule["passMessage"] = "Cloudera Manager meets the 7.1.9+ baseline ({1})."
        rule["errorMessage"] = (
            "Upgrade Cloudera Manager to 7.1.9 or newer for the supported CDP Private Cloud Base "
            "security baseline. Reported version: {1}."
        )
        rule["ruleXPath"] = (
            "/Security/deployment/ObjectNode/versionInfo/version["
            "(number(tokenize(normalize-space(text()),'\\.')[1])>7)"
            " or (number(tokenize(normalize-space(text()),'\\.')[1])=7 "
            "and number(tokenize(normalize-space(text()),'\\.')[2])>1)"
            " or (number(tokenize(normalize-space(text()),'\\.')[1])=7 "
            "and number(tokenize(normalize-space(text()),'\\.')[2])=1 "
            "and number(tokenize(concat(normalize-space(text()),'.0.0'),'\\.')[3])>=9)"
            "]"
        )
        rule["documentation"] = CDP_DEPLOY_REQUIREMENTS
        rule["categories"] = ["Cloudera Manager"]
        rule["errorMessage"] = rule["errorMessage"].replace(
            "Note: This feature is only availble in CDH5.11+",
            "See Cloudera documentation for your CDP release.",
        )
    if rid in (151, 152) and isinstance(rule.get("documentation"), str):
        rule["documentation"] = CDP_DEPLOY_REQUIREMENTS
    if rid in (149, 150) and isinstance(rule.get("preConditionXPath"), str):
        rule["preConditionXPath"] = rule["preConditionXPath"].replace(
            "(number(tokenize(text(),'\\.')[1])>=6)]",
            "(number(tokenize(text(),'\\.')[1])>=7)]",
        )
    if rid in (149, 150) and rule.get("documentation") in ("", None):
        rule["documentation"] = CDP_SECURITY_OVERVIEW
    return rule


def main() -> None:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else RULE_FILE
    data = json.loads(path.read_text(encoding="utf-8"))
    rules: list[dict[str, Any]] = data.get("ruleList", [])
    kept: list[dict[str, Any]] = []
    for rule in rules:
        if should_drop(rule):
            continue
        kept.append(patch_rule(rule))
    data["ruleList"] = kept
    data["ruleListVersion"] = "cdp-private-cloud-base-7.1.9+"
    data["_comment"] = (
        "Ruleset aligned to CDP Private Cloud Base / CM 7.1.9 onward. "
        "Legacy CDH 5–6, SPARK2-only, Accumulo, and obsolete parcel CVE checks removed. "
        "Parcel product may still appear as CDH in CM exports for CDP 7.x runtime."
    )
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(kept)} rules to {path}")


if __name__ == "__main__":
    main()
