#!/usr/bin/env python3
"""Validate and optionally repair documentation URLs in default-rules.json."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sec_score.rules.doc_links import assign_documentation_urls, normalize_documentation_url  # noqa: E402
from sec_score.rules.migrate import resolve_profile  # noqa: E402

DEFAULT_RULES = ROOT / "src/sec_score/rules/default-rules.json"
USER_AGENT = "cdp-sec-score-doc-validator/1.0"


def fetch_status(url: str, timeout: float = 20.0) -> tuple[int | None, str | None]:
    headers = {"User-Agent": USER_AGENT}
    for method in ("HEAD", "GET"):
        request = urllib.request.Request(url, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.status, None
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                return exc.code, f"{exc.code} (login or auth required)"
            if method == "HEAD" and exc.code in (405, 501):
                continue
            return exc.code, str(exc)
        except urllib.error.URLError as exc:
            return None, str(exc.reason)
    return None, "unreachable"


def load_rules(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def save_rules(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def apply_normalization(payload: dict, doc_release: str | None = None) -> tuple[int, list[tuple[int, str, str]]]:
    changes: list[tuple[int, str, str]] = []
    for rule in payload.get("ruleList", []):
        rule_id = rule.get("id")
        current = rule.get("documentation")
        if not isinstance(current, str):
            continue
        normalized = normalize_documentation_url(
            current,
            rule_id=rule_id,
            doc_release=doc_release,
        )
        if normalized and normalized != current:
            changes.append((rule_id, current, normalized))
            rule["documentation"] = normalized
    return len(changes), changes


def validate_urls(urls: set[str]) -> dict[str, tuple[int | None, str | None]]:
    results: dict[str, tuple[int | None, str | None]] = {}
    for url in sorted(urls):
        results[url] = fetch_status(url)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "rules_file",
        nargs="?",
        type=Path,
        default=DEFAULT_RULES,
        help="Path to rules JSON (default: default-rules.json)",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Rewrite obsolete documentation URLs before validation",
    )
    parser.add_argument(
        "--assign-docs",
        action="store_true",
        help="Assign category/service-specific documentation URLs to each rule",
    )
    parser.add_argument(
        "--doc-release",
        help="Rewrite cdp-private-cloud-base doc paths to this release segment (e.g. 7.3.2)",
    )
    parser.add_argument(
        "--profile",
        help="Use doc release from a migration profile (e.g. 7.1.9, 7.3.2, 7.1.7-7.3.2)",
    )
    parser.add_argument(
        "--allow-auth",
        action="store_true",
        help="Treat HTTP 401/403 as acceptable (portal-only docs)",
    )
    args = parser.parse_args()

    if not args.rules_file.is_file():
        print(f"Rules file not found: {args.rules_file}", file=sys.stderr)
        return 2

    payload = load_rules(args.rules_file)
    doc_release = args.doc_release
    if args.profile and not doc_release:
        doc_release = resolve_profile(args.profile).doc_release

    if args.assign_docs:
        changes = assign_documentation_urls(payload.get("ruleList", []), doc_release=doc_release)
        if changes:
            save_rules(args.rules_file, payload)
            print(f"Assigned documentation URLs for {len(changes)} rules in {args.rules_file}")
            for rule_id, old, new in changes[:10]:
                print(f"  rule {rule_id}: {old[:60]}... -> {new}")
            if len(changes) > 10:
                print(f"  ... and {len(changes) - 10} more")
        else:
            print("All rule documentation URLs already match category/service mappings.")

    if args.fix:
        change_count, changes = apply_normalization(payload, doc_release=doc_release)
        if changes:
            save_rules(args.rules_file, payload)
            print(f"Updated {change_count} rule documentation links in {args.rules_file}")
            for rule_id, old, new in changes[:10]:
                print(f"  rule {rule_id}: {old} -> {new}")
            if len(changes) > 10:
                print(f"  ... and {len(changes) - 10} more")
        else:
            print("No documentation URLs required normalization.")

    rules = payload.get("ruleList", [])
    unique_urls = {
        rule["documentation"].strip()
        for rule in rules
        if isinstance(rule.get("documentation"), str) and rule["documentation"].strip()
    }
    counts = Counter(
        rule["documentation"].strip()
        for rule in rules
        if isinstance(rule.get("documentation"), str) and rule["documentation"].strip()
    )

    print(f"\nValidating {len(unique_urls)} unique documentation URLs...")
    results = validate_urls(unique_urls)

    failures: list[tuple[str, int | None, str | None, int]] = []
    for url, (status, error) in results.items():
        is_ok = status is not None and 200 <= status < 400
        if status in (401, 403) and args.allow_auth:
            is_ok = True
        marker = "OK" if is_ok else "FAIL"
        detail = error or str(status)
        print(f"  [{marker}] ({counts[url]} rules) {url} -> {detail}")
        if not is_ok:
            failures.append((url, status, error, counts[url]))

    if failures:
        print(f"\n{len(failures)} invalid URL(s) affecting {sum(item[3] for item in failures)} rule(s).")
        return 1

    print("\nAll documentation URLs are reachable.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
