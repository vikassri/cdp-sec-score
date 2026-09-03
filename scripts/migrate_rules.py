#!/usr/bin/env python3
"""
Migrate upstream sec-score default-rules.json for CDP Private Cloud Base.

Supports version-specific profiles (7.1.7, 7.1.9, 7.3.1, 7.3.2, or the bundled
7.1.7-7.3.2 range) with matching documentation release segments.

Examples:
  python3 scripts/migrate_rules.py --profile 7.3.2
  python3 scripts/migrate_rules.py --profile 7.1.9 --input upstream.json --output rules.json
  python3 scripts/migrate_rules.py --runtime-min 7.1.7 --runtime-max 7.3.2 --doc-release 7.3.2
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sec_score.rules.migrate import (  # noqa: E402
    DEFAULT_PROFILE,
    MIGRATION_PROFILES,
    migrate_rule_payload,
    resolve_profile,
)

DEFAULT_RULES = ROOT / "src/sec_score/rules/default-rules.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "rules_file",
        nargs="?",
        type=Path,
        help="Rules JSON to migrate (default: in-place default-rules.json)",
    )
    parser.add_argument(
        "--input",
        "-i",
        type=Path,
        help="Source rules JSON (alternative to positional path)",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        help="Destination rules JSON (default: overwrite input)",
    )
    parser.add_argument(
        "--profile",
        "-p",
        choices=sorted(MIGRATION_PROFILES),
        default=DEFAULT_PROFILE,
        help=f"Migration profile (default: {DEFAULT_PROFILE})",
    )
    parser.add_argument(
        "--runtime-min",
        help="Override minimum runtime version label (e.g. 7.1.7)",
    )
    parser.add_argument(
        "--runtime-max",
        help="Override maximum runtime version label (e.g. 7.3.2)",
    )
    parser.add_argument(
        "--doc-release",
        help="Cloudera docs release segment for documentation links (e.g. 7.3.2)",
    )
    parser.add_argument(
        "--drop-out-of-scope",
        action="store_true",
        help="Drop rules whose min/max runtime gates fall outside the profile range",
    )
    parser.add_argument(
        "--list-profiles",
        action="store_true",
        help="Print available profiles and exit",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.list_profiles:
        for key in sorted(MIGRATION_PROFILES):
            profile = MIGRATION_PROFILES[key]
            print(
                f"{key:12}  docs={profile.doc_release}  "
                f"runtime={profile.runtime_min}..{profile.runtime_max}  "
                f"version={profile.rule_list_version}"
            )
        return 0

    source = args.input or args.rules_file or DEFAULT_RULES
    destination = args.output or source

    if not source.is_file():
        print(f"Rules file not found: {source}", file=sys.stderr)
        return 2

    profile = resolve_profile(
        args.profile if not any((args.runtime_min, args.runtime_max, args.doc_release)) else None,
        runtime_min=args.runtime_min,
        runtime_max=args.runtime_max,
        doc_release=args.doc_release,
    )

    payload = json.loads(source.read_text(encoding="utf-8"))
    migrated = migrate_rule_payload(payload, profile, drop_out_of_scope=args.drop_out_of_scope)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(migrated, indent=2) + "\n", encoding="utf-8")

    rule_count = len(migrated.get("ruleList", []))
    print(f"Wrote {rule_count} rules to {destination}")
    print(f"  profile: {profile.key}")
    print(f"  ruleListVersion: {profile.rule_list_version}")
    print(f"  doc release: {profile.doc_release}")
    print(f"  runtime range: {profile.runtime_min} .. {profile.runtime_max}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
