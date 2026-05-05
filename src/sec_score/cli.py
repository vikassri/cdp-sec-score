from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

import requests

from sec_score.cm_fetch import DEFAULT_API_VERSION, fetch_deployment_json, password_from_env_or_prompt
from sec_score.engine import load_json_obj, load_rules, run_assessment
from sec_score.html_report import render_html


def _load_deployment(args: argparse.Namespace) -> dict[str, Any]:
    if args.deployment:
        return load_json_obj(args.deployment)
    if not args.cm_url:
        raise SystemExit("Internal error: neither deployment file nor --cm-url set.")
    password = args.cm_password or password_from_env_or_prompt()
    return fetch_deployment_json(
        args.cm_url,
        args.cm_user,
        password,
        api_version=args.cm_api_version or DEFAULT_API_VERSION,
        verify_tls=not args.cm_insecure,
    )


def main() -> None:
    p = argparse.ArgumentParser(
        description="Evaluate sec-score rules (JSON) against CM deployment export and write HTML / JSON.",
    )
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "-d",
        "--deployment",
        help="Path to CM deployment JSON (from export or saved API response)",
    )
    src.add_argument(
        "--cm-url",
        metavar="URL",
        help="Cloudera Manager base URL (e.g. https://cm-host:7183). Fetches deployment via API; "
        "use with --cm-user and password (--cm-password or env CM_PASSWORD)",
    )
    p.add_argument(
        "--cm-user",
        dest="cm_user",
        metavar="USER",
        help="CM admin user (required with --cm-url; or set CM_USER)",
    )
    p.add_argument(
        "--cm-password",
        metavar="PASS",
        help="CM admin password. If omitted, uses env CM_PASSWORD or prompts.",
    )
    p.add_argument(
        "--cm-insecure",
        action="store_true",
        help="Do not validate CM HTTPS certificate (like Java --cminsecuretls)",
    )
    p.add_argument(
        "--cm-api-version",
        default=DEFAULT_API_VERSION,
        metavar="VER",
        help=f"CM API path segment, default {DEFAULT_API_VERSION} (try v47 or v42 on older CM)",
    )
    p.add_argument(
        "--save-deployment",
        metavar="PATH",
        help="When using --cm-url, write the fetched deployment JSON to this file",
    )
    p.add_argument(
        "-r",
        "--rules",
        help="Rules JSON (ruleList format). Default: bundled rules under sec_score/rules/default-rules.json",
    )
    p.add_argument("-s", "--sec-inspector", help="Optional Security Inspector results JSON")
    p.add_argument(
        "-n",
        "--cluster",
        help="Comma-separated cluster display/logical names to score "
        "(default: all clusters that have an HDFS service)",
    )
    p.add_argument("-o", "--output-json", help="Write results summary JSON array")
    p.add_argument("-H", "--output-html", help="Write HTML report")
    p.add_argument("--customer-id", help="Optional customer id string in JSON output")
    args = p.parse_args()

    cm_user = args.cm_user or os.environ.get("CM_USER", "").strip() or None
    if args.cm_url and not cm_user:
        p.error("--cm-url requires --cm-user or CM_USER in the environment")
    args.cm_user = cm_user or ""

    try:
        deployment = _load_deployment(args)
    except requests.exceptions.RequestException as e:
        print(f"Failed to fetch deployment from CM: {e}", file=sys.stderr)
        raise SystemExit(2) from e
    except RuntimeError as e:
        print(str(e), file=sys.stderr)
        raise SystemExit(2) from e

    if args.save_deployment and args.cm_url:
        with open(args.save_deployment, "w", encoding="utf-8") as f:
            json.dump(deployment, f, indent=2)

    sec_insp = load_json_obj(args.sec_inspector) if args.sec_inspector else None
    rules = load_rules(args.rules or None)

    summaries = run_assessment(
        deployment,
        rules,
        sec_inspector=sec_insp,
        cluster_name_filter=args.cluster,
        customer_id=args.customer_id,
    )

    if not summaries:
        print("No cluster results (check deployment and --cluster).", file=sys.stderr)

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump([s.to_json_obj() for s in summaries], f, indent=2)

    if args.output_html:
        html_out = render_html(summaries, title="Security score report")
        with open(args.output_html, "w", encoding="utf-8") as f:
            f.write(html_out)

    if not args.output_json and not args.output_html:
        print(json.dumps([s.to_json_obj() for s in summaries], indent=2))


if __name__ == "__main__":
    main()
