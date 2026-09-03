"""Fetch Cloudera Manager deployment export via REST API (EXPORT_REDACTED view)."""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import urljoin

import requests
from requests.auth import HTTPBasicAuth

DEFAULT_API_VERSION = "v57"


def fetch_deployment_json(
    base_url: str,
    username: str,
    password: str,
    *,
    api_version: str = DEFAULT_API_VERSION,
    view: str = "EXPORT_REDACTED",
    verify_tls: bool = True,
    timeout_sec: float = 300.0,
) -> dict[str, Any]:
    """
    Mirrors Java CmApiDeploymentReader: GET .../cm/deployment?view=EXPORT_REDACTED

    ``base_url`` should be the CM root, e.g. ``https://cm-host:7183`` (no ``/api`` suffix).
    """
    if not verify_tls:
        try:
            import urllib3
            from urllib3.exceptions import InsecureRequestWarning

            urllib3.disable_warnings(InsecureRequestWarning)
        except ImportError:
            pass

    root = base_url.rstrip("/") + "/"
    path = f"api/{api_version.strip('/')}/cm/deployment"
    url = urljoin(root, path)
    try:
        resp = requests.get(
            url,
            params={"view": view},
            auth=HTTPBasicAuth(username, password),
            verify=verify_tls,
            timeout=timeout_sec,
            headers={"Accept": "application/json"},
        )
    except requests.exceptions.SSLError as exc:
        raise RuntimeError(_ssl_error_message(base_url)) from exc
    if resp.status_code == 401:
        raise RuntimeError(
            "Cloudera Manager returned 401 Unauthorized. Check --cm-user and --cm-password."
        )
    if resp.status_code == 404:
        raise RuntimeError(
            f"Cloudera Manager returned 404 for {url}. "
            f"Try a different --cm-api-version (e.g. v47, v42) for your CM release."
        )
    resp.raise_for_status()
    data: Any = resp.json()
    if not isinstance(data, dict):
        raise RuntimeError(f"Unexpected deployment response type: {type(data)}")
    return data


def _ssl_error_message(base_url: str) -> str:
    return (
        f"TLS certificate verification failed for {base_url.rstrip('/')}. "
        "Cloudera Manager may be using a self-signed or untrusted certificate. "
        "Retry with skip TLS verification enabled (--cm-insecure in CLI, or the toggle in the web UI)."
    )


def password_from_env_or_prompt() -> str:
    pw = os.environ.get("CM_PASSWORD") or os.environ.get("CMPASSWORD") or ""
    if pw:
        return pw
    import getpass

    return getpass.getpass("Cloudera Manager password: ")
