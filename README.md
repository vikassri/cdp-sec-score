# cdp-sec-score

Python implementation of the **sec-score** idea: score Cloudera **Cloudera Manager** deployment exports using the same `**ruleList` JSON** format as the Java tool, and produce **JSON + HTML** reports.

## Sample HTML report

The `-H` / `--output-html` flag writes a standalone report (summary cards, per-rule results, expandable JSON). Style matches the template in `src/sec_score/templates/report.html` (teal gradient header, pass/fail badges, monospace XPath excerpts).

Security score report preview (illustrative)

To produce a **real** report from your export:

```bash
PYTHONPATH=src python3 -m sec_score.cli -d deployment.json -H report.html -o results.json
```

Open `report.html` in a browser. To refresh the screenshot for documentation, run the command above and capture the browser window, or replace `docs/images/report-preview.svg` with a PNG named `docs/images/report-preview.png` and point the markdown image link at that file.

## Features

- **Rules format**: `ruleList` + optional `ruleListVersion`, per-rule fields such as `preConditionXPath`, `ruleXPath`, `score`, `failOnTrue`, `outputXPaths` (same naming as Jackson / sec-score).
- **Bundled rules**: `src/sec_score/rules/default-rules.json` targets **Cloudera Runtime 7.1.7 through 7.3.2** (`ruleListVersion`: `cdp-private-cloud-base-7.1.7-7.3.2`). **Cloudera Manager** version is read from `versionInfo.version` (e.g. `7.13.1`); **Runtime** version from cluster `fullVersion` (e.g. `7.3.1`). Rule selection uses **Runtime**; CM/Runtime compatibility is validated against the official [Cloudera Support Matrix](https://supportmatrix.cloudera.com/) (rule **95**). Product and OS catalogs are bundled from the same source. Override runtime with `--target-version` when needed.
- **XPath engine**: [elementpath](https://github.com/sissaschool/elementpath) (XPath 2 / 3.1). Complex Saxon-only rules may behave differently than the Java + Saxon-HE tool.
- **Cloudera Manager API**: Optionally pull deployment JSON live with `--cm-url`, `--cm-user`, and password (`--cm-password`, `CM_PASSWORD` env, or interactive prompt), matching Java `CmApiDeploymentReader` / `EXPORT_REDACTED`.

## RHEL 7, 8, and 9 rules (bundled)

Host OS metadata must appear in the deployment export (`hosts` entries with `osType` / `osVersion`). Some redacted or older exports omit these fields; in that case the OS rules’ **preconditions do not fire** and those checks are skipped.


| ID      | Summary                                                                                                                                                                          |
| ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **151** | For hosts whose `osType` matches **RHEL / Red Hat**, the **major** version from `osVersion` must be **7, 8, or 9** (`failOnTrue`: fails when any such host is outside that set). |
| **152** | Same host families must **declare** `osVersion` when `osType` indicates RHEL (`failOnTrue`).                                                                                     |


`ruleListVersion` in the bundled file is **`cdp-private-cloud-base-7.1.7-7.3.2`**. Documentation links use validated Cloudera docs (primarily **CDP Private Cloud Base 7.3.2** topics, with rule-specific links to the [support matrix](https://supportmatrix.cloudera.com/), OS requirements, Hue permissions, Key Trustee KMS ACLs, and HDFS configuration references). Validate or repair links with:

```bash
python3 scripts/validate_rule_docs.py --fix
```

To refresh from upstream Java `default-rules.json`, run `scripts/migrate_rules.py` (version-aware; see `--list-profiles`) after copying the source file in place, then run `validate_rule_docs.py --fix` and reconcile any Ranger/Atlas-specific edits.

```bash
# List supported CDP runtime profiles
python3 scripts/migrate_rules.py --list-profiles

# Migrate for a specific runtime line
python3 scripts/migrate_rules.py --profile 7.3.2 -i upstream-rules.json

# Bundled range (default): 7.1.7 through 7.3.2
python3 scripts/migrate_rules.py --profile 7.1.7-7.3.2
```

The legacy wrapper `scripts/migrate_rules_cdp719.py` is equivalent to `--profile 7.1.9`.

```bash
cd sec-score-py
python3 -m pip install -r requirements.txt
python3 -m pip install .
```

From a checkout without installing the package (development):

```bash
pip install -r requirements.txt
PYTHONPATH=src python3 -m sec_score.cli -d deployment.json -H report.html -o results.json
```

## Usage

Provide deployment data in **one** of two ways:

1. **File**: `-d` / `--deployment` — path to a JSON export (same object shape as the CM API).
2. **Live CM**: `--cm-url` — HTTPS base URL of Cloudera Manager (e.g. `https://cm.example.com:7183`), plus credentials. The tool calls
  `GET …/api/{version}/cm/deployment?view=EXPORT_REDACTED` (default API version `v49`; override with `--cm-api-version` if you get HTTP 404).

The deployment response includes **all** clusters managed by that CM instance. Use `-n` / `--cluster` with a comma-separated list of cluster `**name`** values from that JSON (not necessarily the display name) to limit scoring to specific clusters. Default behaviour is still “every cluster that has an HDFS service”.

```text
python3 -m sec_score.cli (-d FILE | --cm-url URL --cm-user USER) [-r rules.json] \
  [-n NAMES] [-s inspector.json] [-o out.json] [-H report.html]
```


| Option                  | Meaning                                                                            |
| ----------------------- | ---------------------------------------------------------------------------------- |
| `-d`, `--deployment`    | Path to CM deployment JSON. Mutually exclusive with `--cm-url`.                    |
| `--cm-url`              | CM base URL (`https://host:7183`). Mutually exclusive with `-d`.                   |
| `--cm-user`             | CM admin username (or set `CM_USER` in the environment).                           |
| `--cm-password`         | CM admin password; if unset, uses `CM_PASSWORD` or a secure prompt.                |
| `--cm-insecure`         | Skip TLS certificate verification (same idea as Java `-cminsecuretls`).            |
| `--cm-api-version`      | API path segment, default `v49` (try `v47` / `v42` on older CM).                   |
| `--save-deployment`     | With `--cm-url`, write the fetched deployment JSON to a file (for reuse or audit). |
| `-r`, `--rules`         | Optional custom `ruleList` JSON. Default: bundled `default-rules.json`.            |
| `-s`, `--sec-inspector` | Optional Security Inspector results JSON.                                          |
| `-n`, `--cluster`       | Comma-separated cluster **names** (logical `name` in deployment `clusters`).       |
| `-o`, `--output-json`   | Write per-cluster results JSON.                                                    |
| `-H`, `--output-html`   | Write HTML report.                                                                 |
| `--customer-id`         | Optional string in JSON output.                                                    |
| `--target-version`      | Cloudera **Runtime** version for rule selection (e.g. `7.3.1`). Default: cluster `fullVersion` in deployment export. |


**Example — fetch from CM and score one cluster**

```bash
export CM_PASSWORD='…'
PYTHONPATH=src python3 -m sec_score.cli \
  --cm-url https://cm.example.com:7183 \
  --cm-user admin \
  --cluster "production" \
  --save-deployment /tmp/deployment.json \
  -H /tmp/report.html   -o /tmp/results.json
```

**Example — local JSON file:**

```bash
PYTHONPATH=src python3 -m sec_score.cli \
  -d ../sec-score/src/test/resources/configs/nightly/nightly-redacted.json \
  -n "Cluster 1" \
  -H /tmp/report.html \
  -o /tmp/results.json
```

Console entry point (after `pip install .`): **`sec-score-py`** (see `[project.scripts]` in `pyproject.toml`). From source, use `python3 -m sec_score.cli` as in the examples above.

## REST API and web UI

A **FastAPI** service wraps the same assessment engine and exposes JSON results, HTML preview, and downloadable reports.

### Start the server

**Recommended (startup script):**

```bash
cp .env.example .env   # optional: edit SEC_SCORE_API_PORT, logging, etc.
./start.sh             # installs deps if needed, starts API on port 8765
./start.sh health      # wait for /api/v1/health
```

**Manual:**

```bash
pip install -r requirements.txt
PYTHONPATH=src python -m sec_score.api
# or after pip install .:
sec-score-api
```

Defaults: `http://0.0.0.0:8765`. Override with env vars (or `.env` loaded by `start.sh`):

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `SEC_SCORE_ENV` | `development` | Runtime environment label (shown in `/health`) |
| `SEC_SCORE_API_HOST` | `0.0.0.0` | Bind address |
| `SEC_SCORE_API_PORT` | `8765` | Port |
| `SEC_SCORE_API_RELOAD` | `false` | Hot reload (development only) |
| `SEC_SCORE_API_WORKERS` | `1` | Uvicorn worker processes |
| `SEC_SCORE_REPORT_TTL_SECONDS` | `3600` | How long generated reports stay available |
| `SEC_SCORE_CORS_ORIGINS` | `*` | Comma-separated CORS origins |
| `SEC_SCORE_LOG_LEVEL` | `INFO` | Log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `SEC_SCORE_LOG_FORMAT` | `text` | `text` or `json` (structured logs for SIEM) |

### Web UI

Open **`/`** in a browser for a form to:

- Connect to **Cloudera Manager** (URL, user, password)
- Or **upload** a deployment JSON file
- View **summary metrics**, **inline HTML preview**, and **download** the report

Interactive OpenAPI docs: **`/docs`**

### API endpoints

| Method | Path | Purpose |
| ------ | ---- | ------- |
| `GET` | `/api/v1/support-matrix` | Bundled CM ↔ Runtime compatibility data |
| `POST` | `/api/v1/assess` | Run assessment (JSON body: `deployment` **or** `cm` credentials) |
| `POST` | `/api/v1/assess/file` | Run assessment from uploaded deployment JSON (multipart) |
| `GET` | `/api/v1/reports/{id}` | HTML report preview |
| `GET` | `/api/v1/reports/{id}/download` | Download HTML report attachment |
| `GET` | `/api/v1/reports/{id}/results` | JSON results for a stored report |

**Example — assess from CM**

```bash
curl -s -X POST http://localhost:8765/api/v1/assess \
  -H 'Content-Type: application/json' \
  -d '{
    "cm": {
      "cm_url": "https://cm.example.com:7183",
      "cm_user": "admin",
      "cm_password": "secret",
      "cm_insecure": true,
      "cm_api_version": "v57"
    },
    "target_version": "7.3.1"
  }' | jq .
```

Response includes `report_id`, `clusters`, `overall`, `preview_url`, `download_url`, and `results_url`.

**Example — assess from local JSON**

```bash
curl -s -X POST http://localhost:8765/api/v1/assess \
  -H 'Content-Type: application/json' \
  -d @- <<EOF
{
  "deployment": $(cat deployment.json),
  "target_version": "7.3.1"
}
EOF
```

**Example — upload file**

```bash
curl -s -X POST http://localhost:8765/api/v1/assess/file \
  -F deployment_file=@deployment.json \
  -F target_version=7.3.1
```

**Download report**

```bash
curl -OJ "http://localhost:8765/api/v1/reports/{report_id}/download"
```


## Updating and extending rules

Rules live in a single JSON object with top-level keys `ruleList` (array of rule objects) and optional `ruleListVersion` (string). The Python loader accepts the same shapes as the Java/Jackson tool (`sec_score.models.Rule.from_dict`).

### Rule object (per entry in `ruleList`)


| Field                                                                                                                    | Purpose                                                                                                                            |
| ------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------- |
| `id`                                                                                                                     | Stable integer id (used in reports and diffs). Prefer adding new ids at the end; avoid reusing ids when replacing semantics.       |
| `preConditionXPath`                                                                                                      | If present, the rule is **skipped** unless this XPath is true. Use for “only when service X exists” or “only when Kerberos is on”. |
| `ruleXPath`                                                                                                              | Main expression. The rule **passes** when this is true, unless `failOnTrue` inverts the sense (see `engine.py`).                   |
| `failOnTrue`                                                                                                             | When `true`, **pass** means the XPath evaluates **false** (useful for “must not be weak” checks).                                  |
| `score`                                                                                                                  | Points at stake (integer or string coerced to int).                                                                                |
| `level`, `fatal`, `description`, `service`, `passMessage`, `errorMessage`, `documentation`, `categories`, `outputXPaths` | Metadata and messaging for HTML/JSON output.                                                                                       |
| `minRuntimeVersion`, `maxRuntimeVersion`                                                                                 | Optional semver gates on **Cloudera Runtime**; rule runs only when detected (or `--target-version`) runtime is within range.       |
| `minCmVersion`, `maxCmVersion`                                                                                           | Legacy aliases for runtime gates (kept for backward compatibility).                                                            |


### XPath context

- Deployment JSON is converted to XML under `/Security/deployment/ObjectNode/...` (see `json_xml.py`, `engine.py`).
- Rules are evaluated **per cluster**. The variable `**$clusterName`** is set to each cluster’s logical `name` (not necessarily `displayName`).
- **Discover paths**: inspect a real `deployment.json` and trace keys such as `clusters[].services[].type`, `config.items[].name` / `value`. Predicates look like `services[type='HIVE']//items[name='ranger_service']`.
- The engine uses **[elementpath](https://github.com/sissaschool/elementpath)** (XPath 2 / 3.1). Expressions that rely on Saxon-only extensions may need rewriting.

### Workflow: small change

1. Copy `src/sec_score/rules/default-rules.json` or pass a fork with `-r /path/to/rules.json`.
2. Edit one rule (keep valid JSON—no duplicate keys in one object).
3. Bump `ruleListVersion` when you change semantics so reports can be compared.
4. Run `PYTHONPATH=src python3 -m sec_score.cli -d your-deployment.json -H report.html -o results.json` and confirm the new or changed rows in the HTML table.

### Workflow: extend with new checks

1. Pick a **new unique `id`** (e.g. next free integer after the highest in the file).
2. Add **precondition** if the check only applies when a service exists:
  `/Security/deployment/ObjectNode/clusters[name=$clusterName]/services[type='YOURTYPE']`
3. Implement `**ruleXPath`** against actual CM export field names (service-wide `config.items` vs role `roleConfigGroups`).
4. Set `**score**`, `**categories**`, and messages so operators know how to remediate.
5. Optionally add a row to **migrate** scripts under `scripts/` if you maintain a fork of upstream Java rules—see `migrate_rules.py`.

### Template changes

- HTML structure and CSS are in `src/sec_score/templates/report.html`; rendering is wired in `html_report.py`. Edit the template if you need new columns or filters; no README image update is required unless you want the static preview to match.

## Project layout

```text
src/sec_score/
  config.py           # Environment-based settings
  logging_config.py   # Structured text/JSON logging
  cli.py              # CLI
  cm_fetch.py         # CM REST: deployment?view=EXPORT_REDACTED
  engine.py           # XML build, xpath loop
  json_xml.py         # JSON → ObjectNode XML
  xml_fix.py          # CM export sanitization (ported)
  models.py           # Rule / Result / ResultsSummary
  html_report.py      # Jinja2 HTML
  api/                # FastAPI service (preview + download)
    app.py            # App factory + sec-score-api entry point
    routes.py         # REST endpoints
    middleware.py     # Request ID + access logging
    exceptions.py     # Consistent JSON error responses
    schemas.py        # Pydantic request/response models
    service.py        # Assessment orchestration
    store.py          # In-memory report cache (TTL)
start.sh              # Install deps + start API (loads .env)
.env.example          # Configuration template
  templates/          # report + api_index.html web UI
  rules/
    default-rules.json  # CDP CM 7.1.7–7.3.2 ruleset; Ranger/Atlas/Knox (see ruleListVersion)
    version.py          # Runtime/CM version parse, rule filtering
    support_matrix.py   # Official catalog from supportmatrix.cloudera.com + CM↔Runtime pairs
  compatibility.py    # Support-matrix check (rule 95)
  assets/
    cloudera-logo.png   # Embedded in HTML report masthead
```

## Result

Screenshot of the generated HTML report (`report.html`):

![Security score report](docs/images/image.png)

## Upstream

Java sec-score: same workspace under `Cloudera-Sec/sec-score`. The bundled JSON here is **not** a verbatim copy; it is migrated for CDP with `scripts/migrate_rules.py`. Refresh from upstream if needed, then re-run the script, run `python3 scripts/validate_rule_docs.py --fix`, and re-validate against your clusters.

## License

Apache 2.0 applies to code originating from Cloudera sec-score where noted in that project. New Python code and this README follow your repository’s license policy.