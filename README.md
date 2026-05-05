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
- **Bundled rules**: `src/sec_score/rules/default-rules.json` targets **CDP Private Cloud Base** with Cloudera Manager **7.1.9+** (`ruleListVersion`: `**cdp-private-cloud-base-7.1.9+ranger-atlas`**). Checks use **Apache Ranger** and **Apache Atlas** instead of legacy Sentry and Cloudera Navigator where applicable. Legacy **CDH 5 / 6–only** checks, **SPARK2**, **Accumulo**, and obsolete **parcel CVE** rules are removed; **RHEL 7 / 8 / 9** host checks remain (**ids 151–152**). Runtime parcels may still show `product: "CDH"` in CM exports for CDP 7.x—those rules are unchanged.
- **XPath engine**: [elementpath](https://github.com/sissaschool/elementpath) (XPath 2 / 3.1). Complex Saxon-only rules may behave differently than the Java + Saxon-HE tool.
- **Cloudera Manager API**: Optionally pull deployment JSON live with `--cm-url`, `--cm-user`, and password (`--cm-password`, `CM_PASSWORD` env, or interactive prompt), matching Java `CmApiDeploymentReader` / `EXPORT_REDACTED`.

## RHEL 7, 8, and 9 rules (bundled)

Host OS metadata must appear in the deployment export (`hosts` entries with `osType` / `osVersion`). Some redacted or older exports omit these fields; in that case the OS rules’ **preconditions do not fire** and those checks are skipped.


| ID      | Summary                                                                                                                                                                          |
| ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **151** | For hosts whose `osType` matches **RHEL / Red Hat**, the **major** version from `osVersion` must be **7, 8, or 9** (`failOnTrue`: fails when any such host is outside that set). |
| **152** | Same host families must **declare** `osVersion` when `osType` indicates RHEL (`failOnTrue`).                                                                                     |


`ruleListVersion` in the bundled file is `**cdp-private-cloud-base-7.1.9+ranger-atlas`**. Documentation links point mainly at **CDP Private Cloud Base 7.1.9** security overview. To refresh from upstream Java `default-rules.json`, run `scripts/migrate_rules_cdp719.py` after copying the source file in place (see script header), then reconcile any Ranger/Atlas-specific edits.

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

Console entry point (after `pip install .`): `**sec-score-py**` (see `[project.scripts]` in `pyproject.toml`). From source, use `python3 -m sec_score.cli` as in the examples above.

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
5. Optionally add a row to **migrate** scripts under `scripts/` if you maintain a fork of upstream Java rules—see `migrate_rules_cdp719.py`.

### Template changes

- HTML structure and CSS are in `src/sec_score/templates/report.html`; rendering is wired in `html_report.py`. Edit the template if you need new columns or filters; no README image update is required unless you want the static preview to match.

## Project layout

```text
src/sec_score/
  cli.py              # CLI
  cm_fetch.py         # CM REST: deployment?view=EXPORT_REDACTED
  engine.py           # XML build, xpath loop
  json_xml.py         # JSON → ObjectNode XML
  xml_fix.py          # CM export sanitization (ported)
  models.py           # Rule / Result / ResultsSummary
  html_report.py      # Jinja2 HTML
  templates/          # report template
  rules/
    default-rules.json  # CDP CM 7.1.9+ ruleset; Ranger/Atlas/Knox (see ruleListVersion)
```

## Result

Screenshot of the generated HTML report (`report.html`):

![Security score report](docs/images/image.png)

If the image does not render in your viewer or on GitHub, confirm `docs/images/image.png` exists at this path and is **committed** to the repository (binary files are easy to leave untracked). For a vector fallback that always ships with the repo, use [`docs/images/report-preview.svg`](docs/images/report-preview.svg).

## Upstream

Java sec-score: same workspace under `Cloudera-Sec/sec-score`. The bundled JSON here is **not** a verbatim copy; it is migrated for CDP with `scripts/migrate_rules_cdp719.py`. Refresh from upstream if needed, then re-run the script and re-validate against your clusters.

## License

Apache 2.0 applies to code originating from Cloudera sec-score where noted in that project. New Python code and this README follow your repository’s license policy.