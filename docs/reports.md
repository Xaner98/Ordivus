# Report formats

`ordivus render` converts a finished JSON report into other formats for CI systems, merge request comments and monitoring. It only reads the report: it connects to no target, reads no secret and does not re-derive the run's exit code.

```sh
ordivus render REPORT --to markdown|html|junit|sarif|prometheus [-o FILE]
```

| Option | Meaning |
|---|---|
| `REPORT` | The report as written by `ordivus plan\|drift\|apply --format json` (the line with `"type":"report"`, as stored by `scripts/run-job.sh` under `reports/<mode>.json`). `-` reads from stdin. The `"type"` key is optional. |
| `--to` | Output format, see below |
| `-o`, `--output FILE` | Write to `FILE` instead of stdout (created with permissions `0600`, same rules as the report file) |

Exit codes: `0` rendered; `2` the input cannot be read, is not valid JSON, is not an Ordivus report or has an unsupported schema version (only `1.x` is accepted; reports older than `1.2` without `rules`, `violations` or `credentials` are rendered with these lists empty); `1` the output file cannot be written.

**Rendered reports are as sensitive as the JSON report.** They contain no secret values (passwords are always `<redacted>`), but they do contain the inventory: target names, user and role names, grants, rule violations and credential names. Treat them as confidential and restrict who can read CI artifacts and job summaries. The Prometheus format is the exception: it only contains aggregated counts (see below).

## Formats

| Format | Use | Content |
|---|---|---|
| `markdown` | Merge request comments, GitHub job summaries | Run header (mode, config digest, engine version), summary; per target its status, a table of all operations except `NOOP` (action, resource, status, reason, changes), rules not fully evaluated, violations; credential ages. Object names are escaped so they cannot break the table or inject Markdown/HTML. |
| `html` | Standalone page, CI artifact | The same content as one self-contained page: no external resources, no JavaScript, every value HTML-escaped. |
| `junit` | Test report widgets (GitLab, Jenkins, GitHub actions that read JUnit) | One `testsuite` per target, one `testcase` per operation (`classname` = target, `name` = `kind/id`), see below. |
| `sarif` | Security dashboards that read SARIF 2.1.0 | Violations and drift operations as results, see below. |
| `prometheus` | Pushgateway, node_exporter textfile collector | Aggregated gauges per run, see below. |

### JUnit mapping

| Report | Testcase |
|---|---|
| `NOOP`, or an operation with status `succeeded` (`apply`) | passed |
| `UNMANAGED`, `IGNORE` | skipped |
| Operation status `failed` | error |
| Any other action (`CREATE`, `UPDATE`, `DELETE`, `SET_PASSWORD`, `CREATE_SECRET`, `ROTATE_SECRET`, `BLOCKED`, `UNKNOWN`, `UNDESIRABLE`) | failure with action, status and reason |
| Target status `error` / `skipped` | one testcase `target` as error / skipped |
| Each violation | failing testcase `rule <rule> <kind>/<id>` |
| Each rule not fully evaluated | failing testcase `rule <rule>` |

### SARIF

The tool driver is `ordivus` with the engine version from the report. Results:

- each violation, with the rule id as `ruleId` and the level from the severity (`critical`/`high` → `error`, `medium` → `warning`, otherwise `note`);
- each actionable, `BLOCKED` or `UNKNOWN` operation that was not executed successfully, with `ruleId` `ordivus.drift.<action>` (e.g. `ordivus.drift.create`), level `warning` (`error` if the operation failed).

Ordivus objects have no source file positions, so results carry only a `logicalLocations` entry with `fullyQualifiedName` `<target>/<kind>/<id>`. Platforms that require physical locations (e.g. GitHub code scanning) may reject or not display these results.

### Prometheus metrics

All metrics are gauges for one run. Labels are limited to `mode`, `target`, `action` and `status` to keep cardinality low: resource ids, user names, credential names and paths never appear.

| Metric | Labels | Value |
|---|---|---|
| `ordivus_run_timestamp_seconds` | `mode` | Finish time of the run (Unix time) |
| `ordivus_run_duration_seconds` | `mode` | `finishedAt` − `startedAt` |
| `ordivus_operations` | `mode`, `target`, `action` | Operations per action; every action except `IGNORE` is present, zeros included (excluded objects are only counted per run in the report, not per target) |
| `ordivus_operations_by_status` | `mode`, `target`, `status` | Operations with status `failed`, `unverified`, `conflict`, `skipped`, `denied` |
| `ordivus_target_status` | `mode`, `target`, `status` | `1` for the target's status, `0` for the other known statuses (`in_sync`, `drift_detected`, `incomplete`, `applied`, `partial`, `error`, `skipped`) |
| `ordivus_violations` | `mode`, `target` | Rule violations |
| `ordivus_credentials` | `mode`, `status` | Credentials with `maxAge` per age status (`ok`, `expired`, `unknown`, `absent`, `conflict`) |

Push to a Pushgateway (Ordivus has no HTTP client; use `curl`):

```sh
ordivus render reports/drift.json --to prometheus -o metrics.prom
curl --data-binary @metrics.prom "$PUSHGATEWAY/metrics/job/ordivus/mode/drift"
```

For the node_exporter textfile collector, render to a temporary name in the collector directory and rename it, so the collector never reads a half-written file:

```sh
ordivus render reports/drift.json --to prometheus -o /var/lib/node_exporter/ordivus.prom.tmp
mv /var/lib/node_exporter/ordivus.prom.tmp /var/lib/node_exporter/ordivus.prom
```

Example alerts: `ordivus_operations{mode="drift",action=~"CREATE|UPDATE|DELETE|SET_PASSWORD|CREATE_SECRET|ROTATE_SECRET"} > 0` for actionable drift, or `time() - ordivus_run_timestamp_seconds{mode="drift"} > 86400` for a drift check that stopped running.

## CI usage

After `scripts/run-job.sh` (see [Kubernetes – Starting runs](kubernetes.md#starting-runs)), the report is in `reports/<mode>.json`. Render it even if the run exited with drift (exit code 10) or an error, and keep the run's exit code as the job result. The CI job image needs the `ordivus` CLI for this (no target access or extras required).

GitLab – test report widget and Markdown artifact:

```yaml
ordivus-drift:
  script:
    - code=0; scripts/run-job.sh drift platform-config || code=$?
    - ordivus render reports/drift.json --to junit -o reports/junit.xml
    - ordivus render reports/drift.json --to markdown -o reports/drift.md
    - exit $code
  artifacts:
    when: always
    paths: [reports/]
    reports:
      junit: reports/junit.xml
```

GitHub Actions – job summary:

```yaml
- run: scripts/run-job.sh plan platform-config
- if: always()
  run: ordivus render reports/plan.json --to markdown >> "$GITHUB_STEP_SUMMARY"
```

Locally, the JSON output can be piped directly:

```sh
ordivus drift -f ./config --format json | ordivus render - --to markdown
```
