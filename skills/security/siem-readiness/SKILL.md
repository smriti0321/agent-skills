---
name: security-siem-readiness
description: >
  Assess SIEM operational readiness — data trust, detection health, enrichment,
  entity risk, retention, and ECS coverage. Use when checking if the SIEM is ready,
  generating readiness reports, investigating silent failures, or answering
  "is everything green?"
compatibility: >
  Requires Node.js 22+, network access to Elasticsearch and Kibana. Environment variables:
  ELASTICSEARCH_URL or ELASTICSEARCH_CLOUD_ID, plus ELASTICSEARCH_API_KEY or
  ELASTICSEARCH_USERNAME/ELASTICSEARCH_PASSWORD; KIBANA_URL plus KIBANA_API_KEY or
  KIBANA_USERNAME/KIBANA_PASSWORD.
metadata:
  author: elastic
  version: 0.1.0
  visibility: public
---

# SIEM Readiness

Assess whether your Elastic Security deployment can be trusted — not just whether data exists, but whether data and
detections actually work together, and when something breaks, what is impacted.

This skill covers:
- **M1 Baseline:** log category coverage, ECS compatibility, retention compliance
- **Data Trust:** volume baselines, silence detection, ingestion latency
- **Rule-Field Truth:** field existence, type compatibility, sparsity for enabled detection rules
- **Detection Health:** rule execution failures, silent rules, alert volume anomalies
- **Enrichment:** threat intel feed freshness, transform lag, enrich policy health
- **Entity/Risk:** risk engine status, entity store health, asset criticality sync

## Execution rules

- Start executing tools immediately — do not read SKILL.md, browse the workspace, or list files first.
- Report tool output faithfully. Copy data stream names, rule IDs, counts, and timestamps exactly as returned.
- When a query returns an error, report the exact error — do not guess at alternatives.
- Every finding MUST include its blast radius: which rules, MITRE tactics, and platforms are affected.

## Prerequisites

Install dependencies before first use from the `skills/security` directory:

```bash
cd skills/security && npm install
```

Set the required environment variables (or add them to a `.env` file in the workspace root):

```bash
export ELASTICSEARCH_URL="https://your-cluster.es.cloud.example.com:443"
export ELASTICSEARCH_API_KEY="your-api-key"
export KIBANA_URL="https://your-cluster.kb.cloud.example.com:443"
export KIBANA_API_KEY="your-kibana-api-key"
```

The API key needs these minimum privileges:
- `monitor` cluster privilege (for `_data_stream/stats`, `_nodes/stats`, `_transform/_stats`)
- `read` + `view_index_metadata` on `logs-*`, `metrics-*`, `.alerts-security.alerts-*`, `.kibana-event-log-*`,
  `risk-score.*`, `.asset-criticality.*`, `logs-ti_*`
- `monitor_transform` cluster privilege (for transform health checks)

## Quick start

All commands from workspace root.

```bash
# Full readiness check
node skills/security/siem-readiness/scripts/readiness-check.js full

# Specific checks
node skills/security/siem-readiness/scripts/readiness-check.js continuity
node skills/security/siem-readiness/scripts/readiness-check.js coverage
node skills/security/siem-readiness/scripts/readiness-check.js retention
node skills/security/siem-readiness/scripts/readiness-check.js rule-fields
node skills/security/siem-readiness/scripts/readiness-check.js detection-health
node skills/security/siem-readiness/scripts/readiness-check.js enrichment
node skills/security/siem-readiness/scripts/readiness-check.js entity
node skills/security/siem-readiness/scripts/readiness-check.js impact --data-stream "logs-aws.cloudtrail-*"
```

For ad-hoc investigation, use the alert-triage skill's `run-query.js` for ES|QL:

```bash
node skills/security/alert-triage/scripts/run-query.js --query-file query.esql --type esql
```

## Common multi-step workflows

| Task | Tools to call (in order) |
| ---- | ------------------------ |
| **Daily SOC readiness check** | `readiness-check.js full` |
| **Investigate data gap** | `readiness-check.js continuity` → `readiness-check.js impact --data-stream <stream>` → `run-query.js` (drill into specific stream) |
| **Post-upgrade health check** | `readiness-check.js full` (look for entity/transform regressions) |
| **Check if rules match data** | `readiness-check.js rule-fields` → `readiness-check.js impact --field <field>` |
| **SOC leadership report** | `readiness-check.js full` → format as executive summary |
| **Investigate silent rule** | `readiness-check.js detection-health` → `readiness-check.js continuity` (check if data stream stopped) → `readiness-check.js rule-fields --rule-id <id>` |

## Sequencing: always follow this order

Assess in three layers. Do NOT jump to detection health before confirming data trust.

### Layer 1: M1 Baseline (foundational)

Check whether the right data exists, is ECS-compatible, and is retained long enough.

**1a. Category coverage — are the 5 log categories present?**

```bash
node skills/security/siem-readiness/scripts/readiness-check.js coverage
```

Or manually via ES|QL:

```esql
FROM logs-*
| WHERE @timestamp >= NOW() - 24h
| STATS doc_count = COUNT(*), streams = COUNT_DISTINCT(data_stream.dataset)
  BY event.category
| SORT doc_count DESC
| LIMIT 50
```

Map results to the 5 M1 categories:
- `authentication`, `iam` → **Identity**
- `process`, `file`, `registry` → **Endpoint**
- `network` → **Network**
- `cloud`, `configuration` → **Cloud** (cross-ref with `cloud.provider`)
- `web`, `email` → **Application**

Categories with zero data → flag as missing. Environment-aware: if `cloud.provider` never appears, exclude Cloud from
the expected set.

**1b. Detection-supported coverage — what % of rules have data?**

```bash
# This is included in the coverage check output
node skills/security/siem-readiness/scripts/readiness-check.js coverage
```

Or manually: fetch enabled rules, check if their target index patterns resolve to data streams with recent data.

**1c. ECS compatibility — are core ECS fields present?**

Check core fields across categories:

```esql
FROM logs-*
| WHERE @timestamp >= NOW() - 24h
| STATS
    total = COUNT(*),
    has_event_category = COUNT_IF(event.category IS NOT NULL),
    has_event_action = COUNT_IF(event.action IS NOT NULL),
    has_source_ip = COUNT_IF(source.ip IS NOT NULL),
    has_user_name = COUNT_IF(user.name IS NOT NULL),
    has_host_name = COUNT_IF(host.name IS NOT NULL)
| EVAL
    event_category_pct = ROUND((has_event_category * 100.0) / total, 1),
    event_action_pct = ROUND((has_event_action * 100.0) / total, 1)
| LIMIT 1
```

Healthy: ≥90% for `event.category`. Warning: 70–90%. Critical: <70%.

**1d. Retention — do ILM/DLM policies meet benchmarks?**

```bash
node skills/security/siem-readiness/scripts/readiness-check.js retention
```

Benchmarks (derived from FedRAMP, NIST 800-53, SOC2, ISO 27001):

| Category | Minimum |
| -------- | ------- |
| Endpoint | ≥ 90 days |
| Identity | ≥ 180 days |
| Network | ≥ 90 days |
| Cloud | ≥ 180 days |
| Application | ≥ 90 days |
| Email | ≥ 180 days |

The script checks `GET /_ilm/explain/{index}` and `GET /_data_stream/{name}/_lifecycle` to compute effective retention
per data stream, then maps to categories and compares against benchmarks.

### Layer 2: M2a — Data Trust + Impact (check after baseline)

**2a. Data continuity — are streams flowing?**

```bash
node skills/security/siem-readiness/scripts/readiness-check.js continuity
```

This checks three signals:

**Volume vs baseline:**

```esql
FROM logs-*, metrics-*
| WHERE @timestamp >= NOW() - 24h
| STATS current_count = COUNT(*), last_event = MAX(@timestamp)
  BY data_stream.dataset
| SORT current_count ASC
| LIMIT 200
```

Compare against 7-day baseline:

```esql
FROM logs-*, metrics-*
| WHERE @timestamp >= NOW() - 8d AND @timestamp < NOW() - 24h
| STATS baseline_total = COUNT(*) BY data_stream.dataset
| EVAL baseline_daily = ROUND(baseline_total / 7.0, 0)
| LIMIT 200
```

If `current_count < baseline_daily * 0.5` → volume drop. If `current_count == 0` and `baseline_daily > 0` → silence.

**Ingestion latency:**

```esql
FROM logs-*
| WHERE @timestamp >= NOW() - 24h AND event.ingested IS NOT NULL
| EVAL latency_min = DATE_DIFF("minutes", @timestamp, event.ingested)
| STATS p50 = PERCENTILE(latency_min, 50), p95 = PERCENTILE(latency_min, 95)
  BY data_stream.dataset
| WHERE p95 > 5
| SORT p95 DESC
| LIMIT 100
```

Latency SLAs: real-time <5min (endpoint, identity), near-real-time <15min (cloud, network), batch <1h (compliance, SaaS
audit).

**Volume trends (for context):**

```esql
FROM logs-*
| WHERE @timestamp >= NOW() - 7d
| STATS daily_count = COUNT(*)
  BY data_stream.dataset, day = BUCKET(@timestamp, 1d)
| SORT data_stream.dataset, day
| LIMIT 500
```

Use trend shape to distinguish legitimate weekend dips from real failures.

**2b. Rule-field truth — do enabled rules reference valid fields?**

```bash
node skills/security/siem-readiness/scripts/readiness-check.js rule-fields
```

This fetches enabled rules via `GET /api/detection_engine/rules/_find?filter=alert.attributes.enabled:true`, extracts
field references from each rule query, then validates:

- **Field exists?** — via `GET /{index-pattern}/_field_caps?fields={fields}`
- **Type correct?** — compare `_field_caps` type against ECS expected type
- **Mapping conflict?** — `_field_caps` returns multiple types for the same field across backing indices → schema drift
- **Population rate?** — sampled via ES|QL:

```esql
FROM {index-pattern}
| WHERE @timestamp >= NOW() - 24h
| STATS total = COUNT(*), populated = COUNT({field_name})
| EVAL fill_rate_pct = ROUND((populated * 100.0) / total, 1)
```

Fields below 10% population → SPARSE warning. Fields missing entirely → CRITICAL.

**2c. Impact graph — what breaks when data degrades?**

```bash
# Trace blast radius for a specific data stream
node skills/security/siem-readiness/scripts/readiness-check.js impact --data-stream "logs-aws.cloudtrail-*"

# Trace blast radius for a specific field
node skills/security/siem-readiness/scripts/readiness-check.js impact --field "event.action" --index "logs-*"
```

Builds the dependency chain: data stream → platform → enabled rules → MITRE tactics. The script resolves rule index
patterns via `GET /_resolve/index/{pattern}` and maps to platforms using ECS fields (`cloud.provider`,
`host.os.family`, `event.module`, `observer.vendor`).

For every continuity or field issue found, ALWAYS run the impact check to report:
- How many rules are affected
- Which MITRE tactics lose coverage
- Which platforms are impacted

### Layer 3: M2b — Detection + Enrichment + Entity (check last)

**3a. Detection execution health:**

```bash
node skills/security/siem-readiness/scripts/readiness-check.js detection-health
```

Checks the Kibana event log for rule execution failures:

```esql
FROM .kibana-event-log-*
| WHERE event.provider == "alerting" AND event.action == "execute"
  AND @timestamp >= NOW() - 24h
| STATS total = COUNT(*),
    failures = COUNT_IF(event.outcome == "failure"),
    successes = COUNT_IF(event.outcome == "success")
  BY kibana.saved_objects.id
| EVAL failure_pct = ROUND((failures * 100.0) / total, 1)
| WHERE failures > 0
| SORT failure_pct DESC
| LIMIT 50
```

Silent rules (enabled but no alerts vs 30-day baseline):

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= NOW() - 30d
| STATS total_alerts = COUNT(*), last_alert = MAX(@timestamp)
  BY kibana.alert.rule.uuid, kibana.alert.rule.name
| EVAL days_since_last = DATE_DIFF("days", last_alert, NOW()),
    baseline_daily = total_alerts / 30.0
| WHERE days_since_last > 7 AND baseline_daily > 0.3
| SORT days_since_last DESC
| LIMIT 30
```

**Critical cross-reference:** for every silent rule, check if its data streams have continuity issues. If yes, the root
cause is data, not the rule. Report: "Rule X is silent because CloudTrail stopped, not because the rule is broken."

**3b. Enrichment health:**

```bash
node skills/security/siem-readiness/scripts/readiness-check.js enrichment
```

TI feed freshness:

```esql
FROM logs-ti_*-*
| STATS last_indicator = MAX(@timestamp), indicator_count = COUNT(*)
  BY data_stream.dataset
| EVAL hours_stale = DATE_DIFF("hours", last_indicator, NOW())
| SORT hours_stale DESC
| LIMIT 30
```

Feeds with `hours_stale > 48` → WARNING. Feeds with `hours_stale > 168` (7 days) → CRITICAL.

Transform health: `GET _transform/_all/_stats` — check `state`, `health.status`, `checkpointing.operations_behind`.

Enrich policy stats: `GET _enrich/_stats` — check cache hit rate and queue pressure.

**3c. Entity / risk engine health:**

```bash
node skills/security/siem-readiness/scripts/readiness-check.js entity
```

Risk score freshness:

```esql
FROM risk-score.risk-score-latest-default
| STATS entities = COUNT(*), last_scored = MAX(@timestamp),
    hosts = COUNT_IF(host.name IS NOT NULL),
    users = COUNT_IF(user.name IS NOT NULL)
| LIMIT 1
```

If `last_scored` > 2 hours ago → risk engine may be stopped. Check transform:
`GET _transform/entity-risk-score-*/_stats`

Alert-to-entity match rate:

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= NOW() - 7d
| STATS total = COUNT(*),
    with_host = COUNT_IF(host.name IS NOT NULL),
    with_user = COUNT_IF(user.name IS NOT NULL)
| EVAL host_pct = ROUND((with_host * 100.0) / total, 1),
    user_pct = ROUND((with_user * 100.0) / total, 1)
| LIMIT 1
```

Asset criticality:

```esql
FROM .asset-criticality.asset-criticality-default
| STATS total = COUNT(*), levels = VALUES(criticality_level)
| LIMIT 1
```

## Severity levels

| Level | Meaning |
| -------- | ------- |
| CRITICAL | Data stopped flowing, rules silently broken (all critical fields missing), risk engine down, field missing in >5 rules |
| WARNING | Volume drop >50%, latency above SLA, sparse fields <10% population, slow rules approaching timeout, retention below benchmark |
| HEALTHY | Within expected bounds |
| UNKNOWN | Insufficient data or permissions to assess |

## Output principles

1. **Every finding carries blast radius.** A silent stream is not just "0 docs" — it's "0 docs → 23 rules blind →
   Initial Access coverage degraded → AWS Prod platform affected." Always resolve the impact chain.

2. **Platforms, not just categories.** Group findings by platform (AWS Prod, macOS Endpoints, Okta) derived from ECS
   fields. This is how mature SOCs prioritize.

3. **Prioritize by impact.** Sort findings by `rules_affected × severity`. "Fix CloudTrail first (23 rules) before VPN
   (2 rules)."

4. **Actions, not just findings.** Every finding must include where in Kibana to go: Fleet → Integration Policies,
   Rules → filter, Stack Management → Transforms, etc.

5. **Trust data first.** If Layer 2 (data trust) finds critical issues, contextualize Layer 3 (detection health):
   "Execution success rate is 98%, but 23 rules are querying data that isn't arriving."

## Readiness report format

When generating a readiness report (for "is my SIEM ready?", "is everything green?", leadership meeting, or quarterly
review), structure the output as:

```
SIEM Readiness Report — [date] (last [timeRange])

Overall: [CRITICAL | WARNING | HEALTHY]

─── M1 BASELINE ───
Coverage: [X/5] categories present. [Y%] of enabled rules have supporting data.
ECS: [Z%] ECS-compatible. Lowest: [category] at [%].
Retention: [N] categories meeting benchmarks. Shortfalls: [list].

─── DATA TRUST ───
Continuity: [N] silent streams, [N] volume drops, [N] high-latency.
  • [stream] — silent for [Xh]. Blast radius: [N] rules, [tactics]. [platform] affected.
Rule-field health: [X%] of rules have all required fields.
  • [N] dead rules (all critical fields missing). [N] mapping conflicts.

─── DETECTION HEALTH ───
Execution: [X%] success rate. [N] failing, [N] approaching timeout.
  [Caveat if data trust issues exist]
Signal: [N] silent rules. [N] silent due to data issues, [N] unknown cause.

─── ENRICHMENT ───
TI feeds: [N] stale. Transforms: [N] unhealthy.

─── ENTITY ───
Risk engine: [running/stopped]. Last scored: [time]. Entities: [N].

─── TOP ACTIONS (by blast radius) ───
1. [Action] — fixes [N] rules across [N] tactics. Go to: [Kibana location].
2. ...
3. ...
```

## Tool reference

### readiness-check.js

All commands are run from the workspace root. Output is structured text with severity indicators.

| Command | Description |
| ------- | ----------- |
| `full` | Run all checks (M1 + M2a + M2b) and produce a readiness report |
| `coverage` | M1: Check 5-category presence, detection-supported %, ECS compatibility |
| `retention` | M1: Check ILM/DLM retention vs industry benchmarks per category |
| `continuity` | M2a: Volume baselines, silence detection, ingestion latency |
| `rule-fields` | M2a: Validate field existence, types, sparsity for enabled rules |
| `detection-health` | M2b: Rule execution failures, silent rules, alert volume |
| `enrichment` | M2b: TI feed freshness, transform health, enrich policy stats |
| `entity` | M2b: Risk engine status, entity store, asset criticality, alert-entity match |
| `impact` | Trace blast radius for a data stream or field |

**Common flags:**

| Flag | Description |
| ---- | ----------- |
| `--time-range`, `-t` | Lookback period. Default: `24h`. Examples: `7d`, `1h`. |
| `--data-stream`, `-d` | Filter to specific data stream (for `continuity`, `impact`). |
| `--rule-id`, `-r` | Filter to specific rule ID (for `rule-fields`, `detection-health`). |
| `--field`, `-f` | Field to trace (for `impact` command). |
| `--index`, `-i` | Index pattern context (for `impact --field`). |
| `--json` | Output raw JSON instead of formatted text. |
| `--verbose` | Include per-stream and per-rule detail (default: summary only). |

## Examples

- "Is my SIEM ready?"
- "Is everything green?"
- "Generate a readiness report for our SOC leadership meeting"
- "Are all my log sources flowing?"
- "Did we lose CloudTrail data?"
- "Which rules are silently broken?"
- "Did the GCP BigQuery migration break any rules?"
- "Is my risk engine running?"
- "We upgraded last night — is everything still working?"
- "If our Palo Alto firewall data stops, what breaks?"
- "What should I fix first?"
- "Are my threat intel feeds fresh?"
- "Is my data arriving on time?"
- "Do we meet retention requirements?"
- "What percentage of my rules have supporting data?"

## Guidelines

- **Report only tool output.** Copy data stream names, rule IDs, counts, timestamps, and error messages exactly as
  returned. Do not abbreviate, round, or invent details.
- **Preserve identifiers from the request.** Use exact values the user provides in tool calls.
- **Confirm actions concisely.** After running a check, summarize findings using the tool's return data.
- **Distinguish facts from inference.** If you draw conclusions beyond tool output (e.g., "this looks like an upgrade
  regression"), label those as your assessment.
- **Start executing tools immediately.** Do not read SKILL.md, browse directories, or list files before acting.
- **Always resolve impact.** Every data or field issue must be connected to its downstream effect on rules, tactics, and
  platforms.
- **Sequence correctly.** Check data trust (Layer 2) before detection health (Layer 3). If data is broken, say so before
  reporting detection metrics.

## Production use

- This skill is **read-only**. It queries data but does not modify rules, pipelines, policies, or any cluster state.
- The event log (`.kibana-event-log-*`) is in **tech preview** — its schema may change across versions.
- On large clusters (200+ data streams), sparsity and volume queries are sampled over the last 24h with LIMIT clauses to
  keep response times reasonable.
- The `_field_caps` API is metadata-only and does not read document data — it is safe to call at scale.
- For alert-triage follow-up, use the `alert-triage` skill. For case creation, use the `case-management` skill. For
  rule tuning based on readiness findings, use the `detection-rule-management` skill.

## Environment variables

| Variable | Required | Description |
| -------- | -------- | ----------- |
| `ELASTICSEARCH_URL` | Yes | Elasticsearch URL |
| `ELASTICSEARCH_API_KEY` | Yes | Elasticsearch API key |
| `KIBANA_URL` | Yes | Kibana URL (for detection rules API) |
| `KIBANA_API_KEY` | Yes | Kibana API key |
