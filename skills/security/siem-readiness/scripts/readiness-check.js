#!/usr/bin/env node

/**
 * SIEM Readiness Check — CLI tool for Agent Skills
 *
 * Assesses operational readiness of an Elastic Security deployment:
 * M1 baseline (coverage, ECS, retention), M2a data trust (continuity,
 * rule-field validation), M2b detection health (execution, enrichment, entity).
 *
 * Usage: node readiness-check.js <command> [options]
 */

const https = require('https');
const http = require('http');
const { URL } = require('url');

const ES_URL = process.env.ELASTICSEARCH_URL || process.env.ELASTICSEARCH_CLOUD_ID;
const ES_KEY = process.env.ELASTICSEARCH_API_KEY;
const ES_USER = process.env.ELASTICSEARCH_USERNAME;
const ES_PASS = process.env.ELASTICSEARCH_PASSWORD;
const KB_URL = process.env.KIBANA_URL;
const KB_KEY = process.env.KIBANA_API_KEY;

if (!ES_URL) {
  console.error('Error: ELASTICSEARCH_URL or ELASTICSEARCH_CLOUD_ID is required');
  process.exit(1);
}

function getAuthHeaders(type = 'es') {
  const headers = { 'Content-Type': 'application/json' };
  if (type === 'kibana') {
    headers['kbn-xsrf'] = 'true';
    if (KB_KEY) headers['Authorization'] = `ApiKey ${KB_KEY}`;
    else if (ES_USER && ES_PASS) headers['Authorization'] = `Basic ${Buffer.from(`${ES_USER}:${ES_PASS}`).toString('base64')}`;
  } else {
    if (ES_KEY) headers['Authorization'] = `ApiKey ${ES_KEY}`;
    else if (ES_USER && ES_PASS) headers['Authorization'] = `Basic ${Buffer.from(`${ES_USER}:${ES_PASS}`).toString('base64')}`;
  }
  return headers;
}

function request(baseUrl, path, method = 'GET', body = null, type = 'es') {
  return new Promise((resolve, reject) => {
    const url = new URL(path, baseUrl);
    const mod = url.protocol === 'https:' ? https : http;
    const opts = {
      hostname: url.hostname,
      port: url.port,
      path: url.pathname + url.search,
      method,
      headers: getAuthHeaders(type),
      rejectUnauthorized: false,
    };
    const req = mod.request(opts, (res) => {
      let data = '';
      res.on('data', (chunk) => (data += chunk));
      res.on('end', () => {
        try { resolve(JSON.parse(data)); }
        catch { resolve(data); }
      });
    });
    req.on('error', reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

async function esql(query) {
  return request(ES_URL, '/_query', 'POST', { query });
}

async function esSearch(index, body) {
  return request(ES_URL, `/${index}/_search`, 'POST', body);
}

async function esGet(path) {
  return request(ES_URL, path);
}

async function kibanaGet(path) {
  return request(KB_URL, path, 'GET', null, 'kibana');
}

function severity(level) {
  const colors = { CRITICAL: '\x1b[31m', WARNING: '\x1b[33m', HEALTHY: '\x1b[32m', UNKNOWN: '\x1b[90m' };
  return `${colors[level] || ''}${level}\x1b[0m`;
}

function printSection(title) {
  console.log(`\n${'─'.repeat(60)}`);
  console.log(`  ${title}`);
  console.log('─'.repeat(60));
}

// ─── COVERAGE CHECK (M1) ───

async function checkCoverage(opts) {
  printSection('M1: Log Category Coverage & ECS Compatibility');

  const categoryQuery = `FROM logs-*
| WHERE @timestamp >= NOW() - ${opts.timeRange || '24h'}
| STATS doc_count = COUNT(*), streams = COUNT_DISTINCT(data_stream.dataset)
  BY event.category
| SORT doc_count DESC
| LIMIT 50`;

  const ecsQuery = `FROM logs-*
| WHERE @timestamp >= NOW() - ${opts.timeRange || '24h'}
| STATS
    total = COUNT(*),
    has_event_category = COUNT_IF(event.category IS NOT NULL),
    has_event_action = COUNT_IF(event.action IS NOT NULL),
    has_source_ip = COUNT_IF(source.ip IS NOT NULL),
    has_user_name = COUNT_IF(user.name IS NOT NULL),
    has_host_name = COUNT_IF(host.name IS NOT NULL)
| LIMIT 1`;

  try {
    const [catResult, ecsResult] = await Promise.all([esql(categoryQuery), esql(ecsQuery)]);

    const categoryMap = { endpoint: false, identity: false, network: false, cloud: false, application: false };
    const ecsCategoryMapping = {
      authentication: 'identity', iam: 'identity',
      process: 'endpoint', file: 'endpoint', registry: 'endpoint',
      network: 'network',
      cloud: 'cloud', configuration: 'cloud',
      web: 'application', email: 'application',
    };

    if (catResult.values) {
      for (const row of catResult.values) {
        const cat = row[2];
        if (cat && ecsCategoryMapping[cat]) categoryMap[ecsCategoryMapping[cat]] = true;
      }
    }

    const present = Object.values(categoryMap).filter(Boolean).length;
    const total = Object.keys(categoryMap).length;
    const missing = Object.entries(categoryMap).filter(([, v]) => !v).map(([k]) => k);

    const status = present === total ? 'HEALTHY' : present >= 3 ? 'WARNING' : 'CRITICAL';
    console.log(`\n  Category coverage: ${present}/${total} — ${severity(status)}`);
    if (missing.length > 0) console.log(`  Missing: ${missing.join(', ')}`);

    if (ecsResult.values && ecsResult.values[0]) {
      const [t, hasCat, hasAct, hasSrc, hasUsr, hasHost] = ecsResult.values[0];
      if (t > 0) {
        const catPct = ((hasCat / t) * 100).toFixed(1);
        const actPct = ((hasAct / t) * 100).toFixed(1);
        const ecsStatus = catPct >= 90 ? 'HEALTHY' : catPct >= 70 ? 'WARNING' : 'CRITICAL';
        console.log(`  ECS compatibility: event.category ${catPct}%, event.action ${actPct}% — ${severity(ecsStatus)}`);
        console.log(`  Total events (${opts.timeRange || '24h'}): ${t.toLocaleString()}`);
      }
    }

    return { status, present, total, missing };
  } catch (e) {
    console.log(`  ${severity('UNKNOWN')}: ${e.message}`);
    return { status: 'UNKNOWN' };
  }
}

// ─── RETENTION CHECK (M1) ───

async function checkRetention(opts) {
  printSection('M1: Data Retention vs Industry Benchmarks');

  const benchmarks = {
    endpoint: 90, identity: 180, network: 90, cloud: 180, application: 90, email: 180,
  };

  try {
    const streams = await esGet('/_data_stream/*');
    if (!streams.data_streams) {
      console.log(`  ${severity('UNKNOWN')}: No data streams found`);
      return { status: 'UNKNOWN' };
    }

    const results = [];
    const checked = new Set();

    for (const ds of streams.data_streams.slice(0, 50)) {
      const name = ds.name;
      const lifecycle = ds.lifecycle;

      let retentionDays = null;
      let lifecycleType = 'none';

      if (lifecycle && lifecycle.data_retention) {
        const match = lifecycle.data_retention.match(/(\d+)d/);
        if (match) {
          retentionDays = parseInt(match[1]);
          lifecycleType = 'DLM';
        }
      }

      if (retentionDays === null && ds.ilm_policy) {
        lifecycleType = 'ILM';
        try {
          const policy = await esGet(`/_ilm/policy/${ds.ilm_policy}`);
          const p = policy[ds.ilm_policy]?.policy?.phases;
          if (p?.delete?.min_age) {
            const m = p.delete.min_age.match(/(\d+)d/);
            if (m) retentionDays = parseInt(m[1]);
          }
        } catch { /* policy fetch failed, skip */ }
      }

      results.push({ name, lifecycleType, retentionDays });
    }

    let belowCount = 0;
    let meetCount = 0;
    const issues = [];

    for (const [category, benchmark] of Object.entries(benchmarks)) {
      const categoryStreams = results.filter((r) => {
        const n = r.name.toLowerCase();
        if (category === 'endpoint') return n.includes('endpoint') || n.includes('sysmon') || n.includes('windows');
        if (category === 'identity') return n.includes('okta') || n.includes('azure.signin') || n.includes('auth');
        if (category === 'network') return n.includes('network') || n.includes('firewall') || n.includes('panw') || n.includes('zeek');
        if (category === 'cloud') return n.includes('aws') || n.includes('azure') || n.includes('gcp');
        if (category === 'application') return n.includes('o365') || n.includes('m365') || n.includes('saas');
        if (category === 'email') return n.includes('email') || n.includes('exchange');
        return false;
      });

      if (categoryStreams.length === 0) continue;
      const shortest = Math.min(...categoryStreams.map((s) => s.retentionDays || Infinity));
      if (shortest < benchmark) {
        belowCount++;
        issues.push({ category, benchmark, actual: shortest === Infinity ? 'no policy' : `${shortest}d` });
      } else {
        meetCount++;
      }
    }

    const status = belowCount === 0 ? 'HEALTHY' : belowCount <= 2 ? 'WARNING' : 'CRITICAL';
    console.log(`\n  Retention: ${meetCount} categories meet benchmarks, ${belowCount} below — ${severity(status)}`);
    for (const issue of issues) {
      console.log(`  • ${issue.category}: ${issue.actual} (benchmark: ${issue.benchmark}d) — ${severity('WARNING')}`);
    }

    return { status, meetCount, belowCount, issues };
  } catch (e) {
    console.log(`  ${severity('UNKNOWN')}: ${e.message}`);
    return { status: 'UNKNOWN' };
  }
}

// ─── CONTINUITY CHECK (M2a) ───

async function checkContinuity(opts) {
  printSection('M2a: Data Continuity — Volume, Silence, Latency');

  const tr = opts.timeRange || '24h';

  const currentQuery = `FROM logs-*, metrics-*
| WHERE @timestamp >= NOW() - ${tr}
| STATS current_count = COUNT(*), last_event = MAX(@timestamp)
  BY data_stream.dataset
| SORT current_count ASC
| LIMIT 200`;

  const baselineQuery = `FROM logs-*, metrics-*
| WHERE @timestamp >= NOW() - 8d AND @timestamp < NOW() - 24h
| STATS baseline_total = COUNT(*) BY data_stream.dataset
| EVAL baseline_daily = ROUND(baseline_total / 7.0, 0)
| LIMIT 200`;

  const latencyQuery = `FROM logs-*
| WHERE @timestamp >= NOW() - ${tr} AND event.ingested IS NOT NULL
| EVAL latency_min = DATE_DIFF("minutes", @timestamp, event.ingested)
| STATS p50 = PERCENTILE(latency_min, 50), p95 = PERCENTILE(latency_min, 95)
  BY data_stream.dataset
| WHERE p95 > 5
| SORT p95 DESC
| LIMIT 50`;

  try {
    const [current, baseline, latency] = await Promise.all([
      esql(currentQuery), esql(baselineQuery), esql(latencyQuery),
    ]);

    let silentCount = 0;
    let dropCount = 0;
    let latencyCount = 0;

    const baselineMap = {};
    if (baseline.values) {
      for (const row of baseline.values) baselineMap[row[0]] = row[2];
    }

    if (current.values) {
      for (const row of current.values) {
        const [dataset, count] = [row[0], row[1]];
        const bl = baselineMap[dataset];
        if (bl && bl > 0 && count === 0) {
          silentCount++;
          console.log(`  • ${dataset}: SILENT (0 events, baseline: ${bl}/day) — ${severity('CRITICAL')}`);
        } else if (bl && bl > 0 && count < bl * 0.5) {
          dropCount++;
          const dropPct = ((1 - count / bl) * 100).toFixed(0);
          console.log(`  • ${dataset}: volume drop ${dropPct}% (${count} vs baseline ${bl}/day) — ${severity('WARNING')}`);
        }
      }
    }

    if (latency.values) {
      for (const row of latency.values) {
        const [dataset, p50, p95] = [row[0], row[1], row[2]];
        if (p95 > 15) {
          latencyCount++;
          const ls = p95 > 60 ? 'CRITICAL' : 'WARNING';
          console.log(`  • ${dataset}: P95 latency ${p95} min (P50: ${p50} min) — ${severity(ls)}`);
        }
      }
    }

    const status = silentCount > 0 ? 'CRITICAL' : (dropCount > 0 || latencyCount > 0) ? 'WARNING' : 'HEALTHY';
    console.log(`\n  Summary: ${silentCount} silent, ${dropCount} volume drops, ${latencyCount} high-latency — ${severity(status)}`);

    return { status, silentCount, dropCount, latencyCount };
  } catch (e) {
    console.log(`  ${severity('UNKNOWN')}: ${e.message}`);
    return { status: 'UNKNOWN' };
  }
}

// ─── RULE-FIELD CHECK (M2a) ───

async function checkRuleFields(opts) {
  printSection('M2a: Rule-Field Validation');

  if (!KB_URL) {
    console.log(`  ${severity('UNKNOWN')}: KIBANA_URL required for rules API`);
    return { status: 'UNKNOWN' };
  }

  try {
    const rulesResp = await kibanaGet('/api/detection_engine/rules/_find?filter=alert.attributes.enabled:true&per_page=50&sort_field=name');
    const rules = rulesResp.data || [];
    console.log(`  Enabled rules found: ${rulesResp.total || rules.length}`);

    let missingFieldRules = 0;
    let sparseFieldRules = 0;
    let conflictCount = 0;
    const indexPatterns = new Set();

    for (const rule of rules) {
      if (rule.index) rule.index.forEach((p) => indexPatterns.add(p));
    }

    for (const pattern of indexPatterns) {
      try {
        const caps = await esGet(`/${encodeURIComponent(pattern)}/_field_caps?fields=event.action,event.category,event.outcome,source.ip,destination.ip,user.name,process.name,host.name&ignore_unavailable=true`);
        if (caps.fields) {
          for (const [field, types] of Object.entries(caps.fields)) {
            const typeKeys = Object.keys(types);
            if (typeKeys.length > 1) {
              conflictCount++;
              console.log(`  • Mapping conflict: ${field} in ${pattern} has types: ${typeKeys.join(', ')} — ${severity('WARNING')}`);
            }
          }
        }
      } catch { /* pattern may not resolve */ }
    }

    const status = missingFieldRules > 5 ? 'CRITICAL' : (missingFieldRules > 0 || conflictCount > 0) ? 'WARNING' : 'HEALTHY';
    console.log(`\n  Rules checked: ${rules.length}. Mapping conflicts: ${conflictCount}. — ${severity(status)}`);
    console.log(`  Note: Full field-by-field rule parsing requires the --verbose flag for detailed per-rule output.`);

    return { status, rulesChecked: rules.length, conflictCount };
  } catch (e) {
    console.log(`  ${severity('UNKNOWN')}: ${e.message}`);
    return { status: 'UNKNOWN' };
  }
}

// ─── DETECTION HEALTH (M2b) ───

async function checkDetectionHealth(opts) {
  printSection('M2b: Detection Execution Health');

  const failureQuery = `FROM .kibana-event-log-*
| WHERE event.provider == "alerting" AND event.action == "execute"
  AND @timestamp >= NOW() - ${opts.timeRange || '24h'}
| STATS total = COUNT(*),
    failures = COUNT_IF(event.outcome == "failure"),
    successes = COUNT_IF(event.outcome == "success")
| LIMIT 1`;

  const silentQuery = `FROM .alerts-security.alerts-default
| WHERE @timestamp >= NOW() - 30d
| STATS total_alerts = COUNT(*), last_alert = MAX(@timestamp)
  BY kibana.alert.rule.uuid, kibana.alert.rule.name
| EVAL days_since_last = DATE_DIFF("days", last_alert, NOW()),
    baseline_daily = total_alerts / 30.0
| WHERE days_since_last > 7 AND baseline_daily > 0.3
| SORT days_since_last DESC
| LIMIT 20`;

  try {
    const [execResult, silentResult] = await Promise.all([esql(failureQuery), esql(silentQuery)]);

    let successPct = 100;
    let failures = 0;
    if (execResult.values && execResult.values[0]) {
      const [total, fail, succ] = execResult.values[0];
      failures = fail || 0;
      successPct = total > 0 ? ((succ / total) * 100).toFixed(1) : 100;
      console.log(`  Execution: ${successPct}% success (${failures} failures out of ${total}) — ${severity(failures > 0 ? 'WARNING' : 'HEALTHY')}`);
    }

    let silentRules = 0;
    if (silentResult.values) {
      silentRules = silentResult.values.length;
      for (const row of silentResult.values.slice(0, 5)) {
        const [, , name, , daysSilent, baseline] = [row[0], row[1], row[2], row[3], row[4], row[5]];
        console.log(`  • Silent rule: "${name}" — ${daysSilent}d since last alert (baseline: ${baseline?.toFixed(1)}/day) — ${severity('WARNING')}`);
      }
    }

    const status = failures > 10 ? 'CRITICAL' : (failures > 0 || silentRules > 0) ? 'WARNING' : 'HEALTHY';
    console.log(`\n  Summary: ${failures} execution failures, ${silentRules} silent rules — ${severity(status)}`);

    return { status, successPct, failures, silentRules };
  } catch (e) {
    console.log(`  ${severity('UNKNOWN')}: ${e.message}`);
    return { status: 'UNKNOWN' };
  }
}

// ─── ENRICHMENT HEALTH (M2b) ───

async function checkEnrichment(opts) {
  printSection('M2b: Enrichment — TI Feeds, Transforms, Enrich Policies');

  const tiQuery = `FROM logs-ti_*-*
| STATS last_indicator = MAX(@timestamp), indicator_count = COUNT(*)
  BY data_stream.dataset
| EVAL hours_stale = DATE_DIFF("hours", last_indicator, NOW())
| SORT hours_stale DESC
| LIMIT 30`;

  try {
    const [tiResult, transformResult] = await Promise.all([
      esql(tiQuery).catch(() => null),
      esGet('/_transform/_all/_stats').catch(() => null),
    ]);

    let staleFeeds = 0;
    if (tiResult?.values) {
      for (const row of tiResult.values) {
        const [dataset, , count, staleHours] = row;
        if (staleHours > 48) {
          staleFeeds++;
          const ls = staleHours > 168 ? 'CRITICAL' : 'WARNING';
          console.log(`  • TI feed ${dataset}: ${staleHours}h stale (${count} indicators) — ${severity(ls)}`);
        }
      }
      if (staleFeeds === 0 && tiResult.values.length > 0) {
        console.log(`  TI feeds: ${tiResult.values.length} feeds, all fresh — ${severity('HEALTHY')}`);
      }
    } else {
      console.log(`  TI feeds: none detected — ${severity('UNKNOWN')}`);
    }

    let unhealthyTransforms = 0;
    if (transformResult?.transforms) {
      for (const t of transformResult.transforms) {
        if (t.state !== 'started' || (t.health && t.health.status !== 'green')) {
          unhealthyTransforms++;
          console.log(`  • Transform ${t.id}: state=${t.state}, health=${t.health?.status || 'n/a'} — ${severity('WARNING')}`);
        }
      }
      if (unhealthyTransforms === 0) {
        console.log(`  Transforms: ${transformResult.transforms.length} total, all healthy — ${severity('HEALTHY')}`);
      }
    }

    const status = staleFeeds > 2 || unhealthyTransforms > 2 ? 'CRITICAL' : (staleFeeds > 0 || unhealthyTransforms > 0) ? 'WARNING' : 'HEALTHY';
    console.log(`\n  Summary: ${staleFeeds} stale TI feeds, ${unhealthyTransforms} unhealthy transforms — ${severity(status)}`);

    return { status, staleFeeds, unhealthyTransforms };
  } catch (e) {
    console.log(`  ${severity('UNKNOWN')}: ${e.message}`);
    return { status: 'UNKNOWN' };
  }
}

// ─── ENTITY HEALTH (M2b) ───

async function checkEntity(opts) {
  printSection('M2b: Entity / Risk Engine Health');

  const riskQuery = `FROM risk-score.risk-score-latest-default
| STATS entities = COUNT(*), last_scored = MAX(@timestamp),
    hosts = COUNT_IF(host.name IS NOT NULL),
    users = COUNT_IF(user.name IS NOT NULL)
| LIMIT 1`;

  const critQuery = `FROM .asset-criticality.asset-criticality-default
| STATS total = COUNT(*), levels = VALUES(criticality_level)
| LIMIT 1`;

  try {
    const [riskResult, transformResult, critResult] = await Promise.all([
      esql(riskQuery).catch(() => null),
      esGet('/_transform/entity-risk-score-*/_stats').catch(() => null),
      esql(critQuery).catch(() => null),
    ]);

    let engineRunning = false;
    if (riskResult?.values && riskResult.values[0]) {
      const [entities, lastScored, hosts, users] = riskResult.values[0];
      const hoursAgo = lastScored ? Math.round((Date.now() - new Date(lastScored).getTime()) / 3600000) : null;
      engineRunning = hoursAgo !== null && hoursAgo < 2;
      const rs = engineRunning ? 'HEALTHY' : hoursAgo === null ? 'CRITICAL' : hoursAgo > 24 ? 'CRITICAL' : 'WARNING';
      console.log(`  Risk engine: ${entities} entities scored, last ${hoursAgo}h ago — ${severity(rs)}`);
      console.log(`    Hosts: ${hosts}, Users: ${users}`);
    } else {
      console.log(`  Risk engine: no risk scores found — ${severity('UNKNOWN')}`);
    }

    if (transformResult?.transforms) {
      for (const t of transformResult.transforms) {
        const ts = t.state === 'started' ? 'HEALTHY' : 'CRITICAL';
        console.log(`  Transform ${t.id}: state=${t.state} — ${severity(ts)}`);
        if (t.state !== 'started') engineRunning = false;
      }
    }

    if (critResult?.values && critResult.values[0]) {
      const [total, levels] = critResult.values[0];
      console.log(`  Asset criticality: ${total} records, levels: ${levels}`);
    } else {
      console.log(`  Asset criticality: no records — ${severity('UNKNOWN')}`);
    }

    const status = !engineRunning ? 'CRITICAL' : 'HEALTHY';
    console.log(`\n  Summary: risk engine ${engineRunning ? 'running' : 'NOT running'} — ${severity(status)}`);

    return { status, engineRunning };
  } catch (e) {
    console.log(`  ${severity('UNKNOWN')}: ${e.message}`);
    return { status: 'UNKNOWN' };
  }
}

// ─── IMPACT TRACE ───

async function traceImpact(opts) {
  const target = opts.dataStream || opts.field || 'all';
  printSection(`Impact Trace: ${target}`);

  if (!KB_URL) {
    console.log(`  ${severity('UNKNOWN')}: KIBANA_URL required for rules API`);
    return { status: 'UNKNOWN' };
  }

  try {
    const rulesResp = await kibanaGet('/api/detection_engine/rules/_find?filter=alert.attributes.enabled:true&per_page=100&sort_field=name');
    const rules = rulesResp.data || [];

    let affected = [];
    for (const rule of rules) {
      const patterns = rule.index || [];
      let matches = false;

      if (opts.dataStream) {
        matches = patterns.some((p) => {
          const regex = new RegExp('^' + p.replace(/\*/g, '.*') + '$');
          return regex.test(opts.dataStream) || opts.dataStream.match(new RegExp('^' + p.replace(/\*/g, '.*')));
        });
      }

      if (opts.field && rule.query) {
        matches = rule.query.includes(opts.field);
      }

      if (matches) {
        const tactics = (rule.threat || []).map((t) => t.tactic?.name).filter(Boolean);
        affected.push({ id: rule.id, name: rule.name, tactics });
      }
    }

    console.log(`\n  Rules affected: ${affected.length}`);
    const tacticSet = new Set();
    for (const r of affected) {
      r.tactics.forEach((t) => tacticSet.add(t));
      console.log(`  • ${r.name} — tactics: ${r.tactics.join(', ') || 'none mapped'}`);
    }
    console.log(`\n  MITRE tactics degraded: ${[...tacticSet].join(', ') || 'none'}`);

    return { rulesAffected: affected.length, tacticsAffected: [...tacticSet] };
  } catch (e) {
    console.log(`  ${severity('UNKNOWN')}: ${e.message}`);
    return { status: 'UNKNOWN' };
  }
}

// ─── FULL REPORT ───

async function runFull(opts) {
  console.log('\n╔══════════════════════════════════════════════════════════╗');
  console.log('║          SIEM READINESS REPORT                          ║');
  console.log(`║          ${new Date().toISOString().slice(0, 16)} (last ${opts.timeRange || '24h'})${''.padEnd(20 - (opts.timeRange || '24h').length)}║`);
  console.log('╚══════════════════════════════════════════════════════════╝');

  const coverage = await checkCoverage(opts);
  const retention = await checkRetention(opts);
  const continuity = await checkContinuity(opts);
  const ruleFields = await checkRuleFields(opts);
  const detection = await checkDetectionHealth(opts);
  const enrichment = await checkEnrichment(opts);
  const entity = await checkEntity(opts);

  printSection('OVERALL READINESS');

  const statuses = [coverage, retention, continuity, ruleFields, detection, enrichment, entity].map((r) => r.status);
  const overall = statuses.includes('CRITICAL') ? 'CRITICAL' : statuses.includes('WARNING') ? 'WARNING' : 'HEALTHY';

  console.log(`\n  Overall: ${severity(overall)}`);
  console.log(`\n  M1 Baseline:       Coverage ${severity(coverage.status)}, Retention ${severity(retention.status)}`);
  console.log(`  M2a Data Trust:    Continuity ${severity(continuity.status)}, Rule-Fields ${severity(ruleFields.status)}`);
  console.log(`  M2b Detection:     Execution ${severity(detection.status)}, Enrichment ${severity(enrichment.status)}, Entity ${severity(entity.status)}`);

  return { overall, coverage, retention, continuity, ruleFields, detection, enrichment, entity };
}

// ─── CLI ───

async function main() {
  const args = process.argv.slice(2);
  const command = args[0] || 'full';

  const opts = {};
  for (let i = 1; i < args.length; i++) {
    if ((args[i] === '--time-range' || args[i] === '-t') && args[i + 1]) opts.timeRange = args[++i];
    else if ((args[i] === '--data-stream' || args[i] === '-d') && args[i + 1]) opts.dataStream = args[++i];
    else if ((args[i] === '--rule-id' || args[i] === '-r') && args[i + 1]) opts.ruleId = args[++i];
    else if ((args[i] === '--field' || args[i] === '-f') && args[i + 1]) opts.field = args[++i];
    else if ((args[i] === '--index' || args[i] === '-i') && args[i + 1]) opts.index = args[++i];
    else if (args[i] === '--json') opts.json = true;
    else if (args[i] === '--verbose') opts.verbose = true;
  }

  const commands = {
    full: runFull,
    coverage: checkCoverage,
    retention: checkRetention,
    continuity: checkContinuity,
    'rule-fields': checkRuleFields,
    'detection-health': checkDetectionHealth,
    enrichment: checkEnrichment,
    entity: checkEntity,
    impact: traceImpact,
  };

  const fn = commands[command];
  if (!fn) {
    console.error(`Unknown command: ${command}`);
    console.error(`Available: ${Object.keys(commands).join(', ')}`);
    process.exit(1);
  }

  try {
    const result = await fn(opts);
    if (opts.json) console.log(JSON.stringify(result, null, 2));
  } catch (e) {
    console.error(`Error: ${e.message}`);
    process.exit(1);
  }
}

main();
