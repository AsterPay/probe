#!/usr/bin/env node
const PROBE_API = 'https://getprobe.xyz';
const BATCH_SIZE = parseInt(process.env.BATCH_SIZE || '5', 10);
const MIN_DELAY_S = parseInt(process.env.MIN_DELAY_S || '30', 10);
const MAX_DELAY_S = parseInt(process.env.MAX_DELAY_S || '180', 10);
const INITIAL_JITTER_S = parseInt(process.env.INITIAL_JITTER_S || '2700', 10); // 0-45min

const domains = require('./domains.json');

function rand(min, max) { return Math.floor(Math.random() * (max - min + 1)) + min; }
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
function shuffle(arr) {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const j = rand(0, i);
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

async function getAuditedDomains() {
  try {
    const res = await fetch(`${PROBE_API}/api/leaderboard?limit=500`);
    const data = await res.json();
    return new Set((data.items || []).map(i => i.domain));
  } catch { return new Set(); }
}

async function auditAndSave(domain) {
  const url = `https://${domain}`;
  console.log(`[${new Date().toISOString()}] Auditing ${domain}...`);

  try {
    const auditRes = await fetch(`${PROBE_API}/api/audit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });

    if (!auditRes.ok) {
      console.log(`  ✗ Audit failed: HTTP ${auditRes.status}`);
      return false;
    }

    const report = await auditRes.json();
    if (report.error) {
      console.log(`  ✗ ${report.error}`);
      return false;
    }

    console.log(`  Score: ${report.score}/100 (${report.grade}) — ${report.summary.pass}✓ ${report.summary.warn}⚠ ${report.summary.fail}✗`);

    const saveRes = await fetch(`${PROBE_API}/api/save-report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(report)
    });

    if (saveRes.ok) {
      const saved = await saveRes.json();
      console.log(`  ✓ Saved (reportId: ${saved.reportId})`);
      return true;
    }
    console.log(`  ✗ Save failed: HTTP ${saveRes.status}`);
    return false;
  } catch (e) {
    console.log(`  ✗ Error: ${e.message}`);
    return false;
  }
}

async function main() {
  const jitter = rand(0, INITIAL_JITTER_S);
  console.log(`[Batch] Initial jitter: ${jitter}s (${Math.round(jitter/60)}min)`);
  console.log(`[Batch] Batch size: ${BATCH_SIZE}, delay: ${MIN_DELAY_S}-${MAX_DELAY_S}s`);
  console.log(`[Batch] Total domains in pool: ${domains.length}`);

  if (jitter > 0) {
    await sleep(jitter * 1000);
  }

  const audited = await getAuditedDomains();
  console.log(`[Batch] Already audited: ${audited.size} domains`);

  const unaudited = domains.filter(d => !audited.has(d));
  const reauditPool = domains.filter(d => audited.has(d));

  let batch;
  if (unaudited.length >= BATCH_SIZE) {
    batch = shuffle(unaudited).slice(0, BATCH_SIZE);
    console.log(`[Batch] Picking ${BATCH_SIZE} unaudited domains`);
  } else {
    const mixed = [...unaudited, ...shuffle(reauditPool).slice(0, BATCH_SIZE - unaudited.length)];
    batch = shuffle(mixed).slice(0, BATCH_SIZE);
    console.log(`[Batch] ${unaudited.length} unaudited + ${batch.length - unaudited.length} re-audits`);
  }

  let success = 0;
  let failed = 0;

  for (let i = 0; i < batch.length; i++) {
    if (i > 0) {
      const delay = rand(MIN_DELAY_S, MAX_DELAY_S);
      console.log(`[Batch] Waiting ${delay}s before next audit...`);
      await sleep(delay * 1000);
    }

    const ok = await auditAndSave(batch[i]);
    if (ok) success++; else failed++;
  }

  console.log(`\n[Batch] Done: ${success} saved, ${failed} failed, ${batch.length} total`);
}

main().catch(e => { console.error(e); process.exit(1); });
