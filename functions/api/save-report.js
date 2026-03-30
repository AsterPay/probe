export async function onRequestPost(context) {
  const SUPABASE_URL = context.env.SUPABASE_URL || 'https://idmcvfyekoxzelddkymv.supabase.co';
  const SUPABASE_KEY = context.env.SUPABASE_SERVICE_KEY || context.env.SUPABASE_ANON_KEY || 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImlkbWN2Znlla294emVsZGRreW12Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3NjYyODg0ODQsImV4cCI6MjA4MTg2NDQ4NH0.tx6a-_52NafI327NERG34tVh9ZNsDwFmo4tDAPgZgV4';

  const report = await context.request.json();
  const reportId = report.id;
  const domain = new URL(report.url).hostname;

  const siteRes = await fetch(`${SUPABASE_URL}/rest/v1/probe_sites?url=eq.${encodeURIComponent(report.url)}&limit=1`, {
    headers: { 'apikey': SUPABASE_KEY, 'Authorization': `Bearer ${SUPABASE_KEY}` }
  });
  const sites = await siteRes.json();

  let siteId;
  if (sites.length > 0) {
    siteId = sites[0].id;
  } else {
    const createRes = await fetch(`${SUPABASE_URL}/rest/v1/probe_sites`, {
      method: 'POST',
      headers: {
        'apikey': SUPABASE_KEY,
        'Authorization': `Bearer ${SUPABASE_KEY}`,
        'Content-Type': 'application/json',
        'Prefer': 'return=representation'
      },
      body: JSON.stringify({ email: 'anonymous@getprobe.xyz', url: report.url, name: domain })
    });
    const created = await createRes.json();
    siteId = created[0]?.id;
  }

  if (!siteId) {
    return new Response(JSON.stringify({ error: 'Failed to create site' }), {
      status: 500, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
    });
  }

  const auditRes = await fetch(`${SUPABASE_URL}/rest/v1/probe_audits`, {
    method: 'POST',
    headers: {
      'apikey': SUPABASE_KEY,
      'Authorization': `Bearer ${SUPABASE_KEY}`,
      'Content-Type': 'application/json',
      'Prefer': 'return=representation'
    },
    body: JSON.stringify({
      site_id: siteId,
      score: report.score,
      grade: report.grade,
      label: report.label,
      checks_total: report.summary?.total || report.checks?.length || 0,
      checks_pass: report.summary?.pass || 0,
      checks_warn: report.summary?.warn || 0,
      checks_fail: report.summary?.fail || 0,
      findings_count: report.findings?.length || 0,
      is_scheduled: false,
      report_id: reportId,
      url: report.url,
      report_data: report
    })
  });

  const audit = await auditRes.json();

  return new Response(JSON.stringify({ ok: true, reportId, auditId: audit[0]?.id }), {
    headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
  });
}

export async function onRequestOptions() {
  return new Response(null, {
    headers: {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    }
  });
}
