export async function onRequestGet(context) {
  const SUPABASE_URL = context.env.SUPABASE_URL || 'https://idmcvfyekoxzelddkymv.supabase.co';
  const SUPABASE_KEY = context.env.SUPABASE_SERVICE_KEY || context.env.SUPABASE_ANON_KEY || 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImlkbWN2Znlla294emVsZGRreW12Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3NjYyODg0ODQsImV4cCI6MjA4MTg2NDQ4NH0.tx6a-_52NafI327NERG34tVh9ZNsDwFmo4tDAPgZgV4';

  const url = new URL(context.request.url);
  const limit = Math.min(parseInt(url.searchParams.get('limit') || '20'), 500);
  const offset = parseInt(url.searchParams.get('offset') || '0');
  const search = url.searchParams.get('q') || '';
  const grade = url.searchParams.get('grade') || '';
  const tab = url.searchParams.get('tab') || 'all'; // all | passing | failing
  const sortParam = url.searchParams.get('sort') || 'score';
  const orderParam = url.searchParams.get('order') || 'desc';

  const SORT_COLUMNS = { score: 'score', domain: 'domain', grade: 'score', created_at: 'created_at' };
  const sortCol = SORT_COLUMNS[sortParam] || 'score';
  const sortDir = orderParam === 'asc' ? 'asc' : 'desc';
  const orderClause = sortCol === 'score'
    ? `score.${sortDir},created_at.desc`
    : `${sortCol}.${sortDir},score.desc`;

  try {
    let query = `${SUPABASE_URL}/rest/v1/probe_leaderboard?order=${orderClause}&limit=${limit}&offset=${offset}&select=domain,score,grade,label,report_id,checks_pass,checks_warn,checks_fail,findings_count,created_at`;

    if (search) {
      query += `&domain=ilike.*${encodeURIComponent(search)}*`;
    }

    if (grade) {
      query += `&grade=eq.${encodeURIComponent(grade)}`;
    }

    if (tab === 'passing') {
      query += `&score=gte.60`;
    } else if (tab === 'failing') {
      query += `&score=lt.60`;
    }

    const res = await fetch(query, {
      headers: {
        'apikey': SUPABASE_KEY,
        'Authorization': `Bearer ${SUPABASE_KEY}`,
        'Prefer': 'count=exact',
      }
    });

    const data = await res.json();
    const contentRange = res.headers.get('content-range');
    const total = contentRange ? parseInt(contentRange.split('/')[1]) || data.length : data.length;

    const items = data.map(row => ({
      domain: row.domain,
      score: row.score,
      grade: row.grade,
      label: row.label,
      reportId: row.report_id,
      checksPass: row.checks_pass,
      checksWarn: row.checks_warn,
      checksFail: row.checks_fail,
      findingsCount: row.findings_count,
      auditedAt: row.created_at,
    }));

    return new Response(JSON.stringify({ items, total, limit, offset }), {
      headers: {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'public, max-age=300',
      }
    });
  } catch (e) {
    return new Response(JSON.stringify({ items: [], total: 0, limit, offset, error: e.message }), {
      headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
    });
  }
}
