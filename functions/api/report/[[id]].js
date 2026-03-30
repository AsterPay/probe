export async function onRequestGet(context) {
  const reportId = context.params.id;
  const SUPABASE_URL = context.env.SUPABASE_URL || 'https://idmcvfyekoxzelddkymv.supabase.co';
  const SUPABASE_KEY = context.env.SUPABASE_SERVICE_KEY || context.env.SUPABASE_ANON_KEY || 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImlkbWN2Znlla294emVsZGRreW12Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3NjYyODg0ODQsImV4cCI6MjA4MTg2NDQ4NH0.tx6a-_52NafI327NERG34tVh9ZNsDwFmo4tDAPgZgV4';

  if (!reportId) {
    return new Response(JSON.stringify({ error: 'Not found' }), {
      status: 404, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
    });
  }

  const res = await fetch(
    `${SUPABASE_URL}/rest/v1/probe_audits?report_id=eq.${encodeURIComponent(reportId)}&limit=1&select=*`,
    {
      headers: { 'apikey': SUPABASE_KEY, 'Authorization': `Bearer ${SUPABASE_KEY}` }
    }
  );

  const data = await res.json();
  if (!data.length) {
    return new Response(JSON.stringify({ error: 'Report not found' }), {
      status: 404, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
    });
  }

  return new Response(JSON.stringify(data[0].report_data), {
    headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=300' }
  });
}
