function makeBadge(score, grade) {
  const color = score >= 75 ? '#1D9E75' : score >= 50 ? '#E5A100' : '#E53935';
  const width = 150;
  const leftW = 80;
  const rightW = 70;
  const text = `${grade} · ${score}`;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="20" role="img">
  <title>Probe Score: ${grade} ${score}/100</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="${width}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${leftW}" height="20" fill="#555"/>
    <rect x="${leftW}" width="${rightW}" height="20" fill="${color}"/>
    <rect width="${width}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="${leftW/2}" y="15" fill="#010101" fill-opacity=".3">probe score</text>
    <text x="${leftW/2}" y="14">probe score</text>
    <text x="${leftW + rightW/2}" y="15" fill="#010101" fill-opacity=".3">${text}</text>
    <text x="${leftW + rightW/2}" y="14">${text}</text>
  </g>
</svg>`;
}

export async function onRequestGet(context) {
  const domain = context.params.domain;
  if (!domain) {
    return new Response(makeBadge(0, '?'), {
      headers: { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=3600' }
    });
  }

  const SUPABASE_URL = context.env.SUPABASE_URL || 'https://idmcvfyekoxzelddkymv.supabase.co';
  const SUPABASE_KEY = context.env.SUPABASE_SERVICE_KEY || context.env.SUPABASE_ANON_KEY || 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImlkbWN2Znlla294emVsZGRreW12Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3NjYyODg0ODQsImV4cCI6MjA4MTg2NDQ4NH0.tx6a-_52NafI327NERG34tVh9ZNsDwFmo4tDAPgZgV4';

  try {
    const res = await fetch(
      `${SUPABASE_URL}/rest/v1/probe_audits?url=ilike.*${encodeURIComponent(domain)}*&order=created_at.desc&limit=1&select=score,grade`,
      {
        headers: {
          'apikey': SUPABASE_KEY,
          'Authorization': `Bearer ${SUPABASE_KEY}`,
        }
      }
    );

    const data = await res.json();
    if (data.length > 0) {
      return new Response(makeBadge(data[0].score, data[0].grade), {
        headers: { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=3600' }
      });
    }
  } catch (e) {}

  return new Response(makeBadge(0, '?'), {
    headers: { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=300' }
  });
}
