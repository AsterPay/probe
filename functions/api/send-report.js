export async function onRequestPost(context) {
  const RESEND_API_KEY = context.env.RESEND_API_KEY;
  const FROM_EMAIL = context.env.FROM_EMAIL || 'Probe <onboarding@resend.dev>';

  const corsHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  };

  if (!RESEND_API_KEY) {
    return new Response(JSON.stringify({ error: 'Email service not configured' }), {
      status: 500, headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }

  try {
    const { email, report } = await context.request.json();

    if (!email || !email.includes('@')) {
      return new Response(JSON.stringify({ error: 'Valid email required' }), {
        status: 400, headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    if (!report || !report.url) {
      return new Response(JSON.stringify({ error: 'Report data required' }), {
        status: 400, headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    const domain = new URL(report.url).hostname;
    const gradeColor = report.score >= 80 ? '#1d9e75' : report.score >= 60 ? '#e8a317' : '#e54545';
    const gradeEmoji = report.score >= 80 ? '🟢' : report.score >= 60 ? '🟡' : '🔴';

    const checksHtml = (report.checks || []).map(c => {
      const icon = c.status === 'pass' ? '✅' : c.status === 'warn' ? '⚠️' : '❌';
      return `<tr>
        <td style="padding:8px 12px;border-bottom:1px solid #222;">${icon}</td>
        <td style="padding:8px 12px;border-bottom:1px solid #222;color:#e0e0e0;">${c.name}</td>
        <td style="padding:8px 12px;border-bottom:1px solid #222;color:#999;">${c.value || ''}</td>
        <td style="padding:8px 12px;border-bottom:1px solid #222;text-align:right;color:#e0e0e0;">${c.score}/${c.maxScore}</td>
      </tr>`;
    }).join('');

    const findingsHtml = (report.findings || []).map(f => {
      const color = f.severity === 'critical' ? '#e54545' : '#e8a317';
      return `<div style="background:#1a1a1a;border-left:3px solid ${color};padding:12px 16px;margin-bottom:8px;border-radius:4px;">
        <strong style="color:${color};">${f.severity === 'critical' ? '🔴 Critical' : '🟡 Warning'}: ${f.title}</strong>
        <p style="color:#999;margin:4px 0 0;font-size:13px;">${f.description}</p>
      </div>`;
    }).join('');

    const html = `<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#0a0a0a;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <div style="max-width:600px;margin:0 auto;padding:32px 20px;">
    <div style="text-align:center;margin-bottom:24px;">
      <span style="font-size:20px;font-weight:700;color:#fff;letter-spacing:-0.5px;">⚡ Probe</span>
      <span style="color:#666;font-size:13px;margin-left:8px;">AI Agent API Compliance</span>
    </div>

    <div style="background:#111;border:1px solid #222;border-radius:12px;padding:24px;text-align:center;margin-bottom:24px;">
      <div style="font-size:48px;font-weight:800;color:${gradeColor};letter-spacing:-2px;">${report.score}/100</div>
      <div style="font-size:24px;color:${gradeColor};margin:4px 0;">${gradeEmoji} Grade: ${report.grade}</div>
      <div style="color:#999;font-size:14px;margin-top:8px;">${domain}</div>
      <div style="color:#666;font-size:12px;margin-top:4px;">${new Date(report.timestamp).toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' })}</div>
    </div>

    <div style="background:#111;border:1px solid #222;border-radius:12px;padding:16px;margin-bottom:24px;">
      <h2 style="color:#fff;font-size:16px;margin:0 0 12px;">Summary</h2>
      <div style="display:flex;gap:16px;text-align:center;">
        <div style="flex:1;background:#0d2818;border-radius:8px;padding:12px;">
          <div style="font-size:24px;font-weight:700;color:#1d9e75;">${report.summary?.pass || 0}</div>
          <div style="font-size:11px;color:#999;">Pass</div>
        </div>
        <div style="flex:1;background:#2d2200;border-radius:8px;padding:12px;">
          <div style="font-size:24px;font-weight:700;color:#e8a317;">${report.summary?.warn || 0}</div>
          <div style="font-size:11px;color:#999;">Warn</div>
        </div>
        <div style="flex:1;background:#2d0a0a;border-radius:8px;padding:12px;">
          <div style="font-size:24px;font-weight:700;color:#e54545;">${report.summary?.fail || 0}</div>
          <div style="font-size:11px;color:#999;">Fail</div>
        </div>
      </div>
    </div>

    <div style="background:#111;border:1px solid #222;border-radius:12px;padding:16px;margin-bottom:24px;">
      <h2 style="color:#fff;font-size:16px;margin:0 0 12px;">Checks</h2>
      <table style="width:100%;border-collapse:collapse;font-size:13px;">
        <thead>
          <tr style="color:#666;font-size:11px;text-transform:uppercase;">
            <th style="padding:4px 12px;text-align:left;">✓</th>
            <th style="padding:4px 12px;text-align:left;">Check</th>
            <th style="padding:4px 12px;text-align:left;">Result</th>
            <th style="padding:4px 12px;text-align:right;">Score</th>
          </tr>
        </thead>
        <tbody>${checksHtml}</tbody>
      </table>
    </div>

    ${findingsHtml ? `<div style="background:#111;border:1px solid #222;border-radius:12px;padding:16px;margin-bottom:24px;">
      <h2 style="color:#fff;font-size:16px;margin:0 0 12px;">Findings</h2>
      ${findingsHtml}
    </div>` : ''}

    <div style="text-align:center;margin-top:24px;">
      <a href="https://getprobe.xyz/#audit" style="display:inline-block;background:#1d9e75;color:#fff;padding:12px 32px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px;">Run another audit →</a>
    </div>

    <div style="text-align:center;margin-top:32px;color:#555;font-size:11px;">
      <a href="https://getprobe.xyz" style="color:#666;text-decoration:none;">getprobe.xyz</a> · AI Agent API Compliance Audits
    </div>
  </div>
</body>
</html>`;

    const resendRes = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${RESEND_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: FROM_EMAIL,
        to: [email],
        subject: `Probe Audit Report: ${domain} — ${report.score}/100 (${report.grade})`,
        html,
      }),
    });

    const resendData = await resendRes.json();

    if (!resendRes.ok) {
      return new Response(JSON.stringify({ error: 'Failed to send email', details: resendData }), {
        status: 500, headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    return new Response(JSON.stringify({ ok: true, emailId: resendData.id }), {
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  } catch (e) {
    return new Response(JSON.stringify({ error: e.message }), {
      status: 500, headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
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
