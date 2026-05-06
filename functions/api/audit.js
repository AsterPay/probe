const TIMEOUT = 8000;
const ENGINE_VERSION = 'probe@2.2.0';
const CHECK_SET = 'default-24@2026-05-06';

const BLOCKED_HOSTS = /^(localhost|127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|0\.|metadata|::1)/i;
const BLOCKED_URLS = ['169.254.169.254', 'metadata.google.internal', 'metadata.internal'];

function isBlockedUrl(url) {
  try {
    const u = new URL(url);
    if (BLOCKED_HOSTS.test(u.hostname)) return true;
    if (BLOCKED_URLS.some(b => u.hostname.includes(b))) return true;
    if (u.port && !['443', '80', ''].includes(u.port)) return false;
    return false;
  } catch { return true; }
}

async function timedFetch(url, opts = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT);
  const start = Date.now();
  try {
    const res = await fetch(url, { ...opts, signal: ctrl.signal, redirect: 'follow' });
    const latency = Date.now() - start;
    return { res, latency, ok: true };
  } catch (e) {
    return { res: null, latency: Date.now() - start, ok: false, error: e.message };
  } finally {
    clearTimeout(timer);
  }
}

async function checkSSL(base) {
  const { ok, latency } = await timedFetch(base);
  if (ok) return { id: 'ssl', name: 'SSL / TLS', status: 'pass', value: 'Valid HTTPS', score: 10, maxScore: 10, latency };
  return { id: 'ssl', name: 'SSL / TLS', status: 'fail', value: 'HTTPS failed', score: 0, maxScore: 10, latency };
}

async function checkX402(base) {
  const paths = ['/.well-known/x402.json', '/.well-known/x402'];
  for (const p of paths) {
    const { res, ok, latency } = await timedFetch(`${base}${p}`);
    if (!ok) continue;
    if (res.status === 200) {
      try {
        const data = await res.json();
        const hasAccepts = data.accepts || data.facilitator || data.endpoints || data.resources;
        if (hasAccepts) return { id: 'x402', name: 'x402 discovery', status: 'pass', value: `${p} found`, score: 10, maxScore: 10, latency, data };
        return { id: 'x402', name: 'x402 discovery', status: 'warn', value: 'JSON found but missing accepts/facilitator', score: 5, maxScore: 10, latency };
      } catch {
        const text = await res.clone().text().catch(() => '');
        if (text.length > 20) return { id: 'x402', name: 'x402 discovery', status: 'pass', value: `${p} (non-JSON)`, score: 7, maxScore: 10, latency };
      }
    }
    if (res.status === 402) {
      return { id: 'x402', name: 'x402 discovery', status: 'warn', value: `${p} behind paywall (402)`, score: 5, maxScore: 10, latency };
    }
  }
  return { id: 'x402', name: 'x402 discovery', status: 'fail', value: 'No x402 discovery found', score: 0, maxScore: 10 };
}

async function checkAgent(base) {
  const paths = ['/.well-known/agent.json', '/agent.json'];
  for (const p of paths) {
    const { res, ok, latency } = await timedFetch(`${base}${p}`);
    if (ok && res.status === 200) {
      try {
        const data = await res.json();
        const hasName = data.name || data.agent_name;
        if (hasName) return { id: 'agent', name: 'Agent discovery', status: 'pass', value: `${p} — ${data.name || data.agent_name}`, score: 10, maxScore: 10, latency, data };
        return { id: 'agent', name: 'Agent discovery', status: 'warn', value: `${p} found but missing name`, score: 5, maxScore: 10, latency };
      } catch {
        return { id: 'agent', name: 'Agent discovery', status: 'warn', value: `${p} not valid JSON`, score: 3, maxScore: 10, latency };
      }
    }
  }
  return { id: 'agent', name: 'Agent discovery', status: 'fail', value: 'No agent.json found', score: 0, maxScore: 10 };
}

async function sha256Hex(bytes) {
  const buf = await crypto.subtle.digest('SHA-256', bytes);
  const arr = Array.from(new Uint8Array(buf));
  return arr.map(b => b.toString(16).padStart(2, '0')).join('');
}

function canonicalizeJson(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return '[' + obj.map(canonicalizeJson).join(',') + ']';
  const keys = Object.keys(obj).sort();
  return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalizeJson(obj[k])).join(',') + '}';
}

async function checkCanonicalizationGap(base) {
  const paths = ['/.well-known/agent.json', '/.well-known/agent-card.json'];
  const samples = [];
  let totalLatency = 0;
  for (const p of paths) {
    const { res, ok, latency } = await timedFetch(`${base}${p}`);
    if (!ok || !res || res.status !== 200) continue;
    totalLatency += latency || 0;
    const ct = (res.headers.get('content-type') || '').toLowerCase();
    if (!ct.includes('json')) continue;
    let raw;
    try { raw = await res.text(); } catch { continue; }
    if (!raw || raw.length === 0) continue;
    let parsed;
    try { parsed = JSON.parse(raw); } catch { continue; }
    if (parsed === null || typeof parsed !== 'object') continue;
    const canonical = canonicalizeJson(parsed);
    const enc = new TextEncoder();
    const rawBytes = enc.encode(raw);
    const canonicalBytes = enc.encode(canonical);
    const rawHash = await sha256Hex(rawBytes);
    const canonicalHash = await sha256Hex(canonicalBytes);
    samples.push({
      path: p,
      raw_bytes: rawBytes.length,
      canonical_bytes: canonicalBytes.length,
      raw_sha256: rawHash,
      canonical_sha256: canonicalHash,
      gap: rawHash !== canonicalHash,
    });
  }

  if (samples.length === 0) {
    return { id: 'canonicalization', name: 'Manifest canonicalization', status: 'warn', value: 'No JSON agent manifest found at /.well-known/agent.json or /.well-known/agent-card.json', score: 0, maxScore: 10 };
  }

  if (samples.length >= 2) {
    const a = samples[0], b = samples[1];
    if (a.canonical_sha256 !== b.canonical_sha256) {
      return {
        id: 'canonicalization',
        name: 'Manifest canonicalization',
        status: 'fail',
        value: `${a.path} and ${b.path} canonicalize to different digests (${a.canonical_sha256.slice(0,8)}… vs ${b.canonical_sha256.slice(0,8)}…) — clients reading different paths produce divergent on-chain commitments`,
        score: 0,
        maxScore: 10,
        latency: totalLatency,
        samples,
      };
    }
  }

  const gaps = samples.filter(s => s.gap);
  if (gaps.length > 0) {
    const detail = gaps.map(s => `${s.path}: raw_sha256=${s.raw_sha256.slice(0,8)}… ≠ canonical_sha256=${s.canonical_sha256.slice(0,8)}…`).join('; ');
    return {
      id: 'canonicalization',
      name: 'Manifest canonicalization',
      status: 'warn',
      value: `${detail} — two clients with different canonicalization recipes will hash this manifest to different digests`,
      score: 4,
      maxScore: 10,
      latency: totalLatency,
      samples,
    };
  }

  return {
    id: 'canonicalization',
    name: 'Manifest canonicalization',
    status: 'pass',
    value: `${samples.length} manifest(s) raw bytes already canonical (sorted keys, no whitespace) — stable hash for on-chain commitment`,
    score: 10,
    maxScore: 10,
    latency: totalLatency,
    samples,
  };
}

async function checkLlms(base) {
  const { res, ok, latency } = await timedFetch(`${base}/llms.txt`);
  if (!ok) return { id: 'llms', name: 'llms.txt', status: 'fail', value: 'Not reachable', score: 0, maxScore: 10, latency };
  if (res.status === 200) {
    const text = await res.text();
    if (text.charCodeAt(0) === 0xFEFF) return { id: 'llms', name: 'llms.txt', status: 'warn', value: 'UTF-8 BOM detected', score: 6, maxScore: 10, latency };
    if (text.length > 50) return { id: 'llms', name: 'llms.txt', status: 'pass', value: `Found (${text.length} chars)`, score: 10, maxScore: 10, latency };
    return { id: 'llms', name: 'llms.txt', status: 'warn', value: 'File very short', score: 5, maxScore: 10, latency };
  }
  return { id: 'llms', name: 'llms.txt', status: 'fail', value: `HTTP ${res.status}`, score: 0, maxScore: 10, latency };
}

async function checkSecurityTxt(base) {
  const { res, ok, latency } = await timedFetch(`${base}/.well-known/security.txt`);
  if (ok && res.status === 200) return { id: 'security_txt', name: 'security.txt', status: 'pass', value: 'Found', score: 10, maxScore: 10, latency };
  return { id: 'security_txt', name: 'security.txt', status: 'warn', value: 'Not found', score: 3, maxScore: 10, latency };
}

async function checkCORS(base) {
  const { res, ok, latency } = await timedFetch(base, { headers: { 'Origin': 'https://getprobe.xyz' } });
  if (!ok) return { id: 'cors', name: 'CORS headers', status: 'fail', value: 'Not reachable', score: 0, maxScore: 5, latency };
  const acao = res.headers.get('access-control-allow-origin');
  if (acao === '*') return { id: 'cors', name: 'CORS headers', status: 'pass', value: 'origin: * (open — OK for public APIs)', score: 5, maxScore: 5, latency };
  if (acao) return { id: 'cors', name: 'CORS headers', status: 'pass', value: `origin: ${acao} (restricted)`, score: 5, maxScore: 5, latency };
  return { id: 'cors', name: 'CORS headers', status: 'warn', value: 'No CORS header (OK if server-to-server only)', score: 3, maxScore: 5, latency };
}

async function checkSecurityHeaders(base) {
  const { res, ok, latency } = await timedFetch(base);
  if (!ok) return { id: 'sec_headers', name: 'Security headers', status: 'fail', value: 'Not reachable', score: 0, maxScore: 10, latency };
  const critical = ['x-content-type-options', 'strict-transport-security', 'content-security-policy'];
  const bonus = ['x-frame-options', 'referrer-policy'];
  const critFound = critical.filter(h => res.headers.get(h));
  const bonusFound = bonus.filter(h => res.headers.get(h));
  const total = critFound.length + bonusFound.length;
  const all = critical.length + bonus.length;
  if (critFound.length === critical.length && bonusFound.length > 0) return { id: 'sec_headers', name: 'Security headers', status: 'pass', value: `${total}/${all} present (all critical headers set)`, score: 10, maxScore: 10, latency };
  if (critFound.length === critical.length) return { id: 'sec_headers', name: 'Security headers', status: 'pass', value: `${total}/${all} — critical headers OK`, score: 8, maxScore: 10, latency };
  if (critFound.length >= 2) return { id: 'sec_headers', name: 'Security headers', status: 'warn', value: `${total}/${all} — missing: ${critical.filter(h => !res.headers.get(h)).join(', ')}`, score: 5, maxScore: 10, latency };
  return { id: 'sec_headers', name: 'Security headers', status: 'warn', value: `${total}/${all} — missing critical: ${critical.filter(h => !res.headers.get(h)).join(', ')}`, score: 2, maxScore: 10, latency };
}

async function checkResponseTime(base) {
  const times = [];
  for (let i = 0; i < 3; i++) {
    const { ok, latency } = await timedFetch(base);
    if (ok) times.push(latency);
  }
  if (times.length === 0) return { id: 'response_time', name: 'Response time', status: 'fail', value: 'Unreachable', score: 0, maxScore: 10 };
  const avg = Math.round(times.reduce((a, b) => a + b, 0) / times.length);
  if (avg < 300) return { id: 'response_time', name: 'Response time', status: 'pass', value: `${avg}ms avg`, score: 10, maxScore: 10, latency: avg };
  if (avg < 500) return { id: 'response_time', name: 'Response time', status: 'pass', value: `${avg}ms avg`, score: 8, maxScore: 10, latency: avg };
  if (avg < 1000) return { id: 'response_time', name: 'Response time', status: 'warn', value: `${avg}ms avg`, score: 5, maxScore: 10, latency: avg };
  return { id: 'response_time', name: 'Response time', status: 'warn', value: `${avg}ms avg — slow`, score: 3, maxScore: 10, latency: avg };
}

async function checkMCP(base) {
  const paths = ['/mcp/info', '/mcp', '/.well-known/mcp.json'];
  for (const p of paths) {
    const { res, ok, latency } = await timedFetch(`${base}${p}`);
    if (ok && (res.status === 200 || res.status === 405)) {
      if (res.status === 200) {
        try {
          const data = await res.json();
          const tools = data.tools?.length || data.tool_count || 0;
          return { id: 'mcp', name: 'MCP server', status: 'pass', value: `${p} — ${tools} tools`, score: 10, maxScore: 5, latency };
        } catch {
          return { id: 'mcp', name: 'MCP server', status: 'pass', value: `${p} responds`, score: 7, maxScore: 5, latency };
        }
      }
      return { id: 'mcp', name: 'MCP server', status: 'pass', value: `${p} active (405)`, score: 7, maxScore: 5, latency };
    }
  }
  return { id: 'mcp', name: 'MCP server', status: 'warn', value: 'No MCP endpoint found', score: 0, maxScore: 5 };
}

async function checkEndpoints(base) {
  const tryPaths = ['/v1/', '/v2/', '/api/', '/health', '/status', '/ping'];
  const found = [];
  for (const p of tryPaths) {
    const { res, ok, latency } = await timedFetch(`${base}${p}`);
    if (ok && res.status < 500) {
      found.push({ path: p, status: res.status, latency });
    }
  }
  if (found.length >= 3) return { id: 'endpoints', name: 'API endpoints', status: 'pass', value: `${found.length} endpoints found`, score: 10, maxScore: 10, endpoints: found };
  if (found.length >= 1) return { id: 'endpoints', name: 'API endpoints', status: 'pass', value: `${found.length} endpoints found`, score: 7, maxScore: 10, endpoints: found };
  return { id: 'endpoints', name: 'API endpoints', status: 'warn', value: 'No standard endpoints', score: 2, maxScore: 10, endpoints: found };
}

async function checkErrorHandling(base) {
  const { res, ok, latency } = await timedFetch(`${base}/this-path-does-not-exist-probe-test-${Date.now()}`);
  if (!ok) return { id: 'errors', name: 'Error handling', status: 'warn', value: 'Could not test', score: 5, maxScore: 5, latency };
  const ct = res.headers.get('content-type') || '';
  if (res.status === 404 && ct.includes('json')) return { id: 'errors', name: 'Error handling', status: 'pass', value: '404 JSON response', score: 10, maxScore: 5, latency };
  if (res.status === 404) return { id: 'errors', name: 'Error handling', status: 'pass', value: '404 returned', score: 8, maxScore: 5, latency };
  if (res.status === 402) return { id: 'errors', name: 'Error handling', status: 'pass', value: '402 (x402 gate)', score: 9, maxScore: 5, latency };
  return { id: 'errors', name: 'Error handling', status: 'warn', value: `Returns ${res.status} for unknown paths`, score: 4, maxScore: 5, latency };
}

async function checkX402Compliance(base) {
  const { res, ok, latency } = await timedFetch(base);
  if (!ok) return { id: 'x402_compliance', name: 'x402 compliance', status: 'fail', value: 'Not reachable', score: 0, maxScore: 5, latency };
  const payReq = res.headers.get('payment-required') || res.headers.get('www-authenticate');
  if (res.status === 402 && payReq) return { id: 'x402_compliance', name: 'x402 compliance', status: 'pass', value: 'HTTP 402 + payment header', score: 10, maxScore: 5, latency };
  if (res.status === 402) return { id: 'x402_compliance', name: 'x402 compliance', status: 'warn', value: 'HTTP 402 but no payment header', score: 6, maxScore: 5, latency };

  const paths = ['/v1/test', '/v2/test', '/api/test'];
  for (const p of paths) {
    const r2 = await timedFetch(`${base}${p}`);
    if (r2.ok && r2.res.status === 402) {
      const hdr = r2.res.headers.get('payment-required') || r2.res.headers.get('www-authenticate');
      if (hdr) return { id: 'x402_compliance', name: 'x402 compliance', status: 'pass', value: `${p} returns 402 + header`, score: 10, maxScore: 5, latency: r2.latency };
      return { id: 'x402_compliance', name: 'x402 compliance', status: 'warn', value: `${p} returns 402, missing header`, score: 6, maxScore: 5, latency: r2.latency };
    }
  }
  return { id: 'x402_compliance', name: 'x402 compliance', status: 'warn', value: 'No x402 payment gates found', score: 2, maxScore: 5, latency };
}

async function checkRateLimiting(base) {
  const { res, ok, latency } = await timedFetch(base);
  if (!ok) return { id: 'rate_limit', name: 'Rate limiting', status: 'warn', value: 'Not reachable', score: 0, maxScore: 5, latency };
  const rl = res.headers.get('x-ratelimit-limit') || res.headers.get('ratelimit-limit') || res.headers.get('retry-after');
  if (rl) return { id: 'rate_limit', name: 'Rate limiting', status: 'pass', value: `Limit: ${rl}`, score: 10, maxScore: 5, latency };
  return { id: 'rate_limit', name: 'Rate limiting', status: 'warn', value: 'No rate-limit headers (may still be rate-limited server-side)', score: 3, maxScore: 5, latency };
}

async function checkDocumentation(base) {
  const paths = ['/docs', '/documentation', '/swagger', '/openapi.json', '/api-docs'];
  for (const p of paths) {
    const { res, ok, latency } = await timedFetch(`${base}${p}`);
    if (ok && res.status === 200) return { id: 'docs', name: 'Documentation', status: 'pass', value: `${p} found`, score: 10, maxScore: 5, latency };
  }
  return { id: 'docs', name: 'Documentation', status: 'warn', value: 'No documentation endpoint', score: 2, maxScore: 5 };
}

async function checkRobotsTxt(base) {
  const { res, ok, latency } = await timedFetch(`${base}/robots.txt`);
  if (!ok) return { id: 'robots_txt', name: 'robots.txt AI crawlers', status: 'warn', value: 'Not reachable', score: 2, maxScore: 10, latency };
  if (res.status !== 200) return { id: 'robots_txt', name: 'robots.txt AI crawlers', status: 'warn', value: `HTTP ${res.status}`, score: 2, maxScore: 10, latency };
  const text = await res.text();
  if (text.length < 10) return { id: 'robots_txt', name: 'robots.txt AI crawlers', status: 'warn', value: 'File too short', score: 3, maxScore: 10, latency };
  const aiCrawlers = ['GPTBot', 'ClaudeBot', 'Claude-Web', 'ChatGPT-User', 'Anthropic', 'Google-Extended', 'PerplexityBot', 'Bytespider'];
  const mentioned = aiCrawlers.filter(c => text.toLowerCase().includes(c.toLowerCase()));
  const hasSitemap = /sitemap:/i.test(text);
  if (mentioned.length >= 3) return { id: 'robots_txt', name: 'robots.txt AI crawlers', status: 'pass', value: `${mentioned.length} AI crawlers configured: ${mentioned.join(', ')}`, score: 10, maxScore: 10, latency };
  if (mentioned.length >= 1) return { id: 'robots_txt', name: 'robots.txt AI crawlers', status: 'pass', value: `${mentioned.length} AI crawler(s): ${mentioned.join(', ')}`, score: 7, maxScore: 10, latency };
  if (hasSitemap) return { id: 'robots_txt', name: 'robots.txt AI crawlers', status: 'warn', value: 'robots.txt exists but no AI crawler rules', score: 5, maxScore: 10, latency };
  return { id: 'robots_txt', name: 'robots.txt AI crawlers', status: 'warn', value: 'No AI crawler directives (GPTBot, ClaudeBot, etc.)', score: 4, maxScore: 10, latency };
}

async function checkAiPlugin(base) {
  const paths = ['/.well-known/ai-plugin.json', '/ai-plugin.json'];
  for (const p of paths) {
    const { res, ok, latency } = await timedFetch(`${base}${p}`);
    if (ok && res.status === 200) {
      try {
        const data = await res.json();
        const hasRequired = data.name_for_human && data.api;
        if (hasRequired) return { id: 'ai_plugin', name: 'AI plugin manifest', status: 'pass', value: `${p} — "${data.name_for_human}"`, score: 10, maxScore: 5, latency, data };
        return { id: 'ai_plugin', name: 'AI plugin manifest', status: 'warn', value: `${p} found but missing required fields`, score: 3, maxScore: 5, latency };
      } catch {
        return { id: 'ai_plugin', name: 'AI plugin manifest', status: 'warn', value: `${p} not valid JSON`, score: 2, maxScore: 5, latency };
      }
    }
  }
  return { id: 'ai_plugin', name: 'AI plugin manifest', status: 'warn', value: 'No ai-plugin.json (optional for ChatGPT/LLM integration)', score: 0, maxScore: 5 };
}

async function checkOpenAPISpec(base) {
  const paths = ['/openapi.json', '/openapi.yaml', '/swagger.json', '/v1/openapi.json', '/api/openapi.json'];
  for (const p of paths) {
    const { res, ok, latency } = await timedFetch(`${base}${p}`);
    if (ok && res.status === 200) {
      try {
        const data = await res.json();
        const hasInfo = data.openapi || data.swagger;
        const pathCount = data.paths ? Object.keys(data.paths).length : 0;
        const hasServers = data.servers && data.servers.length > 0;
        const hasSecurity = data.components?.securitySchemes || data.securityDefinitions;
        let score = 3;
        const details = [];
        if (hasInfo) { score += 2; details.push(data.openapi || `Swagger ${data.swagger}`); }
        if (pathCount > 0) { score += 2; details.push(`${pathCount} paths`); }
        if (hasServers) { score += 1; details.push('servers defined'); }
        if (hasSecurity) { score += 2; details.push('auth documented'); }
        return { id: 'openapi_spec', name: 'OpenAPI spec', status: score >= 7 ? 'pass' : 'warn', value: `${p} — ${details.join(', ')}`, score: Math.min(score, 10), maxScore: 10, latency };
      } catch {
        return { id: 'openapi_spec', name: 'OpenAPI spec', status: 'warn', value: `${p} found but invalid JSON`, score: 3, maxScore: 10, latency };
      }
    }
  }
  return { id: 'openapi_spec', name: 'OpenAPI spec', status: 'warn', value: 'No OpenAPI/Swagger spec found', score: 0, maxScore: 10 };
}

async function checkPrivacy(base) {
  const paths = ['/privacy', '/privacy-policy', '/.well-known/privacy-policy', '/legal/privacy', '/gdpr'];
  for (const p of paths) {
    const { res, ok, latency } = await timedFetch(`${base}${p}`);
    if (ok && (res.status === 200 || res.status === 301 || res.status === 302)) {
      if (res.status === 200) {
        const text = await res.text();
        if (text.length > 100) return { id: 'privacy', name: 'Privacy / GDPR', status: 'pass', value: `${p} found (${text.length} chars)`, score: 10, maxScore: 10, latency };
        return { id: 'privacy', name: 'Privacy / GDPR', status: 'warn', value: `${p} exists but very short`, score: 5, maxScore: 10, latency };
      }
      return { id: 'privacy', name: 'Privacy / GDPR', status: 'pass', value: `${p} redirects (${res.status})`, score: 8, maxScore: 10, latency };
    }
  }
  const delPaths = ['/api/delete-me', '/api/gdpr/delete', '/api/v1/user/delete'];
  for (const p of delPaths) {
    const { res, ok, latency } = await timedFetch(`${base}${p}`, { method: 'OPTIONS' });
    if (ok && res.status < 500) return { id: 'privacy', name: 'Privacy / GDPR', status: 'warn', value: `No privacy page but ${p} exists`, score: 5, maxScore: 10, latency };
  }
  return { id: 'privacy', name: 'Privacy / GDPR', status: 'warn', value: 'No privacy policy or GDPR endpoint', score: 0, maxScore: 10 };
}

async function checkStatusPage(base) {
  const domain = new URL(base).hostname;
  const paths = ['/status', '/health', '/healthz', '/api/health'];
  for (const p of paths) {
    const { res, ok, latency } = await timedFetch(`${base}${p}`);
    if (ok && res.status === 200) {
      try {
        const data = await res.json();
        const hasUptime = data.uptime !== undefined || data.status;
        if (hasUptime) return { id: 'status_page', name: 'Status / Health', status: 'pass', value: `${p} — status: ${data.status || 'ok'}`, score: 10, maxScore: 5, latency };
      } catch { /* not JSON, check if it's a status page */ }
      const text = await res.clone().text().catch(() => '');
      if (text.length > 50) return { id: 'status_page', name: 'Status / Health', status: 'pass', value: `${p} found`, score: 8, maxScore: 5, latency };
      return { id: 'status_page', name: 'Status / Health', status: 'pass', value: `${p} responds`, score: 7, maxScore: 5, latency };
    }
  }
  const statusSubdomain = `https://status.${domain}`;
  const { ok: subOk, latency: subLatency } = await timedFetch(statusSubdomain);
  if (subOk) return { id: 'status_page', name: 'Status / Health', status: 'pass', value: `status.${domain} exists`, score: 10, maxScore: 5, latency: subLatency };
  return { id: 'status_page', name: 'Status / Health', status: 'warn', value: 'No status or health endpoint', score: 0, maxScore: 5 };
}

async function checkAIDisclosure(base) {
  const paths = ['/.well-known/model-card.json', '/model-card.json', '/ai-disclosure', '/.well-known/ai-disclosure.json'];
  for (const p of paths) {
    const { res, ok, latency } = await timedFetch(`${base}${p}`);
    if (ok && res.status === 200) {
      try {
        const data = await res.json();
        const hasModel = data.model_name || data.model || data.provider;
        const hasRisk = data.risk_level || data.risk_category || data.eu_ai_act;
        let score = 5;
        const details = [];
        if (hasModel) { score += 3; details.push(data.model_name || data.model || 'model declared'); }
        if (hasRisk) { score += 2; details.push(`risk: ${data.risk_level || data.risk_category}`); }
        return { id: 'ai_disclosure', name: 'EU AI Act disclosure', status: score >= 8 ? 'pass' : 'warn', value: `${p} — ${details.join(', ') || 'found'}`, score, maxScore: 10, latency, data };
      } catch {
        const text = await res.clone().text().catch(() => '');
        if (text.length > 100) return { id: 'ai_disclosure', name: 'EU AI Act disclosure', status: 'pass', value: `${p} found (${text.length} chars)`, score: 7, maxScore: 10, latency };
      }
    }
  }
  const agentCheck = await timedFetch(`${base}/.well-known/agent.json`);
  if (agentCheck.ok && agentCheck.res.status === 200) {
    try {
      const agentData = await agentCheck.res.json();
      if (agentData.capabilities || agentData.model) return { id: 'ai_disclosure', name: 'EU AI Act disclosure', status: 'warn', value: 'No dedicated disclosure but agent.json has capabilities', score: 4, maxScore: 10, latency: agentCheck.latency };
    } catch {}
  }
  return { id: 'ai_disclosure', name: 'EU AI Act disclosure', status: 'warn', value: 'No AI model card or disclosure endpoint', score: 0, maxScore: 10 };
}

async function checkTravelRule(base) {
  const paths = ['/.well-known/travel-rule.json', '/travel-rule', '/.well-known/trisa.json', '/api/travel-rule'];
  for (const p of paths) {
    const { res, ok, latency } = await timedFetch(`${base}${p}`);
    if (ok && res.status === 200) {
      try {
        const data = await res.json();
        const hasVASP = data.vasp || data.vasp_id || data.lei || data.entity;
        const hasProtocol = data.protocol || data.trisa || data.trp || data.openvasp;
        const hasThreshold = data.threshold !== undefined || data.threshold_eur !== undefined || data.threshold_usd !== undefined;
        let score = 4;
        const details = [];
        if (hasVASP) { score += 3; details.push(data.vasp || data.lei || 'VASP declared'); }
        if (hasProtocol) { score += 2; details.push(`protocol: ${data.protocol || 'TRISA/TRP'}`); }
        if (hasThreshold) { score += 1; details.push(`threshold: €${data.threshold_eur || data.threshold || '1000'}`); }
        return { id: 'travel_rule', name: 'Travel Rule (FATF)', status: score >= 7 ? 'pass' : 'warn', value: `${p} — ${details.join(', ') || 'found'}`, score: Math.min(score, 10), maxScore: 10, latency, data };
      } catch {
        const text = await res.clone().text().catch(() => '');
        if (text.length > 50) return { id: 'travel_rule', name: 'Travel Rule (FATF)', status: 'warn', value: `${p} found (non-JSON, ${text.length} chars)`, score: 4, maxScore: 10, latency };
      }
    }
  }
  const { res: mainRes, ok: mainOk } = await timedFetch(base);
  if (mainOk) {
    const trHeader = mainRes.headers.get('x-travel-rule') || mainRes.headers.get('x-vasp-id');
    if (trHeader) return { id: 'travel_rule', name: 'Travel Rule (FATF)', status: 'pass', value: `Header: ${trHeader}`, score: 7, maxScore: 10 };
  }
  return { id: 'travel_rule', name: 'Travel Rule (FATF)', status: 'warn', value: 'No Travel Rule endpoint or VASP disclosure', score: 0, maxScore: 10 };
}

async function checkA2AProtocol(base) {
  const { res, ok, latency } = await timedFetch(`${base}/.well-known/agent.json`);
  if (!ok || res.status !== 200) return { id: 'a2a_protocol', name: 'A2A Protocol (Google)', status: 'warn', value: 'No agent.json for A2A discovery', score: 0, maxScore: 10 };
  try {
    const data = await res.json();
    let score = 2;
    const details = [];
    const hasUrl = data.url && data.url.startsWith('http');
    const hasSkills = data.skills && Array.isArray(data.skills) && data.skills.length > 0;
    const hasCapabilities = data.capabilities && typeof data.capabilities === 'object';
    const hasVersion = data.version;
    const hasProvider = data.provider && (data.provider.organization || data.provider.url);
    const hasAuth = data.authentication && data.authentication.schemes;
    const hasStreaming = data.capabilities?.streaming !== undefined;
    const hasPush = data.capabilities?.pushNotifications !== undefined;
    if (hasUrl) { score += 1; details.push('url'); }
    if (hasSkills) { score += 2; details.push(`${data.skills.length} skills`); }
    if (hasCapabilities) { score += 1; details.push('capabilities'); }
    if (hasVersion) { score += 1; details.push(`v${data.version}`); }
    if (hasProvider) { score += 1; details.push(data.provider.organization || 'provider'); }
    if (hasAuth) { score += 1; details.push(`auth: ${data.authentication.schemes.join(',')}`); }
    if (hasStreaming || hasPush) { score += 1; details.push(hasStreaming ? 'streaming' : 'push'); }
    const status = score >= 8 ? 'pass' : score >= 5 ? 'pass' : 'warn';
    return { id: 'a2a_protocol', name: 'A2A Protocol (Google)', status, value: `Agent Card — ${details.join(', ')}`, score: Math.min(score, 10), maxScore: 10, latency, data };
  } catch {
    return { id: 'a2a_protocol', name: 'A2A Protocol (Google)', status: 'warn', value: 'agent.json found but invalid JSON', score: 2, maxScore: 10, latency };
  }
}

async function checkWalletTrust(base) {
  const ETH_RE = /0x[a-fA-F0-9]{40}/;
  let walletAddress = null;

  function extractAddress(text) {
    const m = text.match(ETH_RE);
    return m ? m[0] : null;
  }

  const x402Paths = ['/.well-known/x402.json', '/.well-known/x402'];
  for (const p of x402Paths) {
    const { res, ok } = await timedFetch(`${base}${p}`);
    if (!ok) continue;
    if (res.status === 200 || res.status === 402) {
      const payHeader = res.headers.get('payment-required') || res.headers.get('www-authenticate') || '';
      if (payHeader) walletAddress = extractAddress(payHeader);
      if (!walletAddress) {
        try {
          const data = await res.json();
          if (data.accepts && Array.isArray(data.accepts)) {
            for (const a of data.accepts) {
              if (a.payTo && ETH_RE.test(a.payTo)) { walletAddress = a.payTo; break; }
            }
          }
          if (!walletAddress && data.payTo) walletAddress = extractAddress(data.payTo);
        } catch {
          const text = await res.clone().text().catch(() => '');
          walletAddress = extractAddress(text);
        }
      }
      if (walletAddress) break;
    }
  }

  if (!walletAddress) {
    const testPaths = ['/v1/test', '/v2/test', '/api/test'];
    for (const p of testPaths) {
      const { res, ok } = await timedFetch(`${base}${p}`);
      if (ok && res.status === 402) {
        const hdr = res.headers.get('payment-required') || res.headers.get('www-authenticate') || '';
        walletAddress = extractAddress(hdr);
        if (!walletAddress) {
          try {
            const body = await res.json();
            if (body.payTo) walletAddress = extractAddress(body.payTo);
            if (!walletAddress && body.payment) walletAddress = extractAddress(JSON.stringify(body.payment));
          } catch {}
        }
        if (walletAddress) break;
      }
    }
  }

  if (!walletAddress) {
    const { res, ok } = await timedFetch(`${base}/.well-known/agent.json`);
    if (ok && res.status === 200) {
      try {
        const data = await res.json();
        const addr = data.wallet || data.address || data.payTo;
        if (addr && ETH_RE.test(addr)) walletAddress = addr;
      } catch {}
    }
  }

  if (!walletAddress) {
    return { id: 'wallet_trust', name: 'Wallet trust', status: 'warn', value: 'No wallet address found in x402 or agent.json', score: 0, maxScore: 5 };
  }

  const shortAddr = `${walletAddress.slice(0, 6)}...${walletAddress.slice(-4)}`;

  try {
    const { res, ok, latency } = await timedFetch(`https://x402.asterpay.io/v1/agent/trust-score/${walletAddress}`);
    if (!ok) return { id: 'wallet_trust', name: 'Wallet trust', status: 'warn', value: `Wallet ${shortAddr} found but trust API unreachable`, score: 2, maxScore: 5, latency };

    const json = await res.json();
    if (!json.success) return { id: 'wallet_trust', name: 'Wallet trust', status: 'warn', value: `Trust check failed for ${shortAddr}`, score: 2, maxScore: 5, latency };

    const trust = json.data;
    const trustScore = trust.trustScore || 0;
    const tier = trust.tier || 'unknown';

    const details = [];
    if (trust.identity?.erc8004) details.push('ERC-8004');
    if (trust.screening?.sanctioned === false) details.push('no sanctions');
    if (trust.wallet?.estimatedAgeDays > 30) details.push(`${trust.wallet.estimatedAgeDays}d old`);
    if (trust.wallet?.transactionCount > 0) details.push(`${trust.wallet.transactionCount} txs`);
    const detailStr = details.length ? details.join(', ') : 'assessed';

    if (trust.screening?.sanctioned === true) {
      return { id: 'wallet_trust', name: 'Wallet trust', status: 'fail', value: `${shortAddr} — SANCTIONED WALLET`, score: 0, maxScore: 5, latency, data: { walletAddress, trustScore, tier } };
    }
    if (trustScore >= 60) {
      return { id: 'wallet_trust', name: 'Wallet trust', status: 'pass', value: `${shortAddr} — trust ${trustScore}/100 (${tier}) — ${detailStr}`, score: 10, maxScore: 5, latency, data: { walletAddress, trustScore, tier } };
    }
    if (trustScore >= 30) {
      return { id: 'wallet_trust', name: 'Wallet trust', status: 'pass', value: `${shortAddr} — trust ${trustScore}/100 (${tier}) — ${detailStr}`, score: 7, maxScore: 5, latency, data: { walletAddress, trustScore, tier } };
    }
    if (trustScore >= 10) {
      return { id: 'wallet_trust', name: 'Wallet trust', status: 'warn', value: `${shortAddr} — trust ${trustScore}/100 (${tier}) — ${detailStr}`, score: 4, maxScore: 5, latency, data: { walletAddress, trustScore, tier } };
    }
    return { id: 'wallet_trust', name: 'Wallet trust', status: 'warn', value: `${shortAddr} — trust ${trustScore}/100 (${tier}) — low trust`, score: 2, maxScore: 5, latency, data: { walletAddress, trustScore, tier } };
  } catch (e) {
    return { id: 'wallet_trust', name: 'Wallet trust', status: 'warn', value: `Wallet ${shortAddr} found but trust check error`, score: 2, maxScore: 5 };
  }
}

const FIX_GUIDES = {
  ssl: {
    title: 'Enable HTTPS / TLS',
    steps: [
      'Get a free SSL certificate from Let\'s Encrypt or your hosting provider',
      'Redirect all HTTP traffic to HTTPS (301 redirect)',
      'Set HSTS header: Strict-Transport-Security: max-age=31536000'
    ],
    code: `# Nginx example
server {
  listen 80;
  return 301 https://$host$request_uri;
}

# Cloudflare: Enable "Always Use HTTPS" in SSL/TLS settings`,
    docs: 'https://letsencrypt.org/getting-started/'
  },
  x402: {
    title: 'Add x402 payment discovery',
    steps: [
      'Create /.well-known/x402.json with your payment configuration',
      'Include accepts (payment methods), facilitator, and endpoint info',
      'Return proper Content-Type: application/json'
    ],
    code: `// Serve at /.well-known/x402.json
{
  "accepts": [{
    "scheme": "exact",
    "network": "base",
    "maxAmountRequired": "100000",
    "resource": "https://your-api.com/v1/",
    "payTo": "0xYourAddress",
    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "extra": { "name": "USDC", "version": "1.0" }
  }],
  "facilitator": "https://facilitator.x402.org"
}`,
    docs: 'https://x402.org/docs'
  },
  agent: {
    title: 'Add agent.json identity',
    steps: [
      'Create /.well-known/agent.json describing your AI agent',
      'Include name, description, capabilities, and version',
      'Follows ERC-8004 Agent Identity standard'
    ],
    code: `// Serve at /.well-known/agent.json
{
  "name": "Your Agent Name",
  "description": "What your agent does",
  "version": "1.0.0",
  "capabilities": ["text-generation", "code-review"],
  "provider": {
    "organization": "Your Company"
  },
  "url": "https://your-api.com"
}`,
    docs: 'https://eips.ethereum.org/EIPS/eip-8004'
  },
  llms: {
    title: 'Add llms.txt for LLM discovery',
    steps: [
      'Create /llms.txt at your site root',
      'Describe what your API/agent does in plain text',
      'Include endpoint URLs, auth requirements, and example usage'
    ],
    code: `# llms.txt — serve at /llms.txt
# Your API Name

> One-line description of what your API does.

## Endpoints
- POST /v1/chat — Send a message, get a response
- GET /v1/models — List available models

## Authentication
Bearer token in Authorization header.

## Example
curl -X POST https://your-api.com/v1/chat \\
  -H "Authorization: Bearer YOUR_KEY" \\
  -d '{"message": "Hello"}'`,
    docs: 'https://llmstxt.org'
  },
  security_txt: {
    title: 'Add security.txt',
    steps: [
      'Create /.well-known/security.txt',
      'Include Contact, Expires, and optionally Encryption and Policy fields',
      'Required by many compliance frameworks (ISO 27001, SOC2)'
    ],
    code: `# Serve at /.well-known/security.txt
Contact: mailto:security@your-company.com
Expires: 2026-12-31T23:59:59.000Z
Preferred-Languages: en
Policy: https://your-company.com/security-policy
Hiring: https://your-company.com/careers`,
    docs: 'https://securitytxt.org'
  },
  cors: {
    title: 'Configure CORS headers',
    steps: [
      'Set Access-Control-Allow-Origin for your API consumers',
      'Use "*" for public APIs or specific origins for private ones',
      'Include Access-Control-Allow-Methods and Allow-Headers'
    ],
    code: `// Express.js
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// Cloudflare Workers
headers.set('Access-Control-Allow-Origin', '*');`,
    docs: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS'
  },
  sec_headers: {
    title: 'Add security response headers',
    steps: [
      'Add X-Content-Type-Options: nosniff',
      'Add X-Frame-Options: DENY or SAMEORIGIN',
      'Add Strict-Transport-Security (HSTS)',
      'Add Content-Security-Policy',
      'Add Referrer-Policy: strict-origin-when-cross-origin'
    ],
    code: `// Express.js — use helmet
const helmet = require('helmet');
app.use(helmet());

// Or set manually:
res.setHeader('X-Content-Type-Options', 'nosniff');
res.setHeader('X-Frame-Options', 'DENY');
res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
res.setHeader('Content-Security-Policy', "default-src 'self'");
res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');`,
    docs: 'https://owasp.org/www-project-secure-headers/'
  },
  response_time: {
    title: 'Improve response time',
    steps: [
      'Add CDN caching (Cloudflare, Fastly, Vercel Edge)',
      'Enable gzip/brotli compression',
      'Optimize database queries and add connection pooling',
      'Consider edge deployment closer to users'
    ],
    code: `// Enable compression (Express.js)
const compression = require('compression');
app.use(compression());

// Cache headers for static responses
res.setHeader('Cache-Control', 'public, max-age=3600');

// Cloudflare: Enable "Auto Minify" and "Brotli" in Speed settings`,
    docs: 'https://web.dev/articles/performance'
  },
  mcp: {
    title: 'Expose MCP (Model Context Protocol) endpoint',
    steps: [
      'Implement an MCP server endpoint at /mcp or /.well-known/mcp.json',
      'List available tools/functions your API provides',
      'Follow the MCP specification for tool definitions'
    ],
    code: `// Serve at /.well-known/mcp.json
{
  "name": "Your API",
  "version": "1.0.0",
  "tools": [
    {
      "name": "search",
      "description": "Search the knowledge base",
      "inputSchema": {
        "type": "object",
        "properties": {
          "query": { "type": "string" }
        }
      }
    }
  ]
}`,
    docs: 'https://modelcontextprotocol.io'
  },
  endpoints: {
    title: 'Add standard API endpoints',
    steps: [
      'Add /health or /status endpoint for monitoring',
      'Expose /v1/ or /api/ prefix for versioned API access',
      'Return JSON with proper Content-Type headers'
    ],
    code: `// Health check endpoint
app.get('/health', (req, res) => {
  res.json({ status: 'ok', version: '1.0.0', uptime: process.uptime() });
});

// API version prefix
app.use('/v1', apiRouter);`,
    docs: null
  },
  errors: {
    title: 'Implement proper error handling',
    steps: [
      'Return JSON error responses with status codes',
      'Use 404 for not found, 400 for bad request, 500 for server errors',
      'Include error code, message, and optionally a docs link'
    ],
    code: `// Express.js error handler
app.use((err, req, res, next) => {
  res.status(err.status || 500).json({
    error: {
      code: err.code || 'INTERNAL_ERROR',
      message: err.message || 'Something went wrong'
    }
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: { code: 'NOT_FOUND', message: 'Endpoint not found' } });
});`,
    docs: null
  },
  x402_compliance: {
    title: 'Implement x402 payment gates',
    steps: [
      'Return HTTP 402 for paid endpoints',
      'Include Payment-Required header with payment details',
      'Use a facilitator to verify payments automatically'
    ],
    code: `// x402 middleware (Node.js)
function x402Gate(req, res, next) {
  const payment = req.headers['x-payment'];
  if (!payment) {
    res.status(402);
    res.setHeader('Payment-Required', JSON.stringify({
      payTo: '0xYourAddress',
      asset: 'USDC',
      network: 'base',
      maxAmount: '100000'
    }));
    return res.json({ error: 'Payment required' });
  }
  // Verify payment with facilitator...
  next();
}

app.use('/v1/paid-endpoint', x402Gate);`,
    docs: 'https://x402.org/docs'
  },
  rate_limit: {
    title: 'Add rate limiting',
    steps: [
      'Set rate limits per IP or API key',
      'Return X-RateLimit-Limit, X-RateLimit-Remaining, Retry-After headers',
      'Use sliding window or token bucket algorithm'
    ],
    code: `// Express.js with express-rate-limit
const rateLimit = require('express-rate-limit');
app.use(rateLimit({
  windowMs: 60 * 1000,  // 1 minute
  max: 100,             // 100 requests per window
  standardHeaders: true, // X-RateLimit-* headers
  legacyHeaders: false,
}));

// Cloudflare: Use Rate Limiting rules in Security settings`,
    docs: 'https://www.npmjs.com/package/express-rate-limit'
  },
  docs: {
    title: 'Add API documentation',
    steps: [
      'Create /docs or /api-docs endpoint',
      'Use OpenAPI/Swagger for interactive API docs',
      'Include authentication, endpoints, request/response examples'
    ],
    code: `// Express.js with swagger-ui-express
const swaggerUi = require('swagger-ui-express');
const spec = require('./openapi.json');
app.use('/docs', swaggerUi.serve, swaggerUi.setup(spec));

// Or serve a static docs page:
app.use('/docs', express.static('docs'));`,
    docs: 'https://swagger.io/tools/swagger-ui/'
  },
  robots_txt: {
    title: 'Configure robots.txt for AI crawlers',
    steps: [
      'Create /robots.txt at your site root',
      'Add rules for AI crawlers: GPTBot, ClaudeBot, Google-Extended',
      'Decide Allow or Disallow per crawler based on your policy',
      'Add Sitemap directive if applicable'
    ],
    code: `# /robots.txt — AI crawler policy
User-agent: GPTBot
Allow: /

User-agent: ClaudeBot
Allow: /

User-agent: Claude-Web
Allow: /

User-agent: ChatGPT-User
Allow: /

User-agent: Google-Extended
Disallow: /

User-agent: PerplexityBot
Allow: /

User-agent: *
Allow: /

Sitemap: https://your-api.com/sitemap.xml`,
    docs: 'https://platform.openai.com/docs/gptbot'
  },
  ai_plugin: {
    title: 'Add AI plugin manifest',
    steps: [
      'Create /.well-known/ai-plugin.json',
      'Include name_for_human, name_for_model, description, auth, and api fields',
      'Point api.url to your OpenAPI spec'
    ],
    code: `// Serve at /.well-known/ai-plugin.json
{
  "schema_version": "v1",
  "name_for_human": "Your API Name",
  "name_for_model": "your_api",
  "description_for_human": "What your API does for users",
  "description_for_model": "Detailed description for AI models",
  "auth": { "type": "none" },
  "api": {
    "type": "openapi",
    "url": "https://your-api.com/openapi.json"
  },
  "logo_url": "https://your-api.com/logo.png",
  "contact_email": "support@your-api.com",
  "legal_info_url": "https://your-api.com/legal"
}`,
    docs: 'https://platform.openai.com/docs/plugins/getting-started'
  },
  openapi_spec: {
    title: 'Add OpenAPI specification',
    steps: [
      'Create /openapi.json with OpenAPI 3.x spec',
      'Document all endpoints with request/response schemas',
      'Include server URLs, authentication, and example values',
      'Validate with swagger-cli or openapi-generator'
    ],
    code: `// Serve at /openapi.json
{
  "openapi": "3.0.3",
  "info": {
    "title": "Your API",
    "version": "1.0.0",
    "description": "API description"
  },
  "servers": [{ "url": "https://your-api.com" }],
  "paths": {
    "/v1/resource": {
      "get": {
        "summary": "Get resource",
        "responses": {
          "200": {
            "description": "Success",
            "content": { "application/json": { "schema": { "type": "object" } } }
          }
        }
      }
    }
  },
  "components": {
    "securitySchemes": {
      "bearerAuth": { "type": "http", "scheme": "bearer" }
    }
  }
}`,
    docs: 'https://swagger.io/specification/'
  },
  privacy: {
    title: 'Add privacy policy / GDPR compliance',
    steps: [
      'Create a /privacy or /privacy-policy page',
      'Describe what data you collect, store, and process',
      'Include data retention periods and deletion procedures',
      'Add a data deletion endpoint (e.g. DELETE /api/delete-me) for GDPR Article 17'
    ],
    code: `// Data deletion endpoint (GDPR Article 17)
app.delete('/api/delete-me', authenticate, async (req, res) => {
  await deleteUserData(req.user.id);
  res.json({ deleted: true, message: 'All your data has been deleted' });
});

// Privacy page (serve at /privacy)
app.get('/privacy', (req, res) => {
  res.sendFile(path.join(__dirname, 'privacy.html'));
});`,
    docs: 'https://gdpr.eu/right-to-erasure/'
  },
  status_page: {
    title: 'Add status / health endpoint',
    steps: [
      'Create /health or /status endpoint returning JSON',
      'Include service status, version, and uptime',
      'Consider a public status page (e.g. status.yourdomain.com)',
      'Monitor uptime with UptimeRobot, Betterstack, or similar'
    ],
    code: `// Health endpoint
app.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    version: process.env.npm_package_version || '1.0.0',
    uptime: Math.floor(process.uptime()),
    timestamp: new Date().toISOString()
  });
});

// Detailed status with dependency checks
app.get('/status', async (req, res) => {
  const dbOk = await checkDatabase();
  res.json({
    status: dbOk ? 'ok' : 'degraded',
    services: { database: dbOk ? 'up' : 'down' },
    uptime: Math.floor(process.uptime())
  });
});`,
    docs: 'https://betterstack.com/uptime'
  },
  travel_rule: {
    title: 'Add FATF Travel Rule disclosure',
    steps: [
      'Create /.well-known/travel-rule.json with your VASP information',
      'Include VASP ID, LEI code, protocol support (TRISA/TRP/OpenVASP)',
      'Declare threshold amounts per jurisdiction (EU: €1000, FATF: $3000)',
      'Register with a Travel Rule protocol provider (Notabene, Sygna, TRISA)'
    ],
    code: `// Serve at /.well-known/travel-rule.json
{
  "vasp": "Your VASP Name",
  "vasp_id": "did:web:your-domain.com",
  "lei": "5493001KJTIIGC8Y1R12",
  "entity": {
    "name": "Your Legal Entity",
    "country": "CY",
    "registration": "HE123456"
  },
  "protocol": "TRISA",
  "trisa": {
    "endpoint": "trisa.your-domain.com:443",
    "common_name": "your-domain.com"
  },
  "threshold_eur": 1000,
  "threshold_usd": 3000,
  "jurisdictions": ["EU", "US", "SG"],
  "compliance_contact": "compliance@your-domain.com",
  "last_updated": "2026-03-01"
}`,
    docs: 'https://trisa.io'
  },
  a2a_protocol: {
    title: 'Implement Google A2A Protocol Agent Card',
    steps: [
      'Serve an A2A-compliant Agent Card at /.well-known/agent.json',
      'Include skills array with id, name, description, and tags',
      'Declare capabilities (streaming, pushNotifications)',
      'Add authentication schemes and provider information',
      'Implement the A2A task endpoint for agent-to-agent communication'
    ],
    code: `// Serve at /.well-known/agent.json (A2A Protocol)
{
  "name": "Your Agent",
  "description": "What your agent does",
  "url": "https://your-api.com/a2a",
  "version": "1.0.0",
  "provider": {
    "organization": "Your Company",
    "url": "https://your-company.com"
  },
  "capabilities": {
    "streaming": true,
    "pushNotifications": false,
    "stateTransitionHistory": true
  },
  "authentication": {
    "schemes": ["x402", "bearer"]
  },
  "skills": [
    {
      "id": "your-skill",
      "name": "Your Skill Name",
      "description": "What this skill does",
      "tags": ["category"],
      "examples": ["Example query"]
    }
  ],
  "defaultInputModes": ["text/plain"],
  "defaultOutputModes": ["text/plain", "application/json"]
}`,
    docs: 'https://github.com/google/A2A'
  },
  ai_disclosure: {
    title: 'Add EU AI Act model disclosure',
    steps: [
      'Create /.well-known/model-card.json with AI model metadata',
      'Include model name, provider, risk level, and intended use',
      'Declare capabilities, limitations, and bias considerations',
      'Reference EU AI Act Article 52 transparency requirements'
    ],
    code: `// Serve at /.well-known/model-card.json
{
  "model_name": "your-model-v1",
  "provider": "Your Company",
  "model_type": "text-generation",
  "risk_level": "limited",
  "risk_category": "EU AI Act - Limited Risk (Article 52)",
  "intended_use": "API responses for agent queries",
  "limitations": ["Not for medical/legal advice"],
  "training_data": "Publicly available datasets",
  "eu_ai_act": {
    "classification": "limited_risk",
    "transparency_obligations": true,
    "human_oversight": "available_on_request"
  },
  "contact": "compliance@your-company.com",
  "last_updated": "2026-03-01"
}`,
    docs: 'https://artificialintelligenceact.eu/article/52/'
  },
  canonicalization: {
    title: 'Make agent manifest hash stable (raw bytes == canonical bytes)',
    steps: [
      'Re-serialize /.well-known/agent.json server-side with sorted keys, no whitespace, ASCII escaping so the raw HTTP body equals the canonical form',
      'If you also serve /.well-known/agent-card.json (current ERC-8004 best-practice path), make it byte-identical to /.well-known/agent.json or drop the alias',
      'Document your canonicalization recipe in /llms.txt so downstream verifiers inherit a single rule',
      'Anchor on-chain commitments (ERC-8004 RegistrationFile feedback_hash, audit-trail hashes, attestations) to the canonical bytes — never to the raw HTTP response, which can vary by gateway, key order, or whitespace',
    ],
    code: `// Express example — make raw bytes == canonical bytes
app.get('/.well-known/agent.json', (req, res) => {
  const card = { /* your AgentCard object */ };
  res.type('application/json').send(canonicalize(card));
});

// Same handler at /.well-known/agent-card.json (ERC-8004 best-practice path)
app.get('/.well-known/agent-card.json', (req, res) => {
  const card = { /* identical AgentCard object */ };
  res.type('application/json').send(canonicalize(card));
});

function canonicalize(o) {
  if (o === null || typeof o !== 'object') return JSON.stringify(o);
  if (Array.isArray(o)) return '[' + o.map(canonicalize).join(',') + ']';
  return '{' + Object.keys(o).sort()
    .map(k => JSON.stringify(k) + ':' + canonicalize(o[k]))
    .join(',') + '}';
}

// Verify locally:
//   curl -s https://your-agent.com/.well-known/agent.json | shasum -a 256
//   should match the sha256 of the canonical form your verifier computes`,
    docs: 'https://chenecosystem.com/desk/canonicalization-gap-erc8004-may-5-2026',
  },
  wallet_trust: {
    title: 'Add a verifiable wallet with on-chain history',
    steps: [
      'Use a wallet with real transaction history (not a fresh address)',
      'Register as an ERC-8004 agent on Base for on-chain identity',
      'Declare your payTo address in /.well-known/x402.json',
      'Ensure your wallet is not flagged by sanctions screening (OFAC, Chainalysis)'
    ],
    code: `// In your /.well-known/x402.json, include a payTo address
// with real on-chain history:
{
  "accepts": [{
    "scheme": "exact",
    "network": "base",
    "payTo": "0xYourEstablishedWallet",
    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "extra": { "name": "USDC" }
  }]
}

// Register as ERC-8004 agent:
// https://eips.ethereum.org/EIPS/eip-8004

// Check your wallet trust score:
// https://x402.asterpay.io/v1/agent/trust-score/0xYourAddress`,
    docs: 'https://asterpay.io/docs/kya'
  },
};

function gradeFromScore(score) {
  if (score >= 90) return 'A';
  if (score >= 80) return 'A-';
  if (score >= 70) return 'B';
  if (score >= 60) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}

function generateFindings(checks) {
  const findings = [];
  for (const c of checks) {
    if (c.status === 'fail') {
      const guide = FIX_GUIDES[c.id] || null;
      findings.push({
        severity: 'critical',
        title: `${c.name} failed`,
        description: c.value,
        check_id: c.id,
        fix: guide,
      });
    } else if (c.status === 'warn') {
      const guide = FIX_GUIDES[c.id] || null;
      findings.push({
        severity: 'warning',
        title: `${c.name} needs attention`,
        description: c.value,
        check_id: c.id,
        fix: guide,
      });
    }
  }
  return findings;
}

export async function onRequestPost(context) {
  const corsHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  };

  try {
    const body = await context.request.json();
    const url = body.url?.trim();

    if (!url || !url.startsWith('https://')) {
      return new Response(JSON.stringify({ error: 'URL must start with https://' }), {
        status: 400, headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    if (isBlockedUrl(url)) {
      return new Response(JSON.stringify({ error: 'Private, internal, or metadata URLs are not allowed. Only public HTTPS endpoints can be audited.' }), {
        status: 400, headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    const clientIP = context.request.headers.get('cf-connecting-ip') || 'unknown';
    const rateKey = `audit_${clientIP}`;

    const base = new URL(url).origin;

    const results = await Promise.all([
      checkSSL(base),
      checkX402(base),
      checkAgent(base),
      checkLlms(base),
      checkSecurityTxt(base),
      checkCORS(base),
      checkSecurityHeaders(base),
      checkResponseTime(base),
      checkMCP(base),
      checkEndpoints(base),
      checkErrorHandling(base),
      checkX402Compliance(base),
      checkRateLimiting(base),
      checkDocumentation(base),
      checkRobotsTxt(base),
      checkAiPlugin(base),
      checkOpenAPISpec(base),
      checkPrivacy(base),
      checkStatusPage(base),
      checkAIDisclosure(base),
      checkTravelRule(base),
      checkA2AProtocol(base),
      checkWalletTrust(base),
      checkCanonicalizationGap(base),
    ]);

    const maxPossible = results.reduce((sum, c) => sum + (c.maxScore || 10), 0);
    const rawScore = results.reduce((sum, c) => sum + Math.min(c.score || 0, c.maxScore || 10), 0);
    const score = Math.min(100, Math.round((rawScore / maxPossible) * 100));
    const grade = gradeFromScore(score);
    const findings = generateFindings(results);
    const criticalCount = findings.filter(f => f.severity === 'critical').length;
    const label = criticalCount === 0 && score >= 75 ? 'Consensus-ready' : `${findings.length} issues to fix`;

    const report = {
      id: `audit-${Date.now().toString(36)}`,
      url: base,
      score,
      grade,
      label,
      timestamp: new Date().toISOString(),
      engine: { version: ENGINE_VERSION, checkSet: CHECK_SET },
      checks: results,
      findings,
      summary: {
        total: results.length,
        pass: results.filter(c => c.status === 'pass').length,
        warn: results.filter(c => c.status === 'warn').length,
        fail: results.filter(c => c.status === 'fail').length,
      },
    };

    return new Response(JSON.stringify(report), {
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
