const tls = require('tls');
const { buildResult } = require('../utils/result');
const { safeFetch } = require('../utils/http');
const { assertSafeTargetUrl } = require('../utils/ssrf');
const { loadTemplates, runTemplateScan } = require('../utils/templateEngine');

function inspectTls(hostname, port = 443) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: hostname, port, servername: hostname, rejectUnauthorized: false, timeout: 5000 },
      () => {
        const protocol = socket.getProtocol();
        const cipher = socket.getCipher();
        const cert = socket.getPeerCertificate();
        const authorized = socket.authorized;
        socket.end();
        resolve({
          ok: true,
          protocol,
          cipher: cipher ? cipher.name : null,
          authorized,
          subject: cert?.subject?.CN || null,
          issuer: cert?.issuer?.O || cert?.issuer?.CN || null,
          validTo: cert?.valid_to || null
        });
      }
    );
    socket.on('error', () => resolve({ ok: false }));
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ ok: false });
    });
  });
}

function gradeFromScore(score) {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 45) return 'D';
  return 'F';
}

/**
 * 15. Headers & TLS (ACTIVE)
 */
async function runHeadersTls({ target }) {
  const startedAt = new Date().toISOString();
  const res = await safeFetch(target, { method: 'GET' });
  const parsed = new URL(res.finalUrl);
  const findings = [];

  // Security Headers (40 pts)
  const headerChecks = [
    { name: 'strict-transport-security', pts: 10 },
    { name: 'content-security-policy', pts: 10 },
    { name: 'x-frame-options', pts: 6 },
    { name: 'x-content-type-options', pts: 6 },
    { name: 'referrer-policy', pts: 4 },
    { name: 'permissions-policy', pts: 4 }
  ];
  let headerScore = 0;
  for (const hc of headerChecks) {
    if (res.headers[hc.name]) {
      headerScore += hc.pts;
      findings.push({ severity: 'info', title: `Header present: ${hc.name}`, detail: res.headers[hc.name], evidence: hc.name });
    } else {
      findings.push({ severity: 'medium', title: `Missing header: ${hc.name}`, detail: `Recommended security header (${hc.pts} pts)`, evidence: hc.name });
    }
  }

  // HTTPS / TLS (25 pts)
  let tlsScore = 0;
  let tlsInfo = { ok: false };
  if (parsed.protocol === 'https:') {
    tlsInfo = await inspectTls(parsed.hostname, Number(parsed.port) || 443);
    if (tlsInfo.ok) {
      tlsScore = tlsInfo.protocol === 'TLSv1.3' || tlsInfo.protocol === 'TLSv1.2' ? 25 : 12;
      findings.push({
        severity: 'info',
        title: `TLS: ${tlsInfo.protocol} (${tlsInfo.cipher || 'unknown'})`,
        detail: `Issuer: ${tlsInfo.issuer || '-'} | Expires: ${tlsInfo.validTo || '-'} | Trusted: ${tlsInfo.authorized}`,
        evidence: tlsInfo.protocol
      });
    } else {
      tlsScore = 15;
    }
  } else {
    findings.push({ severity: 'high', title: 'Not using HTTPS', detail: 'Target served over plain HTTP', evidence: res.finalUrl });
  }

  // Cookies (15 pts)
  let cookieScore = 15;
  if (res.setCookies.length > 0) {
    let issues = 0;
    for (const c of res.setCookies) {
      const name = c.split('=')[0].trim();
      const missing = [];
      if (!/;\s*secure/i.test(c)) missing.push('Secure');
      if (!/;\s*httponly/i.test(c)) missing.push('HttpOnly');
      if (!/;\s*samesite=/i.test(c)) missing.push('SameSite');
      if (missing.length > 0) {
        issues++;
        findings.push({ severity: 'low', title: `Cookie "${name}" missing flags`, detail: `Missing: ${missing.join(', ')}`, evidence: name });
      }
    }
    cookieScore = Math.max(0, 15 - issues * 5);
  }

  // Info disclosure (10 pts)
  let infoScore = 10;
  for (const h of ['server', 'x-powered-by', 'x-aspnet-version']) {
    if (res.headers[h]) {
      infoScore = Math.max(0, infoScore - 3);
      findings.push({ severity: 'low', title: `Version/Stack header: ${h}`, detail: res.headers[h], evidence: `${h}: ${res.headers[h]}` });
    }
  }

  // Transport posture bonus (10 pts)
  const transportScore = parsed.protocol === 'https:' ? 10 : 0;
  const totalScore = Math.min(100, headerScore + tlsScore + cookieScore + infoScore + transportScore);
  const grade = gradeFromScore(totalScore);

  return buildResult({
    tool: 'headers-tls',
    target: res.finalUrl,
    startedAt,
    status: 'ok',
    summary: `Score: ${totalScore}/100 (Grade ${grade}) on ${res.finalUrl}.`,
    findings,
    source: 'live probe + Node TLS',
    meta: { score: totalScore, grade, tls: tlsInfo }
  });
}

/**
 * 16. Vulnerability Scanner (ACTIVE, heavy) — BountyBox JSON Template Engine
 */
async function runVulnScanner({ target }) {
  const startedAt = new Date().toISOString();
  const { url } = await assertSafeTargetUrl(target);
  const templates = loadTemplates();
  const { findings, outcomes, discovery } = await runTemplateScan(url, templates);
  const matchedCount = outcomes.filter((o) => o.outcome === 'matched').length;
  const errorCount = outcomes.filter((o) => o.outcome === 'error').length;

  let status = 'ok';
  if (templates.length > 0 && errorCount === templates.length) status = 'error';
  else if (errorCount > 0) status = 'partial';

  const crawledCount = discovery?.crawledPages?.length || 0;
  const paramCount = discovery?.discoveredParams?.length || 0;

  return buildResult({
    tool: 'vuln-scanner',
    target: url,
    startedAt,
    status,
    summary: `${templates.length} templates ran, ${matchedCount} matched, ${errorCount} errored (crawled ${crawledCount} page(s), found ${paramCount} parameter(s)).`,
    findings,
    source: 'BountyBox template engine',
    meta: { templatesCount: templates.length, matchedCount, errorCount, outcomes, discovery }
  });
}

/**
 * 17. Reflected XSS Probe (ACTIVE) — harmless random canary only, no alert()
 */
async function runReflectedXss({ target }) {
  const startedAt = new Date().toISOString();
  const { url } = await assertSafeTargetUrl(target);
  const parsed = new URL(url);
  const params = Array.from(parsed.searchParams.keys());

  if (params.length === 0) {
    return buildResult({
      tool: 'reflected-xss',
      target: url,
      startedAt,
      status: 'ok',
      summary: 'URL has no query parameters to test. Provide a URL like https://example.com/search?q=test.',
      findings: [],
      source: 'live probe (canary reflection)'
    });
  }

  const canary = `bbxCanary${Math.random().toString(36).slice(2, 9)}`;
  const findings = [];

  for (const param of params) {
    const testUrl = new URL(url);
    testUrl.searchParams.set(param, canary);
    const res = await safeFetch(testUrl.toString(), { method: 'GET' });
    const idx = res.body.indexOf(canary);
    if (idx !== -1) {
      const before = res.body.slice(Math.max(0, idx - 80), idx);
      let context = 'HTML body';
      if (/<script[^>]*>[^<]*$/i.test(before)) context = 'Inside <script> block';
      else if (/=["'][^"']*$/i.test(before)) context = 'Inside HTML attribute';

      findings.push({
        severity: 'medium',
        title: `Canary reflected unencoded in parameter "${param}"`,
        detail: `Context: ${context} (detection only — no script payload executed)`,
        evidence: `${param}=${canary} -> ${context}`
      });
    }
  }

  return buildResult({
    tool: 'reflected-xss',
    target: url,
    startedAt,
    status: 'ok',
    summary: findings.length > 0
      ? `Reflected canary detected in ${findings.length} parameter(s) (detection only).`
      : `Tested ${params.length} parameter(s): canary was not reflected unencoded.`,
    findings,
    source: 'live probe (canary reflection)',
    meta: { testedParams: params, canary }
  });
}

/**
 * 18. SQLi Error Probe (ACTIVE) — detection only
 */
const SQLI_ERRORS = [
  { db: 'MySQL', rx: /(you have an error in your sql syntax|warning:\s*mysql|unclosed quotation mark|mysql_fetch)/i },
  { db: 'PostgreSQL', rx: /(pg_query\(\)|postgresql.*error|unterminated quoted string at or near)/i },
  { db: 'MSSQL', rx: /(microsoft ole db provider for sql server|unclosed quotation mark after the character string|sqlserver)/i },
  { db: 'Oracle', rx: /(ora-\d{5}|oracle error|quoted string not properly terminated)/i },
  { db: 'SQLite', rx: /(sqlite3::|sqlite error|near ".*": syntax error)/i }
];

async function runSqliProbe({ target }) {
  const startedAt = new Date().toISOString();
  const { url } = await assertSafeTargetUrl(target);
  const parsed = new URL(url);
  const params = Array.from(parsed.searchParams.keys());

  if (params.length === 0) {
    return buildResult({
      tool: 'sqli-probe',
      target: url,
      startedAt,
      status: 'ok',
      summary: 'URL has no query parameters to test. Provide a URL like https://example.com/item?id=1.',
      findings: [],
      source: 'live probe (SQL error detection)'
    });
  }

  const findings = [];
  for (const param of params) {
    const testUrl = new URL(url);
    const orig = testUrl.searchParams.get(param) || '1';
    testUrl.searchParams.set(param, `${orig}'`);
    const res = await safeFetch(testUrl.toString(), { method: 'GET' });
    for (const pat of SQLI_ERRORS) {
      if (pat.rx.test(res.body)) {
        findings.push({
          severity: 'high',
          title: `Potential ${pat.db} error on parameter "${param}"`,
          detail: `Appending a single quote triggered a ${pat.db} error pattern (detection only).`,
          evidence: `${param}=${orig}'`
        });
        break;
      }
    }
  }

  return buildResult({
    tool: 'sqli-probe',
    target: url,
    startedAt,
    status: 'ok',
    summary: findings.length > 0
      ? `Detected ${findings.length} SQL error signature(s).`
      : `Tested ${params.length} parameter(s): no SQL error signatures detected.`,
    findings,
    source: 'live probe (SQL error detection)',
    meta: { testedParams: params }
  });
}

/**
 * 19. Open Redirect Check (ACTIVE)
 */
const REDIRECT_PARAMS = ['next', 'url', 'redirect', 'return', 'returnTo', 'goto', 'dest'];
const EVIL_URL = 'https://evil.example.com';

async function runOpenRedirect({ target }) {
  const startedAt = new Date().toISOString();
  const { url } = await assertSafeTargetUrl(target);
  const base = new URL(url);
  const findings = [];

  for (const param of REDIRECT_PARAMS) {
    const testUrl = new URL(base.origin + base.pathname);
    testUrl.searchParams.set(param, EVIL_URL);
    try {
      const res = await safeFetch(testUrl.toString(), { method: 'GET', maxRedirects: 0 });
      const loc = res.headers['location'] || '';
      if (res.status >= 300 && res.status < 400 && /evil\.example\.com/i.test(loc)) {
        findings.push({
          severity: 'medium',
          title: `Open Redirect via ?${param}=`,
          detail: `HTTP ${res.status} Location: ${loc}`,
          evidence: `${testUrl.toString()} -> ${loc}`
        });
      }
    } catch {
      // ignore
    }
  }

  return buildResult({
    tool: 'open-redirect',
    target: base.origin + base.pathname,
    startedAt,
    status: 'ok',
    summary: findings.length > 0
      ? `Found ${findings.length} open redirect parameter(s).`
      : `Tested ${REDIRECT_PARAMS.length} redirect parameters: no external redirect to evil.example.com.`,
    findings,
    source: 'live probe (redirect check)'
  });
}

/**
 * 20. CORS Misconfig Check (ACTIVE)
 */
async function runCorsCheck({ target }) {
  const startedAt = new Date().toISOString();
  const res = await safeFetch(target, {
    method: 'GET',
    headers: { Origin: EVIL_URL }
  });

  const acao = res.headers['access-control-allow-origin'] || '';
  const acac = res.headers['access-control-allow-credentials'] || '';
  const findings = [];

  if (acao === EVIL_URL && acac.toLowerCase() === 'true') {
    findings.push({
      severity: 'high',
      title: 'Arbitrary Origin reflected with Allow-Credentials: true',
      detail: `ACAO: ${acao} | ACAC: ${acac}`,
      evidence: `Origin: ${EVIL_URL} -> ACAO: ${acao}, ACAC: ${acac}`
    });
  } else if (acao === EVIL_URL) {
    findings.push({
      severity: 'medium',
      title: 'Arbitrary Origin reflected in Access-Control-Allow-Origin',
      detail: `ACAO: ${acao} (Allow-Credentials not true)`,
      evidence: `ACAO: ${acao}`
    });
  } else if (acao === '*') {
    findings.push({
      severity: 'info',
      title: 'Wildcard Access-Control-Allow-Origin: *',
      detail: `ACAO: * | ACAC: ${acac || 'not set'}`,
      evidence: 'ACAO: *'
    });
  }

  return buildResult({
    tool: 'cors-check',
    target: res.finalUrl,
    startedAt,
    status: 'ok',
    summary: findings.length > 0
      ? `CORS check flagged ${findings.length} observation(s) on ${res.finalUrl}.`
      : `No permissive CORS reflection detected for ${EVIL_URL}.`,
    findings,
    source: 'live probe (CORS check)',
    meta: { acao, acac }
  });
}

module.exports = {
  runHeadersTls,
  runVulnScanner,
  runReflectedXss,
  runSqliProbe,
  runOpenRedirect,
  runCorsCheck
};
