const { buildResult } = require('../utils/result');
const { safeFetch, fetchPublicApi } = require('../utils/http');

/**
 * 22. HTTP Request Inspector (ACTIVE) — SSRF-protected custom request
 */
async function runHttpInspector({ target, method = 'GET', headers = {}, body = '' }) {
  const startedAt = new Date().toISOString();
  const upperMethod = String(method || 'GET').toUpperCase();
  const allowedMethods = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
  if (!allowedMethods.has(upperMethod)) {
    throw new Error(`Unsupported HTTP method: ${upperMethod}`);
  }

  const reqHeaders = {};
  if (headers && typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (k && typeof v === 'string') reqHeaders[k] = v;
    }
  }

  const res = await safeFetch(target, {
    method: upperMethod,
    headers: reqHeaders,
    body: upperMethod !== 'GET' && upperMethod !== 'HEAD' ? String(body || '') : undefined,
    maxRedirects: 0
  });

  const preview = res.body.slice(0, 8000);

  return buildResult({
    tool: 'http-inspector',
    target: res.finalUrl,
    startedAt,
    status: 'ok',
    summary: `${upperMethod} ${res.finalUrl} -> HTTP ${res.status} ${res.statusText} (${res.elapsedMs}ms, ${res.byteLength}B)`,
    findings: [
      {
        severity: 'info',
        title: `HTTP/1.1 ${res.status} ${res.statusText}`,
        detail: Object.entries(res.headers).map(([k, v]) => `${k}: ${v}`).join(' | '),
        evidence: preview
      }
    ],
    source: 'HTTP Request Inspector',
    meta: { status: res.status, statusText: res.statusText, headers: res.headers, body: preview, elapsedMs: res.elapsedMs }
  });
}

function extractCvss(metrics = {}) {
  const v31 = metrics.cvssMetricV31?.[0]?.cvssData;
  if (v31) return { score: `${v31.baseScore} (${v31.baseSeverity}) [v3.1]`, sev: v31.baseSeverity };
  const v30 = metrics.cvssMetricV30?.[0]?.cvssData;
  if (v30) return { score: `${v30.baseScore} (${v30.baseSeverity}) [v3.0]`, sev: v30.baseSeverity };
  const v2 = metrics.cvssMetricV2?.[0];
  if (v2?.cvssData) {
    const sev = v2.baseSeverity || 'MEDIUM';
    return { score: `${v2.cvssData.baseScore} (${sev}) [v2.0]`, sev };
  }
  return { score: 'N/A', sev: 'info' };
}

/**
 * 25. CVE Search (PASSIVE) — NVD API v2, sorted newest-first with CVSS 3.1/3.0/2.0
 */
async function runCveSearch({ target }) {
  const startedAt = new Date().toISOString();
  const q = String(target || '').trim();
  if (!q) throw new Error('Keyword or CVE ID is required.');

  const isCveId = /^CVE-\d{4}-\d{4,}$/i.test(q);
  const url = isCveId
    ? `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(q.toUpperCase())}`
    : `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(q)}&resultsPerPage=50`;

  let resp;
  try {
    resp = await fetchPublicApi(url, 30000);
  } catch (err) {
    return buildResult({
      tool: 'cve-search',
      target: q,
      startedAt,
      status: 'error',
      summary: `NVD API request failed: ${err.message}`,
      findings: [],
      source: 'NVD API v2'
    });
  }

  if (!resp.ok) {
    return buildResult({
      tool: 'cve-search',
      target: q,
      startedAt,
      status: 'error',
      summary: resp.status === 403 ? 'target blocked the request (HTTP 403)' : `NVD API returned HTTP ${resp.status}.`,
      findings: [],
      source: 'NVD API v2'
    });
  }

  const data = JSON.parse(resp.text);
  const vulns = (data.vulnerabilities || [])
    .slice()
    .sort((a, b) => new Date(b.cve?.published || 0) - new Date(a.cve?.published || 0))
    .slice(0, 15);

  const findings = vulns.map((item) => {
    const cve = item.cve || {};
    const desc = (cve.descriptions || []).find((d) => d.lang === 'en')?.value || 'No description';
    const { score, sev } = extractCvss(cve.metrics);
    const normSev = String(sev || 'info').toLowerCase();
    const published = cve.published ? String(cve.published).slice(0, 10) : 'unknown';
    return {
      severity: ['critical', 'high', 'medium', 'low'].includes(normSev) ? normSev : 'info',
      title: `${cve.id} — CVSS ${score} (${published})`,
      detail: desc.slice(0, 260),
      evidence: cve.id
    };
  });

  return buildResult({
    tool: 'cve-search',
    target: q,
    startedAt,
    status: 'ok',
    summary: findings.length > 0
      ? `Found ${findings.length} newest CVE(s) matching "${q}".`
      : `No CVEs found matching "${q}".`,
    findings,
    source: 'NVD API v2'
  });
}

module.exports = { runHttpInspector, runCveSearch };
