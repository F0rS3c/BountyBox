const fs = require('fs');
const path = require('path');
const { safeFetch } = require('./http');
const { mapWithConcurrency, discoverParameterizedTargets } = require('./discovery');

const TEMPLATES_DIR = path.join(__dirname, '..', '..', 'templates');

function loadTemplates() {
  if (!fs.existsSync(TEMPLATES_DIR)) return [];
  const files = fs.readdirSync(TEMPLATES_DIR).filter((f) => f.endsWith('.json')).sort();
  const templates = [];
  for (const file of files) {
    try {
      const raw = fs.readFileSync(path.join(TEMPLATES_DIR, file), 'utf8');
      const tpl = JSON.parse(raw);
      if (tpl && tpl.id && tpl.name && Array.isArray(tpl.matchers)) {
        templates.push(tpl);
      }
    } catch {
      // skip malformed template
    }
  }
  return templates;
}

function evaluateMatcher(matcher, res) {
  const type = matcher.type;
  if (type === 'status') {
    const allowed = Array.isArray(matcher.values) ? matcher.values : [matcher.value];
    return allowed.includes(res.status);
  }
  if (type === 'body-includes') {
    return res.body.includes(String(matcher.value || ''));
  }
  if (type === 'body-regex') {
    const rx = new RegExp(matcher.pattern, matcher.flags || 'm');
    return rx.test(res.body);
  }
  if (type === 'header-missing') {
    const headerName = String(matcher.header || '').toLowerCase();
    return !res.headers[headerName];
  }
  if (type === 'header-regex') {
    const rx = new RegExp(matcher.pattern, matcher.flags || 'i');
    if (matcher.header) {
      const val = res.headers[String(matcher.header).toLowerCase()] || '';
      return rx.test(val);
    }
    const allHeaders = Object.entries(res.headers).map(([k, v]) => `${k}: ${v}`).join('\n');
    return rx.test(allHeaders);
  }
  return false;
}

function matchesTemplate(tpl, res) {
  if (Array.isArray(tpl.status) && !tpl.status.includes(res.status)) {
    return false;
  }
  const condition = tpl.condition === 'or' ? 'or' : 'and';
  return condition === 'or'
    ? tpl.matchers.some((m) => evaluateMatcher(m, res))
    : tpl.matchers.every((m) => evaluateMatcher(m, res));
}

async function runTemplateScan(baseUrl, templates) {
  const parsedBase = new URL(baseUrl);
  const origin = `${parsedBase.protocol}//${parsedBase.host}`;
  const findings = [];
  const outcomes = [];
  const checkedPaths = new Map();

  const staticTemplates = templates.filter((t) => !t.inject);
  const paramTemplates = templates.filter((t) => t.inject === 'params' || t.inject === 'boolean-diff');

  // 1. Static templates (deduplicated requests, max 5 concurrent)
  const uniqueRequests = [];
  for (const tpl of staticTemplates) {
    const reqPath = tpl.path || '/';
    const targetUrl = new URL(reqPath, origin).toString();
    const method = (tpl.method || 'GET').toUpperCase();
    const customHeaders = tpl.headers || {};
    const cacheKey = `${method} ${targetUrl} ${JSON.stringify(customHeaders)} ${tpl.followRedirects === false ? '0' : '5'}`;
    if (!checkedPaths.has(cacheKey)) {
      checkedPaths.set(cacheKey, null);
      uniqueRequests.push({ cacheKey, targetUrl, method, customHeaders, maxRedirects: tpl.followRedirects === false ? 0 : 5 });
    }
  }

  await mapWithConcurrency(uniqueRequests, 5, async (req) => {
    try {
      const res = await safeFetch(req.targetUrl, {
        method: req.method,
        headers: req.customHeaders,
        maxRedirects: req.maxRedirects
      });
      checkedPaths.set(req.cacheKey, { res, error: null });
    } catch (err) {
      checkedPaths.set(req.cacheKey, { res: null, error: err.message || 'Request failed' });
    }
  });

  for (const tpl of staticTemplates) {
    const reqPath = tpl.path || '/';
    const targetUrl = new URL(reqPath, origin).toString();
    const method = (tpl.method || 'GET').toUpperCase();
    const customHeaders = tpl.headers || {};
    const cacheKey = `${method} ${targetUrl} ${JSON.stringify(customHeaders)} ${tpl.followRedirects === false ? '0' : '5'}`;
    const entry = checkedPaths.get(cacheKey);

    if (!entry || entry.error || !entry.res) {
      const reason = entry?.error || 'Request failed';
      outcomes.push({ id: tpl.id, name: tpl.name, outcome: 'error', reason });
      findings.push({
        severity: 'low',
        title: `[${tpl.id}] Error: ${tpl.name}`,
        detail: `Template request failed at ${targetUrl}: ${reason}`,
        evidence: targetUrl
      });
      continue;
    }

    if (matchesTemplate(tpl, entry.res)) {
      outcomes.push({ id: tpl.id, name: tpl.name, outcome: 'matched', status: entry.res.status });
      findings.push({
        severity: tpl.severity || 'info',
        title: `[${tpl.id}] ${tpl.name}`,
        detail: `${tpl.description || ''} (Matched at ${targetUrl}, HTTP ${entry.res.status})`.trim(),
        evidence: `${targetUrl} [HTTP ${entry.res.status}]`
      });
    } else {
      outcomes.push({ id: tpl.id, name: tpl.name, outcome: 'not matched', status: entry.res.status });
    }
  }

  // 2. Target-agnostic parameterized templates (using shared discovery)
  let discovery = { targets: [], crawledPages: [], discoveredParams: [] };
  if (paramTemplates.length > 0) {
    discovery = await discoverParameterizedTargets(baseUrl);
    const discovered = discovery.targets;
    const crawledCount = discovery.crawledPages.length;
    for (const tpl of paramTemplates) {
      if (discovered.length === 0) {
        outcomes.push({
          id: tpl.id,
          name: tpl.name,
          outcome: 'not matched',
          reason: `No query parameters or forms discovered on target (crawled ${crawledCount} page(s), found 0 parameters)`
        });
        continue;
      }

      if (tpl.inject === 'boolean-diff') {
        const pairs = Array.isArray(tpl.pairs)
          ? tpl.pairs
          : [{ context: 'string', trueSuffix: "' AND '1'='1", falseSuffix: "' AND '1'='2" }];
        let matchedAny = false;
        let erroredAny = false;
        let lastError = null;

        for (const target of discovered) {
          for (const param of target.params.slice(0, 4)) {
            const origVal = target.method === 'GET' ? (new URL(target.url).searchParams.get(param) || '1') : '1';
            const sendProbe = async (pVal) => {
              if (target.method === 'POST') {
                const fb = new URLSearchParams();
                for (const p of target.params) fb.set(p, p === param ? pVal : 'test');
                return safeFetch(target.url, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: fb.toString() });
              }
              const u = new URL(target.url);
              u.searchParams.set(param, pVal);
              return safeFetch(u.toString(), { method: 'GET' });
            };

            let baseline = null;
            try {
              baseline = await sendProbe(origVal);
            } catch (err) {
              erroredAny = true;
              lastError = err.message || 'Request failed';
              continue;
            }

            for (const pair of pairs) {
              try {
                const resTrue = await sendProbe(`${origVal}${pair.trueSuffix}`);
                const resFalse = await sendProbe(`${origVal}${pair.falseSuffix}`);
                const trueMatchesBaseline = resTrue.status === baseline.status && Math.abs(resTrue.byteLength - baseline.byteLength) <= 80;
                const falseDiffers = resFalse.status !== resTrue.status || Math.abs(resTrue.byteLength - resFalse.byteLength) > 80;
                if (trueMatchesBaseline && falseDiffers) {
                  matchedAny = true;
                  findings.push({
                    severity: tpl.severity || 'high',
                    title: `[${tpl.id}] ${tpl.name} (${param} - ${pair.context})`,
                    detail: `${tpl.description} (Baseline ${baseline.status}/${baseline.byteLength}B, True ${resTrue.status}/${resTrue.byteLength}B vs False ${resFalse.status}/${resFalse.byteLength}B at ${target.url})`,
                    evidence: `${target.method} ${target.url} [${param}]`
                  });
                  break;
                }
              } catch (err) {
                erroredAny = true;
                lastError = err.message || 'Request failed';
              }
            }
          }
        }

        if (matchedAny) {
          outcomes.push({ id: tpl.id, name: tpl.name, outcome: 'matched' });
        } else if (erroredAny) {
          outcomes.push({ id: tpl.id, name: tpl.name, outcome: 'error', reason: lastError });
          findings.push({
            severity: 'low',
            title: `[${tpl.id}] Error: ${tpl.name}`,
            detail: `Boolean probe failed: ${lastError}`,
            evidence: baseUrl
          });
        } else {
          outcomes.push({ id: tpl.id, name: tpl.name, outcome: 'not matched' });
        }
        continue;
      }

      const payloads = Array.isArray(tpl.payloads)
        ? tpl.payloads.map(String)
        : [String(tpl.payload || '')];
      const isErrorProbe = tpl.id === 'sqli-error-param';
      let matchedAny = false;
      let erroredAny = false;
      let lastError = null;
      let lastDiag = null;

      for (const target of discovered) {
        for (const param of target.params.slice(0, 4)) {
          const origVal = target.method === 'GET' ? (new URL(target.url).searchParams.get(param) || '1') : '1';
          const sendParamRequest = async (val) => {
            if (target.method === 'POST') {
              const formBody = new URLSearchParams();
              for (const p of target.params) {
                formBody.set(p, p === param ? val : 'test');
              }
              const res = await safeFetch(target.url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: formBody.toString()
              });
              return { res, testedDesc: `POST ${target.url} [${param}]` };
            }
            const u = new URL(target.url);
            u.searchParams.set(param, val);
            const res = await safeFetch(u.toString(), { method: 'GET' });
            return { res, testedDesc: u.toString() };
          };

          let baseline = null;
          if (isErrorProbe) {
            try {
              baseline = (await sendParamRequest(origVal)).res;
            } catch {
              baseline = null;
            }
          }

          for (const pStr of payloads) {
            const testVal = pStr === "'" && origVal ? `${origVal}'` : pStr;
            try {
              const { res, testedDesc } = await sendParamRequest(testVal);
              const excerpt = res.body.replace(/\s+/g, ' ').trim().slice(0, 200);
              const lenDiff = baseline ? res.byteLength - baseline.byteLength : 0;
              lastDiag = `payload=${JSON.stringify(testVal)} on ${param} -> HTTP ${res.status}, ${res.byteLength}B (diff ${lenDiff >= 0 ? '+' : ''}${lenDiff}B vs baseline), excerpt="${excerpt}"`;

              const regexMatcher = tpl.matchers.find((m) => m.type === 'body-regex');
              let matchedSig = null;
              if (regexMatcher) {
                const rx = new RegExp(regexMatcher.pattern, regexMatcher.flags || 'i');
                const m = res.body.match(rx);
                if (m) matchedSig = m[0];
              }

              if (matchesTemplate(tpl, res)) {
                matchedAny = true;
                findings.push({
                  severity: tpl.severity || 'medium',
                  title: `[${tpl.id}] ${tpl.name} (${param})`,
                  detail: `${tpl.description} Matched signature: "${matchedSig || 'pattern'}" | ${lastDiag}`,
                  evidence: `${testedDesc} [HTTP ${res.status}]`
                });
              } else if (isErrorProbe && res.status === 500 && (!baseline || baseline.status !== 500)) {
                matchedAny = true;
                findings.push({
                  severity: 'medium',
                  title: `[${tpl.id}] Possible SQLi / Server Error HTTP 500 (${param})`,
                  detail: `Error payload triggered HTTP 500 (baseline HTTP ${baseline ? baseline.status : 'n/a'}). ${lastDiag}`,
                  evidence: `${testedDesc} [HTTP 500]`
                });
              }
            } catch (err) {
              erroredAny = true;
              lastError = err.message || 'Request failed';
            }
          }
        }
      }

      if (matchedAny) {
        outcomes.push({ id: tpl.id, name: tpl.name, outcome: 'matched', reason: lastDiag || undefined });
      } else if (erroredAny) {
        outcomes.push({ id: tpl.id, name: tpl.name, outcome: 'error', reason: lastError });
        findings.push({
          severity: 'low',
          title: `[${tpl.id}] Error: ${tpl.name}`,
          detail: `Parameter probe failed: ${lastError}`,
          evidence: baseUrl
        });
      } else {
        outcomes.push({
          id: tpl.id,
          name: tpl.name,
          outcome: 'not matched',
          reason: isErrorProbe
            ? `no database error text returned by the server (error output suppressed). Last probe: ${lastDiag || 'none'}`
            : undefined
        });
      }
    }
  }

  return {
    findings,
    outcomes,
    discovery: {
      crawledPages: discovery.crawledPages,
      discoveredParams: discovery.discoveredParams
    }
  };
}

module.exports = { loadTemplates, runTemplateScan };
