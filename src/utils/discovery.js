const { safeFetch } = require('./http');

async function mapWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let idx = 0;
  async function next() {
    while (idx < items.length) {
      const i = idx++;
      results[i] = await worker(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => next()));
  return results;
}

/**
 * Extracts same-origin parameterized URLs, same-origin page links, and HTML forms
 * from an HTML document. Shared by Endpoint Extractor and Vulnerability Scanner.
 */
function extractLinksAndForms(html, pageUrl, origin) {
  const paramUrls = new Map();
  const sameOriginPages = new Set();
  const forms = [];
  const allPaths = new Set();
  const allParams = new Set();

  const hrefRx = /<a[^>]+href=["']([^"'#]+)["']/gi;
  let m;
  while ((m = hrefRx.exec(html)) !== null) {
    try {
      const resolved = new URL(m[1], pageUrl);
      if (resolved.origin !== origin) continue;
      allPaths.add(resolved.pathname);
      if (resolved.search && Array.from(resolved.searchParams.keys()).length > 0) {
        resolved.searchParams.forEach((_, k) => allParams.add(k));
        paramUrls.set(resolved.origin + resolved.pathname + resolved.search, resolved.toString());
      } else if (!/\.(css|js|png|jpg|jpeg|gif|svg|ico|pdf|zip)$/i.test(resolved.pathname)) {
        sameOriginPages.add(resolved.toString());
      }
    } catch {
      // ignore invalid href
    }
  }

  const formRx = /<form([^>]*)>([\s\S]*?)<\/form>/gi;
  while ((m = formRx.exec(html)) !== null) {
    const attrs = m[1] || '';
    const inner = m[2] || '';
    const actionMatch = attrs.match(/action=["']([^"']*)["']/i);
    const methodMatch = attrs.match(/method=["']([^"']*)["']/i);
    const method = (methodMatch ? methodMatch[1] : 'GET').toUpperCase();
    let actionUrl;
    try {
      actionUrl = new URL(actionMatch ? actionMatch[1] : pageUrl, pageUrl);
      if (actionUrl.origin !== origin) continue;
    } catch {
      continue;
    }

    const inputNames = [];
    const inputRx = /<(?:input|textarea|select)[^>]+name=["']([^"']+)["'][^>]*>/gi;
    let im;
    while ((im = inputRx.exec(inner)) !== null) {
      if (im[1] && !inputNames.includes(im[1])) {
        inputNames.push(im[1]);
        allParams.add(im[1]);
      }
    }
    if (inputNames.length > 0) {
      allPaths.add(actionUrl.pathname);
      forms.push({ method: method === 'POST' ? 'POST' : 'GET', url: actionUrl.toString(), params: inputNames });
    }
  }

  return {
    paramUrls: Array.from(paramUrls.values()),
    sameOriginPages: Array.from(sameOriginPages),
    forms,
    allPaths: Array.from(allPaths),
    allParams: Array.from(allParams)
  };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Crawls the target homepage and linked same-origin pages (up to 2 hops, max 20 pages, polite 100ms delay),
 * returning discovered parameterized URLs/forms and crawl telemetry.
 */
async function discoverParameterizedTargets(baseUrl) {
  const parsedBase = new URL(baseUrl);
  const origin = parsedBase.origin;
  const targets = [];
  const seenKeys = new Set();
  const crawledPages = [];
  const visitedUrls = new Set();
  const paramNameSet = new Set();

  const addTarget = (t) => {
    const key = `${t.method}:${t.url}:${(t.params || []).join(',')}`;
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      targets.push(t);
      for (const p of t.params || []) paramNameSet.add(p);
    }
  };

  if (parsedBase.search && Array.from(parsedBase.searchParams.keys()).length > 0) {
    addTarget({ method: 'GET', url: parsedBase.toString(), params: Array.from(parsedBase.searchParams.keys()) });
  }

  const processPage = async (pageUrl) => {
    const norm = pageUrl.split('#')[0];
    if (visitedUrls.has(norm) || visitedUrls.size >= 20) return [];
    visitedUrls.add(norm);
    try {
      const page = await safeFetch(norm, { method: 'GET' });
      crawledPages.push(page.finalUrl);
      const ex = extractLinksAndForms(page.body, page.finalUrl, origin);
      for (const u of ex.paramUrls) {
        const p = new URL(u);
        addTarget({ method: 'GET', url: u, params: Array.from(p.searchParams.keys()) });
      }
      for (const f of ex.forms) addTarget(f);
      return ex.sameOriginPages;
    } catch {
      return [];
    }
  };

  // Hop 0: homepage
  const hop1Links = await processPage(baseUrl);

  // Hop 1: up to 10 links from homepage
  const hop2Candidates = [];
  await mapWithConcurrency(hop1Links.slice(0, 10), 2, async (link) => {
    await sleep(100);
    const more = await processPage(link);
    for (const l of more) hop2Candidates.push(l);
  });

  // Hop 2: remaining budget up to 20 total pages
  const remaining = hop2Candidates.filter((l) => !visitedUrls.has(l.split('#')[0])).slice(0, Math.max(0, 20 - visitedUrls.size));
  await mapWithConcurrency(remaining, 2, async (link) => {
    await sleep(100);
    await processPage(link);
  });

  return {
    targets: targets.slice(0, 25),
    crawledPages,
    discoveredParams: Array.from(paramNameSet).sort()
  };
}

module.exports = { mapWithConcurrency, extractLinksAndForms, discoverParameterizedTargets };
