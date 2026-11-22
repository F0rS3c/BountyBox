const { buildResult } = require('../utils/result');
const { safeFetch } = require('../utils/http');
const { extractLinksAndForms } = require('../utils/discovery');

const COMMON_PATHS = [
  'admin', 'admin/', 'admin/login', 'administrator', 'login', 'logout', 'signin', 'signup', 'register',
  'dashboard', 'panel', 'cpanel', 'portal', 'user', 'users', 'account', 'profile', 'settings',
  'api', 'api/v1', 'api/v2', 'api/health', 'api/status', 'api/docs', 'api/swagger.json', 'graphql',
  'swagger', 'swagger-ui.html', 'swagger.json', 'openapi.json', 'docs', 'redoc',
  'robots.txt', 'sitemap.xml', 'sitemap_index.xml', 'security.txt', '.well-known/security.txt',
  '.env', '.env.local', '.env.prod', '.env.dev', '.git/config', '.git/HEAD', '.gitignore', '.htaccess', '.htpasswd',
  '.DS_Store', '.svn/entries', '.vscode/settings.json', 'package.json', 'package-lock.json', 'composer.json', 'composer.lock',
  'Gemfile', 'requirements.txt', 'Dockerfile', 'docker-compose.yml', 'Makefile', 'README.md',
  'backup', 'backup.zip', 'backup.tar.gz', 'backup.sql', 'db.sql', 'dump.sql', 'database.sql', 'site.zip',
  'config', 'config.php', 'config.json', 'config.yml', 'configuration.php', 'settings.php', 'wp-config.php', 'wp-config.php.bak',
  'wp-login.php', 'wp-admin', 'wp-content', 'wp-includes', 'xmlrpc.php', 'readme.html',
  'phpinfo.php', 'info.php', 'test.php', 'test', 'dev', 'staging', 'internal', 'private', 'secret',
  'uploads', 'upload', 'files', 'assets', 'static', 'media', 'images', 'img', 'js', 'css',
  'logs', 'log', 'error.log', 'access.log', 'debug.log', 'tmp', 'temp', 'cache',
  'server-status', 'server-info', 'status', 'health', 'healthz', 'ready', 'metrics', 'prometheus',
  'actuator', 'actuator/health', 'actuator/env', 'actuator/info', 'actuator/beans', 'actuator/mappings',
  'console', 'debug', 'trace', 'elmah.axd', 'web.config', 'crossdomain.xml', 'clientaccesspolicy.xml',
  'auth', 'oauth', 'oauth/token', 'sso', 'saml', 'jwt', 'token', 'session',
  'search', 'query', 'export', 'import', 'download', 'report', 'reports', 'billing', 'invoice', 'invoices',
  'orders', 'checkout', 'cart', 'payments', 'webhook', 'webhooks', 'callback', 'cron', 'jobs',
  'v1', 'v2', 'v3', 'beta', 'alpha', 'old', 'archive', 'bak', 'orig', 'copy',
  'cgi-bin', 'scripts', 'bin', 'lib', 'vendor', 'node_modules', 'storage', 'public', 'app',
  'mail', 'webmail', 'owa', 'vpn', 'remote', 'citrix', 'jenkins', 'gitlab', 'grafana', 'kibana',
  'phpmyadmin', 'pma', 'adminer.php', 'mysql', 'redis', 'elasticsearch', 'minio', 's3',
  'home', 'index.php', 'index.html', 'default.aspx', 'home.aspx', 'main', 'about', 'contact', 'support',
  'help', 'faq', 'terms', 'privacy', 'legal', 'careers', 'blog', 'news', 'feed', 'rss',
  'xml', 'json', 'csv', 'yaml', 'yml', 'sql', 'db', 'sqlite', 'data', 'store',
  'mobile', 'app.js', 'main.js', 'bundle.js', 'vendor.js', 'env.js', 'config.js', 'manifest.json',
  'service-worker.js', 'sw.js', 'favicon.ico', 'humans.txt', 'ads.txt', 'app-ads.txt'
].slice(0, 200);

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
 * 11. Robots & Sitemap (ACTIVE)
 */
async function runRobotsSitemap({ target }) {
  const startedAt = new Date().toISOString();
  const base = await safeFetch(target, { method: 'GET' });
  const origin = new URL(base.finalUrl).origin;

  const disallowed = [];
  const sitemaps = [];
  const sitemapUrls = [];

  try {
    const robots = await safeFetch(`${origin}/robots.txt`, { method: 'GET' });
    if (robots.status === 200) {
      for (const rawLine of robots.body.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (/^disallow:/i.test(line)) {
          const val = line.replace(/^disallow:\s*/i, '').trim();
          if (val) disallowed.push(val);
        } else if (/^sitemap:/i.test(line)) {
          const val = line.replace(/^sitemap:\s*/i, '').trim();
          if (val) sitemaps.push(val);
        }
      }
    }
  } catch {
    // ignore missing robots.txt
  }

  const smTargets = sitemaps.length > 0 ? sitemaps.slice(0, 3) : [`${origin}/sitemap.xml`];
  for (const smUrl of smTargets) {
    try {
      const sm = await safeFetch(smUrl, { method: 'GET' });
      if (sm.status === 200) {
        const locRx = /<loc>\s*([^<\s]+)\s*<\/loc>/gi;
        let m;
        while ((m = locRx.exec(sm.body)) !== null && sitemapUrls.length < 200) {
          sitemapUrls.push(m[1].trim());
        }
      }
    } catch {
      // ignore unreachable sitemap
    }
  }

  const findings = [];
  for (const d of disallowed) {
    findings.push({
      severity: 'info',
      title: `Disallow: ${d}`,
      detail: `${origin}/robots.txt`,
      evidence: d
    });
  }
  for (const u of sitemapUrls) {
    findings.push({
      severity: 'info',
      title: `Sitemap URL: ${u}`,
      detail: 'Extracted from sitemap XML',
      evidence: u
    });
  }

  return buildResult({
    tool: 'robots-sitemap',
    target: origin,
    startedAt,
    status: 'ok',
    summary: findings.length > 0
      ? `Found ${disallowed.length} disallowed path(s) and ${sitemapUrls.length} sitemap URL(s).`
      : `No robots.txt disallow rules or sitemap URLs found on ${origin}.`,
    findings,
    source: 'live probe (robots.txt & sitemap.xml)',
    meta: { disallowed, sitemaps, sitemapUrls }
  });
}

/**
 * 12. Endpoint Extractor (PASSIVE on supplied text/URLs, ACTIVE if crawl=true)
 */
async function runEndpointExtractor({ target, crawl = false }) {
  const startedAt = new Date().toISOString();
  let rawText = String(target || '');
  let source = 'supplied input (passive)';
  let parsedCount = 0;

  const paths = new Set();
  const params = new Set();

  if (crawl) {
    const page = await safeFetch(rawText.trim(), { method: 'GET' });
    rawText = page.body;
    source = 'live crawl';
    parsedCount = 1;
    const origin = new URL(page.finalUrl).origin;
    const ex = extractLinksAndForms(rawText, page.finalUrl, origin);
    for (const p of ex.allPaths) paths.add(p);
    for (const k of ex.allParams) params.add(k);
  }

  if (!crawl) {
    const tokens = rawText.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    parsedCount = tokens.length;
    for (const token of tokens) {
      const cleaned = token.replace(/^['"`]|['"`]$/g, '');
      if (/^https?:\/\//i.test(cleaned)) {
        try {
          const parsed = new URL(cleaned);
          paths.add(parsed.pathname);
          parsed.searchParams.forEach((_, k) => params.add(k));
        } catch {
          // ignore
        }
      } else if (cleaned.startsWith('/') && !cleaned.startsWith('//')) {
        const [p, qs] = cleaned.split('?');
        paths.add(p);
        if (qs) new URLSearchParams(qs).forEach((_, k) => params.add(k));
      }
    }
  } else {
    const urlRx = /https?:\/\/[^\s"'`<>()]+/gi;
    const pathRx = /['"`](\/[a-zA-Z0-9_\-./{}:?=&%]+)['"`]/g;
    let m;
    while ((m = urlRx.exec(rawText)) !== null) {
      try {
        const parsed = new URL(m[0]);
        paths.add(parsed.pathname);
        parsed.searchParams.forEach((_, k) => params.add(k));
      } catch {
        // ignore
      }
    }
    while ((m = pathRx.exec(rawText)) !== null) {
      const candidate = m[1];
      if (candidate.length > 1 && !candidate.startsWith('//')) {
        const [p, qs] = candidate.split('?');
        paths.add(p);
        if (qs) new URLSearchParams(qs).forEach((_, k) => params.add(k));
      }
    }
  }

  const byExt = {};
  for (const p of paths) {
    const seg = p.split('/').pop() || '';
    const dot = seg.lastIndexOf('.');
    const ext = dot > 0 ? seg.slice(dot + 1).toLowerCase() : 'none';
    byExt[ext] = (byExt[ext] || 0) + 1;
  }

  const findings = [];
  for (const p of Array.from(paths).sort().slice(0, 150)) {
    findings.push({
      severity: 'info',
      title: p,
      detail: 'Extracted endpoint/path',
      evidence: p
    });
  }
  for (const param of Array.from(params).sort()) {
    findings.push({
      severity: 'info',
      title: `Param: ?${param}=`,
      detail: 'Extracted query parameter',
      evidence: param
    });
  }

  return buildResult({
    tool: 'endpoint-extractor',
    target: crawl ? target : `Parsed ${parsedCount} URL(s)`,
    startedAt,
    status: 'ok',
    summary: `Parsed ${parsedCount} URL(s): extracted ${paths.size} unique path(s) and ${params.size} parameter(s).`,
    findings,
    source,
    meta: { parsedCount, pathCount: paths.size, paramCount: params.size, byExtension: byExt }
  });
}

/**
 * 13. Parameter Miner (PASSIVE)
 */
const GF_CATEGORIES = {
  'redirect/ssrf': ['url', 'redirect', 'next', 'return', 'returnto', 'dest', 'destination', 'goto', 'callback', 'continue', 'uri', 'target'],
  'sqli/idor': ['id', 'uid', 'user', 'user_id', 'account', 'order', 'item', 'pid', 'cat', 'category', 'sort', 'filter'],
  'xss/search': ['q', 's', 'search', 'query', 'keyword', 'msg', 'message', 'name', 'title', 'comment', 'lang'],
  'lfi/path': ['file', 'path', 'page', 'template', 'dir', 'folder', 'doc', 'include', 'view'],
  'auth/token': ['token', 'key', 'api_key', 'secret', 'code', 'state', 'auth', 'session']
};

function runParameterMiner({ target }) {
  const startedAt = new Date().toISOString();
  const lines = String(target || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const paramMap = new Map();

  for (const line of lines) {
    try {
      const normalized = /^https?:\/\//i.test(line) ? line : `https://example.com${line.startsWith('/') ? '' : '/'}${line}`;
      const u = new URL(normalized);
      u.searchParams.forEach((_, key) => {
        const k = key.trim();
        if (!k) return;
        if (!paramMap.has(k)) {
          paramMap.set(k, { name: k, count: 0, example: line });
        }
        paramMap.get(k).count += 1;
      });
    } catch {
      // ignore unparseable line
    }
  }

  const sorted = Array.from(paramMap.values()).sort((a, b) => b.count - a.count);
  const findings = sorted.map((p) => {
    const lower = p.name.toLowerCase();
    const cats = Object.entries(GF_CATEGORIES)
      .filter(([, keys]) => keys.includes(lower))
      .map(([cat]) => cat);
    return {
      severity: cats.length > 0 ? 'low' : 'info',
      title: `${p.name} (seen ${p.count}x)${cats.length ? ' [' + cats.join(', ') + ']' : ''}`,
      detail: `Example: ${p.example}`,
      evidence: p.name
    };
  });

  return buildResult({
    tool: 'parameter-miner',
    target: `${lines.length} URL(s)`,
    startedAt,
    status: 'ok',
    summary: findings.length > 0
      ? `Mined ${findings.length} unique parameter(s) from ${lines.length} URL(s).`
      : 'No query parameters found in the supplied URLs.',
    findings,
    source: 'parameter-miner (local)',
    meta: { uniqueParams: findings.length, totalUrls: lines.length }
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * 14. Directory Fuzz (ACTIVE, heavy) — built-in 200-path wordlist, max 3 concurrent, configurable delay + block detection
 */
async function runDirectoryFuzz({ target, delayMs = 150 }) {
  const startedAt = new Date().toISOString();
  const base = await safeFetch(target, { method: 'GET' });
  const origin = new URL(base.finalUrl).origin;
  const interesting = new Set([200, 301, 302, 403]);
  const parsedDelay = Math.max(0, Math.min(2000, Number(delayMs) || 150));

  const hits = [];
  let tested = 0;
  let consecutiveFailures = 0;
  let stoppedEarly = false;
  let nextIdx = 0;

  async function worker() {
    while (nextIdx < COMMON_PATHS.length && !stoppedEarly) {
      const i = nextIdx++;
      const p = COMMON_PATHS[i];
      const cleanPath = p.startsWith('/') ? p : `/${p}`;
      const fullUrl = `${origin}${cleanPath}`;

      if (parsedDelay > 0) {
        const jitter = Math.floor(Math.random() * 40);
        await sleep(parsedDelay + jitter);
      }
      if (stoppedEarly) break;

      try {
        const r = await safeFetch(fullUrl, { method: 'GET', maxRedirects: 0 });
        tested++;
        if (r.status === 429) {
          consecutiveFailures++;
          if (consecutiveFailures >= 5) {
            stoppedEarly = true;
          }
          continue;
        }
        consecutiveFailures = 0;
        if (interesting.has(r.status)) {
          hits.push({ path: cleanPath, url: fullUrl, status: r.status, size: r.byteLength });
        }
      } catch {
        tested++;
        consecutiveFailures++;
        if (consecutiveFailures >= 5) {
          stoppedEarly = true;
        }
      }
    }
  }

  await Promise.all(Array.from({ length: 3 }, () => worker()));

  const findings = hits.map((h) => ({
    severity: h.status === 200 && (h.path.includes('.env') || h.path.includes('.git') || h.path.includes('backup')) ? 'high' : 'info',
    title: `${h.path} [HTTP ${h.status}] (${h.size}B)`,
    detail: h.url,
    evidence: `${h.url} [${h.status}]`
  }));

  const summary = stoppedEarly
    ? `Target started blocking requests after ${tested} paths — results so far (${hits.length} hit(s)) are shown, re-run later or raise the delay.`
    : `Fuzzed ${tested} paths on ${origin} (${parsedDelay}ms delay, 3 concurrent): ${hits.length} interesting response(s) (200/301/302/403).`;

  return buildResult({
    tool: 'directory-fuzz',
    target: origin,
    startedAt,
    status: stoppedEarly ? 'partial' : 'ok',
    summary,
    findings,
    source: 'live probe (built-in 200-path wordlist)',
    meta: { tested, hits: hits.length, stoppedEarly, delayMs: parsedDelay }
  });
}

module.exports = {
  runRobotsSitemap,
  runEndpointExtractor,
  runParameterMiner,
  runDirectoryFuzz
};
