const dns = require('dns').promises;
const { buildResult } = require('../utils/result');
const { extractDomain, assertHostnameResolvesPublic, isPrivateIp } = require('../utils/ssrf');
const { safeFetch, fetchPublicApi } = require('../utils/http');

/**
 * Simple concurrency pool for async tasks.
 */
async function mapWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let idx = 0;
  async function next() {
    while (idx < items.length) {
      const current = idx++;
      results[current] = await worker(items[current], current);
    }
  }
  const workers = Array.from({ length: Math.min(limit, items.length) }, () => next());
  await Promise.all(workers);
  return results;
}

const SUBDOMAIN_WORDLIST = [
  'www', 'mail', 'api', 'dev', 'staging', 'test', 'admin', 'portal', 'blog', 'shop',
  'app', 'cdn', 'static', 'assets', 'auth', 'login', 'sso', 'vpn', 'remote', 'webmail',
  'testphp', 'demo', 'docs', 'status', 'support', 'm', 'mobile', 'beta', 'alpha', 'v1', 'v2',
  'ns1', 'ns2', 'mx', 'smtp', 'imap', 'pop', 'ftp', 'git', 'gitlab', 'jenkins',
  'grafana', 'kibana', 'monitor', 'metrics', 'dashboard', 'panel', 'cpanel', 'db', 'sql',
  'internal', 'intranet', 'corp', 'ext', 'old', 'new', 'legacy', 'secure', 'pay', 'billing',
  'checkout', 'store', 'media', 'img', 'files', 'upload', 'download', 'ws', 'graphql', 'rest',
  'crm', 'erp', 'hr', 'wiki', 'kb', 'forum', 'stage', 'qa', 'uat', 'sandbox'
];

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function dnsFallbackSubdomains(domain) {
  const found = [];
  await mapWithConcurrency(SUBDOMAIN_WORDLIST, 10, async (word) => {
    const host = `${word}.${domain}`;
    try {
      const ips = await dns.resolve4(host);
      if (ips && ips.length > 0) {
        found.push(host);
        return;
      }
    } catch {
      // try CNAME
    }
    try {
      const cnames = await dns.resolveCname(host);
      if (cnames && cnames.length > 0) found.push(host);
    } catch {
      // not found
    }
  });
  return Array.from(new Set(found)).sort();
}

/**
 * 1. Subdomain Finder (PASSIVE) — crt.sh Certificate Transparency with 3 retries (including empty replies) + DNS fallback
 */
async function runSubdomainFinder({ target }) {
  const startedAt = new Date().toISOString();
  const domain = extractDomain(target);
  const url = `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`;

  const backoffs = [1000, 2000, 4000];
  let subdomains = [];
  let crtError = null;

  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const r = await fetchPublicApi(url, 30000);
      if (!r.ok) {
        crtError = r.status === 403 ? 'target blocked the request (HTTP 403)' : `HTTP ${r.status}`;
        if (r.status < 500 && r.status !== 429) break;
      } else if (!r.text || !r.text.trim()) {
        crtError = 'empty response';
      } else {
        let entries;
        try {
          entries = JSON.parse(r.text);
        } catch {
          crtError = 'invalid JSON';
          entries = null;
        }

        if (Array.isArray(entries) && entries.length > 0) {
          const subSet = new Set();
          for (const row of entries) {
            const names = String(row.name_value || '').split(/\r?\n/);
            for (let name of names) {
              name = name.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
              if (!name) continue;
              if (name === domain || name.endsWith(`.${domain}`)) {
                subSet.add(name);
              }
            }
          }
          const parsed = Array.from(subSet).sort();
          if (parsed.length > 0) {
            subdomains = parsed;
            crtError = null;
            break;
          }
          crtError = 'empty result set';
        } else if (entries !== null) {
          crtError = 'empty array / zero rows';
        }
      }
    } catch (err) {
      crtError = err.message || 'timeout/network error';
    }

    if (attempt < 2) {
      await sleep(backoffs[attempt]);
    }
  }

  if (subdomains.length === 0) {
    const fallbackSubs = await dnsFallbackSubdomains(domain);
    const reason = `crt.sh unavailable after retries (${crtError || 'empty response'})`;
    if (fallbackSubs.length === 0) {
      return buildResult({
        tool: 'subdomain-finder',
        target: domain,
        startedAt,
        status: 'error',
        summary: `crt.sh unavailable after retries (${crtError || 'empty response'}); DNS wordlist fallback found no subdomains.`,
        findings: [],
        source: 'crt.sh (unavailable) + DNS wordlist fallback',
        meta: { count: 0, subdomains: [], fallbackUsed: true, crtError }
      });
    }

    const findings = fallbackSubs.map((sub) => ({
      severity: 'info',
      title: sub,
      detail: `Resolved via DNS wordlist fallback (${reason})`,
      evidence: `DNS ${sub}`
    }));

    return buildResult({
      tool: 'subdomain-finder',
      target: domain,
      startedAt,
      status: 'partial',
      summary: `Found ${fallbackSubs.length} subdomain(s) from DNS wordlist fallback, crt.sh was unavailable (${crtError}).`,
      findings,
      source: 'from DNS wordlist fallback, crt.sh was unavailable',
      meta: { count: fallbackSubs.length, subdomains: fallbackSubs, fallbackUsed: true, crtError }
    });
  }

  const findings = subdomains.map((sub) => ({
    severity: 'info',
    title: sub,
    detail: 'Discovered in Certificate Transparency logs',
    evidence: `crt.sh %.${domain}`
  }));

  return buildResult({
    tool: 'subdomain-finder',
    target: domain,
    startedAt,
    status: 'ok',
    summary: `${subdomains.length} subdomain(s) found in Certificate Transparency.`,
    findings,
    source: 'crt.sh',
    meta: { count: subdomains.length, subdomains }
  });
}

/**
 * 2. Live Host Probe (ACTIVE) — HTTP/HTTPS probe in Node.js
 */
async function runLiveHostProbe({ target }) {
  const startedAt = new Date().toISOString();
  const rawItems = String(target || '')
    .split(/[\r\n,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  if (rawItems.length === 0) {
    throw new Error('At least one host or domain is required.');
  }

  const uniqueHosts = Array.from(new Set(rawItems.map((item) => extractDomain(item)))).slice(0, 50);

  const probeOne = async (host) => {
    const errors = [];
    for (const scheme of ['http', 'https']) {
      try {
        const res = await safeFetch(`${scheme}://${host}`, { method: 'GET' });
        const titleMatch = res.body.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
        const title = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim().slice(0, 120) : '';
        return {
          host,
          alive: true,
          url: res.finalUrl,
          scheme,
          status: res.status,
          title: title || '(no title)',
          server: res.headers['server'] || '-',
          contentLength: res.headers['content-length'] ? Number(res.headers['content-length']) : res.byteLength,
          redirectChain: res.redirectChain,
          responseTimeMs: res.elapsedMs
        };
      } catch (err) {
        if (err.message && err.message.includes('SSRF policy')) {
          return { host, alive: false, error: err.message };
        }
        errors.push(`${scheme}: ${err.message}`);
      }
    }
    return { host, alive: false, error: errors.join(' | ') || 'connection failed / host unreachable' };
  };

  const results = await mapWithConcurrency(uniqueHosts, 5, probeOne);
  const live = results.filter((r) => r.alive);

  const findings = results.map((r) => {
    if (!r.alive) {
      return {
        severity: 'low',
        title: r.host,
        detail: r.error || 'No HTTP/HTTPS response',
        evidence: 'offline'
      };
    }
    return {
      severity: 'info',
      title: `${r.url} [${r.status}]`,
      detail: `Title: ${r.title} | Server: ${r.server} | Size: ${r.contentLength}B | ${r.responseTimeMs}ms`,
      evidence: r.redirectChain.length > 0 ? `Redirects: ${r.redirectChain.map((c) => `${c.status}->${c.to}`).join(' ')}` : 'Direct'
    };
  });

  return buildResult({
    tool: 'live-host-probe',
    target: uniqueHosts.length === 1 ? uniqueHosts[0] : `${uniqueHosts.length} hosts`,
    startedAt,
    status: 'ok',
    summary: `Probed ${uniqueHosts.length} host(s): ${live.length} live, ${uniqueHosts.length - live.length} unreachable.`,
    findings,
    source: 'live probe',
    meta: { total: uniqueHosts.length, liveCount: live.length, hosts: results }
  });
}

/**
 * 3. DNS Records (PASSIVE) — Node dns.promises
 */
async function runDnsRecords({ target }) {
  const startedAt = new Date().toISOString();
  const domain = extractDomain(target);

  const queries = {
    A: () => dns.resolve4(domain),
    AAAA: () => dns.resolve6(domain),
    CNAME: () => dns.resolveCname(domain),
    MX: () => dns.resolveMx(domain),
    TXT: () => dns.resolveTxt(domain),
    NS: () => dns.resolveNs(domain),
    SOA: () => dns.resolveSoa(domain)
  };

  const records = {};
  const findings = [];

  await Promise.all(
    Object.entries(queries).map(async ([type, fn]) => {
      try {
        const res = await fn();
        records[type] = res;
        if (type === 'SOA' && res) {
          findings.push({
            severity: 'info',
            title: `SOA ${res.nsname}`,
            detail: `Hostmaster: ${res.hostmaster} | Serial: ${res.serial} | Refresh: ${res.refresh}s`,
            evidence: JSON.stringify(res)
          });
        } else if (Array.isArray(res)) {
          for (const item of res) {
            const val =
              type === 'MX'
                ? `${item.exchange} (priority ${item.priority})`
                : type === 'TXT'
                  ? item.join('')
                  : String(item);
            findings.push({
              severity: 'info',
              title: `${type}: ${val}`,
              detail: `${type} record for ${domain}`,
              evidence: val
            });
          }
        }
      } catch {
        records[type] = [];
      }
    })
  );

  return buildResult({
    tool: 'dns-records',
    target: domain,
    startedAt,
    status: 'ok',
    summary: findings.length > 0
      ? `Retrieved ${findings.length} DNS record(s) for ${domain}.`
      : `No DNS records found for ${domain}.`,
    findings,
    source: 'Node DNS resolver',
    meta: { records }
  });
}

const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au',
  'co.ma', 'net.ma', 'org.ma', 'ac.ma', 'gov.ma', 'co.jp', 'ne.jp', 'or.jp',
  'com.br', 'com.tr', 'co.in', 'com.cn', 'com.mx', 'co.za'
]);

function toRegistrableDomain(hostname) {
  const parts = hostname.split('.').filter(Boolean);
  if (parts.length <= 2) return hostname;
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

/**
 * 4. WHOIS / RDAP (PASSIVE) — rdap.org
 */
async function runWhoisRdap({ target }) {
  const startedAt = new Date().toISOString();
  const originalDomain = extractDomain(target);
  const queriedDomain = toRegistrableDomain(originalDomain);
  const url = `https://rdap.org/domain/${encodeURIComponent(queriedDomain)}`;

  let resp;
  try {
    resp = await fetchPublicApi(url, 30000, {
      'User-Agent': 'BountyBox/1.0',
      Accept: 'application/rdap+json, application/json'
    });
  } catch (err) {
    return buildResult({
      tool: 'whois-rdap',
      target: originalDomain,
      startedAt,
      status: 'error',
      summary: `RDAP request failed for ${queriedDomain}: ${err.message}`,
      findings: [],
      source: 'rdap.org'
    });
  }
  if (!resp.ok) {
    return buildResult({
      tool: 'whois-rdap',
      target: originalDomain,
      startedAt,
      status: resp.status === 404 ? 'ok' : 'error',
      summary: resp.status === 404
        ? `No RDAP record found for ${queriedDomain} (input: ${originalDomain}).`
        : resp.status === 403
          ? 'target blocked the request (HTTP 403)'
          : `RDAP API returned HTTP ${resp.status}.`,
      findings: [],
      source: 'rdap.org'
    });
  }

  let data;
  try {
    data = JSON.parse(resp.text);
  } catch {
    return buildResult({
      tool: 'whois-rdap',
      target: domain,
      startedAt,
      status: 'error',
      summary: 'RDAP API returned invalid JSON.',
      findings: [],
      source: 'rdap.org'
    });
  }

  const events = {};
  for (const ev of data.events || []) {
    if (ev.eventAction && ev.eventDate) {
      events[ev.eventAction] = ev.eventDate;
    }
  }

  const nameservers = (data.nameservers || []).map((ns) => ns.ldhName).filter(Boolean);
  let registrar = 'Unknown';
  let abuseContact = 'Not listed';

  for (const ent of data.entities || []) {
    const roles = ent.roles || [];
    const vcard = ent.vcardArray?.[1] || [];
    const fnEntry = vcard.find((v) => v[0] === 'fn');
    const emailEntry = vcard.find((v) => v[0] === 'email');
    if (roles.includes('registrar') && fnEntry?.[3]) {
      registrar = fnEntry[3];
    }
    if (roles.includes('abuse') && emailEntry?.[3]) {
      abuseContact = emailEntry[3];
    }
    for (const subEnt of ent.entities || []) {
      const subRoles = subEnt.roles || [];
      const subVcard = subEnt.vcardArray?.[1] || [];
      const subEmail = subVcard.find((v) => v[0] === 'email');
      if (subRoles.includes('abuse') && subEmail?.[3]) {
        abuseContact = subEmail[3];
      }
    }
  }

  const findings = [
    { severity: 'info', title: `Queried Domain: ${queriedDomain}`, detail: `Original input: ${originalDomain}`, evidence: queriedDomain },
    { severity: 'info', title: `Registrar: ${registrar}`, detail: 'Domain registrar from RDAP', evidence: registrar },
    { severity: 'info', title: `Created: ${events.registration || 'Unknown'}`, detail: 'Registration date', evidence: events.registration || '-' },
    { severity: 'info', title: `Expires: ${events.expiration || 'Unknown'}`, detail: 'Expiration date', evidence: events.expiration || '-' },
    { severity: 'info', title: `Abuse Contact: ${abuseContact}`, detail: 'Abuse email contact', evidence: abuseContact },
    { severity: 'info', title: `Nameservers (${nameservers.length})`, detail: nameservers.join(', ') || 'None listed', evidence: nameservers.join(', ') || '-' }
  ];

  return buildResult({
    tool: 'whois-rdap',
    target: originalDomain,
    startedAt,
    status: 'ok',
    summary: `RDAP record loaded for ${queriedDomain} (input: ${originalDomain}, Registrar: ${registrar}).`,
    findings,
    source: 'rdap.org',
    meta: { originalInput: originalDomain, queriedDomain, registrar, events, nameservers, abuseContact, status: data.status || [] }
  });
}

/**
 * 5. IP & ASN Info (PASSIVE) — DNS + ipwho.is
 */
async function runIpAsn({ target }) {
  const startedAt = new Date().toISOString();
  const domain = extractDomain(target);
  const ips = await assertHostnameResolvesPublic(domain);
  const primaryIp = ips[0];

  if (isPrivateIp(primaryIp)) {
    throw new Error(`Resolved IP ${primaryIp} is blocked by SSRF policy.`);
  }

  const resp = await fetchPublicApi(`https://ipwho.is/${encodeURIComponent(primaryIp)}`, 10000);
  if (!resp.ok) {
    return buildResult({
      tool: 'ip-asn',
      target: domain,
      startedAt,
      status: 'error',
      summary: `ipwho.is returned HTTP ${resp.status}.`,
      findings: [],
      source: 'ipwho.is'
    });
  }

  const data = JSON.parse(resp.text);
  if (data.success === false) {
    return buildResult({
      tool: 'ip-asn',
      target: domain,
      startedAt,
      status: 'error',
      summary: data.message || 'ipwho.is lookup failed.',
      findings: [],
      source: 'ipwho.is'
    });
  }

  const asn = data.connection?.asn ? `AS${data.connection.asn}` : 'Unknown';
  const org = data.connection?.org || data.connection?.isp || 'Unknown';
  const country = data.country ? `${data.country} (${data.country_code || ''})` : 'Unknown';

  const findings = [
    { severity: 'info', title: `IP: ${primaryIp}`, detail: `All resolved IPs: ${ips.join(', ')}`, evidence: primaryIp },
    { severity: 'info', title: `ASN: ${asn}`, detail: `Organization: ${org}`, evidence: `${asn} - ${org}` },
    { severity: 'info', title: `Location: ${country}`, detail: `City: ${data.city || '-'} | Region: ${data.region || '-'}`, evidence: country }
  ];

  return buildResult({
    tool: 'ip-asn',
    target: domain,
    startedAt,
    status: 'ok',
    summary: `${domain} resolves to ${primaryIp} (${asn}, ${org}, ${country}).`,
    findings,
    source: 'ipwho.is',
    meta: { ips, asn, org, country, city: data.city || null }
  });
}

/**
 * 6. Tech Detect (ACTIVE) — built-in fingerprint table
 */
const TECH_FINGERPRINTS = [
  { name: 'Cloudflare', category: 'CDN / WAF', headers: { server: /cloudflare/i, 'cf-ray': /.+/ }, cookies: [/__cf_bm/i, /cf_clearance/i] },
  { name: 'nginx', category: 'Web Server', headers: { server: /nginx/i } },
  { name: 'Apache', category: 'Web Server', headers: { server: /apache/i } },
  { name: 'Microsoft IIS', category: 'Web Server', headers: { server: /microsoft-iis/i } },
  { name: 'Express', category: 'Framework', headers: { 'x-powered-by': /express/i } },
  { name: 'PHP', category: 'Language', headers: { 'x-powered-by': /php/i }, cookies: [/PHPSESSID/i] },
  { name: 'ASP.NET', category: 'Framework', headers: { 'x-powered-by': /asp\.net/i, 'x-aspnet-version': /.+/ }, cookies: [/ASP\.NET_SessionId/i] },
  { name: 'WordPress', category: 'CMS', html: [/wp-content\//i, /wp-includes\//i], meta: [/wordpress/i] },
  { name: 'Laravel', category: 'Framework', cookies: [/laravel_session/i, /XSRF-TOKEN/i] },
  { name: 'Next.js', category: 'Framework', headers: { 'x-powered-by': /next\.js/i }, html: [/__NEXT_DATA__/i, /_next\/static/i] },
  { name: 'Nuxt.js', category: 'Framework', html: [/__NUXT__/i, /_nuxt\//i] },
  { name: 'React', category: 'Frontend', html: [/data-reactroot/i, /react-dom/i, /_reactListening/i] },
  { name: 'Vue.js', category: 'Frontend', html: [/data-v-[a-f0-9]+/i, /vue(\.min)?\.js/i] },
  { name: 'Angular', category: 'Frontend', html: [/ng-version=/i, /ng-app=/i] },
  { name: 'Shopify', category: 'Ecommerce', headers: { 'x-shopid': /.+/ }, html: [/cdn\.shopify\.com/i] },
  { name: 'jQuery', category: 'Library', html: [/jquery([.-]\d+\.\d+\.\d+)?(\.min)?\.js/i] },
  { name: 'Bootstrap', category: 'UI Framework', html: [/bootstrap(\.min)?\.(css|js)/i] },
  { name: 'Tailwind CSS', category: 'UI Framework', html: [/tailwindcss/i] },
  { name: 'Google Tag Manager', category: 'Analytics', html: [/googletagmanager\.com\/gtm\.js/i] },
  { name: 'Vercel', category: 'Hosting', headers: { server: /vercel/i, 'x-vercel-id': /.+/ } },
  { name: 'Netlify', category: 'Hosting', headers: { server: /netlify/i, 'x-nf-request-id': /.+/ } }
];

async function runTechDetect({ target }) {
  const startedAt = new Date().toISOString();
  const res = await safeFetch(target, { method: 'GET' });
  const cookieHeader = res.setCookies.join('; ');
  const metaMatches = res.body.match(/<meta[^>]+name=["']generator["'][^>]*>/gi) || [];
  const metaText = metaMatches.join(' ');

  const detected = [];
  for (const fp of TECH_FINGERPRINTS) {
    const signals = [];
    if (fp.headers) {
      for (const [h, rx] of Object.entries(fp.headers)) {
        if (res.headers[h] && rx.test(res.headers[h])) {
          signals.push(`header:${h}=${res.headers[h]}`);
        }
      }
    }
    if (fp.cookies) {
      for (const rx of fp.cookies) {
        if (rx.test(cookieHeader)) signals.push(`cookie:${rx.source}`);
      }
    }
    if (fp.meta) {
      for (const rx of fp.meta) {
        if (rx.test(metaText)) signals.push('meta:generator');
      }
    }
    if (fp.html) {
      for (const rx of fp.html) {
        if (rx.test(res.body)) signals.push(`html:${rx.source}`);
      }
    }
    if (signals.length > 0) {
      detected.push({ name: fp.name, category: fp.category, signals });
    }
  }

  const findings = detected.map((d) => ({
    severity: 'info',
    title: `${d.name} (${d.category})`,
    detail: `Matched signals: ${d.signals.join(', ')}`,
    evidence: d.signals[0]
  }));

  return buildResult({
    tool: 'tech-detect',
    target: res.finalUrl,
    startedAt,
    status: 'ok',
    summary: detected.length > 0
      ? `Detected ${detected.length} technology signature(s) on ${res.finalUrl}.`
      : `No known technology signatures matched on ${res.finalUrl}.`,
    findings,
    source: 'live probe (built-in fingerprints)',
    meta: { status: res.status, technologies: detected }
  });
}

/**
 * 7. Wayback URLs (PASSIVE) — archive.org CDX API
 */
async function runWaybackUrls({ target, extension = '', keyword = '' }) {
  const startedAt = new Date().toISOString();
  const domain = extractDomain(target);
  const url = `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}/*&output=json&fl=original,statuscode,mimetype,timestamp&limit=200`;

  let resp;
  try {
    resp = await fetchPublicApi(url, 30000);
  } catch (err) {
    return buildResult({
      tool: 'wayback-urls',
      target: domain,
      startedAt,
      status: 'error',
      summary: `archive.org request failed: ${err.message}`,
      findings: [],
      source: 'archive.org'
    });
  }
  if (!resp.ok) {
    return buildResult({
      tool: 'wayback-urls',
      target: domain,
      startedAt,
      status: 'error',
      summary: resp.status === 403
        ? 'target blocked the request (HTTP 403)'
        : `archive.org CDX API returned HTTP ${resp.status}.`,
      findings: [],
      source: 'archive.org'
    });
  }

  let rows;
  try {
    rows = JSON.parse(resp.text);
  } catch {
    return buildResult({
      tool: 'wayback-urls',
      target: domain,
      startedAt,
      status: 'error',
      summary: 'archive.org returned non-JSON output.',
      findings: [],
      source: 'archive.org'
    });
  }

  if (!Array.isArray(rows) || rows.length <= 1) {
    return buildResult({
      tool: 'wayback-urls',
      target: domain,
      startedAt,
      status: 'ok',
      summary: 'No archived URLs found for this domain.',
      findings: [],
      source: 'archive.org',
      meta: { count: 0, urls: [] }
    });
  }

  const extFilter = String(extension || '').trim().toLowerCase().replace(/^\./, '');
  const kwFilter = String(keyword || '').trim().toLowerCase();

  const items = [];
  for (let i = 1; i < rows.length; i++) {
    const [original, statuscode, mimetype, timestamp] = rows[i];
    if (!original) continue;
    if (extFilter) {
      const pathOnly = original.split('?')[0].toLowerCase();
      if (!pathOnly.endsWith(`.${extFilter}`)) continue;
    }
    if (kwFilter && !original.toLowerCase().includes(kwFilter)) {
      continue;
    }
    items.push({ url: original, statuscode, mimetype, timestamp });
  }

  if (items.length === 0) {
    return buildResult({
      tool: 'wayback-urls',
      target: domain,
      startedAt,
      status: 'ok',
      summary: 'No matching archived URLs found in Wayback Machine for this domain.',
      findings: [],
      source: 'archive.org',
      meta: { count: 0, urls: [] }
    });
  }

  const findings = items.map((item) => ({
    severity: 'info',
    title: item.url,
    detail: `HTTP ${item.statuscode} | ${item.mimetype} | Archived: ${item.timestamp}`,
    evidence: item.url
  }));

  return buildResult({
    tool: 'wayback-urls',
    target: domain,
    startedAt,
    status: 'ok',
    summary: `Found ${items.length} archived URL(s) from Wayback Machine.`,
    findings,
    source: 'archive.org',
    meta: { count: items.length, urls: items.map((i) => i.url) }
  });
}

/**
 * 8. JS Secrets Finder (ACTIVE) — NEVER displays matched secret values!
 */
const SECRET_PATTERNS = [
  { type: 'AWS Access Key ID', severity: 'critical', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { type: 'Private Key Header', severity: 'critical', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/ },
  { type: 'GitHub Token', severity: 'critical', regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/ },
  { type: 'Slack Token', severity: 'high', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ },
  { type: 'Stripe Secret Key', severity: 'critical', regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/ },
  { type: 'Google API Key', severity: 'high', regex: /\bAIza[0-9A-Za-z\-_]{35}\b/ },
  { type: 'JWT Token Literal', severity: 'medium', regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { type: 'Hardcoded API Key / Secret / Password Assignment', severity: 'high', regex: /\b(api[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|secret[_-]?key|password|passwd)\b\s*[:=]\s*['"][^'"\s]{8,}['"]/i }
];

const ENDPOINT_REGEX = /['"`](\/(?:api|v[0-9]+|graphql|auth|admin|internal|oauth|user|account)[a-zA-Z0-9_\-/{}.?=&]*)['"`]/g;

async function runJsSecretsFinder({ target }) {
  const startedAt = new Date().toISOString();
  const pageRes = await safeFetch(target, { method: 'GET' });
  const baseUrl = pageRes.finalUrl;

  const scriptSrcs = new Set();
  const scriptTagRx = /<script[^>]+src=["']([^"']+)["']/gi;
  let m;
  while ((m = scriptTagRx.exec(pageRes.body)) !== null) {
    try {
      const resolved = new URL(m[1], baseUrl).toString();
      if (resolved.startsWith('http://') || resolved.startsWith('https://')) {
        scriptSrcs.add(resolved);
      }
    } catch {
      // ignore invalid script src
    }
  }

  const jsUrls = Array.from(scriptSrcs).slice(0, 15);
  const findings = [];
  const endpoints = new Set();

  // Also scan inline scripts in HTML
  const sourcesToScan = [{ url: baseUrl, body: pageRes.body }];

  const fetchedScripts = await mapWithConcurrency(jsUrls, 4, async (jsUrl) => {
    try {
      const r = await safeFetch(jsUrl, { method: 'GET' });
      return { url: r.finalUrl, body: r.body };
    } catch {
      return null;
    }
  });

  for (const item of fetchedScripts) {
    if (item) sourcesToScan.push(item);
  }

  for (const src of sourcesToScan) {
    const lines = src.body.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;

      for (const pat of SECRET_PATTERNS) {
        if (pat.regex.test(line)) {
          // SAFETY RULE: Never include the matched secret value! Only file, line, and type.
          findings.push({
            severity: pat.severity,
            title: `Potential ${pat.type}`,
            detail: `File: ${src.url} | Line: ${lineNum} | Type: ${pat.type} (value redacted by policy)`,
            evidence: `${src.url}:${lineNum} [${pat.type}]`
          });
        }
      }

      let epMatch;
      ENDPOINT_REGEX.lastIndex = 0;
      while ((epMatch = ENDPOINT_REGEX.exec(line)) !== null) {
        endpoints.add(epMatch[1]);
      }
    }
  }

  for (const ep of Array.from(endpoints).slice(0, 50)) {
    findings.push({
      severity: 'info',
      title: `Endpoint: ${ep}`,
      detail: 'Hidden or API endpoint referenced in client-side JS/HTML',
      evidence: ep
    });
  }

  return buildResult({
    tool: 'js-secrets-finder',
    target: baseUrl,
    startedAt,
    status: 'ok',
    summary: `Scanned ${sourcesToScan.length} source(s): ${findings.filter((f) => f.severity !== 'info').length} potential secret pattern(s) (values redacted), ${endpoints.size} endpoint(s).`,
    findings,
    source: 'live probe (JS static scan)',
    meta: { scannedFiles: sourcesToScan.map((s) => s.url), endpointCount: endpoints.size }
  });
}

/**
 * 9. Subdomain Takeover Check (PASSIVE) — CNAME + built-in dangling-service table
 */
const TAKEOVER_FINGERPRINTS = [
  { service: 'GitHub Pages', cname: /\.github\.io\.?$/i },
  { service: 'Heroku', cname: /\.herokuapp\.com\.?$/i },
  { service: 'AWS S3', cname: /\.s3[.-].*\.amazonaws\.com\.?$/i },
  { service: 'Shopify', cname: /\.myshopify\.com\.?$/i },
  { service: 'Azure App Service / Cloud', cname: /\.(azurewebsites\.net|cloudapp\.net|trafficmanager\.net)\.?$/i },
  { service: 'Fastly', cname: /\.fastly\.net\.?$/i },
  { service: 'Pantheon', cname: /\.pantheonsite\.io\.?$/i },
  { service: 'Tumblr', cname: /\.tumblr\.com\.?$/i },
  { service: 'Ghost', cname: /\.ghost\.io\.?$/i },
  { service: 'Surge.sh', cname: /\.surge\.sh\.?$/i },
  { service: 'Bitbucket', cname: /\.bitbucket\.io\.?$/i },
  { service: 'Netlify', cname: /\.netlify\.(app|com)\.?$/i },
  { service: 'Zendesk', cname: /\.zendesk\.com\.?$/i }
];

async function runSubdomainTakeover({ target }) {
  const startedAt = new Date().toISOString();
  const rawItems = String(target || '')
    .split(/[\r\n,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  if (rawItems.length === 0) {
    throw new Error('At least one subdomain is required.');
  }

  const hosts = Array.from(new Set(rawItems.map((h) => extractDomain(h)))).slice(0, 50);

  const checks = await mapWithConcurrency(hosts, 5, async (host) => {
    try {
      const cnames = await dns.resolveCname(host);
      const matched = [];
      for (const cname of cnames) {
        for (const fp of TAKEOVER_FINGERPRINTS) {
          if (fp.cname.test(cname)) {
            matched.push({ cname, service: fp.service });
          }
        }
      }
      return { host, cnames, matched };
    } catch {
      return { host, cnames: [], matched: [] };
    }
  });

  const findings = [];
  for (const c of checks) {
    for (const m of c.matched) {
      findings.push({
        severity: 'high',
        title: `${c.host} -> ${m.cname} (${m.service})`,
        detail: `CNAME points to ${m.service}. Verify whether the external resource is unclaimed.`,
        evidence: `${c.host} CNAME ${m.cname}`
      });
    }
  }

  return buildResult({
    tool: 'subdomain-takeover',
    target: hosts.length === 1 ? hosts[0] : `${hosts.length} subdomains`,
    startedAt,
    status: 'ok',
    summary: findings.length > 0
      ? `Flagged ${findings.length} potential takeover CNAME fingerprint(s) across ${hosts.length} host(s).`
      : `Checked ${hosts.length} host(s): no known dangling-service CNAME fingerprints matched.`,
    findings,
    source: 'Node DNS CNAME + built-in fingerprints',
    meta: { checkedCount: hosts.length, flaggedCount: findings.length }
  });
}

/**
 * 10. GitHub Dork Builder (PASSIVE) — builds search links, does NOT scrape GitHub
 */
function runGitHubDorkBuilder({ target }) {
  const startedAt = new Date().toISOString();
  const domain = extractDomain(target);

  const templates = [
    { label: 'Passwords', query: `"${domain}" password` },
    { label: 'API Keys', query: `"${domain}" api_key` },
    { label: 'Secret Keys', query: `"${domain}" secret_key` },
    { label: 'Access Tokens', query: `"${domain}" access_token` },
    { label: '.env Files', query: `filename:.env "${domain}"` },
    { label: 'Config Files', query: `filename:config "${domain}"` },
    { label: 'AWS Keys', query: `"${domain}" AKIA` },
    { label: 'Private Keys', query: `"${domain}" "BEGIN RSA PRIVATE KEY"` },
    { label: 'Database URLs', query: `"${domain}" "mongodb://" OR "postgres://" OR "mysql://"` },
    { label: 'Internal / Staging URLs', query: `"${domain}" staging OR internal OR dev` }
  ];

  const dorks = templates.map((t) => ({
    label: t.label,
    query: t.query,
    url: `https://github.com/search?q=${encodeURIComponent(t.query)}&type=code`
  }));

  const findings = dorks.map((d) => ({
    severity: 'info',
    title: `${d.label}: ${d.query}`,
    detail: d.url,
    evidence: d.url
  }));

  return buildResult({
    tool: 'github-dork-builder',
    target: domain,
    startedAt,
    status: 'ok',
    summary: `Generated ${dorks.length} GitHub code-search dork links for ${domain} (no scraping performed).`,
    findings,
    source: 'github-dork-builder (local)',
    meta: { dorks }
  });
}

module.exports = {
  runSubdomainFinder,
  runLiveHostProbe,
  runDnsRecords,
  runWhoisRdap,
  runIpAsn,
  runTechDetect,
  runWaybackUrls,
  runJsSecretsFinder,
  runSubdomainTakeover,
  runGitHubDorkBuilder
};
