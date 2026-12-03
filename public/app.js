(function () {
  const HISTORY_KEY = 'bountybox_history_v1';
  let currentLang = 'en';
  let templateCount = 26;
  const lastResults = {};
  let lastFullReconResult = null;

  const widgetState = {
    encoder: { text: '', mode: 'b64e', output: '' },
    payloadFilter: '',
    cvss: { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' }
  };

  const ALL_TOOLS_CATALOG = [
    // Phase 1 — 01 Recon
    { num: '01', id: 'subdomain-finder', phase: '01', active: false, phaseReady: 1, name: 'Subdomain Finder', desc: 'Query crt.sh Certificate Transparency for %.target.com, dedupe & sort.', placeholder: 'example.com' },
    { num: '02', id: 'live-host-probe', phase: '01', active: true, phaseReady: 1, multiline: true, name: 'Live Host Probe', desc: 'Check HTTP/HTTPS status, title, server header, content length, redirects & latency.', placeholder: 'example.com\nwww.example.com' },
    { num: '03', id: 'dns-records', phase: '01', active: false, phaseReady: 1, name: 'DNS Records', desc: 'Resolve A, AAAA, CNAME, MX, TXT, NS, and SOA records using Node DNS.', placeholder: 'example.com' },
    { num: '04', id: 'whois-rdap', phase: '01', active: false, phaseReady: 1, name: 'WHOIS / RDAP', desc: 'Fetch registrar, registration/expiry dates, nameservers, and abuse contact via rdap.org.', placeholder: 'example.com' },
    { num: '05', id: 'ip-asn', phase: '01', active: false, phaseReady: 1, name: 'IP & ASN Info', desc: 'Resolve IP and query ASN, organization, and country via ipwho.is.', placeholder: 'example.com' },
    { num: '06', id: 'tech-detect', phase: '01', active: true, phaseReady: 1, name: 'Tech Detect', desc: 'Detect CMS, frameworks, servers, and CDNs from headers, meta tags, scripts & cookies.', placeholder: 'https://example.com' },
    { num: '07', id: 'wayback-urls', phase: '01', active: false, phaseReady: 1, waybackExtras: true, name: 'Wayback URLs', desc: 'Query archive.org CDX API for archived URLs, filterable by extension and keyword.', placeholder: 'example.com' },
    { num: '08', id: 'js-secrets-finder', phase: '01', active: true, phaseReady: 1, name: 'JS Secrets Finder', desc: 'Scan page & linked JS files for secret patterns (type + file + line only, never values) & endpoints.', placeholder: 'https://example.com' },
    { num: '09', id: 'subdomain-takeover', phase: '01', active: false, phaseReady: 1, multiline: true, name: 'Subdomain Takeover Check', desc: 'Check CNAMEs against dangling-service fingerprints (GitHub Pages, Heroku, S3, Azure, etc.).', placeholder: 'sub.example.com' },
    { num: '10', id: 'github-dork-builder', phase: '01', active: false, phaseReady: 1, name: 'GitHub Dork Builder', desc: 'Generate GitHub code-search dork links for a domain (does NOT scrape GitHub).', placeholder: 'example.com' },

    // Phase 2 — 02 Content Discovery
    { num: '11', id: 'robots-sitemap', phase: '02', active: true, phaseReady: 2, name: 'Robots & Sitemap', desc: 'Fetch /robots.txt and /sitemap.xml and list disallowed paths and sitemap URLs.', placeholder: 'https://example.com' },
    { num: '12', id: 'endpoint-extractor', phase: '02', active: false, phaseReady: 2, multiline: true, crawlOption: true, name: 'Endpoint Extractor', desc: 'Extract unique endpoints and parameters from pasted URLs/JS (or crawl live when checked).', placeholder: 'https://example.com/api/v1/users?id=1\n"/api/v2/orders"' },
    { num: '13', id: 'parameter-miner', phase: '02', active: false, phaseReady: 2, multiline: true, defaultValue: 'https://example.com/search?q=test&page=1\nhttps://example.com/item?id=42&redirect=/home', name: 'Parameter Miner', desc: 'Extract query parameter names & gf-style patterns from a URL list.', placeholder: 'https://example.com/search?q=test&page=1\nhttps://example.com/item?id=42&redirect=/home' },
    { num: '14', id: 'directory-fuzz', phase: '02', active: true, phaseReady: 2, fuzzExtras: true, noteKey: 'noteDirFuzz', name: 'Directory Fuzz', desc: 'Server-side path fuzzing against ~200 common paths (200/301/302/403).', placeholder: 'https://example.com' },

    // Phase 2 — 03 Vulnerability Checks
    { num: '15', id: 'headers-tls', phase: '03', active: true, phaseReady: 2, name: 'Headers & TLS', desc: 'Security headers score, TLS version, certificate details, and cookie flags (0–100 & grade).', placeholder: 'https://example.com' },
    { num: '16', id: 'vuln-scanner', phase: '03', active: true, phaseReady: 2, name: 'Vulnerability Scanner', desc: 'BountyBox JSON template engine running built-in checks from templates/.', placeholder: 'https://example.com' },
    { num: '17', id: 'reflected-xss', phase: '03', active: true, phaseReady: 2, noteKey: 'noteReflectedXss', name: 'Reflected XSS Probe', desc: 'Check if a harmless canary is reflected unencoded and identify its HTML/JS context.', placeholder: 'https://example.com/search?q=test' },
    { num: '18', id: 'sqli-probe', phase: '03', active: true, phaseReady: 2, noteKey: 'noteSqliProbe', name: 'SQLi Error Probe', desc: 'Detect MySQL, Postgres, MSSQL, Oracle, and SQLite error signatures.', placeholder: 'https://example.com/item?id=1' },
    { num: '19', id: 'open-redirect', phase: '03', active: true, phaseReady: 2, name: 'Open Redirect Check', desc: 'Test ?next=, ?url=, ?redirect=, ?return=, ?returnTo=, ?goto=, ?dest= with https://evil.example.com.', placeholder: 'https://example.com' },
    { num: '20', id: 'cors-check', phase: '03', active: true, phaseReady: 2, name: 'CORS Misconfig Check', desc: 'Send Origin: https://evil.example.com and check ACAO reflection with credentials.', placeholder: 'https://example.com' },

    // Phase 2 — 04 Helpers
    { num: '21', id: 'encoder-lab', phase: '04', active: false, phaseReady: 2, customWidget: 'encoder', name: 'Encoder Lab', desc: 'Client-side Base64, URL, Hex, HTML entities, JWT decoder (not verified), & hash identifier.' },
    { num: '22', id: 'http-inspector', phase: '04', active: true, phaseReady: 2, httpInspector: true, name: 'HTTP Request Inspector', desc: 'Send a custom SSRF-protected HTTP request from the server and inspect raw response.', placeholder: 'https://example.com' },
    { num: '23', id: 'payload-library', phase: '04', active: false, phaseReady: 2, customWidget: 'payloads', name: 'Payload Library', desc: 'Searchable XSS, SQLi, SSRF, SSTI, XXE, and IDOR cheat sheets (PortSwigger sourced).' },
    { num: '24', id: 'cvss-calculator', phase: '04', active: false, phaseReady: 2, customWidget: 'cvss', name: 'CVSS Calculator', desc: 'Interactive CVSS 3.1 vector builder with live base score calculation.' },
    { num: '25', id: 'cve-search', phase: '04', active: false, phaseReady: 2, name: 'CVE Search', desc: 'Search NVD API v2 by keyword or CVE ID.', placeholder: 'CVE-2024-3094 or nginx' },

    // Phase 3 — 05 Methodology & 06 Workspace
    { num: '26', id: 'tbhm-checklist', phase: '05', active: false, phaseReady: 3, customWidget: 'tbhm', name: 'Interactive TBHM Checklist', desc: 'Phase-by-phase TBHM checklist saved in localStorage with tool & repo links.' },
    { num: '27', id: 'owasp-top10', phase: '05', active: false, phaseReady: 3, customWidget: 'owasp', name: 'OWASP Top 10', desc: 'Top 10 categories with descriptions and links to matching tools/payloads.' },
    { num: '28', id: 'learning-hub', phase: '05', active: false, phaseReady: 3, customWidget: 'learning', name: 'Learning Hub', desc: 'Curated bug bounty training platforms, guides, and wordlists.' },
    { num: '29', id: 'run-history', phase: '06', active: false, phaseReady: 1, name: 'Run History', desc: 'Local history of every tool run with re-run and delete controls.' },
    { num: '30', id: 'notes-report', phase: '06', active: false, phaseReady: 3, name: 'Notes & Report', desc: 'Markdown target notes and one-click .md report export.' }
  ];

  const PAYLOADS = [
    { cat: 'XSS', title: 'Basic HTML Context', payload: '<img src=x onerror=print()>', source: 'PortSwigger XSS Cheat Sheet' },
    { cat: 'XSS', title: 'Attribute Breakout', payload: '" autofocus onfocus=print() x="', source: 'PortSwigger XSS Cheat Sheet' },
    { cat: 'XSS', title: 'SVG Script', payload: '<svg/onload=print()>', source: 'PortSwigger XSS Cheat Sheet' },
    { cat: 'SQLi', title: 'Boolean Test', payload: "' OR '1'='1'-- -", source: 'PortSwigger SQLi Cheat Sheet' },
    { cat: 'SQLi', title: 'UNION Column Count', payload: "' UNION SELECT NULL,NULL,NULL-- -", source: 'PortSwigger SQLi Cheat Sheet' },
    { cat: 'SQLi', title: 'Time Delay (MySQL)', payload: "' AND SLEEP(5)-- -", source: 'PortSwigger SQLi Cheat Sheet' },
    { cat: 'SSRF', title: 'Loopback Probe', payload: 'http://127.0.0.1:80/', source: 'PortSwigger SSRF' },
    { cat: 'SSRF', title: 'Cloud Metadata (AWS)', payload: 'http://169.254.169.254/latest/meta-data/', source: 'PortSwigger SSRF' },
    { cat: 'SSTI', title: 'Polyglot Probe', payload: '${{<%[%\'"}}%\\.', source: 'PortSwigger SSTI' },
    { cat: 'SSTI', title: 'Jinja2 / Twig Arithmetic', payload: '{{7*7}}', source: 'PortSwigger SSTI' },
    { cat: 'XXE', title: 'External Entity File Read', payload: '<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>', source: 'PortSwigger XXE' },
    { cat: 'IDOR', title: 'Numeric ID Swap', payload: 'GET /api/v1/users/1002 -> /api/v1/users/1001', source: 'PortSwigger Access Control' }
  ];

  function hasKey(key) {
    return Boolean(
      (window.BOUNTYBOX_I18N[currentLang] && window.BOUNTYBOX_I18N[currentLang][key] !== undefined) ||
      (window.BOUNTYBOX_I18N.en && window.BOUNTYBOX_I18N.en[key] !== undefined)
    );
  }

  function t(key) {
    return (window.BOUNTYBOX_I18N[currentLang] && window.BOUNTYBOX_I18N[currentLang][key]) || window.BOUNTYBOX_I18N.en[key] || key;
  }

  function tf(key, vars = {}) {
    let str = t(key);
    for (const [k, v] of Object.entries(vars)) {
      str = str.replaceAll(`{${k}}`, String(v));
    }
    return str;
  }

  function getToolName(id, fallback = '') {
    if (id === 'full-recon') return t('fullReconTitle');
    const key = `tool_${id}_name`;
    return hasKey(key) ? t(key) : fallback || id;
  }

  function getToolDesc(id, fallback = '') {
    const key = `tool_${id}_desc`;
    if (!hasKey(key)) return fallback;
    if (id === 'vuln-scanner') return tf(key, { count: templateCount });
    return t(key);
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function applyTranslations() {
    document.documentElement.lang = currentLang;
    document.documentElement.dir = currentLang === 'ar' ? 'rtl' : 'ltr';
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      el.textContent = t(el.getAttribute('data-i18n'));
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
      el.setAttribute('placeholder', t(el.getAttribute('data-i18n-placeholder')));
    });
    renderToolGrid('reconToolsGrid', '01');
    renderToolGrid('contentToolsGrid', '02');
    renderToolGrid('vulnToolsGrid', '03');
    renderToolGrid('helpersToolsGrid', '04');
    renderToolGrid('methodologyToolsGrid', '05');
    renderToolsIndex();
    renderHistory();
    if (lastFullReconResult) {
      renderFullReconResult(lastFullReconResult);
    }
  }

  function loadHistory() {
    try {
      return JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
    } catch {
      return [];
    }
  }

  function saveHistoryEntry(entry) {
    const list = loadHistory();
    list.unshift(entry);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, 100)));
    renderHistory();
  }

  function renderHistory() {
    const container = document.getElementById('historyList');
    if (!container) return;
    const list = loadHistory();
    if (list.length === 0) {
      container.innerHTML = `<div class="phase-placeholder">${escapeHtml(t('noHistory'))}</div>`;
      return;
    }
    container.innerHTML = list
      .map(
        (item, idx) => `
      <div class="history-row">
        <div class="history-info">
          <div class="history-summary">${escapeHtml(getToolName(item.toolId, item.toolName))}: ${escapeHtml(item.summary)}</div>
          <div class="history-sub">${escapeHtml(item.target)} · ${escapeHtml(new Date(item.timestamp).toLocaleString())}</div>
        </div>
        <div class="history-btns">
          <button type="button" class="btn-outline" data-rerun-idx="${idx}">${escapeHtml(t('rerunBtn'))}</button>
          <button type="button" class="btn-danger-outline" data-del-idx="${idx}">${escapeHtml(t('deleteBtn'))}</button>
        </div>
      </div>`
      )
      .join('');

    container.querySelectorAll('[data-del-idx]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.getAttribute('data-del-idx'));
        const items = loadHistory();
        items.splice(idx, 1);
        localStorage.setItem(HISTORY_KEY, JSON.stringify(items));
        renderHistory();
      });
    });

    container.querySelectorAll('[data-rerun-idx]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.getAttribute('data-rerun-idx'));
        const item = loadHistory()[idx];
        if (!item) return;
        const card = document.getElementById(`card-${item.toolId}`);
        if (!card) return;
        const input = card.querySelector('.tool-target-input');
        if (input) input.value = item.target;
        card.scrollIntoView({ behavior: 'smooth', block: 'center' });
      });
    });
  }

  function normalizeSeverity(sev) {
    const s = String(sev || '').toLowerCase().trim();
    if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low' || s === 'info') return s;
    return 'info';
  }

  function severityLabel(sev) {
    const norm = normalizeSeverity(sev);
    if (norm === 'critical') return t('sevCritical');
    if (norm === 'high') return t('sevHigh');
    if (norm === 'medium') return t('sevMedium');
    if (norm === 'low') return t('sevLow');
    return t('sevInfo');
  }

  function groupExactFindings(findings) {
    const map = new Map();
    const groups = [];
    for (const f of findings) {
      const sev = normalizeSeverity(f.severity);
      const title = String(f.title || '');
      const detail = String(f.detail || '');
      const evidence = String(f.evidence || '');
      const key = `${sev}\0${title}\0${detail}\0${evidence}`;
      if (map.has(key)) {
        map.get(key).count += 1;
      } else {
        const entry = { ...f, severity: sev, count: 1 };
        map.set(key, entry);
        groups.push(entry);
      }
    }
    return groups;
  }

  function localizeScannerFinding(f) {
    const rawTitle = String(f.title || '');
    const rawDetail = String(f.detail || '');
    const match = rawTitle.match(/^\[([a-z0-9-]+)\]\s+(.+)$/i);
    if (!match) return { title: rawTitle, detail: rawDetail };

    const tplId = match[1];
    const restTitle = match[2];
    const nameKey = `tplName_${tplId}`;
    const descKey = `tplDesc_${tplId}`;

    let localizedTitle = rawTitle;
    if (hasKey(nameKey) && !/^Error:/i.test(restTitle) && !/^Possible SQLi/i.test(restTitle)) {
      const paramSuffixMatch = restTitle.match(/(\s*\([^)]+\))$/);
      const suffix = paramSuffixMatch ? paramSuffixMatch[1] : '';
      localizedTitle = `[${tplId}] ${t(nameKey)}${suffix}`;
    }

    let localizedDetail = rawDetail;
    const evMatch = String(f.evidence || '').match(/^(\S+)\s+\[HTTP\s+(\d+)\]$/i);
    if (hasKey(descKey) && evMatch && !/^Error payload triggered/i.test(rawDetail) && !/^Template request failed/i.test(rawDetail)) {
      const suffix = tf('matchedAtSuffix', { url: evMatch[1], status: evMatch[2] });
      localizedDetail = `${t(descKey)} (${suffix})`;
    }

    return { title: localizedTitle, detail: localizedDetail };
  }

  function outcomeLabel(outcome) {
    const o = String(outcome || '').toLowerCase();
    if (o === 'matched') return t('outcomeMatched');
    if (o === 'not matched') return t('outcomeNotMatched');
    if (o === 'error') return t('outcomeError');
    return outcome;
  }

  function renderToolResult(tool, result) {
    const box = document.getElementById(`result-${tool.id}`);
    if (!box) return;
    box.hidden = false;

    const statusClass = result.status === 'error' ? 'error' : 'ok';
    const findings = Array.isArray(result.findings) ? result.findings : [];
    const groupedFindings = groupExactFindings(findings);

    let extraActions = '';
    if (tool.id === 'subdomain-finder' && result.meta?.subdomains?.length > 0) {
      extraActions += `<button type="button" class="btn-outline" id="probeTheseBtn">${escapeHtml(t('probeThese'))} (${result.meta.subdomains.length})</button>`;
    }
    if (findings.length > 0) {
      extraActions += `<button type="button" class="btn-outline copy-all-btn">${escapeHtml(t('copyAll'))}</button>`;
    }

    const listHtml = groupedFindings
      .slice(0, 200)
      .map((f) => {
        const sev = normalizeSeverity(f.severity);
        const sevChip = `<span class="sev-chip sev-chip-${sev}" data-sev="${sev}">${escapeHtml(severityLabel(sev))}</span>`;
        const countChip = f.count > 1 ? `<span class="dup-count-chip mono">×${f.count}</span>` : '';
        const isDorkLink = tool.id === 'github-dork-builder' && f.evidence && f.evidence.startsWith('https://github.com/search');
        const isInspectorBody = tool.id === 'http-inspector' && f.evidence;
        const display = tool.id === 'vuln-scanner' ? localizeScannerFinding(f) : { title: f.title, detail: f.detail };
        const detailHtml = isDorkLink
          ? `<a class="finding-link ltr-field" dir="ltr" href="${escapeHtml(f.evidence)}" target="_blank" rel="noopener noreferrer">${escapeHtml(display.detail)}</a>`
          : escapeHtml(display.detail || '');
        const evidenceHtml =
          tool.id === 'vuln-scanner' && f.evidence && !isDorkLink && !isInspectorBody
            ? `<div class="finding-evidence mono ltr-field" dir="ltr">${escapeHtml(f.evidence)}</div>`
            : '';
        const bodyPreview = isInspectorBody ? `<pre class="result-pre ltr-field" dir="ltr">${escapeHtml(f.evidence)}</pre>` : '';
        return `
        <li class="finding-item sev-${sev}">
          <div class="finding-head">
            ${sevChip}
            <div class="finding-title">${escapeHtml(display.title)}</div>
            ${countChip}
          </div>
          <div class="finding-detail">${detailHtml}</div>
          ${evidenceHtml}
          ${bodyPreview}
        </li>`;
      })
      .join('');

    const discoveryHtml =
      tool.id === 'vuln-scanner' && result.meta?.discovery
        ? `<div class="finding-detail discovery-line">${escapeHtml(
            tf('discoverySummary', {
              pages: result.meta.discovery.crawledPages?.length || 0,
              params: result.meta.discovery.discoveredParams?.length || 0
            })
          )}${result.meta.discovery.discoveredParams?.length ? ' (' + escapeHtml(result.meta.discovery.discoveredParams.join(', ')) + ')' : ''}.</div>`
        : '';

    const outcomeSevMap = {};
    if (tool.id === 'vuln-scanner') {
      for (const f of findings) {
        const m = String(f.title || '').match(/^\[([^\]]+)\]/);
        if (m && !outcomeSevMap[m[1]]) {
          outcomeSevMap[m[1]] = normalizeSeverity(f.severity);
        }
      }
    }

    const outcomesHtml =
      tool.id === 'vuln-scanner' && Array.isArray(result.meta?.outcomes) && result.meta.outcomes.length > 0
        ? `<details class="result-meta outcomes-details">
             <summary class="outcomes-summary">${escapeHtml(tf('outcomesSummary', { count: result.meta.outcomes.length }))}</summary>
             <ul class="findings-list">
               ${result.meta.outcomes
                 .map((o) => {
                   const oSev = o.outcome === 'matched' ? (outcomeSevMap[o.id] || 'info') : o.outcome === 'error' ? 'low' : 'info';
                   const oChip = o.outcome === 'matched' ? `<span class="sev-chip sev-chip-${oSev}" data-sev="${oSev}">${escapeHtml(severityLabel(oSev))}</span>` : '';
                   const tplName = hasKey(`tplName_${o.id}`) ? t(`tplName_${o.id}`) : (o.name || o.id);
                   return `<li class="finding-item sev-${o.outcome === 'matched' ? oSev : 'info'}">
                     <div class="finding-head">
                       ${oChip}
                       <div class="finding-title">[${escapeHtml(o.id)}] ${escapeHtml(tplName)} — <strong>${escapeHtml(outcomeLabel(o.outcome))}</strong></div>
                     </div>
                     ${o.reason ? `<div class="finding-detail">${escapeHtml(o.reason)}</div>` : ''}
                   </li>`;
                 })
                 .join('')}
             </ul>
           </details>`
        : '';

    box.innerHTML = `
      <div class="result-meta">
        <span>${escapeHtml(t('sourceLabel'))}: <strong>${escapeHtml(result.source || 'bountybox')}</strong></span>
        <span>${escapeHtml(t('timeLabel'))}: ${escapeHtml(new Date(result.finishedAt || Date.now()).toLocaleTimeString())}</span>
      </div>
      <div class="result-summary ${statusClass}">${escapeHtml(result.summary || '')}</div>
      ${discoveryHtml}
      ${extraActions ? `<div class="result-actions">${extraActions}</div>` : ''}
      ${findings.length > 0 ? `<ul class="findings-list">${listHtml}</ul>` : ''}
      ${outcomesHtml}
    `;

    const copyBtn = box.querySelector('.copy-all-btn');
    if (copyBtn) {
      copyBtn.addEventListener('click', async () => {
        const text = findings.map((f) => `${f.title}${f.detail ? ' — ' + f.detail : ''}`).join('\n');
        await navigator.clipboard.writeText(text);
        copyBtn.textContent = t('copied');
        setTimeout(() => (copyBtn.textContent = t('copyAll')), 1500);
      });
    }

    const probeBtn = box.querySelector('#probeTheseBtn');
    if (probeBtn && result.meta?.subdomains) {
      probeBtn.addEventListener('click', () => {
        const probeCard = document.getElementById('card-live-host-probe');
        if (!probeCard) return;
        const textarea = probeCard.querySelector('.tool-target-input');
        if (textarea) textarea.value = result.meta.subdomains.slice(0, 50).join('\n');
        probeCard.scrollIntoView({ behavior: 'smooth', block: 'center' });
      });
    }
  }

  function renderEncoderWidget(card) {
    const body = card.querySelector('.custom-widget-body');
    body.innerHTML = `
      <textarea class="textarea enc-input ltr-field" dir="ltr" placeholder="${escapeHtml(t('phEncInput'))}"></textarea>
      <div class="input-row">
        <select class="input enc-mode">
          <option value="b64e">${escapeHtml(t('encOptB64e'))}</option>
          <option value="b64d">${escapeHtml(t('encOptB64d'))}</option>
          <option value="urle">${escapeHtml(t('encOptUrle'))}</option>
          <option value="urld">${escapeHtml(t('encOptUrld'))}</option>
          <option value="hexe">${escapeHtml(t('encOptHexe'))}</option>
          <option value="hexd">${escapeHtml(t('encOptHexd'))}</option>
          <option value="htmle">${escapeHtml(t('encOptHtmle'))}</option>
          <option value="htmld">${escapeHtml(t('encOptHtmld'))}</option>
          <option value="jwt">${escapeHtml(t('encOptJwt'))}</option>
          <option value="hash">${escapeHtml(t('encOptHash'))}</option>
        </select>
        <button type="button" class="btn-primary enc-run">${escapeHtml(t('transformBtn'))}</button>
      </div>
      <div class="result-box enc-out ltr-field" dir="ltr" hidden></div>
    `;
    const out = body.querySelector('.enc-out');
    const encInput = body.querySelector('.enc-input');
    const encMode = body.querySelector('.enc-mode');
    encInput.value = widgetState.encoder.text;
    encMode.value = widgetState.encoder.mode;
    if (widgetState.encoder.output) {
      out.hidden = false;
      out.innerHTML = `<pre class="result-pre">${escapeHtml(widgetState.encoder.output)}</pre>`;
    }
    encInput.addEventListener('input', () => (widgetState.encoder.text = encInput.value));
    encMode.addEventListener('change', () => (widgetState.encoder.mode = encMode.value));

    body.querySelector('.enc-run').addEventListener('click', () => {
      const val = encInput.value;
      const mode = encMode.value;
      widgetState.encoder.text = val;
      widgetState.encoder.mode = mode;
      let res = '';
      try {
        if (mode === 'b64e') res = btoa(unescape(encodeURIComponent(val)));
        else if (mode === 'b64d') res = decodeURIComponent(escape(atob(val.trim())));
        else if (mode === 'urle') res = encodeURIComponent(val);
        else if (mode === 'urld') res = decodeURIComponent(val);
        else if (mode === 'hexe') res = Array.from(new TextEncoder().encode(val)).map((b) => b.toString(16).padStart(2, '0')).join('');
        else if (mode === 'hexd') {
          const clean = val.replace(/\s+/g, '');
          const bytes = clean.match(/.{1,2}/g)?.map((h) => parseInt(h, 16)) || [];
          res = new TextDecoder().decode(new Uint8Array(bytes));
        } else if (mode === 'htmle') {
          res = escapeHtml(val);
        } else if (mode === 'htmld') {
          const el = document.createElement('textarea');
          el.innerHTML = val;
          res = el.value;
        } else if (mode === 'jwt') {
          const parts = val.trim().split('.');
          if (parts.length < 2) throw new Error(t('jwtInvalidErr'));
          const decodePart = (p) => JSON.parse(atob(p.replace(/-/g, '+').replace(/_/g, '/')));
          res = JSON.stringify({ header: decodePart(parts[0]), payload: decodePart(parts[1]), signature: t('jwtNotVerified') }, null, 2);
        } else if (mode === 'hash') {
          const s = val.trim();
          const matches = [];
          if (/^[a-f0-9]{32}$/i.test(s)) matches.push('MD5 / NTLM');
          if (/^[a-f0-9]{40}$/i.test(s)) matches.push('SHA-1');
          if (/^[a-f0-9]{64}$/i.test(s)) matches.push('SHA-256');
          if (/^[a-f0-9]{128}$/i.test(s)) matches.push('SHA-512');
          if (/^\$2[aby]\$\d{2}\$/.test(s)) matches.push('bcrypt');
          res = matches.length ? `${t('hashPossible')} ${matches.join(', ')}` : t('hashUnknown');
        }
      } catch (e) {
        res = `Error: ${e.message}`;
      }
      widgetState.encoder.output = res;
      out.hidden = false;
      out.innerHTML = `<pre class="result-pre">${escapeHtml(res)}</pre>`;
    });
  }

  function renderPayloadsWidget(card) {
    const body = card.querySelector('.custom-widget-body');
    body.innerHTML = `
      <input type="search" class="input payload-filter" placeholder="${escapeHtml(t('phPayloadFilter'))}" />
      <div class="finding-detail">${escapeHtml(t('payloadSourceLabel'))} <a class="finding-link" href="https://portswigger.net/web-security/cross-site-scripting/cheat-sheet" target="_blank" rel="noopener noreferrer">${escapeHtml(t('portswiggerCheatSheets'))}</a></div>
      <ul class="findings-list payload-list"></ul>
    `;
    const listEl = body.querySelector('.payload-list');
    const renderList = (q = '') => {
      const needle = q.trim().toLowerCase();
      const filtered = PAYLOADS.filter((p) => !needle || `${p.cat} ${p.title} ${p.payload}`.toLowerCase().includes(needle));
      listEl.innerHTML = filtered
        .map(
          (p, i) => `
        <li class="finding-item payload-row">
          <div class="row-main">
            <div class="finding-title">[${escapeHtml(p.cat)}] ${escapeHtml(p.title)}</div>
            <div class="finding-detail"><code>${escapeHtml(p.payload)}</code></div>
          </div>
          <button type="button" class="btn-outline copy-pl-btn nowrap-btn" data-pl-idx="${i}">${escapeHtml(t('copyBtn'))}</button>
        </li>`
        )
        .join('');
      listEl.querySelectorAll('.copy-pl-btn').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const item = filtered[Number(btn.getAttribute('data-pl-idx'))];
          await navigator.clipboard.writeText(item.payload);
          btn.textContent = t('copied');
          setTimeout(() => (btn.textContent = t('copyBtn')), 1200);
        });
      });
    };
    const plFilter = body.querySelector('.payload-filter');
    plFilter.value = widgetState.payloadFilter;
    renderList(widgetState.payloadFilter);
    plFilter.addEventListener('input', (e) => {
      widgetState.payloadFilter = e.target.value;
      renderList(widgetState.payloadFilter);
    });
  }

  function renderCvssWidget(card) {
    const body = card.querySelector('.custom-widget-body');
    const metrics = [
      { id: 'AV', label: t('cvssMetricAV'), opts: [['N', t('cvssOptN'), 0.85], ['A', t('cvssOptA'), 0.62], ['L', t('cvssOptL'), 0.55], ['P', t('cvssOptP'), 0.2]] },
      { id: 'AC', label: t('cvssMetricAC'), opts: [['L', t('cvssOptLow'), 0.77], ['H', t('cvssOptHigh'), 0.44]] },
      { id: 'PR', label: t('cvssMetricPR'), opts: [['N', t('cvssOptNone'), 0.85], ['L', t('cvssOptLow'), 0.62], ['H', t('cvssOptHigh'), 0.27]] },
      { id: 'UI', label: t('cvssMetricUI'), opts: [['N', t('cvssOptNone'), 0.85], ['R', t('cvssOptReq'), 0.62]] },
      { id: 'S', label: t('cvssMetricS'), opts: [['U', t('cvssOptUnchanged'), 0], ['C', t('cvssOptChanged'), 1]] },
      { id: 'C', label: t('cvssMetricC'), opts: [['H', t('cvssOptHigh'), 0.56], ['L', t('cvssOptLow'), 0.22], ['N', t('cvssOptNone'), 0]] },
      { id: 'I', label: t('cvssMetricI'), opts: [['H', t('cvssOptHigh'), 0.56], ['L', t('cvssOptLow'), 0.22], ['N', t('cvssOptNone'), 0]] },
      { id: 'A', label: t('cvssMetricA'), opts: [['H', t('cvssOptHigh'), 0.56], ['L', t('cvssOptLow'), 0.22], ['N', t('cvssOptNone'), 0]] }
    ];

    body.innerHTML = `
      <div class="cvss-grid">
        ${metrics
          .map(
            (m) => `
          <label class="cvss-field">
            <span>${escapeHtml(m.label)} (${m.id})</span>
            <select class="input cvss-select" data-metric="${m.id}">
              ${m.opts.map(([code, label]) => `<option value="${code}">${code} — ${escapeHtml(label)}</option>`).join('')}
            </select>
          </label>`
          )
          .join('')}
      </div>
      <div class="result-box cvss-out ltr-field" dir="ltr"></div>
    `;

    const calc = () => {
      const vals = {};
      body.querySelectorAll('.cvss-select').forEach((sel) => {
        const m = sel.getAttribute('data-metric');
        vals[m] = sel.value;
        widgetState.cvss[m] = sel.value;
      });
      const getW = (id, code) => metrics.find((m) => m.id === id).opts.find((o) => o[0] === code)[2];
      const scopeChanged = vals.S === 'C';
      let prW = getW('PR', vals.PR);
      if (scopeChanged) {
        if (vals.PR === 'L') prW = 0.68;
        if (vals.PR === 'H') prW = 0.5;
      }
      const iss = 1 - (1 - getW('C', vals.C)) * (1 - getW('I', vals.I)) * (1 - getW('A', vals.A));
      const impact = scopeChanged
        ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
        : 6.42 * iss;
      const exploitability = 8.22 * getW('AV', vals.AV) * getW('AC', vals.AC) * prW * getW('UI', vals.UI);
      let baseScore = 0;
      if (impact > 0) {
        const raw = scopeChanged ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10);
        baseScore = Math.ceil(raw * 10) / 10;
      }
      let rating = t('noneLabel');
      if (baseScore >= 9.0) rating = t('sevCritical');
      else if (baseScore >= 7.0) rating = t('sevHigh');
      else if (baseScore >= 4.0) rating = t('sevMedium');
      else if (baseScore > 0) rating = t('sevLow');

      const vector = `CVSS:3.1/AV:${vals.AV}/AC:${vals.AC}/PR:${vals.PR}/UI:${vals.UI}/S:${vals.S}/C:${vals.C}/I:${vals.I}/A:${vals.A}`;
      body.querySelector('.cvss-out').innerHTML = `
        <div class="result-summary ok">${escapeHtml(t('baseScoreLabel'))}: ${baseScore.toFixed(1)} (${escapeHtml(rating)})</div>
        <div class="finding-detail"><code>${vector}</code></div>
      `;
    };
    body.querySelectorAll('.cvss-select').forEach((sel) => {
      const m = sel.getAttribute('data-metric');
      if (widgetState.cvss[m]) sel.value = widgetState.cvss[m];
      sel.addEventListener('change', calc);
    });
    calc();
  }

  function renderToolGrid(gridId, phaseCode) {
    const grid = document.getElementById(gridId);
    if (!grid) return;

    const existingValues = {};
    const existingExtras = {};
    grid.querySelectorAll('.tool-card').forEach((card) => {
      const id = card.getAttribute('data-tool-id');
      const input = card.querySelector('.tool-target-input');
      if (id && input) existingValues[id] = input.value;
      if (id) {
        existingExtras[id] = {
          waybackExt: card.querySelector('.wayback-ext')?.value || '',
          waybackKw: card.querySelector('.wayback-kw')?.value || '',
          fuzzDelay: card.querySelector('.fuzz-delay')?.value || '150',
          crawlLive: Boolean(card.querySelector('.crawl-live-checkbox')?.checked),
          inspMethod: card.querySelector('.inspector-method')?.value || 'GET',
          inspHeaders: card.querySelector('.inspector-headers')?.value || '',
          inspBody: card.querySelector('.inspector-body')?.value || ''
        };
      }
    });

    const tools = ALL_TOOLS_CATALOG.filter((item) => item.phase === phaseCode && item.phaseReady <= 3);
    grid.innerHTML = tools
      .map((tool) => {
        const badgeClass = tool.active ? 'badge-active' : 'badge-passive';
        const badgeText = tool.active ? t('active') : t('passive');
        const locName = getToolName(tool.id, tool.name);
        const locDesc = getToolDesc(tool.id, tool.desc);
        const searchIndex = `${tool.name} ${tool.desc} ${tool.id} ${locName} ${locDesc}`.toLowerCase();

        if (tool.customWidget) {
          return `
          <article class="card tool-card" id="card-${tool.id}" data-tool-id="${tool.id}" data-search="${escapeHtml(searchIndex)}">
            <div class="card-header">
              <div>
                <div class="card-title-row">
                  <span class="card-num">${tool.num}</span>
                  <h3 class="card-title">${escapeHtml(locName)}</h3>
                  <span class="badge ${badgeClass}">${escapeHtml(badgeText)}</span>
                </div>
                <p class="card-desc">${escapeHtml(locDesc)}</p>
              </div>
            </div>
            <div class="custom-widget-body"></div>
          </article>`;
        }

        const initialVal = existingValues[tool.id] !== undefined ? existingValues[tool.id] : (tool.defaultValue || '');
        const inputEl = tool.multiline
          ? `<textarea class="textarea tool-target-input ltr-field" dir="ltr">${escapeHtml(initialVal)}</textarea>`
          : `<input type="text" class="input tool-target-input ltr-field" dir="ltr" value="${escapeHtml(initialVal)}" />`;

        const ex = existingExtras[tool.id] || {};
        const waybackExtras = tool.waybackExtras
          ? `<div class="input-row">
               <input type="text" class="input wayback-ext ltr-field" dir="ltr" placeholder="${escapeHtml(t('phWaybackExt'))}" value="${escapeHtml(ex.waybackExt || '')}" />
               <input type="text" class="input wayback-kw ltr-field" dir="ltr" placeholder="${escapeHtml(t('phWaybackKw'))}" value="${escapeHtml(ex.waybackKw || '')}" />
             </div>`
          : '';

        const fuzzExtras = tool.fuzzExtras
          ? `<div class="input-row">
               <label class="fuzz-delay-label">
                 <span>${escapeHtml(t('delayLabel'))}:</span>
                 <input type="number" class="input fuzz-delay fuzz-delay-input ltr-field" dir="ltr" value="${escapeHtml(ex.fuzzDelay || '150')}" min="0" max="2000" />
               </label>
             </div>`
          : '';

        const crawlOption = tool.crawlOption
          ? `<label class="checkbox-label crawl-option-label">
               <input type="checkbox" class="crawl-live-checkbox" ${ex.crawlLive ? 'checked' : ''} />
               <span>${escapeHtml(t('crawlLiveLabel'))}</span>
             </label>`
          : '';

        const inspectorExtras = tool.httpInspector
          ? `<div class="input-row">
               <select class="input inspector-method ltr-field" dir="ltr">
                 ${['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS'].map((m) => `<option ${ex.inspMethod === m ? 'selected' : ''}>${m}</option>`).join('')}
               </select>
               <input type="text" class="input inspector-headers ltr-field" dir="ltr" placeholder='${escapeHtml(t('phInspectorHeaders'))}' value="${escapeHtml(ex.inspHeaders || '')}" />
             </div>
             <textarea class="textarea inspector-body ltr-field" dir="ltr" placeholder="${escapeHtml(t('phInspectorBody'))}">${escapeHtml(ex.inspBody || '')}</textarea>`
          : '';

        const noteHtml = tool.noteKey ? `<div class="warn-note">${escapeHtml(t(tool.noteKey))}</div>` : '';

        const showGate = tool.active || tool.crawlOption;
        const gateHidden = tool.crawlOption && !ex.crawlLive ? 'hidden' : '';
        const activeGate = showGate
          ? `<div class="active-gate" ${gateHidden}>
               <div class="active-gate-note">${escapeHtml(t('disclaimer'))}</div>
               <label class="checkbox-label">
                 <input type="checkbox" class="permission-checkbox" />
                 <span>${escapeHtml(t('activeCheck'))}</span>
               </label>
             </div>`
          : '';

        const btnDisabled = tool.active || (tool.crawlOption && ex.crawlLive) ? 'disabled' : '';
        return `
        <article class="card tool-card" id="card-${tool.id}" data-tool-id="${tool.id}" data-search="${escapeHtml(searchIndex)}">
          <div class="card-header">
            <div>
              <div class="card-title-row">
                <span class="card-num">${tool.num}</span>
                <h3 class="card-title">${escapeHtml(locName)}</h3>
                <span class="badge ${badgeClass}">${escapeHtml(badgeText)}</span>
              </div>
              <p class="card-desc">${escapeHtml(locDesc)}</p>
              ${noteHtml}
            </div>
          </div>
          ${inputEl}
          ${waybackExtras}
          ${fuzzExtras}
          ${crawlOption}
          ${inspectorExtras}
          ${activeGate}
          <div class="input-row">
            <button type="button" class="btn-primary run-tool-btn" ${btnDisabled}>${escapeHtml(t('runBtn'))}</button>
          </div>
          <div class="result-box" id="result-${tool.id}" hidden></div>
        </article>`;
      })
      .join('');

    tools.forEach((tool) => {
      const card = document.getElementById(`card-${tool.id}`);
      if (tool.customWidget === 'encoder') return renderEncoderWidget(card);
      if (tool.customWidget === 'payloads') return renderPayloadsWidget(card);
      if (tool.customWidget === 'cvss') return renderCvssWidget(card);
      if (tool.customWidget === 'tbhm') return renderTbhmWidget(card);
      if (tool.customWidget === 'owasp') return renderOwaspWidget(card);
      if (tool.customWidget === 'learning') return renderLearningWidget(card);

      if (lastResults[tool.id]) {
        renderToolResult(tool, lastResults[tool.id]);
      }

      const runBtn = card.querySelector('.run-tool-btn');
      const checkbox = card.querySelector('.permission-checkbox');
      const crawlCheck = card.querySelector('.crawl-live-checkbox');
      const gateDiv = card.querySelector('.active-gate');

      if (crawlCheck && gateDiv && checkbox) {
        crawlCheck.addEventListener('change', () => {
          gateDiv.hidden = !crawlCheck.checked;
          if (crawlCheck.checked) {
            runBtn.disabled = !checkbox.checked;
          } else {
            checkbox.checked = false;
            runBtn.disabled = false;
          }
        });
      }

      if (checkbox) {
        checkbox.addEventListener('change', () => {
          const needsGate = tool.active || (crawlCheck && crawlCheck.checked);
          runBtn.disabled = needsGate && !checkbox.checked;
        });
      }

      runBtn.addEventListener('click', async () => {
        const currentInput = card.querySelector('.tool-target-input');
        const target = (currentInput ? currentInput.value : '').trim();
        if (!target) {
          const errRes = {
            status: 'error',
            summary: t('errTargetRequired'),
            findings: [],
            source: 'validation',
            finishedAt: new Date().toISOString()
          };
          lastResults[tool.id] = errRes;
          renderToolResult(tool, errRes);
          if (checkbox) {
            checkbox.checked = false;
            runBtn.disabled = tool.active || (crawlCheck && crawlCheck.checked);
          }
          if (currentInput) currentInput.focus();
          return;
        }

        const isCrawl = Boolean(crawlCheck && crawlCheck.checked);
        const needsConfirm = tool.active || isCrawl;
        const payload = { target };

        if (needsConfirm) {
          if (!checkbox || !checkbox.checked) return;
          payload.confirmed = true;
        }
        if (isCrawl) payload.crawl = true;
        if (tool.waybackExtras) {
          payload.extension = card.querySelector('.wayback-ext').value.trim();
          payload.keyword = card.querySelector('.wayback-kw').value.trim();
        }
        if (tool.fuzzExtras) {
          payload.delayMs = Number(card.querySelector('.fuzz-delay').value) || 150;
        }
        if (tool.httpInspector) {
          payload.method = card.querySelector('.inspector-method').value;
          payload.body = card.querySelector('.inspector-body').value;
          const rawH = card.querySelector('.inspector-headers').value.trim();
          if (rawH) {
            try {
              payload.headers = JSON.parse(rawH);
            } catch {
              payload.headers = {};
            }
          }
        }

        const notesTargetEl = document.getElementById('notesTargetInput');
        if (notesTargetEl && !notesTargetEl.value.trim() && !tool.multiline) {
          notesTargetEl.value = target.slice(0, 120);
        }

        runBtn.disabled = true;
        runBtn.textContent = t('runningBtn');

        try {
          const res = await fetch(`/api/tools/${tool.id}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
          });
          const data = await res.json();
          lastResults[tool.id] = data;
          renderToolResult(tool, data);
          saveHistoryEntry({
            toolId: tool.id,
            toolName: tool.name,
            target: target.slice(0, 80),
            summary: data.summary || data.status,
            timestamp: data.finishedAt || new Date().toISOString()
          });
        } catch (err) {
          const errData = {
            status: 'error',
            summary: err.message || t('networkErrorLabel'),
            findings: [],
            source: 'client',
            finishedAt: new Date().toISOString()
          };
          lastResults[tool.id] = errData;
          renderToolResult(tool, errData);
        } finally {
          runBtn.textContent = t('runBtn');
          if (checkbox) {
            checkbox.checked = false;
            runBtn.disabled = tool.active || (crawlCheck && crawlCheck.checked);
          } else {
            runBtn.disabled = false;
          }
        }
      });
    });

    applySearchAndFilter();
  }

  function renderToolsIndex() {
    const tbody = document.getElementById('toolsIndexBody');
    if (!tbody) return;
    tbody.innerHTML = ALL_TOOLS_CATALOG.map((tool) => {
      const modeBadge = tool.active
        ? `<span class="badge badge-active">${escapeHtml(t('active'))}</span>`
        : `<span class="badge badge-passive">${escapeHtml(t('passive'))}</span>`;
      const statusBadge = `<button type="button" class="btn-outline jump-tool-btn" data-jump="${tool.id === 'run-history' ? 'sec-06' : 'card-' + tool.id}">${escapeHtml(t('readyBtn'))}</button>`;
      return `
        <tr>
          <td>${tool.num}</td>
          <td><strong>${escapeHtml(getToolName(tool.id, tool.name))}</strong></td>
          <td>${tool.phase}</td>
          <td>${modeBadge}</td>
          <td>${escapeHtml(getToolDesc(tool.id, tool.desc))}</td>
          <td>${statusBadge}</td>
        </tr>`;
    }).join('');

    tbody.querySelectorAll('.jump-tool-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const targetId = btn.getAttribute('data-jump');
        document.getElementById('toolsIndexModal').hidden = true;
        const el = document.getElementById(targetId);
        if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
      });
    });
  }

  function applySearchAndFilter() {
    const query = (document.getElementById('toolSearchInput')?.value || '').trim().toLowerCase();
    const activePill = document.querySelector('#phaseFilterPills .pill.active');
    const phase = activePill ? activePill.getAttribute('data-phase') : 'all';

    document.querySelectorAll('.tool-card').forEach((card) => {
      const hay = card.getAttribute('data-search') || '';
      card.hidden = query !== '' && !hay.includes(query);
    });

    document.querySelectorAll('.phase-section').forEach((sec) => {
      const secPhase = sec.getAttribute('data-section');
      const hiddenByPhase = phase !== 'all' && phase !== secPhase;
      const cardsInSection = sec.querySelectorAll('.tool-card');
      const visibleCards = sec.querySelectorAll('.tool-card:not([hidden])');
      const hiddenBySearch = query !== '' && secPhase && secPhase !== '06' && cardsInSection.length > 0 && visibleCards.length === 0;
      sec.hidden = hiddenByPhase || hiddenBySearch;
    });
  }

  const TBHM_KEY = 'bountybox_tbhm_v1';
  const NOTES_KEY = 'bountybox_notes_v1';

  const TBHM_PHASES = [
    {
      phaseKey: 'tbhmPhase0',
      repoUrl: 'https://github.com/jhaddix/tbhm',
      tools: [{ labelKey: 'tbhmTool_0_0', id: 'card-whois-rdap' }],
      itemKeys: ['tbhmItem_0_0', 'tbhmItem_0_1', 'tbhmItem_0_2']
    },
    {
      phaseKey: 'tbhmPhase1',
      repoUrl: 'https://github.com/jhaddix/tbhm',
      tools: [
        { labelKey: 'tbhmTool_1_0', id: 'card-subdomain-finder' },
        { labelKey: 'tbhmTool_1_1', id: 'card-live-host-probe' },
        { labelKey: 'tbhmTool_1_2', id: 'card-github-dork-builder' },
        { labelKey: 'tbhmTool_1_3', id: 'card-subdomain-takeover' }
      ],
      itemKeys: ['tbhmItem_1_0', 'tbhmItem_1_1', 'tbhmItem_1_2', 'tbhmItem_1_3']
    },
    {
      phaseKey: 'tbhmPhase2',
      repoUrl: 'https://github.com/jhaddix/tbhm',
      tools: [
        { labelKey: 'tbhmTool_2_0', id: 'card-robots-sitemap' },
        { labelKey: 'tbhmTool_2_1', id: 'card-endpoint-extractor' },
        { labelKey: 'tbhmTool_2_2', id: 'card-parameter-miner' }
      ],
      itemKeys: ['tbhmItem_2_0', 'tbhmItem_2_1', 'tbhmItem_2_2']
    },
    {
      phaseKey: 'tbhmPhase3',
      repoUrl: 'https://github.com/jhaddix/tbhm',
      tools: [
        { labelKey: 'tbhmTool_3_0', id: 'card-vuln-scanner' },
        { labelKey: 'tbhmTool_3_1', id: 'card-reflected-xss' },
        { labelKey: 'tbhmTool_3_2', id: 'card-sqli-probe' }
      ],
      itemKeys: ['tbhmItem_3_0', 'tbhmItem_3_1', 'tbhmItem_3_2']
    }
  ];

  const OWASP_CODES = [
    { code: 'A01', toolId: 'card-cors-check' },
    { code: 'A02', toolId: 'card-headers-tls' },
    { code: 'A03', toolId: 'card-sqli-probe' },
    { code: 'A04', toolId: 'card-tbhm-checklist' },
    { code: 'A05', toolId: 'card-vuln-scanner' },
    { code: 'A06', toolId: 'card-cve-search' },
    { code: 'A07', toolId: 'card-encoder-lab' },
    { code: 'A08', toolId: 'card-vuln-scanner' },
    { code: 'A09', toolId: 'card-http-inspector' },
    { code: 'A10', toolId: 'card-payload-library' }
  ];

  const LEARNING_LINKS = [
    { name: 'PortSwigger Web Security Academy', url: 'https://portswigger.net/web-security', descKey: 'learn_0_desc' },
    { name: 'HackTheBox', url: 'https://www.hackthebox.com/', descKey: 'learn_1_desc' },
    { name: 'TryHackMe', url: 'https://tryhackme.com/', descKey: 'learn_2_desc' },
    { name: 'PentesterLab', url: 'https://pentesterlab.com/', descKey: 'learn_3_desc' },
    { name: "NahamSec's Getting Started in Bug Bounty", url: 'https://www.nahamsec.com/getting-started-in-bug-bounty', descKey: 'learn_4_desc' },
    { name: "The Bug Hunter's Methodology (TBHM)", url: 'https://github.com/jhaddix/tbhm', descKey: 'learn_5_desc' },
    { name: 'HackerOne Hacktivity', url: 'https://hackerone.com/hacktivity', descKey: 'learn_6_desc' },
    { name: 'SecLists Wordlists', url: 'https://github.com/danielmiessler/SecLists', descKey: 'learn_7_desc' }
  ];

  function renderTbhmWidget(card) {
    const body = card.querySelector('.custom-widget-body');
    let saved = {};
    try { saved = JSON.parse(localStorage.getItem(TBHM_KEY) || '{}'); } catch { saved = {}; }

    body.innerHTML = TBHM_PHASES.map((p, pIdx) => `
      <div class="result-box tbhm-phase-box">
        <div class="card-header tbhm-phase-head">
          <strong>${escapeHtml(t(p.phaseKey))}</strong>
          <a class="finding-link tbhm-repo-link" href="${escapeHtml(p.repoUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(t('tbhmRepoLink'))}</a>
        </div>
        <div class="tbhm-items">
          ${p.itemKeys.map((itemKey, iIdx) => {
            const key = `${pIdx}-${iIdx}`;
            return `<label class="checkbox-label">
              <input type="checkbox" class="tbhm-tick" data-tbhm-key="${key}" ${saved[key] ? 'checked' : ''} />
              <span>${escapeHtml(t(itemKey))}</span>
            </label>`;
          }).join('')}
        </div>
        <div class="result-actions tbhm-actions">
          ${p.tools.map((tl) => `<button type="button" class="btn-outline jump-tbhm-btn" data-jump="${tl.id}">${escapeHtml(t(tl.labelKey))}</button>`).join('')}
        </div>
      </div>
    `).join('');

    body.querySelectorAll('.tbhm-tick').forEach((cb) => {
      cb.addEventListener('change', () => {
        saved[cb.getAttribute('data-tbhm-key')] = cb.checked;
        localStorage.setItem(TBHM_KEY, JSON.stringify(saved));
      });
    });
    body.querySelectorAll('.jump-tbhm-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const el = document.getElementById(btn.getAttribute('data-jump'));
        if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
      });
    });
  }

  function renderOwaspWidget(card) {
    const body = card.querySelector('.custom-widget-body');
    body.innerHTML = `<ul class="findings-list tall">
      ${OWASP_CODES.map((o) => `
        <li class="finding-item owasp-row">
          <div class="row-main">
            <div class="finding-title">${escapeHtml(o.code)} — ${escapeHtml(t(`owasp_${o.code}_name`))}</div>
            <div class="finding-detail">${escapeHtml(t(`owasp_${o.code}_desc`))}</div>
          </div>
          <button type="button" class="btn-outline jump-owasp-btn nowrap-btn" data-jump="${o.toolId}">${escapeHtml(t(`owasp_${o.code}_tool`))}</button>
        </li>
      `).join('')}
    </ul>`;
    body.querySelectorAll('.jump-owasp-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const el = document.getElementById(btn.getAttribute('data-jump'));
        if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
      });
    });
  }

  function renderLearningWidget(card) {
    const body = card.querySelector('.custom-widget-body');
    body.innerHTML = `<ul class="findings-list tall">
      ${LEARNING_LINKS.map((l) => `
        <li class="finding-item">
          <div class="finding-title"><a class="finding-link" href="${escapeHtml(l.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(l.name)} ↗</a></div>
          <div class="finding-detail">${escapeHtml(t(l.descKey))}</div>
        </li>
      `).join('')}
    </ul>`;
  }

  function downloadMarkdown(filename, content) {
    const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function renderFullReconResult(data) {
    const resultBox = document.getElementById('fullReconResult');
    if (!resultBox) return;
    resultBox.hidden = false;
    const stages = data.meta?.stages || [];

    const stageHtml = stages.map((s) => `
      <div class="finding-item stage-item">
        <div class="finding-title">${escapeHtml(s.stage)} — ${escapeHtml(s.result.summary)}</div>
        <div class="finding-detail">${(s.result.findings || []).slice(0, 15).map((f) => escapeHtml(f.title)).join(' · ') || escapeHtml(t('noFindingsLabel'))}</div>
      </div>
    `).join('');

    const stopBanner = data.meta?.stoppedAtStage
      ? `<div class="disclaimer-banner pipeline-stop-banner"><strong>${escapeHtml(tf('stoppedAtLabel', { stage: data.meta.stoppedAtStage }))}</strong> ${escapeHtml(data.meta.stopReason)}</div>`
      : '';

    resultBox.innerHTML = `
      <div class="result-meta">
        <span>${escapeHtml(t('sourceLabel'))}: <strong>${escapeHtml(data.source || 'Full Recon Pipeline')}</strong></span>
        <span>${escapeHtml(t('timeLabel'))}: ${escapeHtml(new Date(data.finishedAt || Date.now()).toLocaleTimeString())}</span>
      </div>
      <div class="result-summary ${data.status === 'error' ? 'error' : 'ok'}">${escapeHtml(data.summary)}</div>
      ${stopBanner}
      <div class="result-actions">
        <button type="button" class="btn-primary" id="downloadPipelineReportBtn">${escapeHtml(t('downloadCombinedBtn'))}</button>
      </div>
      ${stageHtml}
    `;

    document.getElementById('downloadPipelineReportBtn')?.addEventListener('click', () => {
      const md = [
        `# BountyBox Full Recon Report — ${data.target}`,
        `Generated: ${data.finishedAt}`,
        `Status: ${data.status}`,
        `Summary: ${data.summary}`,
        '',
        ...stages.flatMap((s) => [
          `## ${s.stage}`,
          `Source: ${s.result.source} | Summary: ${s.result.summary}`,
          ...(s.result.findings || []).map((f) => `- **[${f.severity}]** ${f.title}${f.detail ? ` — ${f.detail}` : ''}`),
          ''
        ])
      ].join('\n');
      downloadMarkdown(`bountybox-full-recon-${data.target.replace(/[^a-z0-9.-]/gi, '_')}.md`, md);
    });
  }

  function setupFullRecon() {
    const targetInput = document.getElementById('fullReconTarget');
    const confirmCb = document.getElementById('fullReconConfirm');
    const runBtn = document.getElementById('runFullReconBtn');
    const resultBox = document.getElementById('fullReconResult');
    if (!targetInput || !confirmCb || !runBtn) return;

    confirmCb.addEventListener('change', () => {
      runBtn.disabled = !confirmCb.checked;
    });

    runBtn.addEventListener('click', async () => {
      const target = targetInput.value.trim();
      if (!target) return targetInput.focus();
      if (!confirmCb.checked) return;

      runBtn.disabled = true;
      runBtn.textContent = t('runningBtn');
      resultBox.hidden = false;
      resultBox.innerHTML = `<div class="finding-detail">${escapeHtml(t('runningPipelineMsg'))}</div>`;

      try {
        const res = await fetch('/api/tools/full-recon', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ target, confirmed: true })
        });
        const data = await res.json();
        lastFullReconResult = data;
        renderFullReconResult(data);

        saveHistoryEntry({
          toolId: 'full-recon',
          toolName: 'Full Recon Pipeline',
          target: data.target || target,
          summary: data.summary,
          timestamp: data.finishedAt || new Date().toISOString()
        });
      } catch (err) {
        resultBox.innerHTML = `<div class="result-summary error">${escapeHtml(err.message || t('pipelineFailedLabel'))}</div>`;
      } finally {
        runBtn.textContent = t('runFullReconBtn');
        confirmCb.checked = false;
        runBtn.disabled = true;
      }
    });
  }

  function setupNotesAndReport() {
    const targetInput = document.getElementById('notesTargetInput');
    const textarea = document.getElementById('notesTextarea');
    const saveBtn = document.getElementById('saveNotesBtn');
    const exportBtn = document.getElementById('exportReportBtn');
    const statusEl = document.getElementById('notesStatus');
    if (!targetInput || !textarea || !saveBtn || !exportBtn) return;

    const loadAllNotes = () => {
      try { return JSON.parse(localStorage.getItem(NOTES_KEY) || '{}'); } catch { return {}; }
    };

    const syncNotesForTarget = () => {
      const key = targetInput.value.trim().toLowerCase();
      if (!key) return;
      const all = loadAllNotes();
      textarea.value = all[key] || '';
    };

    targetInput.addEventListener('change', syncNotesForTarget);
    targetInput.addEventListener('input', syncNotesForTarget);

    saveBtn.addEventListener('click', () => {
      const key = targetInput.value.trim().toLowerCase();
      if (!key) {
        statusEl.textContent = t('errNotesTargetRequired');
        targetInput.focus();
        return;
      }
      const all = loadAllNotes();
      all[key] = textarea.value;
      localStorage.setItem(NOTES_KEY, JSON.stringify(all));
      statusEl.textContent = tf('notesSavedMsg', { target: key, time: new Date().toLocaleTimeString() });
    });

    exportBtn.addEventListener('click', () => {
      const target = targetInput.value.trim();
      if (!target) {
        statusEl.textContent = t('errNotesExportTargetRequired');
        targetInput.focus();
        return;
      }
      const key = target.toLowerCase();
      const allNotes = loadAllNotes();
      const notes = textarea.value || allNotes[key] || '_No notes recorded._';
      const history = loadHistory().filter((h) => h.target.toLowerCase().includes(key));

      const md = [
        `# BountyBox Security Report — ${target}`,
        `Exported: ${new Date().toISOString()}`,
        '',
        '## Notes',
        notes,
        '',
        `## Run History (${history.length} run(s))`,
        ...(history.length
          ? history.map((h) => `- **${h.toolName}** (\`${h.target}\`) at ${h.timestamp}: ${h.summary}`)
          : ['_No matching runs in history._'])
      ].join('\n');

      downloadMarkdown(`bountybox-report-${target.replace(/[^a-z0-9.-]/gi, '_')}.md`, md);
      statusEl.textContent = tf('notesExportedMsg', { target });
    });
  }

  function setupScrollSpy() {
    const sections = document.querySelectorAll('.phase-section');
    const dockItems = document.querySelectorAll('.dock-item[data-spy]');
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            const id = entry.target.id;
            dockItems.forEach((d) => d.classList.toggle('active', d.getAttribute('data-spy') === id));
          }
        });
      },
      { rootMargin: '-30% 0px -55% 0px' }
    );
    sections.forEach((s) => observer.observe(s));
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('.lang-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        currentLang = btn.getAttribute('data-lang');
        document.querySelectorAll('.lang-btn').forEach((b) => b.classList.toggle('active', b === btn));
        applyTranslations();
      });
    });

    document.getElementById('toolSearchInput').addEventListener('input', applySearchAndFilter);

    document.querySelectorAll('#phaseFilterPills .pill').forEach((pill) => {
      pill.addEventListener('click', () => {
        document.querySelectorAll('#phaseFilterPills .pill').forEach((p) => p.classList.toggle('active', p === pill));
        applySearchAndFilter();
      });
    });

    document.getElementById('clearHistoryBtn').addEventListener('click', () => {
      localStorage.removeItem(HISTORY_KEY);
      renderHistory();
    });

    const modal = document.getElementById('toolsIndexModal');
    document.getElementById('openIndexBtn').addEventListener('click', () => (modal.hidden = false));
    document.getElementById('closeIndexBtn').addEventListener('click', () => (modal.hidden = true));
    modal.addEventListener('click', (e) => {
      if (e.target === modal) modal.hidden = true;
    });

    applyTranslations();
    setupFullRecon();
    setupNotesAndReport();
    setupScrollSpy();

    fetch('/api/health')
      .then((r) => r.json())
      .then((h) => {
        if (h && typeof h.templateCount === 'number') {
          templateCount = h.templateCount;
          const tplTool = ALL_TOOLS_CATALOG.find((x) => x.id === 'vuln-scanner');
          if (tplTool) {
            const descEl = document.querySelector('#card-vuln-scanner .card-desc');
            if (descEl) descEl.textContent = getToolDesc('vuln-scanner', tplTool.desc);
            renderToolsIndex();
          }
        }
      })
      .catch(() => {});
  });
})();
