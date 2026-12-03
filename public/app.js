(function () {
  const HISTORY_KEY = 'bountybox_history_v1';
  let currentLang = 'en';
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
    { num: '14', id: 'directory-fuzz', phase: '02', active: true, phaseReady: 2, fuzzExtras: true, note: 'Uses built-in 200-path wordlist (max 3 concurrent, ~30s at 150ms delay to avoid blocks). Full wordlists (SecLists) belong on a personal server.', name: 'Directory Fuzz', desc: 'Server-side path fuzzing against ~200 common paths (200/301/302/403).', placeholder: 'https://example.com' },

    // Phase 2 — 03 Vulnerability Checks
    { num: '15', id: 'headers-tls', phase: '03', active: true, phaseReady: 2, name: 'Headers & TLS', desc: 'Security headers score, TLS version, certificate details, and cookie flags (0–100 & grade).', placeholder: 'https://example.com' },
    { num: '16', id: 'vuln-scanner', phase: '03', active: true, phaseReady: 2, name: 'Vulnerability Scanner', desc: 'BountyBox JSON template engine running built-in checks from templates/.', placeholder: 'https://example.com' },
    { num: '17', id: 'reflected-xss', phase: '03', active: true, phaseReady: 2, note: 'Detection only: injects a harmless random alphanumeric canary (never alert() or script payloads).', name: 'Reflected XSS Probe', desc: 'Check if a harmless canary is reflected unencoded and identify its HTML/JS context.', placeholder: 'https://example.com/search?q=test' },
    { num: '18', id: 'sqli-probe', phase: '03', active: true, phaseReady: 2, note: 'Detection only: appends a single quote and checks for DB error patterns. No data extraction.', name: 'SQLi Error Probe', desc: 'Detect MySQL, Postgres, MSSQL, Oracle, and SQLite error signatures.', placeholder: 'https://example.com/item?id=1' },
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

  function t(key) {
    return (window.BOUNTYBOX_I18N[currentLang] && window.BOUNTYBOX_I18N[currentLang][key]) || window.BOUNTYBOX_I18N.en[key] || key;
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
    document.querySelectorAll('.sev-chip[data-sev]').forEach((chip) => {
      chip.textContent = severityLabel(chip.getAttribute('data-sev'));
    });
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
          <div class="history-summary">${escapeHtml(item.toolName)}: ${escapeHtml(item.summary)}</div>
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
        const detailHtml = isDorkLink
          ? `<a class="finding-link ltr-field" dir="ltr" href="${escapeHtml(f.evidence)}" target="_blank" rel="noopener noreferrer">${escapeHtml(f.detail)}</a>`
          : escapeHtml(f.detail || '');
        const evidenceHtml =
          tool.id === 'vuln-scanner' && f.evidence && !isDorkLink && !isInspectorBody
            ? `<div class="finding-evidence mono ltr-field" dir="ltr">${escapeHtml(f.evidence)}</div>`
            : '';
        const bodyPreview = isInspectorBody ? `<pre class="result-pre ltr-field" dir="ltr">${escapeHtml(f.evidence)}</pre>` : '';
        return `
        <li class="finding-item sev-${sev}">
          <div class="finding-head">
            ${sevChip}
            <div class="finding-title">${escapeHtml(f.title)}</div>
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
        ? `<div class="finding-detail discovery-line">Discovery: crawled ${result.meta.discovery.crawledPages?.length || 0} page(s), found ${result.meta.discovery.discoveredParams?.length || 0} parameter(s)${result.meta.discovery.discoveredParams?.length ? ' (' + escapeHtml(result.meta.discovery.discoveredParams.join(', ')) + ')' : ''}.</div>`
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
             <summary class="outcomes-summary">Per-template outcomes (${result.meta.outcomes.length} templates)</summary>
             <ul class="findings-list">
               ${result.meta.outcomes
                 .map((o) => {
                   const oSev = o.outcome === 'matched' ? (outcomeSevMap[o.id] || 'info') : o.outcome === 'error' ? 'low' : 'info';
                   const oChip = o.outcome === 'matched' ? `<span class="sev-chip sev-chip-${oSev}" data-sev="${oSev}">${escapeHtml(severityLabel(oSev))}</span>` : '';
                   return `<li class="finding-item sev-${o.outcome === 'matched' ? oSev : 'info'}">
                     <div class="finding-head">
                       ${oChip}
                       <div class="finding-title">[${escapeHtml(o.id)}] ${escapeHtml(o.name || o.id)} — <strong>${escapeHtml(o.outcome)}</strong></div>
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
      <textarea class="textarea enc-input ltr-field" dir="ltr" placeholder="Paste text, Base64, URL, hex, JWT, or hash"></textarea>
      <div class="input-row">
        <select class="input enc-mode">
          <option value="b64e">Base64 Encode</option>
          <option value="b64d">Base64 Decode</option>
          <option value="urle">URL Encode</option>
          <option value="urld">URL Decode</option>
          <option value="hexe">Hex Encode</option>
          <option value="hexd">Hex Decode</option>
          <option value="htmle">HTML Entities Encode</option>
          <option value="htmld">HTML Entities Decode</option>
          <option value="jwt">JWT Decode (signature not verified)</option>
          <option value="hash">Hash Identifier</option>
        </select>
        <button type="button" class="btn-primary enc-run">Transform</button>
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
          if (parts.length < 2) throw new Error('Invalid JWT format.');
          const decodePart = (p) => JSON.parse(atob(p.replace(/-/g, '+').replace(/_/g, '/')));
          res = JSON.stringify({ header: decodePart(parts[0]), payload: decodePart(parts[1]), signature: 'NOT VERIFIED (client-side decode only)' }, null, 2);
        } else if (mode === 'hash') {
          const s = val.trim();
          const matches = [];
          if (/^[a-f0-9]{32}$/i.test(s)) matches.push('MD5 / NTLM');
          if (/^[a-f0-9]{40}$/i.test(s)) matches.push('SHA-1');
          if (/^[a-f0-9]{64}$/i.test(s)) matches.push('SHA-256');
          if (/^[a-f0-9]{128}$/i.test(s)) matches.push('SHA-512');
          if (/^\$2[aby]\$\d{2}\$/.test(s)) matches.push('bcrypt');
          res = matches.length ? `Possible hash type(s): ${matches.join(', ')}` : 'Unknown hash format.';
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
      <input type="search" class="input payload-filter" placeholder="Filter payloads (XSS, SQLi, SSRF, SSTI, XXE, IDOR)" />
      <div class="finding-detail">Source: <a class="finding-link" href="https://portswigger.net/web-security/cross-site-scripting/cheat-sheet" target="_blank" rel="noopener noreferrer">PortSwigger Web Security Academy Cheat Sheets</a></div>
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
          <button type="button" class="btn-outline copy-pl-btn nowrap-btn" data-pl-idx="${i}">Copy</button>
        </li>`
        )
        .join('');
      listEl.querySelectorAll('.copy-pl-btn').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const item = filtered[Number(btn.getAttribute('data-pl-idx'))];
          await navigator.clipboard.writeText(item.payload);
          btn.textContent = t('copied');
          setTimeout(() => (btn.textContent = 'Copy'), 1200);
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
      { id: 'AV', label: 'Attack Vector', opts: [['N', 'Network', 0.85], ['A', 'Adjacent', 0.62], ['L', 'Local', 0.55], ['P', 'Physical', 0.2]] },
      { id: 'AC', label: 'Attack Complexity', opts: [['L', 'Low', 0.77], ['H', 'High', 0.44]] },
      { id: 'PR', label: 'Privileges Required', opts: [['N', 'None', 0.85], ['L', 'Low', 0.62], ['H', 'High', 0.27]] },
      { id: 'UI', label: 'User Interaction', opts: [['N', 'None', 0.85], ['R', 'Required', 0.62]] },
      { id: 'S', label: 'Scope', opts: [['U', 'Unchanged', 0], ['C', 'Changed', 1]] },
      { id: 'C', label: 'Confidentiality', opts: [['H', 'High', 0.56], ['L', 'Low', 0.22], ['N', 'None', 0]] },
      { id: 'I', label: 'Integrity', opts: [['H', 'High', 0.56], ['L', 'Low', 0.22], ['N', 'None', 0]] },
      { id: 'A', label: 'Availability', opts: [['H', 'High', 0.56], ['L', 'Low', 0.22], ['N', 'None', 0]] }
    ];

    body.innerHTML = `
      <div class="cvss-grid">
        ${metrics
          .map(
            (m) => `
          <label class="cvss-field">
            <span>${m.label} (${m.id})</span>
            <select class="input cvss-select" data-metric="${m.id}">
              ${m.opts.map(([code, label]) => `<option value="${code}">${code} — ${label}</option>`).join('')}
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
      let rating = 'None';
      if (baseScore >= 9.0) rating = 'Critical';
      else if (baseScore >= 7.0) rating = 'High';
      else if (baseScore >= 4.0) rating = 'Medium';
      else if (baseScore > 0) rating = 'Low';

      const vector = `CVSS:3.1/AV:${vals.AV}/AC:${vals.AC}/PR:${vals.PR}/UI:${vals.UI}/S:${vals.S}/C:${vals.C}/I:${vals.I}/A:${vals.A}`;
      body.querySelector('.cvss-out').innerHTML = `
        <div class="result-summary ok">Base Score: ${baseScore.toFixed(1)} (${rating})</div>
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
    const existingResults = {};
    grid.querySelectorAll('.tool-card').forEach((card) => {
      const id = card.getAttribute('data-tool-id');
      const input = card.querySelector('.tool-target-input');
      const resBox = card.querySelector('.result-box');
      if (id && input) existingValues[id] = input.value;
      if (id && resBox && !resBox.hidden) existingResults[id] = resBox.innerHTML;
    });

    const tools = ALL_TOOLS_CATALOG.filter((item) => item.phase === phaseCode && item.phaseReady <= 3);
    grid.innerHTML = tools
      .map((tool) => {
        const badgeClass = tool.active ? 'badge-active' : 'badge-passive';
        const badgeText = tool.active ? t('active') : t('passive');

        if (tool.customWidget) {
          return `
          <article class="card tool-card" id="card-${tool.id}" data-tool-id="${tool.id}" data-search="${escapeHtml((tool.name + ' ' + tool.desc + ' ' + tool.id).toLowerCase())}">
            <div class="card-header">
              <div>
                <div class="card-title-row">
                  <span class="card-num">${tool.num}</span>
                  <h3 class="card-title">${escapeHtml(tool.name)}</h3>
                  <span class="badge ${badgeClass}">${escapeHtml(badgeText)}</span>
                </div>
                <p class="card-desc">${escapeHtml(tool.desc)}</p>
              </div>
            </div>
            <div class="custom-widget-body"></div>
          </article>`;
        }

        const initialVal = existingValues[tool.id] !== undefined ? existingValues[tool.id] : (tool.defaultValue || '');
        const inputEl = tool.multiline
          ? `<textarea class="textarea tool-target-input ltr-field" dir="ltr">${escapeHtml(initialVal)}</textarea>`
          : `<input type="text" class="input tool-target-input ltr-field" dir="ltr" value="${escapeHtml(initialVal)}" />`;

        const waybackExtras = tool.waybackExtras
          ? `<div class="input-row">
               <input type="text" class="input wayback-ext ltr-field" dir="ltr" placeholder="Extension (js, php, json)" />
               <input type="text" class="input wayback-kw ltr-field" dir="ltr" placeholder="Keyword (admin, api, login)" />
             </div>`
          : '';

        const fuzzExtras = tool.fuzzExtras
          ? `<div class="input-row">
               <label class="fuzz-delay-label">
                 <span>${escapeHtml(t('delayLabel'))}:</span>
                 <input type="number" class="input fuzz-delay fuzz-delay-input ltr-field" dir="ltr" value="150" min="0" max="2000" />
               </label>
             </div>`
          : '';

        const crawlOption = tool.crawlOption
          ? `<label class="checkbox-label crawl-option-label">
               <input type="checkbox" class="crawl-live-checkbox" />
               <span>${escapeHtml(t('crawlLiveLabel'))}</span>
             </label>`
          : '';

        const inspectorExtras = tool.httpInspector
          ? `<div class="input-row">
               <select class="input inspector-method ltr-field" dir="ltr">
                 <option>GET</option><option>POST</option><option>PUT</option><option>DELETE</option><option>HEAD</option><option>OPTIONS</option>
               </select>
               <input type="text" class="input inspector-headers ltr-field" dir="ltr" placeholder='Headers JSON e.g. {"Accept":"application/json"}' />
             </div>
             <textarea class="textarea inspector-body ltr-field" dir="ltr" placeholder="Request body (optional)"></textarea>`
          : '';

        const noteHtml = tool.note ? `<div class="warn-note">${escapeHtml(tool.note)}</div>` : '';

        const showGate = tool.active || tool.crawlOption;
        const activeGate = showGate
          ? `<div class="active-gate" ${tool.crawlOption ? 'hidden' : ''}>
               <div class="active-gate-note">${escapeHtml(t('disclaimer'))}</div>
               <label class="checkbox-label">
                 <input type="checkbox" class="permission-checkbox" />
                 <span>${escapeHtml(t('activeCheck'))}</span>
               </label>
             </div>`
          : '';

        return `
        <article class="card tool-card" id="card-${tool.id}" data-tool-id="${tool.id}" data-search="${escapeHtml((tool.name + ' ' + tool.desc + ' ' + tool.id).toLowerCase())}">
          <div class="card-header">
            <div>
              <div class="card-title-row">
                <span class="card-num">${tool.num}</span>
                <h3 class="card-title">${escapeHtml(tool.name)}</h3>
                <span class="badge ${badgeClass}">${escapeHtml(badgeText)}</span>
              </div>
              <p class="card-desc">${escapeHtml(tool.desc)}</p>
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
            <button type="button" class="btn-primary run-tool-btn" ${tool.active ? 'disabled' : ''}>${escapeHtml(t('runBtn'))}</button>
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

      if (existingResults[tool.id]) {
        const resBox = card.querySelector('.result-box');
        if (resBox) {
          resBox.hidden = false;
          resBox.innerHTML = existingResults[tool.id];
        }
      }

      const runBtn = card.querySelector('.run-tool-btn');
      const checkbox = card.querySelector('.permission-checkbox');
      const crawlCheck = card.querySelector('.crawl-live-checkbox');
      const gateDiv = card.querySelector('.active-gate');
      const targetInput = card.querySelector('.tool-target-input');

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
          renderToolResult(tool, {
            status: 'error',
            summary: 'Target is required.',
            findings: [],
            source: 'validation',
            finishedAt: new Date().toISOString()
          });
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
          renderToolResult(tool, data);
          saveHistoryEntry({
            toolId: tool.id,
            toolName: tool.name,
            target: target.slice(0, 80),
            summary: data.summary || data.status,
            timestamp: data.finishedAt || new Date().toISOString()
          });
        } catch (err) {
          renderToolResult(tool, {
            status: 'error',
            summary: err.message || 'Network error',
            findings: [],
            source: 'client',
            finishedAt: new Date().toISOString()
          });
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
          <td><strong>${escapeHtml(tool.name)}</strong></td>
          <td>${tool.phase}</td>
          <td>${modeBadge}</td>
          <td>${escapeHtml(tool.desc)}</td>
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
      phase: 'Phase 0 — Scope',
      repoUrl: 'https://github.com/jhaddix/tbhm',
      tools: [{ label: 'Open WHOIS / RDAP', id: 'card-whois-rdap' }],
      items: [
        'Parse the bug bounty program policy & safe harbor rules',
        'List all in-scope domains, wildcards, APIs, and mobile apps',
        'Document explicitly out-of-scope assets and forbidden tests'
      ]
    },
    {
      phase: 'Phase 1 — Recon',
      repoUrl: 'https://github.com/jhaddix/tbhm',
      tools: [
        { label: 'Open Subdomain Finder', id: 'card-subdomain-finder' },
        { label: 'Open Live Host Probe', id: 'card-live-host-probe' },
        { label: 'Open GitHub Dork Builder', id: 'card-github-dork-builder' },
        { label: 'Open Takeover Check', id: 'card-subdomain-takeover' }
      ],
      items: [
        'Seed domains → acquisitions → ASN / IP ranges → reverse WHOIS',
        'Subdomain enumeration (crt.sh, DNS, permutations)',
        'Probe live web hosts (status, title, tech stack)',
        'Run GitHub dorks & check for dangling subdomain takeovers'
      ]
    },
    {
      phase: 'Phase 2 — Mapping',
      repoUrl: 'https://github.com/jhaddix/tbhm',
      tools: [
        { label: 'Open Robots & Sitemap', id: 'card-robots-sitemap' },
        { label: 'Open Endpoint Extractor', id: 'card-endpoint-extractor' },
        { label: 'Open Parameter Miner', id: 'card-parameter-miner' }
      ],
      items: [
        'Spider the application and map every feature & role',
        'Note file uploads, APIs, profile sections, and third-party integrations',
        'Catalog error pages and build the Haddix "heat map" of high-risk areas'
      ]
    },
    {
      phase: 'Phase 3 — Testing',
      repoUrl: 'https://github.com/jhaddix/tbhm',
      tools: [
        { label: 'Open Vulnerability Scanner', id: 'card-vuln-scanner' },
        { label: 'Open Reflected XSS Probe', id: 'card-reflected-xss' },
        { label: 'Open SQLi Error Probe', id: 'card-sqli-probe' }
      ],
      items: [
        'Authentication, session management, and CSRF checks',
        'XSS, SQLi, SSRF, file upload, and template injection',
        'IDOR, privilege escalation, business logic, and transport security'
      ]
    }
  ];

  const OWASP_TOP_10 = [
    { code: 'A01', name: 'Broken Access Control', desc: 'IDOR, missing function-level auth, CORS & open redirects.', toolId: 'card-cors-check', toolLabel: 'CORS / Redirect / Payloads' },
    { code: 'A02', name: 'Cryptographic Failures', desc: 'Weak TLS, missing HSTS, exposed secrets in JS or .env.', toolId: 'card-headers-tls', toolLabel: 'Headers & TLS' },
    { code: 'A03', name: 'Injection', desc: 'SQLi, XSS, SSTI, and command injection via unvalidated inputs.', toolId: 'card-sqli-probe', toolLabel: 'SQLi / XSS Probes' },
    { code: 'A04', name: 'Insecure Design', desc: 'Missing threat modeling and business logic flaws.', toolId: 'card-tbhm-checklist', toolLabel: 'TBHM Checklist' },
    { code: 'A05', name: 'Security Misconfiguration', desc: 'Default panels, directory listing, missing security headers.', toolId: 'card-vuln-scanner', toolLabel: 'Vulnerability Scanner' },
    { code: 'A06', name: 'Vulnerable & Outdated Components', desc: 'Known CVEs in detected servers, CMS, and libraries.', toolId: 'card-cve-search', toolLabel: 'CVE Search' },
    { code: 'A07', name: 'Identification & Authentication Failures', desc: 'Weak session cookies, JWT issues, exposed login endpoints.', toolId: 'card-encoder-lab', toolLabel: 'JWT / Encoder Lab' },
    { code: 'A08', name: 'Software & Data Integrity Failures', desc: 'Insecure CI/CD, unsigned updates, exposed .git configs.', toolId: 'card-vuln-scanner', toolLabel: 'Vulnerability Scanner' },
    { code: 'A09', name: 'Security Logging & Monitoring Failures', desc: 'Insufficient audit trails and alerting on active probes.', toolId: 'card-http-inspector', toolLabel: 'HTTP Inspector' },
    { code: 'A10', name: 'Server-Side Request Forgery (SSRF)', desc: 'Unvalidated server-side URL fetching to internal metadata.', toolId: 'card-payload-library', toolLabel: 'Payload Library' }
  ];

  const LEARNING_LINKS = [
    { name: 'PortSwigger Web Security Academy', url: 'https://portswigger.net/web-security', desc: 'Free, hands-on web vulnerability labs and cheat sheets.' },
    { name: 'HackTheBox', url: 'https://www.hackthebox.com/', desc: 'Interactive cybersecurity labs and offensive penetration testing machines.' },
    { name: 'TryHackMe', url: 'https://tryhackme.com/', desc: 'Guided browser-based security rooms for all skill levels.' },
    { name: 'PentesterLab', url: 'https://pentesterlab.com/', desc: 'Practical code-review and web exploitation exercises.' },
    { name: "NahamSec's Getting Started in Bug Bounty", url: 'https://www.nahamsec.com/getting-started-in-bug-bounty', desc: 'Foundational roadmap for starting in bug bounty hunting.' },
    { name: "The Bug Hunter's Methodology (TBHM)", url: 'https://github.com/jhaddix/tbhm', desc: "Jason Haddix's recon, mapping, and testing methodology repository." },
    { name: 'HackerOne Hacktivity', url: 'https://hackerone.com/hacktivity', desc: 'Publicly disclosed bug bounty reports from real programs.' },
    { name: 'SecLists Wordlists', url: 'https://github.com/danielmiessler/SecLists', desc: 'Standard collection of discovery, fuzzing, and payload wordlists.' }
  ];

  function renderTbhmWidget(card) {
    const body = card.querySelector('.custom-widget-body');
    let saved = {};
    try { saved = JSON.parse(localStorage.getItem(TBHM_KEY) || '{}'); } catch { saved = {}; }

    body.innerHTML = TBHM_PHASES.map((p, pIdx) => `
      <div class="result-box tbhm-phase-box">
        <div class="card-header tbhm-phase-head">
          <strong>${escapeHtml(p.phase)}</strong>
          <a class="finding-link tbhm-repo-link" href="${escapeHtml(p.repoUrl)}" target="_blank" rel="noopener noreferrer">TBHM Repo ↗</a>
        </div>
        <div class="tbhm-items">
          ${p.items.map((item, iIdx) => {
            const key = `${pIdx}-${iIdx}`;
            return `<label class="checkbox-label">
              <input type="checkbox" class="tbhm-tick" data-tbhm-key="${key}" ${saved[key] ? 'checked' : ''} />
              <span>${escapeHtml(item)}</span>
            </label>`;
          }).join('')}
        </div>
        <div class="result-actions tbhm-actions">
          ${p.tools.map((tl) => `<button type="button" class="btn-outline jump-tbhm-btn" data-jump="${tl.id}">${escapeHtml(tl.label)}</button>`).join('')}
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
      ${OWASP_TOP_10.map((o) => `
        <li class="finding-item owasp-row">
          <div class="row-main">
            <div class="finding-title">${escapeHtml(o.code)} — ${escapeHtml(o.name)}</div>
            <div class="finding-detail">${escapeHtml(o.desc)}</div>
          </div>
          <button type="button" class="btn-outline jump-owasp-btn nowrap-btn" data-jump="${o.toolId}">${escapeHtml(o.toolLabel)}</button>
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
          <div class="finding-detail">${escapeHtml(l.desc)}</div>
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
        const stages = data.meta?.stages || [];

        const stageHtml = stages.map((s) => `
          <div class="finding-item stage-item">
            <div class="finding-title">${escapeHtml(s.stage)} — ${escapeHtml(s.result.summary)}</div>
            <div class="finding-detail">${(s.result.findings || []).slice(0, 15).map((f) => escapeHtml(f.title)).join(' · ') || 'No findings'}</div>
          </div>
        `).join('');

        const stopBanner = data.meta?.stoppedAtStage
          ? `<div class="disclaimer-banner pipeline-stop-banner"><strong>Stopped at ${escapeHtml(data.meta.stoppedAtStage)}:</strong> ${escapeHtml(data.meta.stopReason)}</div>`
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

        saveHistoryEntry({
          toolId: 'full-recon',
          toolName: 'Full Recon Pipeline',
          target: data.target || target,
          summary: data.summary,
          timestamp: data.finishedAt || new Date().toISOString()
        });
      } catch (err) {
        resultBox.innerHTML = `<div class="result-summary error">${escapeHtml(err.message || 'Pipeline failed')}</div>`;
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
        statusEl.textContent = 'Please enter a target domain first (notes are saved per target).';
        targetInput.focus();
        return;
      }
      const all = loadAllNotes();
      all[key] = textarea.value;
      localStorage.setItem(NOTES_KEY, JSON.stringify(all));
      statusEl.textContent = `Saved notes for "${key}" at ${new Date().toLocaleTimeString()}.`;
    });

    exportBtn.addEventListener('click', () => {
      const target = targetInput.value.trim();
      if (!target) {
        statusEl.textContent = 'Please enter a target domain before exporting.';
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
      statusEl.textContent = `Exported report for "${target}".`;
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
          const tplTool = ALL_TOOLS_CATALOG.find((x) => x.id === 'vuln-scanner');
          if (tplTool) {
            tplTool.desc = `BountyBox JSON template engine running ${h.templateCount} built-in checks from templates/.`;
            const descEl = document.querySelector('#card-vuln-scanner .card-desc');
            if (descEl) descEl.textContent = tplTool.desc;
            renderToolsIndex();
          }
        }
      })
      .catch(() => {});
  });
})();
