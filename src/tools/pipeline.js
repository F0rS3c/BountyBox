const { buildResult } = require('../utils/result');
const { extractDomain } = require('../utils/ssrf');
const recon = require('./recon');
const vuln = require('./vuln');

/**
 * Full Recon Pipeline (ACTIVE, heavy):
 * Chains Subdomain Finder -> Live Host Probe -> Tech Detect -> Vulnerability Scanner.
 * Stops gracefully if any stage returns 0 results or errors, preserving partial results.
 */
async function runFullRecon({ target }) {
  const startedAt = new Date().toISOString();
  const domain = extractDomain(target);
  const stages = [];
  let stoppedAtStage = null;
  let stopReason = null;

  // Stage 1: Subdomain Finder (PASSIVE)
  let subdomains = [];
  try {
    const subRes = await recon.runSubdomainFinder({ target: domain });
    subdomains = (subRes.meta?.subdomains || []).slice(0, 10);
    if (subdomains.length === 0) {
      subdomains = [domain];
      subRes.summary = `${subRes.summary} — no subdomains found, continuing with the target itself.`;
      if (subRes.status === 'error') subRes.status = 'partial';
    }
    stages.push({ stage: '1. Subdomain Finder', result: subRes });
  } catch (err) {
    subdomains = [domain];
    stages.push({
      stage: '1. Subdomain Finder',
      result: buildResult({
        tool: 'subdomain-finder',
        target: domain,
        startedAt,
        status: 'partial',
        summary: `Subdomain Finder failed (${err.message}) — no subdomains found, continuing with the target itself.`,
        findings: [],
        source: 'crt.sh'
      })
    });
  }

  // Stage 2: Live Host Probe (ACTIVE)
  let liveUrls = [];
  if (!stoppedAtStage) {
    try {
      const probeRes = await recon.runLiveHostProbe({ target: subdomains.join('\n') });
      stages.push({ stage: '2. Live Host Probe', result: probeRes });
      if (probeRes.status === 'error') {
        stoppedAtStage = '2. Live Host Probe';
        stopReason = probeRes.summary || 'Live Host Probe failed.';
      } else {
        liveUrls = (probeRes.meta?.hosts || [])
          .filter((h) => h.alive && h.url)
          .map((h) => h.url)
          .slice(0, 5);
        if (liveUrls.length === 0) {
          stoppedAtStage = '2. Live Host Probe';
          stopReason = 'No live hosts responded over HTTP/HTTPS; pipeline stopped gracefully.';
        }
      }
    } catch (err) {
      stoppedAtStage = '2. Live Host Probe';
      stopReason = err.message || 'Live Host Probe threw an error.';
    }
  }

  // Stage 3: Tech Detect on live hosts (ACTIVE)
  if (!stoppedAtStage) {
    try {
      const techFindings = [];
      for (const url of liveUrls) {
        const tRes = await recon.runTechDetect({ target: url });
        for (const f of tRes.findings || []) {
          techFindings.push({ ...f, title: `${url} — ${f.title}` });
        }
      }
      stages.push({
        stage: '3. Tech Detect',
        result: buildResult({
          tool: 'tech-detect',
          target: liveUrls.join(', '),
          startedAt,
          status: 'ok',
          summary: `Scanned ${liveUrls.length} live host(s): ${techFindings.length} technology signature(s) detected.`,
          findings: techFindings,
          source: 'live probe (built-in fingerprints)'
        })
      });
    } catch (err) {
      stoppedAtStage = '3. Tech Detect';
      stopReason = err.message || 'Tech Detect failed.';
    }
  }

  // Stage 4: Vulnerability Scanner on live hosts (ACTIVE)
  if (!stoppedAtStage) {
    try {
      const vulnFindings = [];
      for (const url of liveUrls) {
        const vRes = await vuln.runVulnScanner({ target: url });
        for (const f of vRes.findings || []) {
          vulnFindings.push({ ...f, title: `${url} — ${f.title}` });
        }
      }
      stages.push({
        stage: '4. Vulnerability Scanner',
        result: buildResult({
          tool: 'vuln-scanner',
          target: liveUrls.join(', '),
          startedAt,
          status: 'ok',
          summary: `Scanned ${liveUrls.length} live host(s): ${vulnFindings.length} template finding(s).`,
          findings: vulnFindings,
          source: 'BountyBox template engine'
        })
      });
    } catch (err) {
      stoppedAtStage = '4. Vulnerability Scanner';
      stopReason = err.message || 'Vulnerability Scanner failed.';
    }
  }

  const allFindings = stages.flatMap((s) =>
    (s.result.findings || []).map((f) => ({
      ...f,
      title: `[${s.stage}] ${f.title}`
    }))
  );

  const status = stoppedAtStage ? 'partial' : 'ok';
  const summary = stoppedAtStage
    ? `Full Recon stopped at ${stoppedAtStage}: ${stopReason} (saved ${stages.length} stage(s)).`
    : `Full Recon completed all 4 stages for ${domain}: ${allFindings.length} total item(s).`;

  return buildResult({
    tool: 'full-recon',
    target: domain,
    startedAt,
    status,
    summary,
    findings: allFindings,
    source: 'Full Recon Pipeline',
    meta: {
      stoppedAtStage,
      stopReason,
      stages
    }
  });
}

module.exports = { runFullRecon };
