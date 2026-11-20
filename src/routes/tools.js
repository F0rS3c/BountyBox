const express = require('express');
const { rateLimitMiddleware } = require('../utils/rateLimit');
const { buildResult } = require('../utils/result');
const recon = require('../tools/recon');
const content = require('../tools/content');
const vuln = require('../tools/vuln');
const helpers = require('../tools/helpers');
const pipeline = require('../tools/pipeline');

const router = express.Router();

const TOOL_REGISTRY = {
  // Phase 1 — Recon
  'subdomain-finder': { fn: recon.runSubdomainFinder, active: false, heavy: false },
  'live-host-probe': { fn: recon.runLiveHostProbe, active: true, heavy: true },
  'dns-records': { fn: recon.runDnsRecords, active: false, heavy: false },
  'whois-rdap': { fn: recon.runWhoisRdap, active: false, heavy: false },
  'ip-asn': { fn: recon.runIpAsn, active: false, heavy: false },
  'tech-detect': { fn: recon.runTechDetect, active: true, heavy: false },
  'wayback-urls': { fn: recon.runWaybackUrls, active: false, heavy: false },
  'js-secrets-finder': { fn: recon.runJsSecretsFinder, active: true, heavy: true },
  'subdomain-takeover': { fn: recon.runSubdomainTakeover, active: false, heavy: false },
  'github-dork-builder': { fn: recon.runGitHubDorkBuilder, active: false, heavy: false },

  // Phase 2 — Content Discovery
  'robots-sitemap': { fn: content.runRobotsSitemap, active: true, heavy: false },
  'endpoint-extractor': { fn: content.runEndpointExtractor, active: (body) => body?.crawl === true, heavy: false },
  'parameter-miner': { fn: content.runParameterMiner, active: false, heavy: false },
  'directory-fuzz': { fn: content.runDirectoryFuzz, active: true, heavy: true },

  // Phase 2 — Vulnerability Checks
  'headers-tls': { fn: vuln.runHeadersTls, active: true, heavy: false },
  'vuln-scanner': { fn: vuln.runVulnScanner, active: true, heavy: true },
  'reflected-xss': { fn: vuln.runReflectedXss, active: true, heavy: false },
  'sqli-probe': { fn: vuln.runSqliProbe, active: true, heavy: false },
  'open-redirect': { fn: vuln.runOpenRedirect, active: true, heavy: false },
  'cors-check': { fn: vuln.runCorsCheck, active: true, heavy: false },

  // Phase 2 — Helpers
  'http-inspector': { fn: helpers.runHttpInspector, active: true, heavy: false },
  'cve-search': { fn: helpers.runCveSearch, active: false, heavy: false },

  // Phase 3 — Full Recon Pipeline
  'full-recon': { fn: pipeline.runFullRecon, active: true, heavy: true }
};

for (const [toolName, config] of Object.entries(TOOL_REGISTRY)) {
  const rateLimit = rateLimitMiddleware({ heavy: config.heavy });
  router.post(
    `/${toolName}`,
    (req, res, next) => {
      const startedAt = new Date().toISOString();
      const target = String(req.body?.target || '').trim();

      if (!target) {
        return res.status(400).json(
          buildResult({
            tool: toolName,
            target: '',
            startedAt,
            status: 'error',
            summary: 'Target is required.',
            findings: [],
            source: 'validation'
          })
        );
      }

      const isActive = typeof config.active === 'function' ? config.active(req.body) : config.active;
      if (isActive && req.body?.confirmed !== true) {
        return res.status(400).json(
          buildResult({
            tool: toolName,
            target,
            startedAt,
            status: 'error',
            summary: 'Permission confirmation is required before running an ACTIVE tool.',
            findings: [],
            source: 'safety-gate'
          })
        );
      }

      return rateLimit(req, res, next);
    },
    async (req, res) => {
      const startedAt = new Date().toISOString();
      const target = String(req.body?.target || '').trim();

      try {
        const result = await config.fn(req.body || {});
        return res.json(result);
      } catch (err) {
        const statusCode = err.message && err.message.includes('SSRF policy') ? 403 : 400;
        return res.status(statusCode).json(
          buildResult({
            tool: toolName,
            target,
            startedAt,
            status: 'error',
            summary: err.message || 'Tool execution failed.',
            findings: [],
            source: 'bountybox'
          })
        );
      }
    }
  );
}

module.exports = router;
