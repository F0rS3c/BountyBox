---
name: security-projects
description: Builds and fixes security web apps (the Moroccan Web Security Observatory and the BountyBox bug bounty toolbox) following the owner's design system, Node.js/Express server-side architecture, data-honesty rules, and permission-safety rules. Use when working on either project, or when building security tooling in the same style.
---

# Security Projects

Two apps, one set of rules. The Moroccan Web Security Observatory (port 3000) is a passive scanner with a live .ma leaderboard. BountyBox (port 3001) is a downloadable bug bounty toolbox where every tool is reimplemented from scratch in Node.js.

## Stack and architecture

- Node.js + Express backend, static frontend served by the same server. `npm install && npm start`. Ports are configurable with a PORT env variable. Never build these as pure static sites: the tools run server-side (browsers block cross-origin fetching via CORS).
- Every tool is a backend endpoint (`POST /api/tools/<name>`) returning real JSON. The frontend never fetches targets directly and never fakes results.
- Observatory: port 3000. BountyBox: port 3001. Separate folders, separate repos. Never merge them into one project.

## Design system (both apps)

- Dark security-console theme: near-black background #0A0A0B, off-white text, ONE accent emerald #00E676. Red only for critical/fail, amber only for warnings.
- Archivo for huge uppercase headlines, JetBrains Mono for data, URLs, code and results.
- Numbered sections, floating pill dock nav at the bottom with scroll-spy.
- Language toggle FR/AR/EN translating the whole UI, Arabic in proper RTL. Observatory is FR-first, BountyBox is EN-first.
- No video, no 3D. Mobile layout at 390px must be unclipped. Every page has a footer (project name, © 2026, permission disclaimer, section links).

## Data honesty (never break these)

- NEVER hardcode or invent results. Every result shows its source (crt.sh, archive.org, live probe, template id) and a timestamp.
- If a tool finds nothing, say so clearly. Never simulate data.
- Observatory leaderboard scores are scanned live, never hardcoded. Do not pre-scan or hardcode any domain's score.

## Safety (never break these)

- SSRF protection on every tool: block private IP ranges, localhost, link-local and cloud metadata endpoints (169.254.169.254).
- Rate limiting: max 1 heavy scan per 10 seconds per IP, max 20 tool runs per minute per IP. 10s timeout on every outbound request.
- Disclaimer on the home page and above every active tool: "Only test targets you own or have permission to test."
- Never display secrets or file contents found in responses (API keys, tokens, passwords, .env/.git contents). Report only that a finding exists, where, and its type.
- Observatory is PASSIVE checks only. BountyBox ACTIVE tools are locked behind a per-run checkbox: "I confirm I have permission to test this target and it is in scope."

## BountyBox rule: the tools are ours

- Every BountyBox tool is implemented from scratch in this repo, in Node.js. Do NOT wrap, call, shell out to, or git clone other people's tools (no subfinder, nuclei, httpx, naabu, katana, ffuf, amass binaries). No `child_process` calls to external security tools. No Go, no Python, no cloned repos.
- The Vulnerability Scanner is our own template engine: check definitions live in a `templates/` folder (one JSON file per check). Ship at least 20 templates. Adding a check = adding one JSON file.

## Observatory specifics

- Scoring weights: security headers 40, HTTPS/TLS 25, cookies 15, information disclosure 10, DNS/email 10. Grades A+ to F.
- /.env and /.git/config: only flag as exposed when the response BODY actually contains sensitive content (secret patterns for .env, `[core]` + `repositoryformatversion` for .git/config). A bare HTTP 200 is not proof.
- If a target returns HTTP 403/401/429/5xx, say so clearly, mark categories verified vs non-verified, and cap the score — never silently award a good grade on a blocked scan.

## Working with Antigravity (quota)

- The user is on Google AI Pro: protect the quota. Prefer one-shot complete prompts, cheap models (Gemini Flash) where possible, and small fix-ups over rebuilds. Never rebuild or redesign an app unless explicitly asked.
- When fixing: apply only the requested fixes. Do not change the design, scoring weights, or working features.

## Verify before calling anything done

1. Each tool runs against https://example.com and returns real output (or a clear "nothing found").
2. No console errors; mobile layout (390px) unclipped; FR/AR/EN toggle works; footer visible.
3. No secrets displayed anywhere in results.
4. No external binaries used (BountyBox): search the codebase for child_process calls to security tools.
5. Re-scan flows update the UI immediately with no manual refresh.
