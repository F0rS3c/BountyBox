# BountyBox Security Report — general
Exported: 2026-11-26T03:48:44.219Z

## Notes
Test note: testphp.vulnweb.com DNS A 44.228.249.3

## Run History (25 run(s))
- **Full Recon Pipeline** (`testphp.vulnweb.com`) at 2026-11-26T03:47:23.716Z: Full Recon stopped at 1. Subdomain Finder: The operation was aborted due to timeout (saved 0 stage(s)).
- **Subdomain Finder** (`example.com`) at 2026-11-26T03:46:16.000Z: The operation was aborted due to timeout
- **Live Host Probe** (`example.com`) at 2026-11-26T03:45:55.726Z: Probed 1 host(s): 1 live, 0 unreachable.
- **WHOIS / RDAP** (`example.com`) at 2026-11-26T03:45:44.722Z: RDAP record loaded for example.com (Registrar: RESERVED-Internet Assigned Numbers Authority).
- **CVE Search** (`nginx`) at 2026-11-26T03:45:34.226Z: Found 15 CVE(s) matching "nginx".
- **CORS Misconfig Check** (`http://testphp.vulnweb.com`) at 2026-11-26T03:44:09.231Z: The operation was aborted due to timeout
- **Open Redirect Check** (`http://testphp.vulnweb.com`) at 2026-11-26T03:43:20.753Z: Tested 7 redirect parameters: no external redirect to evil.example.com.
- **SQLi Error Probe** (`http://testphp.vulnweb.com/artists.php?artist=1`) at 2026-11-26T03:41:44.353Z: The operation was aborted due to timeout
- **Reflected XSS Probe** (`http://testphp.vulnweb.com/search.php?test=query`) at 2026-11-26T03:41:05.604Z: The operation was aborted due to timeout
- **Vulnerability Scanner** (`http://testphp.vulnweb.com`) at 2026-11-26T03:40:25.746Z: Ran 22 template(s) against http://testphp.vulnweb.com/: 0 finding(s).
- **Headers & TLS** (`http://testphp.vulnweb.com`) at 2026-11-26T03:37:25.581Z: The operation was aborted due to timeout
- **Directory Fuzz** (`http://testphp.vulnweb.com`) at 2026-11-26T03:36:38.757Z: The operation was aborted due to timeout
- **Endpoint Extractor** (`http://testphp.vulnweb.com/search.php?test=queryhttp://testphp.vulnweb.com/artis`) at 2026-11-26T03:35:59.840Z: Extracted 1 unique path(s) and 1 parameter(s).
- **Robots & Sitemap** (`http://testphp.vulnweb.com`) at 2026-11-26T03:35:31.211Z: The operation was aborted due to timeout
- **GitHub Dork Builder** (`testphp.vulnweb.com`) at 2026-11-26T03:35:08.878Z: Generated 10 GitHub code-search dork links for testphp.vulnweb.com (no scraping performed).
- **Subdomain Takeover Check** (`testphp.vulnweb.com`) at 2026-11-26T03:34:59.132Z: Checked 1 host(s): no known dangling-service CNAME fingerprints matched.
- **JS Secrets Finder** (`http://testphp.vulnweb.com`) at 2026-11-26T03:34:41.076Z: The operation was aborted due to timeout
- **Wayback URLs** (`testphp.vulnweb.com`) at 2026-11-26T03:34:13.311Z: archive.org CDX API timed out after 10s.
- **Tech Detect** (`https://example.com`) at 2026-11-26T03:33:54.235Z: Detected 1 technology signature(s) on https://example.com/.
- **Tech Detect** (`http://testphp.vulnweb.com`) at 2026-11-26T03:33:37.944Z: The operation was aborted due to timeout
- **IP & ASN Info** (`testphp.vulnweb.com`) at 2026-11-26T03:33:14.245Z: testphp.vulnweb.com resolves to 44.228.249.3 (AS16509, Amazon.com, Inc., United States (US)).
- **WHOIS / RDAP** (`testphp.vulnweb.com`) at 2026-11-26T03:33:03.796Z: No RDAP record found for testphp.vulnweb.com.
- **DNS Records** (`testphp.vulnweb.com`) at 2026-11-26T03:32:47.654Z: Retrieved 2 DNS record(s) for testphp.vulnweb.com.
- **Live Host Probe** (`testphp.vulnweb.com`) at 2026-11-26T03:32:21.583Z: Probed 1 host(s): 0 live, 1 unreachable.
- **Subdomain Finder** (`testphp.vulnweb.com`) at 2026-11-26T03:31:46.605Z: The operation was aborted due to timeout