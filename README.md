# Web-Based Security Misconfiguration Detection and Remediation System

B.Tech final-year ethical-hacking capstone. A complete Flask + SQLite web application with three integrated modules:

| Module | Page | What it does |
|---|---|---|
| 1. Website Configuration Analysis | `/module1` | URL validation, availability, HTTP status, response time (3 samples), HTTP vs HTTPS, redirect chain, TLS certificate inspection, response headers, cookies |
| 2. Security Misconfiguration Detection | `/module2` | Reads the **stored Module 1 result**, classifies security headers, cookies, TLS and information disclosure, and runs safe read-only directory-listing / exposed-file probes. Every finding has severity, Confirmed/Potential label, affected configuration and evidence |
| 3. Risk Assessment and Remediation | `/module3` | Reads the **stored Module 2 findings**, computes a weighted score, statistics and priorities, writes a remediation plan, stores history, produces the PDF |

Plus: login/registration, dashboard (Chart.js), scan history, per-scan detail page, PDF report page.

> **Authorized use only.** Scan only systems you own or have written permission to test. The tool sends safe GET requests only, but it is still scanning.

## 1. Install and run

```bash
cd security_misconfiguration_system
python -m venv venv
source venv/bin/activate            # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000 and sign in with **admin / Admin@123** (created on first start; change it with `ADMIN_USER` / `ADMIN_PASSWORD` env vars *before first run*, or register a new account on the login page).

The UI loads Bootstrap, Bootstrap Icons and Chart.js from the jsDelivr CDN, so the browser needs internet access. For offline demos, download those three files into `static/vendor/` and update the `<link>/<script>` tags in `templates/base.html` and `login.html`.

## 2. Try it against a safe lab target

**Built-in lab (no extra install)**
```bash
python lab/run_lab.py     # vulnerable app :5001, hardened app :5002
```
Scan `http://127.0.0.1:5001` (many findings, score 0) and `http://127.0.0.1:5002` (clean, score ~96) from the dashboard's **Quick scan** or step by step through Modules 1 -> 2 -> 3.

**OWASP Juice Shop**: `docker run -p 3000:3000 bkimminich/juice-shop` -> scan `http://localhost:3000`. Expect missing/weak headers, CORS wildcard, `/ftp/` directory listing containing `.bak` files (Critical).

**DVWA**: run it in Docker/XAMPP and scan `http://localhost/` (or `http://localhost:8080/DVWA/`; the scanner also probes paths under the URL you supply). Expect cookie flag findings (PHPSESSID without Secure/HttpOnly/SameSite), Server/X-Powered-By disclosure and possibly directory listings on `/config/`, `/docs/`, `/external/`.

## 3. Tests
```bash
python -m unittest discover -s tests -t . -v
```
42 tests, no extra dependencies (the TLS test needs the `openssl` CLI and is skipped without it). The integration tests start the lab apps on random ports and drive the real Flask API.

| Requirement | Test |
|---|---|
| URL validation, SSRF blocking (metadata, private ranges, obfuscated loopback, credentials, schemes) | `tests/test_url_guard.py`, `test_integration::test_02/03`, `RedirectSafetyTests` |
| Connectivity, HTTP/HTTPS, response time, unreachable target | `test_integration::test_04/10` |
| SSL certificate inspection (self-signed lab cert, days remaining, TLS version) | `TlsTests` |
| Security headers, disclosure, CORS | `test_analyzers.py`, `test_detection_risk.py` |
| Cookie analysis | `test_analyzers.py::CookieTests`, `test_detection_risk.py` |
| Directory listing / exposed files | `test_analyzers.py::DirectoryTests`, `test_integration::test_10` |
| Severity classification, risk score, remediation coverage | `test_detection_risk.py::RiskTests` |
| Module 1 -> 2 -> 3 data flow, persistence, history, user isolation, delete | `test_integration::test_10/12` |
| PDF generation | `test_integration::test_10/13` |
| Dashboard data, page rendering, auth, CSRF, rate limit | `test_integration::test_01/10/14` |
| Hardened target scores high (no false positives) | `test_integration::test_11` |

## 4. Architecture
```
app.py                      Flask routes + REST API, auth, CSRF, rate limiting
config.py                   Settings (env-overridable)
database/db.py, models.py   SQLite schema + data-access functions
scanners/                   url_guard (SSRF), website_scanner (HTTP client + connectivity),
                            ssl_checker, header_analyzer, cookie_analyzer, directory_checker
modules/                    module1_configuration, module2_detection, module3_risk_assessment
reports/pdf_generator.py    ReportLab PDF
templates/, static/         Bootstrap 5 dark-navy UI; static/js/app.js holds shared renderers
lab/                        Deliberately vulnerable + hardened local targets
tests/                      unittest suite
instance/database.db        Created automatically on first start
```

**Data flow.** `POST /api/module1/scan` stores a row in `scans` and `config_results` -> `POST /api/module2/detect {scan_id}` loads that stored config, adds directory probes, writes `findings` -> `POST /api/module3/assess {scan_id}` loads those findings, writes `risk_results`, `remediations`, `scan_history`. Nothing is hard-coded or random: findings only exist if the evidence was observed.

**Database tables**: `users`, `scans`, `config_results`, `findings`, `risk_results`, `remediations`, `scan_history`.

### REST API (all require login + `X-CSRF-Token` header for writes)
| Method | Path | Purpose |
|---|---|---|
| POST | `/api/module1/scan` | `{url, authorized:true}` -> run Module 1 |
| POST | `/api/module2/detect` | `{scan_id}` -> run Module 2 |
| POST | `/api/module3/assess` | `{scan_id}` -> run Module 3 |
| POST | `/api/scan/full` | all three modules in one call |
| GET | `/api/scans`, `/api/scans/<id>` | history / full stored results |
| DELETE | `/api/scans/<id>` | delete a scan |
| GET | `/api/dashboard` | dashboard statistics |
| GET | `/scans/<id>/report.pdf` | PDF download (after Module 3) |

## 5. Severity policy and risk scoring (document this in your report)

**Severity** (Module 2)
- **Critical**: sensitive data or service trust directly exposed: expired certificate, exposed `/.git/HEAD` or `/.env`, directory listing that shows backup/key/config-looking files.
- **High**: no HTTPS, directory listing (benign files), untrusted/self-signed/mismatched certificate, TLS 1.0/1.1 accepted.
- **Medium**: missing CSP / X-Frame-Options / HSTS (on HTTPS), HTTP not redirecting to HTTPS, session-like cookies without Secure/HttpOnly, SameSite=None without Secure, certificate expiring within 30 days.
- **Low**: missing X-Content-Type-Options / Referrer-Policy, weak header values, version/technology disclosure, CORS wildcard, other cookie flags.
- **Informational**: Permissions-Policy missing, Server banner without version.

**Confidence**: *Confirmed* = directly observed (e.g. a directory listing was returned). *Potential* = an indicator needing manual review (weak CSP, CORS wildcard, missing SameSite, plain HTTP on a custom port).

**Score** (Module 3)
```
risk_points    = sum(severity_weight x confidence_factor)
security_score = max(0, 100 - risk_points)
weights: Critical 25 | High 15 | Medium 8 | Low 3 | Informational 0
confidence: Confirmed 1.0 | Potential 0.5
level: 90-100 Low | 75-89 Moderate | 50-74 High | 0-49 Critical
override: any confirmed Critical finding => at least "High"
```
The per-finding contribution table is shown on the Risk page and stored with the assessment, so every score can be audited.

## 6. Safety controls
- **Authorization**: checkbox is mandatory in the UI *and* enforced server-side; the confirmation time is stored per scan.
- **SSRF**: only http/https, no embedded credentials; every resolved IP is checked; cloud metadata (169.254.169.254, metadata.google.internal, fd00:ec2::254, 100.100.100.200 ...) and link-local always blocked; private RFC1918/ULA ranges blocked unless `ALLOW_PRIVATE_NETWORKS=1`; loopback allowed only when `APP_ENV=development` (default) or `ALLOW_LOCALHOST=1`. Redirects are followed manually and each hop is re-validated. Set `APP_ENV=production` for any deployed instance.
- **Safe requests**: GET only, 6 s timeout, 256 KB body cap, <=5 redirects, 0.25 s minimum delay between requests, 80 requests per scan, per-user scan rate limit (10/min), login throttling.
- **No secrets stored**: cookie values are discarded; `.env` evidence lists variable names only.
- **App hardening**: password hashing, CSRF tokens, session rotation on login, HttpOnly/SameSite session cookie, output escaping in the UI and PDF, per-user data isolation.

## 7. Known limitations (state these honestly in your viva)
- DNS pinning: a hostname is validated, then resolved again by the HTTP library; a rebinding attacker could in theory differ between the two lookups. TLS inspection does connect to the validated IP.
- TLS legacy-protocol detection only reports versions the server *demonstrably accepted*; a failed probe is inconclusive.
- Cookies and headers come from the landing page only (after redirects); authenticated areas are not crawled.
- Directory detection uses a fixed list of common paths plus signature matching; it is not a crawler.
- Rate limiting is in-memory (single process). Use a shared store for multi-worker deployments.
- Scans run synchronously inside the request (up to about a minute on slow targets).

## 8. Troubleshooting
- *"Localhost targets are only allowed in development mode"* -> run with `APP_ENV=development` (default) or `ALLOW_LOCALHOST=1`.
- *Private lab VM (192.168.x.x) blocked* -> `ALLOW_PRIVATE_NETWORKS=1 python app.py`.
- *Charts missing* -> the browser could not reach the CDN (see section 1).
- Reset everything: stop the app and delete `instance/database.db`.
