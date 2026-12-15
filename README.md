# Security Misconfiguration Detection & Remediation System

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0+-000000?logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?logo=sqlite&logoColor=white)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010%20Aligned-red)

A web-based security auditing application built with **Python, Flask, SQLite, Bootstrap 5, Chart.js, and ReportLab** that analyzes authorized websites for **OWASP A05:2021 Security Misconfigurations**, computes a deterministic risk score (`0–100`, Grade `A+`–`F`), and generates copy-ready **Nginx / Apache** remediation code along with **PDF, JSON, and CSV** audit reports.

> **Authorized Use Only:** Scan only systems you own or have explicit permission to test. All probes are safe and read-only (`GET` / `OPTIONS`), protected by SSRF validation and mandatory authorization confirmation.

---

## Key Features

- **3-Module Security Pipeline:**
  1. **Website Configuration Analysis (`/module1`)** — URL & SSRF validation, HTTP/HTTPS availability, redirect chain, latency measurement, SSL/TLS certificate expiry & trust check, response headers, cookies, and server disclosure.
  2. **Security Misconfiguration Detection (`/module2`)** — Missing/weak security headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), insecure cookie flags (`Secure`, `HttpOnly`, `SameSite`), directory listing & `.git`/`.env` exposure, OWASP Top 10 tagging, and optional **Deep Checks** (`OPTIONS`/`TRACE`, `robots.txt`, debug stack-trace probe, mixed content & SRI).
  3. **Risk Assessment & Remediation (`/module3`)** — Deterministic weighted Risk Score (`0–100`) & Grade (`A+`–`F`), **What-If Score Simulator**, copy-ready **Nginx / Apache** config snippets, and **ReportLab PDF** (with optional custom organization branding), **JSON**, and **CSV** exports.
- **Security Dashboard & Live Terminal (`/`)** — Chart.js severity distribution & score trend charts, live scanner console, Dark/Light theme toggle.
- **Before vs After Scan Comparison (`/compare`)** — Side-by-side diff of any two scans showing score delta, fixed issues, remaining issues, and newly introduced issues.
- **Batch Multi-URL Scanner (`/batch`)** — Scan up to 5 authorized URLs sequentially with a consolidated risk summary table.

---

## System Architecture

![System Architecture](docs/System_Architecture_Diagram.png)

## Workflow Flowchart

![Workflow Flowchart](docs/System_Workflow_Flowchart.png)

---

## Project Structure

```text
security-misconfiguration-scanner/
├── app.py                  # Flask application, auth, CSRF, rate limiter, REST API & exports
├── config.py               # Environment-driven configuration & SSRF/rate-limit settings
├── Procfile                # Production Gunicorn entrypoint for Render / cloud hosting
├── requirements.txt        # Python dependencies (Flask, requests, reportlab, gunicorn)
├── database/               # SQLite schema & Python data-access helpers (no .db data committed)
│   ├── db.py
│   └── models.py
├── modules/                # Core 3-stage pipeline engines
│   ├── module1_configuration.py
│   ├── module2_detection.py
│   └── module3_risk_assessment.py
├── scanners/               # Safe HTTP client, SSRF URL guard, TLS, headers, cookies, deep checks
├── reports/                # ReportLab PDF generator
├── templates/              # Bootstrap 5 Jinja2 HTML templates
├── static/                 # CSS (Dark/Light themes) & JS (Chart.js, simulator, terminal)
├── lab/                    # Local vulnerable (:5001) & hardened (:5002) test servers
├── tests/                  # Automated unit & integration test suite (42 tests)
└── docs/                   # Architecture & workflow diagrams
```

*(Note: `instance/database.db` and `instance/secret.key` are intentionally excluded via `.gitignore` and auto-created cleanly on first startup.)*

---

## Local Setup

```bash
git clone https://github.com/sathishr-ai/security-misconfiguration-scanner.git
cd security-misconfiguration-scanner
python -m venv venv
# Windows: venv\Scripts\activate
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000** and sign in with `admin` / `Admin@123` (or override defaults via `ADMIN_USER` / `ADMIN_PASSWORD` environment variables).

### Running Tests
```bash
python -m unittest discover -s tests -t . -v
```

---

## Cloud Deployment (Render.com)

1. Connect this GitHub repository to **Render** as a **Web Service**.
2. **Build Command:** `pip install -r requirements.txt`
3. **Start Command:** `gunicorn app:app --workers 1 --threads 4`
4. **Environment Variables:**
   - `APP_ENV=production`
   - `SECRET_KEY=<random-32+-char-string>`
   - `ADMIN_PASSWORD=<strong-password>`
