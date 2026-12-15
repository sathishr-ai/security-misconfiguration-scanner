<div align="center">

<img src="docs/banner.svg" alt="SecConfig Scanner Banner" width="100%" />

<br/><br/>

<a href="https://security-misconfiguration-scanner.onrender.com">
  <img src="docs/live_button.svg" alt="Launch Live App" width="320" />
</a>

<br/><br/>

![Backend](https://img.shields.io/badge/BACKEND_API-RENDER_GUNICORN-10B981?style=for-the-badge&logo=render&logoColor=white)
![Python](https://img.shields.io/badge/PYTHON-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/FLASK-3.0+-000000?style=for-the-badge&logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/DATABASE-SQLITE-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![OWASP](https://img.shields.io/badge/SECURITY-OWASP_TOP_10-DC2626?style=for-the-badge)

<br/>

A production-deployed, SSRF-protected web security auditing platform unifying automated configuration reconnaissance, OWASP A05:2021 misconfiguration detection, deterministic risk scoring, Before-vs-After scan comparison, and copy-ready Nginx/Apache remediation reporting.

<br/>

**[Open Live App](https://security-misconfiguration-scanner.onrender.com)** • [Key Features](#-key-features) • [Architecture](#-system-architecture) • [Workflow](#-workflow-flowchart) • [Quick Start](#-local-setup) • [Deployment](#-cloud-deployment-render)

</div>

---

> **Authorized Use Only:** Designed strictly for authorized security auditing. All probes are safe and read-only (`GET` / `OPTIONS`), protected by strict SSRF validation and mandatory user authorization confirmation.

---

## ✨ Key Features

| Module / Feature | Capabilities |
| :--- | :--- |
| **1. Configuration Analysis** (`/module1`) | URL & SSRF validation, HTTP/HTTPS availability, redirect chain tracing, 3-sample latency check, SSL/TLS certificate trust & expiry inspection, response headers & cookie collection. |
| **2. Misconfiguration Detection** (`/module2`) | Missing/weak security headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), insecure cookies (`Secure`, `HttpOnly`, `SameSite`), exposed `.git` / `.env` / directory listings, OWASP Top 10:2021 tags, and opt-in **Deep Checks** (`OPTIONS`/`TRACE`, `robots.txt`, debug stack-trace probe, mixed content & SRI). |
| **3. Risk & Remediation** (`/module3`) | Deterministic weighted **Security Score (`0–100`)** & **Grade (`A+`–`F`)**, **What-If Score Simulator**, copy-ready **Nginx / Apache / Flask / PHP** fixes, and **ReportLab PDF** (with custom org branding), **JSON**, and **CSV** exports. |
| **Dashboard & Live Console** (`/`) | Interactive Chart.js severity distribution & score trend graphs, scan history, live terminal log, and Dark / Light theme toggle. |
| **Before vs After Compare** (`/compare`) | Side-by-side comparison of any two scans showing score delta, fixed issues, remaining issues, and newly introduced findings. |
| **Batch Multi-URL Scanner** (`/batch`) | Sequential scanning of up to 5 authorized URLs with progress tracking and a consolidated summary table. |

---

## 🏗 System Architecture

<div align="center">
  <img src="docs/System_Architecture_Diagram.png" alt="System Architecture Diagram" width="92%" />
</div>

---

## 🔄 Workflow Flowchart

<div align="center">
  <img src="docs/System_Workflow_Flowchart.png" alt="System Workflow Flowchart" width="92%" />
</div>

---

## 📊 Risk Scoring & Security Controls

```text
risk_points    = sum(severity_weight × confidence_factor)
security_score = max(0, 100 - risk_points)

Weights    : Critical = 25 | High = 15 | Medium = 8 | Low = 3 | Informational = 0
Confidence : Confirmed = 1.0 | Potential = 0.5
Grades     : A+ (95–100) | A (85–94) | B (70–84) | C (55–69) | D (40–54) | F (<40)
```

- **SSRF Protection (`scanners/url_guard.py`):** Restricts schemes to `http`/`https`, resolves DNS/IP before every request & redirect hop, and blocks private networks (`RFC1918`), loopback (in production), and cloud metadata IPs (`169.254.169.254`).
- **Application Hardening:** Password hashing (`werkzeug.security`), CSRF token enforcement, session rotation on login, `HttpOnly` / `SameSite` session cookies, per-user scan isolation, and sliding-window rate limiting.

---

## 📁 Project Structure

```text
security-misconfiguration-scanner/
├── app.py                  # Flask server, auth, CSRF, rate limiter, REST API & exports
├── config.py               # Environment-driven configuration & SSRF/rate-limit settings
├── Procfile                # Production Gunicorn entrypoint
├── requirements.txt        # Python dependencies (Flask, requests, reportlab, gunicorn)
├── database/               # SQLite schema & data-access layer
├── modules/                # 3-stage analysis, detection & risk engines
├── scanners/               # HTTP client, SSRF guard, TLS, headers, cookies, deep checks
├── reports/                # ReportLab PDF report builder
├── templates/              # Bootstrap 5 Jinja2 templates
├── static/                 # Dark/Light theme CSS & Chart.js/Simulator JS
└── docs/                   # Architecture & workflow diagrams
```

---

## 🚀 Local Setup

```bash
git clone https://github.com/sathishr-ai/security-misconfiguration-scanner.git
cd security-misconfiguration-scanner
python -m venv venv
# Windows: venv\Scripts\activate
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000** and sign in with `admin` / `Admin@123` (customizable via `ADMIN_USER` / `ADMIN_PASSWORD`), or register a new account.

---

## ☁️ Cloud Deployment (Render)

1. Connect this repository to **Render** as a **Web Service**.
2. **Build Command:** `pip install -r requirements.txt`
3. **Start Command:** `gunicorn app:app --workers 1 --threads 4`
4. **Environment Variables:**
   - `APP_ENV=production`
   - `SECRET_KEY=<random-32+-char-string>`
   - `ADMIN_PASSWORD=<strong-password>`
   - `SESSION_COOKIE_SECURE=true`

---

<div align="center">
  <sub>Developed by <b>Sathish R</b></sub>
</div>
