"""MODULE 3 - Risk Assessment and Remediation.

Scoring model (documented, deterministic, based only on stored findings)
-----------------------------------------------------------------------
    risk_points    = sum( severity_weight * confidence_factor )  over all findings
    security_score = max(0, 100 - risk_points)               (0-100, higher is better)

    severity weights : Critical 25, High 15, Medium 8, Low 3, Informational 0
    confidence factor: Confirmed 1.0, Potential 0.5

Risk level from score: 90-100 Low | 75-89 Moderate | 50-74 High | 0-49 Critical.
Override: any *confirmed* Critical finding raises the level to at least High.
"""
SEVERITY_WEIGHTS = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3, "Informational": 0}
CONFIDENCE_FACTORS = {"Confirmed": 1.0, "Potential": 0.5}
SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
LEVEL_RANK = {"Low": 0, "Moderate": 1, "High": 2, "Critical": 3}

METHOD_TEXT = ("risk_points = sum(severity weight x confidence factor); security score = max(0, 100 - risk_points). "
               "Weights: Critical 25, High 15, Medium 8, Low 3, Informational 0. Confidence: Confirmed 1.0, "
               "Potential 0.5. Levels: 90-100 Low, 75-89 Moderate, 50-74 High, 0-49 Critical; a confirmed "
               "Critical finding forces at least High.")

_NGINX_HDR = "add_header {name} \"{value}\" always;"
_APACHE_HDR = "Header always set {name} \"{value}\""


def _hdr_example(name, value):
    return (f"# Nginx\n{_NGINX_HDR.format(name=name, value=value)}\n\n"
            f"# Apache (mod_headers)\n{_APACHE_HDR.format(name=name, value=value)}")


# code -> (why risky, recommendation, config example, effort)
REMEDIATION_KB = {
    "TRANSPORT-NO-HTTPS": (
        "Without HTTPS, credentials, cookies and page content travel in clear text and can be read or modified by anyone on the network path.",
        "Obtain a TLS certificate (for example free from Let's Encrypt), enable HTTPS on port 443 and redirect all HTTP traffic to it.",
        "# Nginx\nserver {\n  listen 443 ssl http2;\n  ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;\n  ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;\n  ssl_protocols TLSv1.2 TLSv1.3;\n}", "Medium"),
    "TRANSPORT-HTTP-ONLY": (
        "Plain HTTP exposes all traffic to interception. A lab service is fine on localhost, but a production deployment must not use it.",
        "Terminate TLS in front of the application (reverse proxy or load balancer) and enforce HTTPS before going live.",
        "# Nginx reverse proxy\nlisten 443 ssl;\nlocation / { proxy_pass http://127.0.0.1:3000; }", "Medium"),
    "TRANSPORT-NO-REDIRECT": (
        "Visitors who type http:// stay on an unencrypted connection and are exposed to downgrade and interception attacks.",
        "Return a permanent redirect from HTTP to HTTPS, then add HSTS so browsers remember the rule.",
        "# Nginx\nserver { listen 80; return 301 https://$host$request_uri; }\n\n# Apache\nRewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]", "Low"),
    "SSL-HANDSHAKE-FAILED": (
        "Clients cannot establish a secure session, so users either cannot connect or fall back to insecure behaviour.",
        "Check the server's TLS configuration, certificate chain and supported protocol versions (TLS 1.2+).",
        "openssl s_client -connect example.com:443 -servername example.com", "Medium"),
    "SSL-EXPIRED": (
        "An expired certificate breaks trust: browsers block the site and users get trained to click through warnings, which attackers exploit.",
        "Renew the certificate immediately and automate renewal (for example certbot with a systemd timer or cron job).",
        "certbot renew --dry-run\n# cron: 0 3 * * * certbot renew --quiet", "Low"),
    "SSL-EXPIRING": (
        "A lapsed certificate causes an outage and security warnings for every visitor.",
        "Renew now and enable automated renewal with monitoring alerts well before expiry.",
        "certbot renew --dry-run", "Low"),
    "SSL-NOT-YET-VALID": (
        "Clients reject certificates outside their validity period; this is often a misconfigured server clock.",
        "Fix the server clock (NTP) or reissue the certificate with the correct validity dates.",
        "timedatectl set-ntp true", "Low"),
    "SSL-HOSTNAME-MISMATCH": (
        "Clients cannot confirm they are talking to the intended server, which defeats the purpose of TLS authentication.",
        "Issue a certificate whose Subject Alternative Names include every hostname the site is served on.",
        "certbot certonly -d example.com -d www.example.com", "Low"),
    "SSL-SELF-SIGNED": (
        "Self-signed certificates cannot be verified, so users cannot detect a man-in-the-middle attack. Acceptable only for private lab systems.",
        "Replace with a certificate from a trusted CA. For internal systems, distribute an internal CA to clients.",
        "certbot --nginx -d example.com", "Low"),
    "SSL-UNTRUSTED-ISSUER": (
        "An incomplete or untrusted chain causes validation failures on many clients.",
        "Serve the full chain (leaf plus intermediates) and use a publicly trusted CA.",
        "# Nginx: use fullchain.pem, not cert.pem\nssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;", "Low"),
    "SSL-VERIFY-FAILED": (
        "Clients that validate certificates will refuse the connection.",
        "Inspect the certificate chain and reissue or reinstall the certificate.",
        "openssl s_client -connect example.com:443 -showcerts", "Low"),
    "SSL-LEGACY-TLS": (
        "TLS 1.0/1.1 are vulnerable to attacks such as BEAST and POODLE-style downgrades and are prohibited by modern compliance standards.",
        "Disable TLS 1.0 and 1.1; allow only TLS 1.2 and 1.3 with modern cipher suites.",
        "# Nginx\nssl_protocols TLSv1.2 TLSv1.3;\n\n# Apache\nSSLProtocol -all +TLSv1.2 +TLSv1.3", "Low"),
    "HDR-HSTS-MISSING": (
        "Without HSTS a browser may first connect over HTTP, allowing SSL-stripping attacks on hostile networks.",
        "Send Strict-Transport-Security with a long max-age once HTTPS works everywhere (consider includeSubDomains and preload).",
        _hdr_example("Strict-Transport-Security", "max-age=31536000; includeSubDomains"), "Low"),
    "HDR-HSTS-WEAK": (
        "A short HSTS lifetime leaves gaps in which browsers will accept HTTP again.",
        "Increase max-age to at least 6 months (31536000 recommended).",
        _hdr_example("Strict-Transport-Security", "max-age=31536000; includeSubDomains"), "Low"),
    "HDR-CSP-MISSING": (
        "CSP is the main defence-in-depth control against cross-site scripting; without it injected scripts run freely.",
        "Define a Content-Security-Policy that restricts script, style and frame sources. Start in report-only mode, then enforce.",
        _hdr_example("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'; object-src 'none'"), "Medium"),
    "HDR-CSP-WEAK": (
        "'unsafe-inline', 'unsafe-eval' or wildcards largely cancel the protection a CSP provides.",
        "Remove unsafe directives, use nonces or hashes for inline scripts and list explicit trusted origins.",
        _hdr_example("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-<random>'"), "Medium"),
    "HDR-XFO-MISSING": (
        "Attackers can load the site in an invisible frame and trick users into clicking (clickjacking).",
        "Send X-Frame-Options or, preferably, a CSP frame-ancestors directive.",
        _hdr_example("X-Frame-Options", "SAMEORIGIN"), "Low"),
    "HDR-XFO-WEAK": (
        "An invalid or obsolete value is ignored by browsers, leaving the site frameable.",
        "Use DENY or SAMEORIGIN, or switch to CSP frame-ancestors.",
        _hdr_example("X-Frame-Options", "DENY"), "Low"),
    "HDR-XCTO-MISSING": (
        "Browsers may MIME-sniff responses and run uploaded content as script.",
        "Send X-Content-Type-Options: nosniff on all responses.",
        _hdr_example("X-Content-Type-Options", "nosniff"), "Low"),
    "HDR-XCTO-WEAK": (
        "Only the value 'nosniff' disables MIME sniffing.",
        "Set the header value to exactly nosniff.",
        _hdr_example("X-Content-Type-Options", "nosniff"), "Low"),
    "HDR-REFERRER-MISSING": (
        "Browsers decide what URL information to leak to other sites; sensitive paths or tokens may be exposed.",
        "Set a restrictive Referrer-Policy such as strict-origin-when-cross-origin or no-referrer.",
        _hdr_example("Referrer-Policy", "strict-origin-when-cross-origin"), "Low"),
    "HDR-REFERRER-WEAK": (
        "The chosen policy can send full URLs to third parties.",
        "Switch to strict-origin-when-cross-origin or no-referrer.",
        _hdr_example("Referrer-Policy", "strict-origin-when-cross-origin"), "Low"),
    "HDR-PERMISSIONS-MISSING": (
        "Powerful browser features (camera, microphone, geolocation) are not explicitly restricted for the page and embedded frames.",
        "Add a Permissions-Policy that disables features the application does not use.",
        _hdr_example("Permissions-Policy", "camera=(), microphone=(), geolocation=()"), "Low"),
    "HDR-CORS-WILDCARD": (
        "A wildcard origin lets any website read responses from this origin; dangerous if responses contain user-specific data.",
        "Restrict Access-Control-Allow-Origin to a specific list of trusted origins, or remove CORS if not needed.",
        "# Nginx\nadd_header Access-Control-Allow-Origin \"https://app.example.com\" always;", "Low"),
    "HDR-CORS-NULL": (
        "The 'null' origin can be produced by sandboxed iframes and local files, so trusting it admits untrusted code.",
        "Never allow the 'null' origin; list explicit trusted origins instead.",
        "# Nginx\nadd_header Access-Control-Allow-Origin \"https://app.example.com\" always;", "Low"),
    "INFO-SERVER-BANNER": (
        "Revealing the server family gives attackers a small hint about what to target.",
        "Optionally suppress or genericise the Server header.",
        "# Nginx\nserver_tokens off;", "Low"),
    "INFO-SERVER-VERSION": (
        "Exact version numbers allow attackers to match the server against published vulnerabilities.",
        "Hide version information and keep the software patched.",
        "# Nginx\nserver_tokens off;\n\n# Apache\nServerTokens Prod\nServerSignature Off", "Low"),
    "INFO-TECH-HEADER": (
        "Framework and runtime details help attackers choose exploits.",
        "Remove X-Powered-By style headers at the application or proxy layer.",
        "# Nginx\nproxy_hide_header X-Powered-By;\n\n# Apache\nHeader unset X-Powered-By\n\n# PHP (php.ini)\nexpose_php = Off\n\n# Express\napp.disable('x-powered-by')", "Low"),
    "COOKIE-NO-SECURE": (
        "Cookies without Secure are sent over plain HTTP, where session identifiers can be intercepted and hijacked.",
        "Set the Secure attribute on every cookie and serve the site over HTTPS only.",
        "# Flask\nSESSION_COOKIE_SECURE = True\n\n# Generic header\nSet-Cookie: sid=...; Secure; HttpOnly; SameSite=Lax", "Low"),
    "COOKIE-NO-HTTPONLY": (
        "JavaScript can read these cookies, so any XSS flaw can steal sessions.",
        "Set HttpOnly on all cookies that client-side scripts do not need to read.",
        "# Flask\nSESSION_COOKIE_HTTPONLY = True\n\n# PHP\nsession.cookie_httponly = 1", "Low"),
    "COOKIE-NO-SAMESITE": (
        "Without SameSite, browsers may attach the cookie to cross-site requests, enabling CSRF.",
        "Set SameSite=Lax (or Strict for sensitive sessions) and use anti-CSRF tokens for state-changing requests.",
        "# Flask\nSESSION_COOKIE_SAMESITE = 'Lax'", "Low"),
    "COOKIE-SAMESITE-NONE-INSECURE": (
        "Browsers reject SameSite=None cookies that are not Secure, and the cookie is still cross-site by design.",
        "Add Secure, or choose Lax/Strict if cross-site use is not needed.",
        "Set-Cookie: name=value; SameSite=None; Secure", "Low"),
    "COOKIE-SAMESITE-NONE": (
        "The cookie is sent on all cross-site requests, widening CSRF exposure.",
        "Use Lax or Strict unless the cookie genuinely must work in third-party contexts.",
        "Set-Cookie: name=value; SameSite=Lax; Secure; HttpOnly", "Low"),
    "DIR-LISTING": (
        "Directory listings reveal file names, backups and internal structure, and let attackers download files they should never find.",
        "Disable automatic directory indexes, restrict the folder, and remove files that should not be public (backups, dumps, configs).",
        "# Nginx\nautoindex off;\n\n# Apache\nOptions -Indexes\n\n# IIS\nDisable 'Directory Browsing'\n\n# Express: remove serve-index middleware for this path", "Low"),
    "FILE-GIT-EXPOSED": (
        "An exposed .git directory lets attackers download full source code, commit history and any secrets committed to it.",
        "Block access to dot-directories, deploy build artefacts only, and rotate any credentials that were ever committed.",
        "# Nginx\nlocation ~ /\\.(?!well-known) { deny all; }\n\n# Apache\nRedirectMatch 404 /\\.git", "Low"),
    "FILE-ENV-EXPOSED": (
        "Environment files hold database passwords and API keys; exposure usually means immediate compromise.",
        "Remove the file from the web root, deny access to dot-files, and rotate every secret it contained.",
        "# Nginx\nlocation ~ /\\.(?!well-known) { deny all; }", "Low"),
    "METHOD-DANGEROUS-ENABLED": (
        "Unnecessary HTTP methods like TRACE, PUT or DELETE expand the attack surface and can assist Cross-Site Tracing.",
        "Disable unused HTTP methods at the web server or reverse proxy, allowing only GET, POST and HEAD where needed.",
        "# Nginx\nif ($request_method !~ ^(GET|POST|HEAD)$) { return 405; }\n\n# Apache\nTraceEnable Off", "Low"),
    "INFO-ROBOTS-SENSITIVE": (
        "Listing admin or backup paths in robots.txt tells attackers exactly where sensitive endpoints live.",
        "Remove sensitive URLs from robots.txt and enforce proper authentication and IP/access controls on those paths.",
        "# robots.txt\nUser-agent: *\nDisallow: /private-placeholder/", "Low"),
    "INFO-MISSING-SECURITY-TXT": (
        "Without a security.txt contact policy, researchers may not know how to responsibly disclose vulnerabilities.",
        "Publish a /.well-known/security.txt file with your security contact email and policy link.",
        "# /.well-known/security.txt\nContact: mailto:security@example.com\nExpires: 2027-12-31T23:59:00.000Z", "Low"),
    "APP-DEBUG-TRACE-LEAK": (
        "Exposed stack traces and debuggers leak internal code structure, file paths, and can allow remote code execution.",
        "Disable framework debug mode in production and serve generic 404/500 error pages.",
        "# Flask / Python\napp.run(debug=False)\n# Nginx\nerror_page 404 500 /error.html;", "Low"),
    "CONTENT-MIXED-HTTP": (
        "Loading HTTP resources on an HTTPS page allows network attackers to inject malicious scripts or tamper with content.",
        "Update all asset URLs to HTTPS or use Content-Security-Policy upgrade-insecure-requests.",
        _hdr_example("Content-Security-Policy", "upgrade-insecure-requests;"), "Low"),
    "CONTENT-MISSING-SRI": (
        "If an external CDN is compromised, scripts without an integrity hash can execute arbitrary code in users' browsers.",
        "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" attributes to third-party script tags.",
        "<script src=\"https://cdn.example.com/lib.js\" integrity=\"sha384-HASH\" crossorigin=\"anonymous\"></script>", "Low"),
}
_DEFAULT_REM = ("This misconfiguration weakens the site's security posture.",
                "Review the finding evidence and apply vendor hardening guidance.", "See the web server hardening guide.", "Medium")


def _confidence_factor(conf):
    return CONFIDENCE_FACTORS.get(conf, 1.0)


def compute_risk_level(score, findings):
    if score >= 90:
        level = "Low"
    elif score >= 75:
        level = "Moderate"
    elif score >= 50:
        level = "High"
    else:
        level = "Critical"
    if any(f["severity"] == "Critical" and f["confidence"] == "Confirmed" for f in findings):
        if LEVEL_RANK[level] < LEVEL_RANK["High"]:
            level = "High"
    return level


def assess(findings):
    """Compute score, statistics, priorities and remediation from findings."""
    counts = {s: 0 for s in SEVERITIES}
    cats, breakdown = {}, []
    points = 0.0
    for f in findings:
        counts[f["severity"]] += 1
        cats[f["category"]] = cats.get(f["category"], 0) + 1
        pts = SEVERITY_WEIGHTS[f["severity"]] * _confidence_factor(f["confidence"])
        points += pts
        breakdown.append({"code": f["code"], "affected": f["affected"], "severity": f["severity"],
                          "confidence": f["confidence"], "points": pts})
    score = int(max(0, round(100 - points)))
    ordered = sorted(findings, key=lambda f: (SEVERITIES.index(f["severity"]),
                                               f["confidence"] != "Confirmed", f["code"]))
    remediations = []
    for rank, f in enumerate(ordered, start=1):
        why, fix, example, effort = REMEDIATION_KB.get(f["code"], _DEFAULT_REM)
        remediations.append({"finding_code": f["code"], "finding_title": f["title"], "affected": f["affected"],
                             "severity": f["severity"], "priority_rank": rank, "why_risky": why,
                             "recommendation": fix, "config_example": example, "effort": effort})
    breakdown.sort(key=lambda b: -b["points"])
    return {
        "risk_points": round(points, 1), "security_score": score,
        "risk_level": compute_risk_level(score, findings), "total": len(findings), "counts": counts,
        "confirmed": sum(1 for f in findings if f["confidence"] == "Confirmed"),
        "potential": sum(1 for f in findings if f["confidence"] == "Potential"),
        "category_breakdown": cats, "score_breakdown": breakdown, "remediations": remediations,
        "weights": SEVERITY_WEIGHTS, "confidence_factors": CONFIDENCE_FACTORS, "method": METHOD_TEXT,
    }
