"""MODULE 2 - Security Misconfiguration Detection.

Consumes the Module 1 configuration result, adds active (but safe, read-only)
directory / exposed-file probes and classifies everything into findings.

Severity policy (documented in README):
  Critical      - sensitive data or service trust is directly exposed/broken
                  (expired certificate, exposed .git/.env, listing exposing backups/keys)
  High          - weak or absent transport protection, directory listing, bad cert trust
  Medium        - missing browser protections that enable common attacks
  Low           - hardening gaps and information disclosure
  Informational - optional improvements, no direct risk
Confidence:  "Confirmed" = observed directly;  "Potential" = indicator needing manual review.
"""
from urllib.parse import urlsplit

from scanners.cookie_analyzer import analyze_cookies
from scanners.deep_checker import run_deep_checks
from scanners.directory_checker import check_directories, check_sensitive_files
from scanners.url_guard import URLValidationError
from scanners.website_scanner import HttpClient


def _f(code, title, category, severity, confidence, description, evidence, affected):
    return {"code": code, "title": title, "category": category, "severity": severity,
            "confidence": confidence, "description": description, "evidence": evidence,
            "affected": affected}


# ---------------------------------------------------------------- transport
def detect_transport(config):
    out, conn = [], config["connectivity"]
    http, https, primary = conn["http"], conn["https"], conn["primary"]
    host = config["host"]
    if https.get("tested") and https.get("available") is False and http.get("available"):
        out.append(_f("TRANSPORT-NO-HTTPS", "HTTPS is not available", "Transport Security", "High", "Confirmed",
                      "The site can be reached over HTTP but refuses HTTPS, so all traffic is unencrypted.",
                      f"GET {https['url']} failed: {https.get('error') or 'no response'}", f"{host}:443"))
    elif not https.get("tested") and primary["final_scheme"] == "http":
        out.append(_f("TRANSPORT-HTTP-ONLY", "Site served over unencrypted HTTP", "Transport Security",
                      "Medium", "Potential",
                      "The target is served over plain HTTP on a non-default port. HTTPS on this port "
                      "was not tested; confirm TLS is enforced in production.",
                      f"{primary['final_url']} responded with HTTP {primary['status']} over http://",
                      config["connectivity"]["target"]["host"]))
    if http.get("available") and https.get("available") and http.get("redirects_to_https") is False:
        out.append(_f("TRANSPORT-NO-REDIRECT", "HTTP does not redirect to HTTPS", "Transport Security",
                      "Medium", "Confirmed",
                      "Users who type the plain HTTP address stay on an unencrypted connection.",
                      f"GET {http['url']} returned HTTP {http['status']} with no redirect to https://",
                      f"{host}:80"))
    return out


def detect_tls(config):
    out, ssl_info = [], config.get("ssl") or {}
    if not ssl_info.get("checked"):
        return out
    where = f"TLS certificate of {config['host']}"
    problems = ssl_info.get("problems", [])
    days = ssl_info.get("days_remaining")
    ev_base = f"Subject: {ssl_info.get('subject')}; Issuer: {ssl_info.get('issuer')}; " \
              f"Valid until: {ssl_info.get('not_after')}"
    if ssl_info.get("error") and not ssl_info.get("details_available") and not ssl_info.get("valid"):
        out.append(_f("SSL-HANDSHAKE-FAILED", "TLS handshake failed", "Transport Security", "Medium",
                      "Potential", "An HTTPS port answered but a TLS session could not be established.",
                      ssl_info["error"], where))
    if "expired" in problems:
        out.append(_f("SSL-EXPIRED", "TLS certificate has expired", "Transport Security", "Critical",
                      "Confirmed", "Browsers show a full-page warning, and users cannot distinguish an "
                      "attacker's certificate from the real one.", f"{ev_base} ({days} days remaining)", where))
    elif days is not None and days <= 30 and "expired" not in problems:
        out.append(_f("SSL-EXPIRING", "TLS certificate expires soon", "Transport Security", "Medium",
                      "Confirmed", "The certificate will expire within 30 days.",
                      f"{ev_base} ({days} days remaining)", where))
    if "not_yet_valid" in problems:
        out.append(_f("SSL-NOT-YET-VALID", "TLS certificate is not yet valid", "Transport Security", "High",
                      "Confirmed", "The certificate validity period has not started.", ev_base, where))
    if "hostname_mismatch" in problems:
        out.append(_f("SSL-HOSTNAME-MISMATCH", "Certificate does not match the hostname", "Transport Security",
                      "High", "Confirmed", "The certificate was not issued for this hostname, so clients "
                      "cannot authenticate the server.", f"{ev_base}; SANs: {', '.join(ssl_info.get('san') or []) or 'none'}",
                      where))
    if "self_signed" in problems:
        out.append(_f("SSL-SELF-SIGNED", "Self-signed certificate", "Transport Security", "High", "Confirmed",
                      "The certificate is not issued by a trusted certificate authority.",
                      f"{ev_base}; verification: {ssl_info.get('verification_error')}", where))
    if "untrusted_issuer" in problems:
        out.append(_f("SSL-UNTRUSTED-ISSUER", "Certificate chain not trusted", "Transport Security", "High",
                      "Confirmed", "The issuing authority is unknown or the chain is incomplete.",
                      f"{ev_base}; verification: {ssl_info.get('verification_error')}", where))
    if "verification_failed" in problems:
        out.append(_f("SSL-VERIFY-FAILED", "Certificate failed verification", "Transport Security", "High",
                      "Confirmed", "The certificate could not be verified.",
                      f"verification: {ssl_info.get('verification_error')}", where))
    if ssl_info.get("legacy_protocols_accepted"):
        out.append(_f("SSL-LEGACY-TLS", "Deprecated TLS versions accepted", "Transport Security", "High",
                      "Confirmed", "TLS 1.0/1.1 have known weaknesses and are deprecated (RFC 8996).",
                      "Server completed handshakes using: " + ", ".join(ssl_info["legacy_protocols_accepted"]),
                      f"TLS protocol support of {config['host']}"))
    return out


# ------------------------------------------------------------------ headers
_HEADER_RULES = {
    # header: (missing code, missing severity, weak code, weak severity)
    "Strict-Transport-Security": ("HDR-HSTS-MISSING", "Medium", "HDR-HSTS-WEAK", "Low"),
    "Content-Security-Policy": ("HDR-CSP-MISSING", "Medium", "HDR-CSP-WEAK", "Low"),
    "X-Frame-Options": ("HDR-XFO-MISSING", "Medium", "HDR-XFO-WEAK", "Low"),
    "X-Content-Type-Options": ("HDR-XCTO-MISSING", "Low", "HDR-XCTO-WEAK", "Low"),
    "Referrer-Policy": ("HDR-REFERRER-MISSING", "Low", "HDR-REFERRER-WEAK", "Low"),
    "Permissions-Policy": ("HDR-PERMISSIONS-MISSING", "Informational", None, None),
}
_HEADER_RISK_TEXT = {
    "Strict-Transport-Security": "Without HSTS, browsers may use HTTP and are exposed to SSL-stripping attacks.",
    "Content-Security-Policy": "Without CSP, injected scripts run unrestricted, raising the impact of XSS.",
    "X-Frame-Options": "The pages can be embedded in hostile frames, enabling clickjacking.",
    "X-Content-Type-Options": "Browsers may MIME-sniff responses and execute content as a different type.",
    "Referrer-Policy": "Full URLs (possibly with tokens) can leak to third-party sites via the Referer header.",
    "Permissions-Policy": "Powerful browser features are not explicitly restricted.",
}


def detect_headers(config):
    out = []
    for rec in config["header_analysis"]:
        rules = _HEADER_RULES.get(rec["header"])
        if not rules:
            continue
        name = rec["header"]
        if rec["status"] in ("missing", "info"):
            code, sev = rules[0], rules[1]
            out.append(_f(code, f"Missing {name} header", "Security Headers", sev, "Confirmed",
                          _HEADER_RISK_TEXT[name], f"The response from {config['connectivity']['primary']['final_url']} "
                          f"contains no {name} header.", f"HTTP response header: {name}"))
        elif rec["status"] == "weak" and rules[2]:
            out.append(_f(rules[2], f"Weak {name} configuration", "Security Headers", rules[3],
                          "Confirmed" if name != "Content-Security-Policy" else "Potential",
                          _HEADER_RISK_TEXT[name], f"{name}: {rec['value']} -> {rec['note']}",
                          f"HTTP response header: {name}"))
    cors = config.get("cors") or {}
    if cors.get("wildcard"):
        out.append(_f("HDR-CORS-WILDCARD", "CORS allows any origin", "Security Headers", "Low", "Potential",
                      "Any website can read responses from this origin. This is only a problem if the "
                      "responses contain non-public data.",
                      f"Access-Control-Allow-Origin: {cors['allow_origin']}", "HTTP response header: Access-Control-Allow-Origin"))
    elif cors.get("null_origin"):
        out.append(_f("HDR-CORS-NULL", "CORS trusts the 'null' origin", "Security Headers", "Medium", "Potential",
                      "Sandboxed documents and local files can read cross-origin responses.",
                      f"Access-Control-Allow-Origin: {cors['allow_origin']}", "HTTP response header: Access-Control-Allow-Origin"))
    return out


def detect_disclosure(config):
    out = []
    for d in config.get("disclosure", []):
        name, value = d["header"], d["value"]
        if name == "Server" and not d["reveals_version"]:
            out.append(_f("INFO-SERVER-BANNER", "Server header present", "Information Disclosure",
                          "Informational", "Confirmed", "The server identifies its software family.",
                          f"Server: {value}", "HTTP response header: Server"))
        elif name == "Server":
            out.append(_f("INFO-SERVER-VERSION", "Server software version disclosed", "Information Disclosure",
                          "Low", "Confirmed", "Exact versions let attackers look up known vulnerabilities.",
                          f"Server: {value}", "HTTP response header: Server"))
        else:
            out.append(_f("INFO-TECH-HEADER", f"{name} header discloses technology", "Information Disclosure",
                          "Low", "Confirmed", "Framework and runtime details help attackers target known flaws.",
                          f"{name}: {value}", f"HTTP response header: {name}"))
    return out


# ------------------------------------------------------------------ cookies
_COOKIE_RULES = {
    "no_secure": ("COOKIE-NO-SECURE", "Cookies set without the Secure attribute", "Confirmed",
                  "Cookies without Secure can be sent over unencrypted HTTP and intercepted."),
    "no_httponly": ("COOKIE-NO-HTTPONLY", "Cookies set without the HttpOnly attribute", "Confirmed",
                    "Scripts can read these cookies, so an XSS flaw can steal session data."),
    "no_samesite": ("COOKIE-NO-SAMESITE", "Cookies set without a SameSite attribute", "Potential",
                    "Cross-site requests may carry the cookie (CSRF). Modern browsers default to Lax, "
                    "so the exposure depends on the client."),
    "samesite_none_insecure": ("COOKIE-SAMESITE-NONE-INSECURE", "SameSite=None used without Secure", "Confirmed",
                               "Browsers reject or downgrade these cookies and they are sent cross-site."),
    "samesite_none": ("COOKIE-SAMESITE-NONE", "Cookies explicitly allow cross-site sending (SameSite=None)",
                      "Potential", "Cross-site requests include the cookie; verify this is required."),
}


def detect_cookies(config):
    out = []
    analysis = analyze_cookies(config.get("cookies", []))
    for issue, (code, title, confidence, why) in _COOKIE_RULES.items():
        hits = [a for a in analysis if issue in a["issues"]]
        if not hits:
            continue
        sensitive = any(a["sensitive"] for a in hits)
        if issue in ("no_secure", "no_httponly"):
            sev = "Medium" if sensitive else "Low"
        elif issue == "samesite_none_insecure":
            sev = "Medium"
        else:
            sev = "Low"
        names = ", ".join(a["cookie"] + (" (session/auth-like)" if a["sensitive"] else "") for a in hits)
        out.append(_f(code, title, "Cookie Security", sev, confidence, why,
                      f"Set-Cookie headers for: {names}", "Cookies: " + ", ".join(a["cookie"] for a in hits)))
    return out


# -------------------------------------------------------- active (read-only)
def detect_directories(dir_result):
    out = []
    for item in dir_result["listings"]:
        sens = item["sensitive_entries"]
        sev = "Critical" if sens else "High"
        shown = ", ".join(item["entries"][:12]) or "(no entries parsed)"
        ev = f"GET {item['url']} -> HTTP 200 with {item['signature']} signature. Entries: {shown}"
        if sens:
            ev += f". Sensitive-looking entries: {', '.join(sens[:8])}"
        out.append(_f("DIR-LISTING", f"Directory listing enabled at {item['path']}", "Directory Exposure", sev,
                      "Confirmed", "Anyone can browse the folder contents"
                      + (", including files that look like backups, keys or configuration." if sens else "."),
                      ev, f"URL path: {item['path']}"))
    return out


def detect_sensitive_files(file_result):
    out = []
    for item in file_result["files"]:
        if item["kind"] == "git":
            out.append(_f("FILE-GIT-EXPOSED", "Git repository metadata exposed", "Directory Exposure", "Critical",
                          "Confirmed", "The .git directory can be downloaded to reconstruct source code, "
                          "history and embedded secrets.", f"GET {item['url']} -> HTTP 200. {item['evidence']}",
                          "URL path: /.git/"))
        else:
            out.append(_f("FILE-ENV-EXPOSED", "Environment file exposed", "Directory Exposure", "Critical",
                          "Confirmed", ".env files normally hold credentials and API keys.",
                          f"GET {item['url']} -> HTTP 200. {item['evidence']}", "URL path: /.env"))
    return out


def choose_origin(config):
    """Probe the host that was authorised (input host), never a third-party redirect target."""
    inp = urlsplit(config["input_url"])
    final = urlsplit(config["connectivity"]["primary"]["final_url"])
    if (final.hostname or "").lower() == (inp.hostname or "").lower():
        return f"{final.scheme}://{final.netloc}", inp.path
    return f"{inp.scheme}://{inp.netloc}", inp.path


def dedupe(findings):
    seen, out = set(), []
    for f in findings:
        key = (f["code"], f["affected"])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def run_module2(config, settings, client=None, deep_scan=False):
    """Classify reconnaissance data and run read-only directory checks.  Returns findings list."""
    if not config.get("reachable"):
        raise ValueError("The target was not reachable during configuration analysis; nothing to analyse.")
    findings = []
    findings += detect_transport(config)
    findings += detect_tls(config)
    findings += detect_headers(config)
    findings += detect_disclosure(config)
    findings += detect_cookies(config)
    client = client or HttpClient(settings)
    origin, base_path = choose_origin(config)
    client.validate(origin + "/")  # re-validate: DNS may have changed since Module 1
    dir_result = check_directories(client, origin, base_path)
    file_result = check_sensitive_files(client, origin)
    findings += detect_directories(dir_result)
    findings += detect_sensitive_files(file_result)
    if deep_scan:
        findings += run_deep_checks(client, origin, config["connectivity"]["primary"]["final_url"])
    return dedupe(findings), {"paths_checked": dir_result["paths_checked"],
                              "files_checked": file_result["checked"], "origin": origin,
                              "deep_scan": bool(deep_scan)}
