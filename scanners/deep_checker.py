"""Optional extended read-only security checks (Deep Scan mode).

Runs only when the user explicitly enables Deep Checks. Covers:
1. Dangerous HTTP methods (OPTIONS / TRACE)
2. Sensitive paths in robots.txt and missing /.well-known/security.txt
3. Debug mode / framework stack-trace leakage on 404 probe
4. Mixed HTTP content and missing Subresource Integrity (SRI) on external scripts
"""
import re
from urllib.parse import urlsplit

DANGEROUS_METHODS = {"TRACE", "PUT", "DELETE", "CONNECT"}
ROBOTS_SENSITIVE_KEYWORDS = ("/admin", "/backup", "/config", "/.env", "/.git", "/db", "/private", "/secret", "/internal")
DEBUG_SIGNATURES = (
    ("Werkzeug Debugger", "Werkzeug interactive debugger exposed"),
    ("Traceback (most recent call last):", "Python stack trace leaked"),
    ("You're seeing this error because you have <code>DEBUG = True</code>", "Django DEBUG=True page exposed"),
    ("<b>Fatal error</b>:", "PHP fatal error details leaked"),
    ("System.Web.HttpException", "ASP.NET stack trace leaked"),
)
SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>", re.IGNORECASE)
ATTR_SRC_RE = re.compile(r"""\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
ATTR_INTEGRITY_RE = re.compile(r"""\bintegrity\s*=\s*["'][^"']+["']""", re.IGNORECASE)
MIXED_ASSET_RE = re.compile(r"""<(?:script|img|link|iframe)\b[^>]+?\b(?:src|href)\s*=\s*["'](http://[^"']+)["']""", re.IGNORECASE)


def _finding(code, title, category, severity, confidence, description, evidence, affected):
    return {
        "code": code, "title": title, "category": category,
        "severity": severity, "confidence": confidence,
        "description": description, "evidence": evidence, "affected": affected,
    }


def check_http_methods(client, origin):
    out = []
    try:
        client.validate(origin + "/")
        client._throttle()
        resp = client.session.request(
            "OPTIONS", origin + "/", allow_redirects=False, verify=False,
            timeout=(client.settings["REQUEST_TIMEOUT"], client.settings["REQUEST_TIMEOUT"]),
        )
        allow = resp.headers.get("Allow") or resp.headers.get("Public") or ""
        methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
        risky = sorted(methods & DANGEROUS_METHODS)
        if risky:
            out.append(_finding(
                "METHOD-DANGEROUS-ENABLED",
                f"Potentially dangerous HTTP methods advertised ({', '.join(risky)})",
                "Server Hardening",
                "Medium" if "TRACE" in risky else "Low",
                "Confirmed",
                "Advertising unnecessary HTTP methods such as TRACE, PUT or DELETE expands the attack surface and can enable Cross-Site Tracing (XST).",
                f"OPTIONS {origin}/ -> Allow: {allow}",
                origin + "/",
            ))
    except Exception:
        pass
    return out


def check_robots_and_security_txt(client, origin):
    out = []
    rob = client.fetch(origin + "/robots.txt", follow=False, read_body=True)
    if rob.get("status") == 200 and rob.get("body"):
        text = rob["body"].decode("utf-8", errors="replace")
        disallows = [ln.strip() for ln in text.splitlines() if ln.lower().strip().startswith("disallow:")]
        leaked = [ln for ln in disallows if any(k in ln.lower() for k in ROBOTS_SENSITIVE_KEYWORDS)]
        if leaked:
            out.append(_finding(
                "INFO-ROBOTS-SENSITIVE",
                "robots.txt discloses sensitive internal paths",
                "Information Disclosure",
                "Low",
                "Confirmed",
                "Listing administrative, backup, or configuration paths inside robots.txt gives attackers a roadmap of sensitive endpoints.",
                "Sensitive Disallow entries: " + "; ".join(leaked[:6]),
                origin + "/robots.txt",
            ))

    sec = client.fetch(origin + "/.well-known/security.txt", follow=False, read_body=False)
    if sec.get("status") == 404:
        out.append(_finding(
            "INFO-MISSING-SECURITY-TXT",
            "Missing /.well-known/security.txt policy",
            "Server Hardening",
            "Informational",
            "Confirmed",
            "Publishing a security.txt file helps security researchers report vulnerabilities through an official contact channel.",
            f"GET {origin}/.well-known/security.txt -> HTTP 404",
            origin + "/.well-known/security.txt",
        ))
    return out


def check_debug_trace(client, origin):
    out = []
    probe_url = origin + "/__secscan_nonexistent_404_probe__"
    res = client.fetch(probe_url, follow=False, read_body=True)
    if res.get("status") is not None and res.get("body"):
        body = res["body"].decode("utf-8", errors="replace")
        for sig, label in DEBUG_SIGNATURES:
            if sig in body:
                out.append(_finding(
                    "APP-DEBUG-TRACE-LEAK",
                    "Application debug mode or stack trace exposed",
                    "Server Hardening",
                    "High",
                    "Confirmed",
                    "Verbose error pages reveal internal source file paths, framework versions, and sometimes interactive debuggers.",
                    f"GET {probe_url} -> HTTP {res['status']} matched: {label}",
                    probe_url,
                ))
                break
    return out


def check_html_sri_and_mixed(client, base_url):
    out = []
    res = client.fetch(base_url, follow=True, read_body=True)
    if res.get("status") is None or not res.get("body"):
        return out
    html = res["body"].decode("utf-8", errors="replace")
    final_url = res.get("final_url") or base_url
    parsed = urlsplit(final_url)

    if parsed.scheme == "https":
        mixed = MIXED_ASSET_RE.findall(html)
        if mixed:
            out.append(_finding(
                "CONTENT-MIXED-HTTP",
                "Mixed content: HTTPS page loads insecure HTTP resources",
                "Transport Security",
                "Medium",
                "Confirmed",
                "Loading scripts, stylesheets or frames over plain http:// on an HTTPS page allows active man-in-the-middle tampering.",
                "Insecure resource URLs: " + ", ".join(mixed[:5]),
                final_url,
            ))

    missing_sri = []
    for attrs in SCRIPT_TAG_RE.findall(html):
        src_m = ATTR_SRC_RE.search(attrs)
        if not src_m:
            continue
        src = src_m.group(1).strip()
        if src.startswith(("http://", "https://", "//")):
            src_host = urlsplit("https:" + src if src.startswith("//") else src).hostname or ""
            if src_host.lower() != (parsed.hostname or "").lower() and not ATTR_INTEGRITY_RE.search(attrs):
                missing_sri.append(src)
    if missing_sri:
        out.append(_finding(
            "CONTENT-MISSING-SRI",
            "External scripts loaded without Subresource Integrity (SRI)",
            "Security Headers",
            "Low",
            "Potential",
            "External scripts without an integrity hash could execute malicious code if the third-party CDN is compromised.",
            "Scripts missing integrity attribute: " + ", ".join(missing_sri[:5]),
            final_url,
        ))
    return out


def run_deep_checks(client, origin, base_url):
    """Run all extended read-only checks and return a list of findings."""
    findings = []
    findings += check_http_methods(client, origin)
    findings += check_robots_and_security_txt(client, origin)
    findings += check_debug_trace(client, origin)
    findings += check_html_sri_and_mixed(client, base_url)
    return findings
