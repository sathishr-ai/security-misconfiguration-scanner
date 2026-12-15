"""MODULE 1 - Website Configuration Analysis.

Collects connectivity, TLS, header and cookie facts about a target.  The
returned dict is stored in ``config_results`` and is the sole input of Module 2.
"""
from urllib.parse import urlsplit

from scanners.cookie_analyzer import parse_cookies
from scanners.header_analyzer import (analyze_cors, analyze_disclosure, analyze_security_headers,
                                      missing_security_headers)
from scanners.ssl_checker import check_ssl
from scanners.url_guard import URLValidationError
from scanners.website_scanner import HttpClient, analyze_connectivity


def derive_weaknesses(conn, ssl_info, header_analysis, cookies, disclosure):
    """Plain-language configuration weaknesses derived from the collected facts."""
    weak = []
    http, https = conn["http"], conn["https"]
    if https.get("tested") and https.get("available") is False:
        weak.append("HTTPS is not available on the default port (443).")
    if http.get("available") and https.get("available") and http.get("redirects_to_https") is False:
        weak.append("HTTP is served without redirecting to HTTPS.")
    if not https.get("tested") and conn["primary"]["final_scheme"] == "http":
        weak.append("Site is served over unencrypted HTTP (HTTPS not tested on this custom port).")
    if ssl_info and ssl_info.get("checked"):
        for p in ssl_info.get("problems", []):
            weak.append("TLS certificate problem: " + p.replace("_", " ") + ".")
        if ssl_info.get("legacy_protocols_accepted"):
            weak.append("Server accepts legacy TLS: " + ", ".join(ssl_info["legacy_protocols_accepted"]) + ".")
    missing = missing_security_headers(header_analysis)
    if missing:
        weak.append("Missing security headers: " + ", ".join(missing) + ".")
    for rec in header_analysis:
        if rec["status"] == "weak":
            weak.append(f"Weak {rec['header']} configuration: {rec['note']}")
    for d in disclosure:
        if d["reveals_version"]:
            weak.append(f"{d['header']} header discloses technology details ({d['value']}).")
    insecure = [c["name"] for c in cookies if not c["secure"] or not c["httponly"]]
    if insecure:
        weak.append("Cookies missing Secure/HttpOnly: " + ", ".join(insecure) + ".")
    if conn["primary"]["cross_host_redirect"]:
        weak.append("Redirects to a different host; header results describe the final host.")
    return weak


def run_module1(raw_url, settings):
    """Run the configuration analysis.  Raises URLValidationError for bad/blocked URLs."""
    client = HttpClient(settings)
    target = client.validate(raw_url)
    conn = analyze_connectivity(client, target)
    primary = conn["primary"]
    reachable = primary["status"] is not None

    ssl_info = None
    final_split = urlsplit(primary["final_url"])
    if conn["https"].get("available") or final_split.scheme == "https":
        if final_split.scheme == "https":
            host, port = final_split.hostname, final_split.port or 443
        else:
            host, port = target["host"], 443
        try:
            ssl_target = client.validate(f"https://{host}:{port}/")
            ssl_info = check_ssl(ssl_target["host"], ssl_target["port"], ssl_target["ips"][0],
                                 settings["REQUEST_TIMEOUT"])
        except URLValidationError as exc:
            ssl_info = {"checked": False, "error": str(exc)}
    else:
        ssl_info = {"checked": False, "error": "HTTPS is not available, so no certificate could be inspected."}

    is_https = primary["final_scheme"] == "https"
    headers = conn["headers"]
    header_analysis = analyze_security_headers(headers, is_https)
    cookies = parse_cookies(conn["set_cookies"])
    disclosure = analyze_disclosure(headers)
    cors = analyze_cors(headers)
    weaknesses = derive_weaknesses(conn, ssl_info, header_analysis, cookies, disclosure) if reachable else []
    return {
        "input_url": target["url"], "host": target["host"], "reachable": reachable,
        "connectivity": {k: v for k, v in conn.items() if k not in ("headers", "set_cookies")},
        "headers": headers, "header_analysis": header_analysis,
        "present_headers": [r["header"] for r in header_analysis if r["present"]],
        "missing_headers": missing_security_headers(header_analysis),
        "ssl": ssl_info, "cookies": cookies, "disclosure": disclosure, "cors": cors,
        "weaknesses": weaknesses, "is_https": is_https,
    }
