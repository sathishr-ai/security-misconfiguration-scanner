"""Set-Cookie parsing and security-attribute analysis.

Cookie *values* are intentionally discarded: only names and attributes are
stored, so session identifiers never reach the database or PDF reports.
"""
import re

SENSITIVE_RE = re.compile(r"(sess|sid|token|auth|jwt|login|connect\.sid|remember|user)", re.I)
CSRF_RE = re.compile(r"(csrf|xsrf)", re.I)


def parse_set_cookie(raw):
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts else ""
    attrs = {}
    for part in parts[1:]:
        key, _, val = part.partition("=")
        attrs[key.strip().lower()] = val.strip()
    samesite = attrs.get("samesite")
    return {
        "name": name,
        "secure": "secure" in attrs,
        "httponly": "httponly" in attrs,
        "samesite": samesite.capitalize() if samesite else None,
        "path": attrs.get("path"),
        "domain": attrs.get("domain"),
        "persistent": "max-age" in attrs or "expires" in attrs,
        "sensitive": bool(SENSITIVE_RE.search(name)) and not CSRF_RE.search(name),
        "csrf_token": bool(CSRF_RE.search(name)),
    }


def parse_cookies(raw_headers):
    seen, out = set(), []
    for raw in raw_headers:
        cookie = parse_set_cookie(raw)
        if cookie["name"] and cookie["name"] not in seen:
            seen.add(cookie["name"])
            out.append(cookie)
    return out


def analyze_cookies(cookies):
    """Return per-cookie issue lists: [{cookie, issues:[codes]}]."""
    results = []
    for c in cookies:
        issues = []
        if not c["secure"]:
            issues.append("no_secure")
        if not c["httponly"] and not c["csrf_token"]:
            issues.append("no_httponly")
        if c["samesite"] is None:
            issues.append("no_samesite")
        elif c["samesite"] == "None":
            issues.append("samesite_none_insecure" if not c["secure"] else "samesite_none")
        results.append({"cookie": c["name"], "issues": issues, "sensitive": c["sensitive"]})
    return results
