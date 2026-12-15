"""HTTP response-header analysis: security headers, disclosure and CORS."""
import re

SECURITY_HEADERS = [
    "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
    "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
]
DISCLOSURE_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"]
HSTS_MIN_AGE = 15552000  # 180 days
_VERSION_RE = re.compile(r"(\d+\.\d+|/\d+)")


def _lookup(headers, name):
    lname = name.lower()
    for key, value in headers.items():
        if key.lower() == lname:
            return value
    return None


def _csp_directive(csp, name):
    for part in csp.split(";"):
        tokens = part.strip().split()
        if tokens and tokens[0].lower() == name:
            return tokens[1:]
    return None


def analyze_security_headers(headers, is_https):
    """Return one record per security header.

    status: ok | missing | weak | not_applicable | info
    """
    csp = _lookup(headers, "Content-Security-Policy")
    out = []
    for name in SECURITY_HEADERS:
        value = _lookup(headers, name)
        rec = {"header": name, "present": value is not None, "value": value,
               "status": "ok" if value is not None else "missing", "note": ""}
        if name == "Strict-Transport-Security":
            if not is_https:
                rec.update(status="not_applicable", note="HSTS is only honoured over HTTPS.")
            elif value is not None:
                m = re.search(r"max-age\s*=\s*(\d+)", value, re.I)
                age = int(m.group(1)) if m else 0
                rec["max_age"] = age
                if age < HSTS_MIN_AGE:
                    rec.update(status="weak", note=f"max-age={age} is below the recommended {HSTS_MIN_AGE} seconds.")
        elif name == "Content-Security-Policy" and value is not None:
            problems = []
            for directive in ("script-src", "default-src"):
                tokens = _csp_directive(value, directive)
                if tokens is None:
                    continue
                low = [t.lower() for t in tokens]
                if "'unsafe-inline'" in low:
                    problems.append(f"{directive} allows 'unsafe-inline'")
                if "'unsafe-eval'" in low:
                    problems.append(f"{directive} allows 'unsafe-eval'")
                if "*" in low:
                    problems.append(f"{directive} allows any origin (*)")
                break
            else:
                problems.append("no default-src or script-src directive")
            if problems:
                rec.update(status="weak", note="; ".join(problems))
        elif name == "X-Frame-Options":
            if value is None and csp and _csp_directive(csp, "frame-ancestors") is not None:
                rec.update(status="ok", note="Clickjacking is controlled by CSP frame-ancestors.", covered_by_csp=True)
            elif value is not None and value.strip().upper() not in ("DENY", "SAMEORIGIN"):
                rec.update(status="weak", note="Value is not DENY or SAMEORIGIN (ALLOW-FROM is obsolete).")
        elif name == "X-Content-Type-Options" and value is not None:
            if value.strip().lower() != "nosniff":
                rec.update(status="weak", note="Value should be 'nosniff'.")
        elif name == "Referrer-Policy" and value is not None:
            if value.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
                rec.update(status="weak", note="Policy can leak full URLs to other origins.")
        elif name == "Permissions-Policy" and value is None:
            rec.update(status="info", note="Optional hardening header.")
        out.append(rec)
    return out


def analyze_disclosure(headers):
    out = []
    for name in DISCLOSURE_HEADERS:
        value = _lookup(headers, name)
        if value is None:
            continue
        reveals = bool(_VERSION_RE.search(value))
        if name in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"):
            reveals = True  # these headers have no legitimate client-side purpose
        out.append({"header": name, "value": value, "reveals_version": reveals})
    return out


def analyze_cors(headers):
    origin = _lookup(headers, "Access-Control-Allow-Origin")
    creds = _lookup(headers, "Access-Control-Allow-Credentials")
    return {"allow_origin": origin, "allow_credentials": creds,
            "wildcard": origin is not None and origin.strip() == "*",
            "null_origin": origin is not None and origin.strip().lower() == "null"}


def missing_security_headers(analysis):
    return [r["header"] for r in analysis if r["status"] == "missing"]
