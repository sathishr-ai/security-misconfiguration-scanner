"""Directory-listing and exposed-file detection using safe GET requests only."""
import re
from urllib.parse import urlsplit

from scanners.url_guard import URLValidationError
from scanners.website_scanner import RequestBudgetExceeded

DIRECTORY_PATHS = [
    "/", "/ftp/", "/uploads/", "/upload/", "/backup/", "/backups/", "/files/", "/images/",
    "/img/", "/assets/", "/static/", "/logs/", "/tmp/", "/data/", "/config/", "/admin/",
    "/includes/", "/js/", "/css/", "/public/", "/media/", "/docs/", "/external/",
]
SENSITIVE_FILES = ["/.git/HEAD", "/.env"]

LISTING_SIGNATURES = [
    ("Apache/nginx autoindex", re.compile(r"<title>\s*Index of /|<h1>\s*Index of /", re.I)),
    ("Directory listing banner", re.compile(r"Directory listing for\s", re.I)),
    ("Node serve-index", re.compile(r"<title>\s*listing directory", re.I)),
    ("IIS directory browsing", re.compile(r"\[To Parent Directory\]", re.I)),
]
_HREF_RE = re.compile(r'href\s*=\s*["\']([^"\'#?]+)["\']', re.I)
SENSITIVE_ENTRY_RE = re.compile(
    r"(\.(bak|old|orig|sql|sqlite|db|env|pem|key|kdbx|log|conf|ini|cfg|zip|tar|gz|7z)$"
    r"|backup|passwd|\.git|id_rsa|secret|dump|credential)", re.I)


def _entries(html):
    names = []
    for href in _HREF_RE.findall(html):
        href = href.strip()
        if href in ("/", "../", "..", "./") or href.startswith(("http://", "https://", "//", "mailto:")):
            continue
        name = href.rstrip("/").split("/")[-1]
        if name and name not in names:
            names.append(name)
    return names[:40]


def _signature(html):
    for label, rx in LISTING_SIGNATURES:
        if rx.search(html):
            return label
    return None


def check_directories(client, origin, extra_base_path="/"):
    """Probe common paths.  Only responses with a listing signature are reported."""
    bases = ["/"]
    if extra_base_path and extra_base_path != "/":
        base = extra_base_path if extra_base_path.endswith("/") else extra_base_path.rsplit("/", 1)[0] + "/"
        if base != "/":
            bases.append(base)
    paths = []
    for base in bases:
        for p in DIRECTORY_PATHS:
            full = p if base == "/" else base.rstrip("/") + p
            if full not in paths:
                paths.append(full)
    listings, checked, errors = [], 0, []
    for path in paths:
        url = origin + path
        try:
            res = client.fetch(url, follow=False, read_body=True)
        except (URLValidationError, RequestBudgetExceeded) as exc:
            errors.append(str(exc))
            break
        checked += 1
        if res["status"] != 200:
            continue
        html = res["body"].decode("utf-8", errors="replace")
        sig = _signature(html)
        if not sig:
            continue
        names = _entries(html)
        listings.append({"path": path, "url": url, "status": 200, "signature": sig,
                         "entries": names,
                         "sensitive_entries": [n for n in names if SENSITIVE_ENTRY_RE.search(n)]})
    return {"paths_checked": checked, "listings": listings, "errors": errors}


def check_sensitive_files(client, origin):
    """Confirm exposure of /.git/HEAD and /.env by validating their *content*."""
    found, checked = [], 0
    for path in SENSITIVE_FILES:
        try:
            res = client.fetch(origin + path, follow=False, read_body=True)
        except (URLValidationError, RequestBudgetExceeded):
            break
        checked += 1
        if res["status"] != 200:
            continue
        text = res["body"].decode("utf-8", errors="replace")
        if path == "/.git/HEAD" and re.match(r"\s*ref:\s*refs/", text):
            found.append({"path": path, "url": origin + path, "kind": "git",
                          "evidence": "Response body begins with a Git ref line (ref: refs/...)."})
        elif path == "/.env" and "<html" not in text[:500].lower():
            keys = re.findall(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=", text, re.M)
            if len(keys) >= 2:
                found.append({"path": path, "url": origin + path, "kind": "env",
                              "evidence": "Readable KEY=VALUE file. Variable names (values withheld): "
                                          + ", ".join(keys[:10])})
    return {"checked": checked, "files": found}
