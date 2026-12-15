"""URL validation and SSRF protection.

Every outbound request made by the scanner (including each redirect hop) is
validated here first.  Policy:

* Only http/https, no embedded credentials, sane length.
* Cloud metadata endpoints and link-local addresses are ALWAYS blocked.
* Loopback is allowed only when ``allow_localhost`` is set (development labs).
* RFC1918 / unique-local ranges are blocked unless ``allow_private`` is set.
* Any other non-public range (CGNAT, reserved, multicast, ...) is blocked.
* All addresses a hostname resolves to are checked, not just the first.
"""
import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit


class URLValidationError(ValueError):
    """Raised when a target URL is malformed or not permitted."""


METADATA_HOSTNAMES = {
    "metadata", "metadata.google.internal", "metadata.goog", "instance-data",
    "instance-data.ec2.internal", "kubernetes.default.svc",
}
METADATA_IPS = {ipaddress.ip_address(a) for a in (
    "169.254.169.254", "169.254.170.2", "100.100.100.200", "192.0.0.192",
    "fd00:ec2::254",
)}
PRIVATE_NETWORKS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
)]
DEFAULT_PORTS = {"http": 80, "https": 443}
MAX_URL_LENGTH = 2048


def normalize_url(raw):
    """Return a cleaned absolute URL, defaulting the scheme when omitted."""
    raw = (raw or "").strip()
    if not raw:
        raise URLValidationError("Please enter a website URL.")
    if len(raw) > MAX_URL_LENGTH:
        raise URLValidationError("URL is too long.")
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise URLValidationError("URL must not contain spaces or control characters.")
    if "://" not in raw:
        bare = raw.split("/")[0].split(":")[0].lower()
        local = bare in ("localhost", "::1") or bare.startswith("127.")
        raw = ("http://" if local else "https://") + raw
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        raise URLValidationError("The URL is not valid.")
    if parts.scheme not in ("http", "https"):
        raise URLValidationError("Only http:// and https:// URLs are allowed.")
    if parts.username or parts.password:
        raise URLValidationError("URLs containing credentials are not allowed.")
    if not parts.hostname:
        raise URLValidationError("The URL has no hostname.")
    if port is not None and not (1 <= port <= 65535):
        raise URLValidationError("Port must be between 1 and 65535.")
    return urlunsplit((parts.scheme, parts.netloc.lower(), parts.path or "/", parts.query, ""))


def _check_ip(ip, allow_localhost, allow_private):
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip in METADATA_IPS:
        raise URLValidationError("Cloud metadata endpoints are blocked.")
    if ip.is_link_local:
        raise URLValidationError("Link-local addresses (169.254.0.0/16, fe80::/10) are blocked.")
    if ip.is_unspecified or ip.is_multicast:
        raise URLValidationError("Unspecified and multicast addresses are blocked.")
    if ip.is_loopback:
        if allow_localhost:
            return
        raise URLValidationError("Localhost targets are only allowed in development mode.")
    if ip.is_global:
        return
    if any(ip in net for net in PRIVATE_NETWORKS):
        if allow_private:
            return
        raise URLValidationError("Internal/private network targets are blocked.")
    raise URLValidationError("Reserved or non-routable addresses are blocked.")


def validate_target(raw_url, allow_localhost=False, allow_private=False):
    """Validate a URL and resolve it.  Returns a dict describing the target."""
    url = normalize_url(raw_url)
    parts = urlsplit(url)
    host = parts.hostname.rstrip(".").lower()
    if host in METADATA_HOSTNAMES or host.endswith(".internal") and "metadata" in host:
        raise URLValidationError("Cloud metadata endpoints are blocked.")
    port = parts.port or DEFAULT_PORTS[parts.scheme]
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise URLValidationError(f"Could not resolve hostname '{host}'.")
    ips = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        _check_ip(ip, allow_localhost, allow_private)
        if str(ip) not in ips:
            ips.append(str(ip))
    if not ips:
        raise URLValidationError(f"Could not resolve hostname '{host}'.")
    hostport = host if ":" not in host else f"[{host}]"
    explicit_port = parts.port is not None and parts.port != DEFAULT_PORTS[parts.scheme]
    origin = f"{parts.scheme}://{hostport}" + (f":{parts.port}" if explicit_port else "")
    return {"url": url, "scheme": parts.scheme, "host": host, "port": port,
            "explicit_port": explicit_port, "path": parts.path or "/",
            "origin": origin, "ips": ips}
