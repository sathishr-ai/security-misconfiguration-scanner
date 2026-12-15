"""SSL/TLS certificate inspection using only the standard library."""
import ipaddress
import os
import socket
import ssl
import tempfile
import warnings
from datetime import datetime, timezone

LEGACY_PROTOCOLS = {"SSLv3", "TLSv1", "TLSv1.1"}


def _flatten_name(rdn_sequence):
    out = {}
    for rdn in rdn_sequence or ():
        for key, value in rdn:
            out.setdefault(key, value)
    return out


def _decode_der(der_bytes):
    """Decode a DER certificate without third-party libraries (best effort)."""
    pem = ssl.DER_cert_to_PEM_cert(der_bytes)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
        fh.write(pem)
        path = fh.name
    try:
        return ssl._ssl._test_decode_cert(path)  # noqa: SLF001 - stdlib helper
    except Exception:
        return None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _hostname_matches(host, cert):
    sans = cert.get("subjectAltName") or ()
    try:
        ip = ipaddress.ip_address(host)
        return any(kind == "IP Address" and _same_ip(value, ip) for kind, value in sans)
    except ValueError:
        pass
    names = [v for k, v in sans if k == "DNS"]
    if not names:
        cn = _flatten_name(cert.get("subject")).get("commonName")
        names = [cn] if cn else []
    host = host.lower()
    for name in names:
        name = name.lower()
        if name == host:
            return True
        if name.startswith("*.") and host.count(".") >= name.count(".") \
                and host.split(".", 1)[1] == name[2:]:
            return True
    return False


def _same_ip(value, ip):
    try:
        return ipaddress.ip_address(value) == ip
    except ValueError:
        return False


def _parse_times(cert):
    try:
        nb = ssl.cert_time_to_seconds(cert["notBefore"])
        na = ssl.cert_time_to_seconds(cert["notAfter"])
    except (KeyError, ValueError):
        return None, None
    return nb, na


def _handshake(ip, port, host, ctx, timeout):
    with socket.create_connection((ip, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return {"cert": tls.getpeercert(), "der": tls.getpeercert(binary_form=True),
                    "version": tls.version(), "cipher": tls.cipher()}


def probe_legacy_protocols(ip, port, host, timeout):
    """Report legacy TLS versions the server demonstrably accepts."""
    accepted = []
    warnings.simplefilter("ignore", DeprecationWarning)
    for label, version in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = version
            ctx.maximum_version = version
            _handshake(ip, port, host, ctx, timeout)
            accepted.append(label)
        except Exception:
            # Client-side restrictions make a failure inconclusive, so only
            # successful handshakes are reported.
            continue
    return accepted


def check_ssl(host, port, connect_ip, timeout=6.0):
    """Inspect the TLS endpoint.  ``connect_ip`` must already be SSRF-validated."""
    info = {"checked": True, "valid": False, "error": None, "verification_error": None,
            "problems": [], "tls_version": None, "cipher": None, "subject": None, "issuer": None,
            "not_before": None, "not_after": None, "days_remaining": None, "san": [],
            "serial_number": None, "legacy_protocols_accepted": [], "details_available": False}
    cert = None
    try:
        res = _handshake(connect_ip, port, host, ssl.create_default_context(), timeout)
        info["valid"] = True
        cert = res["cert"]
        info["tls_version"], info["cipher"] = res["version"], (res["cipher"][0] if res["cipher"] else None)
    except ssl.SSLCertVerificationError as exc:
        info["verification_error"] = exc.verify_message or str(exc)
        try:  # second, non-verifying handshake purely to read the certificate
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            res = _handshake(connect_ip, port, host, ctx, timeout)
            info["tls_version"], info["cipher"] = res["version"], (res["cipher"][0] if res["cipher"] else None)
            cert = _decode_der(res["der"]) if res["der"] else None
        except Exception as exc2:  # pragma: no cover - network dependent
            info["error"] = f"Could not read certificate: {exc2}"
    except (ssl.SSLError, OSError) as exc:
        info["error"] = f"TLS handshake failed: {exc}"
        return info

    if cert:
        info["details_available"] = True
        subject, issuer = _flatten_name(cert.get("subject")), _flatten_name(cert.get("issuer"))
        info["subject"] = subject.get("commonName") or subject.get("organizationName")
        info["issuer"] = issuer.get("organizationName") or issuer.get("commonName")
        info["san"] = [v for k, v in (cert.get("subjectAltName") or ()) if k in ("DNS", "IP Address")][:20]
        info["serial_number"] = cert.get("serialNumber")
        nb, na = _parse_times(cert)
        if na:
            now = datetime.now(timezone.utc).timestamp()
            info["not_before"] = datetime.fromtimestamp(nb, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            info["not_after"] = datetime.fromtimestamp(na, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            info["days_remaining"] = int((na - now) // 86400)
            if na < now:
                info["problems"].append("expired")
            if nb > now:
                info["problems"].append("not_yet_valid")
        if cert.get("subject") and cert.get("subject") == cert.get("issuer"):
            info["problems"].append("self_signed")
        if not _hostname_matches(host, cert):
            info["problems"].append("hostname_mismatch")
    msg = (info["verification_error"] or "").lower()
    if "self-signed" in msg or "self signed" in msg:
        if "self_signed" not in info["problems"]:
            info["problems"].append("self_signed")
    elif ("unable to get local issuer" in msg or "unable to verify" in msg) \
            and "self_signed" not in info["problems"]:
        info["problems"].append("untrusted_issuer")
    if "certificate has expired" in msg and "expired" not in info["problems"]:
        info["problems"].append("expired")
    if "hostname mismatch" in msg or "doesn't match" in msg:
        if "hostname_mismatch" not in info["problems"]:
            info["problems"].append("hostname_mismatch")
    if info["verification_error"] and not info["problems"]:
        info["problems"].append("verification_failed")

    info["legacy_protocols_accepted"] = probe_legacy_protocols(connect_ip, port, host, timeout)
    return info
