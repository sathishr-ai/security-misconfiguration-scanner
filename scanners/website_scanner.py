"""Safe HTTP client and website connectivity analysis (Module 1 engine).

All requests are plain GETs with timeouts, a minimum delay between requests
(rate limiting), a per-scan request budget, capped response bodies and manual
redirect handling so every hop is re-validated against the SSRF policy.
"""
import time
from urllib.parse import urljoin, urlsplit

import requests
import urllib3

from scanners.url_guard import URLValidationError, validate_target

# The scanner deliberately talks to servers with broken certificates (that is
# part of what it reports on); certificate validity is assessed separately
# in ssl_checker.py.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class RequestBudgetExceeded(RuntimeError):
    pass


class HttpClient:
    def __init__(self, settings):
        self.settings = settings
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": settings["USER_AGENT"],
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        })
        self.request_count = 0
        self._last = 0.0

    # -- helpers ---------------------------------------------------------
    def validate(self, url):
        return validate_target(url, self.settings["ALLOW_LOCALHOST"],
                               self.settings["ALLOW_PRIVATE_NETWORKS"])

    def _throttle(self):
        if self.request_count >= self.settings["MAX_REQUESTS_PER_SCAN"]:
            raise RequestBudgetExceeded("Per-scan request limit reached.")
        wait = self.settings["PROBE_DELAY"] - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        self.request_count += 1

    # -- main entry point -------------------------------------------------
    def fetch(self, url, follow=True, read_body=True):
        """GET ``url``; returns a JSON-friendly dict (never raises on network errors).

        Raises URLValidationError only if the *initial* URL is not permitted.
        """
        self.validate(url)
        result = {"url": url, "final_url": url, "status": None, "reason": None,
                  "headers": {}, "set_cookies": [], "elapsed_ms": None, "chain": [],
                  "body": b"", "error": None, "error_type": None, "blocked_redirect": None}
        current, total_ms = url, 0.0
        for hop in range(self.settings["MAX_REDIRECTS"] + 1):
            if hop > 0:
                try:
                    self.validate(current)
                except URLValidationError as exc:
                    result["blocked_redirect"] = f"Redirect to {current} blocked: {exc}"
                    break
            try:
                self._throttle()
                resp = self.session.get(
                    current, allow_redirects=False, stream=True, verify=False,
                    timeout=(self.settings["REQUEST_TIMEOUT"], self.settings["REQUEST_TIMEOUT"]))
            except RequestBudgetExceeded as exc:
                result["error"], result["error_type"] = str(exc), "budget"
                break
            except requests.exceptions.SSLError as exc:
                result["error"], result["error_type"] = f"TLS error: {_short(exc)}", "ssl"
                break
            except requests.exceptions.Timeout:
                result["error"], result["error_type"] = "Request timed out", "timeout"
                break
            except requests.exceptions.RequestException as exc:
                result["error"], result["error_type"] = f"Connection failed: {_short(exc)}", "connection"
                break
            try:
                hop_ms = resp.elapsed.total_seconds() * 1000
                total_ms += hop_ms
                result["status"], result["reason"] = resp.status_code, resp.reason
                result["final_url"] = current
                result["headers"] = dict(resp.headers)
                try:
                    result["set_cookies"].extend(resp.raw.headers.getlist("Set-Cookie"))
                except Exception:
                    pass
                location = resp.headers.get("Location")
                is_redirect = resp.status_code in (301, 302, 303, 307, 308) and location
                result["chain"].append({"url": current, "status": resp.status_code,
                                        "location": location if is_redirect else None,
                                        "elapsed_ms": round(hop_ms, 1)})
                if is_redirect and follow:
                    current = urljoin(current, location)
                    continue
                if read_body:
                    result["body"] = _read_capped(resp, self.settings["MAX_BODY_BYTES"])
                break
            finally:
                resp.close()
        else:
            result["error"], result["error_type"] = "Too many redirects", "redirects"
        result["elapsed_ms"] = round(total_ms, 1)
        return result


def _read_capped(resp, limit):
    data = b""
    try:
        for chunk in resp.iter_content(chunk_size=8192):
            data += chunk
            if len(data) >= limit:
                return data[:limit]
    except requests.exceptions.RequestException:
        pass
    return data


def _short(exc):
    text = str(exc)
    return (text[:180] + "...") if len(text) > 180 else text


def _probe_other_scheme(client, target, scheme):
    """Check the other scheme on its default port (http<->https)."""
    info = {"tested": True, "available": False, "status": None, "error": None,
            "redirects_to_https": None, "url": None}
    host = target["host"] if ":" not in target["host"] else f"[{target['host']}]"
    url = f"{scheme}://{host}/"
    info["url"] = url
    try:
        res = client.fetch(url, follow=False, read_body=False)
    except URLValidationError as exc:
        info["error"] = str(exc)
        return info
    info["status"] = res["status"]
    info["error"] = res["error"]
    info["available"] = res["status"] is not None
    if scheme == "http" and res["status"] is not None:
        loc = res["headers"].get("Location")
        info["redirects_to_https"] = bool(
            res["status"] in (301, 302, 303, 307, 308) and loc
            and urlsplit(urljoin(url, loc)).scheme == "https")
    return info


def analyze_connectivity(client, target):
    """Collect availability, status codes, timing and redirect information."""
    primary = client.fetch(target["url"], follow=True)
    final_host = (urlsplit(primary["final_url"]).hostname or "").lower()
    summary = {
        "url": target["url"], "final_url": primary["final_url"], "status": primary["status"],
        "reason": primary["reason"], "error": primary["error"], "error_type": primary["error_type"],
        "blocked_redirect": primary["blocked_redirect"], "redirect_chain": primary["chain"],
        "final_scheme": urlsplit(primary["final_url"]).scheme,
        "cross_host_redirect": bool(final_host and final_host != target["host"]),
    }
    # Response-time samples: the chain's measured time plus two more requests.
    samples = [primary["elapsed_ms"]] if primary["status"] is not None else []
    if primary["status"] is not None:
        for _ in range(2):
            try:
                extra = client.fetch(primary["final_url"], follow=False, read_body=False)
            except (URLValidationError, RequestBudgetExceeded):
                break
            if extra["status"] is not None:
                samples.append(extra["elapsed_ms"])
    timing = {"samples_ms": samples}
    if samples:
        timing.update(min_ms=round(min(samples), 1), max_ms=round(max(samples), 1),
                      avg_ms=round(sum(samples) / len(samples), 1))
    else:
        timing.update(min_ms=None, max_ms=None, avg_ms=None)

    own = {"tested": True, "available": primary["status"] is not None, "status": primary["status"],
           "error": primary["error"], "url": target["url"], "redirects_to_https": None}
    not_tested = {"tested": False, "available": None, "status": None, "error": None, "url": None,
                  "redirects_to_https": None,
                  "note": "Non-default port: the other scheme cannot be assumed to share this port."}
    scheme = target["scheme"]
    other = "http" if scheme == "https" else "https"
    if target["explicit_port"]:
        other_info = not_tested
    else:
        other_info = _probe_other_scheme(client, target, other)
    if scheme == "http":
        http_info, https_info = own, other_info
        if own["available"] and primary["chain"]:
            first = primary["chain"][0]
            http_info["redirects_to_https"] = bool(
                first["location"] and urlsplit(urljoin(first["url"], first["location"])).scheme == "https")
    else:
        http_info, https_info = other_info, own
    return {"target": {k: target[k] for k in ("url", "scheme", "host", "port", "explicit_port", "ips")},
            "primary": summary, "response_time": timing, "http": http_info, "https": https_info,
            "headers": primary["headers"], "set_cookies": primary["set_cookies"],
            "requests_made": client.request_count}
