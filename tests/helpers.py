"""Shared test fixtures: local lab servers and a throw-away app instance."""
import os
import shutil
import subprocess
import tempfile
import threading

from werkzeug.serving import make_server

from app import create_app
from lab.hardened_app import create_hardened_app
from lab.vulnerable_app import create_vulnerable_app

TEST_SETTINGS = {"ALLOW_LOCALHOST": True, "ALLOW_PRIVATE_NETWORKS": False, "PROBE_DELAY": 0.0,
                 "REQUEST_TIMEOUT": 4, "MAX_REDIRECTS": 5, "MAX_BODY_BYTES": 65536,
                 "MAX_REQUESTS_PER_SCAN": 80, "USER_AGENT": "test"}


class LabServer:
    def __init__(self, flask_app, ssl_context=None):
        self.srv = make_server("127.0.0.1", 0, flask_app, threaded=True, ssl_context=ssl_context)
        self.port = self.srv.server_port
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.srv.shutdown()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}/"


def start_vulnerable():
    return LabServer(create_vulnerable_app())


def start_hardened():
    return LabServer(create_hardened_app())


def make_test_app(**extra):
    tmp = tempfile.mkdtemp()
    cfg = {"DATABASE_PATH": os.path.join(tmp, "test.db"), "TESTING": True, "SECRET_KEY": "test",
           "PROBE_DELAY": 0.0, "ALLOW_LOCALHOST": True, "SCAN_RATE_LIMIT": 1000}
    cfg.update(extra)
    return create_app(cfg), tmp


def cleanup(tmp):
    shutil.rmtree(tmp, ignore_errors=True)


def make_self_signed_cert(directory):
    """Create a self-signed cert for 127.0.0.1 with openssl; return (cert, key) or None."""
    cert, key = os.path.join(directory, "c.pem"), os.path.join(directory, "k.pem")
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                        "-days", "30", "-subj", "/CN=localhost/O=Lab", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                       check=True, capture_output=True, timeout=30)
        return cert, key
    except (OSError, subprocess.SubprocessError):
        return None
