"""Flask application: authentication, pages and the REST API for the three modules."""
import csv
import json
import logging
import re
import secrets
import time
from collections import defaultdict, deque
from functools import wraps
from io import BytesIO, StringIO

from flask import (Flask, Response, abort, flash, g, jsonify, redirect, render_template, request, send_file,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config, scan_settings
from database import models
from database.db import get_db, init_db
from modules.module1_configuration import run_module1
from modules.module2_detection import run_module2
from modules.module3_risk_assessment import assess
from reports.pdf_generator import generate_report
from scanners.url_guard import URLValidationError, validate_target
from scanners.website_scanner import RequestBudgetExceeded

log = logging.getLogger("secscan")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


class RateLimiter:
    """Small in-memory sliding-window limiter (sufficient for a single-process demo)."""

    def __init__(self):
        self.hits = defaultdict(deque)

    def allow(self, key, limit, window):
        now = time.monotonic()
        q = self.hits[key]
        while q and now - q[0] > window:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True

    def reset(self):
        self.hits.clear()


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if overrides:
        app.config.update(overrides)
    init_db(app)
    limiter = RateLimiter()
    app.extensions["limiter"] = limiter

    with app.app_context():
        db = get_db()
        if models.count_users(db) == 0:
            models.create_user(db, app.config["DEFAULT_ADMIN_USER"],
                               generate_password_hash(app.config["DEFAULT_ADMIN_PASSWORD"]))

    # ------------------------------------------------------------ helpers
    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    def is_api():
        return request.path.startswith("/api/")

    def login_required(view):
        @wraps(view)
        def wrapped(*a, **kw):
            if "user_id" not in session:
                if is_api():
                    return jsonify(error="Authentication required."), 401
                return redirect(url_for("login", next=request.path))
            g.user_id = session["user_id"]
            return view(*a, **kw)
        return wrapped

    def rate_limited(view):
        @wraps(view)
        def wrapped(*a, **kw):
            key = f"scan:{session.get('user_id')}"
            if not limiter.allow(key, app.config["SCAN_RATE_LIMIT"], app.config["SCAN_RATE_WINDOW"]):
                return jsonify(error="Rate limit reached. Please wait a minute before starting another scan."), 429
            return view(*a, **kw)
        return wrapped

    def settings():
        return scan_settings(app.config)

    @app.before_request
    def csrf_protect():
        if request.method in ("POST", "PUT", "DELETE", "PATCH"):
            token = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
            if not token or not secrets.compare_digest(token, session.get("csrf", "")):
                if is_api():
                    return jsonify(error="Invalid or missing CSRF token. Reload the page."), 403
                abort(403)

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store" if is_api() else resp.headers.get("Cache-Control", "no-cache")
        return resp

    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("error.html", code=403, message="Forbidden or invalid form token."), 403

    @app.errorhandler(404)
    def not_found(_e):
        if is_api():
            return jsonify(error="Not found."), 404
        return render_template("error.html", code=404, message="Page not found."), 404

    # --------------------------------------------------------------- auth
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            if not limiter.allow(f"login:{request.remote_addr}", app.config["LOGIN_RATE_LIMIT"],
                                 app.config["LOGIN_RATE_WINDOW"]):
                flash("Too many attempts. Try again in a few minutes.", "danger")
                return render_template("login.html"), 429
            user = models.get_user_by_name(get_db(), request.form.get("username", "").strip())
            if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
                session.clear()
                session["user_id"], session["username"] = user["id"], user["username"]
                nxt = request.args.get("next", "")
                return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard"))
            flash("Invalid username or password.", "danger")
        return render_template("login.html")

    @app.route("/register", methods=["POST"])
    def register():
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not USERNAME_RE.match(username):
            flash("Username must be 3-32 characters: letters, digits, . _ -", "danger")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "danger")
        elif models.get_user_by_name(get_db(), username):
            flash("That username is already taken.", "danger")
        else:
            models.create_user(get_db(), username, generate_password_hash(password))
            flash("Account created. You can now sign in.", "success")
        return redirect(url_for("login"))

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    # -------------------------------------------------------------- pages
    def page(template, active, **extra):
        return render_template(template, active=active, username=session.get("username"), **extra)

    @app.route("/")
    @login_required
    def dashboard():
        return page("dashboard.html", "dashboard")

    @app.route("/module1")
    @login_required
    def module1():
        return page("module1.html", "module1")

    @app.route("/module2")
    @login_required
    def module2():
        return page("module2.html", "module2")

    @app.route("/module3")
    @login_required
    def module3():
        return page("module3.html", "module3")

    @app.route("/history")
    @login_required
    def history():
        return page("history.html", "history")

    @app.route("/reports")
    @login_required
    def reports():
        return page("reports.html", "reports")

    @app.route("/compare")
    @login_required
    def compare():
        return page("compare.html", "compare")

    @app.route("/batch")
    @login_required
    def batch():
        return page("batch.html", "batch")

    @app.route("/scan/<int:scan_id>")
    @login_required
    def scan_detail(scan_id):
        if not models.get_scan(get_db(), scan_id, g.user_id):
            abort(404)
        return page("scan_detail.html", "history", scan_id=scan_id)

    # ---------------------------------------------------------------- API
    def json_body():
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}

    def owned_scan(scan_id):
        scan = models.get_scan(get_db(), scan_id, g.user_id)
        if not scan:
            abort(404)
        return scan

    def do_module1(data):
        """Validate input, run Module 1, persist.  Returns (response, status)."""
        if data.get("authorized") is not True:
            return {"error": "You must confirm you own the target or are explicitly authorised to test it."}, 400
        try:
            target = validate_target(data.get("url", ""), app.config["ALLOW_LOCALHOST"],
                                     app.config["ALLOW_PRIVATE_NETWORKS"])
        except URLValidationError as exc:
            return {"error": str(exc)}, 400
        db = get_db()
        scan_id = models.create_scan(db, g.user_id, target["url"], target["host"], True)
        try:
            config = run_module1(target["url"], settings())
        except URLValidationError as exc:
            models.set_scan_status(db, scan_id, "failed", str(exc))
            return {"error": str(exc), "scan_id": scan_id}, 400
        except Exception:
            log.exception("Module 1 crashed")
            models.set_scan_status(db, scan_id, "failed", "Internal error during analysis.")
            return {"error": "Internal error during analysis.", "scan_id": scan_id}, 500
        models.save_config_result(db, scan_id, config)
        if not config["reachable"]:
            err = config["connectivity"]["primary"].get("error") or "The website did not respond."
            models.set_scan_status(db, scan_id, "failed", err)
            return {"ok": False, "reachable": False, "scan_id": scan_id, "error": err, "config": config}, 200
        models.set_scan_status(db, scan_id, "config_done")
        return {"ok": True, "reachable": True, "scan_id": scan_id, "config": config}, 200

    def do_module2(scan_id, deep_scan=False):
        db = get_db()
        scan = owned_scan(scan_id)
        if scan["status"] in ("created", "failed"):
            return {"error": "Run Configuration Analysis successfully for this scan first."}, 400
        config = models.get_config_result(db, scan_id)
        if not config:
            return {"error": "No configuration reconnaissance data found for this scan."}, 400
        try:
            findings, meta = run_module2(config, settings(), deep_scan=bool(deep_scan))
        except URLValidationError as exc:
            return {"error": str(exc)}, 400
        except (ValueError, RequestBudgetExceeded) as exc:
            return {"error": str(exc)}, 400
        except Exception:
            log.exception("Module 2 crashed")
            return {"error": "Internal error during detection."}, 500
        models.save_findings(db, scan_id, findings)
        models.set_scan_status(db, scan_id, "detection_done")
        return {"ok": True, "scan_id": scan_id, "findings": models.get_findings(db, scan_id), "meta": meta}, 200

    def do_module3(scan_id):
        db = get_db()
        scan = owned_scan(scan_id)
        if scan["status"] not in ("detection_done", "completed"):
            return {"error": "Run Vulnerability Detection for this scan first."}, 400
        findings = models.get_findings(db, scan_id)
        assessment = assess(findings)
        models.save_risk_assessment(db, scan_id, g.user_id, scan["target_url"], assessment)
        models.set_scan_status(db, scan_id, "completed")
        return {"ok": True, "scan_id": scan_id, "risk": models.get_risk_assessment(db, scan_id)}, 200

    @app.route("/api/module1/scan", methods=["POST"])
    @login_required
    @rate_limited
    def api_module1():
        body, code = do_module1(json_body())
        return jsonify(body), code

    @app.route("/api/module2/detect", methods=["POST"])
    @login_required
    @rate_limited
    def api_module2():
        data = json_body()
        scan_id = data.get("scan_id")
        if not isinstance(scan_id, int):
            return jsonify(error="scan_id is required."), 400
        body, code = do_module2(scan_id, deep_scan=bool(data.get("deep_scan")))
        return jsonify(body), code

    @app.route("/api/module3/assess", methods=["POST"])
    @login_required
    def api_module3():
        scan_id = json_body().get("scan_id")
        if not isinstance(scan_id, int):
            return jsonify(error="scan_id is required."), 400
        body, code = do_module3(scan_id)
        return jsonify(body), code

    @app.route("/api/scan/full", methods=["POST"])
    @login_required
    @rate_limited
    def api_full_scan():
        data = json_body()
        body, code = do_module1(data)
        if code != 200 or not body.get("ok"):
            return jsonify(body), code
        scan_id = body["scan_id"]
        body2, code2 = do_module2(scan_id, deep_scan=bool(data.get("deep_scan")))
        if code2 != 200:
            return jsonify({**body2, "scan_id": scan_id, "stage": "module2"}), code2
        body3, code3 = do_module3(scan_id)
        return jsonify({"ok": code3 == 200, "scan_id": scan_id, **({"risk": body3["risk"]} if code3 == 200 else body3)}), code3

    @app.route("/api/scans")
    @login_required
    def api_scans():
        stage = request.args.get("min_stage")
        if stage not in (None, "config_done", "detection_done", "completed"):
            return jsonify(error="Invalid min_stage."), 400
        return jsonify(scans=models.list_scans(get_db(), g.user_id, stage))

    @app.route("/api/scans/<int:scan_id>")
    @login_required
    def api_scan(scan_id):
        full = models.get_full_scan(get_db(), scan_id, g.user_id)
        if not full:
            return jsonify(error="Scan not found."), 404
        return jsonify(full)

    @app.route("/api/scans/<int:scan_id>", methods=["DELETE"])
    @login_required
    def api_delete_scan(scan_id):
        if not models.delete_scan(get_db(), scan_id, g.user_id):
            return jsonify(error="Scan not found."), 404
        return jsonify(ok=True)

    @app.route("/api/dashboard")
    @login_required
    def api_dashboard():
        return jsonify(models.dashboard_stats(get_db(), g.user_id))

    @app.route("/scans/<int:scan_id>/report.pdf")
    @login_required
    def report_pdf(scan_id):
        full = models.get_full_scan(get_db(), scan_id, g.user_id)
        if not full:
            abort(404)
        if not full["risk"]:
            return render_template("error.html", code=400,
                                   message="Complete Risk Assessment before downloading the report."), 400
        org_name = request.args.get("org", "").strip()[:100] or None
        pdf = generate_report(full, org_name=org_name)
        host = re.sub(r"[^A-Za-z0-9.-]", "_", full["scan"]["host"])
        return send_file(BytesIO(pdf), mimetype="application/pdf", as_attachment=True,
                         download_name=f"security_report_{host}_scan{scan_id}.pdf")

    @app.route("/scans/<int:scan_id>/report.json")
    @login_required
    def report_json(scan_id):
        full = models.get_full_scan(get_db(), scan_id, g.user_id)
        if not full:
            abort(404)
        if not full["risk"]:
            return render_template("error.html", code=400,
                                   message="Complete Risk Assessment before downloading the report."), 400
        host = re.sub(r"[^A-Za-z0-9.-]", "_", full["scan"]["host"])
        payload = json.dumps(full, indent=2, default=str)
        return Response(
            payload,
            mimetype="application/json",
            headers={"Content-Disposition": f"attachment; filename=security_report_{host}_scan{scan_id}.json"},
        )

    @app.route("/scans/<int:scan_id>/report.csv")
    @login_required
    def report_csv(scan_id):
        full = models.get_full_scan(get_db(), scan_id, g.user_id)
        if not full:
            abort(404)
        if not full["risk"]:
            return render_template("error.html", code=400,
                                   message="Complete Risk Assessment before downloading the report."), 400
        buf = StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Scan ID", "Target URL", "Code", "Title", "Category", "Severity", "Confidence", "Affected", "Evidence", "Recommendation"])
        rems_by_code = {r.get("finding_code"): r.get("recommendation", "") for r in full["risk"].get("remediations", [])}
        for f in full.get("findings", []):
            writer.writerow([
                scan_id,
                full["scan"]["target_url"],
                f.get("code", ""),
                f.get("title", ""),
                f.get("category", ""),
                f.get("severity", ""),
                f.get("confidence", ""),
                f.get("affected", ""),
                f.get("evidence", ""),
                rems_by_code.get(f.get("code"), ""),
            ])
        host = re.sub(r"[^A-Za-z0-9.-]", "_", full["scan"]["host"])
        return Response(
            buf.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename=security_report_{host}_scan{scan_id}.csv"},
        )

    return app


app = create_app()

if __name__ == "__main__":
    print(f"Environment: {app.config['APP_ENV']}  |  localhost targets allowed: {app.config['ALLOW_LOCALHOST']}")
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
