"""Database schema and data-access helpers.

Tables
------
users, scans, config_results (Module 1), findings (Module 2),
risk_results + remediations (Module 3) and scan_history.
"""
import json
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_url    TEXT NOT NULL,
    host          TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'created',
        -- created | config_done | detection_done | completed | failed
    error         TEXT,
    authorized    INTEGER NOT NULL DEFAULT 0,
    authorized_at TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS config_results (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id          INTEGER NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    http_status      INTEGER,
    response_time_ms REAL,
    http_available   INTEGER,
    https_available  INTEGER,
    final_url        TEXT,
    ssl_valid        INTEGER,
    ssl_expiry       TEXT,
    data_json        TEXT NOT NULL,
    created_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    code        TEXT NOT NULL,
    title       TEXT NOT NULL,
    category    TEXT NOT NULL,
    severity    TEXT NOT NULL,
    confidence  TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence    TEXT NOT NULL,
    affected    TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS risk_results (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id        INTEGER NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    risk_points    REAL NOT NULL,
    security_score INTEGER NOT NULL,
    risk_level     TEXT NOT NULL,
    total_findings INTEGER NOT NULL,
    critical_count INTEGER NOT NULL,
    high_count     INTEGER NOT NULL,
    medium_count   INTEGER NOT NULL,
    low_count      INTEGER NOT NULL,
    info_count     INTEGER NOT NULL,
    confirmed_count INTEGER NOT NULL,
    potential_count INTEGER NOT NULL,
    details_json   TEXT NOT NULL,
    created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS remediations (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id        INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    finding_id     INTEGER REFERENCES findings(id) ON DELETE CASCADE,
    finding_code   TEXT NOT NULL,
    finding_title  TEXT NOT NULL,
    affected       TEXT NOT NULL DEFAULT '',
    severity       TEXT NOT NULL,
    priority_rank  INTEGER NOT NULL,
    why_risky      TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    config_example TEXT NOT NULL,
    effort         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_history (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id        INTEGER NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_url     TEXT NOT NULL,
    total_findings INTEGER NOT NULL,
    security_score INTEGER NOT NULL,
    risk_level     TEXT NOT NULL,
    completed_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_remediations_scan ON remediations(scan_id);
"""

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


# ----------------------------------------------------------------- users
def create_user(db, username, password_hash):
    cur = db.execute(
        "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
        (username, password_hash, now_iso()),
    )
    db.commit()
    return cur.lastrowid


def get_user_by_name(db, username):
    return db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def get_user(db, user_id):
    return db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def count_users(db):
    return db.execute("SELECT COUNT(*) FROM users").fetchone()[0]


# ----------------------------------------------------------------- scans
def create_scan(db, user_id, target_url, host, authorized):
    ts = now_iso()
    cur = db.execute(
        "INSERT INTO scans (user_id, target_url, host, status, authorized, authorized_at,"
        " created_at, updated_at) VALUES (?, ?, ?, 'created', ?, ?, ?, ?)",
        (user_id, target_url, host, 1 if authorized else 0, ts if authorized else None, ts, ts),
    )
    db.commit()
    return cur.lastrowid


def set_scan_status(db, scan_id, status, error=None):
    db.execute("UPDATE scans SET status = ?, error = ?, updated_at = ? WHERE id = ?",
               (status, error, now_iso(), scan_id))
    db.commit()


def get_scan(db, scan_id, user_id):
    return db.execute("SELECT * FROM scans WHERE id = ? AND user_id = ?", (scan_id, user_id)).fetchone()


def delete_scan(db, scan_id, user_id):
    cur = db.execute("DELETE FROM scans WHERE id = ? AND user_id = ?", (scan_id, user_id))
    db.commit()
    return cur.rowcount > 0


def list_scans(db, user_id, min_stage=None):
    """List a user's scans, newest first, with risk summary when available."""
    rows = db.execute(
        "SELECT s.id, s.target_url, s.host, s.status, s.error, s.created_at, s.updated_at,"
        " (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id) AS finding_count,"
        " r.security_score, r.risk_level"
        " FROM scans s LEFT JOIN risk_results r ON r.scan_id = s.id"
        " WHERE s.user_id = ? ORDER BY s.id DESC", (user_id,)).fetchall()
    out = [dict(r) for r in rows]
    stages = {"config_done": 1, "detection_done": 2, "completed": 3}
    if min_stage:
        need = stages[min_stage]
        out = [r for r in out if stages.get(r["status"], 0) >= need]
    return out


# ------------------------------------------------------ module 1 results
def save_config_result(db, scan_id, config):
    conn = config.get("connectivity", {})
    primary = conn.get("primary", {})
    ssl_info = config.get("ssl") or {}
    db.execute("DELETE FROM config_results WHERE scan_id = ?", (scan_id,))
    db.execute(
        "INSERT INTO config_results (scan_id, http_status, response_time_ms, http_available,"
        " https_available, final_url, ssl_valid, ssl_expiry, data_json, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)",
        (scan_id, primary.get("status"), conn.get("response_time", {}).get("avg_ms"),
         _b(conn.get("http", {}).get("available")), _b(conn.get("https", {}).get("available")),
         primary.get("final_url"), _b(ssl_info.get("valid")) if ssl_info.get("checked") else None,
         ssl_info.get("not_after"), json.dumps(config), now_iso()))
    db.commit()


def get_config_result(db, scan_id):
    row = db.execute("SELECT * FROM config_results WHERE scan_id = ?", (scan_id,)).fetchone()
    return json.loads(row["data_json"]) if row else None


def _b(value):
    return None if value is None else (1 if value else 0)


# ------------------------------------------------------ module 2 results
def save_findings(db, scan_id, findings):
    """Replace all findings (and dependent remediation / risk data) for a scan."""
    db.execute("DELETE FROM remediations WHERE scan_id = ?", (scan_id,))
    db.execute("DELETE FROM risk_results WHERE scan_id = ?", (scan_id,))
    db.execute("DELETE FROM scan_history WHERE scan_id = ?", (scan_id,))
    db.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
    ts = now_iso()
    for f in findings:
        db.execute(
            "INSERT INTO findings (scan_id, code, title, category, severity, confidence,"
            " description, evidence, affected, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (scan_id, f["code"], f["title"], f["category"], f["severity"], f["confidence"],
             f["description"], f["evidence"], f["affected"], ts))
    db.commit()


def get_findings(db, scan_id):
    rows = db.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
    order = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    out = [dict(r) for r in rows]
    out.sort(key=lambda f: (order.get(f["severity"], 9), f["confidence"] != "Confirmed", f["id"]))
    return out


# ------------------------------------------------------ module 3 results
def save_risk_assessment(db, scan_id, user_id, target_url, assessment):
    counts = assessment["counts"]
    db.execute("DELETE FROM remediations WHERE scan_id = ?", (scan_id,))
    db.execute("DELETE FROM risk_results WHERE scan_id = ?", (scan_id,))
    ts = now_iso()
    details = {k: assessment[k] for k in
               ("method", "score_breakdown", "category_breakdown", "weights", "confidence_factors")}
    db.execute(
        "INSERT INTO risk_results (scan_id, risk_points, security_score, risk_level, total_findings,"
        " critical_count, high_count, medium_count, low_count, info_count, confirmed_count,"
        " potential_count, details_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (scan_id, assessment["risk_points"], assessment["security_score"], assessment["risk_level"],
         assessment["total"], counts["Critical"], counts["High"], counts["Medium"], counts["Low"],
         counts["Informational"], assessment["confirmed"], assessment["potential"],
         json.dumps(details), ts))
    finding_ids = {}
    for row in db.execute("SELECT id, code, affected FROM findings WHERE scan_id = ?", (scan_id,)):
        finding_ids[(row["code"], row["affected"])] = row["id"]
    for rem in assessment["remediations"]:
        db.execute(
            "INSERT INTO remediations (scan_id, finding_id, finding_code, finding_title, affected,"
            " severity, priority_rank, why_risky, recommendation, config_example, effort)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (scan_id, finding_ids.get((rem["finding_code"], rem["affected"])), rem["finding_code"],
             rem["finding_title"], rem["affected"], rem["severity"], rem["priority_rank"], rem["why_risky"],
             rem["recommendation"], rem["config_example"], rem["effort"]))
    db.execute(
        "INSERT OR REPLACE INTO scan_history (scan_id, user_id, target_url, total_findings,"
        " security_score, risk_level, completed_at) VALUES (?,?,?,?,?,?,?)",
        (scan_id, user_id, target_url, assessment["total"], assessment["security_score"],
         assessment["risk_level"], ts))
    db.commit()


def get_risk_assessment(db, scan_id):
    row = db.execute("SELECT * FROM risk_results WHERE scan_id = ?", (scan_id,)).fetchone()
    if not row:
        return None
    details = json.loads(row["details_json"])
    rems = [dict(r) for r in db.execute(
        "SELECT * FROM remediations WHERE scan_id = ? ORDER BY priority_rank", (scan_id,))]
    return {
        "risk_points": row["risk_points"], "security_score": row["security_score"],
        "risk_level": row["risk_level"], "total": row["total_findings"],
        "counts": {"Critical": row["critical_count"], "High": row["high_count"],
                   "Medium": row["medium_count"], "Low": row["low_count"],
                   "Informational": row["info_count"]},
        "confirmed": row["confirmed_count"], "potential": row["potential_count"],
        "remediations": rems, "created_at": row["created_at"], **details,
    }


# ----------------------------------------------------------- aggregation
def get_full_scan(db, scan_id, user_id):
    scan = get_scan(db, scan_id, user_id)
    if not scan:
        return None
    return {
        "scan": dict(scan),
        "config": get_config_result(db, scan_id),
        "findings": get_findings(db, scan_id),
        "risk": get_risk_assessment(db, scan_id),
    }


def dashboard_stats(db, user_id):
    total_scans = db.execute("SELECT COUNT(*) FROM scans WHERE user_id = ?", (user_id,)).fetchone()[0]
    completed = db.execute("SELECT COUNT(*) FROM scans WHERE user_id = ? AND status = 'completed'",
                           (user_id,)).fetchone()[0]
    sev = {s: 0 for s in SEVERITY_ORDER}
    for row in db.execute(
            "SELECT f.severity, COUNT(*) c FROM findings f JOIN scans s ON s.id = f.scan_id"
            " WHERE s.user_id = ? GROUP BY f.severity", (user_id,)):
        sev[row["severity"]] = row["c"]
    total_findings = sum(sev.values())
    avg = db.execute("SELECT AVG(security_score) FROM scan_history WHERE user_id = ?", (user_id,)).fetchone()[0]
    trend = [dict(r) for r in db.execute(
        "SELECT scan_id, target_url, security_score, completed_at FROM scan_history"
        " WHERE user_id = ? ORDER BY scan_id DESC LIMIT 10", (user_id,))][::-1]
    return {
        "total_scans": total_scans,
        "completed_scans": completed,
        "total_findings": total_findings,
        "total_vulnerabilities": total_findings - sev["Informational"],
        "severity": sev,
        "critical": sev["Critical"],
        "high": sev["High"],
        "average_score": round(avg, 1) if avg is not None else None,
        "latest_score": trend[-1]["security_score"] if trend else None,
        "trend": trend,
        "recent": list_scans(db, user_id)[:6],
    }
