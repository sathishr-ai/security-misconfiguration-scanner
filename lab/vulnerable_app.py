"""Deliberately misconfigured LOCAL lab target (port 5001) - SwiftShip Global Logistics Portal."""
import io
import zipfile
from flask import Flask, Response, request, redirect, url_for

LISTINGS = {
    "/uploads/": ["report.pdf", "db_backup.sql", "notes.txt"],
    "/backup/": ["config.php.bak", "site.zip"],
    "/images/": ["logo.png", "banner.jpg"],
}

NAVBAR_HTML = """
  <div class="top-bar d-flex justify-content-between align-items-center">
    <div><a href="/fleet" class="text-decoration-none text-light"><i class="bi bi-geo-alt-fill text-primary me-1"></i> Global Hubs: New York &bull; Rotterdam &bull; Singapore &bull; Dubai</a></div>
    <div>24/7 Operations Support: <a href="/contact" class="text-decoration-none text-light fw-bold">+1 (800) 555-7943</a></div>
  </div>
  <nav class="navbar navbar-expand-lg navbar-dark py-2">
    <div class="container">
      <a class="navbar-brand fw-bold d-flex align-items-center gap-2" href="/">
        <div class="bg-primary text-white rounded-3 p-1 px-2"><i class="bi bi-box-seam-fill"></i></div>
        <span>SwiftShip<span class="text-primary">Express</span></span>
      </a>
      <div class="navbar-nav me-auto">
        <a class="nav-link" href="/"><i class="bi bi-house me-1"></i> Home</a>
        <a class="nav-link" href="/track"><i class="bi bi-geo-alt me-1"></i> Live Tracking</a>
        <a class="nav-link" href="/fleet"><i class="bi bi-truck me-1"></i> Fleet &amp; Hubs</a>
        <a class="nav-link" href="/uploads/"><i class="bi bi-folder2-open me-1"></i> Consignment Documents</a>
        <a class="nav-link" href="/backup/"><i class="bi bi-archive me-1"></i> Archive Depot</a>
        <a class="nav-link" href="/contact"><i class="bi bi-headset me-1"></i> Contact Support</a>
      </div>
      <div>
        <a href="/login" class="btn btn-sm btn-outline-light"><i class="bi bi-person-circle me-1"></i> Dispatcher Login</a>
      </div>
    </div>
  </nav>
"""

FOOTER_HTML = """
  <footer class="footer">
    <div class="container text-center">
      <div class="fw-bold text-white mb-1">SwiftShip Global Logistics Corporation</div>
      <div>Integrated Supply Chain &bull; Air, Maritime &amp; Intermodal Freight</div>
      <div class="mt-2 small text-secondary">&copy; 2026 SwiftShip Logistics Ltd. All rights reserved. System powered by Apache and PHP.</div>
    </div>
  </footer>
"""

LAYOUT = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title} | SwiftShip Logistics</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.css" rel="stylesheet">
  <style>
    body {{ background-color: #f1f5f9; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; color: #1e293b; }}
    .top-bar {{ background: #0f172a; color: #94a3b8; font-size: 0.82rem; padding: 0.4rem 1rem; }}
    .navbar {{ background: #1e293b; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
    .hero-banner {{ background: linear-gradient(135deg, #0f172a 0%, #1e3a8a 50%, #0284c7 100%); color: white; padding: 3.5rem 1rem 3rem; }}
    .card {{ border-radius: 12px; border: 1px solid #e2e8f0; box-shadow: 0 4px 15px rgba(0,0,0,0.04); background: #fff; }}
    .footer {{ background: #0f172a; color: #94a3b8; font-size: 0.85rem; padding: 2.5rem 0 1.5rem; margin-top: 4rem; }}
    .timeline {{ position: relative; padding-left: 2rem; border-left: 3px solid #cbd5e1; margin-left: 1rem; }}
    .timeline-item {{ position: relative; margin-bottom: 1.8rem; }}
    .timeline-dot {{ position: absolute; left: -2.65rem; top: 0.15rem; width: 18px; height: 18px; border-radius: 50%; background: #0284c7; border: 3px solid #fff; }}
  </style>
</head>
<body>
  {navbar}
  {content}
  {footer}
</body>
</html>"""

HOME_CONTENT = """
  <div class="hero-banner text-center">
    <div class="container">
      <h1 class="display-5 fw-bold mb-2">Global Freight &amp; Fleet Logistics Portal</h1>
      <p class="lead text-light opacity-90 mx-auto" style="max-width: 680px;">
        Real-time tracking, international freight manifests, automated warehouse dispatch, and supply chain records.
      </p>
      <div class="d-flex justify-content-center gap-3 mt-4">
        <a href="/track" class="btn btn-primary btn-lg"><i class="bi bi-geo-alt me-1"></i> Track a Shipment</a>
        <a href="/fleet" class="btn btn-outline-light btn-lg"><i class="bi bi-truck me-1"></i> View Global Hubs</a>
      </div>
    </div>
  </div>

  <div class="container mt-5">
    <div class="row g-4 mb-4">
      <div class="col-lg-8">
        <div class="card p-4">
          <div class="d-flex justify-content-between align-items-center mb-3">
            <h5 class="fw-bold mb-0"><i class="bi bi-truck me-2 text-primary"></i>Live Regional Dispatches</h5>
            <span class="badge bg-success-subtle text-success">3 Shipments Active</span>
          </div>
          <div class="table-responsive">
            <table class="table table-hover table-sm align-middle">
              <thead class="table-light">
                <tr><th>Tracking #</th><th>Origin</th><th>Destination</th><th>Status</th><th>Manifest</th><th>Action</th></tr>
              </thead>
              <tbody>
                <tr><td><code>SW-99214</code></td><td>Chicago Hub</td><td>Frankfurt Airport</td><td><span class="badge bg-info text-dark">In Flight</span></td><td><a href="/uploads/report.pdf" class="btn btn-xs btn-outline-primary py-0 px-2 small">View</a></td><td><a href="/track?id=SW-99214" class="btn btn-xs btn-primary py-0 px-2 small">Track</a></td></tr>
                <tr><td><code>SW-88102</code></td><td>Tokyo Marine</td><td>Port of Long Beach</td><td><span class="badge bg-warning text-dark">Customs Cleared</span></td><td><a href="/uploads/notes.txt" class="btn btn-xs btn-outline-primary py-0 px-2 small">View</a></td><td><a href="/track?id=SW-88102" class="btn btn-xs btn-primary py-0 px-2 small">Track</a></td></tr>
                <tr><td><code>SW-77319</code></td><td>Dubai Terminal</td><td>London Heathrow</td><td><span class="badge bg-success">Delivered</span></td><td><a href="/uploads/report.pdf" class="btn btn-xs btn-outline-primary py-0 px-2 small">View</a></td><td><a href="/track?id=SW-77319" class="btn btn-xs btn-primary py-0 px-2 small">Track</a></td></tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="row g-3 mt-2">
          <div class="col-md-6">
            <div class="card p-3 h-100">
              <h6 class="fw-bold"><i class="bi bi-folder-fill text-warning me-2"></i>Document Dispatch Repository</h6>
              <p class="text-muted small mb-2">Access bills of lading, customer invoices, and delivery verifications.</p>
              <a href="/uploads/" class="btn btn-sm btn-outline-primary mt-auto"><i class="bi bi-folder2-open me-1"></i> Open Document Folder (/uploads/)</a>
            </div>
          </div>
          <div class="col-md-6">
            <div class="card p-3 h-100">
              <h6 class="fw-bold"><i class="bi bi-database-fill text-info me-2"></i>System Data Snapshots</h6>
              <p class="text-muted small mb-2">Automated system backups, database sync archives, and site snapshots.</p>
              <a href="/backup/" class="btn btn-sm btn-outline-secondary mt-auto"><i class="bi bi-archive me-1"></i> Open Archive Depot (/backup/)</a>
            </div>
          </div>
        </div>
      </div>

      <div class="col-lg-4">
        <div class="card p-4">
          <h5 class="fw-bold mb-3"><i class="bi bi-person-badge-fill me-2 text-primary"></i>Dispatcher Sign In</h5>
          <form action="/login" method="post">
            <div class="mb-3">
              <label class="form-label small fw-semibold">Dispatcher ID / Email</label>
              <input type="text" name="email" class="form-control" value="dispatcher_04@swiftship.local" required>
            </div>
            <div class="mb-3">
              <label class="form-label small fw-semibold">Security PIN</label>
              <input type="password" name="pin" class="form-control" value="SwiftShip2026!" required>
            </div>
            <button type="submit" class="btn btn-primary w-100 fw-semibold mb-2"><i class="bi bi-box-arrow-in-right me-1"></i> Access Operations Deck</button>
            <div class="text-center text-muted small">Authorized freight dispatch personnel only.</div>
          </form>
        </div>
      </div>
    </div>
  </div>
"""

def make_track_content(track_id="SW-99214"):
    return f"""
  <div class="container mt-4">
    <div class="card p-3 mb-4 bg-light">
      <form action="/track" method="get" class="row g-2 align-items-center">
        <div class="col-auto">
          <label class="fw-bold small text-muted">Track Another Container:</label>
        </div>
        <div class="col-md-4">
          <input type="text" name="id" class="form-control form-control-sm font-monospace fw-bold" value="{track_id}" placeholder="e.g. SW-99214">
        </div>
        <div class="col-auto">
          <button type="submit" class="btn btn-sm btn-primary"><i class="bi bi-search me-1"></i> Update Telemetry</button>
        </div>
      </form>
    </div>

    <div class="d-flex justify-content-between align-items-center mb-4">
      <div>
        <h3 class="fw-bold mb-1"><i class="bi bi-geo-alt-fill text-primary me-2"></i>Live Consignment Telemetry</h3>
        <p class="text-muted mb-0">Container ID: <span class="fw-bold text-dark font-monospace">{track_id}</span> &bull; Intermodal Freight</p>
      </div>
      <span class="badge bg-success p-2 px-3 fs-6"><i class="bi bi-check-circle me-1"></i> In Transit (On Schedule)</span>
    </div>

    <div class="row g-4">
      <div class="col-lg-8">
        <div class="card p-4 mb-4">
          <h5 class="fw-bold mb-4">Transit Milestone Journey</h5>
          <div class="timeline">
            <div class="timeline-item">
              <div class="timeline-dot" style="background:#22c55e;"></div>
              <h6 class="fw-bold mb-0">Vessel Departure: Port of Rotterdam (Netherlands)</h6>
              <div class="text-muted small">Nov 18, 2026 - 14:32 UTC &bull; Vessel: <i>Atlantic Horizon v9</i></div>
              <div class="text-secondary small mt-1">Loaded on Berth 4B. Customs export clearance verified.</div>
            </div>
            <div class="timeline-item">
              <div class="timeline-dot" style="background:#22c55e;"></div>
              <h6 class="fw-bold mb-0">Transshipment Hub Arrival: Hamburg Logistics Dock</h6>
              <div class="text-muted small">Nov 16, 2026 - 08:15 UTC &bull; Automated Scanning Complete</div>
            </div>
            <div class="timeline-item">
              <div class="timeline-dot" style="background:#22c55e;"></div>
              <h6 class="fw-bold mb-0">Initial Cargo Pickup &amp; Weighing: Chicago Central Hub</h6>
              <div class="text-muted small">Nov 14, 2026 - 19:40 UTC &bull; Origin Terminal A</div>
            </div>
          </div>
        </div>

        <div class="card p-4">
          <h5 class="fw-bold mb-3"><i class="bi bi-file-earmark-text text-primary me-2"></i>Associated Shipment Documents</h5>
          <ul class="list-group list-group-flush">
            <li class="list-group-item d-flex justify-content-between align-items-center px-0">
              <div><i class="bi bi-file-earmark-text text-primary me-2"></i> International Waybill &amp; Bill of Lading</div>
              <a href="/uploads/report.pdf" class="btn btn-sm btn-outline-primary">View in /uploads/</a>
            </li>
            <li class="list-group-item d-flex justify-content-between align-items-center px-0">
              <div><i class="bi bi-file-earmark-spreadsheet text-success me-2"></i> Customs Duty &amp; Tariff Breakdown Manifest</div>
              <a href="/uploads/notes.txt" class="btn btn-sm btn-outline-primary">View in /uploads/</a>
            </li>
          </ul>
        </div>
      </div>

      <div class="col-lg-4">
        <div class="card p-4 mb-4">
          <h5 class="fw-bold mb-3">Shipment Parameters</h5>
          <div class="d-flex justify-content-between border-bottom py-2"><span class="text-muted">Total Gross Weight</span><span class="fw-bold">18,420 kg</span></div>
          <div class="d-flex justify-content-between border-bottom py-2"><span class="text-muted">Temperature Class</span><span class="fw-bold">Ambient (+18°C)</span></div>
          <div class="d-flex justify-content-between border-bottom py-2"><span class="text-muted">Carrier ID</span><span class="fw-bold">SW-CARGO-99</span></div>
          <div class="d-flex justify-content-between py-2"><span class="text-muted">Estimated ETA</span><span class="fw-bold text-success">Nov 23, 2026</span></div>
        </div>
        <a href="/" class="btn btn-outline-secondary w-100"><i class="bi bi-arrow-left me-1"></i> Back to Main Dashboard</a>
      </div>
    </div>
  </div>
"""

FLEET_CONTENT = """
  <div class="container mt-4">
    <h3 class="fw-bold mb-2"><i class="bi bi-globe-americas text-primary me-2"></i>Global Hubs &amp; Fleet Operations</h3>
    <p class="text-muted mb-4">Live operational overview across 4 continents and 48 international shipping terminals.</p>

    <div class="row g-4 mb-4">
      <div class="col-md-4">
        <div class="card p-4 text-center h-100">
          <div class="bg-primary-subtle text-primary p-3 rounded-circle d-inline-block mx-auto mb-3"><i class="bi bi-airplane fs-2"></i></div>
          <h5 class="fw-bold">SwiftAir Freight Wings</h5>
          <p class="text-muted small">84 wide-body cargo aircraft operating daily scheduled routes between Asia, Europe and the Americas.</p>
          <a href="/contact" class="btn btn-sm btn-outline-primary mt-auto">Book Air Charter</a>
        </div>
      </div>
      <div class="col-md-4">
        <div class="card p-4 text-center h-100">
          <div class="bg-info-subtle text-info p-3 rounded-circle d-inline-block mx-auto mb-3"><i class="bi bi-water fs-2"></i></div>
          <h5 class="fw-bold">Ocean Freight Fleet</h5>
          <p class="text-muted small">142 container vessels with 2.4 million TEU annual transport capability worldwide.</p>
          <a href="/contact" class="btn btn-sm btn-outline-info mt-auto">Reserve Container Space</a>
        </div>
      </div>
      <div class="col-md-4">
        <div class="card p-4 text-center h-100">
          <div class="bg-warning-subtle text-warning p-3 rounded-circle d-inline-block mx-auto mb-3"><i class="bi bi-truck fs-2"></i></div>
          <h5 class="fw-bold">Intermodal Ground Fleet</h5>
          <p class="text-muted small">1,800+ electric &amp; long-haul logistics trucks for automated last-mile terminal delivery.</p>
          <a href="/contact" class="btn btn-sm btn-outline-warning text-dark mt-auto">Schedule Freight Pickup</a>
        </div>
      </div>
    </div>

    <div class="card p-4 text-center">
      <h5 class="fw-bold mb-2">Need Custom Freight Charter?</h5>
      <p class="text-muted small mx-auto" style="max-width:550px;">Contact our 24/7 global operations desk for dedicated vessel leasing, heavy machinery transport, and temperature-controlled charters.</p>
      <div><a href="/contact" class="btn btn-primary"><i class="bi bi-envelope me-1"></i> Speak with a Freight Coordinator</a></div>
    </div>
  </div>
"""

def make_contact_content(submitted=False):
    banner = ""
    if submitted:
        banner = """
        <div class="alert alert-success d-flex align-items-center mb-4">
          <i class="bi bi-check-circle-fill fs-4 me-3"></i>
          <div>
            <h6 class="fw-bold mb-0">Operations Ticket #TK-99214 Logged Successfully!</h6>
            <div class="small">A regional logistics coordinator will contact your email within 15 minutes.</div>
          </div>
        </div>
        """
    return f"""
  <div class="container mt-4">
    <div class="row g-4 justify-content-center">
      <div class="col-lg-8">
        <div class="card p-4">
          {banner}
          <h3 class="fw-bold mb-3"><i class="bi bi-headset text-primary me-2"></i>SwiftShip Global Operations Desk</h3>
          <p class="text-muted mb-4">Contact our regional dispatch centers or submit a cargo inquiry to our logistics coordinators.</p>

          <form action="/contact" method="post">
            <div class="row g-3 mb-3">
              <div class="col-md-6">
                <label class="form-label small fw-semibold">Your Full Name</label>
                <input type="text" name="name" class="form-control" value="Michael Vance" required>
              </div>
              <div class="col-md-6">
                <label class="form-label small fw-semibold">Corporate Email</label>
                <input type="email" name="email" class="form-control" value="m.vance@partnerlogistics.com" required>
              </div>
            </div>
            <div class="mb-3">
              <label class="form-label small fw-semibold">Consignment or Tracking ID (Optional)</label>
              <input type="text" name="tracking" class="form-control" value="SW-99214">
            </div>
            <div class="mb-3">
              <label class="form-label small fw-semibold">Nature of Inquiry</label>
              <textarea name="message" class="form-control" rows="3" required>Urgent dispatch clearance request for container shipment docked at Rotterdam Terminal.</textarea>
            </div>
            <button type="submit" class="btn btn-primary px-4 fw-semibold"><i class="bi bi-send me-1"></i> Submit Operations Ticket</button>
          </form>

          <div class="row g-3 mt-4 pt-3 border-top">
            <div class="col-md-4">
              <h6 class="fw-bold mb-1">Americas Regional Hub</h6>
              <div class="text-muted small">Chicago, IL 60601<br><a href="tel:+18005557943" class="text-decoration-none">+1 (800) 555-7943</a></div>
            </div>
            <div class="col-md-4">
              <h6 class="fw-bold mb-1">European Freight Center</h6>
              <div class="text-muted small">Rotterdam, Netherlands<br><a href="tel:+31105558920" class="text-decoration-none">+31 10 555 8920</a></div>
            </div>
            <div class="col-md-4">
              <h6 class="fw-bold mb-1">Asia-Pacific Hub</h6>
              <div class="text-muted small">Jurong Port, Singapore<br><a href="tel:+6565554910" class="text-decoration-none">+65 6555 4910</a></div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
"""

LOGIN_CONTENT = """
  <div class="container mt-5">
    <div class="row justify-content-center">
      <div class="col-md-6">
        <div class="card p-4">
          <div class="text-center mb-4">
            <div class="bg-primary text-white rounded-circle p-3 d-inline-block mb-2"><i class="bi bi-person-badge-fill fs-3"></i></div>
            <h4 class="fw-bold mb-1">Operations Deck Sign In</h4>
            <div class="text-muted small">SwiftShip Dispatcher &amp; Staff Access Portal</div>
          </div>
          <div class="alert alert-success py-2 small"><i class="bi bi-check-circle me-1"></i> Active Dispatcher Session Initialized.</div>
          <div class="mb-3">
            <label class="form-label small fw-semibold">Authenticated Operator</label>
            <input type="text" class="form-control" value="dispatcher_04@swiftship.local" readonly>
          </div>
          <div class="mb-3">
            <label class="form-label small fw-semibold">Assigned Terminal</label>
            <input type="text" class="form-control" value="Rotterdam Sea Freight Terminal Hub #4" readonly>
          </div>
          <div class="d-flex gap-2">
            <a href="/" class="btn btn-primary flex-grow-1 fw-semibold"><i class="bi bi-arrow-left me-1"></i> Return to Logistics Deck</a>
            <a href="/track" class="btn btn-outline-secondary"><i class="bi bi-geo-alt me-1"></i> Telemetry</a>
          </div>
        </div>
      </div>
    </div>
  </div>
"""

def _index_html(path, names):
    items = "".join(f'<li class="list-group-item d-flex justify-content-between align-items-center"><a href="{path}{n}" class="font-monospace text-decoration-none">{n}</a><span class="badge bg-secondary">File</span></li>' for n in names)
    return f"""<!doctype html><html><head><title>Index of {path.rstrip('/')}</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
</head><body class="container py-4">
<div class="card p-4 shadow-sm">
<h2 class="fw-bold text-primary mb-3"><i class="bi bi-folder2-open me-2"></i>Index of {path.rstrip('/')}</h2>
<p class="text-muted small">SwiftShip HTTP File Dispatch Directory</p>
<ul class="list-group list-group-flush mb-3">
<li class="list-group-item bg-light"><a href="/" class="text-decoration-none fw-semibold">&larr; Return to SwiftShip Dashboard</a></li>
{items}
</ul>
</div></body></html>"""

def _make_resp(html):
    resp = Response(html, mimetype="text/html")
    resp.headers.add("Set-Cookie", "sessionid=lab-session-value; Path=/")
    resp.headers.add("Set-Cookie", "tracking=1; Path=/; SameSite=None")
    resp.headers["Server"] = "Apache/2.2.8 (Ubuntu) DAV/2"
    resp.headers["X-Powered-By"] = "PHP/5.2.4-2ubuntu5.10"
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp

def create_vulnerable_app():
    app = Flask(__name__)

    @app.route("/")
    def home():
        return _make_resp(LAYOUT.format(title="Dashboard", navbar=NAVBAR_HTML, content=HOME_CONTENT, footer=FOOTER_HTML))

    @app.route("/track", methods=["GET", "POST"])
    def track():
        track_id = request.args.get("id") or request.form.get("id") or "SW-99214"
        return _make_resp(LAYOUT.format(title="Live Consignment Tracking", navbar=NAVBAR_HTML, content=make_track_content(track_id), footer=FOOTER_HTML))

    @app.route("/fleet")
    def fleet():
        return _make_resp(LAYOUT.format(title="Global Fleet & Hubs", navbar=NAVBAR_HTML, content=FLEET_CONTENT, footer=FOOTER_HTML))

    @app.route("/contact", methods=["GET", "POST"])
    def contact():
        submitted = (request.method == "POST")
        return _make_resp(LAYOUT.format(title="Contact Operations Desk", navbar=NAVBAR_HTML, content=make_contact_content(submitted), footer=FOOTER_HTML))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        return _make_resp(LAYOUT.format(title="Operations Sign In", navbar=NAVBAR_HTML, content=LOGIN_CONTENT, footer=FOOTER_HTML))

    # --- Realistic file handlers for directory listings so no clicks fail ---
    @app.route("/uploads/report.pdf")
    def upload_report():
        content = ("%PDF-1.4\n1 0 obj\n<< /Title (SwiftShip Consignment Manifest #SW-99214)\n"
                   "/Author (SwiftShip Operations)\n/Subject (Bill of Lading)\n>>\nendobj\n"
                   "trailer\n<< /Root 1 0 R >>\n%%EOF\n"
                   "SWIFTSHIP CONSIGNMENT BILL OF LADING\n"
                   "Consignment: SW-99214\nOrigin: Chicago Hub (ORD)\nDestination: Frankfurt Hub (FRA)\nGross Weight: 18,420 kg\nStatus: Manifest Verified\n")
        resp = Response(content, mimetype="text/plain")
        resp.headers["Content-Disposition"] = 'inline; filename="report.pdf"'
        return resp

    @app.route("/uploads/db_backup.sql")
    def upload_sql():
        content = ("-- MySQL dump 10.13  Distrib 5.1.49, for debian-linux-gnu (x86_64)\n"
                   "-- Host: localhost    Database: swiftship_prod\n"
                   "-- Server version	5.1.49-3ubuntu5.4\n\n"
                   "DROP TABLE IF EXISTS `logistics_users`;\n"
                   "CREATE TABLE `logistics_users` (\n"
                   "  `id` int(11) NOT NULL AUTO_INCREMENT,\n"
                   "  `username` varchar(50) NOT NULL,\n"
                   "  `password_hash` varchar(64) NOT NULL,\n"
                   "  `email` varchar(100) NOT NULL,\n"
                   "  `role` varchar(20) NOT NULL,\n"
                   "  PRIMARY KEY (`id`)\n"
                   ");\n\n"
                   "INSERT INTO `logistics_users` VALUES "
                   "(1,'ops_admin','4813494d137e1631bba301d5acab6e7bb7aa74ce1185d456565ef51d737677b2','admin@swiftship.local','superadmin'),"
                   "(2,'dispatcher_04','b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb98','dispatcher_04@swiftship.local','dispatcher');\n")
        return Response(content, mimetype="text/plain")

    @app.route("/uploads/notes.txt")
    def upload_notes():
        content = ("SWIFTSHIP INTERNAL DISPATCH OPERATIONS NOTE\n"
                   "Date: Nov 18, 2026\n"
                   "Terminal: Rotterdam Berth 4B\n"
                   "Operator: Michael Vance\n\n"
                   "Special instructions: All refrigerated containers on vessel Atlantic Horizon v9 "
                   "must maintain ambient temperature classes between +16C and +20C.\n"
                   "Emergency contact for port authority: +31 10 555 8920\n")
        return Response(content, mimetype="text/plain")

    @app.route("/backup/config.php.bak")
    def backup_config():
        content = ("<?php\n"
                   "// SwiftShip Fleet Core Configuration - BACKUP ARCHIVE 2026-10-12\n"
                   "define('DB_HOST', 'localhost');\n"
                   "define('DB_USER', 'swiftship_admin');\n"
                   "define('DB_PASS', 'ShipAdmin$2026!Secure');\n"
                   "define('DB_NAME', 'swiftship_logistics_prod');\n"
                   "define('API_KEY', 'sk_live_99214_swiftship_freight_telemetry');\n"
                   "define('DISPATCH_SECRET', 'd8c230f0a4421b8b6e2d19');\n"
                   "?>\n")
        return Response(content, mimetype="text/plain")

    @app.route("/backup/site.zip")
    def backup_zip():
        mem = io.BytesIO()
        with zipfile.ZipFile(mem, mode="w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("readme.txt", "SwiftShip Logistics Portal Backup Archive 2026\n")
            z.writestr("version.txt", "SwiftShip v2.4.1\n")
        mem.seek(0)
        return Response(mem.read(), mimetype="application/zip", headers={"Content-Disposition": 'attachment; filename="site.zip"'})

    @app.route("/images/logo.png")
    @app.route("/images/banner.jpg")
    def mock_image():
        svg = ("<svg xmlns='http://www.w3.org/2000/svg' width='200' height='60' viewBox='0 0 200 60'>"
               "<rect width='200' height='60' fill='#0f172a'/>"
               "<text x='20' y='38' fill='#0284c7' font-family='sans-serif' font-size='20' font-weight='bold'>SwiftShip</text>"
               "</svg>")
        return Response(svg, mimetype="image/svg+xml")

    def _listing(path):
        def view():
            return Response(_index_html(path, LISTINGS[path]), mimetype="text/html")
        view.__name__ = "listing_" + path.strip("/")
        return view

    for p in LISTINGS:
        app.add_url_rule(p, view_func=_listing(p))

    @app.route("/.git/HEAD")
    def git_head():
        return Response("ref: refs/heads/main\n", mimetype="text/plain")

    @app.route("/.env")
    def env_file():
        return Response("DB_HOST=localhost\nDB_PASSWORD=lab-only-not-real\nSECRET_KEY=lab-only\n", mimetype="text/plain")

    return app

if __name__ == "__main__":
    create_vulnerable_app().run(host="127.0.0.1", port=5001)
