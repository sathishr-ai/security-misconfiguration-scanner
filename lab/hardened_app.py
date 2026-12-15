"""Well-configured LOCAL lab target (port 5002) - CarePoint Health Medical Portal."""
from flask import Flask, Response, request, redirect, url_for

NAVBAR_HTML = """
  <div class="top-bar d-flex justify-content-between align-items-center">
    <div><a href="/services" class="text-decoration-none text-light"><i class="bi bi-hospital-fill text-warning me-1"></i> CarePoint Health Network &bull; JCAHO Accredited Medical Center</a></div>
    <div>24/7 Patient Emergency Hotline: <a href="/emergency" class="text-decoration-none text-warning fw-bold">+1 (800) 555-CARE</a></div>
  </div>
  <nav class="navbar navbar-expand-lg navbar-dark py-2">
    <div class="container">
      <a class="navbar-brand fw-bold d-flex align-items-center gap-2" href="/">
        <div class="bg-white text-success rounded-3 p-1 px-2"><i class="bi bi-heart-pulse-fill"></i></div>
        <span>CarePoint<span class="text-warning">Health</span></span>
      </a>
      <div class="navbar-nav me-auto">
        <a class="nav-link" href="/"><i class="bi bi-house me-1"></i> Home</a>
        <a class="nav-link" href="/doctors"><i class="bi bi-person-lines-fill me-1"></i> Find a Doctor</a>
        <a class="nav-link" href="/services"><i class="bi bi-capsule me-1"></i> Clinical Services</a>
        <a class="nav-link" href="/emergency"><i class="bi bi-telephone-plus me-1"></i> Emergency Care</a>
        <a class="nav-link" href="/book"><i class="bi bi-calendar-check me-1"></i> Appointments</a>
      </div>
      <div>
        <a href="/patient-portal" class="btn btn-sm btn-outline-light"><i class="bi bi-person-lock me-1"></i> Patient Portal</a>
      </div>
    </div>
  </nav>
"""

FOOTER_HTML = """
  <footer class="footer">
    <div class="container text-center">
      <div class="fw-bold text-white mb-1">CarePoint Health &amp; Medical Sciences System</div>
      <div>Accredited Acute Care Center &bull; Primary &amp; Specialty Health Care</div>
      <div class="mt-2 small text-secondary">&copy; 2026 CarePoint Health. All rights reserved. HIPAA Privacy Certified.</div>
    </div>
  </footer>
"""

LAYOUT = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title} | CarePoint Health</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.css" rel="stylesheet">
  <style>
    body {{ background-color: #f8fafc; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; color: #0f172a; }}
    .top-bar {{ background: #064e3b; color: #a7f3d0; font-size: 0.82rem; padding: 0.4rem 1rem; }}
    .navbar {{ background: #065f46; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
    .hero-banner {{ background: linear-gradient(135deg, #064e3b 0%, #047857 50%, #0d9488 100%); color: white; padding: 3.5rem 1rem 3rem; }}
    .card {{ border-radius: 12px; border: 1px solid #e2e8f0; box-shadow: 0 4px 15px rgba(0,0,0,0.04); background: #fff; }}
    .stat-pill {{ background: rgba(255,255,255,0.15); padding: 0.4rem 0.9rem; border-radius: 8px; font-size: 0.85rem; }}
    .footer {{ background: #0f172a; color: #94a3b8; font-size: 0.85rem; padding: 2.5rem 0 1.5rem; margin-top: 4rem; }}
    .doctor-card {{ transition: transform .2s ease; }}
    .doctor-card:hover {{ transform: translateY(-3px); }}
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
      <div class="d-inline-flex gap-2 mb-3">
        <span class="stat-pill"><i class="bi bi-award-fill text-warning me-1"></i> Top 50 Healthcare Network</span>
        <span class="stat-pill"><i class="bi bi-star-fill text-warning me-1"></i> 99.1% Patient Satisfaction</span>
      </div>
      <h1 class="display-5 fw-bold mb-2">Advanced Medicine. Compassionate Patient Care.</h1>
      <p class="lead text-light opacity-90 mx-auto" style="max-width: 680px;">
        Access your medical health records, book consultation slots with specialists, and manage prescriptions online.
      </p>
      <div class="d-flex justify-content-center gap-3 mt-4">
        <a href="/book" class="btn btn-warning btn-lg fw-semibold text-dark"><i class="bi bi-calendar-check me-1"></i> Book Appointment</a>
        <a href="/services" class="btn btn-outline-light btn-lg"><i class="bi bi-hospital me-1"></i> Explore Specialties</a>
      </div>
    </div>
  </div>

  <div class="container mt-5">
    <div class="row g-4 mb-4">
      <div class="col-lg-8">
        <div class="card p-4">
          <div class="d-flex justify-content-between align-items-center mb-3">
            <h5 class="fw-bold mb-0"><i class="bi bi-hospital me-2 text-success"></i>Center of Medical Excellence</h5>
            <span class="badge bg-success-subtle text-success">Level 1 Emergency Facility</span>
          </div>
          <div class="row g-3">
            <div class="col-sm-6">
              <div class="p-3 border rounded-3 bg-light h-100 d-flex flex-column">
                <h6 class="fw-bold text-success mb-1"><i class="bi bi-heart-pulse me-1"></i> Cardiology &amp; Heart Care</h6>
                <p class="text-muted small mb-3">State-of-the-art diagnostic imaging and cardiovascular surgery suites.</p>
                <a href="/services" class="btn btn-sm btn-outline-success mt-auto">View Clinic Details</a>
              </div>
            </div>
            <div class="col-sm-6">
              <div class="p-3 border rounded-3 bg-light h-100 d-flex flex-column">
                <h6 class="fw-bold text-success mb-1"><i class="bi bi-activity me-1"></i> Intensive Trauma &amp; ICU</h6>
                <p class="text-muted small mb-3">24/7 dedicated critical care and acute emergency response.</p>
                <a href="/emergency" class="btn btn-sm btn-outline-success mt-auto">Trauma Protocols</a>
              </div>
            </div>
            <div class="col-sm-6">
              <div class="p-3 border rounded-3 bg-light h-100 d-flex flex-column">
                <h6 class="fw-bold text-success mb-1"><i class="bi bi-prescription2 me-1"></i> Digital Diagnostic Lab</h6>
                <p class="text-muted small mb-3">Automated pathology, PCR diagnostics, and instant lab results.</p>
                <a href="/patient-portal" class="btn btn-sm btn-outline-success mt-auto">Lab Results Portal</a>
              </div>
            </div>
            <div class="col-sm-6">
              <div class="p-3 border rounded-3 bg-light h-100 d-flex flex-column">
                <h6 class="fw-bold text-success mb-1"><i class="bi bi-camera-video me-1"></i> Virtual Telehealth</h6>
                <p class="text-muted small mb-3">Consult top board-certified physicians remotely from your home.</p>
                <a href="/doctors" class="btn btn-sm btn-outline-success mt-auto">Schedule Call</a>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div class="col-lg-4">
        <div class="card p-4">
          <h5 class="fw-bold mb-3"><i class="bi bi-person-lock me-2 text-success"></i>Patient Portal Sign In</h5>
          <form action="/patient-portal" method="post">
            <div class="mb-3">
              <label class="form-label small fw-semibold">Patient Record ID / Email</label>
              <input type="text" name="pid" class="form-control" value="patient.ehr@carepoint.health" required>
            </div>
            <div class="mb-3">
              <label class="form-label small fw-semibold">Portal Passcode</label>
              <input type="password" name="pwd" class="form-control" value="CarePointSecure#2026" required>
            </div>
            <button type="submit" class="btn btn-success w-100 fw-semibold mb-2"><i class="bi bi-box-arrow-in-right me-1"></i> Sign In to Health Records</button>
            <div class="text-center text-muted small"><i class="bi bi-shield-check text-success me-1"></i> HIPAA Certified Electronic Records</div>
          </form>
        </div>
      </div>
    </div>
  </div>
"""

DOCTORS_CONTENT = """
  <div class="container mt-4">
    <div class="d-flex justify-content-between align-items-center mb-4">
      <div>
        <h3 class="fw-bold mb-1"><i class="bi bi-person-lines-fill text-success me-2"></i>Board-Certified Physicians &amp; Specialists</h3>
        <p class="text-muted mb-0">Book an immediate in-person consultation or telehealth appointment.</p>
      </div>
      <a href="/patient-portal" class="btn btn-outline-success"><i class="bi bi-calendar-check me-1"></i> My Appointments</a>
    </div>

    <div class="row g-4 mb-4">
      <div class="col-md-4">
        <div class="card p-4 text-center doctor-card h-100">
          <div class="bg-success-subtle text-success p-3 rounded-circle d-inline-block mx-auto mb-3"><i class="bi bi-person-badge fs-2"></i></div>
          <h5 class="fw-bold mb-1">Dr. Sarah Jenkins, MD</h5>
          <div class="text-success small fw-semibold mb-2">Chief of Cardiovascular Medicine</div>
          <p class="text-muted small">Harvard Medical School &bull; 18+ years experience in interventional cardiology and structural heart disease.</p>
          <a href="/book?doctor=jenkins" class="btn btn-sm btn-success mt-auto"><i class="bi bi-calendar-plus me-1"></i> Book Consultation</a>
        </div>
      </div>
      <div class="col-md-4">
        <div class="card p-4 text-center doctor-card h-100">
          <div class="bg-success-subtle text-success p-3 rounded-circle d-inline-block mx-auto mb-3"><i class="bi bi-person-badge fs-2"></i></div>
          <h5 class="fw-bold mb-1">Dr. Michael Chen, MD, PhD</h5>
          <div class="text-success small fw-semibold mb-2">Director of Neurological Sciences</div>
          <p class="text-muted small">Johns Hopkins Medicine &bull; Specializing in neuro-oncology, cognitive diagnostics, and stroke rehabilitation.</p>
          <a href="/book?doctor=chen" class="btn btn-sm btn-success mt-auto"><i class="bi bi-calendar-plus me-1"></i> Book Consultation</a>
        </div>
      </div>
      <div class="col-md-4">
        <div class="card p-4 text-center doctor-card h-100">
          <div class="bg-success-subtle text-success p-3 rounded-circle d-inline-block mx-auto mb-3"><i class="bi bi-person-badge fs-2"></i></div>
          <h5 class="fw-bold mb-1">Dr. Elena Rostova, MD</h5>
          <div class="text-success small fw-semibold mb-2">Head of Pediatric &amp; Family Care</div>
          <p class="text-muted small">Stanford Children's Health &bull; Dedicated to comprehensive childhood wellness, immunization, and adolescent health.</p>
          <a href="/book?doctor=rostova" class="btn btn-sm btn-success mt-auto"><i class="bi bi-calendar-plus me-1"></i> Book Consultation</a>
        </div>
      </div>
    </div>
  </div>
"""

SERVICES_CONTENT = """
  <div class="container mt-4">
    <h3 class="fw-bold mb-2"><i class="bi bi-capsule text-success me-2"></i>Clinical Services &amp; Specialties</h3>
    <p class="text-muted mb-4">Dedicated medical institutes equipped with cutting-edge robotic surgical systems and digital diagnostic labs.</p>

    <div class="row g-4 mb-4">
      <div class="col-md-6">
        <div class="card p-4 h-100 d-flex flex-column">
          <div class="d-flex align-items-center mb-3">
            <div class="bg-success-subtle text-success p-2 rounded-3 me-3"><i class="bi bi-heart-pulse-fill fs-3"></i></div>
            <div>
              <h5 class="fw-bold mb-0">Cardiovascular Institute</h5>
              <span class="badge bg-success-subtle text-success">Comprehensive Heart Care</span>
            </div>
          </div>
          <p class="text-muted small mb-3">Comprehensive prevention, coronary stenting, electrophysiology, and post-cardiac rehabilitation with 24-hour cardiac catheterization telemetry.</p>
          <a href="/book?doctor=jenkins" class="btn btn-sm btn-outline-success mt-auto align-self-start"><i class="bi bi-calendar-plus me-1"></i> Consult Heart Specialist</a>
        </div>
      </div>
      <div class="col-md-6">
        <div class="card p-4 h-100 d-flex flex-column">
          <div class="d-flex align-items-center mb-3">
            <div class="bg-primary-subtle text-primary p-2 rounded-3 me-3"><i class="bi bi-diagram-3-fill fs-3"></i></div>
            <div>
              <h5 class="fw-bold mb-0">Comprehensive Cancer Institute</h5>
              <span class="badge bg-primary-subtle text-primary">NCI-Designated Center</span>
            </div>
          </div>
          <p class="text-muted small mb-3">Multidisciplinary tumor boards, precision immunotherapy, targeted radiation therapy, and compassionate oncology infusion suites.</p>
          <a href="/doctors" class="btn btn-sm btn-outline-primary mt-auto align-self-start"><i class="bi bi-person-lines-fill me-1"></i> View Oncology Staff</a>
        </div>
      </div>
      <div class="col-md-6">
        <div class="card p-4 h-100 d-flex flex-column">
          <div class="d-flex align-items-center mb-3">
            <div class="bg-warning-subtle text-warning p-2 rounded-3 me-3"><i class="bi bi-bandaid-fill fs-3"></i></div>
            <div>
              <h5 class="fw-bold mb-0">Orthopedic &amp; Joint Replacement</h5>
              <span class="badge bg-warning-subtle text-warning">Sports &amp; Spine Clinic</span>
            </div>
          </div>
          <p class="text-muted small mb-3">Minimally invasive arthroscopic surgery, robotic total joint arthroplasty, spinal stabilization, and specialized physical therapy.</p>
          <a href="/doctors" class="btn btn-sm btn-outline-warning text-dark mt-auto align-self-start"><i class="bi bi-calendar-plus me-1"></i> Book Orthopedic Clinic</a>
        </div>
      </div>
      <div class="col-md-6">
        <div class="card p-4 h-100 d-flex flex-column">
          <div class="d-flex align-items-center mb-3">
            <div class="bg-info-subtle text-info p-2 rounded-3 me-3"><i class="bi bi-camera-video-fill fs-3"></i></div>
            <div>
              <h5 class="fw-bold mb-0">Telehealth &amp; Remote Monitoring</h5>
              <span class="badge bg-info-subtle text-info">Virtual Care Anywhere</span>
            </div>
          </div>
          <p class="text-muted small mb-3">High-definition virtual visits, integrated cellular biometrics tracking, and remote chronic disease management.</p>
          <a href="/patient-portal" class="btn btn-sm btn-outline-info mt-auto align-self-start"><i class="bi bi-camera-video me-1"></i> Open Telehealth Room</a>
        </div>
      </div>
    </div>
  </div>
"""

EMERGENCY_CONTENT = """
  <div class="container mt-4">
    <div class="row justify-content-center">
      <div class="col-lg-8">
        <div class="card p-4 border-danger">
          <div class="d-flex align-items-center mb-3">
            <div class="bg-danger text-white p-3 rounded-circle me-3"><i class="bi bi-telephone-plus-fill fs-2"></i></div>
            <div>
              <h4 class="fw-bold mb-0 text-danger">Emergency &amp; Level 1 Trauma Center</h4>
              <div class="text-muted small">Immediate Medical Attention &bull; Open 24 Hours, 365 Days</div>
            </div>
          </div>
          <div class="alert alert-danger mb-4">
            <h6 class="fw-bold mb-1"><i class="bi bi-exclamation-triangle-fill me-1"></i> If you are experiencing a life-threatening medical emergency:</h6>
            <div>Please dial <b>911</b> or our emergency dispatch center immediately at <a href="tel:+18005552273" class="text-danger fw-bold"><b>+1 (800) 555-CARE</b></a>.</div>
          </div>

          <h5 class="fw-bold mb-3">Emergency Department Locations</h5>
          <div class="list-group mb-4">
            <div class="list-group-item d-flex justify-content-between align-items-center">
              <div>
                <div class="fw-bold">CarePoint Metro Trauma Center</div>
                <div class="text-muted small">450 Medical Boulevard, Metro City &bull; Rapid Triage Unit</div>
              </div>
              <span class="badge bg-danger">Zero Wait Time</span>
            </div>
            <div class="list-group-item d-flex justify-content-between align-items-center">
              <div>
                <div class="fw-bold">CarePoint North Valley Emergency Clinic</div>
                <div class="text-muted small">1200 Health Park Drive, North Valley &bull; Pediatric Trauma ER</div>
              </div>
              <span class="badge bg-success">Open 24/7</span>
            </div>
          </div>

          <div class="d-flex gap-2">
            <a href="/" class="btn btn-outline-secondary flex-grow-1"><i class="bi bi-arrow-left me-1"></i> Return to CarePoint Home</a>
            <a href="/doctors" class="btn btn-outline-success"><i class="bi bi-person-lines-fill me-1"></i> On-Call Physicians</a>
          </div>
        </div>
      </div>
    </div>
  </div>
"""

def make_book_content(doc_key="", confirmed=False):
    doc_name = "Dr. Sarah Jenkins, MD (Cardiovascular)"
    if doc_key == "chen":
        doc_name = "Dr. Michael Chen, MD, PhD (Neurological Sciences)"
    elif doc_key == "rostova":
        doc_name = "Dr. Elena Rostova, MD (Pediatric & Family Care)"

    if confirmed:
        return f"""
  <div class="container mt-5">
    <div class="row justify-content-center">
      <div class="col-md-7">
        <div class="card p-4 border-success">
          <div class="text-center mb-4">
            <div class="bg-success text-white rounded-circle p-3 d-inline-block mb-2"><i class="bi bi-calendar-check-fill fs-2"></i></div>
            <h4 class="fw-bold text-success mb-1">Appointment Successfully Reserved!</h4>
            <div class="text-muted small">Confirmation ID: <span class="font-monospace fw-bold text-dark">#CP-APT-2026-9812</span></div>
          </div>
          <div class="alert alert-success py-2 small mb-4">
            <i class="bi bi-check-circle me-1"></i> A reminder notification has been dispatched to your email and patient portal.
          </div>
          <div class="list-group mb-4">
            <div class="list-group-item d-flex justify-content-between">
              <span class="text-muted">Physician</span>
              <span class="fw-bold">{doc_name}</span>
            </div>
            <div class="list-group-item d-flex justify-content-between">
              <span class="text-muted">Consultation Date</span>
              <span class="fw-bold">Tomorrow &bull; 10:30 AM EST</span>
            </div>
            <div class="list-group-item d-flex justify-content-between">
              <span class="text-muted">Clinic Location</span>
              <span class="fw-bold">Suite 402, North Medical Wing</span>
            </div>
          </div>
          <div class="d-flex gap-2">
            <a href="/patient-portal" class="btn btn-success flex-grow-1 fw-semibold"><i class="bi bi-person-lock me-1"></i> View in Patient Records</a>
            <a href="/" class="btn btn-outline-secondary"><i class="bi bi-house me-1"></i> Home</a>
          </div>
        </div>
      </div>
    </div>
  </div>
"""

    return f"""
  <div class="container mt-4">
    <div class="row justify-content-center">
      <div class="col-lg-7">
        <div class="card p-4">
          <h3 class="fw-bold mb-2"><i class="bi bi-calendar-check text-success me-2"></i>Schedule a Clinic Consultation</h3>
          <p class="text-muted mb-4">Choose your physician, appointment format, and desired consultation date.</p>

          <form action="/book" method="post">
            <div class="mb-3">
              <label class="form-label small fw-semibold">Attending Physician / Specialty</label>
              <select name="doctor" class="form-select">
                <option value="jenkins" {"selected" if doc_key=="jenkins" else ""}>Dr. Sarah Jenkins, MD - Cardiovascular Medicine</option>
                <option value="chen" {"selected" if doc_key=="chen" else ""}>Dr. Michael Chen, MD, PhD - Neurological Sciences</option>
                <option value="rostova" {"selected" if doc_key=="rostova" else ""}>Dr. Elena Rostova, MD - Pediatric &amp; Family Care</option>
              </select>
            </div>
            <div class="row g-3 mb-3">
              <div class="col-md-6">
                <label class="form-label small fw-semibold">Patient Full Name</label>
                <input type="text" name="name" class="form-control" value="Eleanor Bennett" required>
              </div>
              <div class="col-md-6">
                <label class="form-label small fw-semibold">Contact Phone</label>
                <input type="tel" name="phone" class="form-control" value="+1 (555) 019-2834" required>
              </div>
            </div>
            <div class="row g-3 mb-3">
              <div class="col-md-6">
                <label class="form-label small fw-semibold">Preferred Date</label>
                <input type="date" name="date" class="form-control" value="2026-11-20" required>
              </div>
              <div class="col-md-6">
                <label class="form-label small fw-semibold">Visit Format</label>
                <select name="mode" class="form-select">
                  <option value="in_person">In-Person Clinic Visit</option>
                  <option value="telehealth">Virtual Telehealth Video Call</option>
                </select>
              </div>
            </div>
            <div class="mb-4">
              <label class="form-label small fw-semibold">Chief Symptom / Reason for Consultation</label>
              <textarea name="reason" class="form-control" rows="2">Routine 6-month cardiovascular checkup and prescription refill review.</textarea>
            </div>
            <button type="submit" class="btn btn-success w-100 fw-semibold py-2"><i class="bi bi-calendar-plus me-1"></i> Confirm &amp; Reserve Appointment</button>
          </form>
        </div>
      </div>
    </div>
  </div>
"""

PATIENT_PORTAL_CONTENT = """
  <div class="container mt-5">
    <div class="row justify-content-center">
      <div class="col-md-7">
        <div class="card p-4">
          <div class="d-flex justify-content-between align-items-center mb-4 pb-3 border-bottom">
            <div class="d-flex align-items-center gap-3">
              <div class="bg-success text-white rounded-circle p-3"><i class="bi bi-person-check-fill fs-3"></i></div>
              <div>
                <h4 class="fw-bold mb-0">Eleanor Bennett</h4>
                <div class="text-muted small">Patient ID: <span class="font-monospace fw-semibold text-dark">#CP-89214</span> &bull; Blood Group: A+</div>
              </div>
            </div>
            <a href="/" class="btn btn-sm btn-outline-danger"><i class="bi bi-box-arrow-right me-1"></i> Sign Out</a>
          </div>

          <div class="alert alert-success py-2 small mb-4">
            <i class="bi bi-shield-check me-1"></i> HIPAA Certified Encrypted Medical File &bull; Session Validated
          </div>

          <h6 class="fw-bold mb-3"><i class="bi bi-clipboard2-pulse text-success me-2"></i>Medical Records &amp; Diagnostic Telemetry</h6>
          <div class="table-responsive mb-4">
            <table class="table table-sm table-bordered align-middle">
              <thead class="table-light">
                <tr><th>Test / Diagnostic</th><th>Date</th><th>Physician</th><th>Result</th></tr>
              </thead>
              <tbody>
                <tr><td>Metabolic Panel Complete</td><td>Nov 15, 2026</td><td>Dr. Sarah Jenkins</td><td><span class="badge bg-success">Normal</span></td></tr>
                <tr><td>Echocardiogram 2D Doppler</td><td>Oct 04, 2026</td><td>Dr. Sarah Jenkins</td><td><span class="badge bg-success">Optimal (EF 62%)</span></td></tr>
                <tr><td>Lipid Profile Panel</td><td>Aug 19, 2026</td><td>Dr. Sarah Jenkins</td><td><span class="badge bg-info text-dark">Clear</span></td></tr>
              </tbody>
            </table>
          </div>

          <h6 class="fw-bold mb-3"><i class="bi bi-capsule text-success me-2"></i>Active Prescriptions</h6>
          <div class="list-group mb-4">
            <div class="list-group-item d-flex justify-content-between align-items-center">
              <div>
                <div class="fw-semibold">Atorvastatin Calcium &bull; 20mg Daily</div>
                <div class="text-muted small">Refills remaining: 3 &bull; Dispensed by CarePoint Pharmacy</div>
              </div>
              <a href="/book" class="btn btn-xs btn-outline-success py-1 px-2 small">Request Refill</a>
            </div>
            <div class="list-group-item d-flex justify-content-between align-items-center">
              <div>
                <div class="fw-semibold">CoQ10 Heart Support &bull; 100mg Daily</div>
                <div class="text-muted small">Refills remaining: 5 &bull; Dietary supplement protocol</div>
              </div>
              <a href="/book" class="btn btn-xs btn-outline-success py-1 px-2 small">Request Refill</a>
            </div>
          </div>

          <div class="d-flex gap-2">
            <a href="/book" class="btn btn-success flex-grow-1 fw-semibold"><i class="bi bi-calendar-plus me-1"></i> Schedule Specialist Consultation</a>
            <a href="/" class="btn btn-outline-secondary"><i class="bi bi-house me-1"></i> Return Home</a>
          </div>
        </div>
      </div>
    </div>
  </div>
"""

def _make_resp(html):
    resp = Response(html, mimetype="text/html")
    resp.headers.add("Set-Cookie", "sessionid=x; Path=/; Secure; HttpOnly; SameSite=Strict")
    resp.headers["Server"] = "webserver"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; font-src https://cdn.jsdelivr.net; frame-ancestors 'none'; object-src 'none'"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return resp

def create_hardened_app():
    app = Flask(__name__)

    @app.route("/")
    def home():
        return _make_resp(LAYOUT.format(title="Home", navbar=NAVBAR_HTML, content=HOME_CONTENT, footer=FOOTER_HTML))

    @app.route("/doctors")
    def doctors():
        return _make_resp(LAYOUT.format(title="Find a Doctor", navbar=NAVBAR_HTML, content=DOCTORS_CONTENT, footer=FOOTER_HTML))

    @app.route("/services")
    def services():
        return _make_resp(LAYOUT.format(title="Clinical Services", navbar=NAVBAR_HTML, content=SERVICES_CONTENT, footer=FOOTER_HTML))

    @app.route("/emergency")
    def emergency():
        return _make_resp(LAYOUT.format(title="Emergency Care", navbar=NAVBAR_HTML, content=EMERGENCY_CONTENT, footer=FOOTER_HTML))

    @app.route("/book", methods=["GET", "POST"])
    def book():
        doc_key = request.args.get("doctor") or request.form.get("doctor") or ""
        confirmed = (request.method == "POST")
        return _make_resp(LAYOUT.format(title="Schedule Consultation", navbar=NAVBAR_HTML, content=make_book_content(doc_key, confirmed), footer=FOOTER_HTML))

    @app.route("/patient-portal", methods=["GET", "POST"])
    def patient_portal():
        return _make_resp(LAYOUT.format(title="Patient Records Portal", navbar=NAVBAR_HTML, content=PATIENT_PORTAL_CONTENT, footer=FOOTER_HTML))

    return app

if __name__ == "__main__":
    create_hardened_app().run(host="127.0.0.1", port=5002)
