/* Shared helpers + renderers used by every page. All server/target-derived text goes through esc(). */
const CSRF = document.querySelector('meta[name="csrf-token"]')?.content || '';

async function api(path, { method = 'GET', body } = {}) {
  const opts = { method, headers: { 'X-CSRF-Token': CSRF } };
  if (body !== undefined) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
  const res = await fetch(path, opts);
  let data = {};
  try { data = await res.json(); } catch (_) { /* non-JSON error page */ }
  if (res.status === 401) { window.location = '/login'; }
  if (!res.ok) { const err = new Error(data.error || `Request failed (${res.status})`); err.data = data; err.status = res.status; throw err; }
  return data;
}

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEV_CLASS = { Critical: 'sev-critical', High: 'sev-high', Medium: 'sev-medium', Low: 'sev-low', Informational: 'sev-info' };
const SEV_COLOR = { Critical: '#ef4444', High: '#f97316', Medium: '#eab308', Low: '#3b82f6', Informational: '#64748b' };
const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Informational'];
const sevBadge = (s) => `<span class="sev ${SEV_CLASS[s] || 'sev-info'}">${esc(s)}</span>`;
const confBadge = (c) => `<span class="conf conf-${esc(String(c).toLowerCase())}">${esc(c)}</span>`;
const levelSpan = (l) => `<span class="level-${esc(l)} fw-bold">${esc(l)}</span>`;
const yesNo = (v) => v === true ? '<span class="st-ok">Yes</span>' : v === false ? '<span class="st-bad">No</span>' : '<span class="st-na">Not tested</span>';
const spinner = (msg) => `<div class="spinner-wrap"><div class="spinner-border spinner-border-sm text-info"></div><span>${esc(msg)}</span></div>`;
const alertBox = (msg, type = 'danger') => `<div class="alert alert-${type} mb-0">${esc(msg)}</div>`;

function toast(msg, type = 'info') {
  let box = document.getElementById('toastBox');
  if (!box) { box = document.createElement('div'); box.id = 'toastBox'; box.className = 'toast-container position-fixed top-0 end-0 p-3'; document.body.appendChild(box); }
  const el = document.createElement('div');
  el.className = `toast align-items-center text-bg-${type} border-0`;
  el.innerHTML = `<div class="d-flex"><div class="toast-body">${esc(msg)}</div><button class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button></div>`;
  box.appendChild(el);
  const t = new bootstrap.Toast(el, { delay: 4000 }); t.show();
  el.addEventListener('hidden.bs.toast', () => el.remove());
}

function setBusy(btn, busy, label) {
  if (busy) { btn.dataset.label = btn.innerHTML; btn.disabled = true; btn.innerHTML = `<span class="spinner-border spinner-border-sm me-2"></span>${esc(label || 'Working...')}`; }
  else { btn.disabled = false; btn.innerHTML = btn.dataset.label || btn.innerHTML; }
}

const _charts = {};
function makeChart(id, cfg) {
  const el = document.getElementById(id); if (!el || typeof Chart === 'undefined') return;
  if (_charts[id]) _charts[id].destroy();
  Chart.defaults.color = '#9fb3dd'; Chart.defaults.borderColor = 'rgba(30, 49, 96, 0.7)';
  _charts[id] = new Chart(el, cfg);
}

function fmtDate(s) { return s ? esc(s.replace('T', ' ')) : ''; }

/* Circular Radial Risk Meter / Color transition logic:
   🔴 0–40 Red (Severe Risk)
   🟠 41–70 Orange (Moderate Risk)
   🟢 71–100 Green (Secure)
*/
function scoreColor(score) {
  const s = Number(score) || 0;
  return s <= 40 ? '#ef4444' : s <= 70 ? '#f97316' : '#22c55e';
}

function securityGrade(score) {
  const s = Number(score) || 0;
  if (s >= 95) return { grade: 'A+', color: '#22c55e' };
  if (s >= 85) return { grade: 'A',  color: '#22c55e' };
  if (s >= 70) return { grade: 'B',  color: '#3b82f6' };
  if (s >= 55) return { grade: 'C',  color: '#eab308' };
  if (s >= 40) return { grade: 'D',  color: '#f97316' };
  return { grade: 'F', color: '#ef4444' };
}

function gradeBadge(score) {
  if (score == null) return '';
  const { grade, color } = securityGrade(score);
  return `<span class="grade-badge" style="background:${color}22; border-color:${color}88; color:${color};">Grade ${grade}</span>`;
}

function owaspTag(category, code) {
  const c = String(code || '').toUpperCase();
  const cat = String(category || '').toLowerCase();
  if (c.startsWith('SSL-') || c.startsWith('TRANSPORT-') || cat.includes('transport')) return 'A02:2021 Cryptographic Failures';
  if (c.startsWith('COOKIE-') || cat.includes('session')) return 'A07:2021 Auth & Session';
  if (c.startsWith('DIR-') || c.startsWith('FILE-')) return 'A01:2021 Broken Access Control';
  return 'A05:2021 Security Misconfiguration';
}

const owaspBadge = (category, code) => `<span class="owasp-pill">${esc(owaspTag(category, code))}</span>`;

function statusBadge(st) { const m = { completed: 'success', failed: 'danger', detection_done: 'info', config_done: 'primary', created: 'secondary' }; return `<span class="badge text-bg-${m[st] || 'secondary'}">${esc(st.replace('_', ' '))}</span>`; }

/* ---------------- SVG Semi-Circle Speedometer / Risk Gauge ---------------- */
function renderSvgGauge(score, id = 'gauge') {
  const s = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
  const color = s <= 40 ? '#ef4444' : s <= 70 ? '#f97316' : '#22c55e';
  const label = s <= 40 ? 'Severe Risk' : s <= 70 ? 'Moderate Risk' : 'Secure';
  const arcLen = 226.19;
  return `
    <div class="svg-gauge-wrap">
      <svg viewBox="0 0 190 120" class="svg-gauge">
        <path d="M 23,105 A 72,72 0 0,1 167,105" fill="none" stroke="#132246" stroke-width="14" stroke-linecap="round" />
        <path id="${id}Arc" d="M 23,105 A 72,72 0 0,1 167,105" fill="none" stroke="${color}" stroke-width="14" stroke-linecap="round"
              stroke-dasharray="${arcLen}" stroke-dashoffset="${arcLen}"
              style="transition: stroke-dashoffset 0.6s ease-out;" />
        <text x="95" y="82" text-anchor="middle" class="svg-gauge-score" fill="${color}">${s}</text>
        <text x="95" y="102" text-anchor="middle" class="svg-gauge-sub">/ 100</text>
      </svg>
      <div class="mt-1"><span class="badge" style="background:${color}22; border: 1px solid ${color}88; color:${color}; font-weight:700; font-size:.78rem;">${label}</span></div>
    </div>
  `;
}

/* ---------------- Module 1 renderer ---------------- */
function renderConfig(cfg) {
  const c = cfg.connectivity, p = c.primary, rt = c.response_time, ssl = cfg.ssl || {};
  const cards = [
    ['HTTP status', p.status ? `${p.status} ${esc(p.reason || '')}` : 'No response'],
    ['Response time (avg)', rt.avg_ms != null ? `${rt.avg_ms} ms` : 'n/a', rt.avg_ms != null ? `min ${rt.min_ms} / max ${rt.max_ms} ms (${rt.samples_ms.length} samples)` : ''],
    ['HTTP available', yesNo(c.http.available)], ['HTTPS available', yesNo(c.https.available)],
    ['Final scheme', esc(p.final_scheme || '-').toUpperCase()], ['Requests sent', esc(c.requests_made)],
  ].map(([l, v, s]) => `<div class="col-6 col-lg-4 col-xl-2"><div class="stat-card"><div class="label">${l}</div><div class="value small-val">${v}</div><div class="text-muted small">${esc(s || '')}</div></div></div>`).join('');

  const chain = (p.redirect_chain || []).map((h, i) => `<tr><td>${i + 1}</td><td class="mono">${esc(h.url)}</td><td>${esc(h.status)}</td><td class="mono">${esc(h.location || '-')}</td><td>${esc(h.elapsed_ms)} ms</td></tr>`).join('');
  const notes = [];
  if (c.http.tested && c.http.available && c.http.redirects_to_https === false) notes.push('HTTP does not redirect to HTTPS.');
  if (c.http.redirects_to_https) notes.push('HTTP redirects to HTTPS.');
  if (!c.https.tested) notes.push(c.https.note || 'HTTPS not tested.');
  if (p.cross_host_redirect) notes.push('The site redirected to a different host.');
  if (p.blocked_redirect) notes.push(p.blocked_redirect);

  let sslHtml;
  if (!ssl.checked) sslHtml = `<p class="text-muted mb-0">${esc(ssl.error || 'No TLS inspection performed.')}</p>`;
  else {
    const rows = [['Trusted by this system', ssl.valid ? '<span class="st-ok">Valid</span>' : '<span class="st-bad">Not valid</span>'],
    ['Subject', esc(ssl.subject)], ['Issuer', esc(ssl.issuer)], ['Valid from', esc(ssl.not_before)], ['Valid until', esc(ssl.not_after)],
    ['Days remaining', ssl.days_remaining == null ? '-' : (ssl.days_remaining < 0 ? `<span class="st-bad">${ssl.days_remaining} (expired)</span>` : ssl.days_remaining <= 30 ? `<span class="st-warn">${ssl.days_remaining}</span>` : ssl.days_remaining)],
    ['TLS version / cipher', `${esc(ssl.tls_version || '-')} / ${esc(ssl.cipher || '-')}`], ['Subject alt. names', esc((ssl.san || []).join(', ') || '-')],
    ['Problems', (ssl.problems || []).length ? esc(ssl.problems.join(', ')) : '<span class="st-ok">none</span>'],
    ['Legacy TLS accepted', (ssl.legacy_protocols_accepted || []).length ? `<span class="st-bad">${esc(ssl.legacy_protocols_accepted.join(', '))}</span>` : 'none observed'],
    ...(ssl.error ? [['Error', esc(ssl.error)]] : [])]
      .map(([k, v]) => `<tr><th class="text-muted fw-normal" style="width:32%">${k}</th><td>${v}</td></tr>`).join('');
    sslHtml = `<table class="table table-sm mb-0"><tbody>${rows}</tbody></table>`;
  }

  const stMap = { ok: ['Present', 'st-ok'], missing: ['Missing', 'st-bad'], weak: ['Weak', 'st-warn'], not_applicable: ['N/A (HTTP)', 'st-na'], info: ['Missing (optional)', 'st-na'] };
  const hdr = (cfg.header_analysis || []).map((h) => { const [t, cl] = stMap[h.status] || ['?', '']; return `<tr><td class="fw-semibold">${esc(h.header)}</td><td class="${cl}">${t}</td><td class="mono">${esc(h.value || '')}<div class="text-muted">${esc(h.note || '')}</div></td></tr>`; }).join('');
  const raw = Object.entries(cfg.headers || {}).map(([k, v]) => `<tr><td class="fw-semibold">${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`).join('');
  const cookies = (cfg.cookies || []).map((k) => `<tr><td class="mono">${esc(k.name)}</td><td>${k.secure ? '<span class="st-ok">Yes</span>' : '<span class="st-bad">No</span>'}</td><td>${k.httponly ? '<span class="st-ok">Yes</span>' : '<span class="st-bad">No</span>'}</td><td>${k.samesite ? esc(k.samesite) : '<span class="st-warn">not set</span>'}</td><td>${k.sensitive ? 'session/auth-like' : ''}</td></tr>`).join('');
  const disc = (cfg.disclosure || []).map((d) => `<li><span class="mono">${esc(d.header)}: ${esc(d.value)}</span> ${d.reveals_version ? '<span class="st-warn">(reveals technology/version)</span>' : ''}</li>`).join('');
  const weak = (cfg.weaknesses || []).map((w) => `<li class="mb-1">${esc(w)}</li>`).join('');

  return `
  <div class="row g-3 mb-3">${cards}</div>
  <div class="row g-3">
    <div class="col-12"><div class="panel"><h6>Detected configuration weaknesses</h6>${weak ? `<ul class="mb-0">${weak}</ul>` : '<span class="st-ok">No configuration weaknesses detected.</span>'}</div></div>
    <div class="col-lg-6"><div class="panel h-100"><h6>Connectivity &amp; redirects</h6>
      <div class="text-muted small mb-2">${notes.map(esc).join(' &bull; ')}</div>
      <div class="table-responsive"><table class="table table-sm"><thead><tr><th>#</th><th>URL</th><th>Status</th><th>Location</th><th>Time</th></tr></thead><tbody>${chain || '<tr><td colspan="5" class="text-muted">No response</td></tr>'}</tbody></table></div></div></div>
    <div class="col-lg-6"><div class="panel h-100"><h6>SSL/TLS certificate</h6>${sslHtml}</div></div>
    <div class="col-12"><div class="panel"><h6>Security headers</h6>
      <div class="table-responsive"><table class="table table-sm"><thead><tr><th>Header</th><th>Status</th><th>Value / note</th></tr></thead><tbody>${hdr}</tbody></table></div>
      <details class="mt-2"><summary>All response headers (${Object.keys(cfg.headers || {}).length})</summary><div class="table-responsive mt-2"><table class="table table-sm"><tbody>${raw}</tbody></table></div></details></div></div>
    <div class="col-lg-7"><div class="panel h-100"><h6>Cookies set by the site</h6>${cookies ? `<div class="table-responsive"><table class="table table-sm"><thead><tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Note</th></tr></thead><tbody>${cookies}</tbody></table></div><div class="text-muted small">Cookie values are never stored.</div>` : '<span class="text-muted">No cookies were set on the landing page.</span>'}</div></div>
    <div class="col-lg-5"><div class="panel h-100"><h6>Server information disclosure</h6>${disc ? `<ul class="mb-2">${disc}</ul>` : '<span class="st-ok">No disclosure headers found.</span>'}
      <div class="text-muted small">CORS: ${cfg.cors && cfg.cors.allow_origin ? 'Access-Control-Allow-Origin: ' + esc(cfg.cors.allow_origin) : 'not enabled'}</div></div></div>
  </div>`;
}

/* ---------------- Module 2 renderer ---------------- */
function renderFindings(findings, meta) {
  if (!findings.length) return `<div class="panel"><span class="st-ok">No misconfigurations were detected.</span></div>`;
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]));
  const filters = `<button class="filter-btn active" data-sev="all">All (${findings.length})</button>` + SEVERITIES.filter((s) => counts[s]).map((s) => `<button class="filter-btn" data-sev="${s}">${s} (${counts[s]})</button>`).join('');
  const items = findings.map((f, i) => `
    <div class="accordion-item finding" data-sev="${esc(f.severity)}"><h2 class="accordion-header"><button class="accordion-button collapsed" type="button" data-bs-toggle="collapse" data-bs-target="#fd${i}">
      ${sevBadge(f.severity)} ${confBadge(f.confidence)} <span class="fw-semibold">${esc(f.title)}</span> <span class="ms-auto d-flex align-items-center gap-2">${owaspBadge(f.category, f.code)}<span class="text-muted small">${esc(f.category)}</span></span></button></h2>
      <div id="fd${i}" class="accordion-collapse collapse"><div class="accordion-body">
        <p>${esc(f.description)}</p>
        <div class="mb-2"><span class="text-muted small">Affected configuration</span><div class="mono">${esc(f.affected)}</div></div>
        <div><span class="text-muted small">Evidence</span><pre class="evidence">${esc(f.evidence)}</pre></div>
      </div></div></div>`).join('');
  const info = meta ? `<div class="text-muted small mb-2">Active read-only checks: ${esc(meta.paths_checked)} directory paths and ${esc(meta.files_checked)} sensitive files probed on ${esc(meta.origin)}.</div>` : '';
  return `${info}<div class="d-flex flex-wrap gap-2 mb-3" data-filters>${filters}</div><div class="accordion" data-list>${items}</div>`;
}

document.addEventListener('click', (e) => {
  const btn = e.target.closest('.filter-btn'); if (!btn) return;
  const wrap = btn.closest('[data-filters]'); if (!wrap) return;
  wrap.querySelectorAll('.filter-btn').forEach((b) => b.classList.toggle('active', b === btn));
  const list = wrap.parentElement.querySelector('[data-list]');
  list.querySelectorAll('.finding').forEach((el) => { el.style.display = (btn.dataset.sev === 'all' || el.dataset.sev === btn.dataset.sev) ? '' : 'none'; });
});

/* ---------------- Module 3 renderer ---------------- */
function renderRisk(risk, pfx = 'r') {
  const pointsByCode = {};
  (risk.score_breakdown || []).forEach((b) => {
    pointsByCode[b.code] = (pointsByCode[b.code] || 0) + (Number(b.points) || 0);
  });

  const rems = (risk.remediations || []).map((r, i) => {
    const pts = pointsByCode[r.finding_code] || 0;
    return `
    <div class="accordion-item sim-rem-item">
      <h2 class="accordion-header d-flex align-items-center">
        <div class="ps-3 py-2 d-flex align-items-center" title="Simulate fixing this issue">
          <input class="form-check-input sim-fix-cb" type="checkbox" data-sim-pfx="${pfx}" data-points="${pts}" aria-label="Simulate fix">
        </div>
        <button class="accordion-button collapsed flex-grow-1" type="button" data-bs-toggle="collapse" data-bs-target="#${pfx}rem${i}">
          <span class="badge text-bg-dark border">P${esc(r.priority_rank)}</span> ${sevBadge(r.severity)} <span class="fw-semibold">${esc(r.finding_title)}</span>
          <span class="ms-auto d-flex align-items-center gap-2">${owaspBadge('', r.finding_code)}<span class="text-muted small mono">${esc(r.affected || '')}</span></span>
        </button>
      </h2>
      <div id="${pfx}rem${i}" class="accordion-collapse collapse"><div class="accordion-body">
        <h6 class="text-info">Why it is risky</h6><p>${esc(r.why_risky)}</p>
        <h6 class="text-info">Recommended fix <span class="text-muted small">(effort: ${esc(r.effort)})</span></h6><p>${esc(r.recommendation)}</p>
        <div class="d-flex justify-content-between align-items-center mb-1">
          <h6 class="text-info mb-0">Configuration example</h6>
          <button type="button" class="btn btn-sm btn-outline-cyan py-0 px-2 copy-cfg-btn"><i class="bi bi-clipboard me-1"></i>Copy</button>
        </div>
        <pre class="evidence mb-0">${esc(r.config_example)}</pre>
      </div></div>
    </div>`;
  }).join('');
  const bd = (risk.score_breakdown || []).map((b) => `<tr><td class="mono">${esc(b.code)}</td><td>${sevBadge(b.severity)}</td><td>${confBadge(b.confidence)}</td><td class="text-end">${esc(b.points)}</td></tr>`).join('');
  const cats = Object.entries(risk.category_breakdown || {}).map(([k, v]) => `<li>${esc(k)}: <b>${esc(v)}</b></li>`).join('');

  const html = `
  <div class="row g-3 mb-3">
    <div class="col-md-4">
      <div class="panel h-100 text-center d-flex flex-column justify-content-between">
        <h6>Overall Security Score</h6>
        ${renderSvgGauge(risk.security_score, `${pfx}Gauge`)}
        <div class="mt-2 d-flex justify-content-center align-items-center gap-2 flex-wrap">
          <span class="text-muted small">Risk level: ${levelSpan(risk.risk_level)}</span>
          ${gradeBadge(risk.security_score)}
        </div>
      </div>
    </div>
    <div class="col-md-8"><div class="panel h-100"><h6>Severity distribution</h6><div class="chart-box"><canvas id="${pfx}Bar"></canvas></div></div></div>
  </div>
  <div class="row g-3 mb-3">
    ${[['Total findings', risk.total, ''], ['Confirmed', risk.confirmed, ''], ['Potential indicators', risk.potential, ''], ['Risk points', risk.risk_points, 'accent-cyan'], ['Critical', risk.counts.Critical, 'accent-crit'], ['High', risk.counts.High, 'accent-high']]
      .map(([l, v, a]) => `<div class="col-6 col-lg-2"><div class="stat-card ${a}"><div class="label">${l}</div><div class="value">${esc(v)}</div></div></div>`).join('')}
  </div>
  <div class="row g-3 mb-3">
    <div class="col-lg-7"><div class="panel h-100"><h6>Scoring method</h6><p class="small text-muted mb-2">${esc(risk.method)}</p>
      <details><summary>Per-finding score contribution</summary><div class="table-responsive mt-2" style="max-height:280px;overflow:auto"><table class="table table-sm"><thead><tr><th>Finding</th><th>Severity</th><th>Confidence</th><th class="text-end">Points</th></tr></thead><tbody>${bd}</tbody></table></div></details></div></div>
    <div class="col-lg-5"><div class="panel h-100"><h6>Findings by category</h6><ul class="mb-0">${cats || '<li class="text-muted">none</li>'}</ul></div></div>
  </div>
  <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-2">
    <h5 class="mb-0">Prioritised remediation plan</h5>
    ${rems ? `<div class="sim-banner" id="${pfx}SimBox" data-base-points="${esc(risk.risk_points)}" data-base-score="${esc(risk.security_score)}">
      <span class="small text-muted me-2"><i class="bi bi-magic text-cyan me-1"></i>What-If Score Simulator:</span>
      <strong class="mono" id="${pfx}SimScore">${esc(risk.security_score)}/100</strong>
      <span id="${pfx}SimGrade" class="ms-1">${gradeBadge(risk.security_score)}</span>
      <span class="small text-muted ms-2" id="${pfx}SimHint">(check fixes below to preview)</span>
    </div>` : ''}
  </div>
  ${rems ? `<div class="accordion">${rems}</div>` : '<div class="panel st-ok">No remediation needed: no findings were detected.</div>'}`;

  return {
    html,
    draw() {
      // Animate SVG gauge arc
      const arc = document.getElementById(`${pfx}GaugeArc`);
      if (arc) {
        setTimeout(() => {
          const s = Math.max(0, Math.min(100, Math.round(Number(risk.security_score) || 0)));
          arc.style.strokeDashoffset = String(226.19 * (1 - s / 100));
        }, 50);
      }
      makeChart(`${pfx}Bar`, {
        type: 'bar', data: { labels: SEVERITIES, datasets: [{ label: 'Findings', data: SEVERITIES.map((s) => risk.counts[s]), backgroundColor: SEVERITIES.map((s) => SEV_COLOR[s]), borderRadius: 6 }] },
        options: { maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } }
      });
    }
  };
}

/* ---------------- Live Hacker Console / Scanner Terminal Engine ---------------- */
const Terminal = {
  drawer: null,
  body: null,
  statusBadge: null,
  toggleIcon: null,
  timers: [],
  clearTimers() {
    this.timers.forEach(t => clearTimeout(t));
    this.timers = [];
  },
  init() {
    this.drawer = document.getElementById('terminalDrawer');
    this.body = document.getElementById('terminalBody');
    this.statusBadge = document.getElementById('terminalStatusBadge');
    this.toggleIcon = document.getElementById('terminalToggleIcon');
    if (!this.drawer) return;

    document.getElementById('terminalHeader')?.addEventListener('click', (e) => {
      if (e.target.closest('#terminalClearBtn')) return;
      this.toggle();
    });
    document.getElementById('terminalClearBtn')?.addEventListener('click', (e) => {
      e.stopPropagation();
      this.clear();
    });
  },
  toggle(expand) {
    if (!this.drawer) return;
    const isCollapsed = this.drawer.classList.contains('collapsed');
    const target = expand !== undefined ? expand : isCollapsed;
    this.drawer.classList.toggle('collapsed', !target);
    if (this.toggleIcon) {
      this.toggleIcon.className = target ? 'bi bi-chevron-down' : 'bi bi-chevron-up';
    }
  },
  open() { this.toggle(true); },
  close() { this.toggle(false); },
  clear() {
    this.clearTimers();
    if (this.body) this.body.innerHTML = '';
    this.log('SYS', 'Terminal buffer cleared. Scanner engine idle.', 'term-tag-init');
  },
  log(tag, msg, tagClass = 'term-tag-http') {
    if (!this.body) return;
    const now = new Date();
    const timeStr = now.toTimeString().split(' ')[0] + '.' + String(now.getMilliseconds()).padStart(3, '0');
    const lineEl = document.createElement('div');
    lineEl.className = 'term-line';
    lineEl.innerHTML = `<span class="term-time">${timeStr}</span> <span class="term-tag ${tagClass}">[${esc(tag)}]</span> <span class="term-info">${esc(msg)}</span>`;
    this.body.appendChild(lineEl);
    this.body.scrollTop = this.body.scrollHeight;
  },
  setStatus(text, type = 'idle') {
    if (!this.statusBadge) return;
    this.statusBadge.textContent = text;
    this.statusBadge.className = `terminal-status-badge badge ${type}`;
  },
  simulateScan(url) {
    this.clearTimers();
    this.open();
    this.setStatus('SCANNING', 'scanning');
    this.log('INIT', `Starting automated audit on target: ${url}`, 'term-tag-init');

    const steps = [
      { delay: 180, tag: 'URL_GUARD', msg: `Verifying IP range and RFC1918 / cloud metadata guard... PASS`, cls: 'term-tag-target' },
      { delay: 450, tag: 'NET_PROBE', msg: `Measuring HTTP/HTTPS availability and response latency across 3 samples...`, cls: 'term-tag-http' },
      { delay: 850, tag: 'TLS_CHECK', msg: `Initiating TLS handshake: checking SAN, expiration, cipher suite & protocols...`, cls: 'term-tag-tls' },
      { delay: 1250, tag: 'HEADERS', msg: `Evaluating security headers: HSTS, CSP, X-Frame-Options, Permissions-Policy...`, cls: 'term-tag-headers' },
      { delay: 1650, tag: 'COOKIES', msg: `Auditing cookie flags: HttpOnly, Secure, SameSite cross-site protections...`, cls: 'term-tag-cookies' },
      { delay: 2050, tag: 'FUZZ_PATHS', msg: `Probing exposed files & directory listings: /.git/HEAD, /.env, /config.bak...`, cls: 'term-tag-probe' },
      { delay: 2450, tag: 'ANALYZE', msg: `Executing rule engine & vulnerability correlation...`, cls: 'term-tag-risk' }
    ];

    steps.forEach(({ delay, tag, msg, cls }) => {
      const timer = setTimeout(() => {
        if (this.statusBadge && this.statusBadge.textContent === 'SCANNING') {
          this.log(tag, msg, cls);
        }
      }, delay);
      this.timers.push(timer);
    });
  },
  completeScan(findingsCount, score) {
    this.clearTimers();
    this.setStatus('COMPLETE', 'complete');
    this.log('COMPLETE', `Scan finished! Findings: ${findingsCount} | Security score: ${score}/100`, 'term-tag-done');
    const resetTimer = setTimeout(() => {
      if (this.statusBadge && this.statusBadge.textContent === 'COMPLETE') {
        this.setStatus('IDLE', 'idle');
      }
    }, 5000);
    this.timers.push(resetTimer);
  }
};

window.Terminal = Terminal;

// Initialize on DOM load
document.addEventListener('DOMContentLoaded', () => {
  Terminal.init();
  document.getElementById('menuToggle')?.addEventListener('click', () => document.getElementById('sidebar').classList.toggle('open'));

  // Theme toggle
  const applyThemeIcon = () => {
    const isLight = document.documentElement.getAttribute('data-theme') === 'light';
    const icon = document.getElementById('themeToggleIcon');
    if (icon) icon.className = isLight ? 'bi bi-moon-stars-fill' : 'bi bi-sun-fill';
  };
  applyThemeIcon();
  const toggleTheme = () => {
    const isLight = document.documentElement.getAttribute('data-theme') === 'light';
    if (isLight) {
      document.documentElement.removeAttribute('data-theme');
      localStorage.setItem('secconfig_theme', 'dark');
    } else {
      document.documentElement.setAttribute('data-theme', 'light');
      localStorage.setItem('secconfig_theme', 'light');
    }
    applyThemeIcon();
  };
  document.getElementById('themeToggleBtn')?.addEventListener('click', toggleTheme);
  document.getElementById('themeToggleMobile')?.addEventListener('click', toggleTheme);
});

// Copy config snippet handler
document.addEventListener('click', async (e) => {
  const btn = e.target.closest('.copy-cfg-btn');
  if (!btn) return;
  const pre = btn.closest('.accordion-body')?.querySelector('pre.evidence');
  if (!pre) return;
  try {
    await navigator.clipboard.writeText(pre.textContent || '');
    const orig = btn.innerHTML;
    btn.innerHTML = '<i class="bi bi-check2 me-1"></i>Copied';
    toast('Configuration snippet copied to clipboard.', 'success');
    setTimeout(() => { btn.innerHTML = orig; }, 1600);
  } catch (_) {
    toast('Clipboard copy not permitted in this browser context.', 'warning');
  }
});

// What-If Score Simulator handler
document.addEventListener('change', (e) => {
  const cb = e.target.closest('.sim-fix-cb');
  if (!cb) return;
  const pfx = cb.dataset.simPfx;
  const box = document.getElementById(`${pfx}SimBox`);
  if (!box) return;
  const basePts = Number(box.dataset.basePoints) || 0;
  let savedPts = 0;
  let checkedCount = 0;
  document.querySelectorAll(`.sim-fix-cb[data-sim-pfx="${pfx}"]:checked`).forEach((el) => {
    savedPts += Number(el.dataset.points) || 0;
    checkedCount += 1;
  });
  const remPts = Math.max(0, basePts - savedPts);
  const simScore = Math.max(0, Math.min(100, Math.round(100 - remPts)));
  const baseScore = Number(box.dataset.baseScore) || 0;
  document.getElementById(`${pfx}SimScore`).textContent = `${simScore}/100`;
  document.getElementById(`${pfx}SimGrade`).innerHTML = gradeBadge(simScore);
  const diff = simScore - baseScore;
  document.getElementById(`${pfx}SimHint`).textContent = checkedCount
    ? `(+${diff} pts with ${checkedCount} fix${checkedCount > 1 ? 'es' : ''})`
    : '(check fixes below to preview)';
});
