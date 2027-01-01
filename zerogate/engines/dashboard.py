"""7. Dashboard and Alert Interface.

Provides a Starlette + Uvicorn web dashboard and JSON API for PROJECT ZEROGATE
Task 01, displaying:
- Total running processes, background processes, startup applications, newly
  detected processes, unknown applications, monitoring service status
- Active monitoring gaps & safety disclaimer
- Recent process events & suspicious activity alerts
- Interactive process inspection modal (PID, PPID, SHA-256, privilege, cmdline,
  signature/ownership, network connections, loaded libraries, classification)
"""

from __future__ import annotations

import html
from typing import Any, Dict

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

from zerogate.monitor import ZeroGateMonitor

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>PROJECT ZEROGATE — Task 01 Monitoring Dashboard</title>
  <style>
    :root {
      --bg: #0b1020;
      --panel: #131a2e;
      --panel-alt: #19233d;
      --border: #27355a;
      --text: #e6edf7;
      --muted: #93a4c4;
      --accent: #38bdf8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --danger: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg); color: var(--text); line-height: 1.45;
    }
    header {
      display: flex; justify-content: space-between; align-items: center;
      padding: 16px 24px; border-bottom: 1px solid var(--border); background: var(--panel);
    }
    header h1 { margin: 0; font-size: 1.15rem; letter-spacing: 0.04em; }
    .badge {
      padding: 4px 10px; border-radius: 999px; font-size: 0.8rem; font-weight: 600;
      background: var(--panel-alt); border: 1px solid var(--border);
    }
    .badge.ok { color: var(--ok); border-color: var(--ok); }
    .badge.warn { color: var(--warn); border-color: var(--warn); }
    .badge.danger { color: var(--danger); border-color: var(--danger); }
    main { padding: 20px 24px; max-width: 1440px; margin: 0 auto; }
    .disclaimer {
      background: #172038; border-left: 4px solid var(--accent); padding: 10px 14px;
      border-radius: 6px; margin-bottom: 18px; font-size: 0.88rem; color: var(--muted);
    }
    .gap-banner {
      background: #2b181b; border: 1px solid var(--danger); color: #fecaca;
      padding: 12px 16px; border-radius: 8px; margin-bottom: 18px; display: none;
    }
    .cards {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 12px; margin-bottom: 20px;
    }
    .card {
      background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
      padding: 14px 16px;
    }
    .card .label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; }
    .card .value { font-size: 1.65rem; font-weight: 700; margin-top: 4px; }
    .tabs { display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }
    .tab {
      background: var(--panel); border: 1px solid var(--border); color: var(--text);
      padding: 8px 14px; border-radius: 8px; cursor: pointer; font-size: 0.88rem;
    }
    .tab.active { background: var(--accent); color: #06101f; border-color: var(--accent); font-weight: 600; }
    .panel {
      background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
      padding: 16px; overflow-x: auto;
    }
    .toolbar { display: flex; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; align-items: center; }
    input[type="text"], select {
      background: var(--panel-alt); border: 1px solid var(--border); color: var(--text);
      padding: 7px 10px; border-radius: 6px; font-size: 0.88rem;
    }
    table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }
    tr:hover { background: var(--panel-alt); }
    .clickable { cursor: pointer; color: var(--accent); text-decoration: underline; }
    .modal-backdrop {
      position: fixed; inset: 0; background: rgba(0,0,0,0.65); display: none;
      align-items: center; justify-content: center; padding: 20px; z-index: 50;
    }
    .modal {
      background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
      max-width: 760px; width: 100%; max-height: 85vh; overflow-y: auto; padding: 20px;
    }
    .modal pre {
      background: #090d1a; padding: 12px; border-radius: 8px; overflow-x: auto;
      font-size: 0.82rem; color: #cbd5e1;
    }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>PROJECT ZEROGATE — Task 01: Background Application Discovery &amp; Monitoring</h1>
      <div style="font-size:0.8rem;color:var(--muted)" id="metaLine">Loading telemetry...</div>
    </div>
    <div id="statusBadge" class="badge">INITIALIZING</div>
  </header>

  <main>
    <div class="disclaimer" id="disclaimer">
      Telemetry coverage reflects observed OS sensors only. Absence of alerts never guarantees the absence of compromise.
    </div>
    <div class="gap-banner" id="gapBanner"></div>

    <section class="cards">
      <div class="card"><div class="label">Total Running</div><div class="value" id="cTotal">-</div></div>
      <div class="card"><div class="label">Background Processes</div><div class="value" id="cBg">-</div></div>
      <div class="card"><div class="label">Startup Apps / Jobs</div><div class="value" id="cStartup">-</div></div>
      <div class="card"><div class="label">Newly Detected</div><div class="value" id="cNew">-</div></div>
      <div class="card"><div class="label">Unknown Apps</div><div class="value" id="cUnknown">-</div></div>
      <div class="card"><div class="label">Needs Investigation</div><div class="value" id="cInv">-</div></div>
      <div class="card"><div class="label">Background Services</div><div class="value" id="cSvc">-</div></div>
      <div class="card"><div class="label">Alerts</div><div class="value" id="cAlerts">-</div></div>
    </section>

    <div class="tabs">
      <button class="tab active" onclick="showTab('processes', this)">Processes</button>
      <button class="tab" onclick="showTab('events', this)">Recent Events</button>
      <button class="tab" onclick="showTab('alerts', this)">Suspicious Alerts</button>
      <button class="tab" onclick="showTab('startup', this)">Startup &amp; Scheduled</button>
      <button class="tab" onclick="showTab('services', this)">Services</button>
      <button class="tab" onclick="showTab('health', this)">Sensor Health &amp; Gaps</button>
    </div>

    <div class="panel" id="tab-processes">
      <div class="toolbar">
        <input type="text" id="procSearch" placeholder="Filter by name, PID, path, user..." oninput="renderProcesses()" />
        <select id="procFilter" onchange="renderProcesses()">
          <option value="all">All Processes</option>
          <option value="background">Background Only</option>
          <option value="unknown">Unknown Only</option>
          <option value="requires_investigation">Requires Investigation</option>
          <option value="interpreter">Interpreters</option>
        </select>
      </div>
      <table>
        <thead>
          <tr><th>PID</th><th>PPID</th><th>Name</th><th>User / Priv</th><th>Background</th><th>Classification</th><th>Executable Path</th></tr>
        </thead>
        <tbody id="procBody"></tbody>
      </table>
    </div>

    <div class="panel" id="tab-events" style="display:none">
      <table>
        <thead><tr><th>Timestamp</th><th>Type</th><th>Collector</th><th>PID</th><th>Summary</th></tr></thead>
        <tbody id="eventsBody"></tbody>
      </table>
    </div>

    <div class="panel" id="tab-alerts" style="display:none">
      <table>
        <thead><tr><th>Timestamp</th><th>Severity</th><th>Title</th><th>Process</th><th>Description</th></tr></thead>
        <tbody id="alertsBody"></tbody>
      </table>
    </div>

    <div class="panel" id="tab-startup" style="display:none">
      <table>
        <thead><tr><th>Name</th><th>Source</th><th>Enabled</th><th>Command</th><th>Location</th></tr></thead>
        <tbody id="startupBody"></tbody>
      </table>
    </div>

    <div class="panel" id="tab-services" style="display:none">
      <table>
        <thead><tr><th>Name</th><th>Status</th><th>Startup Type</th><th>PID</th><th>Source</th></tr></thead>
        <tbody id="servicesBody"></tbody>
      </table>
    </div>

    <div class="panel" id="tab-health" style="display:none">
      <table>
        <thead><tr><th>Sensor</th><th>State</th><th>Mechanism</th><th>Events</th><th>Last Error / Limitation</th></tr></thead>
        <tbody id="healthBody"></tbody>
      </table>
    </div>
  </main>

  <div class="modal-backdrop" id="modalBackdrop" onclick="if(event.target===this) closeModal()">
    <div class="modal">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
        <h3 style="margin:0" id="modalTitle">Process Inspection</h3>
        <button class="tab" onclick="closeModal()">Close</button>
      </div>
      <pre id="modalBody"></pre>
    </div>
  </div>

<script>
let SNAP = null;
function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function showTab(name, btn) {
  document.querySelectorAll('[id^="tab-"]').forEach(el => el.style.display = 'none');
  document.getElementById('tab-' + name).style.display = 'block';
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
}
function closeModal() { document.getElementById('modalBackdrop').style.display = 'none'; }
async function inspectPid(pid) {
  const res = await fetch('/api/processes/' + pid);
  const data = await res.json();
  document.getElementById('modalTitle').textContent = `Process ${data.name || pid} (PID ${pid})`;
  document.getElementById('modalBody').textContent = JSON.stringify(data, null, 2);
  document.getElementById('modalBackdrop').style.display = 'flex';
}
function renderProcesses() {
  if (!SNAP) return;
  const q = document.getElementById('procSearch').value.toLowerCase();
  const f = document.getElementById('procFilter').value;
  const rows = SNAP.processes.filter(p => {
    if (f === 'background' && !p.is_background) return false;
    if (f === 'unknown' && p.classification !== 'unknown') return false;
    if (f === 'requires_investigation' && p.classification !== 'requires_investigation') return false;
    if (f === 'interpreter' && !p.is_interpreter) return false;
    if (q) {
      const hay = `${p.pid} ${p.name} ${p.exe_path || ''} ${p.username || ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  document.getElementById('procBody').innerHTML = rows.slice(0, 300).map(p => `
    <tr>
      <td><span class="clickable" onclick="inspectPid(${p.pid})">${p.pid}</span></td>
      <td>${p.ppid}</td>
      <td>${esc(p.name)}</td>
      <td>${esc(p.username || '-')} (${esc(p.privilege_level)})</td>
      <td>${p.is_background ? 'Yes' : 'No'}</td>
      <td>${esc(p.classification)}</td>
      <td style="max-width:360px;word-break:break-all">${esc(p.exe_path || '-')}</td>
    </tr>
  `).join('');
}
async function refresh() {
  try {
    const res = await fetch('/api/snapshot');
    SNAP = await res.json();
    const s = SNAP.summary;
    document.getElementById('cTotal').textContent = s.total_running_processes;
    document.getElementById('cBg').textContent = s.background_processes;
    document.getElementById('cStartup').textContent = s.startup_applications;
    document.getElementById('cNew').textContent = s.newly_detected_processes;
    document.getElementById('cUnknown').textContent = s.unknown_applications;
    document.getElementById('cInv').textContent = s.requires_investigation;
    document.getElementById('cSvc').textContent = s.background_services;
    document.getElementById('cAlerts').textContent = SNAP.alerts.length;
    document.getElementById('metaLine').textContent =
      `Platform: ${SNAP.platform} | Updated: ${SNAP.generated_at} | Self CPU: ${SNAP.health.self_cpu_percent}% | RAM: ${SNAP.health.self_memory_mb} MB`;

    const badge = document.getElementById('statusBadge');
    badge.textContent = s.monitoring_status;
    badge.className = 'badge ' + (s.monitoring_status === 'HEALTHY' ? 'ok' : (s.monitoring_status === 'UNAVAILABLE' ? 'danger' : 'warn'));

    const gapBanner = document.getElementById('gapBanner');
    if (SNAP.health.active_gaps && SNAP.health.active_gaps.length > 0) {
      gapBanner.style.display = 'block';
      gapBanner.innerHTML = '<strong>Monitoring Coverage Gaps Detected:</strong><ul>' +
        SNAP.health.active_gaps.map(g => `<li><b>${esc(g.sensor_name)}</b>: ${esc(g.reason)}</li>`).join('') + '</ul>';
    } else {
      gapBanner.style.display = 'none';
    }

    renderProcesses();
    document.getElementById('eventsBody').innerHTML = SNAP.recent_events.slice(0, 100).map(e => `
      <tr><td>${esc(e.timestamp)}</td><td>${esc(e.event_type)}</td><td>${esc(e.source_collector)}</td><td>${e.pid ?? '-'}</td><td>${esc(e.summary)}</td></tr>
    `).join('');
    document.getElementById('alertsBody').innerHTML = SNAP.alerts.slice(0, 100).map(a => `
      <tr><td>${esc(a.timestamp)}</td><td>${esc(a.severity)}</td><td>${esc(a.title)}</td><td>${esc(a.process_name || '-')}</td><td>${esc(a.description)}</td></tr>
    `).join('');
    document.getElementById('startupBody').innerHTML = SNAP.startup_applications.slice(0, 200).map(st => `
      <tr><td>${esc(st.name)}</td><td>${esc(st.source_type)}</td><td>${st.enabled ? 'Yes' : 'No'}</td><td>${esc(st.command)}</td><td>${esc(st.location)}</td></tr>
    `).join('');
    document.getElementById('servicesBody').innerHTML = SNAP.services.slice(0, 200).map(sv => `
      <tr><td>${esc(sv.name)}</td><td>${esc(sv.status)}</td><td>${esc(sv.startup_type)}</td><td>${sv.pid ?? '-'}</td><td>${esc(sv.source)}</td></tr>
    `).join('');
    document.getElementById('healthBody').innerHTML = SNAP.health.sensors.map(sh => `
      <tr><td>${esc(sh.sensor_name)}</td><td>${esc(sh.state)}</td><td>${esc(sh.mechanism)}</td><td>${sh.events_collected}</td><td>${esc(sh.last_error || sh.limitations || '-')}</td></tr>
    `).join('');
  } catch (err) {
    console.error(err);
  }
}
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"""


def create_dashboard_app(monitor: ZeroGateMonitor) -> Starlette:
    """Create the Starlette web dashboard & API application."""

    async def index(_request: Request) -> HTMLResponse:
        return HTMLResponse(DASHBOARD_HTML)

    async def api_snapshot(_request: Request) -> JSONResponse:
        return JSONResponse(monitor.get_snapshot())

    async def api_process_detail(request: Request) -> JSONResponse:
        pid = int(request.path_params["pid"])
        proc = monitor.get_process(pid)
        if proc is None:
            return JSONResponse({"error": f"Process {pid} not found"}, status_code=404)
        return JSONResponse(proc)

    async def api_health(_request: Request) -> JSONResponse:
        return JSONResponse(monitor.health_manager.get_overall_status())

    routes = [
        Route("/", index),
        Route("/api/snapshot", api_snapshot),
        Route("/api/processes/{pid:int}", api_process_detail),
        Route("/api/health", api_health),
    ]
    return Starlette(routes=routes)
