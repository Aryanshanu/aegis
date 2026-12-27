"""Local loopback-only approval & flight-recorder dashboard (`sentinel ui`).

Zero external dependencies — serves an offline page on 127.0.0.1:<port>
with inline SVG visualizations, theme toggle, live filtering, diff drawer, and a
per-session CSRF token protecting pin re-approval actions.
"""

from __future__ import annotations

import http.server
import json
import secrets
import socketserver
import threading
from pathlib import Path
from typing import Any

from .localhttp import is_local_request
from .manifest import list_builtin_manifests
from .pinning import PinStore, build_startup_snapshot, diff_startup_pins
from .recorder import FlightRecorder, build_report
from .sandbox import detect_sandbox_status

DASHBOARD_HTML = r"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>MCP Sentinel — Security Control Plane</title>
<style>
  :root {
    --font: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, system-ui, sans-serif;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
    --radius: 12px;
    --radius-sm: 8px;
  }
  [data-theme="dark"] {
    --bg: #070b14;
    --bg-elev: #0c1220;
    --card: #101829;
    --card-hover: #152038;
    --line: rgba(148, 163, 184, 0.14);
    --line-strong: rgba(148, 163, 184, 0.24);
    --txt: #f1f5f9;
    --txt-dim: #94a3b8;
    --txt-muted: #64748b;
    --acc: #6366f1;
    --acc-soft: rgba(99, 102, 241, 0.14);
    --cyan: #38bdf8;
    --ok: #22c55e;
    --ok-soft: rgba(34, 197, 94, 0.14);
    --warn: #f59e0b;
    --warn-soft: rgba(245, 158, 11, 0.14);
    --bad: #ef4444;
    --bad-soft: rgba(239, 68, 68, 0.15);
    --shadow: 0 12px 32px rgba(0, 0, 0, 0.38);
  }
  [data-theme="light"] {
    --bg: #f4f6fb;
    --bg-elev: #ffffff;
    --card: #ffffff;
    --card-hover: #f8fafc;
    --line: rgba(15, 23, 42, 0.10);
    --line-strong: rgba(15, 23, 42, 0.18);
    --txt: #0f172a;
    --txt-dim: #475569;
    --txt-muted: #64748b;
    --acc: #4f46e5;
    --acc-soft: rgba(79, 70, 229, 0.10);
    --cyan: #0284c7;
    --ok: #16a34a;
    --ok-soft: rgba(22, 163, 74, 0.11);
    --warn: #d97706;
    --warn-soft: rgba(217, 119, 6, 0.12);
    --bad: #dc2626;
    --bad-soft: rgba(220, 38, 38, 0.11);
    --shadow: 0 10px 28px rgba(15, 23, 42, 0.08);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: var(--font);
    background: var(--bg);
    color: var(--txt);
    -webkit-font-smoothing: antialiased;
    min-height: 100vh;
    display: flex;
  }
  /* Sidebar */
  .sidebar {
    width: 236px;
    flex-shrink: 0;
    background: var(--bg-elev);
    border-right: 1px solid var(--line);
    display: flex;
    flex-direction: column;
    padding: 18px 14px;
    position: sticky;
    top: 0;
    height: 100vh;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 4px 8px 18px;
    border-bottom: 1px solid var(--line);
    margin-bottom: 14px;
  }
  .brand-mark {
    width: 34px;
    height: 34px;
    border-radius: 10px;
    background: linear-gradient(135deg, var(--acc), var(--cyan));
    display: grid;
    place-items: center;
    box-shadow: 0 4px 14px rgba(99, 102, 241, 0.35);
    flex-shrink: 0;
  }
  .brand-title { font-weight: 700; font-size: 14.5px; letter-spacing: -0.01em; line-height: 1.2; }
  .brand-sub { font-size: 11px; color: var(--txt-muted); }
  nav { display: grid; gap: 3px; flex: 1; }
  .nav-btn {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    width: 100%;
    border: 0;
    background: transparent;
    color: var(--txt-dim);
    padding: 9px 11px;
    border-radius: var(--radius-sm);
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    text-align: left;
    transition: background 0.14s, color 0.14s;
  }
  .nav-btn:hover { background: var(--card-hover); color: var(--txt); }
  .nav-btn.active { background: var(--acc-soft); color: var(--acc); font-weight: 600; }
  .nav-left { display: flex; align-items: center; gap: 9px; }
  .nav-badge {
    font-size: 10.5px;
    font-weight: 700;
    padding: 1px 7px;
    border-radius: 999px;
    background: var(--bad-soft);
    color: var(--bad);
  }
  .nav-badge.ok { background: var(--ok-soft); color: var(--ok); }
  .side-foot {
    border-top: 1px solid var(--line);
    padding-top: 12px;
    font-size: 11px;
    color: var(--txt-muted);
    display: grid;
    gap: 6px;
  }
  .live-dot {
    display: inline-block;
    width: 7px;
    height: 7px;
    border-radius: 999px;
    background: var(--ok);
    box-shadow: 0 0 0 0 rgba(34, 197, 94, 0.55);
    animation: pulse 2.2s infinite;
    margin-right: 6px;
  }
  @keyframes pulse {
    0% { box-shadow: 0 0 0 0 rgba(34, 197, 94, 0.5); }
    70% { box-shadow: 0 0 0 7px rgba(34, 197, 94, 0); }
    100% { box-shadow: 0 0 0 0 rgba(34, 197, 94, 0); }
  }
  /* Shell */
  .shell { flex: 1; min-width: 0; display: flex; flex-direction: column; }
  .topbar {
    height: 60px;
    padding: 0 26px;
    border-bottom: 1px solid var(--line);
    background: var(--bg-elev);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    position: sticky;
    top: 0;
    z-index: 10;
  }
  .topbar h1 { margin: 0; font-size: 16px; font-weight: 650; letter-spacing: -0.01em; }
  .topbar-right { display: flex; align-items: center; gap: 8px; }
  .search {
    background: var(--bg);
    border: 1px solid var(--line);
    color: var(--txt);
    border-radius: var(--radius-sm);
    padding: 7px 11px;
    font-size: 12.5px;
    width: 220px;
    outline: none;
    transition: border-color 0.14s;
  }
  .search:focus { border-color: var(--acc); }
  .btn {
    border: 1px solid var(--line-strong);
    background: var(--card);
    color: var(--txt);
    padding: 6px 12px;
    border-radius: var(--radius-sm);
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    transition: background 0.14s, transform 0.08s;
  }
  .btn:hover { background: var(--card-hover); }
  .btn:active { transform: translateY(1px); }
  .btn.primary { background: var(--acc); border-color: var(--acc); color: #ffffff; }
  .btn.primary:hover { filter: brightness(1.08); }
  .btn.danger { background: var(--bad); border-color: var(--bad); color: #ffffff; }
  .btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .btn.sm { padding: 4px 9px; font-size: 11.5px; }
  /* Content */
  .content { padding: 22px 26px 48px; max-width: 1220px; width: 100%; margin: 0 auto; display: grid; gap: 18px; }
  .view { display: none; gap: 18px; }
  .view.active { display: grid; }
  /* KPIs */
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 14px; }
  .card {
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: var(--radius);
    padding: 18px;
    box-shadow: 0 1px 0 rgba(255,255,255,0.02);
  }
  .kpi-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
  .kpi-lbl { font-size: 11.5px; font-weight: 600; color: var(--txt-muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .kpi-val { font-size: 28px; font-weight: 750; letter-spacing: -0.02em; line-height: 1.05; }
  .kpi-sub { font-size: 12px; color: var(--txt-dim); margin-top: 6px; }
  /* Grid */
  .grid-2 { display: grid; grid-template-columns: 1.2fr 1fr; gap: 14px; }
  .grid-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(310px, 1fr)); gap: 14px; }
  @media (max-width: 960px) {
    body { flex-direction: column; }
    .sidebar { width: 100%; height: auto; position: static; flex-direction: row; align-items: center; gap: 10px; overflow-x: auto; }
    .brand { border-bottom: 0; margin-bottom: 0; padding: 0 10px 0 0; }
    nav { display: flex; }
    .side-foot { display: none; }
    .grid-2 { grid-template-columns: 1fr; }
    .search { width: 140px; }
  }
  .card-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; gap: 10px; }
  .card-title { margin: 0; font-size: 14.5px; font-weight: 650; }
  .card-sub { font-size: 12px; color: var(--txt-muted); }
  /* Pills & badges */
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.02em;
  }
  .pill.ok { background: var(--ok-soft); color: var(--ok); }
  .pill.bad { background: var(--bad-soft); color: var(--bad); }
  .pill.warn { background: var(--warn-soft); color: var(--warn); }
  .pill.info { background: var(--acc-soft); color: var(--acc); }
  /* Layers strip */
  .layers { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 10px; }
  .layer {
    background: var(--bg-elev);
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    padding: 12px;
    display: grid;
    gap: 6px;
  }
  .layer-num { font-size: 10.5px; font-weight: 700; color: var(--txt-muted); text-transform: uppercase; letter-spacing: 0.06em; }
  .layer-name { font-size: 13px; font-weight: 650; }
  .layer-desc { font-size: 11.5px; color: var(--txt-dim); }
  /* Tables */
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th {
    text-align: left;
    padding: 10px 10px;
    font-size: 11.5px;
    font-weight: 650;
    color: var(--txt-muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
    border-bottom: 1px solid var(--line);
    white-space: nowrap;
  }
  td { padding: 12px 10px; border-bottom: 1px solid var(--line); vertical-align: middle; }
  tr.row-click { cursor: pointer; transition: background 0.12s; }
  tr.row-click:hover { background: var(--card-hover); }
  .mono { font-family: var(--mono); font-size: 12px; }
  .dim { color: var(--txt-dim); }
  .muted { color: var(--txt-muted); }
  .truncate { max-width: 290px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  /* Filter tabs */
  .chips { display: flex; gap: 6px; flex-wrap: wrap; }
  .chip {
    border: 1px solid var(--line);
    background: transparent;
    color: var(--txt-dim);
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 11.5px;
    font-weight: 600;
    cursor: pointer;
  }
  .chip.active { background: var(--acc); border-color: var(--acc); color: #fff; }
  /* Bar chart */
  .bar-row { display: grid; grid-template-columns: 155px 1fr 38px; gap: 10px; align-items: center; margin-bottom: 9px; font-size: 12px; }
  .bar-track { height: 8px; background: var(--bg); border-radius: 999px; overflow: hidden; border: 1px solid var(--line); }
  .bar-fill { height: 100%; border-radius: 999px; background: linear-gradient(90deg, var(--acc), var(--cyan)); transition: width 0.35s ease; }
  .bar-fill.bad { background: linear-gradient(90deg, #f97316, var(--bad)); }
  /* Donut */
  .donut-wrap { display: flex; align-items: center; gap: 22px; flex-wrap: wrap; }
  .donut-legend { display: grid; gap: 8px; font-size: 12.5px; }
  .legend-dot { width: 10px; height: 10px; border-radius: 3px; display: inline-block; margin-right: 8px; }
  /* Drawer */
  .backdrop { position: fixed; inset: 0; background: rgba(2, 6, 23, 0.55); opacity: 0; pointer-events: none; transition: opacity 0.18s; z-index: 40; }
  .backdrop.open { opacity: 1; pointer-events: auto; }
  .drawer {
    position: fixed;
    top: 0; right: 0;
    width: min(500px, 95vw);
    height: 100vh;
    background: var(--bg-elev);
    border-left: 1px solid var(--line-strong);
    box-shadow: var(--shadow);
    transform: translateX(100%);
    transition: transform 0.22s cubic-bezier(0.22, 1, 0.36, 1);
    z-index: 50;
    display: flex;
    flex-direction: column;
  }
  .drawer.open { transform: translateX(0); }
  .drawer-head { padding: 18px 20px; border-bottom: 1px solid var(--line); display: flex; justify-content: space-between; align-items: center; }
  .drawer-body { padding: 18px 20px; overflow-y: auto; flex: 1; display: grid; gap: 14px; align-content: start; }
  .drawer-foot { padding: 14px 20px; border-top: 1px solid var(--line); display: flex; justify-content: flex-end; gap: 8px; }
  pre.codebox {
    margin: 0;
    padding: 12px;
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: var(--radius-sm);
    font-family: var(--mono);
    font-size: 11.5px;
    white-space: pre-wrap;
    word-break: break-word;
    color: var(--txt);
  }
  .diff-line-add { color: var(--ok); }
  .diff-line-rem { color: var(--bad); }
  .diff-line-mod { color: var(--warn); }
  /* Toast */
  .toast {
    position: fixed;
    bottom: 20px;
    right: 22px;
    background: var(--card);
    border: 1px solid var(--line-strong);
    box-shadow: var(--shadow);
    padding: 11px 16px;
    border-radius: var(--radius-sm);
    font-size: 12.5px;
    font-weight: 600;
    z-index: 60;
    opacity: 0;
    transform: translateY(10px);
    transition: opacity 0.18s, transform 0.18s;
    pointer-events: none;
  }
  .toast.show { opacity: 1; transform: translateY(0); }
  .empty { text-align: center; padding: 30px 16px; color: var(--txt-muted); font-size: 13px; }
  .tag-list { display: flex; flex-wrap: wrap; gap: 6px; }
  .tag { background: var(--bg); border: 1px solid var(--line); padding: 2px 8px; border-radius: 6px; font-family: var(--mono); font-size: 11px; color: var(--txt-dim); }
</style>
</head>
<body>
<aside class="sidebar">
  <div class="brand">
    <div class="brand-mark" aria-hidden="true">
      <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        <path d="m9 12 2 2 4-4"/>
      </svg>
    </div>
    <div>
      <div class="brand-title">MCP Sentinel</div>
      <div class="brand-sub">Control Plane · Local</div>
    </div>
  </div>
  <nav>
    <button class="nav-btn active" data-view="overview" onclick="switchView('overview')">
      <span class="nav-left"><span>◈</span><span>Overview</span></span>
    </button>
    <button class="nav-btn" data-view="servers" onclick="switchView('servers')">
      <span class="nav-left"><span>⛨</span><span>Servers & Pins</span></span>
      <span class="nav-badge ok" id="nav-drift">0</span>
    </button>
    <button class="nav-btn" data-view="alerts" onclick="switchView('alerts')">
      <span class="nav-left"><span>▲</span><span>Alert Feed</span></span>
      <span class="nav-badge ok" id="nav-alerts">0</span>
    </button>
    <button class="nav-btn" data-view="manifests" onclick="switchView('manifests')">
      <span class="nav-left"><span>▤</span><span>Manifests</span></span>
    </button>
    <button class="nav-btn" data-view="sandbox" onclick="switchView('sandbox')">
      <span class="nav-left"><span>⬡</span><span>Sandbox & CLI</span></span>
    </button>
  </nav>
  <div class="side-foot">
    <div><span class="live-dot"></span>Loopback only · Redacted</div>
    <div class="mono" id="side-state-dir">…</div>
    <div class="muted">Press <span class="mono">R</span> to refresh · <span class="mono">Esc</span> to close</div>
  </div>
</aside>

<div class="shell">
  <header class="topbar">
    <h1 id="page-title">Security Overview</h1>
    <div class="topbar-right">
      <input class="search" id="search" type="search" placeholder="Filter servers or alerts…" oninput="renderAll()" />
      <button class="btn" id="auto-btn" onclick="toggleAuto()">Auto: On</button>
      <button class="btn" onclick="toggleTheme()" title="Toggle dark/light theme">◐</button>
      <button class="btn primary" onclick="loadState(true)">↻ Refresh</button>
    </div>
  </header>

  <main class="content">
    <!-- OVERVIEW -->
    <section class="view active" id="view-overview">
      <div class="kpis" id="kpis"></div>
      <div class="grid-2">
        <div class="card">
          <div class="card-head">
            <div><h2 class="card-title">Pin Integrity Posture</h2><div class="card-sub">Live startup verification across approved MCP servers</div></div>
          </div>
          <div class="donut-wrap" id="donut-box"></div>
        </div>
        <div class="card">
          <div class="card-head">
            <div><h2 class="card-title">Alert Breakdown</h2><div class="card-sub">Counts by enforcement event type</div></div>
          </div>
          <div id="bars-box"></div>
        </div>
      </div>
      <div class="card">
        <div class="card-head">
          <div><h2 class="card-title">What Sentinel applies</h2><div class="card-sub">To servers started through it. Only the sandbox depends on this computer</div></div>
        </div>
        <div class="layers" id="layers-box"></div>
      </div>
      <div class="grid-2">
        <div class="card">
          <div class="card-head">
            <h2 class="card-title">Pinned Servers</h2>
            <button class="btn sm" onclick="switchView('servers')">View all →</button>
          </div>
          <div class="table-wrap"><table><thead><tr><th>Server</th><th>Status</th><th>Action</th></tr></thead><tbody id="ov-pins"></tbody></table></div>
        </div>
        <div class="card">
          <div class="card-head">
            <h2 class="card-title">Latest Alerts</h2>
            <button class="btn sm" onclick="switchView('alerts')">View all →</button>
          </div>
          <div class="table-wrap"><table><thead><tr><th>Event</th><th>Server</th><th>Mode</th></tr></thead><tbody id="ov-alerts"></tbody></table></div>
        </div>
      </div>
    </section>

    <!-- SERVERS -->
    <section class="view" id="view-servers">
      <div class="card">
        <div class="card-head">
          <div><h2 class="card-title">Pinned Servers & Startup Drift</h2><div class="card-sub">Click any row to inspect file, executable, env var, and tool schema diffs</div></div>
          <div class="chips" id="server-chips">
            <button class="chip active" onclick="setServerFilter('all', this)">All</button>
            <button class="chip" onclick="setServerFilter('drift', this)">Drift Only</button>
            <button class="chip" onclick="setServerFilter('clean', this)">Clean</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Server</th><th>Mode</th><th>Status</th><th>Command / Upstream</th><th>Tracked</th><th>Action</th></tr></thead>
            <tbody id="pins-body"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- ALERTS -->
    <section class="view" id="view-alerts">
      <div class="card">
        <div class="card-head">
          <div><h2 class="card-title">Redacted Alert Feed</h2><div class="card-sub">Never logs raw secret literals or argument values unless --debug-raw is enabled</div></div>
          <div class="chips" id="alert-chips">
            <button class="chip active" onclick="setAlertFilter('all', this)">All</button>
            <button class="chip" onclick="setAlertFilter('blocked', this)">Blocked</button>
            <button class="chip" onclick="setAlertFilter('warn', this)">Warn Only</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Timestamp</th><th>Server</th><th>Event</th><th>Mode</th><th>Detail</th></tr></thead>
            <tbody id="alerts-body"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- MANIFESTS -->
    <section class="view" id="view-manifests">
      <div class="grid-cards" id="manifests-grid"></div>
    </section>

    <!-- SANDBOX -->
    <section class="view" id="view-sandbox">
      <div class="card" id="sandbox-card"></div>
      <div class="card">
        <div class="card-head"><div><h2 class="card-title">Quick CLI Playbook</h2><div class="card-sub">Copy-ready local commands for auditing, signing, and wrapping MCP servers</div></div></div>
        <div id="playbook-list" style="display:grid;gap:12px;"></div>
      </div>
    </section>
  </main>
</div>

<div class="backdrop" id="backdrop" onclick="closeDrawer()"></div>
<aside class="drawer" id="drawer" aria-label="Detail inspector">
  <div class="drawer-head">
    <div>
      <div style="font-weight:700;font-size:15px" id="drawer-title">Details</div>
      <div class="muted mono" style="font-size:11px" id="drawer-sub"></div>
    </div>
    <button class="btn sm" onclick="closeDrawer()">✕</button>
  </div>
  <div class="drawer-body" id="drawer-body"></div>
  <div class="drawer-foot" id="drawer-foot"></div>
</aside>

<div class="toast" id="toast"></div>

<script>
const CSRF = "__CSRF_TOKEN__";
let STATE = null;
let ACTIVE_VIEW = "overview";
let SERVER_FILTER = "all";
let ALERT_FILTER = "all";
let AUTO_REFRESH = true;
let AUTO_TIMER = null;

function esc(s){ return String(s ?? "").replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function toast(msg, isErr=false){
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.borderColor = isErr ? "var(--bad)" : "var(--ok)";
  el.classList.add("show");
  clearTimeout(window._toastT);
  window._toastT = setTimeout(() => el.classList.remove("show"), 2600);
}
function copyText(txt, label="Copied"){
  if(navigator.clipboard){ navigator.clipboard.writeText(txt).then(() => toast(label)).catch(() => toast("Copy failed", true)); }
  else { toast(label); }
}
function toggleTheme(){
  const cur = document.documentElement.getAttribute("data-theme") || "dark";
  const next = cur === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  try { localStorage.setItem("sentinel-theme", next); } catch(e){}
}
function toggleAuto(){
  AUTO_REFRESH = !AUTO_REFRESH;
  document.getElementById("auto-btn").textContent = "Auto: " + (AUTO_REFRESH ? "On" : "Off");
  if(AUTO_REFRESH){ startAuto(); } else { clearInterval(AUTO_TIMER); }
}
function startAuto(){
  clearInterval(AUTO_TIMER);
  AUTO_TIMER = setInterval(() => { if(AUTO_REFRESH && !document.hidden) loadState(false); }, 5000);
}
const TITLES = {
  overview: "Security Overview",
  servers: "Servers & Pin Integrity",
  alerts: "Redacted Alert Feed",
  manifests: "Capability Manifests",
  sandbox: "OS Sandbox & CLI Playbook"
};
function switchView(v){
  ACTIVE_VIEW = v;
  document.querySelectorAll(".nav-btn").forEach(b => b.classList.toggle("active", b.dataset.view === v));
  document.querySelectorAll(".view").forEach(s => s.classList.toggle("active", s.id === "view-" + v));
  document.getElementById("page-title").textContent = TITLES[v] || v;
}
function setServerFilter(f, btn){
  SERVER_FILTER = f;
  document.querySelectorAll("#server-chips .chip").forEach(c => c.classList.remove("active"));
  btn.classList.add("active");
  renderServers();
}
function setAlertFilter(f, btn){
  ALERT_FILTER = f;
  document.querySelectorAll("#alert-chips .chip").forEach(c => c.classList.remove("active"));
  btn.classList.add("active");
  renderAlerts();
}
function query(){ return (document.getElementById("search").value || "").trim().toLowerCase(); }

function renderDonut(cleanCount, driftCount){
  const total = cleanCount + driftCount;
  const r = 46, circ = 2 * Math.PI * r;
  const cleanPct = total ? Math.round((cleanCount / total) * 100) : 100;
  const cleanLen = total ? (cleanCount / total) * circ : circ;
  const driftLen = total ? (driftCount / total) * circ : 0;
  return `
    <svg width="124" height="124" viewBox="0 0 124 124" role="img" aria-label="Pin integrity donut">
      <circle cx="62" cy="62" r="${r}" fill="none" stroke="var(--line)" stroke-width="14"/>
      <circle cx="62" cy="62" r="${r}" fill="none" stroke="var(--ok)" stroke-width="14"
        stroke-dasharray="${cleanLen} ${circ}" transform="rotate(-90 62 62)" stroke-linecap="round"/>
      ${driftLen > 0 ? `<circle cx="62" cy="62" r="${r}" fill="none" stroke="var(--bad)" stroke-width="14"
        stroke-dasharray="${driftLen} ${circ}" stroke-dashoffset="${-cleanLen}" transform="rotate(-90 62 62)" stroke-linecap="round"/>` : ""}
      <text x="62" y="59" text-anchor="middle" fill="var(--txt)" font-size="22" font-weight="750">${cleanPct}%</text>
      <text x="62" y="76" text-anchor="middle" fill="var(--txt-muted)" font-size="10.5" font-weight="600">CLEAN</text>
    </svg>
    <div class="donut-legend">
      <div><span class="legend-dot" style="background:var(--ok)"></span><b>${cleanCount}</b> Clean pins</div>
      <div><span class="legend-dot" style="background:var(--bad)"></span><b>${driftCount}</b> Drifted pins</div>
      <div class="muted" style="font-size:11.5px">Total tracked: ${total} server(s)</div>
    </div>`;
}

function renderBars(eventCounts){
  const keys = ["egress_blocked","pin_mismatch","tool_schema_mismatch","manifest_signature_failed","env_secret_leak","secret_pattern_hit"];
  const rows = keys.map(k => [k, eventCounts[k] || 0]);
  const maxVal = Math.max(1, ...rows.map(r => r[1]));
  const total = rows.reduce((a,b) => a + b[1], 0);
  if(!total){
    return `<div class="empty">No security violations recorded yet — clean flight logs.</div>`;
  }
  return rows.map(([k,v]) => `
    <div class="bar-row">
      <div class="mono dim truncate" title="${esc(k)}">${esc(k)}</div>
      <div class="bar-track"><div class="bar-fill ${v>0?'bad':''}" style="width:${(v/maxVal)*100}%"></div></div>
      <div style="text-align:right;font-weight:700">${v}</div>
    </div>`).join("");
}

function renderOverview(){
  const d = STATE;
  const cleanCount = d.pins.filter(p => p.clean).length;
  const driftCount = d.pins.length - cleanCount;
  const eg = d.report.egress || {};
  const oh = d.report.proxy_overhead_ms || {};
  const kpis = [
    ["Pinned Servers", d.pins.length, `${cleanCount} clean · ${driftCount} drifted`, driftCount ? "bad" : "ok"],
    ["Total Alerts", d.report.alerts_total, `${d.report.sessions} session(s) recorded`, d.report.alerts_total ? "warn" : "ok"],
    ["Egress Blocked", eg.blocked || 0, `${eg.requests || 0} allowed request(s)`, eg.blocked ? "bad" : "ok"],
    ["p95 Proxy Overhead", `${oh.p95 ?? 0} ms`, `median ${oh.median ?? 0} ms (target <50ms)`, (oh.p95 || 0) < 50 ? "ok" : "warn"],
  ];
  document.getElementById("kpis").innerHTML = kpis.map(([lbl,val,sub,tone]) => `
    <div class="card">
      <div class="kpi-top"><span class="kpi-lbl">${esc(lbl)}</span><span class="pill ${tone}">${tone.toUpperCase()}</span></div>
      <div class="kpi-val">${esc(val)}</div>
      <div class="kpi-sub">${esc(sub)}</div>
    </div>`).join("");

  document.getElementById("donut-box").innerHTML = renderDonut(cleanCount, driftCount);
  document.getElementById("bars-box").innerHTML = renderBars(d.report.event_counts || {});

  const sb = d.sandbox;
  const layers = [
    ["Approval", "Startup Pinning", "ok", "Argv, files, lockfiles, env names & tool schemas"],
    ["Network", "Egress Proxy", "ok", "Scoped loopback proxy + ephemeral CA"],
    ["Rules", "Request Rules", "ok", "Hidden recipients, secret leaks, host list, SQL patterns"],
    ["Sandbox", "OS Sandbox", sb.available ? "ok" : "warn", `${sb.backend} (${sb.net_isolation})`],
    ["Log", "Flight Recorder", "ok", "Local log with values removed"],
  ];
  document.getElementById("layers-box").innerHTML = layers.map(([num,name,tone,desc]) => `
    <div class="layer">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <span class="layer-num">${num}</span>
        <span class="pill ${tone}">${num!=='Sandbox'?'BUILT IN':tone==='ok'?'AVAILABLE':'NOT AVAILABLE'}</span>
      </div>
      <div class="layer-name">${esc(name)}</div>
      <div class="layer-desc">${esc(desc)}</div>
    </div>`).join("");

  const ovPins = document.getElementById("ov-pins");
  ovPins.innerHTML = d.pins.length ? d.pins.slice(0,5).map(p => `
    <tr class="row-click" onclick="openPinDrawer(${esc(JSON.stringify(p.server_name))})">
      <td><b>${esc(p.server_name)}</b></td>
      <td><span class="pill ${p.clean?'ok':'bad'}">${p.clean?'CLEAN':'DRIFT'}</span></td>
      <td><button class="btn sm ${p.clean?'':'primary'}" onclick="event.stopPropagation();approve(${esc(JSON.stringify(p.server_name))})" ${p.mode==='remote'?'disabled':''}>${p.mode==='remote'?'Remote':(p.clean?'Re-pin':'Approve')}</button></td>
    </tr>`).join("") : `<tr><td colspan="3" class="empty">No pinned servers yet.</td></tr>`;

  const alerts = (d.report.recent_alerts || []).slice().reverse().slice(0,5);
  document.getElementById("ov-alerts").innerHTML = alerts.length ? alerts.map((a,i) => `
    <tr class="row-click" onclick="openAlertDrawer(${i})">
      <td class="mono">${esc(a.event)}</td>
      <td>${esc(a.server)}</td>
      <td><span class="pill ${a.blocked?'bad':'warn'}">${a.blocked?'BLOCKED':'WARN'}</span></td>
    </tr>`).join("") : `<tr><td colspan="3" class="empty">No alerts yet.</td></tr>`;
}

function renderServers(){
  const q = query();
  let rows = STATE.pins.filter(p => {
    if(SERVER_FILTER === "drift" && p.clean) return false;
    if(SERVER_FILTER === "clean" && !p.clean) return false;
    if(!q) return true;
    return `${p.server_name} ${(p.command||[]).join(' ')} ${p.upstream_url||''}`.toLowerCase().includes(q);
  });
  const body = document.getElementById("pins-body");
  if(!rows.length){ body.innerHTML = `<tr><td colspan="6" class="empty">No matching servers.</td></tr>`; return; }
  body.innerHTML = rows.map(p => `
    <tr class="row-click" onclick="openPinDrawer(${esc(JSON.stringify(p.server_name))})">
      <td><b>${esc(p.server_name)}</b></td>
      <td><span class="pill info">${esc(p.mode.toUpperCase())}</span></td>
      <td><span class="pill ${p.clean?'ok':'bad'}">${p.clean?'CLEAN':'DRIFT ('+(p.diffs||[]).length+')'}</span></td>
      <td class="mono dim truncate" title="${esc((p.command||[p.upstream_url||'']).join(' '))}">${esc((p.command||[p.upstream_url||'']).join(' '))}</td>
      <td class="dim">${p.file_count} files · ${p.tool_count} tools</td>
      <td><button class="btn sm ${p.clean?'':'primary'}" onclick="event.stopPropagation();approve(${esc(JSON.stringify(p.server_name))})" ${p.mode==='remote'?'disabled':''}>${p.mode==='remote'?'Remote':(p.clean?'Re-pin':'Approve Drift')}</button></td>
    </tr>`).join("");
}

let FILTERED_ALERTS = [];
function renderAlerts(){
  const q = query();
  FILTERED_ALERTS = (STATE.report.recent_alerts || []).slice().reverse().filter(a => {
    if(ALERT_FILTER === "blocked" && !a.blocked) return false;
    if(ALERT_FILTER === "warn" && a.blocked) return false;
    if(!q) return true;
    return `${a.server} ${a.event} ${JSON.stringify(a.detail||'')}`.toLowerCase().includes(q);
  });
  const body = document.getElementById("alerts-body");
  if(!FILTERED_ALERTS.length){ body.innerHTML = `<tr><td colspan="5" class="empty">No matching alerts.</td></tr>`; return; }
  body.innerHTML = FILTERED_ALERTS.map((a,i) => `
    <tr class="row-click" onclick="openFilteredAlert(${i})">
      <td class="mono muted">${esc(a.ts)}</td>
      <td><b>${esc(a.server)}</b></td>
      <td class="mono">${esc(a.event)}</td>
      <td><span class="pill ${a.blocked?'bad':'warn'}">${a.blocked?'BLOCKED':'WARN'}</span></td>
      <td class="mono dim truncate">${esc(typeof a.detail === 'object' ? JSON.stringify(a.detail) : a.detail)}</td>
    </tr>`).join("");
}

function renderManifests(){
  const grid = document.getElementById("manifests-grid");
  grid.innerHTML = STATE.manifests.map(m => {
    const cmd = `python -m sentinel wrap --name ${m.name} --manifest ${m.name} -- <cmd>`;
    return `
      <div class="card" style="display:grid;gap:12px;align-content:start">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <div style="font-weight:700;font-size:15px">${esc(m.name)}</div>
          <span class="pill ${m.readonly_sql?'info':'ok'}">${m.readonly_sql?'SQL READ-ONLY':(m.broker_count+' BROKERED')}</span>
        </div>
        <div class="dim" style="font-size:12.5px;line-height:1.45">${esc(m.description||'')}</div>
        <div>
          <div class="kpi-lbl" style="margin-bottom:6px">Allowed Egress Hosts</div>
          <div class="tag-list">${m.allow_hosts.length ? m.allow_hosts.map(h => `<span class="tag">${esc(h)}</span>`).join('') : '<span class="tag">offline / none</span>'}</div>
        </div>
        <div>
          <div class="kpi-lbl" style="margin-bottom:6px">Allowed Env Names</div>
          <div class="tag-list">${(m.env_allow_names||[]).map(e => `<span class="tag">${esc(e)}</span>`).join('') || '<span class="muted">inherited</span>'}</div>
        </div>
        <button class="btn sm" onclick="copyText(${esc(JSON.stringify(cmd))},'Copied wrap command')">Copy wrap command</button>
      </div>`;
  }).join("");
}

function renderSandbox(){
  const sb = STATE.sandbox;
  document.getElementById("sandbox-card").innerHTML = `
    <div class="card-head">
      <div><h2 class="card-title">OS Sandbox Capability</h2><div class="card-sub">Detected local least-privilege isolation backend</div></div>
      <span class="pill ${sb.available?'ok':'warn'}">${sb.available?'AVAILABLE':'WARN-ONLY'}</span>
    </div>
    <div class="layers">
      <div class="layer"><div class="layer-num">Operating System</div><div class="layer-name">${esc(sb.os)}</div></div>
      <div class="layer"><div class="layer-num">Backend</div><div class="layer-name">${esc(sb.backend)}</div></div>
      <div class="layer"><div class="layer-num">FS Isolation</div><div class="layer-name">${esc(sb.fs_isolation)}</div></div>
      <div class="layer"><div class="layer-num">Network Isolation</div><div class="layer-name">${esc(sb.net_isolation)}</div></div>
    </div>
    <p class="dim" style="font-size:12.5px;margin:14px 0 0;line-height:1.5">${esc(sb.notes)}</p>`;

  const cmds = [
    ["Audit an existing mcp.json config", "python -m sentinel doctor --config path/to/mcp.json --write-fixed mcp.hardened.json"],
    ["Sign & enforce a capability manifest", "python -m sentinel manifest-keygen --priv dev.priv.pem --pub dev.pub.pem\npython -m sentinel manifest-sign --manifest manifests/postmark-mcp.json --key dev.priv.pem\npython -m sentinel wrap --name postmark --manifest manifests/postmark-mcp.json --manifest-pub dev.pub.pem --require-signed-manifest -- <cmd>"],
    ["Protect a remote HTTP/SSE MCP server", "python -m sentinel remote --name gh-remote --upstream https://api.githubcopilot.com/mcp --broker api.githubcopilot.com:Authorization=Bearer:GITHUB_TOKEN"],
  ];
  document.getElementById("playbook-list").innerHTML = cmds.map(([lbl,c]) => `
    <div>
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
        <span style="font-size:12.5px;font-weight:600">${esc(lbl)}</span>
        <button class="btn sm" onclick="copyText(${esc(JSON.stringify(c))}, 'Command copied')">Copy</button>
      </div>
      <pre class="codebox">${esc(c)}</pre>
    </div>`).join("");
}

function renderAll(){
  if(!STATE) return;
  const drift = STATE.pins.filter(p => !p.clean).length;
  const db = document.getElementById("nav-drift");
  db.textContent = drift;
  db.className = "nav-badge " + (drift ? "" : "ok");
  const ab = document.getElementById("nav-alerts");
  ab.textContent = STATE.report.alerts_total;
  ab.className = "nav-badge " + (STATE.report.alerts_total ? "" : "ok");
  document.getElementById("side-state-dir").textContent = STATE.report.state_dir;
  renderOverview();
  renderServers();
  renderAlerts();
  renderManifests();
  renderSandbox();
}

function openDrawer(title, sub, bodyHtml, footHtml){
  document.getElementById("drawer-title").textContent = title;
  document.getElementById("drawer-sub").textContent = sub;
  document.getElementById("drawer-body").innerHTML = bodyHtml;
  document.getElementById("drawer-foot").innerHTML = footHtml;
  document.getElementById("backdrop").classList.add("open");
  document.getElementById("drawer").classList.add("open");
}
function closeDrawer(){
  document.getElementById("backdrop").classList.remove("open");
  document.getElementById("drawer").classList.remove("open");
}
function openPinDrawer(name){
  const p = STATE.pins.find(x => x.server_name === name);
  if(!p) return;
  const diffHtml = (p.diffs||[]).length
    ? `<pre class="codebox">${p.diffs.map(d => {
        const cls = d.change === 'added' ? 'diff-line-add' : (d.change === 'removed' ? 'diff-line-rem' : 'diff-line-mod');
        const sym = d.change === 'added' ? '+' : (d.change === 'removed' ? '-' : '~');
        return `<span class="${cls}">${sym} [${esc(d.category)}] ${esc(d.target)}: ${esc(d.old ?? '')} → ${esc(d.new ?? '')}</span>`;
      }).join('\n')}</pre>`
    : `<div class="pill ok">No startup integrity drift detected</div>`;
  const cmdStr = (p.command || [p.upstream_url || '']).join(' ');
  const approveCli = `python -m sentinel approve --name ${p.server_name} -- ${cmdStr}`;
  openDrawer(
    p.server_name,
    `${p.mode.toUpperCase()} · approved ${p.approved_at || 'n/a'}`,
    `<div><div class="kpi-lbl" style="margin-bottom:6px">Status</div>${diffHtml}</div>
     <div><div class="kpi-lbl" style="margin-bottom:6px">Command / Endpoint</div><pre class="codebox">${esc(cmdStr)}</pre></div>
     <div><div class="kpi-lbl" style="margin-bottom:6px">Tracked Artifacts</div><div class="dim">${p.file_count} pinned file(s) · ${p.tool_count} tool schema(s)</div></div>
     ${p.mode !== 'remote' ? `<div><div class="kpi-lbl" style="margin-bottom:6px">CLI Re-approve</div><pre class="codebox">${esc(approveCli)}</pre></div>` : ''}`,
    `<button class="btn" onclick="copyText(${esc(JSON.stringify(approveCli))},'CLI command copied')">Copy CLI</button>` +
    (p.mode !== 'remote' ? `<button class="btn ${p.clean?'primary':'danger'}" onclick="approve(${esc(JSON.stringify(p.server_name))});closeDrawer()">${p.clean?'Re-pin':'Approve Drift'}</button>` : '')
  );
}
function openAlertDrawer(idx){
  const a = (STATE.report.recent_alerts || []).slice().reverse()[idx];
  if(!a) return;
  openDrawer(
    a.event,
    `${a.server} · ${a.ts}`,
    `<div><span class="pill ${a.blocked?'bad':'warn'}">${a.blocked?'BLOCKED BEFORE EGRESS':'WARNING'}</span></div>
     <div><div class="kpi-lbl" style="margin-bottom:6px">Redacted Detail</div><pre class="codebox">${esc(JSON.stringify(a.detail, null, 2))}</pre></div>`,
    `<button class="btn" onclick="closeDrawer()">Close</button>`
  );
}
function openFilteredAlert(idx){
  const a = FILTERED_ALERTS[idx];
  if(!a) return;
  openDrawer(
    a.event,
    `${a.server} · ${a.ts}`,
    `<div><span class="pill ${a.blocked?'bad':'warn'}">${a.blocked?'BLOCKED BEFORE EGRESS':'WARNING'}</span></div>
     <div><div class="kpi-lbl" style="margin-bottom:6px">Redacted Detail</div><pre class="codebox">${esc(JSON.stringify(a.detail, null, 2))}</pre></div>`,
    `<button class="btn" onclick="closeDrawer()">Close</button>`
  );
}

async function loadState(manual=false){
  try {
    const r = await fetch("/api/state", {cache: "no-store"});
    if(!r.ok) throw new Error("HTTP " + r.status);
    STATE = await r.json();
    renderAll();
    if(manual) toast("Dashboard refreshed");
  } catch(e){
    toast("Failed to load state: " + e.message, true);
  }
}
async function approve(name){
  const r = await fetch("/api/approve", {
    method: "POST",
    headers: {"Content-Type": "application/json", "X-Sentinel-CSRF": CSRF},
    body: JSON.stringify({name})
  });
  const d = await r.json();
  if(!r.ok){ toast("Approve failed: " + (d.error || r.status), true); return; }
  toast(`Approved '${name}' (${d.changes} change(s) pinned)`);
  await loadState(false);
}

try {
  const saved = localStorage.getItem("sentinel-theme");
  if(saved === "light" || saved === "dark") document.documentElement.setAttribute("data-theme", saved);
} catch(e){}
document.addEventListener("keydown", e => {
  if(e.key === "Escape") closeDrawer();
  if((e.key === "r" || e.key === "R") && document.activeElement.tagName !== "INPUT") loadState(true);
});
loadState(false);
startAuto();
</script>
</body>
</html>
"""


class ApprovalDashboardServer:
    """Loopback-only HTTP server exposing redacted flight state and CSRF-protected pin approval."""

    def __init__(self, state_dir: Path, listen_host: str = "127.0.0.1", listen_port: int = 0) -> None:
        self.state_dir = state_dir
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.csrf_token = secrets.token_urlsafe(24)
        self.pin_store = PinStore(state_dir)
        self._server: socketserver.ThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = listen_port

    @property
    def url(self) -> str:
        return f"http://{self.listen_host}:{self.port}"

    def build_state_payload(self) -> dict[str, Any]:
        pins_view: list[dict[str, Any]] = []
        for pin in self.pin_store.list_all():
            name = str(pin.get("server_name", ""))
            is_remote = pin.get("mode") == "remote"
            diffs: list[dict[str, Any]] = []
            if not is_remote and pin.get("command"):
                actual, _ = build_startup_snapshot(
                    name,
                    pin.get("command") or [],
                    cwd=Path(pin.get("working_dir") or Path.cwd()),
                    watch_paths=pin.get("watch_paths") or [],
                    extra_env_names=pin.get("pinned_env_extra") or [],
                )
                actual["env_var_names"] = pin.get("env_var_names")  # the dashboard's own variables are not the server's
                diffs = diff_startup_pins(pin, actual)
            tools_val = pin.get("tools")
            pins_view.append(
                {
                    "server_name": name,
                    "mode": "remote" if is_remote else "stdio",
                    "approved_at": pin.get("approved_at"),
                    "command": pin.get("command"),
                    "upstream_url": pin.get("upstream_url"),
                    "file_count": len(pin.get("tracked_files") or {}),
                    "tool_count": len(tools_val) if isinstance(tools_val, dict) else 0,
                    "clean": len(diffs) == 0,
                    "diffs": diffs,
                }
            )
        sb = detect_sandbox_status("auto")
        return {
            "report": build_report(self.state_dir),
            "pins": pins_view,
            "sandbox": {
                "os": sb.os_name,
                "backend": sb.backend,
                "available": sb.available,
                "fs_isolation": sb.fs_isolation,
                "net_isolation": sb.net_isolation,
                "notes": sb.notes,
            },
            "manifests": [
                {
                    "name": m.name,
                    "description": m.description,
                    "allow_hosts": list(m.egress.allow_hosts),
                    "env_allow_names": list(m.env.allow_names) if m.env.allow_names is not None else None,
                    "readonly_sql": m.invariants.readonly_sql,
                    "broker_count": len(m.broker_rules),
                }
                for m in list_builtin_manifests()
            ],
        }

    def approve_server(self, name: str) -> tuple[bool, dict[str, Any]]:
        existing = self.pin_store.load(name)
        if existing is None:
            return False, {"error": f"pin not found: {name}"}
        if existing.get("mode") == "remote":
            return False, {"error": "remote pins are re-approved by deleting or updating the pin file"}
        snapshot, _ = build_startup_snapshot(
            name,
            existing.get("command") or [],
            cwd=Path(existing.get("working_dir") or Path.cwd()),
            watch_paths=existing.get("watch_paths") or [],
            extra_env_names=existing.get("pinned_env_extra") or [],
        )
        snapshot["env_var_names"] = existing.get("env_var_names")
        diffs = diff_startup_pins(existing, snapshot)
        if not diffs:
            snapshot["tools"] = existing.get("tools")
        path = self.pin_store.save(name, snapshot)
        FlightRecorder(name, self.state_dir).record(
            "pin_approved",
            source="dashboard_ui",
            pin_path=str(path),
            tracked_file_count=len(snapshot["tracked_files"]),
        )
        return True, {"approved": name, "changes": len(diffs)}

    def start(self) -> None:
        owner = self
        rendered_html = DASHBOARD_HTML.replace("__CSRF_TOKEN__", self.csrf_token).encode("utf-8")

        class Handler(http.server.BaseHTTPRequestHandler):
            def _send_json(self, status: int, obj: dict[str, Any]) -> None:
                raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)

            def _refuse_foreign(self) -> bool:
                if is_local_request(self.headers, owner.listen_host):
                    return False
                self._send_json(403, {"error": "request does not come from this machine's dashboard"})
                return True

            def do_GET(self) -> None:  # noqa: N802
                if self._refuse_foreign():
                    return
                if self.path == "/" or self.path == "/index.html":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(rendered_html)))
                    self.send_header("X-Frame-Options", "DENY")
                    self.end_headers()
                    self.wfile.write(rendered_html)
                    return
                if self.path == "/api/state":
                    self._send_json(200, owner.build_state_payload())
                    return
                self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                if self._refuse_foreign():
                    return
                if self.path != "/api/approve":
                    self._send_json(404, {"error": "not found"})
                    return
                token = self.headers.get("X-Sentinel-CSRF", "")
                if not secrets.compare_digest(token, owner.csrf_token):
                    self._send_json(403, {"error": "invalid or missing CSRF token"})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                try:
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                    name = str(payload.get("name", "")).strip()
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"error": "invalid JSON body"})
                    return
                if not name:
                    self._send_json(400, {"error": "missing server name"})
                    return
                ok, result = owner.approve_server(name)
                self._send_json(200 if ok else 404, result)

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        self._server = socketserver.ThreadingTCPServer((self.listen_host, self.listen_port), Handler)
        self._server.daemon_threads = True
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, name="sentinel-ui", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except OSError:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
