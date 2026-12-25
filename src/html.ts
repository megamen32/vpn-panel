export function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function sidebarHtml(currentPath: string): string {
  const isActive = (path: string) => currentPath === path ? 'active' : '';
  
  return `
  <aside class="sidebar" aria-label="Main navigation">
    <div class="sidebar-header">
      <h1>BezVPN</h1>
      <p>Admin panel</p>
    </div>
    <nav class="sidebar-nav">
      <div class="sidebar-section">
        <div class="sidebar-section-title">Workspace</div>
        <a href="/admin" class="sidebar-link ${isActive('/admin')}">
          <span>Administration</span>
        </a>
        <a href="/admin/tests" class="sidebar-link ${isActive('/admin/tests')}">
          <span>Tests</span>
        </a>
        <a href="/admin/vps" class="sidebar-link ${isActive('/admin/vps')}">
          <span>Servers</span>
        </a>
        <a href="/admin/devices" class="sidebar-link ${isActive('/admin/devices')}">
          <span>BezVPN versions</span>
        </a>
        <a href="/install" class="sidebar-link">
          <span>Download BezVPN</span>
        </a>
      </div>
      <div class="sidebar-section">
      <div class="sidebar-section-title">Сеть</div>
        <a href="/admin/network" class="sidebar-link ${isActive('/admin/network')}" title="Что где работает в домашней сети и как идёт трафик">
          <span>Карта сети</span>
        </a>
        <a href="/admin/smart-dns" class="sidebar-link ${isActive('/admin/smart-dns')}">
          <span>Smart DNS</span>
        </a>
        <a href="/admin/router/desync" class="sidebar-link ${isActive('/admin/router/desync')}" title="Live control of the router DPI desync and its protected address list">
          <span>DPI desync</span>
        </a>
        <a href="/admin/tests#current-endpoints" class="sidebar-link ${isActive('/admin/tests')}" title="Current endpoint state and check history">
          <span>Endpoints</span>
        </a>
      </div>
      <div class="sidebar-section">
        <div class="sidebar-section-title">Session</div>
        <form method="post" action="/api/logout" style="margin:0">
          <button type="submit" class="sidebar-link" style="width:100%;border:none;background:none;cursor:pointer">
            <span>Log out</span>
          </button>
        </form>
      </div>
    </nav>
  </aside>`;
}

export function adminLayout(currentPath: string, content: string, mainClass = ""): string {
  return `<div class="app-layout" id="admin-layout">
    ${sidebarHtml(currentPath)}
    <main class="main-content ${mainClass}">${content}</main>
    <button class="sidebar-toggle" type="button" aria-label="Show or hide the menu" title="Show or hide the menu" onclick="toggleSidebar()">\u2630</button>
  </div>
  <script>
    function toggleSidebar() {
      const layout = document.getElementById('admin-layout');
      if (window.matchMedia('(max-width: 768px)').matches) {
        layout.classList.toggle('sidebar-mobile-open');
        return;
      }
      layout.classList.toggle('sidebar-collapsed');
      localStorage.setItem('sidebar-collapsed', layout.classList.contains('sidebar-collapsed'));
    }
    document.addEventListener('DOMContentLoaded', () => {
      const layout = document.getElementById('admin-layout');
      if (!window.matchMedia('(max-width: 768px)').matches && localStorage.getItem('sidebar-collapsed') === 'true') {
        layout.classList.add('sidebar-collapsed');
      }
    });
  </script>`;
}

export function page(title: string, body: string): string {
  return `<!doctype html>
<html lang="ru">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
:root {
  color-scheme: dark;
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", Roboto, sans-serif;
  --font-mono: "SF Mono", "Fira Code", ui-monospace, Menlo, Consolas, monospace;
  --bg: #0c0e14;
  --bg-surface: #141722;
  --bg-elevated: #1c2030;
  --bg-hover: #252a3a;
  --border: #2a2f42;
  --border-light: #1f2435;
  --primary: #6366f1;
  --primary-hover: #818cf8;
  --primary-bg: rgba(99,102,241,.12);
  --success: #22c55e;
  --success-bg: rgba(34,197,94,.12);
  --error: #ef4444;
  --error-bg: rgba(239,68,68,.12);
  --warning: #f59e0b;
  --warning-bg: rgba(245,158,11,.12);
  --info: #3b82f6;
  --info-bg: rgba(59,130,246,.12);
  --text: #e2e8f0;
  --text-secondary: #94a3b8;
  --text-muted: #64748b;
  --radius: 12px;
  --radius-lg: 16px;
  --radius-sm: 8px;
  --shadow: 0 4px 24px rgba(0,0,0,.25);
  --shadow-sm: 0 2px 8px rgba(0,0,0,.15);
}

* { box-sizing: border-box; margin: 0; padding: 0; }
html, body { width: 100%; max-width: 100%; overflow-x: clip; }

body {
  font-family: var(--font-sans);
  background: var(--bg);
  color: var(--text);
  line-height: 1.6;
  min-height: 100vh;
}

a { color: var(--primary-hover); text-decoration: none; }
a:hover { text-decoration: underline; }

/* ── Layout ── */
.shell { max-width: 1280px; margin: 0 auto; padding: 24px 32px 64px; }

/* ── Sidebar Layout ── */
.app-layout {
  display: flex;
  width: 100%;
  min-width: 0;
  min-height: 100vh;
}
.sidebar {
  width: 260px;
  max-width: calc(100vw - 24px);
  background: var(--bg-surface);
  border-right: 1px solid var(--border);
  padding: 24px 0;
  position: fixed;
  top: 0;
  left: 0;
  height: 100vh;
  overflow-y: auto;
  z-index: 100;
  transition: transform 0.3s ease;
}
.app-layout.sidebar-collapsed .sidebar {
  transform: translateX(-260px);
}
.sidebar-header {
  padding: 0 20px 20px 20px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 16px;
}
.sidebar-header h1 {
  font-size: 20px;
  font-weight: 700;
  color: var(--text);
  margin-bottom: 4px;
}
.sidebar-header p {
  font-size: 12px;
  color: var(--text-muted);
}
.sidebar-nav {
  padding: 0 12px;
}
.sidebar-section {
  margin-bottom: 24px;
}
.sidebar-section-title {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  padding: 0 8px 8px 8px;
}
.sidebar-link {
  display: flex;
  min-width: 0;
  align-items: center;
  gap: 10px;
  padding: 10px 12px;
  border-radius: var(--radius-sm);
  color: var(--text-secondary);
  text-decoration: none;
  font-size: 14px;
  font-weight: 500;
  transition: all 0.15s;
  margin-bottom: 2px;
  overflow-wrap: anywhere;
}
.sidebar-link:hover {
  background: var(--bg-elevated);
  color: var(--text);
  text-decoration: none;
}
.sidebar-link.active {
  background: var(--primary-bg);
  color: var(--primary-hover);
}
.sidebar-toggle {
  position: fixed;
  top: 20px;
  left: 276px;
  z-index: 101;
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 8px 12px;
  cursor: pointer;
  color: var(--text);
  font-size: 18px;
  transition: all 0.15s;
  display: grid;
  place-items: center;
}
.sidebar-toggle:hover {
  background: var(--bg-elevated);
}
.app-layout.sidebar-collapsed .sidebar-toggle {
  left: 20px;
}
.main-content {
  flex: 1 1 auto;
  min-width: 0;
  width: calc(100% - 260px);
  max-width: calc(100% - 260px);
  margin-left: 260px;
  padding: 24px 32px 64px;
  transition: margin-left 0.3s ease, width 0.3s ease, max-width 0.3s ease;
}
.app-layout.sidebar-collapsed .main-content {
  width: 100%;
  max-width: 100%;
  margin-left: 0;
}
@media (max-width: 768px) {
  .sidebar {
    transform: translateX(-260px);
  }
  .app-layout.sidebar-mobile-open .sidebar {
    transform: translateX(0);
  }
  .main-content {
    width: 100%;
    max-width: 100%;
    margin-left: 0;
    padding-left: 20px;
    padding-right: 20px;
  }
  .sidebar-toggle { left: 20px; }
}

/* ── Header / Nav ── */
.nav {
  display: flex; align-items: center; justify-content: space-between;
  padding: 16px 0; margin-bottom: 32px;
  border-bottom: 1px solid var(--border);
}
.nav-brand { display: flex; align-items: center; gap: 12px; }
.nav-brand h1 {
  font-size: 22px; font-weight: 700; letter-spacing: -.02em; color: var(--text);
}
.nav-badge {
  display: inline-flex; align-items: center; gap: 5px;
  font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: .06em;
  padding: 3px 10px; border-radius: 20px;
}
.nav-badge.admin { background: var(--primary-bg); color: var(--primary-hover); }
.nav-badge.user { background: var(--success-bg); color: var(--success); }
.nav-actions { display: flex; align-items: center; gap: 10px; }

/* ── Page header ── */
.page-header {
  margin-bottom: 28px;
}
.page-header h2 {
  font-size: 28px; font-weight: 700; letter-spacing: -.03em; margin-bottom: 4px;
}
.page-header p { color: var(--text-secondary); font-size: 14px; }

/* ── Stats row ── */
.stats-row {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 12px; margin-bottom: 28px;
}
.stat-card {
  background: var(--bg-surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 16px 18px;
}
.stat-card .stat-label { font-size: 12px; color: var(--text-muted); text-transform: uppercase; letter-spacing: .05em; margin-bottom: 4px; }
.stat-card .stat-value { font-size: 26px; font-weight: 700; }
.stat-card .stat-value.green { color: var(--success); }
.stat-card .stat-value.red { color: var(--error); }
.stat-card .stat-value.blue { color: var(--info); }
.stat-card .stat-value.purple { color: var(--primary-hover); }

/* ── Cards ── */
.card {
  min-width: 0;
  max-width: 100%;
  background: var(--bg-surface); border: 1px solid var(--border);
  border-radius: var(--radius-lg); padding: 20px; margin-bottom: 16px;
}
.card-header {
  display: flex;
  min-width: 0; align-items: center; justify-content: space-between;
  margin-bottom: 16px; padding-bottom: 14px; border-bottom: 1px solid var(--border);
}
.card-header h3 { font-size: 16px; font-weight: 600; }

/* ── Buttons ── */
.btn {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 8px 16px; border-radius: var(--radius-sm);
  font-size: 13px; font-weight: 500; cursor: pointer;
  border: 1px solid transparent; transition: all .15s;
  text-decoration: none; white-space: nowrap;
}
.btn:hover { text-decoration: none; }
.btn-primary { background: var(--primary); color: #fff; border-color: var(--primary); }
.btn-primary:hover { background: var(--primary-hover); }
.btn-secondary { background: var(--bg-elevated); color: var(--text); border-color: var(--border); }
.btn-secondary:hover { background: var(--bg-hover); border-color: var(--text-muted); }
.btn-danger { background: var(--error); color: #fff; }
.btn-danger:hover { opacity: .85; }
.btn-success { background: var(--success); color: #fff; }
.btn-success:hover { opacity: .85; }
.btn-sm { padding: 5px 10px; font-size: 12px; }
.btn-ghost {
  background: transparent; color: var(--text-secondary);
  border: 1px solid var(--border);
}
.btn-ghost:hover { background: var(--bg-elevated); color: var(--text); }
.btn:disabled, .btn[aria-disabled="true"] {
  background: var(--bg-elevated); color: var(--text-muted); border-color: var(--border);
  box-shadow: none; cursor: not-allowed; opacity: .8;
}
.btn:disabled:hover, .btn[aria-disabled="true"]:hover {
  background: var(--bg-elevated); color: var(--text-muted); border-color: var(--border);
}

/* ── Form elements ── */
.form-group { margin-bottom: 14px; }
.form-group label {
  display: block; font-size: 12px; font-weight: 500;
  color: var(--text-secondary); margin-bottom: 5px;
}
.input, select {
  width: 100%;
  max-width: 100%;
  min-width: 0; padding: 9px 12px; font-size: 14px;
  background: var(--bg-elevated); border: 1px solid var(--border);
  border-radius: var(--radius-sm); color: var(--text);
  font-family: inherit; transition: border-color .15s;
}
.input:focus, select:focus { outline: none; border-color: var(--primary); }
.input::placeholder { color: var(--text-muted); }

/* ── Tags / Badges ── */
.tag {
  display: inline-flex; align-items: center; gap: 4px;
  padding: 2px 8px; border-radius: 20px;
  font-size: 11px; font-weight: 600;
}
.tag-success { background: var(--success-bg); color: var(--success); }
.tag-error { background: var(--error-bg); color: var(--error); }
.tag-warning { background: var(--warning-bg); color: var(--warning); }
.tag-info { background: var(--info-bg); color: var(--info); }
.tag-neutral { background: var(--bg-elevated); color: var(--text-secondary); }

/* ── Toggle switch ── */
.toggle-group {
  display: inline-flex; border-radius: var(--radius-sm);
  border: 1px solid var(--border); overflow: hidden;
}
.toggle-btn {
  padding: 6px 14px; font-size: 12px; font-weight: 500;
  cursor: pointer; border: none; background: var(--bg-elevated);
  color: var(--text-secondary); transition: all .15s;
}
.toggle-btn.active {
  background: var(--primary); color: #fff;
}
.toggle-btn:hover:not(.active) { background: var(--bg-hover); }

/* ── Endpoint health grid ── */
.health-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: 10px;
}
.health-card {
  background: var(--bg-elevated); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 14px 16px;
  display: flex; flex-direction: column; gap: 8px;
}
.health-card-header {
  display: flex; align-items: center; justify-content: space-between;
}
.health-card-title {
  font-size: 13px; font-weight: 600; display: flex; align-items: center; gap: 6px;
}
.health-status-dot {
  width: 8px; height: 8px; border-radius: 50%;
  display: inline-block; flex-shrink: 0;
}
.health-status-dot.alive { background: var(--success); box-shadow: 0 0 6px rgba(34,197,94,.5); }
.health-status-dot.dead { background: var(--error); box-shadow: 0 0 6px rgba(239,68,68,.5); }
.health-status-dot.unknown { background: var(--text-muted); }
.health-metrics {
  display: flex; gap: 16px; font-size: 12px; color: var(--text-secondary);
}
.health-metric { display: flex; align-items: center; gap: 4px; }
.health-metric .value { color: var(--text); font-weight: 600; }
.health-sites {
  display: flex; flex-wrap: wrap; gap: 4px;
}
.health-site {
  font-size: 10px; padding: 1px 6px; border-radius: 10px;
}
.health-site.ok { background: var(--success-bg); color: var(--success); }
.health-site.fail { background: var(--error-bg); color: var(--error); }

/* ── Users table ── */
.users-list { display: flex; flex-direction: column; gap: 8px; }
.user-row {
  display: flex; align-items: center; justify-content: space-between;
  padding: 12px 16px; background: var(--bg-elevated);
  border: 1px solid var(--border); border-radius: var(--radius);
  gap: 12px; flex-wrap: wrap;
}
.user-info {
  display: flex; align-items: center; gap: 12px; min-width: 0;
}
.user-avatar {
  width: 36px; height: 36px; border-radius: 50%;
  background: var(--primary-bg); color: var(--primary-hover);
  display: flex; align-items: center; justify-content: center;
  font-weight: 700; font-size: 14px; flex-shrink: 0;
}
.user-name { font-weight: 600; font-size: 14px; }
.user-login { font-size: 12px; color: var(--text-muted); }
.user-meta {
  display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
}
.user-actions {
  display: flex; align-items: center; gap: 6px; flex-shrink: 0;
}
/* The status line must never break: a card that wraps "Active" onto a second
   line makes the whole list look ragged. */
.user-status {
  display: inline-flex; align-items: center; gap: 6px;
  flex: 0 0 auto; white-space: nowrap;
}
.user-endpoints { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }

/* ── Dashboard metric hints ── */
.stat-hint { font-size: 11px; color: var(--text-muted); margin-top: 4px; line-height: 1.4; }
.stat-hint-link { color: var(--primary-hover); font-weight: 600; }
/* A tile that leads somewhere says so and looks clickable. */
.stat-card-link { display: block; text-decoration: none; color: inherit; cursor: pointer; }
.stat-card-link:hover { border-color: var(--primary-hover); }

/* ── Unsaved changes hint (client card) ── */
.unsaved-hint {
  display: flex; align-items: flex-start; gap: 8px;
  margin: 0 0 12px; padding: 10px 12px;
  border: 1px solid var(--warning); border-radius: var(--radius-sm);
  background: var(--warning-bg); color: var(--text);
  font-size: 12px; line-height: 1.5;
}
.unsaved-hint[hidden] { display: none; }
.unsaved-hint strong { color: var(--warning); }

/* ── Danger zone (client card) ── */
.danger-zone { border-color: var(--error); }
.danger-note { font-size: 12px; color: var(--text-secondary); margin-bottom: 12px; line-height: 1.6; }
/* Every destructive button keeps the consequence next to it — the modal
   confirmation is the second step, not the only warning. */
.danger-actions { display: flex; flex-direction: column; gap: 10px; }
.danger-action {
  display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
  padding: 10px 12px; border: 1px solid var(--border); border-radius: var(--radius-sm);
  background: var(--bg-elevated);
}
.danger-action-note { flex: 1; min-width: 180px; font-size: 11px; color: var(--text-secondary); line-height: 1.5; }

/* ── VPS fleet summary ── */
.fleet-rows { display: flex; flex-direction: column; gap: 8px; }
.fleet-row {
  display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  padding: 10px 12px; border: 1px solid var(--border); border-radius: var(--radius-sm);
  background: var(--bg-elevated); font-size: 13px;
}
.fleet-row.is-active { border-color: var(--primary); }
.fleet-id { display: flex; align-items: center; gap: 8px; min-width: 0; flex-wrap: wrap; }
.fleet-name { font-weight: 600; }
.fleet-host {
  color: var(--text-muted); font-size: 11px;
  font-family: "SF Mono", "Fira Code", ui-monospace, Menlo, monospace;
}
.fleet-tags { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.fleet-checked { color: var(--text-muted); font-size: 11px; white-space: nowrap; }
.fleet-note { color: var(--text-muted); font-size: 11px; }

/* ── Destructive server action (kept apart from the harmless buttons) ── */
.vps-danger-row {
  display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  margin-top: 14px; padding: 12px 14px;
  border: 1px solid var(--error); border-radius: var(--radius-sm);
  background: var(--error-bg);
}
.vps-danger-note { color: var(--text-secondary); font-size: 12px; line-height: 1.5; }
.vps-action-hint { color: var(--text-muted); font-size: 11px; line-height: 1.5; }

/* ── Test center status bar ── */
.test-status-bar {
  display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap;
  border: 1px solid var(--border); border-radius: var(--radius-lg);
  background: var(--bg-surface); padding: 14px 18px; margin-bottom: 18px;
}
.test-status-verdict { display: inline-flex; align-items: center; gap: 8px; font-size: 15px; font-weight: 700; }
.test-status-verdict::before {
  content: ""; width: 9px; height: 9px; border-radius: 50%;
  background: currentColor; display: inline-block; flex-shrink: 0;
}
.test-status-verdict.ok { color: var(--success); }
.test-status-verdict.fail { color: var(--error); }
.test-status-verdict.none { color: var(--text-muted); }
.test-status-facts { display: flex; align-items: center; gap: 22px; flex-wrap: wrap; }
.test-status-fact { display: flex; flex-direction: column; gap: 2px; }
.test-status-label {
  color: var(--text-muted); font-size: 10px;
  text-transform: uppercase; letter-spacing: .05em;
}
.test-status-value { color: var(--text); font-size: 14px; font-weight: 600; }
.test-status-value.ok { color: var(--success); }
.test-status-value.fail { color: var(--error); }
.test-status-hint { color: var(--text-muted); font-size: 10px; line-height: 1.4; }
.test-status-link { color: var(--primary-hover); font-size: 11px; font-weight: 600; text-decoration: none; }
.test-status-link:hover { text-decoration: underline; }
.test-status-legend {
  flex-basis: 100%; margin: 0;
  color: var(--text-muted); font-size: 11px; line-height: 1.5;
}

/* Test tiles coloured by the last known result. The selectors carry two
   classes so they win over the dashboard's own ".test-target-option" rule. */
.test-target-option.test-tile-ok { border-color: rgba(34,197,94,.45); background: var(--success-bg); }
.test-target-option.test-tile-fail { border-color: rgba(239,68,68,.5); background: var(--error-bg); }
.test-target-option.test-tile-unknown { border-color: var(--border); background: var(--bg-elevated); }
.test-target-option .test-tile-state {
  display: block; margin-top: 4px; font-size: 10px; font-weight: 700;
  letter-spacing: .04em; text-transform: uppercase;
}
.test-target-option.test-tile-ok .test-tile-state { color: var(--success); }
.test-target-option.test-tile-fail .test-tile-state { color: var(--error); }
.test-target-option.test-tile-unknown .test-tile-state { color: var(--text-muted); }
.test-target-option .test-tile-detail {
  display: block; margin-top: 3px; font-size: 10px; line-height: 1.4; color: var(--text-secondary);
}
.test-target-option .test-tile-time {
  display: block; margin-top: 2px; font-size: 10px; color: var(--text-muted);
}

/* ── Endpoint checkboxes ── */
.endpoint-checks {
  display: flex; flex-direction: column; gap: 6px;
}
.endpoint-check {
  display: flex; align-items: center; gap: 10px;
  padding: 8px 12px; background: var(--bg-elevated);
  border: 1px solid var(--border); border-radius: var(--radius-sm);
  font-size: 13px;
}
.endpoint-check input[type="checkbox"] {
  width: 16px; height: 16px; accent-color: var(--primary);
}

/* ── Toggle switch (iOS-style) ── */
.switch {
  position: relative; display: inline-block;
  width: 40px; height: 22px; flex-shrink: 0;
}
.switch input { opacity: 0; width: 0; height: 0; }
.switch-slider {
  position: absolute; cursor: pointer; inset: 0;
  background: var(--border); border-radius: 22px;
  transition: background .2s;
}
.switch-slider::before {
  content: ""; position: absolute; width: 16px; height: 16px;
  left: 3px; bottom: 3px; background: #fff;
  border-radius: 50%; transition: transform .2s;
}
.switch input:checked + .switch-slider { background: var(--primary); }
.switch input:checked + .switch-slider::before { transform: translateX(18px); }

/* ── Happ settings ── */
.happ-setting-row {
  display: flex; align-items: center; gap: 10px;
  padding: 8px 0; border-bottom: 1px solid var(--border-light);
}
.happ-setting-row:last-child { border-bottom: none; }
.happ-select {
  width: auto; padding: 4px 8px; font-size: 12px;
  background: var(--bg-elevated); color: var(--text);
  border: 1px solid var(--border); border-radius: var(--radius-sm);
  outline: none; cursor: pointer;
}
.happ-select:focus { border-color: var(--primary); }
.happ-input {
  padding: 4px 8px !important; font-size: 12px !important;
  max-width: 160px;
}

/* ── Link slots ── */
.link-list { display: flex; flex-direction: column; gap: 8px; }
.link-item {
  padding: 12px 14px; background: var(--bg-elevated);
  border: 1px solid var(--border); border-radius: var(--radius-sm);
}
.link-item-header {
  display: flex; align-items: center; justify-content: space-between;
  margin-bottom: 6px;
}
.link-item-label { font-size: 13px; font-weight: 600; }
.link-item-url {
  font-family: "SF Mono", "Fira Code", ui-monospace, Menlo, monospace;
  font-size: 12px; color: var(--text-secondary);
  background: var(--bg); padding: 6px 8px;
  border-radius: 6px; word-break: break-all;
  margin-bottom: 8px;
}
.link-item-actions { display: flex; gap: 6px; }

/* ── Subscription box ── */
.sub-box {
  background: var(--bg-elevated); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 16px;
}
.sub-url {
  font-family: "SF Mono", "Fira Code", ui-monospace, Menlo, monospace;
  font-size: 12px; color: var(--text-secondary);
  background: var(--bg); padding: 10px 12px;
  /* Break on the URL separators first: a token split in the middle is not
     readable, and the operator copies this string by hand. */
  border-radius: var(--radius-sm);
  word-break: normal; overflow-wrap: anywhere; line-height: 1.6;
  margin: 10px 0;
}
.sub-actions { display: flex; gap: 8px; flex-wrap: wrap; }

/* ── Login ── */
.login-wrapper {
  display: flex; align-items: center; justify-content: center;
  min-height: 100vh; padding: 24px;
}
.login-card {
  width: 100%; max-width: 400px;
  background: var(--bg-surface); border: 1px solid var(--border);
  border-radius: var(--radius-lg); padding: 32px;
  box-shadow: var(--shadow);
}
.login-card h1 {
  font-size: 24px; font-weight: 700; margin-bottom: 8px;
  text-align: center;
}
.login-card .login-sub {
  text-align: center; color: var(--text-secondary);
  font-size: 14px; margin-bottom: 24px;
}
.login-card form { display: flex; flex-direction: column; gap: 14px; }

/* ── Modal ── */
.modal-overlay {
  display: none; position: fixed; inset: 0;
  background: rgba(0,0,0,.6); backdrop-filter: blur(4px);
  align-items: center; justify-content: center; z-index: 100;
}
.modal-overlay.open { display: flex; }
.modal-box {
  background: var(--bg-surface); border: 1px solid var(--border);
  border-radius: var(--radius-lg); padding: 24px;
  max-width: 400px; text-align: center; box-shadow: var(--shadow);
}
.modal-box img { display: block; margin: 0 auto 16px; border-radius: var(--radius); }

/* ── Two-column layout ── */
.two-col {
  display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 16px;
}

/* Keep wide content inside the main column; dedicated wrappers may scroll themselves. */
.main-content > *, .card > *, .two-col > *, .stats-row > *, .health-grid > * { min-width: 0; }
.main-content img, .main-content svg, .main-content canvas { max-width: 100%; }

/* Dashboard visual system: rounded glass surfaces, compact signal-first cards. */
.main-content.admin-dashboard { max-width: calc(100% - 260px); margin-left: 260px; margin-right: 0; }
.app-layout.sidebar-collapsed .main-content.admin-dashboard { max-width: 100%; margin-left: 0; }
.dashboard-hero {
  display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 20px; align-items: end;
  margin: 0 0 24px; padding: 28px; border: 1px solid rgba(129,140,248,.26);
  border-radius: 24px; background: radial-gradient(circle at 85% 20%, rgba(99,102,241,.28), transparent 34%),
    linear-gradient(135deg, rgba(30,35,60,.98), rgba(20,23,34,.98)); box-shadow: 0 18px 50px rgba(0,0,0,.18);
}
.dashboard-hero h2 { font-size: clamp(24px, 3vw, 36px); letter-spacing: -.04em; margin-bottom: 6px; }
.dashboard-hero p { color: var(--text-secondary); max-width: 650px; }
.dashboard-hero-status { display: flex; align-items: center; gap: 10px; white-space: nowrap; }
.dashboard-pulse { width: 10px; height: 10px; border-radius: 50%; background: var(--success); box-shadow: 0 0 0 6px rgba(34,197,94,.12); }
.dashboard-pulse.warn { background: var(--warning); box-shadow: 0 0 0 6px rgba(245,158,11,.12); }
.dashboard-pulse.muted { background: var(--text-muted); box-shadow: 0 0 0 6px rgba(100,116,139,.12); }
.dashboard-visual-grid { display: grid; grid-template-columns: minmax(0, 1.3fr) minmax(300px, .7fr); gap: 16px; margin-bottom: 22px; }
.dashboard-visual-card { background: linear-gradient(145deg, rgba(28,32,48,.96), rgba(20,23,34,.98)); border: 1px solid var(--border); border-radius: 20px; padding: 20px; }
.dashboard-visual-card h3 { font-size: 16px; margin: 0; }
.dashboard-visual-card .visual-head { display:flex; justify-content:space-between; gap:12px; align-items:baseline; margin-bottom:16px; }
.visual-subtle { color: var(--text-muted); font-size: 12px; }
.route-map { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; }
.route-node { min-width: 0; padding: 14px; border-radius: 16px; background: rgba(99,102,241,.08); border: 1px solid rgba(129,140,248,.18); }
.route-node.fail { background: rgba(239,68,68,.08); border-color: rgba(239,68,68,.32); }
.route-node.unknown { background: rgba(100,116,139,.08); border-color: rgba(100,116,139,.28); }
.route-node-head { display:flex; align-items:center; gap:8px; min-width:0; }
.route-node-head strong { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.route-dot { width: 8px; height: 8px; flex: 0 0 auto; border-radius: 50%; background: var(--success); }
.route-node.fail .route-dot { background: var(--error); }
.route-node.unknown .route-dot { background: var(--text-muted); }
.route-kind { margin-top: 5px; color: var(--text-muted); font-size: 11px; }
.route-meter { height: 6px; margin-top: 14px; overflow: hidden; border-radius: 999px; background: rgba(148,163,184,.16); }
.route-meter span { display:block; height:100%; border-radius: inherit; background: linear-gradient(90deg, var(--primary), #22c55e); }
.route-node.fail .route-meter span { background: var(--error); }
.route-node.unknown .route-meter span { background: var(--text-muted); }
.route-foot { display:flex; justify-content:space-between; gap:8px; margin-top:8px; color:var(--text-secondary); font-size:12px; }
.route-foot strong { color: var(--text); }
.signal-ring { display:grid; place-items:center; width:132px; height:132px; margin: 4px auto 14px; border-radius:50%; background: conic-gradient(var(--success) var(--signal, 0%), rgba(148,163,184,.14) 0); position:relative; }
.signal-ring::before { content:""; position:absolute; inset:10px; border-radius:50%; background:var(--bg-surface); }
.signal-ring strong, .signal-ring small { position:relative; z-index:1; display:block; text-align:center; }
.signal-ring strong { font-size:28px; letter-spacing:-.05em; }
.signal-ring small { color:var(--text-muted); font-size:11px; }
.signal-caption { text-align:center; color:var(--text-secondary); font-size:13px; }
@media (max-width: 900px) { .dashboard-visual-grid { grid-template-columns: 1fr; } }
@media (max-width: 768px) { .main-content.admin-dashboard { max-width: 100%; margin-left: 0; margin-right: 0; } }
@media (max-width: 640px) { .dashboard-hero { grid-template-columns: 1fr; padding: 22px; } .dashboard-hero-status { justify-self: start; } }
.main-content code { overflow-wrap: anywhere; }


/* ── Routing rules editor ── */
.rules-card { padding: 0; overflow: hidden; }
.rules-header {
  display: flex; align-items: flex-start; justify-content: space-between; gap: 16px;
  padding: 18px 20px 14px; border-bottom: 1px solid var(--border);
}
.rules-header-text { min-width: 0; }
.rules-header h3 { font-size: 17px; font-weight: 650; letter-spacing: -.015em; }
.rules-header-sub { font-size: 12.5px; color: var(--text-secondary); margin-top: 5px; max-width: 78ch; }
.rules-header .tag { flex-shrink: 0; }

.rules-help { border-bottom: 1px solid var(--border); background: var(--bg-elevated); }
.rules-help > summary {
  cursor: pointer; list-style: none; padding: 11px 20px;
  display: flex; align-items: center; gap: 9px;
  font-size: 12.5px; font-weight: 600; color: var(--text-secondary); transition: color .15s;
}
.rules-help > summary::-webkit-details-marker { display: none; }
.rules-help > summary::before {
  content: "?"; display: grid; place-items: center;
  width: 18px; height: 18px; border-radius: 50%;
  background: var(--bg); border: 1px solid var(--border);
  font-size: 11px; font-weight: 700; color: var(--text-muted);
}
.rules-help > summary:hover { color: var(--text); }
.rules-help[open] > summary { color: var(--text); }
.rules-help-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 16px; padding: 2px 20px 18px;
}
.rules-help-block h4 {
  font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .06em;
  color: var(--text-muted); margin-bottom: 7px;
}
.rules-help-block p, .rules-help-block li { font-size: 12.5px; color: var(--text-secondary); line-height: 1.55; }
.rules-help-block p + p { margin-top: 6px; }
.rules-help-block ul { padding-left: 17px; }
.rules-help-block li + li { margin-top: 3px; }
.rules-help-block b { color: var(--text); font-weight: 600; }
.rules-help-block code { color: var(--primary-hover); }

.rules-toolbar {
  display: flex; align-items: center; gap: 12px; flex-wrap: wrap;
  padding: 12px 20px; border-bottom: 1px solid var(--border);
}
.rules-search { flex: 1 1 200px; min-width: 170px; max-width: 340px; }
.rules-search .input { height: 34px; padding: 6px 11px; font-size: 13px; }
.rules-filters { display: flex; gap: 6px; flex-wrap: wrap; }
.rules-filter {
  padding: 5px 12px; font-size: 12px; font-weight: 500; cursor: pointer;
  background: var(--bg-elevated); border: 1px solid var(--border);
  border-radius: 999px; color: var(--text-secondary); transition: all .15s; font-family: inherit;
}
.rules-filter:hover { background: var(--bg-hover); color: var(--text); }
.rules-filter.is-active { background: var(--primary-bg); border-color: var(--primary); color: var(--primary-hover); }
.rules-count { margin-left: auto; font-size: 12px; color: var(--text-muted); font-variant-numeric: tabular-nums; white-space: nowrap; }
.rules-verdict {
  margin: 0; padding: 9px 20px; font-size: 12.5px;
  color: var(--primary-hover); background: var(--primary-bg);
  border-bottom: 1px solid var(--border);
}

.rules-list {
  --rule-columns: 34px minmax(230px, 380px) 112px 128px minmax(210px, 1fr) 62px;
  position: relative;
  max-height: min(62vh, 680px); overflow-y: auto; overflow-x: auto;
}
.rule-head {
  position: sticky; top: 0; z-index: 4;
  display: grid; grid-template-columns: var(--rule-columns); gap: 12px; align-items: center;
  padding: 9px 20px; background: var(--bg-surface); border-bottom: 1px solid var(--border);
  font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: .06em; color: var(--text-muted);
  white-space: nowrap;
}
.rule {
  display: grid; grid-template-columns: var(--rule-columns); gap: 3px 12px; align-items: center;
  padding: 8px 20px; border-bottom: 1px solid var(--border-light);
}
.rule:hover { background: var(--bg-elevated); }
.rule.is-changed { box-shadow: inset 3px 0 0 var(--warning); }
.rule-summary {
  grid-column: 2 / -1; display: flex; align-items: center; gap: 7px; flex-wrap: wrap;
  font-size: 11.5px; line-height: 1.4; color: var(--text-muted);
}
.rule-summary .rule-badge { flex-shrink: 0; }
.rule-num {
  text-align: right; font-size: 11.5px; color: var(--text-muted); font-variant-numeric: tabular-nums;
}
.rule-domain { min-width: 0; }
.rule-domain-box {
  position: relative;
  background: var(--bg-elevated); border: 1px solid var(--border);
  border-radius: var(--radius-sm); transition: border-color .15s;
}
.rule-domain-box:focus-within { border-color: var(--primary); }
.rule-domain-paint {
  position: absolute; inset: 0; padding: 7px 11px;
  font-family: var(--font-mono); font-size: 12px; line-height: 1.5; letter-spacing: -.01em;
  color: var(--text); pointer-events: none; overflow: hidden; white-space: nowrap;
}
.rule-domain-paint mark { background: var(--warning-bg); color: var(--warning); border-radius: 3px; }
.rule-domain-input {
  position: relative;
  font-family: var(--font-mono); font-size: 12px; line-height: 1.5; letter-spacing: -.01em;
  padding: 7px 11px; background: transparent; border: none; border-radius: var(--radius-sm);
}
.rule-domain-input:focus { outline: none; border: none; }
.rule-domain-box.is-searching .rule-domain-input { color: transparent; caret-color: var(--primary-hover); }
.rule.is-locked .rule-domain-box { background: transparent; border-color: transparent; }
.rule.is-locked .rule-domain-input { color: var(--text-muted); }
.rule-badge { font-size: 10px; padding: 1px 8px; border-radius: 999px; letter-spacing: .01em; }
.rule-badge svg { vertical-align: -1px; }
.rule-actions { display: flex; gap: 3px; justify-content: flex-end; }
.rule-action {
  width: 26px; height: 26px; display: grid; place-items: center; cursor: pointer;
  background: transparent; border: 1px solid transparent; border-radius: var(--radius-sm);
  color: var(--text-muted); transition: all .15s;
}
.rule-action svg { display: block; }
.rule-action:hover { background: var(--bg-hover); border-color: var(--border); color: var(--text); }
.rule-action-danger:hover { color: var(--error); border-color: var(--error); }
.rule-action-danger.is-confirm { background: var(--error); border-color: var(--error); color: #fff; }

.rule-select {
  width: 100%; max-width: none; padding: 5px 26px 5px 10px;
  font-size: 12.5px; border-radius: var(--radius-sm);
  background-image: url("data:image/svg+xml;charset=utf-8,%3Csvg xmlns='http://www.w3.org/2000/svg' width='10' height='6' viewBox='0 0 10 6'%3E%3Cpath d='M1 1l4 4 4-4' fill='none' stroke='%2394a3b8' stroke-width='1.5' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E");
  background-repeat: no-repeat; background-position: right 9px center;
  appearance: none; -webkit-appearance: none; cursor: pointer;
}
.rule-select:disabled { opacity: .65; cursor: not-allowed; }
.rule.is-locked .rule-select {
  background: transparent; border-color: transparent; background-image: none;
  padding-left: 0; padding-right: 0; color: var(--text-muted); opacity: 1;
}
.rule-conds { display: flex; flex-wrap: wrap; gap: 5px; }
.chip { position: relative; display: inline-flex; }
.chip input { position: absolute; opacity: 0; width: 0; height: 0; }
.chip span {
  display: inline-block; padding: 3px 10px; font-size: 11.5px; line-height: 1.5;
  border-radius: 999px; border: 1px solid var(--border); background: transparent;
  color: var(--text-secondary); cursor: pointer; white-space: nowrap;
  transition: background .15s, border-color .15s, color .15s; user-select: none;
}
.chip:hover span { border-color: var(--text-muted); color: var(--text); }
.chip input:checked + span {
  background: var(--primary-bg); border-color: var(--primary); color: var(--primary-hover); font-weight: 600;
}
.chip input:checked + span::before { content: "✓"; margin-right: 5px; font-weight: 700; }
.chip input:focus-visible + span { outline: 2px solid var(--primary); outline-offset: 2px; }
.chip input:disabled + span { opacity: .6; cursor: not-allowed; }

.rules-more {
  position: sticky; bottom: 0; margin: 0;
  padding: 11px 20px; text-align: center; font-size: 12px; color: var(--text-muted);
  background: var(--bg-surface); border-top: 1px solid var(--border-light);
}
.rules-empty { padding: 28px 20px; text-align: center; color: var(--text-muted); font-size: 13px; }
.rules-error {
  margin: 0; padding: 10px 20px; font-size: 12.5px; color: var(--error);
  background: var(--error-bg); border-top: 1px solid var(--error);
}
.rules-footer {
  display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  padding: 13px 20px; border-top: 1px solid var(--border); background: var(--bg-surface);
}
.rules-state { display: flex; align-items: center; gap: 9px; font-size: 12.5px; color: var(--text-secondary); }
.rules-state-dot {
  width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0;
  background: var(--success); box-shadow: 0 0 6px rgba(34,197,94,.45);
}
.rules-state-dot.is-dirty { background: var(--warning); box-shadow: 0 0 6px rgba(245,158,11,.5); }
.rules-footer-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
[hidden] { display: none !important; }

/* ── Pre/code ── */
code, pre {
  font-family: "SF Mono", "Fira Code", ui-monospace, Menlo, Consolas, monospace;
  font-size: 12px;
}
pre {
  overflow: auto; white-space: pre-wrap;
  border-radius: var(--radius-sm); background: var(--bg);
  color: var(--text-secondary); padding: 12px;
  border: 1px solid var(--border);
}

/* ── Collapsible ── */
.collapse-trigger {
  cursor: pointer; user-select: none;
  display: flex; align-items: center; gap: 8px;
}
.collapse-trigger .arrow {
  display: inline-block; transition: transform .2s; font-size: 10px; color: var(--text-muted);
}
.collapse-trigger.open .arrow { transform: rotate(90deg); }
.collapse-body { display: none; }
.collapse-body.open { display: block; }

/* ── Animations ── */
@keyframes fadeUp {
  from { opacity: 0; transform: translateY(10px); }
  to { opacity: 1; transform: translateY(0); }
}

/* ── Focus styles ── */
*:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }
.btn:focus-visible { outline-offset: 1px; }

/* ── Scrollbar ── */
::-webkit-scrollbar { width: 8px; height: 8px; }
::-webkit-scrollbar-track { background: var(--bg); }
::-webkit-scrollbar-thumb { background: var(--border); border-radius: 4px; }
::-webkit-scrollbar-thumb:hover { background: var(--text-muted); }

/* ── Responsive ── */
@media (max-width: 768px) {
  .shell { padding: 16px; }
  .two-col { grid-template-columns: 1fr; }
  .health-grid { grid-template-columns: 1fr; }
  .user-row { flex-direction: column; align-items: flex-start; }
  .user-actions { width: 100%; justify-content: flex-end; }
  .stats-row { grid-template-columns: repeat(2, 1fr); }
  .nav { flex-wrap: wrap; gap: 12px; }
}
</style>
<main class="shell">${body}</main>
<script>
async function postJson(url, data) {
  const r = await fetch(url, {method: 'POST', credentials: 'include', headers: {'Content-Type':'application/json'}, body: JSON.stringify(data || {})});
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}
async function patchJson(url, data) {
  const r = await fetch(url, {method: 'PATCH', credentials: 'include', headers: {'Content-Type':'application/json'}, body: JSON.stringify(data || {})});
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}
async function deleteJson(url) {
  const r = await fetch(url, {method: 'DELETE', credentials: 'include'});
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}
function copyText(text) {
  navigator.clipboard.writeText(text).then(() => {
    const el = document.createElement('div');
    el.textContent = 'Copied!';
    el.style.cssText = 'position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:var(--success);color:#fff;padding:8px 20px;border-radius:8px;font-size:13px;font-weight:600;z-index:999;animation:fadeUp .3s';
    document.body.appendChild(el);
    setTimeout(() => el.remove(), 1500);
  });
}
function openQr(token) {
  document.getElementById('qr-img').src = '/sub/' + encodeURIComponent(token) + '/qr';
  document.getElementById('qr-overlay').classList.add('open');
}
function closeQr() {
  document.getElementById('qr-overlay').classList.remove('open');
}
function toggleCollapse(id) {
  const body = document.getElementById(id + '-body');
  const trigger = document.getElementById(id + '-trigger');
  body.classList.toggle('open');
  trigger.classList.toggle('open');
}
function showToast(msg) {
  const el = document.createElement('div');
  el.textContent = msg;
  el.style.cssText = 'position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:var(--success);color:#fff;padding:8px 20px;border-radius:8px;font-size:13px;font-weight:600;z-index:999;animation:fadeUp .3s';
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 2000);
}
</script>`;
}
