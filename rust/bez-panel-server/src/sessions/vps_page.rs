use super::{
    engine_read::{self, Engine},
    vps_io,
};
use axum::{extract::RawQuery, response::Html};
use serde_json::json;

use serde_json::Value;

#[test]
fn vps_page_renderer_parity() {
    use sha2::{Digest, Sha256};
    let cases: Vec<Value> = serde_json::from_str(include_str!("vps_page/fixtures.json")).unwrap();
    for case in cases {
        assert_eq!(
            hex::encode(Sha256::digest(render(&case["input"]))),
            case["sha256"]
        );
    }
}
#[test]
fn sync_button_handles_rejected_requests_without_reloading() {
    let cases: Vec<Value> = serde_json::from_str(include_str!("vps_page/fixtures.json")).unwrap();
    let handler = cases
        .iter()
        .find_map(|case| {
            let html = render(&case["input"]);
            let (_, after) =
                html.split_once("onclick=\"postJson('/api/admin/vps/xray/sync-clients'")?;
            Some(after.split('"').next().unwrap().to_owned())
        })
        .expect("rendered Sync clients button");
    let (success, failure) = handler
        .split_once(".catch(")
        .expect("handle non-2xx rejection");
    assert!(success.contains("location.reload()"));
    assert!(failure.contains("alert('Error: '+e.message)"));
    assert!(!failure.contains("location.reload()"));
}

use bez_panel_server::presentation::{admin_page, html_text as escape};

fn string(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn num(v: &Value) -> f64 {
    v.as_f64().unwrap_or_default()
}
fn fallback<'a>(v: &'a Value, alt: &'a str) -> &'a str {
    v.as_str().filter(|s| !s.is_empty()).unwrap_or(alt)
}
fn running(v: &Value) -> bool {
    v["running"] == true
}
fn indicators(v: &Value) -> (&'static str, &'static str, &'static str) {
    if running(v) {
        ("alive", "tag-success", "Running")
    } else {
        ("dead", "tag-error", "Stopped")
    }
}

fn fleet_html(nodes: &[Value], active: &Value, xray: &Value) -> String {
    if nodes.is_empty() {
        return String::new();
    }
    let row = |v: &Value| {
        let selected = v["id"] == *active;
        let live = selected && !xray.is_null();
        let active_class = if selected { " is-active" } else { "" };
        let active_tag = if selected {
            r###"<span class="tag tag-success">Active</span>"###
        } else {
            r###"<span class="tag tag-neutral">Idle</span>"###
        };
        let status_tag = if live {
            let (_, class, _) = indicators(xray);
            let status = if running(xray) {
                "Xray running"
            } else {
                "Xray stopped"
            };
            format!(r###"<span class="tag {class}">{status}</span>"###)
        } else {
            r###"<span class="tag tag-neutral">Not checked here</span>"###.to_owned()
        };
        let checked = if live {
            "checked just now"
        } else {
            "state is checked on the node's own page"
        };
        let raw = string(&v["host"]);
        let name = escape(fallback(&v["label"], raw));
        let host = escape(raw.trim());
        let host_html = if host.is_empty() {
            r###"<span class="fleet-host" title="The host of this node is not configured">— host not configured</span>"###.to_owned()
        } else {
            format!(r###"<span class="fleet-host" title="Host of the node">{host}</span>"###)
        };
        format!(
            r###"<div class="fleet-row{active_class}">
        <div class="fleet-id">
          <span class="fleet-name">{name}</span>
          {host_html}
        </div>
        <div class="fleet-tags">{active_tag}{status_tag}</div>
        <div class="fleet-checked">{checked}</div>
      </div>"###
        )
    };
    let rows: String = nodes.iter().map(row).collect();
    format!(
        r###"<div class="card" id="vps-fleet">
      <div class="card-header">
        <h3>Fleet</h3>
        <span class="fleet-note">The panel polls one node at a time — only the active node's figures are live; the state of every other node is read on its own page.</span>
      </div>
      <div class="fleet-rows">{rows}</div>
    </div>"###
    )
}

fn selector_html(nodes: &[Value], active: &Value) -> String {
    if nodes.len() < 2 {
        return String::new();
    }
    let row = |v: &Value| {
        let class = if v["id"] == *active {
            "btn-primary"
        } else {
            "btn-ghost"
        };
        let id = escape(string(&v["id"]));
        let name = escape(fallback(&v["label"], string(&v["host"])));
        format!(
            r###"<a class="btn btn-sm {class}" href="/admin/vps?vps={id}" style="text-decoration:none">{name}</a>"###
        )
    };
    let links: String = nodes.iter().map(row).collect();
    format!(
        r###"<div style="display:flex;gap:4px;margin-bottom:16px;padding:8px;background:var(--bg-elevated);border-radius:var(--radius-sm);border:1px solid var(--border)">
        {links}
      </div>"###
    )
}

fn management_html(nodes: &[Value], active: &Value, connected: bool) -> String {
    let row = |v: &Value| {
        let label = escape(string(&v["label"]));
        let id = escape(string(&v["id"]));
        let port = v["port"]
            .as_str()
            .map(escape)
            .unwrap_or_else(|| v["port"].to_string());
        let address = escape(&format!(
            "{}@{}",
            string(&v["username"]),
            string(&v["host"])
        ));
        let switch = if connected && v["id"] == *active {
            r###"<span class="tag tag-success">Active</span>"###.to_owned()
        } else {
            format!(
                r###"<a class="btn btn-secondary btn-sm" href="/admin/vps?vps={id}">Switch</a>"###
            )
        };
        let delete_button = if nodes.len() > 1 {
            format!(
                r###"<button class="btn btn-danger btn-sm" onclick="deleteVps('{id}','{label}')">Delete</button>"###
            )
        } else {
            String::new()
        };
        format!(
            r###"<div class="link-item">
          <div class="link-item-header">
            <div>
              <span class="link-item-label">{label}</span>
              <span style="font-size:12px;color:var(--text-muted);margin-left:8px">{address}:{port}</span>
            </div>
            <div style="display:flex;gap:6px;align-items:center">
              {switch}
              <button class="btn btn-ghost btn-sm" onclick="editVps('{id}')">Edit</button>
              {delete_button}
            </div>
          </div>
        </div>"###
        )
    };
    nodes.iter().map(row).collect()
}

fn bar(percent: f64, base: &str) -> String {
    let width = percent.min(100.);
    let color = if percent > 90. {
        "var(--error)"
    } else if percent > 70. {
        "var(--warning)"
    } else {
        base
    };
    format!(
        r###"<div style="background:var(--bg);border-radius:4px;height:8px;overflow:hidden;margin-top:4px">
    <div style="width:{width}%;background:{color};height:100%;border-radius:4px;transition:width .3s"></div>
  </div>"###
    )
}

// JS toFixed rounds exact halfway cases up. The inputs here are nonnegative.
fn fixed(n: f64, digits: usize) -> String {
    let scale = 10f64.powi(digits as i32);
    let scaled = n * scale;
    if scaled.fract() == 0.5 && n.mul_add(scale, -scaled) == 0. {
        return format!("{:.*}", digits, scaled.ceil() / scale);
    }
    format!("{n:.digits$}")
}
fn system_html(v: &Value, label: &str) -> String {
    let hostname = escape(string(&v["hostname"]));
    let os = escape(string(&v["os"]));
    let suffix = if label != hostname {
        format!(" · {label}")
    } else {
        String::new()
    };
    let seconds = num(&v["uptime_seconds"]) as u64;
    let (days, hours, mins) = (seconds / 86400, seconds / 3600 % 24, seconds / 60 % 60);
    let uptime = if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    };
    let ratio = |n: f64, d: f64| if d > 0. { (n / d * 100.).round() } else { 0. };
    let color = |p: f64| if p > 80. { "red" } else { "green" };
    let count = num(&v["cpu_count"]);
    let model = escape(string(&v["cpu_model"]));
    let cpu = ratio(num(&v["cpu_load_1m"]), count);
    let cpu_class = color(cpu);
    let cpu_bar = bar(cpu, "var(--success)");
    let one = fixed(num(&v["cpu_load_1m"]), 1);
    let five = fixed(num(&v["cpu_load_5m"]), 1);
    let fifteen = fixed(num(&v["cpu_load_15m"]), 1);
    let used = num(&v["mem_used_mb"]);
    let total = num(&v["mem_total_mb"]);
    let mem = ratio(used, total);
    let mem_class = color(mem);
    let mem_bar = bar(mem, "var(--success)");
    let disk = num(&v["disk_use_percent"]);
    let disk_class = if disk > 90. {
        "red"
    } else if disk > 70. {
        ""
    } else {
        "blue"
    };
    let disk_used = num(&v["disk_used_gb"]);
    let disk_total = num(&v["disk_total_gb"]);
    let disk_bar = bar(disk, "var(--info)");
    format!(
        r###"
    <div class="stats-row">
      <div class="stat-card">
        <div class="stat-label">Hostname</div>
        <div class="stat-value" style="font-size:18px">{hostname}</div>
        <div style="font-size:11px;color:var(--text-muted);margin-top:4px">{os}{suffix}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Uptime</div>
        <div class="stat-value blue">{uptime}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">CPU</div>
        <div class="stat-value {cpu_class}">{cpu}%</div>
        <div style="font-size:11px;color:var(--text-muted);margin-top:2px">load average 1m / 5m / 15m: {one} / {five} / {fifteen}</div>
        {cpu_bar}
      </div>
      <div class="stat-card">
        <div class="stat-label">Memory</div>
        <div class="stat-value {mem_class}">{mem}%</div>
        <div style="font-size:11px;color:var(--text-muted);margin-top:2px">{used} / {total} MB</div>
        {mem_bar}
      </div>
      <div class="stat-card">
        <div class="stat-label">Disk</div>
        <div class="stat-value {disk_class}">{disk}%</div>
        <div style="font-size:11px;color:var(--text-muted);margin-top:2px">{disk_used} / {disk_total} GB</div>
        {disk_bar}
      </div>
      <div class="stat-card">
        <div class="stat-label">CPU Model</div>
        <div class="stat-value" style="font-size:13px">{count}x {model}</div>
      </div>
    </div>"###
    )
}

fn xray_html(v: &Value, label: &str) -> String {
    let (dot, class, status) = indicators(v);
    let version = escape(string(&v["version"]));
    let (pid, details, toggle) = if running(v) {
        let number = &v["pid"];
        let memory = v["memory_mb"]
            .as_i64()
            .map_or_else(|| "NaN".to_owned(), |n| n.to_string());
        let uptime = escape(fallback(&v["uptime"], "N/A"));
        let time = escape(fallback(&v["cpu_time"], "N/A"));
        (
            format!(r###"<span class="tag tag-neutral">PID {number}</span>"###),
            format!(
                r###"
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:16px">
        <div style="background:var(--bg-elevated);padding:12px;border-radius:var(--radius-sm);border:1px solid var(--border)">
          <div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.04em;margin-bottom:4px">Version</div>
          <div style="font-size:14px;font-weight:600">{version}</div>
        </div>
        <div style="background:var(--bg-elevated);padding:12px;border-radius:var(--radius-sm);border:1px solid var(--border)">
          <div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.04em;margin-bottom:4px">Memory</div>
          <div style="font-size:14px;font-weight:600">{memory} MB</div>
        </div>
        <div style="background:var(--bg-elevated);padding:12px;border-radius:var(--radius-sm);border:1px solid var(--border)">
          <div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.04em;margin-bottom:4px">Uptime</div>
          <div style="font-size:14px;font-weight:600">{uptime}</div>
        </div>
        <div style="background:var(--bg-elevated);padding:12px;border-radius:var(--radius-sm);border:1px solid var(--border)">
          <div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.04em;margin-bottom:4px">CPU Time</div>
          <div style="font-size:14px;font-weight:600">{time}</div>
        </div>
      </div>"###
            ),
            format!(
                r###"<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <button class="btn btn-primary btn-sm" onclick="postJson('/api/admin/vps/xray/restart'+vpsQ(),{{}}).then(r=>{{if(r.ok){{showToast('Xray restarted')}}else{{alert('Error: '+r.error)}}}}).then(()=>setTimeout(()=>location.reload(),2000))">Restart Xray</button>
        <button class="btn btn-danger btn-sm" data-node="{label}" onclick="if(!confirm('Stop the Xray process on ' + this.dataset.node + '? Every VPN connection through this node drops immediately and the node stops serving traffic until you start Xray again.')) return; postJson('/api/admin/vps/xray/stop'+vpsQ(),{{}}).then(r=>{{if(r.ok){{showToast('Xray stopped')}}else{{alert('Error: '+r.error)}}}}).then(()=>setTimeout(()=>location.reload(),2000))">Stop Xray</button>
        <span class="vps-action-hint">Stop Xray ends the Xray process on {label} — every VPN connection through this node drops immediately.</span>
      </div>"###
            ),
        )
    } else {
        (String::new(),format!(r###"
      <div style="padding:16px;text-align:center;color:var(--text-secondary);font-size:13px;background:var(--bg-elevated);border-radius:var(--radius-sm);border:1px dashed var(--border);margin-bottom:16px">
        Xray is not running. Version {version} is installed.
      </div>"###),r###"<button class="btn btn-primary btn-sm" onclick="postJson('/api/admin/vps/xray/start'+vpsQ(),{}).then(r=>{if(r.ok){showToast('Xray started')}else{alert('Error: '+r.error)}}).then(()=>setTimeout(()=>location.reload(),2000))">Start Xray</button>"###.to_owned())
    };
    format!(
        r###"
    <div class="card">
      <div class="card-header">
        <h3>Xray</h3>
        <div style="display:flex;align-items:center;gap:8px">
          <span class="health-status-dot {dot}"></span>
          <span class="tag {class}">{status}</span>
          {pid}
          <button class="btn btn-ghost btn-sm" onclick="location.reload()" title="Refresh status" style="margin-left:4px;padding:2px 8px;font-size:11px">Refresh</button>
        </div>
      </div>
      {details}
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
        {toggle}
        <div style="width:1px;height:24px;background:var(--border);margin:0 4px"></div>
        <button class="btn btn-secondary btn-sm" onclick="postJson('/api/admin/vps/xray/sync-clients'+vpsQ(),{{}}).then(r=>{{if(!r.ok)throw new Error(r.error||'Xray membership sync failed');showToast('Xray membership synchronized');setTimeout(()=>location.reload(),2000)}}).catch(e=>alert('Error: '+e.message))">Sync clients</button>
        <button class="btn btn-primary btn-sm" data-node="{label}" onclick="deployServer(this)">Deploy All Endpoints</button>
        <button class="btn btn-secondary btn-sm" onclick="checkXrayUpdate()">Check update</button>
        <button class="btn btn-ghost btn-sm" onclick="loadXrayConfig()">Config</button>
        <button class="btn btn-ghost btn-sm" onclick="loadXrayLogs()">Logs</button>
        <button class="btn btn-ghost btn-sm" onclick="loadVpsProcesses()">Processes</button>
        <button class="btn btn-ghost btn-sm" onclick="loadVpsConnections()">Connections</button>
      </div>
      <div class="vps-danger-row">
        <span class="vps-danger-note">Reset stats clears every traffic counter of <strong>{label}</strong>. The numbers cannot be restored.</span>
        <button class="btn btn-danger btn-sm" data-node="{label}" onclick="if(!confirm('Reset the traffic counters on ' + this.dataset.node + '? Every traffic statistic of this node is cleared and cannot be restored.')) return; postJson('/api/admin/vps/xray/reset-stats'+vpsQ(),{{}}).then(r=>showToast(r.ok?'Stats reset':'Error')).then(()=>setTimeout(()=>location.reload(),1000))">Reset stats</button>
      </div>
    </div>

    <div class="card" id="xray-update-card" style="display:none">
      <div class="card-header">
        <h3>Xray Update</h3>
        <button class="btn btn-ghost btn-sm" onclick="document.getElementById('xray-update-card').style.display='none'">Close</button>
      </div>
      <div id="xray-update-content" style="font-size:13px"></div>
    </div>"###
    )
}
fn sing_html(v: &Value) -> String {
    if v.is_null() {
        return String::new();
    }
    let (dot, class, status) = indicators(v);
    let version = escape(string(&v["version"]));
    format!(
        r###"
    <div class="card" id="singbox-card">
      <div class="card-header">
        <h3>sing-box</h3>
        <div style="display:flex;align-items:center;gap:8px">
          <span class="health-status-dot {dot}"></span>
          <span class="tag {class}">{status}</span>
          <span class="tag tag-neutral">{version}</span>
        </div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
        <button class="btn btn-secondary btn-sm" onclick="checkSingBoxUpdate()">Check update</button>
        <button class="btn btn-ghost btn-sm" onclick="loadSingBoxLogs()">Logs</button>
      </div>
    </div>

    <div class="card" id="singbox-update-card" style="display:none">
      <div class="card-header">
        <h3>sing-box Update</h3>
        <button class="btn btn-ghost btn-sm" onclick="document.getElementById('singbox-update-card').style.display='none'">Close</button>
      </div>
      <div id="singbox-update-content" style="font-size:13px"></div>
    </div>

    <div class="card" id="singbox-logs-card" style="display:none">
      <div class="card-header">
        <h3>sing-box Logs</h3>
        <button class="btn btn-ghost btn-sm" onclick="loadSingBoxLogs()">Refresh</button>
      </div>
      <pre id="singbox-logs-content" style="max-height:400px;overflow:auto;font-size:11px;line-height:1.5"></pre>
    </div>"###
    )
}

fn bytes(n: f64) -> String {
    if n < 1024. {
        format!("{n} B")
    } else if n < 1048576. {
        format!("{} KB", fixed(n / 1024., 1))
    } else if n < 1073741824. {
        format!("{} MB", fixed(n / 1048576., 1))
    } else {
        format!("{} GB", fixed(n / 1073741824., 2))
    }
}
fn traffic_html(rows: &[Value], user: bool) -> String {
    let mut visible: Vec<_> = rows.iter().filter(|v| user || v["tag"] != "api").collect();
    let sum = |v: &Value| num(&v["uplink_bytes"]) + num(&v["downlink_bytes"]);
    if user {
        visible.sort_by(|a, b| sum(b).total_cmp(&sum(a)))
    }
    if visible.is_empty() {
        let prefix = if user { "user " } else { "" };
        return format!(
            r#"<div style="color:var(--text-muted);font-size:13px;padding:8px 0">No {prefix}traffic data yet</div>"#
        );
    }
    let row = |v: &Value| {
        let up = bytes(num(&v["uplink_bytes"]));
        let down = bytes(num(&v["downlink_bytes"]));
        let total = bytes(sum(v));
        if user {
            let email = string(&v["email"]);
            let name = escape(email);
            let (class, kind) = match email.trim().to_lowercase().as_str() {
                "" => ("tag-neutral", "Unknown account"),
                n if n.contains("relay") => ("tag-info", "Node"),
                "root" | "admin" | "system" | "service" => ("tag-warning", "System account"),
                _ => ("tag-neutral", "Client"),
            };
            format!(
                r###"<div class="link-item">
        <div class="link-item-header">
          <span class="link-item-label">{name}</span>
          <span class="tag {class}">{kind}</span>
          <span class="tag tag-info">{total}</span>
        </div>
        <div style="display:flex;gap:16px;font-size:12px;color:var(--text-secondary);margin-top:4px">
          <span>⬆ {up}</span>
          <span>⬇ {down}</span>
        </div>
      </div>"###
            )
        } else {
            let name = escape(string(&v["tag"]));
            format!(
                r###"<div class="link-item">
        <div class="link-item-header">
          <span class="link-item-label">{name}</span>
          <span class="tag tag-neutral">{total}</span>
        </div>
        <div style="display:flex;gap:16px;font-size:12px;color:var(--text-secondary);margin-top:4px">
          <span>⬆ {up}</span>
          <span>⬇ {down}</span>
        </div>
      </div>"###
            )
        }
    };
    visible.into_iter().map(row).collect()
}

fn render(input: &Value) -> String {
    let nodes = list(&input["allVpsFull"]);
    let active = &input["activeVpsId"];
    let connected = input["connected"] == true;
    let fleet = fleet_html(nodes, active, &input["xray"]);
    let selector = selector_html(nodes, active);
    let management = management_html(nodes, active, connected);
    let data = serde_json::to_string(nodes).unwrap();
    let body = if !connected {
        let error = escape(fallback(
            &input["error"],
            "Add a VPS server or select one from the list below.",
        ));
        let script = include_str!("vps_page/offline.html");
        let manage = format!(
            r###"
    <div class="card" id="vps-manage-card">
      <div class="card-header">
        <h3>VPS Servers</h3>
        <button class="btn btn-primary btn-sm" onclick="document.getElementById('vps-edit-form').style.display='block';document.getElementById('vps-edit-id').value=''">+ Add VPS</button>
      </div>
      <div id="vps-manage-list">
        {management}
      </div>
      <div id="vps-edit-form" style="display:none;margin-top:16px;padding-top:16px;border-top:1px solid var(--border)">
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
          <div class="form-group">
            <label>Label</label>
            <input class="input" id="vps-label" placeholder="e.g. DE VPS">
          </div>
          <div class="form-group">
            <label>Host</label>
            <input class="input" id="vps-host" placeholder="e.g. vpn.example.com">
          </div>
          <div class="form-group">
            <label>Port</label>
            <input class="input" id="vps-port" type="number" value="22" placeholder="22">
          </div>
          <div class="form-group">
            <label>Username</label>
            <input class="input" id="vps-username" value="root" placeholder="root">
          </div>
          <div class="form-group">
            <label>Password</label>
            <input class="input" id="vps-password" type="password" placeholder="Leave empty if using SSH key">
          </div>
          <div class="form-group">
            <label>Private Key</label>
            <input class="input" id="vps-key" type="password" placeholder="Or paste SSH private key">
          </div>
          <input type="hidden" id="vps-edit-id" value="">
        </div>
        <div style="display:flex;gap:8px;margin-top:12px">
          <button class="btn btn-primary btn-sm" onclick="saveVps()">Save</button>
          <button class="btn btn-ghost btn-sm" onclick="document.getElementById('vps-edit-form').style.display='none'">Cancel</button>
        </div>
      </div>
      <script>
      const vpsData = {data};{script}"###
        );
        format!(
            r###"
      {fleet}
      {selector}
      <div class="card" style="text-align:center;padding:40px">
        <h3 style="margin-bottom:12px">VPS Not Connected</h3>
        <p style="color:var(--text-secondary);max-width:500px;margin:0 auto">{error}</p>
      </div>
      {manage}"###
        )
    } else {
        let sys = &input["system"];
        let label = escape(fallback(&input["vpsLabel"], string(&sys["hostname"])));
        let system = system_html(sys, &label);
        let xray = xray_html(&input["xray"], &label);
        let sing_box = sing_html(&input["singBox"]);
        let traffic = list(&input["inboundTraffic"]);
        let sum = |key: &str| traffic.iter().map(|v| num(&v[key])).fold(0., |a, b| a + b);
        let (u, d) = (sum("uplink_bytes"), sum("downlink_bytes"));
        let (up, down, total) = (bytes(u), bytes(d), bytes(u + d));
        let inbounds = traffic_html(traffic, false);
        let users = traffic_html(list(&input["userTraffic"]), true);
        let empty = if nodes.is_empty() {
            r#"<div style="color:var(--text-muted);font-size:13px;padding:8px 0">No VPS configured. Add one to get started.</div>"#
        } else {
            ""
        };
        let controls = include_str!("vps_page/controls.html");
        let script = include_str!("vps_page/connected.html");
        format!(
            r###"
    <div class="page-header" style="display:flex;align-items:center;justify-content:space-between;gap:16px">
      <div><h2>Servers</h2><p>State of the selected VPN node.</p></div>
      <button class="btn btn-ghost btn-sm" onclick="location.reload()">Refresh</button>
    </div>

    {fleet}

    {selector}

    {system}

    {xray}

    {sing_box}

    <div class="card">
      <div class="card-header">
        <h3>Traffic Overview</h3>
        <div style="display:flex;gap:12px;font-size:13px">
          <span style="color:var(--text-secondary)">Total: <strong style="color:var(--text)">{total}</strong></span>
          <span style="color:var(--text-secondary)">Up: {up}</span>
          <span style="color:var(--text-secondary)">Down: {down}</span>
        </div>
      </div>
    </div>

    <div class="two-col">
      <div class="card">
        <div class="card-header"><h3>Inbound Traffic</h3></div>
        <div class="link-list">{inbounds}</div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3>User Traffic</h3>
          <span class="fleet-note">Node · Client · System account</span>
        </div>
        <div class="link-list">{users}</div>
      </div>
    </div>

    <div class="card" id="xray-config-card" style="display:none">
      <div class="card-header">
        <h3>Xray Configuration</h3>
        <div style="display:flex;gap:8px">
          <button class="btn btn-primary btn-sm" onclick="saveXrayConfig()">Save & Restart</button>
          <button class="btn btn-ghost btn-sm" onclick="document.getElementById('xray-config-card').style.display='none'">Close</button>
        </div>
      </div>
      <textarea id="xray-config-editor" style="width:100%;min-height:500px;font-family:monospace;font-size:12px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px;resize:vertical"></textarea>
    </div>

    <div class="card" id="xray-logs-card" style="display:none">
      <div class="card-header">
        <h3>Xray Logs</h3>
        <div style="display:flex;gap:8px">
          <button class="btn btn-ghost btn-sm" onclick="loadXrayLogs()">Refresh</button>
          <button class="btn btn-ghost btn-sm" onclick="document.getElementById('xray-logs-card').style.display='none'">Close</button>
        </div>
      </div>
      <pre id="xray-logs-content" style="max-height:400px;overflow:auto;font-size:11px;line-height:1.5"></pre>
    </div>

    <div class="card" id="vps-processes-card" style="display:none">
      <div class="card-header">
        <h3>Processes</h3>
        <div style="display:flex;gap:8px">
          <button class="btn btn-ghost btn-sm" onclick="loadVpsProcesses()">Refresh</button>
          <button class="btn btn-ghost btn-sm" onclick="document.getElementById('vps-processes-card').style.display='none'">Close</button>
        </div>
      </div>
      <pre id="vps-processes-content" style="max-height:400px;overflow:auto;font-size:11px;line-height:1.5"></pre>
    </div>

    <div class="card" id="vps-connections-card" style="display:none">
      <div class="card-header">
        <h3>Connections</h3>
        <div style="display:flex;gap:8px">
          <button class="btn btn-ghost btn-sm" onclick="loadVpsConnections()">Refresh</button>
          <button class="btn btn-ghost btn-sm" onclick="document.getElementById('vps-connections-card').style.display='none'">Close</button>
        </div>
      </div>
      <pre id="vps-connections-content" style="max-height:400px;overflow:auto;font-size:11px;line-height:1.5"></pre>
    </div>

    <div class="card" id="vps-manage-card">
      <div class="card-header">
        <h3>VPS Servers</h3>
        <button class="btn btn-primary btn-sm" onclick="showAddVps()">+ Add VPS</button>
      </div>
      <div id="vps-manage-list">
        {management}
        {empty}
      </div>
      <div id="vps-edit-form" style="display:none;margin-top:16px;padding-top:16px;border-top:1px solid var(--border)">
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
          <div class="form-group">
            <label>Label</label>
            <input class="input" id="vps-label" placeholder="e.g. DE VPS">
          </div>
          <div class="form-group">
            <label>Host</label>
            <input class="input" id="vps-host" placeholder="e.g. vpn.example.com">
          </div>
          <div class="form-group">
            <label>Port</label>
            <input class="input" id="vps-port" type="number" value="22" placeholder="22">
          </div>
          <div class="form-group">
            <label>Username</label>
            <input class="input" id="vps-username" value="root" placeholder="root">
          </div>
          <div class="form-group">
            <label>Password</label>
            <input class="input" id="vps-password" type="password" placeholder="Leave empty if using SSH key">
          </div>
          <div class="form-group">
            <label>Private Key</label>
            <input class="input" id="vps-key" type="password" placeholder="Or paste SSH private key">
          </div>
          <input type="hidden" id="vps-edit-id" value="">
        </div>
        <div style="display:flex;gap:8px;margin-top:12px">
          <button class="btn btn-primary btn-sm" onclick="saveVps()">Save</button>
          <button class="btn btn-ghost btn-sm" onclick="cancelVpsEdit()">Cancel</button>
        </div>
      </div>
    </div>

{controls}    const vpsData = {data};{script}"###
        )
    };
    // The Rust admin shell includes a trailing newline absent from the legacy layout.
    let page = admin_page("VPS Management", "/admin/vps", &body);
    match page.rsplit_once("</script>\n</main>") {
        Some((head, tail)) => format!("{head}</script></main>{tail}"),
        None => page,
    }
}

fn public_nodes(config: &Value) -> Vec<Value> {
    list(&config["vps_list"])
        .iter()
        .map(|v| {
            ["id", "host", "port", "username", "label"]
                .into_iter()
                .filter_map(|key| v.get(key).map(|field| (key.to_owned(), field.clone())))
                .collect::<Value>()
        })
        .collect()
}

fn with_version(status: engine_read::Status, version: String) -> Value {
    let mut value = json!(status);
    value["version"] = json!(version);
    value
}

async fn connected(target: &vps_io::Target) -> Result<Value, String> {
    let (system, status, users, inbounds) = tokio::try_join!(
        vps_io::system_stats(target),
        engine_read::status(target, Engine::Xray),
        engine_read::user_traffic(target),
        engine_read::inbound_traffic(target)
    )?;
    let version = engine_read::version(target, Engine::Xray).await?;
    // A missing optional engine must not hide a working Xray node.
    let sing_box = tokio::try_join!(
        engine_read::status(target, Engine::SingBox),
        engine_read::version(target, Engine::SingBox)
    )
    .ok()
    .map(|(s, v)| with_version(s, v));
    Ok(
        json!({"connected":true,"system":system,"xray":with_version(status,version),
 "singBox":sing_box,"userTraffic":users,"inboundTraffic":inbounds}),
    )
}

async fn state(config: &Value, query: &str) -> Value {
    let mut ids = url::form_urlencoded::parse(query.as_bytes())
        .filter(|(k, _)| k == "vps")
        .map(|(_, v)| v);
    let id = ids.next();
    // Fastify parses repeated keys as an array, which cannot match a string ID.
    let repeated = ids.next().is_some();
    let requested = id.as_deref().filter(|_| !repeated);
    let target = vps_io::select(config, requested).filter(|_| !repeated);
    let result = match target {
        Some(target) => connected(&target).await.map(|mut page| {
            page["activeVpsId"] = json!(target.id);
            page["vpsLabel"] = json!(if target.label.is_empty() {
                requested.unwrap_or_default()
            } else {
                &target.label
            });
            page
        }),
        None => Err("VPS not configured. Add a VPS server below.".into()),
    };
    let mut input = result
        .unwrap_or_else(|error| json!({"connected":false,"error":error,"activeVpsId":requested}));
    input["allVpsFull"] = Value::Array(public_nodes(config));
    input
}

pub(super) async fn page(RawQuery(query): RawQuery) -> Html<String> {
    let config = vps_io::read_config(&vps_io::config_path())
        .await
        .unwrap_or_default();
    Html(render(
        &state(&config, query.as_deref().unwrap_or_default()).await,
    ))
}
