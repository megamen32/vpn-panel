use super::*;
use bez_panel_server::operator::registered;
use std::os::unix::fs::PermissionsExt;

pub(super) fn setting(key: &str, fallback: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.into())
}
pub(super) struct Paths {
    pub root: PathBuf,
    pub infra: PathBuf,
    pub custom: PathBuf,
    pub state: PathBuf,
    pub secure: PathBuf,
}
impl Paths {
    pub fn env() -> Result<Self> {
        let root = std::env::current_dir().map_err(|e| e.to_string())?;
        let file = |key: &str, default: &str| {
            std::env::var_os(key)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| root.join(default))
        };
        let infra = file(
            "VPN_PANEL_INFRA_CONFIG",
            if root.join("private/infrastructure.json").exists() {
                "private/infrastructure.json"
            } else {
                "config/infrastructure.example.json"
            },
        );
        Ok(Self {
            infra,
            custom: file(
                "VPN_PANEL_SMART_EDGE_TARGETS",
                "data/smart-edge-targets.json",
            ),
            state: file("VPN_PANEL_SMART_EDGE_STATE", "data/smart-edge-state.json"),
            secure: file(
                "VPN_PANEL_SECURE_CONFIG",
                &setting("VPN_PANEL_CONFIG", "/etc/vpn-panel/secure.json"),
            ),
            root,
        })
    }
}
pub(super) async fn read(path: &Path) -> Result<Value> {
    match fs::read(path).await {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| format!("Invalid JSON in {} at line {}", path.display(), e.line())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Value::Null),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}
pub(super) fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}
fn list(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
fn fallback<'a>(value: &'a str, default: &'a str) -> &'a str {
    if value.is_empty() {
        default
    } else {
        value
    }
}
fn port(v: &Value) -> Value {
    match v {
        Value::Number(n) if n.as_f64() != Some(0.) => v.clone(),
        Value::String(p) if !p.is_empty() => json!(p.parse::<u16>().ok()),
        _ => json!(22),
    }
}
fn base(id: &str, ip: &str) -> Value {
    json!({"id":id,"publicIp":ip,"streamConfigPath":"/etc/nginx/stream-smart-edge.conf","ownSni":[ip],"ownBackend":"127.0.0.1:8444","edgeBackend":"127.0.0.1:9443","specialRoutes":[]})
}
fn normalize(v: &Value, action: bool) -> Option<Value> {
    let field = |k| if action { s(v, k) } else { s(v, k).trim() };
    let (id, host, ip) = (field("id"), field("sshHost"), field("publicIp"));
    if id.is_empty() || host.is_empty() || ip.is_empty() {
        return None;
    }
    let mut t = base(id, ip);
    for key in ["streamConfigPath", "ownBackend", "edgeBackend"] {
        if !s(v, key).is_empty() {
            t[key] = v[key].clone()
        }
    }
    t["label"] = json!(fallback(s(v, "label"), id));
    t["sshHost"] = json!(host);
    t["sshUser"] = json!(fallback(s(v, "sshUser"), "root"));
    t["sshPort"] = port(&v["sshPort"]);
    t["source"] = json!(fallback(s(v, "source"), "override"));
    t["streamAccessLog"] = json!(
        !matches!(&v["streamAccessLog"], Value::Null | Value::Bool(false))
            && v["streamAccessLog"] != ""
            && v["streamAccessLog"] != 0
    );
    for key in ["ownSni", "obsoleteStreamConfigPaths"] {
        t[key] = Value::Array(
            list(&v[key])
                .filter(|x| x.is_string() && (*x != "" || action && key == "ownSni"))
                .cloned()
                .collect(),
        );
    }
    t["specialRoutes"] = Value::Array(
        list(&v["specialRoutes"])
            .filter_map(|r| {
                let clean = |key| if action { s(r, key) } else { s(r, key).trim() };
                let (name, backend) = (clean("sni"), clean("backend"));
                if name.is_empty() || backend.is_empty() {
                    return None;
                }
                let mut route = json!({"sni":name,"backend":backend});
                if !s(r, "label").is_empty() {
                    route["label"] = r["label"].clone()
                }
                Some(route)
            })
            .collect(),
    );
    let c = &v["capabilities"];
    if c.is_object() && !action {
        let mut caps =
            json!({"publicDnsEdge":c["publicDnsEdge"]==true,"lanEgress":c["lanEgress"]==true});
        if !s(c, "lanBalancerTag").is_empty() {
            caps["lanBalancerTag"] = c["lanBalancerTag"].clone()
        }
        if c["dedicatedPublicDnsProfile"] == "vusa" {
            caps["dedicatedPublicDnsProfile"] = json!("vusa")
        }
        t["capabilities"] = caps;
    }
    Some(t)
}
pub(super) fn targets(
    infra: &Value,
    secure: Option<&Value>,
    custom: &Value,
    action: bool,
) -> Result<Vec<Value>> {
    let presets = infra["smartEdgePresets"]
        .as_object()
        .ok_or("Missing Smart Edge presets")?;
    let mut map = serde_json::Map::new();
    let servers = secure
        .and_then(|v| v["vps_list"].as_array())
        .filter(|v| !v.is_empty());
    if let Some(servers) = servers {
        for v in servers {
            let (id, host, label) = (s(v, "id"), s(v, "host"), s(v, "label"));
            let mut t = registered(infra, &[id, host, label])
                .and_then(|r| presets.get(s(r, "id")))
                .cloned()
                .unwrap_or_else(|| base(id, host));
            t["label"] = json!(fallback(label, fallback(s(&t, "label"), id)));
            t["sshHost"] = json!(host);
            t["sshUser"] = json!(fallback(s(v, "username"), "root"));
            t["sshPort"] = port(&v["port"]);
            t["source"] = json!("secure.vps_list");
            map.insert(s(&t, "id").into(), t);
        }
    } else {
        for (id, preset) in presets {
            let r = registered(infra, &[id])
                .ok_or_else(|| format!("VPS registry entry is missing: {id}"))?;
            let mut t = preset.clone();
            t["label"] = json!(fallback(s(preset, "label"), s(r, "label")));
            t["sshHost"] = r["sshHost"].clone();
            t["sshUser"] = json!("root");
            t["sshPort"] = json!(22);
            t["source"] = json!("default");
            map.insert(id.clone(), t);
        }
    }
    for t in list(if custom.is_array() {
        custom
    } else {
        &custom["targets"]
    })
    .filter_map(|v| normalize(v, action))
    {
        map.insert(s(&t, "id").into(), t);
    }
    let mut ts: Vec<_> = map.into_iter().map(|(_, t)| t).collect();
    if !action {
        ts.sort_by_key(|t| s(t, "id").to_lowercase())
    }
    Ok(ts)
}
pub(super) fn state(ts: &[Value], raw: Value) -> Value {
    let mut v = json!({"activeEdgeId":"vusa"});
    if let Some(obj) = raw.as_object() {
        v.as_object_mut().unwrap().extend(obj.clone())
    }
    if !ts.iter().any(|t| t["id"] == v["activeEdgeId"]) {
        v["activeEdgeId"] = ts.first().map_or(json!("vusa"), |t| t["id"].clone())
    }
    v
}
pub(super) async fn read_infra(p: &Paths) -> Result<Value> {
    let file = p.infra.display();
    let meta = fs::metadata(&p.infra)
        .await
        .map_err(|_| format!("Cannot read infrastructure configuration: {file}"))?;
    if p.infra != p.root.join("config/infrastructure.example.json")
        && meta.permissions().mode() & 0o077 != 0
    {
        return Err(format!(
            "Infrastructure configuration must have owner-only permissions: {file}"
        ));
    }
    read(&p.infra)
        .await
        .map_err(|_| format!("Invalid infrastructure configuration: {file}"))
}
pub(super) async fn read_config(p: &Paths, secure: Option<&Value>) -> Result<(Value, Value)> {
    let infra = read_infra(p).await?;
    let ts = targets(&infra, secure, &read(&p.custom).await?, false)?;
    Ok((
        json!({"targets":ts,"state":state(&ts,read(&p.state).await?),"targetsPath":p.custom,"statePath":p.state}),
        infra["routing"]["controlDirectCidrs"].clone(),
    ))
}
