use super::*;
use actions::{remote, ssh, Transcript};
use tokio::process::Command;

fn stream(t: &Value) -> String {
    let id = s(t, "id");
    let label = s(t, "label");
    let access = if id == "vusa" {
        "    access_log off;\n    error_log /dev/null crit;\n\n"
    } else if t["streamAccessLog"] == true {
        "    log_format stream_fmt '$remote_addr [$time_local] $protocol $status $bytes_sent $bytes_received $ssl_preread_server_name $upstream_addr';\n    access_log /var/log/nginx/stream-access.log stream_fmt;\n    error_log /var/log/nginx/stream-error.log error;\n\n"
    } else {
        ""
    };
    let routes = t["specialRoutes"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate();
    let mut names = routes
        .clone()
        .map(|(i, r)| (s(r, "sni"), format!("special_{i}")))
        .chain(
            t["ownSni"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|name| (name, "own_https_backend".into())),
        );
    let header = if names
        .clone()
        .any(|(name, _)| name.starts_with('.') || name.contains('*'))
    {
        "        hostnames;\n"
    } else {
        ""
    };
    let map = names
        .by_ref()
        .map(|(name, upstream)| format!("        {name:34} {upstream};\n"))
        .collect::<Vec<_>>()
        .concat();
    let upstreams = routes
        .map(|(i, r)| (format!("special_{i}"), s(r, "backend")))
        .chain([
            ("own_https_backend".into(), s(t, "ownBackend")),
            ("smart_edge_backend".into(), s(t, "edgeBackend")),
        ])
        .map(|(name, backend)| format!("    upstream {name} {{ server {backend}; }}\n"))
        .collect::<Vec<_>>()
        .concat();
    format!(
        "# Managed by vpn-panel Smart Edge deploy
# target: {id} / {label}
stream {{
{access}    map $ssl_preread_server_name $smart_edge_backend_name {{
{header}{map}        default                            smart_edge_backend;
    }}

{upstreams}
    server {{
        listen 443;
        proxy_pass $smart_edge_backend_name;
        ssl_preread on;
        proxy_timeout 600s;
        proxy_connect_timeout 5s;
    }}
}}
"
    )
}
fn nginx_path(path: &str) -> bool {
    path.strip_prefix("/etc/nginx/").is_some_and(|tail| {
        !tail.is_empty()
            && tail
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
    })
}
fn script(t: &Value, tproxy: bool) -> Result<String> {
    let cleanup = t["obsoleteStreamConfigPaths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|path| {
            if !nginx_path(path) {
                return Err(format!(
                    "unsafe obsolete nginx config path for {}: {path}",
                    s(t, "id")
                ));
            }
            Ok(format!(
                r"sed -i '\|include[[:space:]]\+{};|d' /etc/nginx/nginx.conf",
                path.replace('.', r"\.")
            ))
        })
        .collect::<Result<Vec<_>>>()?
        .join("\n");
    let own = t["ownSni"][0]
        .as_str()
        .filter(|v| !v.is_empty())
        .unwrap_or(s(t, "sshHost"));
    let path = s(t, "streamConfigPath");
    if path.contains(['\'', '"', '`', '$', '\n', '\\']) || own.contains(['\'', '\n']) {
        return Err("Invalid Smart Edge stream settings".into());
    }
    Ok(include_str!("deploy.sh")
        .replace("${t.streamConfigPath}", path)
        .replace("${removeObsoleteIncludes}", &cleanup)
        .replace(
            "${tproxyInstall}",
            if tproxy {
                include_str!("tproxyInstall.sh").trim_end()
            } else {
                ""
            },
        )
        .replace(
            "${tproxyRollback}",
            if tproxy {
                include_str!("tproxyRollback.sh").trim_end()
            } else {
                ""
            },
        )
        .replace("${t.ownSni[0] || t.sshHost}", own)
        .replace("${t.publicIp}", s(t, "publicIp")))
}
fn copy(t: &Value, file: &Path, dest: &str) -> Command {
    let mut cmd = remote("scp");
    cmd.args(["-P", &t["sshPort"].to_string()])
        .arg(file)
        .arg(format!(
            "{}@{}:/tmp/{dest}",
            s(t, "sshUser"),
            s(t, "sshHost")
        ));
    cmd
}
struct Stage(PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
/// Where the nginx sources in `deploy/vpn2/nginx` listen. A target that sends
/// a name there needs them installed.
const TELEGRAM_FRONT: &str = "127.0.0.1:8447";

pub(super) async fn deploy(p: &Paths, log: &mut Transcript, t: &Value) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let tproxy = t["specialRoutes"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|r| r["backend"] == TELEGRAM_FRONT);
    let apply = script(t, tproxy)?;
    let tmp = std::env::temp_dir().join(format!("smart-edge-deploy-{:x}", rand::random::<u64>()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&tmp)
        .map_err(|e| e.to_string())?;
    let stage = Stage(tmp);
    let bin = stage.0.join("smart-edge");
    let conf = stage.0.join("stream.conf");
    let redirect = stage.0.join("http-redirect.conf");
    fs::write(&conf, stream(t))
        .await
        .map_err(|e| e.to_string())?;
    fs::write(&redirect, include_str!("redirect.conf"))
        .await
        .map_err(|e| e.to_string())?;
    let go = p.root.join("scripts/smartedge-go");
    let mut test = Command::new("go");
    test.current_dir(&go).args(["test", "./..."]);
    log.exec(test).await?;
    let mut build = Command::new("go");
    build
        .current_dir(go)
        .env("CGO_ENABLED", "0")
        .args(["build", "-trimpath", "-ldflags", "-s -w", "-o"])
        .arg(&bin)
        .arg(".");
    log.exec(build).await?;
    for (file, dest) in [
        (bin, "smart-edge"),
        (
            p.root.join("infra/smart-edge/smart-edge.service"),
            "smart-edge.service",
        ),
        (conf, "smart-edge-stream.conf"),
        (redirect, "smart-edge-http-redirect.conf"),
    ] {
        log.exec(copy(t, &file, dest)).await?
    }
    if tproxy {
        let dir = p.root.join("deploy/vpn2/nginx");
        let files = ["00-tproxy-http.conf", "tproxy-https.conf"];
        if files.iter().any(|name| !dir.join(name).exists()) {
            return Err(format!(
                "missing TProxy nginx sources for {}: {}, {}",
                s(t, "id"),
                dir.join(files[0]).display(),
                dir.join(files[1]).display()
            ));
        }
        for name in files {
            log.exec(copy(t, &dir.join(name), name)).await?
        }
    }
    log.exec(ssh(t, &apply)).await?;
    log.line(&format!(
        "deployed Smart Edge on {} ({})",
        s(t, "id"),
        s(t, "publicIp")
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deploy_has_tproxy_rollback_and_cleans_legacy_includes() {
        let presets: Value = serde_json::from_str(include_str!(
            "../../../../../config/infrastructure.example.json"
        ))
        .unwrap();
        let mut t = presets["smartEdgePresets"]["vpn2"].clone();
        let rendered = stream(&t);
        assert!(rendered.contains("tg.example.com") && rendered.contains(TELEGRAM_FRONT));
        let apply = script(&t, true).unwrap();
        assert!(!apply.contains("${"));
        assert!(apply.contains("rm -f /etc/nginx/sites-enabled/tproxy-https"));
        assert!(apply.contains(r"stream-reality\.conf"));
        t["obsoleteStreamConfigPaths"] = json!(["/etc/nginx/x; false"]);
        assert!(script(&t, true).is_err());
    }
}
