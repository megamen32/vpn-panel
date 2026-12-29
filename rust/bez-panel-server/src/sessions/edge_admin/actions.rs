use super::*;
use std::{
    process::Stdio,
    time::{Duration, SystemTime},
};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

const LIMIT: usize = 1024 * 1024;
#[derive(Default)]
pub(super) struct Transcript {
    out: String,
    err: String,
}
impl Transcript {
    pub fn line(&mut self, line: &str) {
        self.out.push_str(line);
        self.out.push('\n')
    }
    pub(super) fn finish(self) -> String {
        let text = [self.out, self.err]
            .into_iter()
            .filter(|v| !v.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        let units = text.encode_utf16().collect::<Vec<_>>();
        String::from_utf16_lossy(&units[units.len().saturating_sub(12000)..])
    }
    pub async fn exec(&mut self, mut cmd: Command) -> Result<()> {
        let name = cmd.as_std().get_program().to_string_lossy().into_owned();
        self.line(&format!(
            "+ {name} {}",
            cmd.as_std()
                .get_args()
                .map(|a| a.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ")
        ));
        let (ok, out, err) = capture(&mut cmd).await?;
        self.out.push_str(&out);
        self.err.push_str(&err);
        if self.out.len() > LIMIT || self.err.len() > LIMIT {
            return Err("Command output exceeded maxBuffer".into());
        }
        if ok == Some(0) {
            Ok(())
        } else {
            Err(format!(
                "{name} failed with code {}",
                ok.map_or("null".into(), |v| v.to_string())
            ))
        }
    }
}
async fn capture(cmd: &mut Command) -> Result<(Option<i32>, String, String)> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| e.to_string())?;
    async fn pipe(reader: impl tokio::io::AsyncRead + Unpin) -> std::io::Result<String> {
        let mut bytes = Vec::new();
        reader
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() > LIMIT {
            return Err(std::io::Error::other("Command output exceeded maxBuffer"));
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
    let out = pipe(child.stdout.take().unwrap());
    let err = pipe(child.stderr.take().unwrap());
    let (status, out, err) = tokio::try_join!(child.wait(), out, err).map_err(|e| e.to_string())?;
    Ok((status.code(), out, err))
}
fn now() -> String {
    let elapsed = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    chrono::DateTime::from_timestamp_millis(elapsed.as_millis() as i64)
        .unwrap()
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}
async fn save(path: &Path, mut state: Value) -> Result<()> {
    state["updatedAt"] = json!(now());
    let data = serde_json::to_string_pretty(&state).map_err(|e| e.to_string())? + "\n";
    fs::create_dir_all(path.parent().unwrap_or(Path::new(".")))
        .await
        .map_err(|e| e.to_string())?;
    fs::write(path, data).await.map_err(|e| e.to_string())
}
pub(super) fn remote(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.args([
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
    ]);
    cmd
}
pub(super) fn ssh(t: &Value, script: &str) -> Command {
    let mut cmd = remote("ssh");
    cmd.args([
        "-p",
        &t["sshPort"].to_string(),
        &format!("{}@{}", s(t, "sshUser"), s(t, "sshHost")),
        script,
    ]);
    cmd
}
async fn canary(log: &mut Transcript, id: &str, ip: &str) -> Result<String> {
    if setting("VPN_PANEL_SMART_EDGE_SKIP_CANARY", "") == "1" {
        log.line(&format!(
            "edge canary skipped for {id} (VPN_PANEL_SMART_EDGE_SKIP_CANARY=1)"
        ));
        return Ok("skipped".into());
    }
    let mut last = String::new();
    for attempt in 1..=2 {
        let mut cmd = Command::new("curl");
        cmd.args([
            "-4",
            "-fsS",
            "--max-time",
            "20",
            "--resolve",
            &format!("httpbin.org:443:{ip}"),
            "https://httpbin.org/ip",
        ]);
        last = match timeout(Duration::from_secs(30), capture(&mut cmd)).await {
            Ok(Ok((Some(0), out, _))) if out.contains(ip) => return Ok(out.trim().into()),
            Ok(Ok((Some(0), out, _))) => format!(
                "answer did not carry the edge exit {ip} (got: {})",
                out.trim().chars().take(120).collect::<String>()
            ),
            Ok(Ok((code, _, err))) => err
                .trim()
                .lines()
                .last()
                .map(str::to_owned)
                .unwrap_or_else(|| format!("curl exit {}", code.unwrap_or(-1))),
            _ => "curl exit null".into(),
        };
        if attempt == 1 {
            log.line(&format!("edge canary attempt 1 failed for {id}: {last}"))
        }
    }
    Err(format!("edge canary failed for {id} ({ip}): {last}"))
}
async fn execute(p: &Paths, log: &mut Transcript, action: &str, id: &str) -> Result<()> {
    let infra = read_infra(p).await?;
    let ts = targets(
        &infra,
        Some(&read(&p.secure).await?),
        &read(&p.custom).await?,
        true,
    )?;
    let t = ts.iter().find(|t| t["id"] == id).ok_or_else(|| {
        format!(
            "unknown target: {id}. Known: {}",
            ts.iter().map(|t| s(t, "id")).collect::<Vec<_>>().join(", ")
        )
    })?;
    let ip = s(t, "publicIp");
    if ip.is_empty()
        || !ip
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_:".contains(&b))
    {
        return Err(format!("Invalid public IP for {id}"));
    }
    match action {
        "deploy" => deploy::deploy(p, log, t).await,
        "validate" => {
            log.exec(ssh(
                t,
                &include_str!("validate.sh").replace("${t.publicIp}", ip),
            ))
            .await
        }
        "select-primary" => {
            let answer = canary(log, id, ip).await?;
            let host = setting("VPN_PANEL_SMART_DNS_HOST", "localhost");
            let script = include_str!("select.sh")
                .replace("${t.publicIp}", ip)
                .replace(
                    "${SMART_DNS_CONFIG}",
                    &setting("VPN_PANEL_SMART_DNS_CONFIG", "/opt/smart-dns/config.json"),
                )
                .replace(
                    "${SMART_DNS_SERVICE}",
                    &setting("VPN_PANEL_SMART_DNS_SERVICE", "smart-dns.service"),
                );
            let mut cmd = if matches!(host.as_str(), "localhost" | "127.0.0.1") {
                let mut c = Command::new("bash");
                c.arg("-lc");
                c
            } else {
                let mut c = remote("ssh");
                c.arg(host);
                c
            };
            cmd.arg(script);
            log.exec(cmd).await?;
            let mut v = read(&p.state).await?;
            v["activeEdgeId"] = json!(id);
            v["lastPrimaryIp"] = json!(ip);
            v["lastCanary"] = json!(answer);
            save(&p.state, v).await?;
            log.line(&format!(
                "selected primary Smart Edge: {id} {ip} (canary: {answer})"
            ));
            Ok(())
        }
        _ => Err("invalid action".into()),
    }
}
pub(super) async fn run(action: &str, id: &str) -> Result<bool> {
    let p = Paths::env()?;
    if action == "select-primary" && read_config(&p, None).await?.0["state"]["activeEdgeId"] == id {
        return Ok(true);
    }
    let mut log = Transcript::default();
    let duration = Duration::from_secs(if action == "deploy" { 120 } else { 60 });
    let result = timeout(duration, execute(&p, &mut log, action, id))
        .await
        .unwrap_or_else(|_| Err("Smart Edge action timed out".into()));
    if let Err(e) = &result {
        log.err.push_str(e)
    }
    let mut v = read_config(&p, None).await?.0["state"].take();
    if result.is_ok() && action == "select-primary" {
        v["activeEdgeId"] = json!(id)
    }
    v["lastAction"] = json!(format!("{action}:{id}"));
    v["lastActionAt"] = json!(now());
    v["lastActionStatus"] = json!(if result.is_ok() { "ok" } else { "error" });
    v["lastActionOutput"] = json!(log.finish());
    save(&p.state, v).await?;
    Ok(result.is_ok())
}
