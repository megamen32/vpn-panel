use super::{
    catalog::{Feed, Path},
    stamp,
};
use bez_panel_server::restricted_probe::{classify, consumer, rules};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr},
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};
use url::Url;

// Drain both streams concurrently, enforcing one combined budget before appending.
async fn capture(
    cmd: &mut Command,
    limit: usize,
    seconds: u64,
) -> Result<(Option<i32>, String, String), String> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("spawn failed: {e}"))?;
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let read = async {
        let (mut a, mut b) = ([0; 8192], [0; 8192]);
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let (mut eof, mut err_eof) = (false, false);
        while !eof || !err_eof {
            let (chunk, dest, done) = tokio::select! {
            n=out.read(&mut a),if !eof=>(&a[..n.map_err(|_|"stdout read failed")?],&mut stdout,&mut eof),
            n=err.read(&mut b),if !err_eof=>(&b[..n.map_err(|_|"stderr read failed")?],&mut stderr,&mut err_eof)
            };
            *done = chunk.is_empty();
            if dest.len() + chunk.len() > limit {
                return Err(format!("curl output exceeded {limit} byte limit"));
            }
            dest.extend_from_slice(chunk);
            if stdout.len() + stderr.len() > limit {
                return Err(format!("curl output exceeded {limit} byte limit"));
            }
        }
        let status = child.wait().await.map_err(|_| "process wait failed")?;
        Ok((
            status.code(),
            String::from_utf8_lossy(&stdout).into_owned(),
            String::from_utf8_lossy(&stderr).into_owned(),
        ))
    };
    timeout(Duration::from_secs(seconds), read)
        .await
        .map_err(|_| format!("curl process exceeded {} ms limit", seconds * 1000))?
}
fn curl() -> Command {
    let mut c = Command::new("/usr/bin/curl");
    c.args([
        "-q",
        "--globoff",
        "--silent",
        "--show-error",
        "--user-agent",
        "vpn-panel-restricted-services/2.0",
    ]);
    c
}
async fn https(url: &str, path: &Path) -> Value {
    let mut cmd = curl();
    cmd.args([
        "--proto",
        "=https",
        "--http1.1",
        "--output",
        "/dev/null",
        "--write-out",
        "%{http_code}\t%{time_total}\t%{remote_ip}",
        "--connect-timeout",
        "5",
        "--max-time",
        "8",
    ]);
    match path {
        Path::Proxy(proxy) => {
            cmd.args(["--noproxy", "", "--proxy", proxy]);
        }
        Path::Sni(ip) => {
            let u = Url::parse(url).unwrap();
            cmd.args([
                "--noproxy",
                "*",
                "--resolve",
                &format!("{}:{}:{ip}", u.host_str().unwrap(), u.port().unwrap_or(443)),
            ]);
        }
        Path::Direct => {
            cmd.args(["--noproxy", "*"]);
        }
        Path::Consumer(_) => unreachable!("consumer must resolve first"),
    }
    match capture(cmd.args(["--", url]), 16384, 12).await {
        Ok((exit, out, err)) => classify(exit, &out, &err),
        Err(e) => classify(None, "", &e),
    }
}
pub(super) fn answers(output: &str) -> Result<Vec<IpAddr>, &'static str> {
    let status = output
        .split_once("status: ")
        .and_then(|(_, s)| s.split(',').next());
    match status {
        Some("NOERROR") => {}
        Some("NXDOMAIN") => return Err("ENOTFOUND"),
        Some("SERVFAIL") => return Err("ESERVFAIL"),
        Some("REFUSED") => return Err("EREFUSED"),
        _ if output.contains("connection refused") => return Err("ECONNREFUSED"),
        _ if output.contains("timed out") => return Err("ETIMEOUT"),
        _ => return Err("DNS_ERROR"),
    }
    let ips: Vec<_> = output
        .lines()
        .filter(|l| !l.starts_with(';'))
        .filter_map(|l| {
            let mut fields = l.split_whitespace();
            (fields.nth(3) == Some("A"))
                .then(|| fields.next()?.parse::<Ipv4Addr>().ok().map(IpAddr::V4))?
        })
        .collect();
    if ips.is_empty() {
        Err("ENODATA")
    } else {
        Ok(ips)
    }
}
async fn resolve(server: IpAddr, url: &str) -> Result<Vec<IpAddr>, &'static str> {
    let u = Url::parse(url).unwrap();
    let mut cmd = Command::new("/usr/bin/dig");
    cmd.args([
        "-r",
        &format!("@{server}"),
        "+time=3",
        "+tries=1",
        "+noall",
        "+comments",
        "+answer",
        "-t",
        "A",
        "-q",
        u.host_str().unwrap(),
    ]);
    let (_, out, _) = capture(&mut cmd, 65536, 3).await.map_err(|e| {
        if e.contains("ms limit") {
            "ETIMEOUT"
        } else {
            "DNS_ERROR"
        }
    })?;
    answers(&out)
}
pub async fn attempt(url: &str, path: &Path, n: usize) -> Value {
    let start = Instant::now();
    let at = stamp();
    let mut result = if let Path::Consumer(server) = path {
        match resolve(*server, url).await {
            Err(code) => {
                json!({"curlExitCode":null,"reachable":false,"httpCode":null,"latencyMs":null,"remoteIp":null,"error":format!("Router DNS failed: {code}"),"dnsServer":server,"dnsCode":code,"dnsAnswers":[]})
            }
            Ok(ips) => {
                let dns = start.elapsed().as_millis() as u64;
                let result = https(url, &Path::Sni(ips[0])).await;
                consumer(
                    result,
                    &server.to_string(),
                    &ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    dns,
                    start.elapsed().as_millis() as u64,
                )
            }
        }
    } else {
        https(url, path).await
    };
    result["attempt"] = json!(n);
    result["startedAt"] = json!(at);
    result["durationMs"] = json!(start.elapsed().as_millis());
    result
}
const LIMIT: usize = 16 * 1024 * 1024;
async fn download(url: &str) -> Result<BTreeSet<String>, String> {
    let mut cmd = curl();
    cmd.args([
        "--location",
        "--compressed",
        "--max-redirs",
        "20",
        "--proto",
        "=https,http",
        "--noproxy",
        "*",
        "--max-time",
        "20",
        "--max-filesize",
        &LIMIT.to_string(),
        "--write-out",
        "\n%{http_code}",
        "--",
        url,
    ]);
    let large = format!("response exceeds {LIMIT} byte limit");
    let (exit, out, _) = capture(&mut cmd, LIMIT + 4, 20).await.map_err(|e| {
        if e.contains("byte limit") {
            large.clone()
        } else {
            e
        }
    })?;
    if exit == Some(63) {
        return Err(large);
    }
    if exit != Some(0) {
        return Err("fetch failed".into());
    }
    let (body, status) = out.rsplit_once('\n').ok_or("missing HTTP status")?;
    if !status.starts_with('2') {
        return Err(format!("HTTP {status}"));
    }
    Ok(rules(body))
}
pub async fn fetch(feed: &Feed, enabled: bool) -> (Value, BTreeSet<String>) {
    let start = Instant::now();
    let mut url = Url::parse(&feed.url).unwrap();
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    let (state, at, error, set) = if enabled {
        match download(&feed.url).await {
            Ok(set) => ("ok", Some(stamp()), None, set),
            Err(e) => ("error", None, Some(e), BTreeSet::new()),
        }
    } else {
        (
            "skipped",
            None,
            Some("external feed fetch disabled".into()),
            BTreeSet::new(),
        )
    };
    let ms = if enabled {
        start.elapsed().as_millis()
    } else {
        0
    };
    (
        json!({"id":feed.id,"url":url.as_str(),"state":state,"fetchedAt":at,"durationMs":ms,"ruleCount":set.len(),"error":error}),
        set,
    )
}
