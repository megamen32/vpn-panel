mod catalog;
mod transport;
use bez_panel_server::restricted_probe::{aggregate, related, summary};
use catalog::{Catalog, Infrastructure, Lane, Service};
use futures_util::{stream, StreamExt};
use serde_json::{json, Value};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::{Duration, Instant, SystemTime},
};

fn stamp() -> String {
    chrono::DateTime::<chrono::Utc>::from(SystemTime::now())
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}
struct Options {
    output: String,
    attempts: usize,
    concurrency: usize,
    external: bool,
    probes: bool,
}
fn setting(name: &str, default: &str) -> String {
    env::var(name)
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.into())
}
fn options(mut args: impl Iterator<Item = String>) -> Result<Options, &'static str> {
    let mut o = Options {
        output: setting(
            "VPN_PANEL_RESTRICTED_SERVICES_STATUS",
            "data/restricted-services-status.json",
        ),
        attempts: 3,
        concurrency: 2,
        external: true,
        probes: true,
    };
    while let Some(arg) = args.next() {
        let (key, value) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v.to_owned())));
        let val = || value.or_else(|| args.next()).unwrap_or_default();
        match key {
            "--attempts" => {
                o.attempts = val()
                    .parse()
                    .ok()
                    .filter(|v| (2..=5).contains(v))
                    .ok_or("--attempts must be between 2 and 5")?
            }
            "--lane-concurrency" => {
                o.concurrency = val()
                    .parse()
                    .ok()
                    .filter(|v| (1..=2).contains(v))
                    .ok_or("--lane-concurrency must be between 1 and 2")?
            }
            "--output" => o.output = val(),
            "--no-external" if arg == key => o.external = false,
            "--no-probe" if arg == key => o.probes = false,
            "-h" | "--help" if arg == key => {
                println!("Usage: probe-restricted-services [--output PATH] [--attempts 2-5] [--lane-concurrency 1-2] [--no-external] [--no-probe]");
                std::process::exit(0)
            }
            _ => return Err("unknown argument"),
        }
    }
    if o.output.is_empty() {
        return Err("--output requires a path");
    }
    Ok(o)
}
fn write(file: &Path, status: &Value) -> io::Result<()> {
    let dir = file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(dir)?;
    let tmp = dir.join(format!(".restricted.tmp-{:032x}", rand::random::<u128>()));
    let mut handle = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(&tmp)?;
    let result = (|| {
        writeln!(handle, "{status:#}")?;
        handle.sync_all()?;
        fs::rename(&tmp, file)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result?;
    File::open(dir)?.sync_all()
}
async fn probe(lane: &Lane, services: &[Service], o: &Options) -> Vec<Value> {
    let mut results = Vec::new();
    for service in services {
        let mut evidence = Vec::new();
        if o.probes {
            for n in 1..=o.attempts {
                if n > 1 {
                    tokio::time::sleep(Duration::from_millis(750)).await
                }
                evidence.push(transport::attempt(&service.probe_url, &lane.path, n).await);
            }
        }
        results.push(aggregate(&evidence));
    }
    results
}
// Keep workers busy when an earlier lane is slow, then restore catalog order.
async fn ordered<T>(
    jobs: impl Iterator<Item = impl std::future::Future<Output = T>>,
    limit: usize,
) -> Vec<T> {
    let mut values = stream::iter(jobs.enumerate().map(|(i, f)| async move { (i, f.await) }))
        .buffer_unordered(limit)
        .collect::<Vec<_>>()
        .await;
    values.sort_unstable_by_key(|x| x.0);
    values.into_iter().map(|(_, x)| x).collect()
}
async fn run(o: &Options) -> Result<Value, Box<dyn std::error::Error>> {
    let start = Instant::now();
    let catalog: Catalog = serde_json::from_slice(&fs::read(setting(
        "VPN_PANEL_RESTRICTED_SERVICES_CATALOG",
        "vpn-testing/restricted-services.json",
    ))?)
    .map_err(|_| "invalid restricted services catalog")?;
    let example = "config/infrastructure.example.json";
    let path = env::var("VPN_PANEL_INFRA_CONFIG").unwrap_or_else(|_| {
        if Path::new("private/infrastructure.json").exists() {
            "private/infrastructure.json".into()
        } else {
            example.into()
        }
    });
    let path = Path::new(path.trim());
    let file = File::open(path)?;
    if path.canonicalize()? != env::current_dir()?.join(example)
        && file.metadata()?.permissions().mode() & 0o077 != 0
    {
        return Err("infrastructure file must be owner-only".into());
    }
    let infra: Infrastructure =
        serde_json::from_reader(file).map_err(|_| "invalid infrastructure registry")?;
    let lanes = catalog.lanes(infra)?;
    let feeds = ordered(
        catalog
            .sources
            .iter()
            .flat_map(|s| s.feeds.iter())
            .map(|f| transport::fetch(f, o.external)),
        2,
    )
    .await;
    let results = ordered(
        lanes.iter().map(|l| probe(l, &catalog.services, o)),
        o.concurrency,
    )
    .await;
    let rows = catalog
        .services
        .iter()
        .enumerate()
        .map(|(i, service)| {
            let matches = feeds
                .iter()
                .filter(|(_, rules)| {
                    rules
                        .iter()
                        .any(|rule| service.domains.iter().any(|domain| related(domain, rule)))
                })
                .map(|(feed, _)| &feed["id"])
                .collect::<Vec<_>>();
            let record = lanes
                .iter()
                .zip(&results)
                .map(|(lane, results)| (lane.id.clone(), results[i].clone()))
                .collect::<Value>();
            json!({
                "id": service.id, "label": service.label, "route": service.route,
                "restriction": service.restriction, "externalFeeds": matches, "lanes": record
            })
        })
        .collect::<Vec<_>>();
    let counts = lanes
        .iter()
        .zip(&results)
        .map(|(l, r)| (l.id.clone(), summary(r)))
        .collect::<Value>();
    let definitions = lanes
        .iter()
        .map(|l| json!({"id":l.id,"label":l.label,"kind":l.path.kind()}))
        .collect::<Vec<_>>();
    let count = |state: &str| feeds.iter().filter(|(f, _)| f["state"] == state).count();
    Ok(json!({
        "schemaVersion": 2, "generatedAt": stamp(), "durationMs": start.elapsed().as_millis(),
        "catalogUpdatedAt": catalog.updated_at, "observationalOnly": true,
        "run": {
            "probes": o.probes, "externalFeeds": o.external,
            "attempts": o.attempts, "laneConcurrency": o.concurrency
        },
        "sourceSummary": {
            "configured": feeds.len(), "fetched": count("ok"), "failed": count("error"),
            "skipped": count("skipped"), "rules": feeds.iter().map(|(_,r)|r.len()).sum::<usize>()
        },
        "feeds": feeds.iter().map(|(f,_)|f).collect::<Vec<_>>(),
        "laneDefinitions": definitions, "rows": rows, "summary": counts
    }))
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let o = options(env::args().skip(1))?;
    let status = run(&o).await?;
    write(Path::new(&o.output), &status)?;
    println!(
        "Restricted services status: {} ({} ms)",
        status["generatedAt"].as_str().unwrap(),
        status["durationMs"]
    );
    let f = &status["sourceSummary"];
    println!(
        "External feeds: fetched={}, failed={}, skipped={}",
        f["fetched"], f["failed"], f["skipped"]
    );
    for lane in status["laneDefinitions"].as_array().unwrap() {
        let s = &status["summary"][lane["id"].as_str().unwrap()];
        println!(
            "{}: stable={}, flaky={}, down={}, skipped={}",
            lane["label"].as_str().unwrap(),
            s["stable"],
            s["flaky"],
            s["down"],
            s["skipped"]
        );
    }
    println!("Wrote {}", o.output);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn schedule_bounds() {
        let defaults = options(std::iter::empty()).unwrap();
        assert_eq!((defaults.attempts, defaults.concurrency), (3, 2));
        for flag in [
            "--attempts=1",
            "--attempts=6",
            "--lane-concurrency=0",
            "--lane-concurrency=3",
            "--output=",
        ] {
            assert!(options(std::iter::once(flag.into())).is_err());
        }
    }

    #[test]
    fn failed_dns_has_no_fallback() {
        assert_eq!(
            transport::answers(";; status: NXDOMAIN, id: 10"),
            Err("ENOTFOUND")
        );
        assert_eq!(
            transport::answers(";; status: NOERROR, id: 10"),
            Err("ENODATA")
        );
    }
}
