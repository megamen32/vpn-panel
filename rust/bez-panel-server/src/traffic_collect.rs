//! Panel-side collector. One read-only request per configured Xray process per minute.
use super::{vps_io, Store};
use bez_panel_server::traffic_stats as stats;
use serde::Deserialize;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    time::Duration,
};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Source {
    vps: Option<String>,
    unit: Option<String>,
    container: Option<String>,
    xray: String,
    port: u16,
    // Required: the coordinator must review every transport credential before
    // enrollment. Use an empty list only if no counted inbound receives one.
    exclude_emails: BTreeSet<String>,
    #[serde(default)]
    aliases: BTreeMap<String, i64>,
    #[serde(default)]
    mixed_aliases: BTreeMap<String, i64>,
}

#[derive(Clone, Default)]
pub(super) enum Sources {
    #[default]
    Off,
    Invalid,
    On(Vec<(String, Source, Option<vps_io::Target>)>),
}

pub(super) fn protects(sources: &Sources, target_id: &str) -> bool {
    match sources {
        Sources::Invalid => true,
        Sources::On(sources) => sources
            .iter()
            .any(|(_, _, target)| target.as_ref().is_some_and(|t| t.id == target_id)),
        Sources::Off => false,
    }
}

fn safe(s: &str, extra: &[u8]) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

fn sources(config: &Value) -> Option<Sources> {
    let Some(value) = config.get("xray_traffic_sources") else {
        return Some(Sources::Off);
    };
    let sources: BTreeMap<String, Source> = serde_json::from_value(value.clone()).ok()?;
    let mut seen = std::collections::BTreeSet::new();
    let mut result = Vec::new();
    for (id, mut source) in sources {
        let process = match (&source.unit, &source.container) {
            (Some(unit), None)
                if unit.ends_with(".service") && !unit.starts_with('-') && safe(unit, b"_.@-") =>
            {
                (false, unit)
            }
            (None, Some(container))
                if !container.starts_with(['-', '.']) && safe(container, b"_.-") =>
            {
                (true, container)
            }
            _ => return None,
        };
        if id.len() > 64
            || !safe(&id, b"_-")
            || !source.xray.starts_with('/')
            || !safe(&source.xray, b"/_.-")
            || source.port == 0
            || !seen.insert((source.vps.clone(), process.0, process.1.clone()))
        {
            return None;
        }
        let target = match &source.vps {
            None => None,
            Some(id) if !id.is_empty() => Some(vps_io::select(config, Some(id))?),
            _ => return None,
        };
        source.exclude_emails = source
            .exclude_emails
            .iter()
            .chain(source.mixed_aliases.keys())
            .map(|name| stats::canonical(name))
            .collect();
        result.push((id, source, target));
    }
    Some(if result.is_empty() {
        Sources::Off
    } else {
        Sources::On(result)
    })
}

pub(super) async fn load() -> Sources {
    let path = vps_io::config_path();
    match vps_io::read_config(&path).await {
        Ok(config) => sources(&config).unwrap_or(Sources::Invalid),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Sources::Off,
        Err(_) => Sources::Invalid,
    }
}

fn command(source: &Source) -> String {
    // All interpolated fields were constrained by sources(). No sample may
    // straddle process replacement. In a container Xray must be PID 1.
    let query = stats::query(&source.xray, source.port, true);
    let (generation, read) = match (&source.unit, &source.container) {
        (Some(unit), None) => (
            format!("systemctl show --property=InvocationID --property=MainPID -- {unit}"),
            query,
        ),
        (None, Some(container)) => (
            format!(
                r#"meta=$(sudo -n docker inspect --type container --format '{{{{.Id}}}} {{{{.State.Pid}}}} {{{{.State.StartedAt}}}}' {container})
    set -- $meta
    epoch=$(printf '%s' "$meta" | sha256sum | cut -c1-32)
    printf 'InvocationID=%s\nMainPID=%s\n' "$epoch" "$2""#
            ),
            format!("sudo -n docker exec {container} {query}"),
        ),
        _ => unreachable!("validated process selector"),
    };
    format!(
        r#"set -eu
read_generation() {{
    {generation}
}}
before=$(read_generation)
printf '%s\n\n' "$before"
{read}
after=$(read_generation)
test "$before" = "$after""#
    )
}

fn response(raw: &str) -> Option<(String, &str)> {
    let (meta, body) = raw.split_once("\n\n")?;
    let mut lines = meta.lines();
    let invocation = meta.lines().find_map(|s| s.strip_prefix("InvocationID="))?;
    let pid: u32 = lines
        .find_map(|s| s.strip_prefix("MainPID="))?
        .parse()
        .ok()?;
    (pid > 0 && invocation.len() == 32 && invocation.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| (format!("{invocation}:{pid}"), body))
}

async fn read(source: &Source, target: Option<&vps_io::Target>) -> Option<String> {
    let cmd = command(source);
    if let Some(target) = target {
        vps_io::ssh_exec_verified(
            target,
            &cmd,
            12_000,
            &PathBuf::from(std::env::var_os("VPN_PANEL_XRAY_TRAFFIC_KNOWN_HOSTS")?),
        )
        .await
        .ok()
    } else {
        let out = tokio::time::timeout(
            Duration::from_secs(12),
            tokio::process::Command::new("sh")
                .arg("-c")
                .arg(cmd)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .ok()?
        .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).ok())
            .flatten()
    }
}

async fn sample(
    db: &PgPool,
    id: &str,
    source: &Source,
    target: Option<&vps_io::Target>,
    logins: &[(String, i64)],
) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    // Serialize the entire read + commit across panel replicas, without adding a pool.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("bez-traffic:{id}"))
        .execute(&mut *tx)
        .await?;
    let time: String = sqlx::query_scalar("SELECT clock_timestamp()::text")
        .fetch_one(&mut *tx)
        .await?;
    let raw = read(source, target).await;
    let owners = stats::owners(
        logins
            .iter()
            .cloned()
            .chain(source.aliases.iter().map(|(name, id)| (name.clone(), *id))),
        &source.exclude_emails,
    );
    record(&mut tx, id, &time, raw.as_deref(), &owners).await?;
    tx.commit().await
}

async fn record(
    db: &mut PgConnection,
    id: &str,
    time: &str,
    raw: Option<&str>,
    owners: &BTreeMap<String, Option<i64>>,
) -> Result<(), sqlx::Error> {
    let snapshot = raw
        .and_then(response)
        .and_then(|(generation, body)| Some((generation, stats::parse(body, stats::USERS).ok()?)));
    let Some((generation, counters)) = snapshot else {
        sqlx::query("INSERT INTO bez_traffic_sources(source) VALUES ($1) ON CONFLICT (source) DO UPDATE SET failed = true")
            .bind(id).execute(&mut *db).await?;
        return Ok(());
    };
    let previous: Option<(String, String, String)> = sqlx::query_as(
        "SELECT generation, baseline::text, last_success::text FROM bez_traffic_sources WHERE source = $1 AND generation IS NOT NULL")
        .bind(id).fetch_optional(&mut *db).await?;
    let same = previous
        .as_ref()
        .is_some_and(|(old, _, _)| old == &generation);
    let baseline = previous
        .as_ref()
        .map(|(_, baseline, _)| serde_json::from_str::<stats::Snapshot>(baseline))
        .transpose()
        .map_err(|error| sqlx::Error::Decode(Box::new(error)))?;
    let (next, diff, reset) = stats::delta(baseline.as_ref(), counters, owners, same);
    if let Some((_, _, last)) = previous.filter(|_| !same || reset) {
        sqlx::query("INSERT INTO bez_traffic_gaps(source, day)
            SELECT $1, days::date FROM generate_series(
                greatest(($2::text::timestamptz AT TIME ZONE 'Europe/Moscow')::date,
                         ($3::text::timestamptz AT TIME ZONE 'Europe/Moscow')::date - 29)::timestamp,
                ($3::text::timestamptz AT TIME ZONE 'Europe/Moscow')::date::timestamp, interval '1 day') days
            ON CONFLICT DO NOTHING")
            .bind(id).bind(last).bind(time).execute(&mut *db).await?;
    }
    sqlx::query(
        "INSERT INTO bez_traffic_daily(account_id, source, day, up, down)
        SELECT a.id, $1, ($2::text::timestamptz AT TIME ZONE 'Europe/Moscow')::date, d.up, d.down
        FROM jsonb_to_recordset($3::text::jsonb) d(account_id bigint, up bigint, down bigint)
        JOIN accounts a ON a.id=d.account_id WHERE d.up > 0 OR d.down > 0
        ON CONFLICT (account_id, source, day) DO UPDATE
        SET up = bez_traffic_daily.up + excluded.up, down = bez_traffic_daily.down + excluded.down",
    )
    .bind(id)
    .bind(time)
    .bind(stats::rows(diff).to_string())
    .execute(&mut *db)
    .await?;
    sqlx::query("INSERT INTO bez_traffic_sources(source,generation,baseline,first_success,last_success,failed)
        VALUES ($1,$2,$3::text::jsonb,$4::text::timestamptz,$4::text::timestamptz,false)
        ON CONFLICT (source) DO UPDATE SET generation = excluded.generation, baseline = excluded.baseline,
            first_success = coalesce(bez_traffic_sources.first_success, excluded.first_success),
            last_success = excluded.last_success, failed = false")
        .bind(id).bind(generation).bind(serde_json::to_value(next).map_err(|error| sqlx::Error::Encode(Box::new(error)))?.to_string()).bind(time)
        .execute(&mut *db).await?;
    Ok(())
}

async fn identities<'e>(db: impl sqlx::PgExecutor<'e>) -> Result<Vec<(String, i64)>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (String, i64, Option<i64>)>(
        "SELECT login::text, id, NULL::bigint FROM accounts
         UNION ALL
         SELECT a.login::text, a.id, vc.id
         FROM vpn_clients vc JOIN accounts a ON a.id = vc.account_id",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(login, account, key)| {
            (
                match key {
                    Some(key) => bez_panel_server::xray_user_email(&login, key),
                    None => login,
                },
                account,
            )
        })
        .collect())
}

pub(super) fn start(db: PgPool, sources: Sources) {
    if let Sources::On(sources) = sources {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let Ok(logins) = identities(&db).await else {
                    eprintln!("Xray traffic poll could not load panel identities");
                    continue;
                };
                for (id, source, target) in &sources {
                    if sample(&db, id, source, target.as_ref(), &logins)
                        .await
                        .is_err()
                    {
                        eprintln!("Xray traffic poll could not commit");
                    }
                }
            }
        });
    }
}

pub(super) async fn detail(store: &Store, id: i64) -> Value {
    let (ids, mixed) = match &store.traffic {
        Sources::On(sources) => (
            sources
                .iter()
                .map(|(id, _, _)| id.clone())
                .collect::<Vec<_>>(),
            sources
                .iter()
                .any(|(_, source, _)| source.mixed_aliases.values().any(|mixed| *mixed == id)),
        ),
        Sources::Off => return serde_json::json!({"state":"off"}),
        Sources::Invalid => return serde_json::json!({"state":"error"}),
    };
    sqlx::query_scalar::<_, String>(include_str!("traffic_detail.sql"))
        .bind(id)
        .bind(ids)
        .bind(mixed)
        .fetch_one(&store.db)
        .await
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_else(|| serde_json::json!({"state":"error"}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generation_and_command_are_read_only() {
        let response_text = "MainPID=25\nInvocationID=0123456789abcdef0123456789abcdef\n\n{}";
        assert_eq!(
            response(response_text).unwrap().0,
            "0123456789abcdef0123456789abcdef:25"
        );
        assert!(response(&response_text.replace("PID=25", "PID=0")).is_none());
        let source = Source {
            vps: None,
            unit: Some("example.service".into()),
            container: None,
            xray: "/example/xray".into(),
            port: 10085,
            exclude_emails: BTreeSet::new(),
            aliases: BTreeMap::new(),
            mixed_aliases: BTreeMap::new(),
        };
        let cmd = command(&source);
        assert!(cmd.contains("--server=127.0.0.1:10085"));
        assert!(!cmd.contains("reset"));
        let script = format!(
            "systemctl() {{ printf '%s\\n' MainPID=25 InvocationID=0123456789abcdef0123456789abcdef; }}\n{cmd}"
        )
        .replace("/example/xray", "/bin/echo");
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .output()
            .unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(response(&stdout).unwrap().1.starts_with("api statsquery "));
        let cmd = command(&Source {
            unit: None,
            container: Some("example".into()),
            ..source
        });
        assert!(cmd.contains("docker inspect --type container"));
        assert!(cmd
            .contains("docker exec example /example/xray api statsquery --server=127.0.0.1:10085"));
        assert!(!cmd.contains("reset"));
    }
    #[tokio::test]
    #[ignore = "requires an isolated PostgreSQL at BEZ_TRAFFIC_TEST_DATABASE_URL"]
    async fn traffic_postgres_loss_replay_and_restart() {
        let url = std::env::var("BEZ_TRAFFIC_TEST_DATABASE_URL").unwrap();
        let db = PgPool::connect(&url).await.unwrap();
        let mut tx = db.begin().await.unwrap();
        sqlx::raw_sql(
            "
            create temporary table accounts(id bigint primary key, login text not null);
            create temporary table vpn_clients(id bigint primary key, account_id bigint not null);
            insert into accounts values (5, 'alice');
            insert into vpn_clients values (11, 5), (12, 5);",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        // Keep all fixture tables in the transaction's temporary schema.
        let schema = include_str!("traffic.sql").replace("create table", "create temporary table");
        sqlx::raw_sql(&schema).execute(&mut *tx).await.unwrap();
        let now: String = sqlx::query_scalar("SELECT now()::text")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let invoke = |generation: u8, up: i64| {
            format!(
            "MainPID=1\nInvocationID={generation:032x}\n\n{{\"stat\":[{{\"name\":\"user>>>alice>>>traffic>>>uplink\",\"value\":{up}}}]}}"
        )
        };
        let owners = stats::owners(identities(&mut *tx).await.unwrap(), &BTreeSet::new());
        assert_eq!(owners["alice"], Some(5));
        assert_eq!(owners["alice#11"], Some(5));
        assert_eq!(owners["alice#12"], Some(5));
        for (source, generation) in [("first", 1), ("second", 3)] {
            record(&mut tx, source, &now, Some(&invoke(generation, 0)), &owners)
                .await
                .unwrap();
        }
        record(&mut tx, "first", &now, Some(&invoke(1, 100)), &owners)
            .await
            .unwrap();
        record(&mut tx, "first", &now, None, &owners).await.unwrap();
        let query = include_str!("traffic_detail.sql");
        let detail = |raw: String| serde_json::from_str::<Value>(&raw).unwrap();
        let raw: String = sqlx::query_scalar(query)
            .bind(5i64)
            .bind(vec!["first", "second"])
            .bind(false)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let during_failure = detail(raw);
        assert_eq!(during_failure["unavailable"], 1);
        assert_eq!(during_failure["todayUp"], "100");
        for (source, generation, volume) in [
            ("first", 1, 180),
            ("first", 1, 180),
            ("first", 2, 220),
            ("second", 3, 10),
        ] {
            record(
                &mut tx,
                source,
                &now,
                Some(&invoke(generation, volume)),
                &owners,
            )
            .await
            .unwrap();
        }
        let renamed = stats::owners(
            [("new-alice".into(), 5), ("alice".into(), 5)],
            &BTreeSet::new(),
        );
        record(
            &mut tx,
            "first",
            &now,
            Some(&invoke(2, 7).replace(">>>alice>>>", ">>>new-alice>>>")),
            &renamed,
        )
        .await
        .unwrap();
        let raw: String = sqlx::query_scalar(query)
            .bind(5i64)
            .bind(vec!["first", "second"])
            .bind(false)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let after = detail(raw);
        assert_eq!(after["unavailable"], 0);
        assert_eq!(after["todayUp"], "417");
        assert_eq!(after["monthUp"], "417");
        assert_eq!(after["gap"], true);
        tx.rollback().await.unwrap();
    }
}
