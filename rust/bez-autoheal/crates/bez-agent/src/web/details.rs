//! Read-only advanced diagnostics. Measurements never select a mode or rewrite
//! Xray, resolver, proxy or host state.
use super::{operations, ContentType, StatusCode, WebResponse};
use bez_platform::diagnostics::connection::{
    classify_probe_row, diagnostic_report, skipped_row, DiagnosticProbe, DiagnosticProbeInput,
    DiagnosticRow, DiagnosticTiming, DnsReplyStatus, ProbeObservation,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const QUERY: &[u8] =
    b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
const SITE: &str = "https://chatgpt.com/cdn-cgi/trace";
static COMPARE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static POLICY_FETCH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn reply(value: Value) -> WebResponse {
    WebResponse::new(StatusCode::Ok, ContentType::Json, value.to_string())
}
fn policy_rows(config: &Value) -> Result<Vec<Value>, String> {
    let rules = config["routing"]["rules"]
        .as_array()
        .ok_or("routing.rules is missing")?;
    let outbounds: BTreeMap<&str, &str> = config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|value| Some((value["tag"].as_str()?, value["protocol"].as_str()?)))
        .collect();
    let mut rows = Vec::new();
    for rule in rules {
        let tag = rule["ruleTag"].as_str().unwrap_or("");
        let Some(target) = rule["balancerTag"]
            .as_str()
            .or(rule["outboundTag"].as_str())
        else {
            continue;
        };
        if target == "bez-api" || tag.starts_with("bez-canary-") {
            continue;
        }
        let action = match outbounds.get(target) {
            Some(&"freedom") => "direct",
            Some(&"blackhole") => "block",
            _ => "proxy",
        };
        let matches = serde_json::Map::from_iter(
            [
                "domain",
                "ip",
                "port",
                "network",
                "protocol",
                "source",
                "sourcePort",
                "inboundTag",
            ]
            .iter()
            .filter_map(|key| {
                rule.get(key)
                    .map(|value| ((*key).to_owned(), value.clone()))
            }),
        );
        rows.push(json!({"match":matches,"action":action,"target":target,"custom":tag.starts_with("bez-custom-")}));
    }
    Ok(rows)
}
pub(super) fn xray_policy() -> WebResponse {
    let result = (|| -> Result<Value, String> {
        let root = crate::native_cli::state_dir().map_err(|error| error.to_string())?;
        let config = operations::read_json(&root.join("config.json"))?;
        let rules = policy_rows(&config)?;
        let observed = bez_platform::adapters::macos_live::DesktopSnapshot::read(&root).ok();
        Ok(
            json!({"rules":rules,"running":observed.as_ref().map(|value|value.socks_listening),
            "profile":observed.as_ref().map(|value|value.profile.as_str())}),
        )
    })();
    match result {
        Ok(value) => reply(value),
        Err(error) => reply(json!({"rules":[],"running":null,"profile":null,"error":error})),
    }
}
struct CachedPolicy {
    scope: String,
    fetched: Instant,
    payload: Value,
}
fn policy_cache() -> &'static Mutex<Option<CachedPolicy>> {
    static CACHE: OnceLock<Mutex<Option<CachedPolicy>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}
fn fetch_policy(config: &crate::native_cli::ClientConfiguration) -> Result<Value, String> {
    let auth = format!(
        "header = \"Authorization: Bearer {}\"\n",
        config
            .config_token
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    );
    let url = format!(
        "{}/api/user/client-policy?schema=2",
        config.base_url.trim_end_matches('/')
    );
    let result = crate::native_cli::run(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "--config",
            "-",
            "--proto",
            "=https",
            "--fail",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "4",
            "--max-time",
            "12",
            "--max-filesize",
            "1048576",
            &url,
        ],
        Some(auth.as_bytes()),
        15,
    )
    .map_err(|error| error.to_string())?;
    if result.status != 0 {
        return Err(format!("Сервер недоступен: код {}", result.status));
    }
    let value: Value =
        serde_json::from_str(&result.stdout).map_err(|_| "Сервер вернул некорректный JSON")?;
    if !value.is_object() {
        return Err("Сервер вернул некорректную политику".into());
    }
    Ok(value)
}
pub(super) async fn server_policy(force: bool) -> WebResponse {
    let _fetch = POLICY_FETCH.lock().await;
    let config = match crate::native_cli::client_configuration() {
        Ok(value) => value,
        Err(error) => {
            return reply(json!({"policy":null,"fetchedAt":null,"error":error.to_string()}))
        }
    };
    let scope = bez_platform::runtime_update::hash_bytes(
        format!("{}\n{}", config.base_url, config.config_token).as_bytes(),
    );
    let previous = policy_cache().lock().ok().and_then(|cache| {
        cache
            .as_ref()
            .filter(|value| value.scope == scope)
            .map(|value| (value.fetched, value.payload.clone()))
    });
    if !force {
        if let Some((at, payload)) = &previous {
            if at.elapsed() < Duration::from_secs(300) {
                return reply(payload.clone());
            }
        }
    }
    let result = tokio::task::spawn_blocking(move || fetch_policy(&config)).await;
    let payload = match result {
        Ok(Ok(policy)) => json!({"policy":policy,"fetchedAt":operations::utc_stamp(),"error":null}),
        result => {
            let error = match result {
                Ok(Err(error)) => error,
                Err(_) => "Проверка политики прервана".into(),
                _ => unreachable!(),
            };
            let mut payload = previous
                .map(|(_, payload)| payload)
                .unwrap_or_else(|| json!({"policy":null,"fetchedAt":null}));
            payload["error"] = json!(error);
            payload
        }
    };
    // Cache errors briefly as well, so opening the dashboard cannot create an
    // unbounded stream of authentication or offline retries.
    if let Ok(mut cache) = policy_cache().lock() {
        *cache = Some(CachedPolicy {
            scope,
            fetched: Instant::now(),
            payload: payload.clone(),
        });
    }
    reply(payload)
}
struct TemporaryDirectory(PathBuf);
impl TemporaryDirectory {
    fn new() -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!(
            "bez-compare-{}",
            crate::native_cli::secure_token().map_err(|error| error.to_string())?
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).map_err(|error| error.to_string())?;
        Ok(Self(path))
    }
    fn output(&self) -> Result<PathBuf, String> {
        let path = self.0.join("response");
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&path).map_err(|error| error.to_string())?;
        Ok(path)
    }
}
impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn dns_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut position = start;
    let mut consumed = None;
    let mut labels = Vec::new();
    let mut length = 0usize;
    for _ in 0..64 {
        let size = *packet.get(position)?;
        if size == 0 {
            return Some((labels.join("."), consumed.unwrap_or(position + 1)));
        }
        if size & 0xc0 == 0xc0 {
            let pointer =
                ((usize::from(size) & 0x3f) << 8) | usize::from(*packet.get(position + 1)?);
            // DNS compression references an earlier encoded name. This also
            // rejects cyclic or forward pointers with a fixed parsing budget.
            if pointer < 12 || pointer >= position {
                return None;
            }
            consumed.get_or_insert(position + 2);
            position = pointer;
            continue;
        }
        if size & 0xc0 != 0 || size > 63 {
            return None;
        }
        let end = position.checked_add(1 + usize::from(size))?;
        let label = packet.get(position + 1..end)?;
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return None;
        }
        length = length.checked_add(label.len() + 1)?;
        if length > 254 {
            return None;
        }
        labels.push(std::str::from_utf8(label).ok()?.to_ascii_lowercase());
        position = end;
    }
    None
}
fn dns_u16(packet: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *packet.get(offset)?,
        *packet.get(offset + 1)?,
    ]))
}
fn valid_dns_reply(packet: &[u8]) -> bool {
    if packet.len() <= QUERY.len()
        || packet.len() > 65_535
        || packet[..2] != QUERY[..2]
        || packet[2] & 0xfa != 0x80
        || packet[3] & 15 != 0
        || packet[3] & 0x40 != 0
        || packet[4..6] != [0, 1]
        || packet[12..QUERY.len()] != QUERY[12..]
    {
        return false;
    }
    let Some(answers) = dns_u16(packet, 6) else {
        return false;
    };
    let Some(authorities) = dns_u16(packet, 8) else {
        return false;
    };
    let Some(additional) = dns_u16(packet, 10) else {
        return false;
    };
    let count = usize::from(answers) + usize::from(authorities) + usize::from(additional);
    if answers == 0 || count > 256 {
        return false;
    }
    let mut at = QUERY.len();
    let mut cnames = BTreeMap::new();
    let mut addresses = std::collections::BTreeSet::new();
    for index in 0..count {
        let Some((owner, end)) = dns_name(packet, at) else {
            return false;
        };
        let Some(kind) = dns_u16(packet, end) else {
            return false;
        };
        let Some(class) = dns_u16(packet, end + 2) else {
            return false;
        };
        let Some(length) = dns_u16(packet, end + 8) else {
            return false;
        };
        let Some(body) = end.checked_add(10) else {
            return false;
        };
        let Some(next) = body
            .checked_add(usize::from(length))
            .filter(|end| *end <= packet.len())
        else {
            return false;
        };
        if index < usize::from(answers) && class == 1 {
            match kind {
                1 => {
                    if length != 4 {
                        return false;
                    }
                    addresses.insert(owner);
                }
                5 => {
                    let Some((target, consumed)) = dns_name(packet, body) else {
                        return false;
                    };
                    if consumed != next || target.is_empty() {
                        return false;
                    }
                    cnames.insert(owner, target);
                }
                _ => {}
            }
        }
        at = next;
    }
    if at != packet.len() {
        return false;
    }
    let mut name = "example.com";
    for _ in 0..32 {
        if addresses.contains(name) {
            return true;
        }
        let Some(next) = cnames.get(name) else {
            return false;
        };
        name = next;
    }
    false
}
fn observation(status: i32, output: &str, dns_reply: Option<DnsReplyStatus>) -> ProbeObservation {
    let mut result = ProbeObservation {
        http_code: None,
        timing: None,
        curl_exit_code: status,
        dns_reply,
    };
    let fields = output.split_whitespace().collect::<Vec<_>>();
    if fields.len() != 6 {
        return result;
    }
    result.http_code = fields[0]
        .parse::<u16>()
        .ok()
        .filter(|value| (100..=599).contains(value));
    let times = fields[1..]
        .iter()
        .map(|value| value.parse::<f64>())
        .collect::<Result<Vec<_>, _>>();
    let Ok(values) = times else {
        return result;
    };
    if values
        .iter()
        .any(|value| !value.is_finite() || *value < 0.0)
    {
        return result;
    }
    let [dns, tcp, tls, first, total] = [values[0], values[1], values[2], values[3], values[4]];
    let ms = |value: f64| -> u64 { (value.max(0.0) * 1000.0).round().min(u64::MAX as f64) as u64 };
    result.timing = Some(DiagnosticTiming {
        total_ms: Some(ms(total)),
        dns_ms: (dns > 0.0).then(|| ms(dns)),
        tcp_ms: (tcp > 0.0).then(|| ms(tcp - dns)),
        tls_ms: (tls > 0.0).then(|| ms(tls - tcp)),
        first_byte_ms: (first > 0.0).then(|| ms(first)),
    });
    result
}
fn perform_probe(
    probe: DiagnosticProbe,
    label: String,
    socks_port: Option<u16>,
    upstream: &Value,
) -> DiagnosticRow {
    let result = (|| -> Result<ProbeObservation, String> {
        let directory = TemporaryDirectory::new()?;
        let output = directory.output()?;
        let mut args=vec!["-q".to_owned(),"--silent".into(),"--output".into(),
            if probe.is_upstream(){output.to_string_lossy().into_owned()}else{"/dev/null".into()},
            "--connect-timeout".into(),"3".into(),"--max-time".into(),"6".into(),"--max-filesize".into(),"65535".into(),
            "--write-out".into(),"%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}".into()];
        if probe == DiagnosticProbe::Socks {
            let port = socks_port.ok_or("local SOCKS port is unknown")?;
            args.extend([
                "--noproxy".into(),
                "".into(),
                "--socks5-hostname".into(),
                format!("127.0.0.1:{port}"),
            ]);
        } else {
            args.extend(["--noproxy".into(), "*".into()]);
        }
        if probe.is_upstream() {
            let host = upstream["dnsHost"]
                .as_str()
                .ok_or("DNS hostname is missing")?;
            let address = upstream["dnsIp"].as_str().ok_or("DNS address is missing")?;
            if address.parse::<std::net::IpAddr>().is_err()
                || host.is_empty()
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                return Err("invalid upstream metadata".into());
            }
            args.extend([
                "--resolve".into(),
                format!("{host}:443:{address}"),
                "--header".into(),
                "Accept: application/dns-message".into(),
                "--header".into(),
                "Content-Type: application/dns-message".into(),
                "--data-binary".into(),
                "@-".into(),
                format!("https://{host}/dns-query"),
            ]);
        } else {
            args.push(SITE.into());
        }
        let arguments = args.iter().map(String::as_str).collect::<Vec<_>>();
        let response = crate::native_cli::run(
            Path::new("/usr/bin/curl"),
            &arguments,
            probe.is_upstream().then_some(QUERY),
            8,
        )
        .map_err(|error| error.to_string())?;
        let reply = if probe.is_upstream() {
            let mut bytes = Vec::new();
            File::open(output)
                .map_err(|error| error.to_string())?
                .take(65_536)
                .read_to_end(&mut bytes)
                .map_err(|error| error.to_string())?;
            Some(if bytes.len() <= 65_535 && valid_dns_reply(&bytes) {
                DnsReplyStatus::Valid
            } else {
                DnsReplyStatus::Invalid
            })
        } else {
            None
        };
        Ok(observation(response.status, &response.stdout, reply))
    })();
    match result {
        Ok(observed) => classify_probe_row(&DiagnosticProbeInput {
            probe,
            label,
            accepted_http_codes: None,
            observation: observed,
        }),
        Err(_) => DiagnosticRow {
            id: probe,
            label,
            state: bez_platform::diagnostics::connection::DiagnosticState::Error,
            detail: "Не удалось выполнить проверку.".into(),
            http_code: None,
            total_ms: None,
            dns_ms: None,
            tcp_ms: None,
            tls_ms: None,
            first_byte_ms: None,
        },
    }
}
pub(super) async fn connection_compare() -> WebResponse {
    let _lock = match COMPARE.try_lock() {
        Ok(value) => value,
        Err(_) => {
            return WebResponse::new(
                StatusCode::Conflict,
                ContentType::Json,
                json!({"error":"Сравнение уже выполняется","code":"diagnostics_busy"}).to_string(),
            )
        }
    };
    let snapshot = match tokio::task::spawn_blocking(crate::native_cli::snapshot).await {
        Ok(Ok(value)) => value,
        _ => {
            return super::native_failure(
                "state_unavailable",
                "Не удалось прочитать состояние соединения",
            )
        }
    };
    let active = snapshot["smartDns"]["active"] == true;
    let running = snapshot["running"] == true;
    let configured = snapshot["smartDns"]["configured"] == true;
    let socks_port = snapshot["proxy"]["socks"]
        .as_str()
        .and_then(|value| value.strip_prefix("socks5h://127.0.0.1:"))
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| *value != 0);
    let upstream: Value = match serde_json::from_str(include_str!("assets/network_checks.json")) {
        Ok(value) => value,
        Err(_) => {
            return super::native_failure(
                "diagnostics_unavailable",
                "Не удалось прочитать контрольный адрес DNS",
            )
        }
    };
    let mut jobs = tokio::task::JoinSet::new();
    let mut rows = BTreeMap::new();
    for (index, probe, label, skip) in [
        (
            0,
            DiagnosticProbe::SmartDns,
            "Smart DNS · системный путь".to_owned(),
            (!active).then_some(if snapshot["smartDns"]["configured"].is_null() {
                "Состояние Smart DNS не подтверждено."
            } else if configured {
                "Smart DNS задан, но сейчас не обслуживает эту сеть."
            } else {
                "Smart DNS выключен."
            }),
        ),
        (
            1,
            DiagnosticProbe::Socks,
            "SOCKS · тот же сайт".into(),
            (!running || socks_port.is_none())
                .then_some("Локальный Xray выключен или его порт неизвестен."),
        ),
        (
            2,
            DiagnosticProbe::Upstream,
            format!(
                "Контрольный DoH · {}",
                upstream["dnsIp"].as_str().unwrap_or("?")
            ),
            None,
        ),
    ] {
        if let Some(reason) = skip {
            rows.insert(index, skipped_row(probe, label, reason));
        } else {
            let metadata = upstream.clone();
            jobs.spawn_blocking(move || {
                (index, perform_probe(probe, label, socks_port, &metadata))
            });
        }
    }
    while let Some(result) = jobs.join_next().await {
        match result {
            Ok((index, row)) => {
                rows.insert(index, row);
            }
            Err(_) => {
                return super::native_failure(
                    "diagnostics_interrupted",
                    "Проверка соединения прервана",
                )
            }
        }
    }
    reply(
        serde_json::to_value(diagnostic_report(
            active,
            operations::utc_stamp(),
            rows.into_values().collect(),
        ))
        .unwrap_or(Value::Null),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn answer() -> Vec<u8> {
        let mut packet = QUERY.to_vec();
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[6] = 0;
        packet[7] = 1;
        packet.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34,
        ]);
        packet
    }
    #[test]
    fn doh_requires_a_complete_answer_for_the_exact_question() {
        assert!(valid_dns_reply(&answer()));
        let mut short = answer();
        short.truncate(QUERY.len() + 1);
        assert!(!valid_dns_reply(&short));
        let mut wrong = answer();
        wrong[13] = b'x';
        assert!(!valid_dns_reply(&wrong));
        let mut truncated = answer();
        truncated[2] |= 2;
        assert!(!valid_dns_reply(&truncated));
        let mut no_answer = QUERY.to_vec();
        no_answer[2] = 0x81;
        no_answer[3] = 0x80;
        assert!(!valid_dns_reply(&no_answer));
    }
    #[test]
    fn doh_compression_must_be_bounded_and_answers_must_match_the_question() {
        let mut cycle = answer();
        cycle[QUERY.len()] = 0xc0;
        cycle[QUERY.len() + 1] = QUERY.len() as u8;
        assert!(!valid_dns_reply(&cycle));
        let mut unrelated = answer();
        unrelated[QUERY.len()] = 0xc0;
        unrelated[QUERY.len() + 1] = 20;
        assert!(!valid_dns_reply(&unrelated));
        let mut cname = QUERY.to_vec();
        cname[2] = 0x81;
        cname[3] = 0x80;
        cname[7] = 2;
        cname.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 8]);
        let alias = cname.len();
        cname.extend_from_slice(b"\x05alias\xc0\x0c");
        cname.extend_from_slice(&[
            0xc0,
            alias as u8,
            0,
            1,
            0,
            1,
            0,
            0,
            0,
            60,
            0,
            4,
            93,
            184,
            216,
            34,
        ]);
        assert!(valid_dns_reply(&cname));
        cname.push(0);
        assert!(!valid_dns_reply(&cname));
    }
    #[test]
    fn policy_view_omits_internal_routes_and_outbound_credentials() {
        let value = json!({"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"secret-route","protocol":"vless","settings":{"password":"private"}}],
            "routing":{"rules":[{"ruleTag":"bez-canary-node-secret-route","inboundTag":["probe"],"outboundTag":"secret-route"},
                {"outboundTag":"bez-api"},{"ruleTag":"bez-custom-direct","domain":["full:example.org"],"outboundTag":"direct"},
                {"ip":["1.1.1.1/32"],"balancerTag":"bez-de"}]}});
        let rows = policy_rows(&value).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["action"], "direct");
        assert_eq!(rows[0]["custom"], true);
        assert!(!serde_json::to_string(&rows).unwrap().contains("private"));
    }
    #[test]
    fn curl_timings_are_measured_deltas_and_http_denial_is_limited() {
        let value = observation(63, "403 0.010 0.020 0.050 0.100 0.200", None);
        assert_eq!(value.timing.as_ref().unwrap().tcp_ms, Some(10));
        assert_eq!(value.timing.as_ref().unwrap().tls_ms, Some(30));
        let row = classify_probe_row(&DiagnosticProbeInput {
            probe: DiagnosticProbe::Socks,
            label: "SOCKS".into(),
            accepted_http_codes: None,
            observation: value,
        });
        assert_eq!(
            row.state,
            bez_platform::diagnostics::connection::DiagnosticState::Limited
        );
        assert!(observation(0, "200 nan 1 1 1 1", None).timing.is_none());
    }
}
