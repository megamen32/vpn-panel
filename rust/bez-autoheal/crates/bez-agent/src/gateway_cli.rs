//! Thin JSON boundary for the existing gateway's probe and policy adapters.
//!
//! The gateway owns cadence, persistence and applying plans. These commands
//! perform one bounded operation and exit; they do not start a controller.

use bez_domain::telegram::{plan, TelegramPlanRequest};
use bez_domain::ErrorClass;
use bez_probes::telegram_mtproto::{probe_proxy, ProxyProtocol};
use serde::{Deserialize, Serialize};
use std::error::Error;
use std::io::Read;
use std::net::SocketAddr;

const MAX_INPUT_BYTES: usize = 256 * 1024;
const SCHEMA_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GatewayCommand {
    Probe,
    Plan,
    Schedule,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum InputProtocol {
    Socks5,
    HttpConnect,
}

impl From<InputProtocol> for ProxyProtocol {
    fn from(value: InputProtocol) -> Self {
        match value {
            InputProtocol::Socks5 => Self::Socks5,
            InputProtocol::HttpConnect => Self::HttpConnect,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeInput {
    schema_version: u16,
    endpoint: SocketAddr,
    protocol: InputProtocol,
    timeout_ms: u64,
}

#[derive(Debug, Serialize)]
struct ProbeOutput {
    schema_version: u16,
    kind: &'static str,
    ok: bool,
    latency_ms: Option<u32>,
    error: Option<ErrorClass>,
}

fn invalid(message: &'static str) -> Box<dyn Error> {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message).into()
}

fn command(arguments: &[String]) -> Result<Option<GatewayCommand>, Box<dyn Error>> {
    let selected = match arguments.first().map(String::as_str) {
        Some("gateway-probe") => GatewayCommand::Probe,
        Some("gateway-plan") => GatewayCommand::Plan,
        Some("telegram-probe-schedule") => GatewayCommand::Schedule,
        _ => return Ok(None),
    };
    if arguments.len() != 2 || arguments[1] != "--json" {
        if selected == GatewayCommand::Schedule {
            return Err(invalid("expected telegram-probe-schedule --json"));
        }
        return Err(invalid(
            "expected gateway-probe --json or gateway-plan --json",
        ));
    }
    Ok(Some(selected))
}

fn read_input(reader: impl Read) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut input = Vec::new();
    reader
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut input)?;
    if input.len() > MAX_INPUT_BYTES {
        return Err(invalid("gateway JSON input exceeds 256 KiB"));
    }
    Ok(input)
}

fn parse_probe(input: &[u8]) -> Result<ProbeInput, Box<dyn Error>> {
    let request: ProbeInput = serde_json::from_slice(input)?;
    if request.schema_version != SCHEMA_VERSION {
        return Err(invalid("unsupported gateway probe schema version"));
    }
    if !(1..=10_000).contains(&request.timeout_ms) {
        return Err(invalid("gateway probe timeout_ms must be 1..10000"));
    }
    if request.endpoint.port() == 0 {
        return Err(invalid("gateway probe endpoint port must be nonzero"));
    }
    Ok(request)
}

async fn execute_input(selected: GatewayCommand, input: &[u8]) -> Result<String, Box<dyn Error>> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(invalid("gateway JSON input exceeds 256 KiB"));
    }
    let output = match selected {
        GatewayCommand::Schedule => {
            return bez_plan::telegram_probe_schedule::execute(&["--json".to_owned()], input);
        }
        GatewayCommand::Plan => {
            let request: TelegramPlanRequest = serde_json::from_slice(input)?;
            serde_json::to_string(&plan(&request)?)?
        }
        GatewayCommand::Probe => {
            // Complete validation before any socket or entropy side effect.
            let request = parse_probe(input)?;
            let result = probe_proxy(
                request.endpoint,
                request.protocol.into(),
                request.timeout_ms,
            )
            .await;
            let response = match result {
                Ok(latency_ms) => ProbeOutput {
                    schema_version: SCHEMA_VERSION,
                    kind: "telegram_mtproto",
                    ok: true,
                    latency_ms: Some(latency_ms),
                    error: None,
                },
                Err(error) => ProbeOutput {
                    schema_version: SCHEMA_VERSION,
                    kind: "telegram_mtproto",
                    ok: false,
                    latency_ms: None,
                    error: Some(error.error_class()),
                },
            };
            serde_json::to_string(&response)?
        }
    };
    Ok(format!("{output}\n"))
}

/// Handle only the exact JSON gateway commands.
///
/// Unrelated commands return None without reading stdin. Invalid input is a
/// command error; a completed negative probe is valid JSON and a normal exit.
pub async fn execute(arguments: &[String]) -> Result<Option<String>, Box<dyn Error>> {
    if arguments
        .first()
        .is_some_and(|command| command == "proxy5-cache-health")
    {
        return bez_plan::proxy5_cache_health::execute(&arguments[1..], std::io::stdin().lock())
            .map(Some);
    }
    let Some(selected) = command(arguments)? else {
        return Ok(None);
    };
    let input = read_input(std::io::stdin().lock())?;
    execute_input(selected, &input).await.map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::io::Cursor;
    use std::time::Duration;
    use tokio::net::TcpListener;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    fn valid_probe(endpoint: SocketAddr) -> Value {
        json!({
            "schema_version": 1,
            "endpoint": endpoint.to_string(),
            "protocol": "socks5",
            "timeout_ms": 100
        })
    }

    #[tokio::test]
    async fn unrelated_commands_do_not_read_stdin_or_change_existing_dispatch() {
        for values in [vec![], vec!["status"], vec!["run"], vec!["native", "probe"]] {
            assert_eq!(execute(&args(&values)).await.unwrap(), None);
        }
        assert_eq!(
            command(&args(&["gateway-probe", "--json"])).unwrap(),
            Some(GatewayCommand::Probe)
        );
        assert_eq!(
            command(&args(&["gateway-plan", "--json"])).unwrap(),
            Some(GatewayCommand::Plan)
        );
        for values in [
            vec!["gateway-probe"],
            vec!["gateway-plan", "--help"],
            vec!["gateway-probe", "--json", "extra"],
        ] {
            assert!(execute(&args(&values)).await.is_err());
        }
    }

    #[test]
    fn bounded_reader_accepts_the_exact_limit_and_reads_only_one_extra_byte() {
        let exact = vec![b' '; MAX_INPUT_BYTES];
        assert_eq!(
            read_input(Cursor::new(exact)).unwrap().len(),
            MAX_INPUT_BYTES
        );
        let mut too_large = Cursor::new(vec![b' '; MAX_INPUT_BYTES + 100]);
        assert!(read_input(&mut too_large).is_err());
        assert_eq!(too_large.position(), (MAX_INPUT_BYTES + 1) as u64);
    }

    #[tokio::test]
    async fn invalid_schema_fields_types_and_limits_are_rejected_before_network() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let original = valid_probe(endpoint);
        let mut invalid_requests = Vec::new();
        for (field, value) in [
            ("schema_version", json!(2)),
            ("schema_version", json!("1")),
            ("timeout_ms", json!(0)),
            ("timeout_ms", json!(10_001)),
            ("timeout_ms", json!("100")),
            ("timeout_ms", json!(-1)),
            ("timeout_ms", json!(true)),
            ("endpoint", json!("localhost:1080")),
            ("endpoint", json!("127.0.0.1:0")),
            ("protocol", json!("http")),
            ("unrecognized", json!(true)),
        ] {
            let mut input = original.clone();
            input[field] = value;
            invalid_requests.push(serde_json::to_vec(&input).unwrap());
        }
        invalid_requests.extend([
            b"null".to_vec(),
            b"[]".to_vec(),
            b"{}".to_vec(),
            b"{".to_vec(),
        ]);
        invalid_requests.push(vec![b' '; MAX_INPUT_BYTES + 1]);
        for input in invalid_requests {
            assert!(execute_input(GatewayCommand::Probe, &input).await.is_err());
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn negative_health_is_successful_json_with_nullable_latency() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let request = valid_probe(listener.local_addr().unwrap());
        drop(listener);
        let output = execute_input(
            GatewayCommand::Probe,
            &serde_json::to_vec(&request).unwrap(),
        )
        .await
        .unwrap();
        let value: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(
            value,
            json!({
                "schema_version": 1,
                "kind": "telegram_mtproto",
                "ok": false,
                "latency_ms": null,
                "error": "connection_refused"
            })
        );
        assert!(output.ends_with('\n'));
    }

    #[tokio::test]
    async fn plan_uses_the_domain_wire_contract_and_rejects_unknown_nested_fields() {
        let candidate = json!({
            "id": "reserve", "tier": 1, "geo_ok": true, "country": "FI",
            "geo_checked_at_ms": 99000, "protocol_ok": true,
            "protocol_checked_at_ms": 99000, "protocol_success_streak": 2,
            "latency_ms": 120.0
        });
        let input = json!({
            "schema_version": 1, "now_ms": 100000, "current": "removed",
            "candidates": [candidate]
        });
        let output = execute_input(GatewayCommand::Plan, &serde_json::to_vec(&input).unwrap())
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&output).unwrap(),
            json!({
                "schema_version": 1, "selected": "reserve",
                "eligible": ["reserve"], "reason": "failover"
            })
        );
        for field in ["schema_version", "now_ms"] {
            let mut invalid_input = input.clone();
            invalid_input[field] = json!(0);
            assert!(execute_input(
                GatewayCommand::Plan,
                &serde_json::to_vec(&invalid_input).unwrap()
            )
            .await
            .is_err());
        }
        let mut unknown = input.clone();
        unknown["restart"] = json!(true);
        assert!(
            execute_input(GatewayCommand::Plan, &serde_json::to_vec(&unknown).unwrap())
                .await
                .is_err()
        );
        let mut unknown_nested = input;
        unknown_nested["candidates"][0]["extra"] = json!(true);
        assert!(execute_input(
            GatewayCommand::Plan,
            &serde_json::to_vec(&unknown_nested).unwrap()
        )
        .await
        .is_err());
    }
}
