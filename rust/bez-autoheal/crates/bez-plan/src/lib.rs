//! Bounded JSON I/O boundary around the shared functional decision core.
//!
//! This crate has no network, process or scheduler dependencies. The
//! desktop CLI and the small router executable call the same dispatcher. The
//! existing platform owner measures facts, persists returned state, applies
//! only its permitted effects, and verifies the result.

use bez_domain::{codex, geo, infrastructure, openai, routing_profile};
use std::error::Error;
use std::io::{self, Read};
mod durable;
mod xray_readback;

pub const MAX_INPUT_BYTES: usize = 256 * 1024;
pub const MAX_OPENAI_INPUT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_GEO_INPUT_BYTES: usize = 4 * 1024 * 1024;

fn invalid(message: &'static str) -> Box<dyn Error> {
    io::Error::new(io::ErrorKind::InvalidInput, message).into()
}

fn read_input(reader: impl Read, limit: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut input = Vec::new();
    reader.take((limit + 1) as u64).read_to_end(&mut input)?;
    if input.len() > limit {
        return Err(invalid("planner JSON input exceeds command size limit"));
    }
    Ok(input)
}

fn dispatch(input: &[u8], required_family: Option<&str>) -> Result<String, Box<dyn Error>> {
    let value: serde_json::Value = serde_json::from_slice(input)?;
    let family = value.get("family").and_then(serde_json::Value::as_str);
    if let Some(expected) = required_family {
        if family != Some(expected) {
            return Err(invalid(match expected {
                "openai_route" => "openai-plan accepts only the openai_route family",
                "geo_route" => "geo-plan accepts only the geo_route family",
                "routing_profile" => "routing-profile-plan accepts only the routing_profile family",
                _ => "planner family mismatch",
            }));
        }
    }
    let output = match family {
        Some("openai_route") => {
            let request: openai::OpenAiPlanRequest = serde_json::from_value(value)?;
            serde_json::to_string(&openai::plan(&request)?)?
        }
        Some("codex_route") => {
            let request: codex::CodexPlanRequest = serde_json::from_value(value)?;
            serde_json::to_string(&codex::plan(&request)?)?
        }
        Some("geo_route") => {
            let request: geo::GeoPlanRequest = serde_json::from_value(value)?;
            serde_json::to_string(&geo::plan(&request)?)?
        }
        Some("routing_profile") => {
            // Decode from the original bytes so duplicate fields are rejected.
            let request: routing_profile::RoutingRequest = serde_json::from_slice(input)?;
            serde_json::to_string(&request.resolve()?)?
        }
        Some("regional" | "ordered_lane" | "local_repair" | "dual_edge") => {
            let request: infrastructure::InfrastructurePlanRequest = serde_json::from_value(value)?;
            serde_json::to_string(&infrastructure::plan(&request)?)?
        }
        _ => return Err(invalid("unsupported planner family")),
    };
    Ok(format!("{output}\n"))
}

/// Handle only exact shared-engine commands; unrelated commands do not read.
pub fn execute(arguments: &[String], reader: impl Read) -> Result<Option<String>, Box<dyn Error>> {
    let Some(command) = arguments.first().map(String::as_str) else {
        return Ok(None);
    };
    if command == "sync-path" {
        if arguments.len() != 3
            || arguments[1] != "--"
            || arguments[2].is_empty()
            || arguments[2].len() > 4096
        {
            return Err(invalid("expected sync-path -- PATH"));
        }
        durable::sync_path(std::path::Path::new(&arguments[2]))?;
        return Ok(Some("bez.durable-path-sync.v1\n".to_owned()));
    }
    if command == "xray-readback" {
        if arguments.len() != 2 || arguments[1] != "--json" {
            return Err(invalid("expected xray-readback --json"));
        }
        let input = read_input(reader, MAX_INPUT_BYTES)?;
        let (selected_override, strategy) = xray_readback::parse(&input).map_err(invalid)?;
        return Ok(Some(format!(
            "{}\n",
            serde_json::json!({"override": selected_override, "strategy": strategy})
        )));
    }
    if !matches!(
        command,
        "infrastructure-plan"
            | "openai-plan"
            | "geo-plan"
            | "routing-profile-plan"
            | "engine-version"
    ) {
        return Ok(None);
    }
    if arguments.len() != 2 || arguments[1] != "--json" {
        return Err(invalid(
            "expected infrastructure-plan --json, openai-plan --json, geo-plan --json, routing-profile-plan --json or engine-version --json",
        ));
    }
    if command == "engine-version" {
        let capabilities: &[&str] = if cfg!(unix) {
            &["durable_path_sync"]
        } else {
            &[]
        };
        return Ok(Some(format!(
            "{}\n",
            serde_json::json!({
                "schema_version": 1,
                "engine": "bez-autoheal",
                "capabilities": capabilities,
                "version": env!("CARGO_PKG_VERSION"),
                "source_revision": option_env!("BEZ_SOURCE_COMMIT").unwrap_or("unknown"),
                "families": ["regional", "ordered_lane", "local_repair", "dual_edge", "openai_route", "codex_route", "geo_route", "routing_profile"],
                "max_input_bytes": MAX_INPUT_BYTES,
                "openai_max_input_bytes": MAX_OPENAI_INPUT_BYTES,
                "geo_max_input_bytes": MAX_GEO_INPUT_BYTES
            })
        )));
    }
    let (limit, required_family) = match command {
        "openai-plan" => (MAX_OPENAI_INPUT_BYTES, Some("openai_route")),
        "geo-plan" => (MAX_GEO_INPUT_BYTES, Some("geo_route")),
        "routing-profile-plan" => (MAX_INPUT_BYTES, Some("routing_profile")),
        _ => (MAX_INPUT_BYTES, None),
    };
    dispatch(&read_input(reader, limit)?, required_family).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct MustNotRead;
    impl Read for MustNotRead {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("unrelated command read stdin");
        }
    }

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn unrelated_commands_and_metadata_never_read_stdin() {
        for values in [vec![], vec!["status"], vec!["gateway-plan", "--json"]] {
            assert!(execute(&args(&values), MustNotRead).unwrap().is_none());
        }
        let output = execute(&args(&["engine-version", "--json"]), MustNotRead)
            .unwrap()
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["engine"], "bez-autoheal");
    }

    #[test]
    fn unsupported_flags_fail_before_reading_input() {
        for values in [
            vec!["infrastructure-plan"],
            vec!["infrastructure-plan", "--json", "extra"],
            vec!["xray-readback"],
            vec!["xray-readback", "--json", "extra"],
            vec!["engine-version", "--help"],
            vec!["sync-path"],
            vec!["sync-path", "--", ""],
            vec!["sync-path", "--json", "/tmp"],
        ] {
            assert!(execute(&args(&values), MustNotRead).is_err());
        }
    }

    #[test]
    fn xray_readback_boundary_accepts_exact_shape_and_stays_bounded() {
        let arguments = args(&["xray-readback", "--json"]);
        let input = b"- Selecting Override:\n1 relay\n- Selects:\n1 direct\n";
        let result = execute(&arguments, Cursor::new(input)).unwrap().unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&result).unwrap(),
            serde_json::json!({"override": "relay", "strategy": "direct"})
        );
        assert!(execute(&arguments, Cursor::new(b"- Selects:\n1 direct\n")).is_err());
        let mut oversized = Cursor::new(vec![b' '; MAX_INPUT_BYTES + 100]);
        assert!(execute(&arguments, &mut oversized).is_err());
        assert_eq!(oversized.position(), (MAX_INPUT_BYTES + 1) as u64);
    }

    #[test]
    fn large_history_command_cannot_expand_other_families_budget() {
        assert!(execute(
            &args(&["openai-plan", "--json"]),
            Cursor::new(br#"{"family":"codex_route","schema_version":1}"#)
        )
        .unwrap_err()
        .to_string()
        .contains("only the openai_route"));
        assert!(execute(
            &args(&["geo-plan", "--json"]),
            Cursor::new(br#"{"family":"openai_route","schema_version":1}"#)
        )
        .unwrap_err()
        .to_string()
        .contains("only the geo_route"));
    }

    #[test]
    fn input_is_bounded_before_parsing() {
        let exact = vec![b' '; MAX_INPUT_BYTES];
        assert_eq!(
            read_input(Cursor::new(exact), MAX_INPUT_BYTES)
                .unwrap()
                .len(),
            MAX_INPUT_BYTES
        );
        let mut oversized = Cursor::new(vec![b' '; MAX_INPUT_BYTES + 100]);
        assert!(read_input(&mut oversized, MAX_INPUT_BYTES).is_err());
        assert_eq!(oversized.position(), (MAX_INPUT_BYTES + 1) as u64);
        assert!(dispatch(&vec![b' '; MAX_INPUT_BYTES + 1], None).is_err());
        let mut openai_oversized = Cursor::new(vec![b' '; MAX_OPENAI_INPUT_BYTES + 10]);
        assert!(execute(&args(&["openai-plan", "--json"]), &mut openai_oversized).is_err());
        assert_eq!(
            openai_oversized.position(),
            (MAX_OPENAI_INPUT_BYTES + 1) as u64
        );
        let mut geo_oversized = Cursor::new(vec![b' '; MAX_GEO_INPUT_BYTES + 10]);
        assert!(execute(&args(&["geo-plan", "--json"]), &mut geo_oversized).is_err());
        assert_eq!(geo_oversized.position(), (MAX_GEO_INPUT_BYTES + 1) as u64);
    }

    #[test]
    fn malformed_or_unsupported_requests_cannot_produce_a_plan() {
        for input in [
            b"null".as_slice(),
            b"[]".as_slice(),
            b"{}".as_slice(),
            b"{".as_slice(),
            br#"{"family":"not_supported","schema_version":1}"#.as_slice(),
            br#"{"family":"dual_edge","schema_version":2}"#.as_slice(),
        ] {
            assert!(dispatch(input, None).is_err());
        }
    }
}
