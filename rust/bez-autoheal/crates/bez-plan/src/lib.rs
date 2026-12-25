//! Bounded JSON I/O boundary around the shared functional decision core.
//!
//! This crate has no network, process or scheduler dependencies. The
//! desktop CLI and the small router executable call the same dispatcher. The
//! existing platform owner measures facts, persists returned state, applies
//! only its permitted effects, and verifies the result.

use bez_domain::{codex, geo, infrastructure, openai};
use std::error::Error;
use std::io::{self, Read};
mod durable;
pub mod proxy5_cache_health;
pub mod telegram_probe_schedule;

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

/// Parse, validate and calculate one plan. No effects are performed here.
pub fn plan_json(input: &[u8]) -> Result<String, Box<dyn Error>> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(invalid("planner JSON input exceeds 256 KiB"));
    }
    dispatch(input, None)
}

fn dispatch(input: &[u8], required_family: Option<&str>) -> Result<String, Box<dyn Error>> {
    let value: serde_json::Value = serde_json::from_slice(input)?;
    let family = value.get("family").and_then(serde_json::Value::as_str);
    if let Some(expected) = required_family {
        if family != Some(expected) {
            return Err(invalid(match expected {
                "openai_route" => "openai-plan accepts only the openai_route family",
                "geo_route" => "geo-plan accepts only the geo_route family",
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
    if command == "xray-regional-route" {
        if arguments.len() != 2 || arguments[1] != "--json" {
            return Err(invalid("expected xray-regional-route --json"));
        }
        let input = read_input(reader, MAX_INPUT_BYTES)?;
        let facts: bez_domain::xray_regional_route::RegionalFacts = serde_json::from_slice(&input)?;
        let plan = bez_domain::xray_regional_route::plan_regional_routes(&facts);
        return Ok(Some(format!("{}\n", serde_json::to_string(&plan)?)));
    }
    if command == "lan-vusa-edge-plan" {
        if arguments.len() != 2 || arguments[1] != "--json" {
            return Err(invalid("expected lan-vusa-edge-plan --json"));
        }
        let input = read_input(reader, MAX_INPUT_BYTES)?;
        let rules: Vec<bez_domain::lan_vusa_edge_plan::RuleMetadata> =
            serde_json::from_slice(&input)?;
        let plan = bez_domain::lan_vusa_edge_plan::plan_vusa_edge(&rules);
        return Ok(Some(format!("{}\n", serde_json::to_string(&plan)?)));
    }
    if command == "lan-us-selector" {
        if arguments.len() != 2 || arguments[1] != "--json" {
            return Err(invalid("expected lan-us-selector --json"));
        }
        let input = read_input(reader, MAX_INPUT_BYTES)?;
        let facts: bez_domain::lan_us_selector::UsPoolFacts = serde_json::from_slice(&input)?;
        let plan = bez_domain::lan_us_selector::select_us_lane(&facts);
        return Ok(Some(format!("{}\n", serde_json::to_string(&plan)?)));
    }
    if command == "lan-lane-selection" {
        if arguments.len() != 2 || arguments[1] != "--json" {
            return Err(invalid("expected lan-lane-selection --json"));
        }
        let input = read_input(reader, MAX_INPUT_BYTES)?;
        let candidates: Vec<bez_domain::lan_lane_selection::LaneCandidate> =
            serde_json::from_slice(&input)?;
        let indices = bez_domain::lan_lane_selection::select_lane_candidates(&candidates);
        return Ok(Some(format!("{}\n", serde_json::to_string(&indices)?)));
    }
    if command == "service-catalog-projection" {
        use bez_domain::service_catalog::active_projection;
        let with_lan_rules = arguments.len() == 3 && arguments[2] == "--with-lan-rules";
        if arguments.get(1).map(String::as_str) != Some("--json")
            || (arguments.len() != 2 && !with_lan_rules)
        {
            return Err(invalid(
                "expected service-catalog-projection --json [--with-lan-rules]",
            ));
        }
        let input = read_input(reader, MAX_INPUT_BYTES)?;
        let value: serde_json::Value = serde_json::from_slice(&input)?;
        let output = if with_lan_rules {
            active_projection::project_lan_rules(&value)
        } else {
            active_projection::validate_projection(&value)
        }
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        return Ok(Some(format!("{output}\n")));
    }
    if command == "service-catalog-save-revision" {
        if arguments.len() != 2 || arguments[1] != "--json" {
            return Err(invalid("expected service-catalog-save-revision --json"));
        }
        let input = read_input(reader, 8 * 1024)?;
        let value: serde_json::Value = serde_json::from_slice(&input)?;
        let malformed = || invalid("invalid catalog save revision observation");
        let fields = value
            .as_object()
            .filter(|fields| fields.len() == 4)
            .ok_or_else(malformed)?;
        let current = match fields.get("currentRevision").ok_or_else(malformed)? {
            serde_json::Value::Null => None,
            serde_json::Value::String(value) => Some(value.as_str()),
            _ => return Err(malformed()),
        };
        let expected = fields
            .get("expectedRevision")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(malformed)?;
        let bootstrap = fields
            .get("allowMissingExpectedRevision")
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(malformed)?;
        let now = fields
            .get("now")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(malformed)?;
        let decision = bez_domain::service_catalog::plan_draft_save_revision(
            current, expected, bootstrap, now,
        )
        .map_err(|_| invalid("unsupported catalog revision or timestamp"))?;
        return Ok(Some(format!("{}\n", serde_json::to_string(&decision)?)));
    }
    if command == "service-catalog-plan" {
        if arguments.len() != 2 || arguments[1] != "--json" {
            return Err(invalid("expected service-catalog-plan --json"));
        }
        let input = read_input(reader, MAX_INPUT_BYTES)?;
        let request: bez_domain::service_catalog::PlanRequest = serde_json::from_slice(&input)?;
        let output = bez_domain::service_catalog::plan(&request).map_err(invalid)?;
        return Ok(Some(format!("{output}\n")));
    }
    if command == "router-firewall-diff" {
        if arguments.len() != 2 || arguments[1] != "--json" {
            return Err(invalid("expected router-firewall-diff --json"));
        }
        let input = read_input(reader, MAX_GEO_INPUT_BYTES)?;
        let request = serde_json::from_slice(&input)?;
        let change = bez_domain::router_firewall::compare(&request);
        return Ok(Some(format!("{}\n", serde_json::to_string(&change)?)));
    }
    if command == "openwrt-dns-rules" {
        if arguments.len() != 2 || arguments[1] != "--json" {
            return Err(invalid("expected openwrt-dns-rules --json"));
        }
        let input = read_input(reader, 4 * 1024 * 1024)?;
        let request: bez_domain::openwrt_dns::Request = serde_json::from_slice(&input)?;
        return bez_domain::openwrt_dns::render(&request)
            .map(Some)
            .map_err(invalid);
    }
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
    if !matches!(
        command,
        "infrastructure-plan" | "openai-plan" | "geo-plan" | "engine-version"
    ) {
        return Ok(None);
    }
    if arguments.len() != 2 || arguments[1] != "--json" {
        return Err(invalid(
            "expected infrastructure-plan --json, openai-plan --json, geo-plan --json or engine-version --json",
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
                "families": ["regional", "ordered_lane", "local_repair", "dual_edge", "openai_route", "codex_route", "geo_route"],
                "max_input_bytes": MAX_INPUT_BYTES,
                "openai_max_input_bytes": MAX_OPENAI_INPUT_BYTES,
                "geo_max_input_bytes": MAX_GEO_INPUT_BYTES
            })
        )));
    }
    let (limit, required_family) = match command {
        "openai-plan" => (MAX_OPENAI_INPUT_BYTES, Some("openai_route")),
        "geo-plan" => (MAX_GEO_INPUT_BYTES, Some("geo_route")),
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
            vec!["engine-version", "--help"],
            vec!["sync-path"],
            vec!["sync-path", "--", ""],
            vec!["sync-path", "--json", "/tmp"],
        ] {
            assert!(execute(&args(&values), MustNotRead).is_err());
        }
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
        assert!(plan_json(&vec![b' '; MAX_INPUT_BYTES + 1]).is_err());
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
    fn malformed_or_unsupported_requests_cannot_produce_a_plan() {
        for input in [
            b"null".as_slice(),
            b"[]".as_slice(),
            b"{}".as_slice(),
            b"{".as_slice(),
            br#"{"family":"not_supported","schema_version":1}"#.as_slice(),
            br#"{"family":"dual_edge","schema_version":2}"#.as_slice(),
        ] {
            assert!(plan_json(input).is_err());
        }
    }
}
