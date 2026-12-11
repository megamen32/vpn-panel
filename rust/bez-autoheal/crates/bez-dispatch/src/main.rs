//! One-shot probe-plan dispatcher for the existing scheduler.
//!
//! The dispatcher deliberately does not own cadence, locks, route switching,
//! or network I/O. It receives one bounded JSON request and emits one bounded
//! JSON plan for the existing unified runner to execute.

use bez_domain::{CandidateId, NetworkContext, ProbeKind};
use bez_probes::{candidate_probe_specs, ProbeSpec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};

const SCHEMA_VERSION: u16 = 1;
const MAX_INPUT_BYTES: usize = 256 * 1024;
const MAX_CANDIDATES: usize = 32;
const MAX_KINDS: usize = 8;
const MAX_TEXT_BYTES: usize = 128;

#[derive(Clone, Debug, Deserialize)]
struct DispatchRequest {
    schema_version: u16,
    node: String,
    network: NetworkContext,
    generation: u64,
    candidates: Vec<CandidateId>,
    kinds: Vec<ProbeKind>,
}

#[derive(Debug, Serialize)]
struct DispatchPlan {
    schema_version: u16,
    node: String,
    network: NetworkContext,
    generation: u64,
    jobs: Vec<ProbeSpec>,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("bez-dispatch: {error}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let request = read_request()?;
    let plan = build_plan(request)?;
    let stdout = io::stdout();
    let mut output = stdout.lock();
    serde_json::to_writer(&mut output, &plan).map_err(|error| error.to_string())?;
    output.write_all(b"\n").map_err(|error| error.to_string())?;
    Ok(())
}

fn read_request() -> Result<DispatchRequest, String> {
    let stdin = io::stdin();
    let mut input = Vec::with_capacity(MAX_INPUT_BYTES.min(16 * 1024));
    stdin
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|error| error.to_string())?;
    if input.len() > MAX_INPUT_BYTES {
        return Err(format!("request exceeds {MAX_INPUT_BYTES} bytes"));
    }
    serde_json::from_slice(&input).map_err(|error| format!("invalid request JSON: {error}"))
}

fn build_plan(request: DispatchRequest) -> Result<DispatchPlan, String> {
    if request.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported schema_version {}; expected {SCHEMA_VERSION}",
            request.schema_version
        ));
    }
    validate_text("node", &request.node)?;
    validate_network(&request.network)?;
    if request.candidates.len() > MAX_CANDIDATES {
        return Err(format!("too many candidates; maximum is {MAX_CANDIDATES}"));
    }
    if request.kinds.len() > MAX_KINDS {
        return Err(format!("too many probe kinds; maximum is {MAX_KINDS}"));
    }

    let mut candidates = BTreeSet::new();
    for candidate in request.candidates {
        validate_text("candidate", &candidate)?;
        candidates.insert(candidate);
    }

    let mut kinds = Vec::with_capacity(request.kinds.len());
    for kind in request.kinds {
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }

    let jobs = candidates
        .iter()
        .flat_map(|candidate| candidate_probe_specs(candidate, &request.network, &kinds))
        .collect();
    Ok(DispatchPlan {
        schema_version: SCHEMA_VERSION,
        node: request.node,
        network: request.network,
        generation: request.generation,
        jobs,
    })
}

fn validate_network(network: &NetworkContext) -> Result<(), String> {
    validate_text("network.interface", &network.interface)?;
    validate_text("network.fingerprint", &network.fingerprint)?;
    if network.fingerprint == "unknown" {
        return Err("network.fingerprint must be sanitized before dispatch".into());
    }
    Ok(())
}

fn validate_text(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_TEXT_BYTES || !value.is_ascii() {
        return Err(format!(
            "{label} must be non-empty ASCII text up to {MAX_TEXT_BYTES} bytes"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bez_domain::NetworkKind;

    fn request() -> DispatchRequest {
        DispatchRequest {
            schema_version: SCHEMA_VERSION,
            node: "server-100".into(),
            network: NetworkContext {
                kind: NetworkKind::Cellular4g,
                interface: "wwan0".into(),
                fingerprint: "4g-router-a".into(),
                mtu: Some(1420),
                ipv6: false,
            },
            generation: 7,
            candidates: vec!["fi-panel-auto".into(), "fi-panel-auto".into()],
            kinds: vec![ProbeKind::Tcp, ProbeKind::Http, ProbeKind::Http],
        }
    }

    #[test]
    fn plan_deduplicates_bounded_inputs() {
        let plan = build_plan(request()).expect("valid request");
        assert_eq!(plan.jobs.len(), 2);
        assert!(plan.jobs.iter().all(|job| {
            job.network_fingerprint == "4g-router-a" && job.candidate == "fi-panel-auto"
        }));
    }

    #[test]
    fn unknown_fingerprint_is_rejected() {
        let mut input = request();
        input.network.fingerprint = "unknown".into();
        assert!(build_plan(input).is_err());
    }
}
