use serde_json::{json, Value};
use std::collections::BTreeSet;

const SOURCE: &str = "https://core.telegram.org/resources/cidr.txt";
const LANE: &str = "telegram-transparent";
const STATUS: &str = "validation-only";

fn string(value: &Value) -> Result<&str, &'static str> {
    value.as_str().ok_or("expected Telegram validation string")
}

fn strings(value: &Value) -> Result<Vec<&str>, &'static str> {
    value
        .as_array()
        .ok_or("expected Telegram validation list")?
        .iter()
        .map(string)
        .collect()
}

pub fn render(config: &Value) -> Result<Value, &'static str> {
    if config["schemaVersion"].as_f64() != Some(1.0) || config["lane"] != LANE {
        return Err("unsupported Telegram transparent lane schema");
    }
    if config["status"] != STATUS {
        return Err("Telegram lane must remain validation-only");
    }

    let target = &config["target"];
    if string(&target["host"])?.trim().is_empty() || string(&target["interface"])?.trim().is_empty()
    {
        return Err("Telegram lane target must define a non-empty edge host and interface");
    }
    for tag in ["inboundTag", "outboundTag"] {
        if string(&target["candidate"][tag])?.is_empty() {
            return Err("Telegram lane candidate must define inbound and outbound tags");
        }
    }

    let ip_set = &config["ipSet"];
    if ip_set["source"] != SOURCE {
        return Err("Telegram IP-set source must match the official CIDR listing");
    }
    let entries = [strings(&ip_set["ipv4"])?, strings(&ip_set["ipv6"])?].concat();
    if entries.is_empty() || entries.iter().collect::<BTreeSet<_>>().len() != entries.len() {
        return Err("Telegram IP-set must contain unique CIDR entries");
    }

    let tproxy = &config["tproxy"];
    if tproxy["required"] != true || tproxy["enabled"] != false {
        return Err("TPROXY must be required but disabled until a dataplane change is approved");
    }
    let kernel = strings(&tproxy["kernelRequirements"])?;
    if !["CAP_NET_ADMIN", "IP_TRANSPARENT", "policy-routing"]
        .into_iter()
        .all(|item| kernel.contains(&item))
    {
        return Err("TPROXY kernel requirements are incomplete");
    }

    let rollback = &config["rollback"];
    let pattern = string(&rollback["backupPattern"])?;
    let steps = strings(&rollback["steps"])?;
    if rollback["required"] != true || !pattern.contains("<UTC>") || steps.is_empty() {
        return Err("Telegram lane requires a timestamped rollback plan");
    }
    let deployment = &config["deployment"];
    if deployment["liveApply"] != false || !strings(&deployment["liveTargets"])?.is_empty() {
        return Err("live application and live targets must remain disabled");
    }

    let requirements = std::iter::once("TPROXY listener candidate is disabled".to_owned())
        .chain(
            strings(&target["requiredChanges"])?
                .into_iter()
                .chain(kernel)
                .map(|item| format!("requires {item}")),
        )
        .collect::<Vec<_>>();
    let rollback = std::iter::once(format!("backup: {pattern}"))
        .chain(steps.into_iter().map(str::to_owned))
        .collect::<Vec<_>>();
    Ok(json!({
        "kind": "telegram-transparent-lane-validation", "lane": LANE, "status": STATUS,
        "liveApply": false, "ipSet": { "name": string(&ip_set["name"])?, "source": SOURCE, "entries": entries.len() },
        "requirements": requirements, "rollback": rollback, "command": string(&deployment["dryRunCommand"])?
    }))
}

fn ordered_object(fields: Vec<(&str, String)>) -> String {
    let properties = fields
        .into_iter()
        .map(|(key, value)| format!("  \"{key}\": {}", value.replace('\n', "\n  ")))
        .collect::<Vec<_>>()
        .join(",\n");
    format!("{{\n{properties}\n}}")
}

fn pretty_report(config: &Value) -> Result<String, Box<dyn std::error::Error>> {
    let report = render(config).map_err(std::io::Error::other)?;
    let fields = [
        "kind",
        "lane",
        "status",
        "liveApply",
        "ipSet",
        "requirements",
        "rollback",
        "command",
    ];
    let mut formatted = Vec::new();
    for field in fields {
        let value = if field == "ipSet" {
            let ordered = ["name", "source", "entries"]
                .into_iter()
                .map(|key| {
                    serde_json::to_string_pretty(&report[field][key]).map(|value| (key, value))
                })
                .collect::<Result<Vec<_>, _>>()?;
            ordered_object(ordered)
        } else {
            serde_json::to_string_pretty(&report[field])?
        };
        formatted.push((field, value));
    }
    Ok(format!("{}\n", ordered_object(formatted)))
}

pub fn read_canonical_file() -> Result<String, Box<dyn std::error::Error>> {
    use std::{
        fs::File,
        io::{self, Read},
    };
    const PATH: &str = "deploy/server-88/telegram-transparent-lane.json";
    const LIMIT: u64 = 64 * 1024;
    let file = File::open(PATH)
        .map_err(|error| io::Error::other(format!("cannot read lane config ({})", error.kind())))?;
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(io::Error::other("Telegram lane config exceeds 64 KiB").into());
    }
    let input = serde_json::from_slice(&bytes)
        .map_err(|error| io::Error::other(format!("invalid lane config JSON: {error}")))?;
    pretty_report(&input)
}
