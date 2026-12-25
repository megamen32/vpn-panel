use bez_domain::routing_policy::RoutingRule;
use bez_domain::smart_dns_policy_normalize::canonical_rules_revision;
use serde_json::Value;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const DEFAULT_POLICY: &str = "/etc/vpn-panel/smart-dns-policy.json";
const PROTECTED_POLICY: &str = "deploy/smartdns/protected-policy.json";
const OPENAI_LAN_POLICY: &str =
    "deploy/haos/transparent-smart-edge-addon/rootfs/etc/transparent-smart-edge/openai-us-policy.json";

#[derive(Default)]
struct Args {
    file: Option<PathBuf>,
    protected: Option<PathBuf>,
    openai: Option<PathBuf>,
    revision_only: bool,
}

fn parse_args(args: &[String]) -> io::Result<Args> {
    let bad = || {
        io::Error::other(
        "usage: smart-dns-policy-export-file [--file PATH] [--revision] [--protected-policy PATH] [--openai-lan-policy PATH]",
    )
    };
    let mut inputs = Args::default();
    let mut remaining = args.iter();
    while let Some(flag) = remaining.next() {
        let out = match flag.as_str() {
            "--file" => &mut inputs.file,
            "--protected-policy" => &mut inputs.protected,
            "--openai-lan-policy" => &mut inputs.openai,
            "--revision" => {
                inputs.revision_only = true;
                continue;
            }
            _ => return Err(bad()),
        };
        *out = Some(
            remaining
                .next()
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .ok_or_else(bad)?,
        );
    }
    Ok(inputs)
}

fn selected_path(explicit: Option<PathBuf>, env: Option<OsString>) -> PathBuf {
    explicit
        .or_else(|| env.filter(|value| !value.is_empty()).map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_POLICY))
}

fn read_policy(
    mut read: impl FnMut() -> io::Result<Vec<u8>>,
    mut wait: impl FnMut(),
) -> Result<Value> {
    for attempt in 1..=3 {
        let bytes = read()?;
        match serde_json::from_str(&String::from_utf8_lossy(&bytes)) {
            Ok(value) => return Ok(value),
            Err(_) if attempt < 3 => wait(),
            Err(error) => return Err(error.into()),
        }
    }
    unreachable!("all attempts return or retry")
}

fn load_policy(path: &Path) -> Result<Value> {
    read_policy(
        || {
            if !fs::metadata(path)?.is_file() {
                return Err(io::Error::other(
                    "saved Smart DNS policy must be an ordinary file",
                ));
            }
            fs::read(path)
        },
        || std::thread::sleep(Duration::from_millis(20)),
    )
}

fn render(rules: &[RoutingRule], updated_at: Option<&str>, revision_only: bool) -> Result<String> {
    let revision = canonical_rules_revision(rules)?;
    if revision_only {
        return Ok(format!("{revision}\n"));
    }
    let rules = serde_json::to_string(rules)?;
    let updated = updated_at
        .map(serde_json::to_string)
        .transpose()?
        .map_or_else(String::new, |value| format!(",\"updatedAt\":{value}"));
    // Legacy JSON.stringify field insertion order is part of the export.
    Ok(format!(
        "{{\"rules\":{rules},\"revision\":\"{revision}\"{updated}}}\n"
    ))
}

fn resolved_path(explicit: Option<PathBuf>, env: Option<OsString>) -> io::Result<PathBuf> {
    let resolve_default = explicit.is_none();
    let path = selected_path(explicit, env);
    if !resolve_default {
        return Ok(path);
    }
    fs::canonicalize(&path).or_else(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Ok(path)
        } else {
            Err(error)
        }
    })
}

pub fn execute(args: &[String]) -> Result<String> {
    let inputs = parse_args(args)?;
    let path = resolved_path(inputs.file, std::env::var_os("VPN_PANEL_SMART_DNS_POLICY"))?;
    let policy = load_policy(&path)?;
    let (rules, updated_at) = super::openwrt_dns_file::normalize_with_authorities(
        policy,
        inputs
            .protected
            .as_deref()
            .unwrap_or_else(|| Path::new(PROTECTED_POLICY)),
        inputs
            .openai
            .as_deref()
            .unwrap_or_else(|| Path::new(OPENAI_LAN_POLICY)),
    )?;
    render(&rules, updated_at.as_deref(), inputs.revision_only)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn selected_policy_source_prefers_flag_then_environment_then_existing_default() {
        let flag = PathBuf::from("/scratch/flag");
        let env = OsString::from("/scratch/env");
        assert_eq!(selected_path(Some(flag.clone()), Some(env.clone())), flag);
        assert_eq!(selected_path(None, Some(env.clone())), PathBuf::from(env));
        assert_eq!(
            selected_path(None, Some(OsString::new())),
            PathBuf::from(DEFAULT_POLICY)
        );
    }

    #[test]
    fn only_json_syntax_errors_retry_and_missing_files_never_export_defaults() {
        let reads = Cell::new(0);
        let waits = Cell::new(0);
        let value = read_policy(
            || {
                let read = reads.get() + 1;
                reads.set(read);
                Ok(if read == 3 {
                    b"{}".to_vec()
                } else {
                    b"{".to_vec()
                })
            },
            || waits.set(waits.get() + 1),
        )
        .unwrap();
        assert_eq!(value, serde_json::json!({}));
        assert_eq!(waits.get(), 2);

        for error in [io::ErrorKind::NotFound, io::ErrorKind::PermissionDenied] {
            let failed = read_policy(
                || Err(io::Error::from(error)),
                || panic!("unavailable file should not retry"),
            )
            .unwrap_err();
            assert_eq!(failed.downcast_ref::<io::Error>().unwrap().kind(), error);
        }
    }
}
