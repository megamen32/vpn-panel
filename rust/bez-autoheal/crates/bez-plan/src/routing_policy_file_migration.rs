use bez_domain::routing_policy::{
    migrate_legacy_smart_dns_policy_to_routing_rules, RoutingMatch, RoutingPolicyError, RoutingRule,
};
use serde_json::{json, Map, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_POLICY: &str = "/etc/vpn-panel/smart-dns-policy.json";
const LEGACY_GROUPS: [&str; 10] = [
    "blockSuffixes",
    "blockDomains",
    "directSuffixes",
    "directDomains",
    "proxySuffixes",
    "proxyDomains",
    "localProxySuffixes",
    "localProxyDomains",
    "vusaProxySuffixes",
    "vusaProxyDomains",
];

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn parse_args(args: &[String]) -> io::Result<(Option<PathBuf>, bool)> {
    let bad = || io::Error::other("usage: routing-policy-migrate-file [--file PATH] [--write]");
    let mut file = None;
    let mut write = false;
    let mut remaining = args.iter();
    while let Some(argument) = remaining.next() {
        match argument.as_str() {
            "--file" if file.is_none() => {
                let value = remaining
                    .next()
                    .filter(|value| !value.is_empty() && !value.starts_with("--"))
                    .ok_or_else(bad)?;
                file = Some(PathBuf::from(value));
            }
            "--write" if !write => write = true,
            _ => return Err(bad()),
        }
    }
    Ok((file, write))
}

enum Decision {
    AlreadyMigrated(usize),
    Legacy(Vec<RoutingRule>),
}

fn plan(raw: &Value) -> Result<Decision> {
    if !raw.is_object() {
        return Err(io::Error::other("expected a legacy routing policy object").into());
    }
    if let Some(rules) = raw["rules"].as_array() {
        return Ok(Decision::AlreadyMigrated(rules.len()));
    }
    let input = LEGACY_GROUPS
        .into_iter()
        .map(|key| {
            let value = if raw[key].is_null() {
                json!([])
            } else {
                raw[key].clone()
            };
            (key.to_owned(), value)
        })
        .collect::<Map<_, _>>();
    let projected = migrate_legacy_smart_dns_policy_to_routing_rules(&serde_json::from_value(
        Value::Object(input),
    )?);
    match projected {
        Ok(rules) => Ok(Decision::Legacy(rules)),
        Err(RoutingPolicyError::LegacyBlockedRules(_)) => {
            Err(io::Error::other("legacy block rules need an explicit migration decision").into())
        }
        Err(error) => Err(error.into()),
    }
}

fn updated_at(elapsed: Duration) -> io::Result<String> {
    let mut days = elapsed.as_secs() / 86_400;
    let leap = |year| year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let year = (1970..=9999)
        .find(|&year| {
            let total = if leap(year) { 366 } else { 365 };
            if days < total {
                true
            } else {
                days -= total;
                false
            }
        })
        .ok_or_else(|| io::Error::other("migration timestamp exceeds ISO year range"))?;
    let lengths = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let month = lengths
        .into_iter()
        .position(|total| {
            if days < total {
                true
            } else {
                days -= total;
                false
            }
        })
        .ok_or_else(|| io::Error::other("invalid migration timestamp"))?
        + 1;
    let hour = (elapsed.as_secs() / 3_600) % 24;
    let minute = (elapsed.as_secs() / 60) % 60;
    let second = elapsed.as_secs() % 60;
    let day = days + 1;
    let ms = elapsed.subsec_millis();
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z"
    ))
}

fn replace_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let metadata = fs::metadata(path)?;
    let mut filename = path.as_os_str().to_os_string();
    filename.push(format!(".tmp-{}", std::process::id()));
    let temporary = PathBuf::from(filename);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let result = (|| {
        file.write_all(bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(
                metadata.permissions().mode() & 0o777,
            ))?;
        }
        #[cfg(not(unix))]
        file.set_permissions(metadata.permissions())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

fn target_path(flag: Option<PathBuf>) -> io::Result<PathBuf> {
    if let Some(file) = flag.or_else(|| {
        std::env::var_os("VPN_PANEL_SMART_DNS_POLICY")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }) {
        return Ok(file);
    }
    fs::canonicalize(DEFAULT_POLICY).or_else(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Ok(PathBuf::from(DEFAULT_POLICY))
        } else {
            Err(error)
        }
    })
}

pub fn execute(args: &[String]) -> Result<String> {
    let (flag, write) = parse_args(args)?;
    let path = target_path(flag)?;
    let raw = serde_json::from_reader(File::open(&path)?)?;
    let encoded_path = serde_json::to_string(&path.to_string_lossy())?;
    match plan(&raw)? {
        Decision::AlreadyMigrated(count) => Ok(format!(
            "{{\"path\":{encoded_path},\"migrated\":false,\"reason\":\"rules already present\",\"rules\":{count}}}\n"
        )),
        Decision::Legacy(rules) => {
            if write {
                let timestamp = updated_at(SystemTime::now().duration_since(UNIX_EPOCH)?)?;
                let pretty_rules = serde_json::to_string_pretty(&rules)?.replace('\n', "\n  ");
                let document = format!("{{\n  \"rules\": {pretty_rules},\n  \"updatedAt\": \"{timestamp}\"\n}}\n");
                replace_file(&path, document.as_bytes())?;
            }
            let count = |kind| rules.iter().filter(|rule| rule.match_kind == kind).count();
            Ok(format!(
                "{{\"path\":{encoded_path},\"migrated\":true,\"rules\":{},\"domainExact\":{},\"domainSuffix\":{},\"geo\":{},\"written\":{write}}}\n",
                rules.len(), count(RoutingMatch::Exact), count(RoutingMatch::Suffix), count(RoutingMatch::Set)
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_timestamp_format_handles_leap_days_and_milliseconds() {
        assert_eq!(
            updated_at(Duration::new(0, 123_000_000)).unwrap(),
            "1970-01-01T00:00:00.123Z"
        );
        assert_eq!(
            updated_at(Duration::from_secs(951_782_400)).unwrap(),
            "2000-02-29T00:00:00.000Z"
        );
    }
}
