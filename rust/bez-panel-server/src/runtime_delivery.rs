//! Native Linux startup input for the already-defined, read-only delivery route.
use crate::{
    smart_dns_delivery_http::SmartDnsDeliveryConfig,
    smart_dns_page_native_read::NativeSmartDnsPolicyInputs,
};
use bez_domain::smart_dns_policy_normalize::{normalize_saved, PolicyNormalizationInputs};
use serde_json::{json, Value};
use std::{
    fs::OpenOptions,
    io::{self, Read},
    mem::MaybeUninit,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
const MAX_MANIFEST: u64 = 256 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidManifest;

fn strings(value: &Value) -> Result<Vec<String>, InvalidManifest> {
    value
        .as_array()
        .ok_or(InvalidManifest)?
        .iter()
        .map(|value| {
            value
                .as_str()
                .filter(|text| !text.trim().is_empty())
                .map(str::to_owned)
                .ok_or(InvalidManifest)
        })
        .collect()
}

fn absolute(value: &Value) -> Result<PathBuf, InvalidManifest> {
    let candidate = PathBuf::from(value.as_str().ok_or(InvalidManifest)?);
    if !candidate.is_absolute() || candidate.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(InvalidManifest);
    }
    Ok(candidate)
}

/// Validate the same manifest the staged package passes to native startup.
/// Unknown fields are rejected, and there is no ambient DB or policy default.
pub fn parse_manifest(value: &Value) -> Result<SmartDnsDeliveryConfig, InvalidManifest> {
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "policyFile",
        "deliveryStatusFile",
        "deliveryEnabled",
        "defaultRules",
        "protectedProxySuffixes",
        "openaiLanSuffixes",
        "openaiLanDomains",
    ];
    let object = value.as_object().ok_or(InvalidManifest)?;
    if value["schemaVersion"].as_u64() != Some(1)
        || object.keys().any(|key| !FIELDS.contains(&key.as_str()))
    {
        return Err(InvalidManifest);
    }
    let policy = absolute(&value["policyFile"])?;
    let status = object.get("deliveryStatusFile").map(absolute).transpose()?;
    let enabled = value["deliveryEnabled"].as_bool().ok_or(InvalidManifest)?;
    let defaults = value["defaultRules"].as_array().ok_or(InvalidManifest)?;
    let protected = strings(&value["protectedProxySuffixes"])?;
    let ai_suffixes = strings(&value["openaiLanSuffixes"])?;
    let ai_domains = strings(&value["openaiLanDomains"])?;
    let (default_rules, _) = normalize_saved(
        json!({"rules": defaults}),
        PolicyNormalizationInputs {
            protected_proxy_suffixes: &protected.iter().map(String::as_str).collect::<Vec<_>>(),
            openai_lan_suffixes: &ai_suffixes.iter().map(String::as_str).collect::<Vec<_>>(),
            openai_lan_domains: &ai_domains.iter().map(String::as_str).collect::<Vec<_>>(),
        },
    )
    .map_err(|_| InvalidManifest)?;
    SmartDnsDeliveryConfig::new(
        policy,
        status,
        enabled,
        NativeSmartDnsPolicyInputs {
            default_rules,
            protected_proxy_suffixes: protected,
            openai_lan_suffixes: ai_suffixes,
            openai_lan_domains: ai_domains,
            control_direct_cidrs: Vec::new(),
        },
    )
    .map_err(|_| InvalidManifest)
}

pub fn load_manifest(path: &Path) -> io::Result<SmartDnsDeliveryConfig> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid staged Smart DNS delivery manifest",
        )
    };
    if !path.is_absolute() {
        return Err(invalid());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| invalid())?;
    let meta = file.metadata().map_err(|_| invalid())?;
    // SAFETY: geteuid has no arguments.
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.len() as u64 > MAX_MANIFEST {
        return Err(invalid());
    }
    let record = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    parse_manifest(&record).map_err(|_| invalid())
}

pub(crate) fn current_observation() -> Option<(String,i64)> {
    let time=SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    Some((utc_millis(time)?,i64::try_from(time.as_millis()).ok()?))
}

pub fn current_utc_millis() -> Option<String> {
    let time = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    utc_millis(time)
}

fn utc_millis(time: Duration) -> Option<String> {
    let raw = libc::time_t::try_from(time.as_secs()).ok()?;
    let mut out = MaybeUninit::<libc::tm>::uninit();
    // SAFETY: input and destination are live, distinct and correctly typed;
    // a nonnull return guarantees the caller-supplied output was initialized.
    let stamp = unsafe {
        if libc::gmtime_r(&raw, out.as_mut_ptr()).is_null() {
            return None;
        }
        out.assume_init()
    };
    let year = stamp.tm_year.checked_add(1900)?;
    if !(1970..=9999).contains(&year) {
        return None;
    }
    Some(format!(
        "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        stamp.tm_mon + 1,
        stamp.tm_mday,
        stamp.tm_hour,
        stamp.tm_min,
        stamp.tm_sec,
        time.subsec_millis()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn utc_projects_epoch_and_leap_day_with_milliseconds() {
        for (ms, expected) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (951782400123, "2000-02-29T00:00:00.123Z"),
        ] {
            assert_eq!(
                utc_millis(Duration::from_millis(ms)).as_deref(),
                Some(expected)
            );
        }
    }
    #[test]
    fn rejects_unknown_relative_and_wrongly_typed_config() {
        let options = json!({"schemaVersion":1,"policyFile":"/tmp/policy.json","deliveryEnabled":true,
            "defaultRules":[],"protectedProxySuffixes":["protected.test"],"openaiLanSuffixes":["ai.test"],"openaiLanDomains":[]});
        assert!(parse_manifest(&options).is_ok());
        let mut extra = options.clone();
        extra["password"] = json!("synthetic");
        assert!(parse_manifest(&extra).is_err());
        let mut relative = options.clone();
        relative["policyFile"] = json!("relative");
        assert!(parse_manifest(&relative).is_err());
        let mut wrong = options;
        wrong["deliveryEnabled"] = json!("yes");
        assert!(parse_manifest(&wrong).is_err());
    }
}
