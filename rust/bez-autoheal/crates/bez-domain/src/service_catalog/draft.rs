use super::{validate_catalog_header, Catalog, CatalogShapes};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DraftAdmissionError {
    InvalidCatalog,
    UnsupportedRevisionFormat,
}

fn js_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\u{0009}'..='\u{000d}' | ' ' | '\u{00a0}' | '\u{1680}' |
        '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' |
        '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}'
    )
}

fn nonempty_string(value: &Value) -> Result<&str, DraftAdmissionError> {
    value
        .as_str()
        .filter(|text| !text.trim_matches(js_whitespace).is_empty())
        .ok_or(DraftAdmissionError::InvalidCatalog)
}

fn digits(bytes: &[u8]) -> Option<u32> {
    bytes.iter().try_fold(0_u32, |number, digit| {
        digit
            .is_ascii_digit()
            .then(|| number * 10 + u32::from(digit - b'0'))
    })
}

fn days_in_month(year: u32, month: u32) -> Option<u32> {
    Some(match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 400 == 0 || (year % 4 == 0 && year % 100 != 0) => 29,
        2 => 28,
        _ => return None,
    })
}

/// Accept the checked-in date and UTC ISO timestamp forms this candidate supports.
/// Other strings need legacy date admission and cannot be enabled by this path.
fn canonical_revision(text: &str) -> Option<()> {
    let b = text.as_bytes();
    if !matches!(b.len(), 10 | 20 | 24) || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year = digits(&b[..4])?;
    let month = digits(&b[5..7])?;
    let day = digits(&b[8..10])?;
    let days = days_in_month(year, month)?;
    if day == 0 || day > days {
        return None;
    }
    if b.len() > 10
        && (b[10] != b'T'
            || b[13] != b':'
            || b[16] != b':'
            || b[b.len() - 1] != b'Z'
            || digits(&b[11..13])? > 23
            || digits(&b[14..16])? > 59
            || digits(&b[17..19])? > 59
            || (b.len() == 24 && (b[19] != b'.' || digits(&b[20..23]).is_none())))
    {
        return None;
    }
    Some(())
}

/// Validate saved draft shape without requiring that a target is active.
/// A trusted WHATWG URL parser supplies the HTTPS admission check.
pub fn admit_service_catalog_draft(
    input: &Value,
    is_https_url: impl Fn(&str) -> bool,
) -> Result<(), DraftAdmissionError> {
    let invalid = DraftAdmissionError::InvalidCatalog;
    let catalog: Catalog = serde_json::from_value(input.clone()).map_err(|_| invalid)?;
    validate_catalog_header(&catalog).map_err(|_| invalid)?;
    nonempty_string(&input["description"])?;
    let mut shapes = CatalogShapes::default();
    for (service, value) in catalog
        .services
        .iter()
        .zip(input["services"].as_array().ok_or(invalid)?)
    {
        shapes.validate_service(service).map_err(|_| invalid)?;
        nonempty_string(&value["label"])?;
        if let Some(restriction) = value.get("restriction") {
            nonempty_string(restriction)?;
        }
        if let Some(probe) = value.get("probeUrl") {
            if !is_https_url(nonempty_string(probe)?) {
                return Err(invalid);
            }
        }
        let route = value["routeTo"].as_object().ok_or(invalid)?;
        match route.get("kind").and_then(Value::as_str) {
            Some("direct") if route.len() == 1 => {}
            Some("vps-pool") if route.len() == 3 => {
                let ids = route
                    .get("allowedVpsIds")
                    .and_then(Value::as_array)
                    .ok_or(invalid)?;
                for id in ids {
                    nonempty_string(id)?;
                }
            }
            _ => return Err(invalid),
        }
    }
    let revision = nonempty_string(&input["updatedAt"])?;
    canonical_revision(revision).ok_or(DraftAdmissionError::UnsupportedRevisionFormat)
}

/// All pools are specified by the trusted caller, in its existing priority order.
pub struct LegacyServiceCompilePools<'a> {
    pub default_pool_ids: &'a [&'a str],
    pub local_pool_ids: &'a [&'a str],
    pub vusa_pool_ids: &'a [&'a str],
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyDraftSource {
    updated_at: String,
    description: String,
    services: Vec<LegacyService>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyService {
    id: String,
    label: String,
    probe_url: String,
    restriction: String,
    domains: Vec<String>,
    route: LegacyRoute,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
enum LegacyRoute {
    LocalProxy,
    Proxy,
    VusaProxy,
    Monitor,
}

fn pool_route(ids: &[&str]) -> Value {
    serde_json::json!({"kind":"vps-pool", "allowedVpsIds":ids, "onNoHealthyTarget":"servfail"})
}

fn lower_legacy_service(service: LegacyService, pools: &LegacyServiceCompilePools<'_>) -> Value {
    let (work_in, route_to) = match service.route {
        LegacyRoute::LocalProxy => ("lan-only", pool_route(pools.local_pool_ids)),
        LegacyRoute::Proxy => ("both", pool_route(pools.default_pool_ids)),
        LegacyRoute::VusaProxy => ("both", pool_route(pools.vusa_pool_ids)),
        LegacyRoute::Monitor => ("lan-only", serde_json::json!({"kind":"direct"})),
    };
    let domains = service
        .domains
        .into_iter()
        .map(|value| serde_json::json!({"match":"suffix", "value":value}))
        .collect::<Vec<_>>();
    serde_json::json!({
        "id": service.id,
        "label": service.label,
        "enabled": true,
        "probeUrl": service.probe_url,
        "restriction": service.restriction,
        "domains": domains,
        "workIn": work_in,
        "routeTo": route_to
    })
}

/// Pure lowering of already trusted legacy rows; callers must apply draft admission.
/// Unrelated metadata from the restricted catalog is not part of this projection.
pub fn lower_legacy_service_catalog(
    approved: &Value,
    pools: &LegacyServiceCompilePools<'_>,
) -> Result<Value, DraftAdmissionError> {
    let source: LegacyDraftSource = serde_json::from_value(approved.clone())
        .map_err(|_| DraftAdmissionError::InvalidCatalog)?;
    let services = source
        .services
        .into_iter()
        .map(|service| lower_legacy_service(service, pools))
        .collect::<Vec<_>>();
    Ok(serde_json::json!({
        "schemaVersion": 2,
        "updatedAt": source.updated_at,
        "description": source.description,
        "services": services
    }))
}

/// A persistence-free revision decision for an already admitted catalog save.
/// The caller must observe the current revision while holding the sole writer
/// lock. Missing means ENOENT only; a read/admission error must never be
/// converted into a missing observation.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum DraftSaveRevisionDecision {
    Ready {
        #[serde(rename = "updatedAt")]
        updated_at: String,
    },
    Conflict {
        #[serde(rename = "currentRevision")]
        current_revision: Option<String>,
    },
}

fn full_revision(text: &str) -> Option<String> {
    canonical_revision(text)?;
    Some(match text.len() {
        10 => format!("{text}T00:00:00.000Z"),
        20 => format!("{}.000Z", &text[..19]),
        24 => text.to_owned(),
        _ => return None,
    })
}

fn next_millisecond(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let mut year = digits(&b[..4])?;
    let mut month = digits(&b[5..7])?;
    let mut day = digits(&b[8..10])?;
    let mut hour = digits(&b[11..13])?;
    let mut minute = digits(&b[14..16])?;
    let mut second = digits(&b[17..19])?;
    let mut millis = digits(&b[20..23])? + 1;
    if millis == 1000 {
        millis = 0;
        second += 1;
    }
    if second == 60 {
        second = 0;
        minute += 1;
    }
    if minute == 60 {
        minute = 0;
        hour += 1;
    }
    if hour == 24 {
        hour = 0;
        day += 1;
    }
    if day > days_in_month(year, month)? {
        day = 1;
        month += 1;
    }
    if month == 13 {
        month = 1;
        year += 1;
    }
    if year > 9999 {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
    ))
}

/// Retain exact string CAS for the supported stored revision formats; only
/// comparisons in the timestamp calculation normalize to UTC milliseconds.
/// Clock and observation are explicit inputs, no I/O or hidden wall clock.
pub fn plan_draft_save_revision(
    current: Option<&str>,
    expected: &str,
    allow_missing_expected_revision: bool,
    now: &str,
) -> Result<DraftSaveRevisionDecision, DraftAdmissionError> {
    let invalid = DraftAdmissionError::UnsupportedRevisionFormat;
    let observed = current
        .map(|value| full_revision(value).ok_or(invalid))
        .transpose()?;
    if now.len() != 24 || canonical_revision(now).is_none() {
        return Err(invalid);
    }
    let conflict = match current {
        Some(revision) => allow_missing_expected_revision || revision != expected,
        None => !allow_missing_expected_revision,
    };
    if conflict {
        return Ok(DraftSaveRevisionDecision::Conflict {
            current_revision: current.map(str::to_owned),
        });
    }
    let minimum = match observed {
        Some(revision) => next_millisecond(&revision).ok_or(invalid)?,
        // Existing Node saver defaults currentTimestamp to 0 on first write.
        None => "1970-01-01T00:00:00.001Z".to_owned(),
    };
    Ok(DraftSaveRevisionDecision::Ready {
        updated_at: minimum.max(now.to_owned()),
    })
}

#[cfg(test)]
mod revision_save_tests {
    use super::*;
    const NOW: &str = "2026-07-20T13:02:50.000Z";

    #[test]
    fn exact_revision_not_just_equivalent_timestamp() {
        assert_eq!(
            plan_draft_save_revision(Some("2026-07-20T13:02:50Z"), NOW, false, NOW),
            Ok(DraftSaveRevisionDecision::Conflict {
                current_revision: Some("2026-07-20T13:02:50Z".into()),
            })
        );
    }

    #[test]
    fn next_millisecond_carries_across_calendar_boundaries() {
        for (current, next) in [
            ("2000-02-28T23:59:59.999Z", "2000-02-29T00:00:00.000Z"),
            ("2100-02-28T23:59:59.999Z", "2100-03-01T00:00:00.000Z"),
            ("2024-02-29T23:59:59.999Z", "2024-03-01T00:00:00.000Z"),
            ("2026-12-31T23:59:59.999Z", "2027-01-01T00:00:00.000Z"),
        ] {
            assert_eq!(next_millisecond(current).as_deref(), Some(next));
        }
    }

    #[test]
    fn missing_observation_differs_from_bootstrap_racing_existing_file() {
        assert_eq!(
            plan_draft_save_revision(None, NOW, false, NOW),
            Ok(DraftSaveRevisionDecision::Conflict {
                current_revision: None
            })
        );
        assert_eq!(
            plan_draft_save_revision(Some(NOW), NOW, true, NOW),
            Ok(DraftSaveRevisionDecision::Conflict {
                current_revision: Some(NOW.into())
            })
        );
    }
}
