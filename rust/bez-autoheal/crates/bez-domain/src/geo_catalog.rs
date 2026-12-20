//! Pure projection of measured Xray asset facts and configured rule tags.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogFacts {
    pub directory: String,
    pub generated_at: String,
    pub available_files: Vec<String>,
    pub rules: Vec<String>,
    pub geoip_bytes: Option<u64>,
    pub geosite_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoCatalog {
    directory: String,
    assets: [Asset; 2],
    available_files: Vec<String>,
    generated_at: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Asset {
    kind: &'static str,
    file: String,
    path: String,
    exists: bool,
    bytes: u64,
    size: String,
    tags: Vec<String>,
    used_tags: Vec<String>,
}

fn format_bytes(bytes: u64) -> String {
    fn scaled(bytes: u64, unit: u64, digits: u32) -> String {
        let factor = 10_u128.pow(digits);
        let unit = u128::from(unit);
        // Keep decimal rounding deterministic, including exact half steps.
        let rounded = (u128::from(bytes) * factor + unit / 2) / unit;
        format!(
            "{}.{:0width$}",
            rounded / factor,
            rounded % factor,
            width = digits as usize,
        )
    }

    match bytes {
        0..=1023 => format!("{bytes} B"),
        1024..=1_048_575 => format!("{} KiB", scaled(bytes, 1024, 1)),
        _ => format!("{} MiB", scaled(bytes, 1_048_576, 2)),
    }
}

fn rule_tag(rule: &str, kind: &str) -> Option<String> {
    let (prefix, tag) = rule.split_once(':')?;
    (prefix.eq_ignore_ascii_case(kind)
        && !tag.is_empty()
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')))
    .then(|| tag.to_ascii_lowercase())
}

fn asset(facts: &CatalogFacts, kind: &'static str, bytes: Option<u64>, defaults: &[&str]) -> Asset {
    let tags: Vec<_> = defaults
        .iter()
        .map(|&tag| tag.to_owned())
        .chain(facts.rules.iter().filter_map(|rule| rule_tag(rule, kind)))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let file = format!("{kind}.dat");
    Asset {
        kind,
        path: format!("{}/{file}", facts.directory),
        file,
        exists: bytes.is_some(),
        bytes: bytes.unwrap_or_default(),
        size: bytes.map_or_else(|| "not found".to_owned(), format_bytes),
        used_tags: tags.clone(),
        tags,
    }
}

pub fn project(mut facts: CatalogFacts) -> GeoCatalog {
    let assets = [
        asset(&facts, "geoip", facts.geoip_bytes, &["private", "ru"]),
        asset(
            &facts,
            "geosite",
            facts.geosite_bytes,
            &["category-ru", "ru-inside"],
        ),
    ];
    // Match Array.sort() on the previous JS boundary for supplementary characters.
    facts
        .available_files
        .sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    GeoCatalog {
        directory: facts.directory,
        assets,
        available_files: facts.available_files,
        generated_at: facts.generated_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_and_tag_projection_is_deterministic_without_files_or_a_clock() {
        let cases = [
            (0, "0 B"),
            (1023, "1023 B"),
            (1024, "1.0 KiB"),
            (1280, "1.3 KiB"),
            (1_048_576, "1.00 MiB"),
        ];
        for (size, expected) in cases {
            assert_eq!(format_bytes(size), expected);
        }
        let cases = [
            ("GEOIP:TEST", Some("test")),
            ("geoip:", None),
            ("geoip:test ", None),
            ("geoip:te:st", None),
            ("geosite:test", None),
        ];
        for (rule, expected) in cases {
            assert_eq!(rule_tag(rule, "geoip").as_deref(), expected);
        }
    }
}
