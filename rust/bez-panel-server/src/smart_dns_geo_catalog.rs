//! Metadata-only observation behind the Smart DNS Geo catalog section.
//! The caller owns admin admission, directory selection, and the observation clock.
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GeoCatalogError {
    InvalidDirectory,
    InvalidSelectorKind,
}

pub struct GeoCatalog {
    directory: String,
    generated_at: String,
    available_files: Vec<String>,
    assets: [GeoAsset; 2],
}

struct GeoAsset {
    kind: &'static str,
    file: &'static str,
    bytes: Option<u64>,
    used: BTreeSet<String>,
}

impl GeoCatalog {
    /// Legacy read-only view fields used by the native Smart DNS sections.
    pub fn to_json(&self) -> Value {
        let assets = self
            .assets
            .iter()
            .map(|asset| {
                let used: Vec<_> = asset.used.iter().collect();
                json!({
                    "kind": asset.kind,
                    "file": asset.file,
                    "path": format!("{}/{}", self.directory, asset.file),
                    "exists": asset.bytes.is_some(),
                    "bytes": asset.bytes.unwrap_or(0),
                    "size": asset.bytes.map(format_bytes).unwrap_or_else(|| "not found".to_owned()),
                    "tags": used,
                    "usedTags": used,
                })
            })
            .collect::<Vec<_>>();
        json!({
            "directory": self.directory,
            "assets": assets,
            "availableFiles": self.available_files,
            "generatedAt": self.generated_at,
        })
    }
}

/// Matches legacy rounding of a nonnegative byte count without floating-point ties.
fn format_bytes(bytes: u64) -> String {
    fn fixed(bytes: u64, unit: u128, scale: u128, digits: usize) -> String {
        let scaled = (u128::from(bytes) * scale + unit / 2) / unit;
        format!("{}.{:0digits$}", scaled / scale, scaled % scale)
    }
    match bytes {
        0..=1023 => format!("{bytes} B"),
        1024..=1_048_575 => format!("{} KiB", fixed(bytes, 1024, 10, 1)),
        _ => format!("{} MiB", fixed(bytes, 1024 * 1024, 100, 2)),
    }
}

fn used_tags(rule_texts: &[&str]) -> Result<[BTreeSet<String>; 2], GeoCatalogError> {
    let mut ip = BTreeSet::from(["private".to_owned(), "ru".to_owned()]);
    let mut site = BTreeSet::from(["category-ru".to_owned(), "ru-inside".to_owned()]);
    for (kind, tag) in rule_texts.iter().filter_map(|text| text.split_once(':')) {
        if tag.is_empty()
            || !tag
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
        {
            continue;
        }
        let target = match kind {
            "geoip" => &mut ip,
            "geosite" => &mut site,
            // The legacy case-insensitive match still requires a canonical
            // lowercase kind for the policy's lookup; don't succeed on bad input.
            other
                if other.eq_ignore_ascii_case("geoip") || other.eq_ignore_ascii_case("geosite") =>
            {
                return Err(GeoCatalogError::InvalidSelectorKind)
            }
            _ => continue,
        };
        target.insert(tag.to_ascii_lowercase());
    }
    Ok([ip, site])
}

async fn directory_names(directory: &Path) -> Vec<String> {
    let Ok(mut entries) = tokio::fs::read_dir(directory).await else {
        return Vec::new();
    };
    let mut names = Vec::new();
    loop {
        match entries.next_entry().await {
            Ok(Some(entry)) => names.push(entry.file_name().to_string_lossy().into_owned()),
            Ok(None) => break,
            Err(_) => return Vec::new(),
        }
    }
    names.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
    names
}

async fn file_size(directory: &Path, file: &str) -> Option<u64> {
    tokio::fs::metadata(directory.join(file))
        .await
        .ok()
        .filter(|metadata| metadata.is_file())
        .map(|metadata| metadata.len())
}

/// Reads a directory listing and metadata for two fixed names only. Missing,
/// inaccessible, and non-file assets are observed as absent, as in the
/// legacy admin view. No file contents, defaults, environment, or writes.
pub async fn inspect_geo_catalog(
    directory: &Path,
    rule_texts: &[&str],
    generated_at: &str,
) -> Result<GeoCatalog, GeoCatalogError> {
    let directory_name = directory
        .to_str()
        .filter(|_| directory.is_absolute())
        .ok_or(GeoCatalogError::InvalidDirectory)?;
    let [geoip, geosite] = used_tags(rule_texts)?;
    let (available_files, geoip_bytes, geosite_bytes) = tokio::join!(
        directory_names(directory),
        file_size(directory, "geoip.dat"),
        file_size(directory, "geosite.dat"),
    );
    let assets = [
        GeoAsset {
            kind: "geoip",
            file: "geoip.dat",
            bytes: geoip_bytes,
            used: geoip,
        },
        GeoAsset {
            kind: "geosite",
            file: "geosite.dat",
            bytes: geosite_bytes,
            used: geosite,
        },
    ];
    Ok(GeoCatalog {
        directory: directory_name.to_owned(),
        generated_at: generated_at.to_owned(),
        available_files,
        assets,
    })
}

#[cfg(test)]
mod tests {
    use super::{format_bytes, used_tags, GeoCatalogError};

    #[test]
    fn exact_size_boundaries_and_midpoints() {
        for (bytes, displayed) in [
            (0, "0 B"),
            (1023, "1023 B"),
            (1024, "1.0 KiB"),
            (1280, "1.3 KiB"),
            (1_048_575, "1024.0 KiB"),
            (1_048_576, "1.00 MiB"),
            (1_179_648, "1.13 MiB"),
        ] {
            assert_eq!(format_bytes(bytes), displayed);
        }
    }

    #[test]
    fn mixed_case_selector_kind_is_not_a_valid_lookup() {
        assert_eq!(
            used_tags(&["GeoIP:RU"]),
            Err(GeoCatalogError::InvalidSelectorKind)
        );
    }
}
