//! Decides whether a release really reached everybody.
//!
//! A release is out only when every place a person or an installed client takes
//! BezVPN from gives the same version. Nothing here touches the network.
use std::cmp::Ordering;

pub const PLATFORMS: [(&str, &str); 4] = [
    ("macos-arm64", "Mac с Apple Silicon"),
    ("macos-x64", "Mac с Intel"),
    ("windows-x64", "Windows x64"),
    ("windows-arm64", "Windows ARM64"),
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Found {
    Version(String),
    /// The place answered that it has nothing to give.
    Missing,
    /// No usable answer, so nothing can be claimed about this place.
    Unknown(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reading {
    pub place: String,
    pub found: Found,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    Delivered {
        version: String,
    },
    Behind {
        version: String,
        places: Vec<String>,
    },
    /// Nothing is known to be behind, but some places could not be checked.
    Unchecked {
        version: Option<String>,
        places: Vec<String>,
    },
}

/// Without an expected version the newest one seen anywhere is expected.
pub fn judge(expected: Option<&str>, readings: &[Reading]) -> Verdict {
    let newest = readings
        .iter()
        .filter_map(|reading| match &reading.found {
            Found::Version(version) => Some(version.as_str()),
            _ => None,
        })
        .max_by(|left, right| compare(left, right));
    let unchecked = readings
        .iter()
        .filter_map(|reading| match &reading.found {
            Found::Unknown(reason) => Some(format!("{}: {reason}", reading.place)),
            _ => None,
        })
        .collect::<Vec<_>>();
    let Some(version) = expected.or(newest).map(str::to_owned) else {
        return Verdict::Unchecked {
            version: None,
            places: unchecked,
        };
    };
    let behind = readings
        .iter()
        .filter_map(|reading| match &reading.found {
            Found::Version(found) if *found != version => {
                Some(format!("{}: {found}", reading.place))
            }
            Found::Missing => Some(format!("{}: ничего не раздаётся", reading.place)),
            _ => None,
        })
        .collect::<Vec<_>>();
    match (behind.is_empty(), unchecked.is_empty()) {
        (false, _) => Verdict::Behind {
            version,
            places: behind.into_iter().chain(unchecked).collect(),
        },
        (true, false) => Verdict::Unchecked {
            version: Some(version),
            places: unchecked,
        },
        (true, true) => Verdict::Delivered { version },
    }
}

impl Verdict {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Delivered { .. } => 0,
            Self::Behind { .. } => 1,
            Self::Unchecked { .. } => 2,
        }
    }
    /// The same words go to the terminal and to the notification.
    pub fn text(&self) -> String {
        let list = |places: &[String]| format!("\n- {}", places.join("\n- "));
        match self {
            Self::Delivered { version } => format!("BezVPN {version} раздаётся везде."),
            Self::Behind { version, places } => {
                format!("BezVPN {version} дошла не до всех мест:{}", list(places))
            }
            Self::Unchecked { places, .. } => {
                format!(
                    "Раздачу BezVPN не удалось проверить целиком:{}",
                    list(places)
                )
            }
        }
    }
}

fn compare(left: &str, right: &str) -> Ordering {
    let parts = |version: &str| {
        version
            .split('.')
            .map(|part| part.parse::<u64>().unwrap_or(0))
            .collect::<Vec<_>>()
    };
    parts(left).cmp(&parts(right))
}

pub fn version(text: &str) -> Option<&str> {
    let text = text.strip_prefix('v').unwrap_or(text);
    let valid = text.split('.').count() == 3
        && text
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()));
    valid.then_some(text)
}

/// GitHub answers `/releases/latest` with the address of the newest tag.
pub fn released_version(headers: &str) -> Option<&str> {
    let line = headers
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("location:"))?;
    version(line.trim_end().rsplit_once("/releases/tag/")?.1)
}

pub fn installer_names(version: &str, platform: &str) -> [String; 2] {
    ["BezVPN", "Bez"].map(|name| {
        format!(
            "{name}-{version}-{platform}.{}",
            if platform.starts_with("macos") {
                "pkg"
            } else {
                "exe"
            }
        )
    })
}

/// `Bez-1.4.4-macos-arm64.pkg`, also under the future BezVPN name.
pub fn installer_version<'a>(filename: &'a str, platform: &str) -> Option<&'a str> {
    let rest = filename
        .strip_prefix("BezVPN-")
        .or_else(|| filename.strip_prefix("Bez-"))?;
    let (found, tail) = rest.split_once('-')?;
    let extension = if platform.starts_with("macos") {
        ".pkg"
    } else {
        ".exe"
    };
    (tail.strip_suffix(extension)? == platform)
        .then(|| version(found))
        .flatten()
}

/// The filename from a `Content-Disposition` header of an installer response.
pub fn offered_filename(headers: &str) -> Option<&str> {
    headers
        .lines()
        .find(|line| {
            line.to_ascii_lowercase()
                .starts_with("content-disposition:")
        })?
        .split_once("filename=\"")?
        .1
        .split('"')
        .next()
}

#[cfg(test)]
mod tests {
    // Protects: a release counts as delivered only when every place gives the
    // same version, and a place that did not answer is never counted as fine.
    use super::*;

    fn at(place: &str, found: Found) -> Reading {
        Reading {
            place: place.into(),
            found,
        }
    }
    fn gives(place: &str, version: &str) -> Reading {
        at(place, Found::Version(version.into()))
    }

    #[test]
    fn the_same_version_everywhere_is_delivered() {
        let readings = [gives("сайт", "1.5.0"), gives("GitHub", "1.5.0")];
        let verdict = judge(Some("1.5.0"), &readings);
        assert_eq!(verdict.exit_code(), 0);
        assert_eq!(verdict.text(), "BezVPN 1.5.0 раздаётся везде.");
    }

    #[test]
    fn every_place_left_behind_is_named() {
        // This is what the real site served after the 1.4.4 release.
        let readings = [
            gives("GitHub", "1.4.4"),
            gives("установщик для Windows x64", "1.4.0"),
            gives("обновления для Mac с Intel", "1.4.2"),
            at("обновления для Windows x64", Found::Missing),
        ];
        let verdict = judge(None, &readings);
        assert_eq!(verdict.exit_code(), 1);
        assert_eq!(
            verdict.text(),
            "BezVPN 1.4.4 дошла не до всех мест:\n- установщик для Windows x64: 1.4.0\n- обновления для Mac с Intel: 1.4.2\n- обновления для Windows x64: ничего не раздаётся"
        );
    }

    #[test]
    fn a_silent_place_is_not_success() {
        let readings = [
            gives("GitHub", "1.5.0"),
            at("сайт", Found::Unknown("нет ответа".into())),
        ];
        assert_eq!(judge(Some("1.5.0"), &readings).exit_code(), 2);
        assert_eq!(judge(None, &[]).exit_code(), 2);
    }

    #[test]
    fn an_expected_version_nobody_serves_yet_is_behind() {
        let readings = [gives("сайт", "1.4.4"), gives("GitHub", "1.4.4")];
        assert_eq!(judge(Some("1.5.0"), &readings).exit_code(), 1);
    }

    #[test]
    fn newest_is_chosen_by_number() {
        let readings = [gives("a", "1.9.0"), gives("b", "1.10.0")];
        assert!(
            matches!(judge(None, &readings), Verdict::Behind { version, .. } if version == "1.10.0")
        );
    }

    #[test]
    fn versions_are_read_only_from_our_exact_names() {
        let headers = "HTTP/2 200\r\ncontent-disposition: attachment; filename=\"Bez-1.4.0-macos-arm64.pkg\"\r\n";
        let name = offered_filename(headers).unwrap();
        assert_eq!(installer_version(name, "macos-arm64"), Some("1.4.0"));
        assert_eq!(installer_version(name, "macos-x64"), None);
        assert_eq!(
            installer_version("BezVPN-1.5.0-windows-x64.exe", "windows-x64"),
            Some("1.5.0")
        );
        assert_eq!(version("v1.4.4"), Some("1.4.4"));
        let moved = "HTTP/2 302\r\nLocation: https://github.com/a/b/releases/tag/v1.4.4\r\n";
        assert_eq!(released_version(moved), Some("1.4.4"));
        assert_eq!(released_version("HTTP/2 200\r\n"), None);
        for name in installer_names("1.5.0", "macos-x64") {
            assert_eq!(installer_version(&name, "macos-x64"), Some("1.5.0"));
        }
        assert_eq!(version("1.4"), None);
        assert_eq!(offered_filename("HTTP/2 404\r\n"), None);
    }
}
