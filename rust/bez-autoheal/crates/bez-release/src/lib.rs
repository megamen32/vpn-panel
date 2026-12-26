//! Decides whether a release really reached everybody.
//!
//! A release is out only when every place a person or an installed client takes
//! BezVPN from gives the same version. Nothing in this file touches the network.
use bez_platform::policy::release::newer;
use std::cmp::Ordering;

pub mod places;
pub mod publish;
pub mod signing;
pub mod site;

pub const PLATFORMS: [(&str, &str); 4] = [
    ("macos-arm64", "Mac с Apple Silicon"),
    ("macos-x64", "Mac с Intel"),
    ("windows-x64", "Windows x64"),
    ("windows-arm64", "Windows ARM64"),
];
pub const LINUX: [(&str, &str); 2] = [("linux-x64", "Linux x64"), ("linux-arm64", "Linux ARM64")];

/// A Mac with 1.4.4 cannot install a version with other root programs by its
/// button. This one, built with its root programs, teaches it to.
/// REMOVE_AFTER(2027-06-30)
pub const STEP: &str = "1.4.5";
/// Where the site keeps that version for Macs that do not say their own one.
/// The panel knows this name too: `rust/bez-panel-server/src/runtime.rs`.
pub const STEP_POINTER: &str = "bridge.json";

/// The version that brought Linux and the signed lists of files.
pub fn has_signed_lists(version: &str) -> bool {
    version == "1.5.0" || newer(version, "1.5.0")
}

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

pub fn newest(readings: &[Reading]) -> Option<&str> {
    readings
        .iter()
        .filter_map(|reading| match &reading.found {
            Found::Version(version) => Some(version.as_str()),
            _ => None,
        })
        .max_by(|left, right| compare(left, right))
}
/// Without an expected version the newest one seen anywhere is expected.
pub fn judge(expected: Option<&str>, readings: &[Reading]) -> Verdict {
    let unchecked = readings
        .iter()
        .filter_map(|reading| match &reading.found {
            Found::Unknown(reason) => Some(format!("{}: {reason}", reading.place)),
            _ => None,
        })
        .collect::<Vec<_>>();
    let Some(version) = expected.or(newest(readings)).map(str::to_owned) else {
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

/// A restart or a slow minute must not raise an alert: a failure counts only
/// after the same kind of answer came `needed` times in a row. Success is
/// believed at once. Answers that keep changing are not a fact about versions.
pub fn settled(mut look: impl FnMut() -> Verdict, mut pause: impl FnMut(), needed: u32) -> Verdict {
    let mut verdict = look();
    let mut same = 1;
    for _ in 1..needed * 3 {
        if matches!(verdict, Verdict::Delivered { .. }) || same >= needed {
            return verdict;
        }
        pause();
        let next = look();
        same = if next.exit_code() == verdict.exit_code() {
            same + 1
        } else {
            1
        };
        verdict = next;
    }
    match verdict {
        Verdict::Behind { version, places } if same < needed => Verdict::Unchecked {
            version: Some(version),
            places,
        },
        verdict => verdict,
    }
}

/// Arguments of `notify-producer`: one lasting alert, closed by itself once
/// every place gives the same version.
pub fn notice(verdict: &Verdict) -> Vec<String> {
    let base = [
        "--project",
        "bezvpn",
        "--dedupe-key",
        "bezvpn:release-delivery",
    ];
    let rest = match verdict {
        Verdict::Delivered { .. } => vec!["--resolve".to_owned()],
        Verdict::Behind { version, .. } => alert(
            "important",
            &format!("BezVPN {version} получают не все"),
            &format!(
                "{}\n\nЛюди и установленные клиенты берут оттуда старую версию. Нужно обновить эти места.",
                verdict.text()
            ),
        ),
        Verdict::Unchecked { .. } => alert(
            "notice",
            "Раздачу BezVPN не удалось проверить",
            &format!("{}\n\nНесколько проверок подряд не дали твёрдого ответа.", verdict.text()),
        ),
    };
    base.map(str::to_owned).into_iter().chain(rest).collect()
}
fn alert(severity: &str, title: &str, body: &str) -> Vec<String> {
    ["--severity", severity, "--title", title, "--body", body]
        .map(str::to_owned)
        .into()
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

fn extension(platform: &str) -> &'static str {
    match platform.split('-').next() {
        Some("macos") => "pkg",
        Some("windows") => "exe",
        _ => "tar.gz",
    }
}
/// The program was called Bez before 1.5.0.
pub fn installer_names(version: &str, platform: &str) -> (&'static str, Vec<String>) {
    let extension = extension(platform);
    let names = ["BezVPN", "Bez"].map(|name| format!("{name}-{version}-{platform}.{extension}"));
    ("установщик", names.into())
}
pub fn list_names(_version: &str, platform: &str) -> (&'static str, Vec<String>) {
    ("обновления", vec![format!("{platform}.json")])
}

/// `Bez-1.4.4-macos-arm64.pkg`, also under the future BezVPN name.
pub fn installer_version<'a>(filename: &'a str, platform: &str) -> Option<&'a str> {
    let rest = filename
        .strip_prefix("BezVPN-")
        .or_else(|| filename.strip_prefix("Bez-"))?;
    let (found, tail) = rest.split_once('-')?;
    let tail = tail.strip_suffix(extension(platform))?.strip_suffix('.')?;
    (tail == platform).then(|| version(found)).flatten()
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
    fn a_short_outage_raises_no_alert_and_recovery_closes_it() {
        let silent = || judge(None, &[at("сайт", Found::Unknown("нет ответа".into()))]);
        let fine = || judge(None, &[gives("сайт", "1.5.0")]);
        let (mut looks, mut pauses) = (0, 0);
        let verdict = settled(
            || {
                looks += 1;
                if looks < 3 {
                    silent()
                } else {
                    fine()
                }
            },
            || pauses += 1,
            3,
        );
        assert_eq!((looks, pauses), (3, 2));
        assert_eq!(notice(&verdict).last().unwrap(), "--resolve");
        // Success needs no second look.
        settled(fine, || panic!("no pause"), 3);
    }

    /// Protects from an alert made of two different short faults in a row.
    #[test]
    fn only_a_repeated_answer_says_that_a_place_is_behind() {
        let silent = || judge(None, &[at("сайт", Found::Unknown("нет ответа".into()))]);
        let behind = || judge(Some("1.5.0"), &[gives("сайт", "1.4.4")]);
        let fine = || judge(None, &[gives("сайт", "1.5.0")]);
        let after = |answers: Vec<Verdict>| {
            let mut answers = answers.into_iter();
            settled(|| answers.next().unwrap(), || {}, 3).exit_code()
        };
        assert_eq!(after(vec![silent(), silent(), behind(), fine()]), 0);
        assert_eq!(after(vec![silent(), behind(), behind(), behind()]), 1);
        let changing = (0..9).map(|n| if n % 2 == 0 { behind() } else { silent() });
        assert_eq!(after(changing.collect()), 2);
    }

    #[test]
    fn an_alert_names_the_places_and_keeps_one_key() {
        let behind = judge(Some("1.5.0"), &[gives("установщик", "1.4.0")]);
        let arguments = notice(&behind);
        assert_eq!(arguments[2..4], ["--dedupe-key", "bezvpn:release-delivery"]);
        assert!(arguments.contains(&"BezVPN 1.5.0 получают не все".to_owned()));
        assert!(arguments.last().unwrap().contains("установщик: 1.4.0"));
        let silent = judge(None, &[at("сайт", Found::Unknown("нет ответа".into()))]);
        assert_eq!(notice(&silent)[2..4], arguments[2..4]);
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
        for platform in ["macos-x64", "windows-arm64", "linux-x64"] {
            for name in installer_names("1.5.0", platform).1 {
                assert_eq!(installer_version(&name, platform), Some("1.5.0"));
            }
        }
        assert_eq!(version("1.4"), None);
        assert_eq!(offered_filename("HTTP/2 404\r\n"), None);
    }
}
