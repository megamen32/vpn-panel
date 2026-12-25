//! What has to be true before a version goes out. Decisions only: no files, no
//! programs, no network.
use bez_platform::policy::release::{parts, PLATFORMS};
use serde_json::Value;

/// Checks of the public repository that a version cannot go out without. The
/// first three also build it.
pub const CHECKS: [&str; 6] = [
    "bez-native-linux.yml",
    "bez-native-macos.yml",
    "bez-native-windows.yml",
    "bez-windows-vpn.yml",
    "bez-rust-autoheal.yml",
    "ci.yml",
];
/// Which of them built the files for a system.
pub fn builder(platform: &str) -> &'static str {
    match platform.split('-').next() {
        Some("linux") => CHECKS[0],
        Some("macos") => CHECKS[1],
        _ => CHECKS[2],
    }
}
/// What a check keeps for a release: `parts` and `installer`.
pub fn artifact(platform: &str) -> String {
    format!("bezvpn-release-{platform}")
}

/// The number and the sum of a kept file, from GitHub's list of them. The sum is
/// public, so a computer without an account can check a file that came from
/// anywhere.
pub fn archive<'a>(list: &'a Value, name: &str) -> Option<(u64, &'a str)> {
    let found = list["artifacts"]
        .as_array()?
        .iter()
        .find(|file| file["name"] == name && file["expired"] != true)?;
    let sum = found["digest"].as_str()?.strip_prefix("sha256:")?;
    Some((found["id"].as_u64()?, sum))
}
/// What a person will read about this version. Without it nothing goes out.
pub fn changes(changelog: &str, version: &str) -> Result<String, String> {
    let mut lines = changelog
        .lines()
        .skip_while(|line| section(line) != Some(version));
    let heading = lines
        .next()
        .ok_or_else(|| format!("в CHANGELOG.md нет раздела «## {version} — дата»"))?;
    if heading.contains("в разработке") || heading.trim() == format!("## {version}") {
        return Err(format!(
            "в CHANGELOG.md у раздела {version} нет даты выхода"
        ));
    }
    let text = lines
        .take_while(|line| !line.starts_with("## "))
        .skip_while(|line| !line.starts_with("### Для пользователя"))
        .skip(1)
        .take_while(|line| !line.starts_with("### "))
        .collect::<Vec<_>>()
        .join("\n");
    match text.trim() {
        "" => Err(format!(
            "в CHANGELOG.md у раздела {version} нет слов для пользователя"
        )),
        text => Ok(text.to_owned()),
    }
}
fn section(line: &str) -> Option<&str> {
    line.strip_prefix("## ")?.split_whitespace().next()
}
/// The number that the sources give themselves: `BEZ_CLIENT_VERSION = "1.5.0"`.
pub fn source_version(source: &str) -> Option<&str> {
    let rest = source.split_once("BEZ_CLIENT_VERSION = \"")?.1;
    crate::version(rest.split_once('"')?.0)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Check {
    Passed(u64),
    Going,
    Failed(String),
    /// Never started for this commit, or taken off by a later one.
    Absent,
}
/// `runs` is GitHub's answer for one commit. The last run of a check counts.
pub fn check(runs: &Value, file: &str) -> Check {
    let ending = format!("/{file}");
    let last = runs["workflow_runs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|run| {
            run["path"]
                .as_str()
                .is_some_and(|path| path.ends_with(&ending))
        })
        .max_by_key(|run| run["run_number"].as_u64());
    let Some(run) = last else {
        return Check::Absent;
    };
    match (run["status"].as_str(), run["conclusion"].as_str()) {
        (Some("completed"), Some("success")) => {
            run["id"].as_u64().map_or(Check::Absent, Check::Passed)
        }
        (Some("completed"), Some("cancelled" | "skipped")) => Check::Absent,
        (Some("completed"), _) => {
            Check::Failed(run["html_url"].as_str().unwrap_or(file).to_owned())
        }
        _ => Check::Going,
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Next {
    /// The run of every check, in the order of `CHECKS`.
    Build(Vec<u64>),
    Start(Vec<&'static str>),
    Wait(Vec<&'static str>),
    Stop(Vec<String>),
}
pub fn next(runs: &Value) -> Next {
    let checks = CHECKS.map(|file| (file, check(runs, file)));
    let those = |wanted: &Check| {
        checks
            .iter()
            .filter(|(_, check)| check == wanted)
            .map(|(file, _)| *file)
            .collect::<Vec<_>>()
    };
    let failed = checks
        .iter()
        .filter_map(|(_, check)| match check {
            Check::Failed(address) => Some(address.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let (absent, going) = (those(&Check::Absent), those(&Check::Going));
    if !failed.is_empty() {
        Next::Stop(failed)
    } else if !absent.is_empty() {
        Next::Start(absent)
    } else if !going.is_empty() {
        Next::Wait(going)
    } else {
        Next::Build(
            checks
                .iter()
                .filter_map(|(_, check)| match check {
                    Check::Passed(run) => Some(*run),
                    _ => None,
                })
                .collect(),
        )
    }
}

/// One version, the same for every system.
#[derive(Clone, Debug)]
pub struct Build<'a> {
    pub version: &'a str,
    pub commit: &'a str,
}
impl Build<'_> {
    /// The receipt beside an installer, against the file itself.
    pub fn installer(
        &self,
        platform: &str,
        name: &str,
        receipt: &Value,
        bytes: u64,
        sha256: &str,
    ) -> Result<(), String> {
        let (_, names) = crate::installer_names(self.version, platform);
        let same = receipt["schema"] == "bez.desktop.installer.v1"
            && receipt["version"] == self.version
            && receipt["sourceCommit"] == self.commit
            && receipt["platform"] == platform
            && receipt["file"] == name
            && receipt["size"] == bytes
            && receipt["sha256"] == sha256;
        if receipt["testBuild"] == true {
            Err(format!("{name} собран для проверки, а не для людей"))
        } else if !same || names[0] != name {
            Err(format!("{name} не от версии {} этой сборки", self.version))
        } else {
            Ok(())
        }
    }
    /// The list of programs that clients before 1.5.0 take.
    pub fn programs(
        &self,
        platform: &str,
        manifest: &Value,
        sum: impl Fn(&str) -> Option<String>,
    ) -> Result<(), String> {
        let listed = manifest["artifacts"].as_object();
        let same = manifest["schema"] == "bez.runtime.v1"
            && manifest["version"] == self.version
            && manifest["sourceCommit"] == self.commit
            && manifest["platform"] == platform
            && listed.is_some_and(|listed| {
                listed.len() == bez_platform::policy::release::PROGRAMS.len()
                    && listed.iter().all(|(name, part)| {
                        parts(platform).any(|known| known == name)
                            && part["sha256"].as_str() == sum(name).as_deref()
                    })
            });
        same.then_some(())
            .ok_or_else(|| format!("{platform}: программы не от версии {}", self.version))
    }
}
/// The names of the whole release on GitHub, `sums` being all files listed.
pub fn assets(version: &str, sums: impl IntoIterator<Item = String>) -> Vec<String> {
    PLATFORMS
        .iter()
        .flat_map(|platform| {
            let installer = crate::installer_names(version, platform).1.swap_remove(0);
            [
                installer,
                format!("{platform}.json"),
                format!("{platform}.sig"),
            ]
        })
        .chain(sums)
        .collect()
}

#[cfg(test)]
mod tests {
    // Protects: a version goes out only from checked files of one commit, with
    // words about it that a person can read.
    use super::*;
    use serde_json::json;

    #[test]
    fn a_version_needs_a_date_and_words_for_people() {
        let text = "# Изменения\n\n## 1.6.0 — в разработке\n\n### Для пользователя\n- Потом\n\n## 1.5.0 — 10 января 2027\n\n### Для пользователя\n- Linux\n- Полный VPN\n\n### Панель\n- Другое\n\n## 1.4.4\n\n### Для пользователя\n- Раньше\n";
        assert_eq!(changes(text, "1.5.0").unwrap(), "- Linux\n- Полный VPN");
        assert!(changes(text, "1.6.0").unwrap_err().contains("нет даты"));
        assert!(changes(text, "1.4.4").unwrap_err().contains("нет даты"));
        assert!(changes(text, "1.5").unwrap_err().contains("нет раздела"));
        let silent = "## 1.5.0 — 10 января\n\n### Панель\n- Другое\n";
        assert!(changes(silent, "1.5.0").unwrap_err().contains("нет слов"));
        // The real file is read by the same rules.
        let real = include_str!("../../../../../CHANGELOG.md");
        assert!(changes(real, "1.4.4").is_ok());
        let source = include_str!("../../../../../src/bez-version.ts");
        assert!(source_version(source).is_some());
    }

    fn run(file: &str, number: u64, status: &str, conclusion: Value) -> Value {
        json!({"id": number * 10, "path": format!(".github/workflows/{file}"), "run_number": number,
            "status": status, "conclusion": conclusion, "html_url": format!("https://example.org/{number}")})
    }
    fn runs(change: impl Fn(&str) -> Vec<Value>) -> Value {
        json!({"workflow_runs": CHECKS.iter().flat_map(|file| change(file)).collect::<Vec<_>>()})
    }

    #[test]
    fn the_last_run_of_every_check_has_to_pass() {
        let passed = |file: &str| vec![run(file, 2, "completed", json!("success"))];
        assert_eq!(next(&runs(passed)), Next::Build(vec![20; 6]));
        let failed = |file: &str| {
            let broken = file == "ci.yml";
            let last = if broken { "failure" } else { "success" };
            vec![
                run(file, 3, "completed", json!(last)),
                run(file, 2, "completed", json!("success")),
            ]
        };
        assert_eq!(
            next(&runs(failed)),
            Next::Stop(vec!["https://example.org/3".into()])
        );
        let taken_off = |file: &str| match file {
            "ci.yml" => vec![run(file, 1, "completed", json!("cancelled"))],
            "bez-native-macos.yml" => vec![],
            _ => passed(file),
        };
        assert_eq!(
            next(&runs(taken_off)),
            Next::Start(vec!["bez-native-macos.yml", "ci.yml"])
        );
        let going = |file: &str| match file {
            "ci.yml" => vec![run(file, 3, "in_progress", Value::Null)],
            _ => passed(file),
        };
        assert_eq!(next(&runs(going)), Next::Wait(vec!["ci.yml"]));
    }

    #[test]
    fn a_kept_file_is_known_by_its_sum() {
        let file = |change: Value| {
            let mut file = json!({"id": 7, "name": "a", "expired": false, "digest": "sha256:ab"});
            let fields = change.as_object().unwrap().clone();
            file.as_object_mut().unwrap().extend(fields);
            json!({"artifacts": [{"id": 1, "name": "b", "digest": "sha256:cd"}, file]})
        };
        assert_eq!(archive(&file(json!({})), "a"), Some((7, "ab")));
        for wrong in [
            json!({"expired": true}),
            json!({"digest": null}),
            json!({"digest": "md5:ab"}),
            json!({"name": "c"}),
        ] {
            assert_eq!(archive(&file(wrong), "a"), None);
        }
        assert_eq!(archive(&json!({}), "a"), None);
    }

    #[test]
    fn files_of_another_build_are_refused() {
        let commit = "a".repeat(40);
        let build = Build {
            version: "1.5.0",
            commit: &commit,
        };
        let name = "BezVPN-1.5.0-linux-x64.tar.gz";
        let receipt = json!({"schema": "bez.desktop.installer.v1", "version": "1.5.0", "sourceCommit": commit,
            "platform": "linux-x64", "file": name, "size": 5, "sha256": "ab"});
        let judge = |receipt: &Value| build.installer("linux-x64", name, receipt, 5, "ab");
        assert!(judge(&receipt).is_ok());
        for (field, value) in [
            ("version", json!("1.4.9")),
            ("sourceCommit", json!("b".repeat(40))),
            ("sha256", json!("cd")),
            ("size", json!(6)),
            ("platform", json!("linux-arm64")),
            ("testBuild", json!(true)),
        ] {
            let mut other = receipt.clone();
            other[field] = value;
            assert!(judge(&other).is_err(), "{field}");
        }
        let program = json!({"sha256": "ab", "bytes": 1});
        let manifest = json!({"schema": "bez.runtime.v1", "version": "1.5.0", "sourceCommit": commit, "platform": "linux-x64",
            "artifacts": {"bez": program, "bez-tray": program, "bez-native-xray": program, "bez-native-dns": program}});
        let sum = |found: &str| {
            let found = found.to_owned();
            build.programs("linux-x64", &manifest, move |_| Some(found.clone()))
        };
        assert!(sum("ab").is_ok());
        assert!(sum("cd").is_err());
    }

    #[test]
    fn github_gets_everything_a_client_asks_for() {
        use bez_platform::policy::release::Place;
        let names = assets("1.5.0", ["ab".repeat(32)]);
        assert_eq!(names.len(), PLATFORMS.len() * 3 + 1);
        for platform in PLATFORMS {
            let place = Place::GitHub("a/b".into());
            for address in [place.list(platform), place.signature(platform)] {
                let name = address.rsplit('/').next().unwrap();
                assert!(names.iter().any(|known| known == name), "{name}");
            }
        }
    }
}
