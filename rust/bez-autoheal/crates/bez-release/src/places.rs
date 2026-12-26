//! What every place BezVPN is taken from gives right now, asked over the same
//! public addresses that people and installed clients use.
use crate::{
    has_signed_lists, installer_names, installer_version, list_names, newest, offered_filename,
    released_version, version, Found, Reading, LINUX, PLATFORMS, STEP,
};
use bez_platform::policy::release::Place;
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;

struct Answer {
    status: u16,
    text: String,
}

pub struct Places<'a> {
    pub site: &'a str,
    pub github: &'a str,
    /// Of a client: some answers are only for signed-in ones.
    pub token: Option<&'a str>,
}
impl Places<'_> {
    /// Linux and the signed lists exist since 1.5.0, so they are asked for only
    /// when that version or a later one is expected or already given somewhere.
    pub fn look(&self, expected: Option<&str>) -> Vec<Reading> {
        let known = PLATFORMS.map(|(platform, name)| (platform, name));
        let mut found = self.installers(&known);
        found.extend(self.older_clients());
        let release = self.latest_release();
        found.extend(attachments(self.github, &release, &known, installer_names));
        found.push(Reading {
            place: "выпуск на GitHub".into(),
            found: release.clone(),
        });
        let version = expected.or(newest(&found)).unwrap_or_default();
        if has_signed_lists(version) {
            found.extend(self.macs_before_the_step());
            found.extend(self.installers(&LINUX));
            found.extend(attachments(self.github, &release, &LINUX, installer_names));
            let all = [&known[..], &LINUX].concat();
            found.extend(self.signed_lists(&all));
            found.extend(attachments(self.github, &release, &all, list_names));
        }
        found
    }
    fn installers(&self, platforms: &[(&str, &str)]) -> Vec<Reading> {
        together(platforms, |(platform, name)| Reading {
            place: format!("установщик на сайте для {name}"),
            found: installer(
                fetch(
                    &format!("{}/install/bez-package/{platform}", self.site),
                    None,
                    true,
                ),
                platform,
            ),
        })
    }
    /// What clients before 1.5.0 ask.
    fn older_clients(&self) -> Vec<Reading> {
        let Some(token) = self.token else {
            return Vec::new();
        };
        let asked = PLATFORMS
            .iter()
            .map(|(platform, name)| {
                (
                    format!("обновления прежних клиентов для {name}"),
                    format!("/install/bez/runtime/{platform}/manifest.json?from={STEP}"),
                )
            })
            .chain([("версия на сайте".into(), "/install/bez/version".into())])
            .collect::<Vec<_>>();
        together(&asked, |(place, path)| Reading {
            place: place.clone(),
            found: json_version(fetch(&format!("{}{path}", self.site), Some(token), false)),
        })
    }
    /// Macs that have to install 1.4.5 before anything newer. Nothing to say
    /// when they are given it.
    fn macs_before_the_step(&self) -> Vec<Reading> {
        let Some(token) = self.token else {
            return Vec::new();
        };
        let macs = PLATFORMS.map(|(platform, name)| (platform, name));
        let macs = macs.iter().filter(|(mac, _)| mac.starts_with("macos-"));
        together(&macs.collect::<Vec<_>>(), |(platform, name)| Reading {
            place: format!("переходная {STEP} для {name}"),
            found: json_version(fetch(
                &format!("{}/install/bez/runtime/{platform}/manifest.json", self.site),
                Some(token),
                false,
            )),
        })
        .into_iter()
        .filter_map(|reading| match reading.found {
            Found::Version(version) if version == STEP => None,
            Found::Version(_) => Some(Reading {
                found: Found::Missing,
                ..reading
            }),
            _ => Some(reading),
        })
        .collect()
    }
    fn signed_lists(&self, platforms: &[(&str, &str)]) -> Vec<Reading> {
        together(platforms, |(platform, name)| Reading {
            place: format!("обновления для {name}"),
            found: json_version(fetch(
                &Place::Site(self.site.into()).list(platform),
                None,
                false,
            )),
        })
    }
    /// The public pages, not the API: they have no hourly limit and show exactly
    /// what a person downloads.
    fn latest_release(&self) -> Found {
        let page = format!("https://github.com/{}/releases/latest", self.github);
        match fetch(&page, None, true) {
            Ok(Answer { status: 302, text }) => released_version(&text).map_or_else(
                || Found::Unknown("непонятный ответ".into()),
                |found| Found::Version(found.into()),
            ),
            other => refused(other),
        }
    }
}
/// Asks everything at once and answers in the order of the questions.
fn together<Q: Sync>(questions: &[Q], ask: impl Fn(&Q) -> Reading + Sync) -> Vec<Reading> {
    thread::scope(|scope| {
        let ask = &ask;
        let tasks = questions
            .iter()
            .map(|question| scope.spawn(move || ask(question)))
            .collect::<Vec<_>>();
        tasks
            .into_iter()
            .map(|task| {
                task.join().unwrap_or_else(|_| Reading {
                    place: "проверка".into(),
                    found: Found::Unknown("прервалась".into()),
                })
            })
            .collect()
    })
}
/// Files of the newest release: one of the names is enough.
fn attachments(
    repository: &str,
    release: &Found,
    platforms: &[(&str, &str)],
    names: fn(&str, &str) -> (&'static str, Vec<String>),
) -> Vec<Reading> {
    together(platforms, |(platform, name)| {
        let version = match release {
            Found::Version(version) => version.as_str(),
            _ => "",
        };
        let (what, files) = names(version, platform);
        Reading {
            place: format!("{what} на GitHub для {name}"),
            found: match release {
                Found::Version(version) => attached(repository, version, &files),
                other => other.clone(),
            },
        }
    })
}
fn attached(repository: &str, version: &str, names: &[String]) -> Found {
    names
        .iter()
        .map(|name| {
            fetch(
                &format!("https://github.com/{repository}/releases/download/v{version}/{name}"),
                None,
                true,
            )
        })
        .map(|answer| match answer {
            Ok(Answer { status: 302, .. }) => Found::Version(version.into()),
            other => refused(other),
        })
        .reduce(|first, second| match first {
            Found::Missing => second,
            found => found,
        })
        .unwrap_or(Found::Missing)
}

/// 404 and 503 are the site's own answers for "not published".
fn installer(answer: Result<Answer, String>, platform: &str) -> Found {
    match answer {
        Ok(Answer { status: 200, text }) => offered_filename(&text)
            .and_then(|name| installer_version(name, platform))
            .map_or_else(
                || Found::Unknown("непонятное имя файла".into()),
                |found| Found::Version(found.into()),
            ),
        other => refused(other),
    }
}
fn json_version(answer: Result<Answer, String>) -> Found {
    match answer {
        Ok(Answer { status: 200, text }) => serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|value| version(value["version"].as_str()?).map(str::to_owned))
            .map_or_else(|| Found::Unknown("непонятный ответ".into()), Found::Version),
        other => refused(other),
    }
}
fn refused(answer: Result<Answer, String>) -> Found {
    match answer {
        Ok(Answer {
            status: 404 | 503, ..
        }) => Found::Missing,
        Ok(answer) => Found::Unknown(format!("ответ {}", answer.status)),
        Err(reason) => Found::Unknown(reason),
    }
}

/// The token goes through standard input, so it never shows in the process list.
fn fetch(url: &str, token: Option<&str>, headers_only: bool) -> Result<Answer, String> {
    let mut command = Command::new("curl");
    command.args([
        "-q",
        "--silent",
        "--proto",
        "=https",
        "--connect-timeout",
        "10",
        "--max-time",
        "30",
        "--user-agent",
        "bez-release-check",
        "--config",
        "-",
        "--write-out",
        "\n%{http_code}",
    ]);
    // An installer is large, but only its headers are read.
    command.args(if headers_only {
        &["--head"][..]
    } else {
        &["--max-filesize", "1048576"][..]
    });
    let failed = |_| "не удалось запустить curl".to_owned();
    let mut child = command
        .arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(failed)?;
    if let (Some(mut input), Some(token)) = (child.stdin.take(), token) {
        let header = Value::from(format!("Authorization: Bearer {token}"));
        writeln!(input, "header = {header}").map_err(failed)?;
    }
    let output = child.wait_with_output().map_err(failed)?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let (body, status) = text.rsplit_once('\n').ok_or("нет ответа")?;
    match status.trim().parse::<u16>() {
        Ok(status) if output.status.success() && status != 0 => Ok(Answer {
            status,
            text: body.to_owned(),
        }),
        _ => Err("нет ответа".into()),
    }
}
