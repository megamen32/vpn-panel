//! Asks every place BezVPN is taken from which version it really gives, over
//! the same public addresses that people and installed clients use.
use bez_release::{
    installer_names, installer_version, judge, offered_filename, released_version, version, Found,
    Reading, PLATFORMS,
};
use clap::Parser;
use serde_json::Value;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::thread;

#[derive(Parser)]
#[command(about = "Проверяет, что все места раздают одну версию BezVPN")]
struct Arguments {
    /// Address of the site, for example https://vpn.example.com
    #[arg(long)]
    site: String,
    /// GitHub repository with the published releases
    #[arg(long)]
    github: String,
    /// File with a client token: updates are given only to signed-in clients
    #[arg(long)]
    token_file: PathBuf,
    /// Version being released. Without it the newest version found is expected
    #[arg(long)]
    expect: Option<String>,
}

struct Answer {
    status: u16,
    text: String,
}

fn main() -> ExitCode {
    let arguments = Arguments::parse();
    let token = match std::fs::read_to_string(&arguments.token_file) {
        Ok(token) => token.trim().to_owned(),
        Err(error) => {
            eprintln!("Не удалось прочитать файл с ключом клиента: {error}");
            return ExitCode::from(2);
        }
    };
    let verdict = judge(
        arguments.expect.as_deref(),
        &readings(
            arguments.site.trim_end_matches('/'),
            &arguments.github,
            &token,
        ),
    );
    println!("{}", verdict.text());
    ExitCode::from(verdict.exit_code())
}

fn readings(site: &str, github: &str, token: &str) -> Vec<Reading> {
    let one = |place: String, found: Found| Reading { place, found };
    thread::scope(|scope| {
        let release = scope.spawn(|| github_release(github));
        let script = scope.spawn(|| {
            one(
                "версия на сайте".into(),
                json_version(fetch(
                    &format!("{site}/install/bez/version"),
                    Some(token),
                    false,
                )),
            )
        });
        let platforms = PLATFORMS.map(|(platform, name)| {
            scope.spawn(move || {
                [
                    one(
                        format!("установщик на сайте для {name}"),
                        installer(
                            fetch(
                                &format!("{site}/install/bez-package/{platform}"),
                                None,
                                true,
                            ),
                            platform,
                        ),
                    ),
                    one(
                        format!("обновления для {name}"),
                        json_version(fetch(
                            &format!("{site}/install/bez/runtime/{platform}/manifest.json"),
                            Some(token),
                            false,
                        )),
                    ),
                ]
            })
        });
        let failed = || vec![one("проверка".into(), Found::Unknown("прервалась".into()))];
        [
            script
                .join()
                .map(|reading| vec![reading])
                .unwrap_or_else(|_| failed()),
            release.join().unwrap_or_else(|_| failed()),
        ]
        .into_iter()
        .chain(
            platforms.map(|platform| platform.join().map(Vec::from).unwrap_or_else(|_| failed())),
        )
        .flatten()
        .collect()
    })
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

/// The public pages, not the API: they have no hourly limit and show exactly
/// what a person downloads.
fn github_release(repository: &str) -> Vec<Reading> {
    let releases = format!("https://github.com/{repository}/releases");
    let latest = match fetch(&format!("{releases}/latest"), None, true) {
        Ok(Answer { status: 302, text }) => released_version(&text).map_or_else(
            || Found::Unknown("непонятный ответ".into()),
            |found| Found::Version(found.into()),
        ),
        other => refused(other),
    };
    let installers = PLATFORMS.iter().map(|(platform, name)| Reading {
        place: format!("установщик на GitHub для {name}"),
        found: match &latest {
            Found::Version(version) => attached(&releases, version, platform),
            other => other.clone(),
        },
    });
    let installers = installers.collect::<Vec<_>>();
    std::iter::once(Reading {
        place: "выпуск на GitHub".into(),
        found: latest,
    })
    .chain(installers)
    .collect()
}
fn attached(releases: &str, version: &str, platform: &str) -> Found {
    installer_names(version, platform)
        .iter()
        .map(|name| {
            fetch(
                &format!("{releases}/download/v{version}/{name}"),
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
