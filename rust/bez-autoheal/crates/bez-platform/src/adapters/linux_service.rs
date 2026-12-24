//! The client's jobs on Linux are ordinary services of the user's systemd.
//! Writing their text is pure; starting and stopping goes through a runner.
use std::path::{Path, PathBuf};

pub type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Runs all the time and comes back after a crash.
    Daemon,
    /// Runs once when its timer says so.
    Timed { every_seconds: u32 },
}

pub struct Service<'a> {
    pub name: &'a str,
    pub description: &'a str,
    pub kind: Kind,
    pub program: PathBuf,
    pub arguments: Vec<String>,
    pub environment: Vec<(String, String)>,
    pub log: PathBuf,
}

/// One file of the user's service folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unit {
    pub file: String,
    pub text: String,
}

/// Quotes a word for a command line of a unit file.
fn word(value: &str) -> Result<String> {
    if value.contains(['\n', '\r', '\0']) {
        return Err("a service command holds a control character".into());
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for letter in value.chars() {
        match letter {
            '"' | '\\' => quoted.extend(['\\', letter]),
            // `%` starts a specifier and `$` a variable: both are doubled.
            '%' | '$' => quoted.extend([letter, letter]),
            _ => quoted.push(letter),
        }
    }
    quoted.push('"');
    Ok(quoted)
}
fn command(program: &str, arguments: &[String]) -> Result<String> {
    std::iter::once(program)
        .chain(arguments.iter().map(String::as_str))
        .map(word)
        .collect::<Result<Vec<_>>>()
        .map(|words| words.join(" "))
}
/// A variable is not expanded for `$`, only for `%`.
fn variable((name, value): &(String, String)) -> Result<String> {
    word(&format!("{name}={value}")).map(|text| text.replace("$$", "$"))
}
/// Paths of `append:` take the rest of the line as they are.
fn plain_path(path: &Path) -> Result<String> {
    path.to_str()
        .filter(|text| !text.contains(['\n', '\r', '\0']))
        .map(|text| text.replace('%', "%%"))
        .ok_or_else(|| "a service path cannot be written to its file".into())
}

pub fn units(service: &Service<'_>) -> Result<Vec<Unit>> {
    let program = service
        .program
        .to_str()
        .ok_or("a service program has an unreadable path")?;
    let log = plain_path(&service.log)?;
    let mut lines = vec![
        "[Unit]".to_owned(),
        format!("Description={}", service.description.replace('%', "%%")),
        // A crash loop must not end with the connection gone for good.
        "StartLimitIntervalSec=0".into(),
        String::new(),
        "[Service]".into(),
        format!("ExecStart={}", command(program, &service.arguments)?),
    ];
    for item in &service.environment {
        lines.push(format!("Environment={}", variable(item)?));
    }
    lines.push(format!("StandardOutput=append:{log}"));
    lines.push(format!("StandardError=append:{log}"));
    match service.kind {
        Kind::Daemon => lines.extend(
            [
                "Type=exec",
                // Only a stop through systemd is a stop: the engine also leaves
                // quietly while the client is on hold.
                "Restart=always",
                "RestartSec=2",
                "TimeoutStopSec=10",
                "",
                "[Install]",
                "WantedBy=default.target",
                "",
            ]
            .map(str::to_owned),
        ),
        Kind::Timed { .. } => lines.extend(["Type=oneshot", ""].map(str::to_owned)),
    }
    let mut files = vec![Unit {
        file: format!("{}.service", service.name),
        text: lines.join("\n"),
    }];
    if let Kind::Timed { every_seconds } = service.kind {
        files.push(Unit {
            file: format!("{}.timer", service.name),
            text: format!(
                "[Unit]\nDescription={}\n\n[Timer]\nOnActiveSec=60\nOnUnitActiveSec={every_seconds}\n\n[Install]\nWantedBy=timers.target\n",
                service.description.replace('%', "%%")
            ),
        });
    }
    Ok(files)
}

/// What systemd says about one unit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub active: bool,
    pub enabled: bool,
    pub pid: Option<u32>,
}
pub const STATE_QUERY: &str = "--property=ActiveState,UnitFileState,MainPID";

pub fn parse_state(text: &str) -> Result<State> {
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
    };
    let active = field("ActiveState").ok_or("systemd did not report the service state")?;
    Ok(State {
        // A service between two attempts is still on: it was not switched off.
        active: matches!(active, "active" | "activating" | "reloading"),
        enabled: field("UnitFileState").is_some_and(|state| state.starts_with("enabled")),
        pid: field("MainPID")
            .and_then(|pid| pid.parse().ok())
            .filter(|pid| *pid > 1),
    })
}

/// Where the user's own services live.
pub fn unit_folder(config_home: Option<PathBuf>, home: &Path) -> PathBuf {
    config_home
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| home.join(".config"))
        .join("systemd/user")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(kind: Kind) -> Service<'static> {
        Service {
            name: "bezvpn",
            description: "BezVPN: 100% движок",
            kind,
            program: "/home/и ван/$bin/bez \"x\"".into(),
            arguments: vec!["proxy".into(), "/a b/50%.json".into()],
            environment: vec![("A".into(), "/x y/$HOME%".into())],
            log: "/home/и ван/лог%.log".into(),
        }
    }

    #[test]
    fn a_path_reaches_the_program_letter_for_letter() {
        let unit = &units(&service(Kind::Daemon)).unwrap()[0];
        assert_eq!(unit.file, "bezvpn.service");
        for line in [
            r#"ExecStart="/home/и ван/$$bin/bez \"x\"" "proxy" "/a b/50%%.json""#,
            r#"Environment="A=/x y/$HOME%%""#,
            "StandardError=append:/home/и ван/лог%%.log",
            "Description=BezVPN: 100%% движок",
            "Restart=always",
            "WantedBy=default.target",
        ] {
            assert!(
                unit.text.lines().any(|found| found == line),
                "{line}\n{}",
                unit.text
            );
        }
    }

    #[test]
    fn a_timed_service_is_started_only_by_its_timer() {
        let files = units(&service(Kind::Timed { every_seconds: 900 })).unwrap();
        assert_eq!(files.len(), 2);
        assert!(!files[0].text.contains("[Install]"));
        assert!(files[0].text.contains("Type=oneshot"));
        assert_eq!(files[1].file, "bezvpn.timer");
        assert!(files[1].text.contains("OnUnitActiveSec=900"));
    }

    #[test]
    fn a_line_break_cannot_add_a_line_to_the_unit() {
        let mut bad = service(Kind::Daemon);
        bad.arguments.push("a\nExecStartPre=/bin/sh".into());
        assert!(units(&bad).is_err());
        let mut bad = service(Kind::Daemon);
        bad.log = "/a\nb".into();
        assert!(units(&bad).is_err());
    }

    #[test]
    fn a_service_between_two_attempts_is_still_on() {
        let state = |active: &str, enabled: &str, pid: u32| {
            parse_state(&format!(
                "MainPID={pid}\nActiveState={active}\nUnitFileState={enabled}\n"
            ))
            .unwrap()
        };
        assert_eq!(
            state("active", "enabled", 42),
            State {
                active: true,
                enabled: true,
                pid: Some(42)
            }
        );
        assert!(state("activating", "enabled", 0).active);
        assert_eq!(state("inactive", "", 0), State::default());
        assert!(!state("failed", "disabled", 0).active);
        assert!(parse_state("").is_err());
    }

    #[test]
    fn a_relative_configuration_folder_is_ignored() {
        let home = Path::new("/home/a");
        assert_eq!(
            unit_folder(None, home),
            Path::new("/home/a/.config/systemd/user")
        );
        assert_eq!(
            unit_folder(Some("x".into()), home),
            Path::new("/home/a/.config/systemd/user")
        );
        assert_eq!(
            unit_folder(Some("/c".into()), home),
            Path::new("/c/systemd/user")
        );
    }
}
