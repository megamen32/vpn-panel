//! The system proxy of Linux desktops. There is no single one: GNOME and its
//! relatives keep it in gsettings, KDE in its own file. This module knows the
//! names and the texts, the caller starts the programs.
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Desktop {
    Gnome,
    Kde,
}

/// `XDG_CURRENT_DESKTOP` lists names, the most exact first. Browsers read the
/// same names to decide where the proxy is.
pub fn desktop(names: &str) -> Option<Desktop> {
    names.split(':').find_map(|name| match name.trim() {
        "GNOME" | "GNOME-Classic" | "GNOME-Flashback" | "ubuntu" | "Unity" | "X-Cinnamon"
        | "Cinnamon" | "Pantheon" | "Deepin" | "DDE" | "UKUI" | "Budgie" => Some(Desktop::Gnome),
        "KDE" => Some(Desktop::Kde),
        _ => None,
    })
}

/// One setting: the group it lies in, its name and its text as the desktop
/// writes it. Without a text the setting is absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    pub group: String,
    pub name: String,
    pub text: Option<String>,
}
fn setting(group: &str, name: &str, text: impl Into<String>) -> Setting {
    Setting {
        group: group.into(),
        name: name.into(),
        text: Some(text.into()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Http(u16),
    Socks(u16),
}

const GNOME: &str = "org.gnome.system.proxy";
const KDE_GROUP: &str = "Proxy Settings";

/// The settings that send the desktop through a local port. The switch comes
/// last, so a half-written proxy is never in use.
pub fn wanted(desktop: Desktop, kind: Kind) -> Vec<Setting> {
    let (http, socks) = match kind {
        Kind::Http(port) => (Some(port), None),
        Kind::Socks(port) => (None, Some(port)),
    };
    match desktop {
        Desktop::Gnome => {
            let part = |name: &str, port: Option<u16>| {
                let group = format!("{GNOME}.{name}");
                [
                    setting(&group, "host", port.map_or("''", |_| "'127.0.0.1'")),
                    setting(&group, "port", port.unwrap_or(0).to_string()),
                ]
            };
            part("http", http)
                .into_iter()
                .chain(part("https", http))
                .chain(part("socks", socks))
                .chain([
                    setting(&format!("{GNOME}.http"), "use-authentication", "false"),
                    setting(GNOME, "mode", "'manual'"),
                ])
                .collect()
        }
        Desktop::Kde => {
            let address = |scheme: &str, port: Option<u16>| {
                port.map_or(String::new(), |port| format!("{scheme}://127.0.0.1 {port}"))
            };
            vec![
                setting(KDE_GROUP, "httpProxy", address("http", http)),
                setting(KDE_GROUP, "httpsProxy", address("http", http)),
                setting(KDE_GROUP, "socksProxy", address("socks", socks)),
                setting(KDE_GROUP, "ProxyType", "1"),
            ]
        }
    }
}

/// What a listing of the desktop's settings says about the named ones.
/// GNOME gives the output of `gsettings list-recursively`, KDE its file.
pub fn read(desktop: Desktop, listing: &str, names: &[Setting]) -> Vec<Setting> {
    names
        .iter()
        .map(|item| Setting {
            text: match desktop {
                Desktop::Gnome => gnome_text(listing, item),
                Desktop::Kde => kde_text(listing, item),
            },
            ..item.clone()
        })
        .collect()
}
fn gnome_text(listing: &str, item: &Setting) -> Option<String> {
    listing.lines().find_map(|line| {
        let (group, rest) = line.split_once(' ')?;
        let (name, text) = rest.split_once(' ')?;
        (group == item.group && name == item.name).then(|| text.trim().to_owned())
    })
}
fn kde_text(file: &str, item: &Setting) -> Option<String> {
    let header = format!("[{}]", item.group);
    file.lines()
        .map(str::trim)
        .skip_while(|line| *line != header)
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .find_map(|line| {
            let (name, text) = line.split_once('=')?;
            // `name[$e]` marks a text with variables.
            (name.split('[').next()?.trim() == item.name).then(|| text.trim().to_owned())
        })
}

/// KDE does not tell an empty text from an absent one, so neither do we.
fn same(left: &Setting, right: &Setting) -> bool {
    left.group == right.group
        && left.name == right.name
        && left.text.as_deref().unwrap_or("") == right.text.as_deref().unwrap_or("")
}
pub fn in_force(current: &[Setting], applied: &[Setting]) -> bool {
    current.len() == applied.len() && current.iter().zip(applied).all(|(a, b)| same(a, b))
}

/// The settings to write back, the switch first. Every value has to be ours or
/// the earlier one, as after an interrupted change. Anything else was set by a
/// person or another program after us, and then nothing is touched.
pub fn restored(current: &[Setting], applied: &[Setting], previous: &[Setting]) -> Vec<Setting> {
    let ours = current.len() == applied.len()
        && current.len() == previous.len()
        && current
            .iter()
            .zip(applied.iter().zip(previous))
            .all(|(now, (ours, before))| same(now, ours) || same(now, before));
    if !ours {
        return Vec::new();
    }
    current
        .iter()
        .zip(previous)
        .filter(|(now, before)| !same(now, before))
        .map(|(_, before)| before.clone())
        .rev()
        .collect()
}

/// The arguments that write one setting, for `gsettings` or `kwriteconfig`.
pub fn write_arguments(desktop: Desktop, item: &Setting) -> Vec<String> {
    let text = item.text.clone();
    let words = |list: &[&str]| list.iter().map(|word| (*word).to_owned()).collect();
    match (desktop, text) {
        (Desktop::Gnome, Some(text)) => words(&["set", &item.group, &item.name, &text]),
        (Desktop::Gnome, None) => words(&["reset", &item.group, &item.name]),
        (Desktop::Kde, text) => {
            let mut all: Vec<String> = words(&[
                "--file",
                "kioslaverc",
                "--group",
                &item.group,
                "--key",
                &item.name,
            ]);
            match text {
                Some(text) => all.push(text),
                None => all.push("--delete".into()),
            }
            all
        }
    }
}

pub fn kde_file(config_home: Option<PathBuf>, home: &Path) -> PathBuf {
    config_home
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| home.join(".config"))
        .join("kioslaverc")
}

#[cfg(test)]
mod tests {
    // Protects: the proxy a person had comes back exactly, and a proxy set by
    // somebody else after us is never touched.
    use super::*;

    const LISTING: &str = "org.gnome.system.proxy autoconfig-url ''\norg.gnome.system.proxy ignore-hosts ['localhost', '127.0.0.0/8', '::1']\norg.gnome.system.proxy mode 'none'\norg.gnome.system.proxy.http host 'office.example'\norg.gnome.system.proxy.http port 3128\norg.gnome.system.proxy.http use-authentication false\norg.gnome.system.proxy.https host ''\norg.gnome.system.proxy.https port 0\norg.gnome.system.proxy.socks host ''\norg.gnome.system.proxy.socks port 0\n";

    #[test]
    fn the_desktop_is_named_like_browsers_do_it() {
        assert_eq!(desktop("ubuntu:GNOME"), Some(Desktop::Gnome));
        assert_eq!(desktop("KDE"), Some(Desktop::Kde));
        assert_eq!(desktop("sway"), None);
        assert_eq!(desktop(""), None);
    }

    #[test]
    fn the_earlier_proxy_returns_switch_first() {
        let applied = wanted(Desktop::Gnome, Kind::Http(10809));
        let previous = read(Desktop::Gnome, LISTING, &applied);
        assert!(previous.iter().all(|item| item.text.is_some()));
        assert!(!in_force(&previous, &applied));
        assert!(in_force(&applied, &applied));
        assert_eq!(applied.last().unwrap().name, "mode");
        let back = restored(&applied, &applied, &previous);
        assert_eq!(back[0], setting(GNOME, "mode", "'none'"));
        assert!(back.contains(&setting(
            "org.gnome.system.proxy.http",
            "host",
            "'office.example'"
        )));
        assert!(!back.iter().any(|item| item.name == "use-authentication"));
    }

    #[test]
    fn an_interrupted_change_is_undone_and_a_foreign_one_is_kept() {
        let applied = wanted(Desktop::Gnome, Kind::Socks(10808));
        let previous = read(Desktop::Gnome, LISTING, &applied);
        let mut half = previous.clone();
        half[0] = applied[0].clone();
        assert_eq!(restored(&half, &applied, &previous), [previous[0].clone()]);
        assert_eq!(restored(&previous, &applied, &previous), []);
        let mut foreign = applied.clone();
        foreign[0].text = Some("'other.example'".into());
        assert_eq!(restored(&foreign, &applied, &previous), []);
    }

    #[test]
    fn kde_reads_its_own_group_and_treats_empty_as_absent() {
        let file = "[Other]\nProxyType=9\n[Proxy Settings]\nProxyType=2\nProxy Config Script[$e]=x\n\n[Last]\nhttpProxy=no\n";
        let applied = wanted(Desktop::Kde, Kind::Http(10809));
        let previous = read(Desktop::Kde, file, &applied);
        assert_eq!(previous[3].text.as_deref(), Some("2"));
        assert_eq!(previous[0].text, None);
        let written = "[Proxy Settings]\nProxyType=1\nhttpProxy=http://127.0.0.1 10809\nhttpsProxy=http://127.0.0.1 10809\n";
        let now = read(Desktop::Kde, written, &applied);
        assert!(in_force(&now, &applied));
        let back = restored(&now, &applied, &previous);
        assert_eq!(back[0].name, "ProxyType");
        assert_eq!(
            write_arguments(Desktop::Kde, &back[1]).last().unwrap(),
            "--delete"
        );
    }

    #[test]
    fn gnome_arguments_carry_the_text_as_it_is() {
        let item = setting(GNOME, "mode", "'manual'");
        assert_eq!(
            write_arguments(Desktop::Gnome, &item),
            ["set", GNOME, "mode", "'manual'"]
        );
    }
}
