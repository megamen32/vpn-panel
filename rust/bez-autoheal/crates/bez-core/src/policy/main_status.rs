//! One honest answer to "does the VPN work?" for the page and the tray.
//!
//! Pure: the caller measures the connection and reads the system, this module
//! only puts it into words. It never says "works" without a fresh measurement.
use super::connection_check::{Evidence, Exit};
use super::server_name::exit_country;
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tone {
    /// Traffic was seen passing through a server.
    Works,
    /// Works, but not for everything a person would expect.
    Partly,
    Checking,
    Off,
    Problem,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Starts BezVPN and checks it.
    Connect,
    /// It already serves programs with a proxy; adds the browser and the rest.
    ForBrowser,
    Repair,
    /// It works; looks for a better server in this network.
    Improve,
    /// Lets the client choose the server again.
    Automatic,
    /// Takes the kill switch's closed door away: BezVPN goes off.
    Release,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MainStatus {
    pub tone: Tone,
    pub title: String,
    pub detail: String,
    pub action: Option<Action>,
    pub action_label: Option<&'static str>,
}

pub struct Facts<'a> {
    /// `off`, `local`, `global`, `smart-dns`, `vpn` or `unknown`.
    pub connection: &'a str,
    pub running: bool,
    /// `smart`, `all`, `ru` or `custom`.
    pub profile: &'a str,
    pub automatic: bool,
    /// The server that carries the main traffic and its shown name.
    pub server: Option<(&'a str, &'a str)>,
    /// A recent measurement of exactly this connection.
    pub evidence: Option<Evidence>,
    /// The latest check gave the ordinary internet back and says why.
    pub message: Option<&'a str>,
    /// Another VPN carries all the traffic of the computer, by its name.
    pub other_vpn: Option<&'a str>,
    /// The full VPN is asked for and its kill switch lets nothing around it.
    pub guarded: bool,
}

fn answer(
    tone: Tone,
    title: impl Into<String>,
    detail: impl Into<String>,
    action: Option<Action>,
) -> MainStatus {
    MainStatus {
        tone,
        title: title.into(),
        detail: detail.into(),
        action,
        action_label: action.map(|action| match action {
            Action::Connect => "Включить",
            Action::ForBrowser => "Включить для браузера",
            Action::Repair => "Починить",
            Action::Improve => "Сделать хорошо",
            Action::Automatic => "Выбрать рабочий сервер",
            Action::Release => "Вернуть обычный интернет",
        }),
    }
}
fn other(name: &str) -> String {
    if name.is_empty() {
        "другой VPN".into()
    } else {
        format!("другой VPN ({name})")
    }
}
fn through(server: Option<(&str, &str)>) -> String {
    match server {
        Some((id, name)) => match exit_country(id) {
            Some(country) => format!(" через {}", country.through),
            None => format!(", сервер «{name}»"),
        },
        None => String::new(),
    }
}
fn share(profile: &str) -> &'static str {
    match profile {
        "all" => "Весь интернет идёт через VPN.",
        "ru" => "Через VPN идёт всё, кроме российских сайтов.",
        "custom" => "Через VPN идут сайты из ваших правил, остальные напрямую.",
        _ => "Нужные сайты идут через VPN, остальные напрямую.",
    }
}

/// The kill switch holds the internet closed: says why and how to open it.
fn closed(facts: &Facts<'_>) -> Option<MainStatus> {
    if !facts.guarded {
        return None;
    }
    let (why, action) = match (facts.running, facts.evidence) {
        (false, _) => ("Служба BezVPN не отвечает", Action::Release),
        // Still measuring, or no internet at all: the ordinary answer is right.
        (true, None) => return None,
        (true, Some(evidence)) if evidence.path || !evidence.direct => return None,
        (true, Some(evidence)) => match evidence.exit {
            _ if !evidence.engine => ("Служба BezVPN не отвечает", Action::Release),
            Exit::None => ("Ни один сервер VPN не отвечает", Action::Release),
            Exit::Other if facts.automatic => ("Текущий сервер не отвечает", Action::Release),
            Exit::Other => ("Выбранный вами сервер не отвечает", Action::Automatic),
            Exit::Active | Exit::Unknown => ("Сайты через BezVPN не открываются", Action::Release),
        },
    };
    Some(answer(
        Tone::Problem,
        "Интернет закрыт",
        format!("{why}, а kill switch не пускает программы мимо VPN. BezVPN продолжает пробовать."),
        Some(action),
    ))
}

pub fn main_status(facts: &Facts<'_>) -> MainStatus {
    if let Some(status) = closed(facts) {
        return status;
    }
    if !facts.running || facts.connection == "off" {
        let detail = facts
            .message
            .unwrap_or("BezVPN выключен, интернет идёт напрямую.");
        return answer(Tone::Off, "Не подключено", detail, Some(Action::Connect));
    }
    let Some(evidence) = facts.evidence else {
        return answer(
            Tone::Checking,
            "Проверяем подключение",
            "Открываем сайты через VPN, это займёт до минуты.",
            None,
        );
    };
    let answers = matches!(evidence.exit, Exit::Active | Exit::Unknown);
    if evidence.engine && evidence.path && answers {
        return working(facts);
    }
    if !evidence.direct {
        return answer(
            Tone::Problem,
            "Интернета нет и без VPN",
            "BezVPN подключится сам, когда сеть появится.",
            None,
        );
    }
    let mut status = match evidence.exit {
        _ if !evidence.engine => answer(
            Tone::Problem,
            "Не подключено",
            "Служба BezVPN не отвечает.",
            Some(Action::Repair),
        ),
        Exit::None => answer(
            Tone::Problem,
            "Не подключено",
            "Ни один сервер VPN не отвечает.",
            Some(Action::Repair),
        ),
        Exit::Other if facts.automatic => answer(
            Tone::Problem,
            "Не подключено",
            "Текущий сервер не отвечает, но другие работают.",
            Some(Action::Repair),
        ),
        Exit::Other => answer(
            Tone::Problem,
            "Не подключено",
            "Выбранный вами сервер не отвечает, но другие работают.",
            Some(Action::Automatic),
        ),
        Exit::Active | Exit::Unknown => answer(
            Tone::Problem,
            "Не подключено",
            "Сервер отвечает, но сайты через BezVPN не открываются.",
            Some(Action::Repair),
        ),
    };
    if let Some(name) = facts.other_vpn {
        status.detail = format!(
            "{} Скорее всего, мешает {}: BezVPN идёт внутри него. Выключите его и проверьте снова.",
            status.detail,
            other(name)
        );
    }
    status
}

fn working(facts: &Facts<'_>) -> MainStatus {
    let through = through(facts.server);
    // A server chosen by hand stays, so there is nothing to look for.
    let improve = facts.automatic.then_some(Action::Improve);
    let mut status = match facts.connection {
        "local" => {
            if let Some(message) = facts.message {
                return answer(
                    Tone::Problem,
                    "Не подключено",
                    message,
                    Some(Action::ForBrowser),
                );
            }
            let around = match facts.other_vpn {
                Some(name) => format!("Браузер идёт через {}, мимо BezVPN.", other(name)),
                None => "Браузер и остальные программы идут мимо BezVPN.".into(),
            };
            return answer(
                Tone::Partly,
                "Работает только для программ с прокси",
                around,
                Some(Action::ForBrowser),
            );
        }
        "smart-dns" => answer(
            Tone::Works,
            format!("VPN работает{through}"),
            "Нужные сайты идут через VPN, остальные напрямую.",
            improve,
        ),
        "global" => answer(
            Tone::Works,
            format!("VPN работает{through}"),
            format!(
                "{} Программы, которые не используют системный прокси, идут мимо.",
                share(facts.profile)
            ),
            improve,
        ),
        "vpn" => answer(
            Tone::Works,
            format!("VPN работает{through}"),
            share(facts.profile),
            improve,
        ),
        _ => return answer(
            Tone::Problem,
            "Сервер отвечает, но режим не ясен",
            "Настройки сети изменила другая программа. BezVPN может включить свой режим заново.",
            Some(Action::Repair),
        ),
    };
    if let Some(name) = facts.other_vpn {
        status.detail = format!(
            "{} Одновременно включён {}, поэтому может быть медленнее.",
            status.detail,
            other(name)
        );
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEALTHY: Evidence = Evidence {
        engine: true,
        path: true,
        exit: Exit::Active,
        direct: true,
    };
    fn facts(connection: &'static str, evidence: Option<Evidence>) -> Facts<'static> {
        Facts {
            connection,
            running: connection != "off",
            profile: "smart",
            automatic: true,
            server: Some(("de-hysteria2", "Германия · Hysteria 2")),
            evidence,
            message: None,
            other_vpn: None,
            guarded: false,
        }
    }

    // Protects: a closed internet is never explained as an ordinary "off", and
    // the page always offers the way back.
    #[test]
    fn the_kill_switch_says_that_the_internet_is_closed() {
        let dead = Evidence {
            path: false,
            exit: Exit::None,
            ..HEALTHY
        };
        let guarded = |connection, evidence| Facts {
            guarded: true,
            ..facts(connection, evidence)
        };
        let status = main_status(&guarded("unknown", Some(dead)));
        assert_eq!(status.title, "Интернет закрыт");
        assert_eq!(status.action, Some(Action::Release));
        let status = main_status(&Facts {
            running: false,
            ..guarded("unknown", None)
        });
        assert_eq!(status.action, Some(Action::Release));
        let status = main_status(&Facts {
            automatic: false,
            ..guarded(
                "vpn",
                Some(Evidence {
                    exit: Exit::Other,
                    ..dead
                }),
            )
        });
        assert_eq!(status.action, Some(Action::Automatic));
        assert_eq!(
            main_status(&guarded("vpn", Some(HEALTHY))).tone,
            Tone::Works
        );
        assert_eq!(main_status(&guarded("vpn", None)).tone, Tone::Checking);
    }

    #[test]
    fn nothing_is_called_working_without_a_measurement() {
        for connection in ["local", "global", "smart-dns", "vpn", "unknown"] {
            let status = main_status(&facts(connection, None));
            assert_eq!(status.tone, Tone::Checking, "{connection}");
        }
        for broken in [
            Evidence {
                engine: false,
                ..HEALTHY
            },
            Evidence {
                path: false,
                ..HEALTHY
            },
            Evidence {
                exit: Exit::None,
                ..HEALTHY
            },
            Evidence {
                exit: Exit::Other,
                ..HEALTHY
            },
            Evidence {
                path: false,
                direct: false,
                ..HEALTHY
            },
        ] {
            for connection in ["local", "global", "smart-dns", "vpn", "unknown"] {
                let status = main_status(&facts(connection, Some(broken)));
                assert_eq!(status.tone, Tone::Problem, "{connection} {broken:?}");
            }
        }
    }

    #[test]
    fn a_proxy_for_programs_is_not_shown_as_a_working_vpn() {
        let status = main_status(&facts("local", Some(HEALTHY)));
        assert_eq!(status.tone, Tone::Partly);
        assert_eq!(status.action, Some(Action::ForBrowser));
        assert!(status.detail.contains("мимо BezVPN"));
        let status = main_status(&Facts {
            message: Some("Серверы VPN не отвечают. Обычный интернет возвращён."),
            ..facts("local", Some(HEALTHY))
        });
        assert_eq!(status.tone, Tone::Problem);
        assert!(status.detail.starts_with("Серверы VPN"));
        let status = main_status(&Facts {
            other_vpn: Some("V2Box"),
            ..facts("local", Some(HEALTHY))
        });
        assert_eq!(
            status.detail,
            "Браузер идёт через другой VPN (V2Box), мимо BezVPN."
        );
    }

    #[test]
    fn a_working_vpn_names_the_country_or_the_server() {
        let status = main_status(&facts("vpn", Some(HEALTHY)));
        assert_eq!(status.title, "VPN работает через Германию");
        assert_eq!(status.tone, Tone::Works);
        assert_eq!(status.action_label, Some("Сделать хорошо"));
        let status = main_status(&Facts {
            automatic: false,
            ..facts("vpn", Some(HEALTHY))
        });
        assert_eq!(status.action, None);
        let status = main_status(&Facts {
            server: Some(("src-1-x", "Berlin 1")),
            ..facts("global", Some(HEALTHY))
        });
        assert_eq!(status.title, "VPN работает, сервер «Berlin 1»");
        let status = main_status(&Facts {
            server: None,
            profile: "all",
            ..facts("vpn", Some(HEALTHY))
        });
        assert_eq!(status.title, "VPN работает");
        assert_eq!(status.detail, "Весь интернет идёт через VPN.");
    }

    #[test]
    fn a_failure_says_why_and_what_to_do() {
        let dead = Evidence {
            exit: Exit::None,
            ..HEALTHY
        };
        let status = main_status(&Facts {
            other_vpn: Some("V2Box"),
            ..facts("global", Some(dead))
        });
        assert!(status.detail.contains("V2Box"), "{}", status.detail);
        assert_eq!(status.action, Some(Action::Repair));
        let status = main_status(&Facts {
            automatic: false,
            ..facts(
                "vpn",
                Some(Evidence {
                    exit: Exit::Other,
                    ..HEALTHY
                }),
            )
        });
        assert_eq!(status.action, Some(Action::Automatic));
        let status = main_status(&Facts {
            message: Some("Серверы VPN не отвечают"),
            ..facts("off", None)
        });
        assert_eq!(status.tone, Tone::Off);
        assert_eq!(status.detail, "Серверы VPN не отвечают");
        assert_eq!(status.action, Some(Action::Connect));
    }
}
