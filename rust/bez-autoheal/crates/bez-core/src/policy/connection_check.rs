//! Decides whether a freshly started connection really carries traffic.
//!
//! Everything here is pure: the caller measures, passes the clock, performs the
//! returned step and persists the record. A connection that cannot reach the
//! internet must give the ordinary network back and say why in one sentence.
use serde::{Deserialize, Serialize};

pub const SCHEMA: &str = "bez.connection-check.v1";
/// Automatic selection gets this long to move to another working server.
pub const HEAL_GRACE_MS: u64 = 120_000;
/// A just started engine gets this long before silence counts as a failure.
pub const SETTLE_MS: u64 = 12_000;

/// What answered through the dedicated per-server lanes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Exit {
    /// The server that carries the main traffic, or no way to tell it apart.
    Active,
    /// Another configured server works, the active one does not.
    Other,
    None,
    /// The configuration has no per-server lanes to measure.
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Evidence {
    /// The local engine accepts connections.
    pub engine: bool,
    /// Ordinary sites open the way applications open them in this mode.
    pub path: bool,
    pub exit: Exit,
    /// The internet is reachable without BezVPN.
    pub direct: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Problem {
    NoInternet,
    NoExit,
    ChosenExit,
    Path,
    Engine,
    /// The mode itself could not be switched on.
    ModeFailed,
}

impl Problem {
    pub fn code(self) -> &'static str {
        match self {
            Self::NoInternet => "no-internet",
            Self::NoExit => "no-exit",
            Self::ChosenExit => "chosen-exit",
            Self::Path => "path",
            Self::Engine => "engine",
            Self::ModeFailed => "mode-failed",
        }
    }
    fn reason(self) -> &'static str {
        match self {
            Self::NoInternet => "Интернета нет и без VPN",
            Self::NoExit => "Серверы VPN не отвечают",
            Self::ChosenExit => "Выбранный сервер не отвечает",
            Self::Path => "Сайты через этот режим не открываются",
            Self::Engine => "Служба VPN не запустилась",
            Self::ModeFailed => "Режим не включился",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Pending,
    Confirmed,
    Restored,
    RestoreFailed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Incident {
    pub problem: Problem,
    pub mode: String,
    pub at_unix_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Check {
    pub schema: String,
    pub mode: String,
    pub previous: String,
    pub since_unix_ms: u64,
    pub status: Status,
    /// What is wrong right now, with the sentence shown to the person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<Problem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Kept after recovery, so a report still names the latest failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_incident: Option<Incident>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    Confirm,
    /// Automatic selection may still find a working server.
    Wait,
    /// There is no internet at all: keep the mode and look again later.
    Hold,
    Restore(Problem),
    /// The person asked for a kill switch: a failure keeps the internet closed.
    Close(Problem),
}
/// What the person chose, as far as it decides what a failure may do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Choice {
    /// The client may move to another server by itself.
    pub automatic: bool,
    /// The kill switch holds the full VPN: nothing may go around it.
    pub guarded: bool,
}

pub fn begin(mode: &str, previous: &str, earlier: Option<Check>, now: u64) -> Check {
    Check {
        schema: SCHEMA.into(),
        mode: mode.into(),
        previous: previous.into(),
        since_unix_ms: now,
        status: Status::Pending,
        problem: None,
        message: None,
        last_incident: earlier.and_then(|value| value.last_incident),
    }
}

pub fn decide(check: &Check, choice: Choice, evidence: Evidence, now: u64) -> Step {
    let Choice { automatic, guarded } = choice;
    let elapsed = now.saturating_sub(check.since_unix_ms);
    let answers = matches!(evidence.exit, Exit::Active | Exit::Unknown);
    if evidence.engine && evidence.path && answers {
        return Step::Confirm;
    }
    if !evidence.direct {
        return Step::Hold;
    }
    // A failed Smart DNS path can be caused by the active exit. Give the
    // automatic selector time to switch if another exit answered. Otherwise
    // a local path failure should not consume the full healing grace period.
    let local_path_failed = check.mode == "smart-dns" && !evidence.path;
    let can_heal = automatic && evidence.exit == Exit::Other || !local_path_failed && answers;
    if elapsed < SETTLE_MS || (evidence.engine && can_heal && elapsed < HEAL_GRACE_MS) {
        return Step::Wait;
    }
    let problem = match (evidence.engine, evidence.exit) {
        (false, _) => Problem::Engine,
        (_, Exit::None) => Problem::NoExit,
        (_, Exit::Other) if !automatic => Problem::ChosenExit,
        (_, Exit::Other) => Problem::NoExit,
        (_, Exit::Active | Exit::Unknown) => Problem::Path,
    };
    if guarded {
        Step::Close(problem)
    } else {
        Step::Restore(problem)
    }
}

/// The mode to return to. Only a failure of the mode itself leaves the
/// previous mode usable: without a server every BezVPN mode is equally dead.
pub fn fallback(check: &Check, problem: Problem) -> &str {
    let usable = matches!(check.previous.as_str(), "global" | "vpn" | "smart-dns");
    if problem == Problem::Path && usable && check.previous != check.mode {
        &check.previous
    } else {
        "local"
    }
}

fn mode_name(mode: &str) -> &'static str {
    match mode {
        "global" => "системный прокси",
        "vpn" => "VPN",
        "smart-dns" => "Smart DNS",
        _ => "без VPN",
    }
}

pub fn restored(check: Check, problem: Problem, target: Result<&str, ()>, now: u64) -> Check {
    let after = match target {
        // Local mode never changed the network, there is nothing to give back.
        Ok(_) if check.mode == "local" => String::new(),
        Ok("local") => " Обычный интернет возвращён.".into(),
        Ok(mode) => format!(" Возвращён прежний режим: {}.", mode_name(mode)),
        Err(()) => " Вернуть настройки сети не удалось, выключите BezVPN в меню.".into(),
    };
    let hint = if problem == Problem::ChosenExit {
        " Выберите «Авто» или другой сервер."
    } else {
        ""
    };
    Check {
        status: if target.is_ok() {
            Status::Restored
        } else {
            Status::RestoreFailed
        },
        problem: Some(problem),
        message: Some(format!("{}.{after}{hint}", problem.reason())),
        last_incident: Some(Incident {
            problem,
            mode: check.mode.clone(),
            at_unix_ms: now,
        }),
        ..check
    }
}

/// The person was on Smart DNS, and its own check has turned it off since. Any
/// later choice of a connection starts a new record, so this asks only once.
pub fn lost_smart_dns(check: Option<&Check>, connected: &str, gave_up: bool) -> bool {
    gave_up && connected == "local" && check.is_some_and(|check| check.mode == "smart-dns")
}

pub fn confirmed(check: Check) -> Check {
    Check {
        status: Status::Confirmed,
        problem: None,
        message: None,
        ..check
    }
}

/// No internet at all. The grace period starts again when the network returns.
pub fn held(check: Check, now: u64) -> Check {
    Check {
        since_unix_ms: now,
        problem: Some(Problem::NoInternet),
        message: Some(format!(
            "{}. BezVPN подключится, когда сеть появится.",
            Problem::NoInternet.reason()
        )),
        ..check
    }
}

/// The kill switch keeps the internet closed until the VPN works again.
pub fn closed(check: Check, problem: Problem, now: u64) -> Check {
    Check {
        problem: Some(problem),
        message: Some(format!(
            "{}. Интернет закрыт, потому что включён kill switch.",
            problem.reason()
        )),
        // Looked at again and again: the report keeps when it began.
        last_incident: if check.problem == Some(problem) {
            check.last_incident
        } else {
            Some(Incident {
                problem,
                mode: check.mode.clone(),
                at_unix_ms: now,
            })
        },
        ..check
    }
}

pub fn waiting(check: Check) -> Check {
    Check {
        problem: None,
        message: None,
        ..check
    }
}

/// A mode that never came up. The switch itself has already rolled back.
pub fn failed(check: Check, now: u64) -> Check {
    Check {
        status: Status::Restored,
        problem: Some(Problem::ModeFailed),
        message: None,
        last_incident: Some(Incident {
            problem: Problem::ModeFailed,
            mode: check.mode.clone(),
            at_unix_ms: now,
        }),
        ..check
    }
}

#[cfg(test)]
mod tests {
    // Protects: friends keep ordinary internet when BezVPN cannot connect, and
    // a laptop that wakes without Wi-Fi does not lose its VPN mode.
    use super::*;

    const GOOD: Evidence = Evidence {
        engine: true,
        path: true,
        exit: Exit::Active,
        direct: true,
    };
    const AUTOMATIC: Choice = Choice {
        automatic: true,
        guarded: false,
    };
    const MANUAL: Choice = Choice {
        automatic: false,
        guarded: false,
    };
    fn check() -> Check {
        begin("global", "off", None, 1_000)
    }
    fn at(elapsed: u64) -> u64 {
        1_000 + elapsed
    }

    #[test]
    fn smart_dns_is_replaced_only_when_it_went_away_by_itself() {
        let on = |mode| confirmed(begin(mode, "off", None, 1_000));
        let smart = on("smart-dns");
        assert!(lost_smart_dns(Some(&smart), "local", true));
        // Turned off by the person, stopped with everything, or on again.
        assert!(!lost_smart_dns(Some(&smart), "local", false));
        assert!(!lost_smart_dns(Some(&smart), "off", true));
        assert!(!lost_smart_dns(Some(&smart), "smart-dns", true));
        // The person chose something else since, or the VPN was tried already.
        for mode in ["local", "vpn", "global"] {
            assert!(!lost_smart_dns(Some(&on(mode)), "local", true));
        }
        assert!(!lost_smart_dns(None, "local", true));
    }

    #[test]
    fn a_working_server_and_path_confirm_at_once() {
        assert_eq!(decide(&check(), AUTOMATIC, GOOD, at(0)), Step::Confirm);
        let imported = Evidence {
            exit: Exit::Unknown,
            ..GOOD
        };
        assert_eq!(decide(&check(), MANUAL, imported, at(0)), Step::Confirm);
    }

    #[test]
    fn smart_dns_waits_for_an_alternative_server_to_heal_the_path() {
        let check = begin("smart-dns", "local", None, 1_000);
        let other = Evidence {
            path: false,
            exit: Exit::Other,
            ..GOOD
        };
        assert_eq!(decide(&check, AUTOMATIC, other, at(SETTLE_MS)), Step::Wait);
        assert_eq!(
            decide(&check, AUTOMATIC, other, at(HEAL_GRACE_MS - 1)),
            Step::Wait
        );
        assert_eq!(
            decide(&check, AUTOMATIC, other, at(HEAL_GRACE_MS)),
            Step::Restore(Problem::NoExit)
        );
        assert_eq!(
            decide(&check, MANUAL, other, at(SETTLE_MS)),
            Step::Restore(Problem::ChosenExit)
        );
        for exit in [Exit::Active, Exit::Unknown] {
            assert_eq!(
                decide(&check, AUTOMATIC, Evidence { exit, ..other }, at(SETTLE_MS)),
                Step::Restore(Problem::Path)
            );
        }
    }

    #[test]
    fn opening_sites_directly_is_not_a_working_vpn() {
        // Smart routing sends ordinary sites around the server.
        let dead = Evidence {
            exit: Exit::None,
            ..GOOD
        };
        assert_eq!(decide(&check(), AUTOMATIC, dead, at(0)), Step::Wait);
        assert_eq!(
            decide(&check(), AUTOMATIC, dead, at(SETTLE_MS)),
            Step::Restore(Problem::NoExit)
        );
    }

    // Protects: with the kill switch a dead server never opens the internet.
    #[test]
    fn the_kill_switch_keeps_the_internet_closed_until_the_vpn_works() {
        let guarded = Choice {
            guarded: true,
            ..AUTOMATIC
        };
        let dead = Evidence {
            path: false,
            exit: Exit::None,
            ..GOOD
        };
        let check = begin("vpn", "global", None, 1_000);
        let late = at(10 * HEAL_GRACE_MS);
        assert_eq!(
            decide(&check, guarded, dead, late),
            Step::Close(Problem::NoExit)
        );
        let check = closed(check, Problem::NoExit, late);
        assert_eq!(check.status, Status::Pending);
        assert!(check.message.as_deref().unwrap().contains("kill switch"));
        assert_eq!(decide(&check, guarded, GOOD, late), Step::Confirm);
    }

    #[test]
    fn without_any_internet_the_mode_is_kept_however_long_it_takes() {
        let offline = Evidence {
            path: false,
            exit: Exit::None,
            direct: false,
            ..GOOD
        };
        assert_eq!(
            decide(&check(), AUTOMATIC, offline, at(10 * HEAL_GRACE_MS)),
            Step::Hold
        );
        let held = held(check(), at(500_000));
        assert_eq!(held.status, Status::Pending);
        // The network is back, but the engine is still settling.
        let back = Evidence {
            direct: true,
            ..offline
        };
        assert_eq!(decide(&held, AUTOMATIC, back, at(500_001)), Step::Wait);
    }

    #[test]
    fn automatic_selection_gets_time_to_heal_and_a_manual_choice_does_not() {
        let other = Evidence {
            path: false,
            exit: Exit::Other,
            ..GOOD
        };
        assert_eq!(decide(&check(), AUTOMATIC, other, at(60_000)), Step::Wait);
        assert_eq!(
            decide(&check(), AUTOMATIC, other, at(HEAL_GRACE_MS)),
            Step::Restore(Problem::NoExit)
        );
        assert_eq!(
            decide(&check(), MANUAL, other, at(SETTLE_MS)),
            Step::Restore(Problem::ChosenExit)
        );
    }

    #[test]
    fn a_dead_engine_is_named_and_not_waited_for() {
        let dead = Evidence {
            engine: false,
            path: false,
            exit: Exit::Unknown,
            direct: true,
        };
        assert_eq!(
            decide(&check(), AUTOMATIC, dead, at(SETTLE_MS)),
            Step::Restore(Problem::Engine)
        );
    }

    #[test]
    fn the_previous_mode_returns_only_when_it_can_still_work() {
        let from = |mode, previous| begin(mode, previous, None, 0);
        assert_eq!(fallback(&from("vpn", "global"), Problem::Path), "global");
        assert_eq!(fallback(&from("vpn", "global"), Problem::NoExit), "local");
        assert_eq!(fallback(&from("vpn", "vpn"), Problem::Path), "local");
        assert_eq!(fallback(&from("vpn", "unknown"), Problem::Path), "local");
    }

    #[test]
    fn the_person_reads_one_reason_and_what_happened_to_the_network() {
        let value = restored(check(), Problem::NoExit, Ok("local"), 5);
        assert_eq!(
            value.message.as_deref(),
            Some("Серверы VPN не отвечают. Обычный интернет возвращён.")
        );
        let value = restored(check(), Problem::Path, Ok("vpn"), 5);
        assert!(value.message.unwrap().ends_with("прежний режим: VPN."));
        let value = restored(check(), Problem::Engine, Err(()), 5);
        assert_eq!(value.status, Status::RestoreFailed);
        let local = begin("local", "off", None, 0);
        assert_eq!(
            restored(local, Problem::NoExit, Ok("local"), 5)
                .message
                .as_deref(),
            Some("Серверы VPN не отвечают.")
        );
    }

    #[test]
    fn recovery_clears_the_problem_but_keeps_the_last_incident_for_reports() {
        let broken = restored(check(), Problem::NoExit, Ok("local"), 7);
        let next = confirmed(begin("vpn", "local", Some(broken), 9));
        assert_eq!(next.problem, None);
        assert_eq!(next.last_incident.unwrap().at_unix_ms, 7);
    }

    #[test]
    fn stored_problem_codes_match_the_names_sent_to_the_panel() {
        for problem in [
            Problem::NoInternet,
            Problem::NoExit,
            Problem::ChosenExit,
            Problem::Path,
            Problem::Engine,
            Problem::ModeFailed,
        ] {
            assert_eq!(serde_json::to_value(problem).unwrap(), problem.code());
        }
    }
}

pub fn preferred_mode(macos: bool, available: impl Fn(&str) -> bool) -> &'static str {
    if macos && available("smart-dns") {
        "smart-dns"
    } else if available("global") {
        "global"
    } else if available("vpn") {
        "vpn"
    } else {
        "local"
    }
}
#[test]
fn mac_on_defaults_to_dns_with_supported_fallbacks() {
    assert_eq!(preferred_mode(true, |_| true), "smart-dns");
    assert_eq!(preferred_mode(false, |_| true), "global");
    assert_eq!(preferred_mode(true, |m| m != "smart-dns"), "global");
    assert_eq!(preferred_mode(true, |m| m == "vpn"), "vpn");
    assert_eq!(preferred_mode(true, |_| false), "local");
}
