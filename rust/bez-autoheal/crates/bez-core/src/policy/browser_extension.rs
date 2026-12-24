//! What the page may honestly say about the Chrome extension.
//!
//! The client cannot look into Chrome. The extension reports itself when Chrome
//! starts and about once an hour while pages are opened, so the client knows
//! only when it was last heard and what it said about its own rights.
use serde::{Deserialize, Serialize};

/// Chrome that was used at all today has reported within this time.
const HEARD_RECENTLY_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Report {
    pub version: String,
    /// Chrome lets the extension see page loads on every site.
    pub site_access: bool,
    pub at_unix_ms: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// The files are not laid out or Chrome is not told about the client.
    NotPrepared,
    NotInstalled,
    NoAccess,
    Silent,
    Works,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionStatus {
    pub state: State,
    pub title: &'static str,
    pub detail: &'static str,
    pub heard_at_unix_ms: Option<u64>,
}

pub fn extension_status(prepared: bool, report: Option<&Report>, now: u64) -> ExtensionStatus {
    let recent = |report: &Report| {
        now.checked_sub(report.at_unix_ms)
            .is_some_and(|age| age < HEARD_RECENTLY_MS)
    };
    let (state, title, detail) = match report {
        _ if !prepared => (
            State::NotPrepared,
            "Расширение не установлено",
            "Нажмите кнопку: BezVPN сам положит расширение в папку, а потом покажет, как добавить его в Chrome.",
        ),
        None => (
            State::NotInstalled,
            "Осталось добавить расширение в Chrome",
            "Это займёт минуту. Когда всё получится, здесь появится «Расширение работает».",
        ),
        Some(report) if !recent(report) => (
            State::Silent,
            "Расширение давно не отвечало",
            "Откройте Chrome. Если ничего не изменится, проверьте на странице расширений, что BezVPN включён.",
        ),
        Some(report) if !report.site_access => (
            State::NoAccess,
            "Расширение установлено, но без доступа к сайтам",
            "На странице расширений нажмите «Подробнее» у BezVPN и в «Доступе к сайтам» выберите «На всех сайтах».",
        ),
        Some(_) => (State::Works, "Расширение работает", ""),
    };
    ExtensionStatus {
        state,
        title,
        detail,
        heard_at_unix_ms: report.map(|report| report.at_unix_ms),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(site_access: bool) -> Report {
        Report {
            version: "0.3.0".into(),
            site_access,
            at_unix_ms: 1_000_000,
        }
    }

    #[test]
    fn a_prepared_folder_alone_is_not_an_installed_extension() {
        let state =
            |prepared, report: Option<&Report>, now| extension_status(prepared, report, now).state;
        assert_eq!(state(false, None, 0), State::NotPrepared);
        assert_eq!(state(true, None, 0), State::NotInstalled);
        assert_eq!(state(true, Some(&report(true)), 1_000_001), State::Works);
        assert_eq!(
            state(true, Some(&report(false)), 1_000_001),
            State::NoAccess
        );
        let later = 1_000_000 + HEARD_RECENTLY_MS;
        assert_eq!(state(true, Some(&report(true)), later), State::Silent);
        // The person disconnected Chrome: an old report proves nothing.
        assert_eq!(
            state(false, Some(&report(true)), 1_000_001),
            State::NotPrepared
        );
        // A clock that went back must not turn into "works" forever.
        assert_eq!(state(true, Some(&report(true)), 999_999), State::Silent);
    }
}
