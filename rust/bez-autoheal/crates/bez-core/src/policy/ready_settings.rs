//! The settings that come together with an invitation, the same on the panel and
//! in the client of every system. Pure decisions only: what may be written into
//! an invitation and what of it a computer takes.
use super::exit_country::ExitCountry;
use super::follow::AuthorId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReadyProfile {
    Smart,
    All,
    Ru,
}

impl ReadyProfile {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Smart => "smart",
            Self::All => "all",
            Self::Ru => "ru",
        }
    }
    const fn label(self) -> &'static str {
        match self {
            Self::Smart => "через VPN идёт то, что без него не открывается",
            Self::All => "через VPN идёт всё",
            Self::Ru => "через VPN идёт всё, кроме российских сайтов",
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReadySettings {
    /// Whose rules for sites this computer will receive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow: Option<AuthorId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<ReadyProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<ExitCountry>,
}

/// What the computer already has of its own.
#[derive(Clone, Copy, Debug)]
pub struct Present {
    /// It had an account or subscriptions before this link.
    pub used: bool,
    pub following: bool,
}

impl ReadySettings {
    /// From the answer of a site. A newer site may offer more than this client
    /// knows, so every field is read alone and an unknown one is left out.
    pub fn offered(answer: &Value) -> Self {
        fn field<T: serde::de::DeserializeOwned>(settings: &Value, name: &str) -> Option<T> {
            serde_json::from_value(settings.get(name)?.clone()).ok()
        }
        let settings = &answer["settings"];
        Self {
            follow: field(settings, "follow"),
            profile: field(settings, "profile"),
            country: field(settings, "country"),
        }
    }
    /// Settings that cannot work together are refused while the link is made and
    /// not when somebody has already installed the client.
    pub fn conflict(&self) -> Option<&'static str> {
        let smart = matches!(self.profile, None | Some(ReadyProfile::Smart));
        (smart && self.country == Some(ExitCountry::Us)).then_some(
            "США как страна выхода доступны, только когда через VPN идёт всё. Выберите другой режим или страну.",
        )
    }
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
    /// A person's own choice is never replaced: the profile and the country are
    /// for a new computer, and one author does not push out another.
    pub fn wanted(self, present: Present) -> Self {
        Self {
            follow: self.follow.filter(|_| !present.following),
            profile: self.profile.filter(|_| !present.used),
            country: self.country.filter(|_| !present.used),
        }
    }
    /// For the page of the link: the person sees it before installing. The author
    /// is called by the name they show to followers.
    pub fn told(&self, author: Option<&str>) -> String {
        let parts = [
            self.profile.map(|profile| profile.label().to_owned()),
            self.country
                .filter(|country| country.is_real())
                .map(|country| format!("страна выхода: {}", country.label())),
            self.follow.as_ref().map(|_| {
                format!(
                    "правила для сайтов, которые ведёт {}, они обновляются сами",
                    author.unwrap_or("автор ссылки")
                )
            }),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
        if parts.is_empty() {
            return String::new();
        }
        let leave = if self.follow.is_some() {
            " От чужих правил можно отписаться в настройках BezVPN."
        } else {
            ""
        };
        format!(
            "BezVPN на компьютере сразу настроится: {}.{leave}",
            parts.join("; ")
        )
    }
}

#[cfg(test)]
mod tests {
    // Protects: a link sets up a new computer and never overrides what a person
    // has chosen, and a newer site does not break an older client.
    use super::*;
    use serde_json::json;

    const AUTHOR: &str = "0ABC-DEFG-HJKM";

    fn full() -> ReadySettings {
        ReadySettings::offered(
            &json!({"settings":{"follow":AUTHOR,"profile":"all","country":"de"}}),
        )
    }

    #[test]
    fn a_new_computer_takes_everything() {
        let present = Present {
            used: false,
            following: false,
        };
        assert_eq!(full().wanted(present), full());
        assert_eq!(full().profile.map(ReadyProfile::name), Some("all"));
        assert_eq!(full().follow.unwrap().to_string(), AUTHOR);
    }

    #[test]
    fn a_choice_of_the_person_stays() {
        let wanted = |used, following| full().wanted(Present { used, following });
        let used = wanted(true, false);
        assert!(used.follow.is_some() && used.profile.is_none() && used.country.is_none());
        assert!(wanted(true, true).is_empty());
        assert!(wanted(false, true).follow.is_none());
    }

    #[test]
    fn what_is_unknown_is_left_out() {
        let read = ReadySettings::offered(
            &json!({"settings":{"follow":"no","profile":"next","country":"us","more":1}}),
        );
        assert_eq!(
            read,
            ReadySettings {
                country: Some(ExitCountry::Us),
                ..Default::default()
            }
        );
        for nothing in [json!({}), json!({"settings":null}), json!({"settings":[1]})] {
            assert!(ReadySettings::offered(&nothing).is_empty(), "{nothing}");
        }
        // The panel, on the contrary, writes nothing it does not know.
        assert!(serde_json::from_value::<ReadySettings>(json!({"more":1})).is_err());
    }

    #[test]
    fn a_country_must_exist_in_the_profile() {
        let conflict = |settings| {
            ReadySettings::offered(&json!({ "settings": settings }))
                .conflict()
                .is_some()
        };
        assert!(conflict(json!({"country":"us"})));
        assert!(conflict(json!({"country":"us","profile":"smart"})));
        assert!(!conflict(json!({"country":"us","profile":"all"})));
        assert!(!conflict(json!({"country":"fi","profile":"smart"})));
    }

    #[test]
    fn the_page_tells_what_will_be_set() {
        assert_eq!(ReadySettings::default().told(None), "");
        assert!(full().told(None).contains("автор ссылки"));
        let told = full().told(Some("Саша"));
        for part in ["Саша", "идёт всё", "Германия", "отписаться"] {
            assert!(told.contains(part), "{told}");
        }
    }
}
