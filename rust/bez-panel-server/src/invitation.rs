//! An invitation: a link that signs one device in without a login and password.
//! The code of a link is not kept anywhere, only what recognizes it.
use crate::presentation_shell::html_text;
use sha2::{Digest, Sha256};

pub const DAYS: i32 = 3;
const LENGTH: usize = 16;
/// Without letters and digits that look alike, so a code may also be read aloud.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const PAGE: &str = include_str!("presentation_assets/join.html");
/// The choice of a file, the same on both pages with files.
pub const CHOOSE: &str = include_str!("presentation_assets/choose.js");
const SECTION: &str = include_str!("presentation_assets/account-invite.html");
/// The settings that a link may carry, in the language of each page.
const SETTINGS: &str = include_str!("presentation_assets/invite-settings.html");
const ADMIN_SETTINGS: &str = include_str!("presentation_assets/invite-settings-admin.html");
const SCRIPT: &str = include_str!("../../../scripts/desktop/join-linux.sh");

pub struct Code(String);

impl Code {
    pub fn new(random: [u8; LENGTH]) -> Self {
        Self(
            random
                .iter()
                .map(|byte| char::from(ALPHABET[usize::from(byte % 32)]))
                .collect(),
        )
    }
    /// As a person copied or typed it.
    pub fn read(text: &str) -> Option<Self> {
        let code: String = text
            .chars()
            .filter(|letter| *letter != '-')
            .map(|letter| match letter.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            })
            .collect();
        (code.len() == LENGTH && code.bytes().all(|letter| ALPHABET.contains(&letter)))
            .then_some(Self(code))
    }
    pub fn written(&self) -> String {
        [&self.0[..4], &self.0[4..8], &self.0[8..12], &self.0[12..]].join("-")
    }
    pub fn digest(&self) -> String {
        digest(&self.0)
    }
}

pub fn digest(text: &str) -> String {
    hex::encode(Sha256::digest(text))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InviteState {
    Fresh,
    Used,
    Expired,
    Unknown,
}

impl InviteState {
    pub fn name(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Used => "used",
            Self::Expired => "expired",
            Self::Unknown => "unknown",
        }
    }
    pub fn refusal(self) -> &'static str {
        match self {
            Self::Used => "Эта ссылка уже подключила другое устройство. Попросите новую.",
            Self::Expired => "Срок этой ссылки вышел. Попросите новую.",
            Self::Fresh | Self::Unknown => {
                "Такой ссылки нет. Проверьте, целиком ли она скопирована."
            }
        }
    }
}

/// The first client whose installer finds the code in its own name is 1.5.0.
pub fn read_by(version: &str) -> bool {
    let mut parts = version.split('.').map(str::parse::<u32>);
    matches!((parts.next(), parts.next()), (Some(Ok(major)), Some(Ok(minor))) if (major, minor) >= (1, 5))
}

pub fn page(state: InviteState, installers: &[&str], settings: &str) -> String {
    PAGE.replacen("__STATE__", state.name(), 1)
        .replacen("__READY__", &installers.join(" "), 1)
        .replacen("__SETTINGS__", &html_text(settings), 1)
        .replacen("__CHOOSE__", CHOOSE, 1)
}

/// Without a link the person signs in later, on the page of the client.
pub fn linux_script(link: Option<&str>, packages: &str) -> String {
    SCRIPT
        .replacen("__LINK__", link.unwrap_or_default(), 1)
        .replacen("__PACKAGES__", packages, 1)
}
/// `curl -f | sh` shows nothing of a refusal, so the answer itself says it.
pub fn linux_refusal(state: InviteState) -> String {
    format!("echo 'BezVPN: {}' >&2; exit 1\n", state.refusal())
}

/// The part of an account's page that makes links. Both servers show this file.
pub fn section(account: &str, admin: bool) -> String {
    let [title, about, make, failed, copy] = if admin {
        [
            "Invitation link",
            "Connects one device without a login and password. Valid for 3 days.",
            "Create a link",
            "The link was not created",
            "Copy",
        ]
    } else {
        [
            "Ссылка для подключения",
            "Подключает одно устройство без логина и пароля. Действует 3 дня.",
            "Создать ссылку",
            "Ссылка не создалась",
            "Копировать",
        ]
    };
    [
        ("__TITLE__", title),
        ("__ABOUT__", about),
        ("__MAKE__", make),
        ("__FAILED__", failed),
        ("__COPY__", copy),
        ("__ACCOUNT__", &html_text(account)),
        (
            "__SETTINGS__",
            if admin { ADMIN_SETTINGS } else { SETTINGS }.trim_end(),
        ),
    ]
    .into_iter()
    .fold(SECTION.trim_end().to_owned(), |html, (mark, value)| {
        html.replacen(mark, value, 1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_survives_being_read_aloud() {
        let code = Code::new([255; LENGTH]);
        assert_eq!(code.written(), "ZZZZ-ZZZZ-ZZZZ-ZZZZ");
        let same = |text| Code::read(text).map(|code| code.written());
        assert_eq!(
            same("oil0-abcd-efgh-jkmn").as_deref(),
            Some("0110-ABCD-EFGH-JKMN")
        );
        for wrong in ["", "ZZZZ", "ZZZZ-ZZZZ-ZZZZ-ZZZU", "ZZZZ-ZZZZ-ZZZZ-ZZZя"] {
            assert!(Code::read(wrong).is_none(), "{wrong}");
        }
        assert_eq!(Code::read("ZZZZZZZZZZZZZZZZ").unwrap().digest().len(), 64);
    }

    #[test]
    fn only_clients_that_read_a_code_get_it() {
        for (version, reads) in [
            ("1.4.9", false),
            ("1.5.0", true),
            ("1.10.0", true),
            ("2.0.0", true),
            ("next", false),
        ] {
            assert_eq!(read_by(version), reads, "{version}");
        }
    }

    #[test]
    fn nothing_is_left_unfilled() {
        let page = page(
            InviteState::Fresh,
            &["windows-x64", "linux-x64"],
            "Германия <1>",
        );
        assert!(page.contains("Германия &lt;1&gt;"));
        assert!(page.contains(r#"data-state="fresh" data-ready="windows-x64 linux-x64""#));
        let link = "https://panel.example/join/ZZZZ-ZZZZ-ZZZZ-ZZZZ";
        let script = linux_script(Some(link), &format!("{link}/download"));
        assert!(script.contains(&format!("link='{link}'\npackages='{link}/download'")));
        assert!(linux_script(None, "https://panel.example/install").contains("link=''\n"));
        for text in [page, script, section("self", false), section("7", true)] {
            assert!(!text.contains("__"), "{text}");
        }
        assert!(!section("\"><img>", true).contains("<img>"));
    }
}
