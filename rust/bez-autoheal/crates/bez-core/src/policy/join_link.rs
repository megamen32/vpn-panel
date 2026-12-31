//! An invitation of the site: `https://SITE/join/XXXX-XXXX-XXXX-XXXX`. The code
//! is good for one device and is exchanged for the account of this computer.
use super::ready_settings::ReadySettings;
use serde_json::Value;

const CODE_LETTERS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    /// `https://SITE`, the only place the code may be sent to.
    pub origin: String,
    pub code: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub origin: String,
    pub token: String,
    /// What the person who gave the link has prepared.
    pub settings: ReadySettings,
}

/// The code as the site keeps it, whatever way a person typed it.
fn code(text: &str) -> Option<String> {
    let letters = text
        .chars()
        .filter(|letter| *letter != '-')
        .map(|letter| match letter.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect::<String>();
    let known = |letter: char| letter.is_ascii_digit() || letter.is_ascii_uppercase();
    (letters.len() == CODE_LETTERS && letters.chars().all(|l| known(l) && l != 'U'))
        .then_some(letters)
}

fn origin(host: &str) -> Option<String> {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':');
    (!host.is_empty() && host.bytes().all(plain))
        .then(|| format!("https://{}", host.to_ascii_lowercase()))
}

impl Invitation {
    /// Nothing for every other link: a subscription, a page, a server.
    pub fn read(link: &str) -> Option<Self> {
        let (host, rest) = link.trim().strip_prefix("https://")?.split_once('/')?;
        let rest = rest.strip_prefix("join/")?;
        let rest = rest.split(['?', '#']).next()?.trim_end_matches('/');
        Some(Self {
            origin: origin(host)?,
            code: code(rest)?,
        })
    }
    /// The site names the file of an installer after the invitation and itself:
    /// `BezVPN-XXXX-XXXX-XXXX-XXXX_vpn.example_ (1).exe`. Nothing for a renamed
    /// file. One installer is built for every site, so the address in the name
    /// wins over the one the installer was built with (`built`).
    pub fn from_file_name(built: &str, path: &str) -> Option<Self> {
        const MARK: &str = "BezVPN-";
        let name = path.rsplit(['/', '\\']).next()?;
        let written = CODE_LETTERS + 3;
        let start = name.find(MARK)? + MARK.len();
        let code = code(name.get(start..start + written)?)?;
        let named = name[start + written..]
            .strip_prefix('_')
            .and_then(|rest| rest.split_once('_'))
            .filter(|(host, _)| host.contains('.') && !host.contains(':'))
            .and_then(|(host, _)| origin(host));
        Some(Self {
            origin: named.unwrap_or_else(|| built.to_owned()),
            code,
        })
    }
    pub fn host(&self) -> &str {
        self.origin.trim_start_matches("https://")
    }
    pub fn address(&self) -> String {
        format!("{}/join/{}", self.origin, self.code)
    }
}

/// The site as a person writes it, with or without `https://`.
pub fn site(text: &str) -> Option<String> {
    let text = text.trim().trim_end_matches('/');
    origin(text.strip_prefix("https://").unwrap_or(text))
}

/// The account that a site gave. A site speaks only for itself: an answer that
/// names another one is refused.
pub fn account(origin: &str, answer: &Value) -> Option<Account> {
    let text = |field: &str| answer[field].as_str();
    let token = text("configToken")?;
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte);
    (text("schema")? == "bez.native.provision.v1"
        && text("baseUrl")?
            .trim_end_matches('/')
            .eq_ignore_ascii_case(origin)
        && (1..=2048).contains(&token.len())
        && token.bytes().all(plain))
    .then(|| Account {
        origin: origin.to_owned(),
        token: token.to_owned(),
        settings: ReadySettings::offered(answer),
    })
}

/// What the person is told when the site gave nothing. The words are ours: the
/// site of a foreign link does not get to speak on this page.
pub fn refusal(status: Option<u16>, reason: Option<&str>) -> &'static str {
    match (status, reason) {
        (Some(410), Some("used")) => {
            "Эту ссылку уже использовали на другом устройстве. Попросите новую"
        }
        (Some(410), _) => "Срок этой ссылки вышел. Попросите новую",
        (Some(429), _) => "Слишком много попыток. Подождите минуту и попробуйте ещё раз",
        (Some(404), _) => "Такой ссылки на сайте нет. Проверьте, что она скопирована целиком",
        (Some(200), _) => "Сайт ответил непонятно, подключить компьютер не получилось",
        (Some(_), _) => "Сайт не смог подключить компьютер. Попробуйте позже",
        (None, _) => "Не удалось связаться с сайтом. Проверьте интернет и попробуйте ещё раз",
    }
}

#[cfg(test)]
mod tests {
    // Protects: a code goes only to the site that is in the link, and only the
    // account of that site comes back.
    use super::*;
    use serde_json::json;

    const LINK: &str = "https://Vpn.Example/join/0ABC-DEFG-HJKM-NPQR";

    #[test]
    fn an_invitation_is_told_from_every_other_link() {
        let read = Invitation::read(LINK).unwrap();
        assert_eq!(read.host(), "vpn.example");
        assert_eq!(read.address(), "https://vpn.example/join/0ABCDEFGHJKMNPQR");
        for same in [
            " https://vpn.example/join/oabcdefghjkmnpqr/ ",
            "https://vpn.example/join/0abc-defg-hjkm-npqr?from=chat#x",
        ] {
            assert_eq!(Invitation::read(same).as_ref(), Some(&read), "{same}");
        }
        for other in [
            "http://vpn.example/join/0ABC-DEFG-HJKM-NPQR",
            "https://vpn.example/sub/0ABC-DEFG-HJKM-NPQR",
            "https://vpn.example/join/0ABC-DEFG-HJKM",
            "https://vpn.example/join/0ABC-DEFG-HJKM-NPQU",
            "https://vpn.example/join/0ABC-DEFG-HJKM-NPQR/linux",
            "https://a@evil.example/join/0ABC-DEFG-HJKM-NPQR",
            "https://evil.example\"\n/join/0ABC-DEFG-HJKM-NPQR",
            "https:///join/0ABC-DEFG-HJKM-NPQR",
            "vless://id@vpn.example:443",
            "",
        ] {
            assert_eq!(Invitation::read(other), None, "{other}");
        }
    }

    #[test]
    fn the_name_of_an_installer_carries_the_code() {
        let site = "https://vpn.example";
        let code = |path| Invitation::from_file_name(site, path).map(|found| found.code);
        for path in [
            r"C:\Users\Тест\Downloads\BezVPN-0ABC-DEFG-HJKM-NPQR.exe",
            r"C:\Users\Тест\Downloads\BezVPN-0ABC-DEFG-HJKM-NPQR (1).exe",
            "/Users/me/Downloads/BezVPN-0ABC-DEFG-HJKM-NPQR-2.pkg",
            "Копия BezVPN-0ABC-DEFG-HJKM-NPQR.pkg",
        ] {
            assert_eq!(code(path).as_deref(), Some("0ABCDEFGHJKMNPQR"), "{path}");
        }
        for path in [
            "Bez-1.4.5-windows-x64.exe",
            "BezVPN-1.5.0-windows-x64.exe",
            "BezVPN-0ABC-DEFG.exe",
            "BezVPN-ЯЯЯЯ-ЯЯЯЯ-ЯЯЯЯ-ЯЯЯЯ.exe",
            r"C:\BezVPN-0ABC-DEFG-HJKM-NPQR\setup.exe",
        ] {
            assert_eq!(code(path), None, "{path}");
        }
    }

    #[test]
    fn the_name_of_an_installer_may_carry_the_site() {
        let from = |path| Invitation::from_file_name("https://built.example", path);
        let host = |path| from(path).map(|found| found.origin);
        for path in [
            "BezVPN-0ABC-DEFG-HJKM-NPQR_Vpn.Example_.pkg",
            "BezVPN-0ABC-DEFG-HJKM-NPQR_vpn.example_ (1).exe",
        ] {
            assert_eq!(host(path).as_deref(), Some("https://vpn.example"), "{path}");
        }
        for path in [
            "BezVPN-0ABC-DEFG-HJKM-NPQR.pkg",
            "BezVPN-0ABC-DEFG-HJKM-NPQR_copy_.pkg",
            "BezVPN-0ABC-DEFG-HJKM-NPQR_a@evil.example_.pkg",
        ] {
            assert_eq!(
                host(path).as_deref(),
                Some("https://built.example"),
                "{path}"
            );
        }
    }

    #[test]
    fn an_account_belongs_to_the_site_of_the_link() {
        let invitation = Invitation::read(LINK).unwrap();
        let answer = |site: &str, token: &str| json!({"schema":"bez.native.provision.v1","version":"1.5.0","baseUrl":site,"configToken":token});
        let account =
            account(&invitation.origin, &answer("https://vpn.example/", "a-key")).unwrap();
        assert_eq!(account.origin, "https://vpn.example");
        assert_eq!(account.token, "a-key");
        for (site, token) in [
            ("https://other.example", "a-key"),
            ("https://vpn.example", ""),
            ("https://vpn.example", "a\nkey"),
            ("https://vpn.example", "a\"key"),
        ] {
            assert_eq!(
                super::account(&invitation.origin, &answer(site, token)),
                None
            );
        }
        assert_eq!(
            super::account(&invitation.origin, &json!({"configToken":"a-key"})),
            None
        );
    }

    #[test]
    fn a_site_is_read_as_a_person_writes_it() {
        for same in ["vpn.example", " https://VPN.example/ "] {
            assert_eq!(site(same).as_deref(), Some("https://vpn.example"));
        }
        for bad in [
            "",
            "http://vpn.example",
            "vpn.example/x",
            "a@vpn.example",
            "a b",
        ] {
            assert_eq!(site(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_refusal_says_what_to_do() {
        assert!(refusal(Some(410), Some("used")).contains("другом устройстве"));
        assert!(refusal(Some(410), Some("expired")).contains("Срок"));
        assert!(refusal(None, None).contains("интернет"));
    }
}
