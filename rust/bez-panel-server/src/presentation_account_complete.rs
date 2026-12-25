use super::account::{
    account_page_sections_with_dns, AccountCopyLink, AccountDnsView, AccountPageView,
};
use crate::presentation_install::InstallBaseUrl;
use crate::presentation_shell::{html_text, page};
use std::fmt::Write;

const SUBSCRIPTION: &str = include_str!("presentation_assets/account-subscription.html");
const QR_MODAL: &str = include_str!("presentation_assets/account-qr-modal.html");
const QR_BUTTON: &str = include_str!("presentation_assets/account-qr-button.html");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountPreparedInputError {
    InvalidSubscription,
    InvalidQrReference,
}

/// An opaque, already authorized reference, never resolved by the renderer.
#[derive(Clone, Copy)]
pub struct AccountQrReference<'a>(&'a str);

impl<'a> AccountQrReference<'a> {
    pub fn parse(value: &'a str) -> Result<Self, AccountPreparedInputError> {
        if (1..=128).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            Ok(Self(value))
        } else {
            Err(AccountPreparedInputError::InvalidQrReference)
        }
    }
}

/// Issued by an account adapter after the real access check. No Debug
/// implementation because subscription links may confer access.
#[derive(Clone, Copy)]
pub struct AccountSubscription<'a> {
    legacy: &'a str,
    qr: Option<AccountQrReference<'a>>,
}

impl<'a> AccountSubscription<'a> {
    pub fn parse(
        legacy: &'a str,
        qr: Option<AccountQrReference<'a>>,
    ) -> Result<Self, AccountPreparedInputError> {
        let base = legacy.split(['?', '#']).next().unwrap_or("");
        if !legacy.starts_with("https://")
            || InstallBaseUrl::parse(base).is_err()
            || AccountCopyLink::parse(legacy).is_err()
        {
            return Err(AccountPreparedInputError::InvalidSubscription);
        }
        Ok(Self { legacy, qr })
    }
}

/// Account-scoped installer DTO. A trusted adapter checks published artifacts
/// and explicitly issues any allowed installation grants before rendering.
/// These copy-only command strings are escaped; this module never runs them.
#[derive(Clone, Copy)]
pub struct PreparedAccountInstall<'a> {
    pub macos_arm64: bool,
    pub macos_x64: bool,
    pub windows_x64: bool,
    pub windows_arm64: bool,
    pub macos_command: &'a str,
    pub windows_command: &'a str,
}

/// Complete account page inputs supplied only after authorization; does not
/// perform authentication or serve as evidence that authentication succeeded.
#[derive(Clone, Copy)]
pub struct AuthorizedAccountView<'a> {
    pub account: AccountPageView<'a>,
    pub dns: AccountDnsView<'a>,
    pub subscription: AccountSubscription<'a>,
    pub desktop: Option<PreparedAccountInstall<'a>>,
}

fn managed_subscription(url: &str) -> String {
    // Match the exact current TS format substitution, not an arbitrary global string replace.
    for (offset, marker) in url.match_indices("/sub/") {
        let remainder = &url[offset + marker.len()..];
        let Some(token_end) = remainder.find(['/', '?', '#']) else {
            continue;
        };
        if token_end == 0 || !remainder[token_end..].starts_with('/') {
            continue;
        }
        let format_start = offset + marker.len() + token_end + 1;
        let format_tail = &url[format_start..];
        let format_end = format_tail.find(['?', '#']).unwrap_or(format_tail.len());
        let format = &format_tail[..format_end];
        if matches!(format, "plain" | "v2ray" | "happ" | "happ-json") {
            return [
                &url[..format_start],
                "happ-json",
                &format_tail[format_end..],
            ]
            .concat();
        }
    }
    url.to_owned()
}

fn encode_uri_component(value: &str) -> String {
    value.bytes().fold(String::new(), |mut output, byte| {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            )
        {
            output.push(char::from(byte));
        } else {
            write!(&mut output, "%{byte:02X}").expect("write to string");
        }
        output
    })
}

fn base64_url_unpadded(value: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let at = |n: u8| char::from(ALPHABET[n as usize]);
    value
        .as_bytes()
        .chunks(3)
        .fold(String::new(), |mut output, group| {
            let a = group[0];
            let b = group.get(1).copied().unwrap_or(0);
            let c = group.get(2).copied().unwrap_or(0);
            output.push(at(a >> 2));
            output.push(at(((a & 3) << 4) | (b >> 4)));
            if group.len() > 1 {
                output.push(at(((b & 15) << 2) | (c >> 6)));
            }
            if group.len() > 2 {
                output.push(at(c & 63));
            }
            output
        })
}

fn insert_fields(template: &str, fields: &[(&str, &str)]) -> String {
    let (mut output, rest) = fields.iter().fold(
        (String::new(), template),
        |(mut html, remaining), &(marker, value)| {
            let (before, after) = remaining.split_once(marker).expect("static account marker");
            html.push_str(before);
            html.push_str(value);
            (html, after)
        },
    );
    output.push_str(rest);
    output
}

fn subscription_card(input: AccountSubscription<'_>) -> String {
    let managed = managed_subscription(input.legacy);
    let managed_href = html_text(&format!(
        "v2box://install-sub?url={}&name=BezVPN",
        encode_uri_component(&managed)
    ));
    let managed_url = html_text(&managed);
    let legacy = html_text(input.legacy);
    let happ = html_text(&format!(
        "happ://subscription-url/add/{}",
        base64_url_unpadded(&managed)
    ));
    let qr = input.qr.map_or_else(String::new, |value| {
        insert_fields(
            QR_BUTTON,
            &[("__BEZ_ACCOUNT_QR_REF__", &html_text(value.0))],
        )
    });
    insert_fields(
        SUBSCRIPTION,
        &[
            ("__BEZ_ACCOUNT_SUB_TEXT__", &legacy),
            ("__BEZ_ACCOUNT_V2BOX_HREF__", &managed_href),
            ("__BEZ_ACCOUNT_V2BOX_COPY__", &managed_url),
            ("__BEZ_ACCOUNT_LEGACY_COPY__", &legacy),
            ("__BEZ_ACCOUNT_HAPP_COPY__", &happ),
            ("__BEZ_ACCOUNT_QR_BUTTON__", &qr),
        ],
    )
}

struct InstallerText {
    account: String,
    title: &'static str,
    intro: &'static str,
    unavailable: &'static str,
    download: &'static str,
    personal: &'static str,
    command: &'static str,
    copy: &'static str,
    other_platforms: &'static str,
}
fn installer_text(admin: Option<&str>) -> InstallerText {
    match admin {
        Some(id) => InstallerText {
            account: html_text(id),
            title: "Install Bez",
            intro: "Standard installer: sign in with your login and password. Personal archive: activation without entering a code, valid for 72 hours. Do not share it with others.",
            unavailable: "installer is not published yet",
            download: "Download",
            personal: "Personal installer",
            command: "Installation command",
            copy: "Copy",
            other_platforms: "Android and iOS: use the subscription and connection links below. Linux: a standalone Bez installer is not available yet; compatible configurations are available in the subscriptions section.",
        },
        None => InstallerText {
            account: "self".into(),
            title: "Установка Bez",
            intro: "Обычный установщик: вход по логину и паролю. Персональный архив: активация без ввода кода, действителен 72 часа. Не пересылайте посторонним.",
            unavailable: "установщик ещё не опубликован",
            download: "Скачать",
            personal: "Персональная сборка",
            command: "Команда установки",
            copy: "Копировать",
            other_platforms: "Android и iOS: используйте ссылки подписки и подключения ниже. Linux: отдельный установщик Bez пока не выпущен; доступны совместимые конфигурации в разделе подписок.",
        },
    }
}
fn installer_row(
    name: &str,
    platforms: [(&str, &str, bool); 2],
    command: &str,
    text: &InstallerText,
) -> String {
    let rows = platforms.into_iter().map(|(platform,label,available)| {
        if available {
            format!("<div class=\"link-item-actions\"><a class=\"btn btn-primary btn-sm\" href=\"/install/bez-package/{platform}\">{} {label}</a><form method=\"post\" action=\"/api/user/bez-installer/{platform}/{}\" style=\"display:inline\"><button class=\"btn btn-secondary btn-sm\" type=\"submit\">{} {label}</button></form></div>",text.download,text.account,text.personal)
        } else {
            format!("<p>{label}: {}</p>",text.unavailable)
        }
    }).collect::<Vec<_>>().concat();
    let command = html_text(command);
    format!("<div class=\"link-item\"><strong>{name}</strong>{rows}<details><summary>{}</summary><code style=\"display:block;overflow-wrap:anywhere\">{command}</code><button class=\"btn btn-secondary btn-sm\" data-copy=\"{command}\" onclick=\"copyText(this.dataset.copy)\">{}</button></details></div>",text.command,text.copy)
}
fn render_installer_card(prepared: PreparedAccountInstall<'_>, admin: Option<&str>) -> String {
    let text = installer_text(admin);
    let macos = installer_row(
        "macOS",
        [
            ("macos-arm64", "Apple Silicon", prepared.macos_arm64),
            ("macos-x64", "Intel", prepared.macos_x64),
        ],
        prepared.macos_command,
        &text,
    );
    let windows = installer_row(
        "Windows",
        [
            ("windows-x64", "x64", prepared.windows_x64),
            ("windows-arm64", "ARM64", prepared.windows_arm64),
        ],
        prepared.windows_command,
        &text,
    );
    format!("<div class=\"card\"><div class=\"card-header\"><h3>{}</h3></div><p>{}</p>{macos}{windows}<p>{}</p></div>",text.title,text.intro,text.other_platforms)
}
fn installer_card(prepared: PreparedAccountInstall<'_>) -> String {
    render_installer_card(prepared, None)
}
#[cfg(all(feature = "native-install-grants", feature = "subscription-pg-sqlx"))]
pub(super) fn admin_installer_card(prepared: PreparedAccountInstall<'_>, account: &str) -> String {
    render_installer_card(prepared, Some(account))
}

/// Pure completion of the authorized account page; intentionally unmounted.
pub fn authorized_account_html(view: AuthorizedAccountView<'_>) -> String {
    let sections = account_page_sections_with_dns(view.account, view.dns);
    let install = view.desktop.map_or_else(String::new, installer_card);
    let sub = subscription_card(view.subscription);
    let body = [
        sections.account.navigation,
        &sections.account.heading,
        &install,
        &sub,
        &sections.smart_dns,
        &sections.account.individual_links,
        QR_MODAL,
    ]
    .join("\n\n    ");
    page("VPN Account", &body)
}

#[cfg(test)]
mod tests {
    use super::super::account::{AccountDnsLabel, AccountDnsProfileLink, AccountSlotView};
    use super::*;
    use serde_json::Value;

    #[test]
    fn exact_existing_typescript_authorized_account_page_fixtures() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../tests/complete-account-contract.json")).unwrap();
        for case in cases {
            let slots: Vec<_> = case["slots"]
                .as_array()
                .unwrap()
                .iter()
                .map(|slot| AccountSlotView {
                    label: slot["label"].as_str().unwrap(),
                    reported_available: slot["available"].as_bool().unwrap(),
                    link: slot["url"]
                        .as_str()
                        .map(|url| AccountCopyLink::parse(url).unwrap()),
                    reason: slot["reason"].as_str(),
                })
                .collect();
            let desktop = case["desktop"].as_object().map(|d| {
                let ready = d["ready"].as_array().unwrap();
                PreparedAccountInstall {
                    macos_arm64: ready[0].as_bool().unwrap(),
                    macos_x64: ready[1].as_bool().unwrap(),
                    windows_x64: ready[2].as_bool().unwrap(),
                    windows_arm64: ready[3].as_bool().unwrap(),
                    macos_command: d["mac"].as_str().unwrap(),
                    windows_command: d["win"].as_str().unwrap(),
                }
            });
            let dns = match case["dns"]["state"].as_str().unwrap() {
                "absent" => AccountDnsView::Absent,
                "disabled" => AccountDnsView::Disabled,
                "enabled-with-profile" => AccountDnsView::EnabledWithProfile {
                    profile: AccountDnsProfileLink::parse(case["dns"]["profile"].as_str().unwrap())
                        .ok()
                        .unwrap(),
                    label: AccountDnsLabel::parse(case["dns"]["label"].as_str().unwrap())
                        .ok()
                        .unwrap(),
                },
                _ => panic!("unknown synthetic DNS state"),
            };
            let prepared = AuthorizedAccountView {
                account: AccountPageView {
                    display_name: case["name"].as_str().unwrap(),
                    slots: &slots,
                },
                dns,
                subscription: AccountSubscription::parse(
                    case["subscription"].as_str().unwrap(),
                    case["qr"]
                        .as_str()
                        .map(|qr| AccountQrReference::parse(qr).ok().unwrap()),
                )
                .ok()
                .unwrap(),
                desktop,
            };
            let expected = page(
                case["title"].as_str().unwrap(),
                case["body"].as_str().unwrap(),
            );
            assert_eq!(authorized_account_html(prepared), expected);
        }
    }

    #[test]
    fn typed_subscription_and_qr_inputs_reject_unsafe_values() {
        for value in [
            "http://panel.invalid/sub/fixture/plain",
            "https://panel.invalid/sub/fixture'/plain",
            "https://user@panel.invalid/sub/fixture/plain",
            "https://panel.invalid/sub/fixture/plain\n",
        ] {
            assert!(matches!(
                AccountSubscription::parse(value, None),
                Err(AccountPreparedInputError::InvalidSubscription)
            ));
        }
        for value in [
            "",
            "not a reference",
            "with'quote",
            "with/slash",
            "with\nnewline",
        ] {
            assert!(matches!(
                AccountQrReference::parse(value),
                Err(AccountPreparedInputError::InvalidQrReference)
            ));
        }
    }
}
