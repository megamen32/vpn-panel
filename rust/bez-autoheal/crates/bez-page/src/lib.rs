//! The shared Bez page. Rendering needs no HTTP server, runtime, or device state.
use std::fmt::Write as _;

const TEMPLATE: &str = include_str!("assets/advanced.html");
const ASSETS: [(&str, &str); 6] = [
    (
        "/* __BEZ_TUTORIAL_CSS__ */",
        include_str!("assets/tutorial.css"),
    ),
    (
        "/* __BEZ_TUTORIAL_JS__ */",
        include_str!("assets/tutorial.js"),
    ),
    (
        "/* __BEZ_TELEGRAM_CSS__ */",
        include_str!("assets/telegram.css"),
    ),
    (
        "/* __BEZ_TELEGRAM_JS__ */",
        include_str!("assets/telegram.js"),
    ),
    ("/* __BEZ_PATHS_CSS__ */", include_str!("assets/paths.css")),
    ("/* __BEZ_PATHS_JS__ */", include_str!("assets/paths.js")),
];

/// Assemble the HTML for a session. The page reads its UI capabilities from
/// `/api/v1/contract`; `android` only selects the wording and APK install link.
pub fn render(csrf_token: &str, android: bool) -> String {
    let token = serde_json::to_string(csrf_token)
        .expect("string serializes")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    let page = ASSETS
        .iter()
        .fold(TEMPLATE.to_owned(), |page, (slot, content)| {
            page.replace(slot, content)
        });
    for_this_device(&page, android)
        .replace("\"__BEZ_CSRF__\"", &token)
        .replace("__BEZ_ICON__", &icon_address())
}

/// The application icon as an address that needs no second request.
fn icon_address() -> String {
    include_str!("../../../assets/icon/app-small.svg")
        .chars()
        .fold(
            String::from("data:image/svg+xml,"),
            |mut address, letter| {
                if letter.is_ascii_alphanumeric() || "-_.~/:=,;() ".contains(letter) {
                    address.push(letter);
                } else {
                    let mut bytes = [0; 4];
                    for byte in letter.encode_utf8(&mut bytes).bytes() {
                        let _ = write!(address, "%{byte:02X}");
                    }
                }
                address
            },
        )
}

/// The page is one for all; only a phone does not like to be called a computer.
fn for_this_device(page: &str, phone: bool) -> String {
    let page = page.replace("__BEZ_ANDROID__", if phone { "data-android" } else { "" });
    if !phone {
        return page;
    }
    page.replace(
        "<!-- bez-android-update -->",
        r#"<p class="hint">Скачайте подписанный APK новой версии, затем выберите файл. Android проверит подпись и предложит обновить BezVPN, не удаляя приложение и настройки.</p>
        <div class="smart-actions"><a class="secondary" href="https://github.com/megamen32/vpn-panel/releases">Выпуски BezVPN</a>
        <a class="primary" href="/install-android-update">Установить обновление из APK</a></div>"#,
    )
        .replace("этом компьютере", "этом телефоне")
        .replace("же компьютере", "же телефоне")
        .replace("этот компьютер", "этот телефон")
}

#[test]
fn a_phone_is_called_a_phone() {
    let page = TEMPLATE;
    let desktop = for_this_device(page, false);
    assert!(!desktop.contains("href=\"/install-android-update\""));
    assert!(!desktop.contains("id=\"app-updates\" data-android"));
    assert!(desktop.contains("id=\"cli-update-now\""));
    let phone = for_this_device(page, true);
    assert!(phone.contains("На этом телефоне"));
    assert!(phone.contains("id=\"app-updates\" data-android"));
    assert!(phone.contains("href=\"/install-android-update\""));
    assert!(!phone.contains("компьютер"));
}

#[test]
fn renders_all_assets_and_escapes_the_session_token() {
    let html = render("</script>&", false);
    for (slot, _) in ASSETS {
        assert!(!html.contains(slot), "{slot}");
    }
    for content in [
        "function renderPaths(",
        ".path-row {",
        "function tutorialView(",
        "#tutorial {",
        "function telegramView(",
        "#telegram-proxy {",
        "data:image/svg+xml,",
        r#""\u003c/script\u003e\u0026""#,
    ] {
        assert!(html.contains(content), "{content}");
    }
    assert!(!html.contains("__BEZ_CSRF__"));
    assert!(!html.contains("__BEZ_ICON__"));
}
