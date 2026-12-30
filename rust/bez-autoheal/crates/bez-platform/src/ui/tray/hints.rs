//! What a row of the menu means, in the words of a person. The only place for
//! these texts: every system shows them when the mouse rests on the row.
use super::DesktopMenuNode;

pub(super) const MODES: &str = "Какие сайты открываются через VPN, а какие напрямую";
pub(super) const OWN_RULES: &str = "Сайты идут по правилам, которые вы составили сами";
pub(super) const MAIN_GROUP: &str =
    "Сервер для всех сайтов через VPN, у которых нет своей группы. Нажмите, чтобы выбрать другой";
pub(super) const GROUP: &str = "Сервер для сайтов этой группы. Нажмите, чтобы выбрать другой";
pub(super) const AUTO: &str =
    "BezVPN сам держит быстрый сервер и меняет его, если тот стал медленным или не отвечает";
pub(super) const SERVER: &str = "Останется этот сервер, пока вы не вернёте «Авто»";
pub(super) const OPEN: &str = "Все настройки, правила сайтов и проверки. Откроется в браузере";
pub(super) const QUIT: &str = "Закрывает BezVPN полностью, вместе с прокси и этим значком, и освобождает память. Сеть работает как без BezVPN. Чтобы вернуть, откройте приложение BezVPN";

/// `socks` is the port of the proxy that stays when the VPN is off. After a full
/// stop there is no proxy either, until the person chooses the row.
pub(super) fn mode(id: &str, socks: u16, stopped: bool) -> Option<String> {
    let first = if stopped {
        "Сейчас BezVPN остановлен целиком, нажмите, чтобы прокси заработал. "
    } else {
        ""
    };
    Some(match id {
        "mode:smart" => {
            "Через VPN идут только сайты, которым он нужен, остальные напрямую. Подходит почти всегда"
                .into()
        }
        "mode:except-ru" => "Русские сайты идут напрямую, все остальные через VPN".into(),
        "mode:full" => "Через VPN идут все сайты, русские тоже".into(),
        "mode:proxy" => format!(
            "{first}Сайты идут напрямую, без VPN. Но отдельной программе VPN можно оставить. \
             Например, в Telegram укажите прокси SOCKS5: сервер 127.0.0.1, порт {socks}. \
             Он будет работать через BezVPN и в этом режиме"
        ),
        _ => return None,
    })
}

pub(super) fn with(row: DesktopMenuNode, hint: impl Into<String>) -> DesktopMenuNode {
    DesktopMenuNode {
        hint: Some(hint.into()),
        ..row
    }
}

/// Left, top, right and bottom of the free part of a screen.
pub type Area = (i32, i32, i32, i32);

/// Where a hint of this size goes for a system that does not place it itself:
/// under the mouse, or above it at the lower edge, and never off the screen.
pub fn place(mouse: (i32, i32), size: (i32, i32), area: Area) -> (i32, i32) {
    let (left, top, right, bottom) = area;
    let x = (mouse.0 + 16).min(right - size.0).max(left);
    let under = mouse.1 + 24;
    let y = if under + size.1 <= bottom {
        under
    } else {
        mouse.1 - size.1 - 12
    };
    // Chosen with the keys, a row leaves the mouse where it was, even on the taskbar.
    (x, y.min(bottom - size.1).max(top))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hint_stays_on_the_screen_and_off_the_mouse() {
        let area = (0, 0, 1000, 700);
        assert_eq!(place((100, 100), (300, 60), area), (116, 124));
        assert_eq!(place((990, 690), (300, 60), area), (700, 618));
        assert_eq!(place((-900, 5), (300, 60), (-1000, 0, 0, 700)), (-884, 29));
        assert_eq!(place((900, 699), (300, 60), (0, 0, 1000, 660)), (700, 600));
        for mouse in [(0, 0), (999, 0), (0, 699), (999, 699), (500, 640)] {
            let (x, y) = place(mouse, (300, 60), area);
            assert!(x >= 0 && x + 300 <= 1000 && y >= 0 && y + 60 <= 700);
            assert!(mouse.1 < y || mouse.1 >= y + 60);
        }
    }
}
