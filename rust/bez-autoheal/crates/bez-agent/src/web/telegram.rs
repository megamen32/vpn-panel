//! The block that gives Telegram on this computer the proxy of BezVPN.

/// The page with the block's code in it.
pub(super) fn into_page(page: &str) -> String {
    page.replace(
        "/* __BEZ_TELEGRAM_CSS__ */",
        include_str!("assets/telegram.css"),
    )
    .replace(
        "/* __BEZ_TELEGRAM_JS__ */",
        include_str!("assets/telegram.js"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_carries_the_block() {
        let page = into_page(include_str!("assets/advanced.html"));
        assert!(!page.contains("__BEZ_TELEGRAM"));
        assert!(page.contains("function telegramView("));
        assert!(page.contains("#telegram-proxy {"));
    }
}
