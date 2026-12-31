//! The page «Путь» and the choice of what goes through the VPN.

/// The page with their code in it.
pub(super) fn into_page(page: &str) -> String {
    page.replace("/* __BEZ_PATHS_CSS__ */", include_str!("assets/paths.css"))
        .replace("/* __BEZ_PATHS_JS__ */", include_str!("assets/paths.js"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_carries_the_paths() {
        let page = into_page(include_str!("assets/advanced.html"));
        assert!(!page.contains("__BEZ_PATHS"));
        assert!(page.contains("function renderPaths("));
        assert!(page.contains(".path-row {"));
    }
}
