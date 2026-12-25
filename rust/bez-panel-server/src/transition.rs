//! What clients before 1.5.0 get when they ask for their next version. Since
//! 1.5.0 it is always the same way to the package; the scripts of earlier
//! versions lie in a folder of the site.
const MAC: &str = include_str!("transition/bez.sh");
const WINDOWS: &str = include_str!("transition/bez-windows.ps1");
pub const TOKEN: &str = "__BEZ_PERSONAL_TOKEN__";

/// `None` for a version that still has scripts of its own.
pub fn script(name: &str, version: &str, site: &str) -> Option<String> {
    let text = match name {
        "bez" | "macos.sh" => MAC,
        "bez-windows" => WINDOWS,
        _ => return None,
    };
    crate::invitation::read_by(version).then(|| {
        text.replace("__BEZ_VERSION__", version)
            .replace("__BEZ_SITE__", site.trim_end_matches('/'))
    })
}

#[cfg(test)]
mod tests {
    // Protects: an earlier client recognises its next version in the answer.
    // What it looks for is in clients that nobody can change any more.
    use super::*;

    #[test]
    fn earlier_clients_accept_the_script() {
        assert!(script("bez", "1.4.5", "https://a.example").is_none());
        assert!(script("mac-hosts.sh", "1.5.0", "https://a.example").is_none());
        let mac = script("bez", "1.5.0", "https://a.example/").unwrap();
        assert!(mac.starts_with("#!/bin/bash\n"));
        assert!(mac.contains("upgrade) upgrade_bez"));
        assert!(mac.lines().any(|line| line == "CLI_VERSION=\"1.5.0\""));
        assert!(mac.contains("BASE_URL='https://a.example'\n"));
        let windows = script("bez-windows", "1.5.0", "https://a.example/").unwrap();
        assert!(windows.starts_with("# Bez rootless Windows client\n"));
        // Windows PowerShell reads a file without a mark as its own letters.
        assert!(windows.is_ascii());
        for line in [
            "$BaseUrl = 'https://a.example'",
            "$ConfigToken = '__BEZ_PERSONAL_TOKEN__'",
            "$BezClientVersion = '1.5.0'",
        ] {
            assert!(windows.lines().any(|known| known == line), "{line}");
        }
        for name in [
            "Install-Bez",
            "Install-Cli",
            "New-BezInstallCheckpoint",
            "Restore-BezInstallCheckpoint",
            "Restart-BezInstallUi",
            "Start-WebServe",
        ] {
            assert!(windows.contains(&format!("\nfunction {name} {{")), "{name}");
        }
        for text in [mac, windows] {
            assert_eq!(text.matches(TOKEN).count(), 1);
            assert_eq!(text.matches("__BEZ_").count(), 1);
        }
    }
}
