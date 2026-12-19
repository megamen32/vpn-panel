/// Matches an unavailable effect, not an advertised capability. Kept separate
/// from platform state so the command can fail before paths, locks or effects.
pub(crate) fn smart_dns_unavailable(windows: bool, args: &[String]) -> Option<&'static str> {
    match args {
        [entry, mode]
            if windows
                && matches!(entry.as_str(), "connection" | "tray-connection")
                && mode == "smart-dns" =>
        {
            Some("Smart DNS is unavailable in this native Windows package: bez-native-dns does not have the Windows Smart DNS worker; network settings unchanged")
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_windows_smart_dns_request_returns_an_actionable_diagnostic() {
        for entry in ["connection", "tray-connection"] {
            let args = [entry.into(), "smart-dns".into()];
            let message = smart_dns_unavailable(true, &args).expect("missing diagnostic");
            assert!(message.contains("bez-native-dns"));
            assert!(message.contains("network settings unchanged"));
            assert_eq!(smart_dns_unavailable(false, &args), None);
        }
    }

    #[test]
    fn other_modes_and_malformed_requests_do_not_get_the_smart_dns_diagnostic() {
        for args in [
            vec!["connection", "vpn"],
            vec!["connection", "global"],
            vec!["connection", "smart-dns", "extra"],
            vec!["service-smart-dns", "fixture"],
            vec!["smart-dns-config"],
        ] {
            let args = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
            assert_eq!(smart_dns_unavailable(true, &args), None);
        }
    }
}
