//! Whose Windows proxy settings these are. Pure, so it is tested on every
//! system; `windows_proxy` reads and writes them.

/// Exact per-user native proxy state, including PAC/autodetection flags.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeProxySettings {
    pub flags: u32,
    pub server: String,
    pub bypass: String,
    pub auto_config_url: String,
}
/// A route changed by another client after activation is no longer ours.
pub fn restore_owned_native_proxy(
    current: &NativeProxySettings,
    applied: &NativeProxySettings,
    previous: &NativeProxySettings,
) -> NativeProxySettings {
    let route_owned = current.flags == applied.flags
        && current.server == applied.server
        && current.auto_config_url == applied.auto_config_url;
    if !route_owned {
        return current.clone();
    }
    NativeProxySettings {
        flags: previous.flags,
        server: previous.server.clone(),
        bypass: if current.bypass == applied.bypass {
            previous.bypass.clone()
        } else {
            current.bypass.clone()
        },
        auto_config_url: previous.auto_config_url.clone(),
    }
}
#[cfg(test)]
mod native_proxy_ownership_tests {
    use super::*;
    fn settings() -> (NativeProxySettings, NativeProxySettings) {
        let before = NativeProxySettings {
            flags: 9,
            server: "before:8080".into(),
            bypass: "<local>".into(),
            auto_config_url: String::new(),
        };
        let applied = NativeProxySettings {
            flags: 3,
            server: "http=127.0.0.1:10809;https=127.0.0.1:10809".into(),
            bypass: "<local>;localhost".into(),
            auto_config_url: String::new(),
        };
        (before, applied)
    }
    #[test]
    fn windows_proxy_ownership_keeps_an_external_v2box_route_and_mode() {
        let (before, applied) = settings();
        let current = NativeProxySettings {
            server: "http=127.0.0.1:2080".into(),
            ..applied.clone()
        };
        assert_eq!(
            restore_owned_native_proxy(&current, &applied, &before),
            current
        );
    }
    #[test]
    fn windows_proxy_ownership_restores_pac_and_keeps_user_bypass_edits() {
        let (mut before, applied) = settings();
        before.flags = 5;
        before.auto_config_url = "https://example.test/proxy.pac".into();
        let current = NativeProxySettings {
            bypass: "*.corp.example".into(),
            ..applied.clone()
        };
        let expected = NativeProxySettings {
            bypass: current.bypass.clone(),
            ..before.clone()
        };
        assert_eq!(
            restore_owned_native_proxy(&current, &applied, &before),
            expected
        );
        assert_eq!(
            restore_owned_native_proxy(&applied, &applied, &before),
            before
        );
    }
    #[test]
    fn windows_proxy_ownership_does_not_override_external_pac_enable() {
        let (before, applied) = settings();
        let current = NativeProxySettings {
            flags: 5,
            auto_config_url: "https://example.test/new.pac".into(),
            ..applied.clone()
        };
        assert_eq!(
            restore_owned_native_proxy(&current, &applied, &before),
            current
        );
    }
}
