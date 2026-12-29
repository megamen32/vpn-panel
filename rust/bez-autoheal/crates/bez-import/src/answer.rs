//! What a provider's answer says besides the list of servers: its status, the
//! name of the subscription, what is left of the plan and whether the provider
//! counts devices. Takes the output of `curl --include`.
use serde::{Deserialize, Serialize};

/// `subscription-userinfo`, a header most panels send.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Plan {
    pub used_bytes: u64,
    /// Absent when the traffic is not limited.
    #[serde(default)]
    pub total_bytes: Option<u64>,
    /// Absent when the plan does not end.
    #[serde(default)]
    pub ends_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Answer<'a> {
    /// Absent when the text carries no headers.
    pub status: Option<u16>,
    pub title: Option<String>,
    pub plan: Option<Plan>,
    /// The provider has no free place for one more device.
    pub too_many_devices: bool,
    pub body: &'a str,
}

/// Redirects and a proxy on the way put their own headers first, so only the
/// last ones speak about the subscription.
pub fn read(response: &str) -> Answer<'_> {
    let (mut head, mut body) = ("", response);
    while body.starts_with("HTTP/") {
        let Some((first, rest)) = body
            .split_once("\r\n\r\n")
            .or_else(|| body.split_once("\n\n"))
        else {
            break;
        };
        (head, body) = (first, rest);
    }
    let value = |wanted: &str| {
        head.lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case(wanted))
            .map(|(_, value)| value.trim())
    };
    let is_true = |name: &str| value(name).is_some_and(|v| v.eq_ignore_ascii_case("true"));
    Answer {
        status: head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok()),
        title: value("profile-title").and_then(title),
        plan: value("subscription-userinfo").and_then(plan),
        too_many_devices: is_true("x-hwid-max-devices-reached") || is_true("x-hwid-limit"),
        body,
    }
}

/// Plain or as `base64:…`.
fn title(value: &str) -> Option<String> {
    let text = match value.strip_prefix("base64:") {
        Some(encoded) => crate::decode_base64(encoded)?,
        None => value.to_owned(),
    };
    crate::clean_name(&text)
}

/// `upload=1; download=2; total=3; expire=1790951622`. Zero means no limit.
fn plan(value: &str) -> Option<Plan> {
    let number = |wanted: &str| {
        value
            .split(';')
            .filter_map(|part| part.split_once('='))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case(wanted))
            // Some panels count in fractions.
            .and_then(|(_, value)| value.trim().split('.').next()?.parse::<u64>().ok())
    };
    let limit = |name: &str| number(name).filter(|value| *value > 0);
    let plan = Plan {
        used_bytes: number("upload")
            .unwrap_or(0)
            .saturating_add(number("download").unwrap_or(0)),
        total_bytes: limit("total"),
        ends_at_ms: limit("expire").map(|seconds| seconds.saturating_mul(1000)),
    };
    (plan.used_bytes > 0 || plan.total_bytes.is_some() || plan.ends_at_ms.is_some()).then_some(plan)
}

/// Why there is no list in the answer, in words that help the person.
pub fn refusal(answer: &Answer) -> Option<String> {
    if answer.too_many_devices {
        return Some(
            "провайдер разрешает меньше устройств, чем уже подключено: удалите лишнее в его кабинете"
                .into(),
        );
    }
    match answer.status? {
        200..=299 => None,
        401 | 403 => Some("сервер подписки не пустил: проверьте, что ссылка ещё действует".into()),
        404 | 410 => Some("по этой ссылке подписки больше нет".into()),
        code => Some(format!("сервер подписки ответил ошибкой {code}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_answer_after_redirects_counts() {
        let response = "HTTP/1.1 302 Found\r\nprofile-title: Old\r\nx-hwid-limit: true\r\n\r\nHTTP/2 200\r\nProfile-Title: base64:0JzQvtC5IFZQTg==\r\n\r\ntrojan://x";
        let found = read(response);
        assert_eq!(found.title.as_deref(), Some("Мой VPN"));
        assert_eq!((found.status, found.body), (Some(200), "trojan://x"));
        assert_eq!(refusal(&found), None);
        let bare = read("trojan://x");
        assert_eq!((bare.status, bare.body), (None, "trojan://x"));
    }

    #[test]
    fn a_plan_without_limits_is_told_from_a_limited_one() {
        let of = |value: &str| {
            read(&format!(
                "HTTP/2 200\r\nsubscription-userinfo: {value}\r\n\r\nx"
            ))
            .plan
        };
        assert_eq!(
            of("upload=10; download=20; total=100; expire=1790951622"),
            Some(Plan {
                used_bytes: 30,
                total_bytes: Some(100),
                ends_at_ms: Some(1_790_951_622_000)
            })
        );
        assert_eq!(
            of("upload=0;download=5.5;total=0;expire="),
            Some(Plan {
                used_bytes: 5,
                total_bytes: None,
                ends_at_ms: None
            })
        );
        assert_eq!(of("upload=0; download=0; total=0; expire=0"), None);
        assert_eq!(of("nonsense"), None);
    }

    #[test]
    fn a_refusal_names_the_way_out() {
        let of = |head: &str| refusal(&read(&format!("HTTP/2 {head}\r\n\r\n")));
        assert!(of("403").unwrap().contains("действует"));
        assert!(of("404").unwrap().contains("больше нет"));
        assert!(of("502").unwrap().contains("502"));
        // Panels answer 404 as well as 200 when the devices ran out.
        for status in ["404", "200"] {
            let text = of(&format!("{status}\r\nx-hwid-max-devices-reached: true"));
            assert!(text.unwrap().contains("устройств"));
        }
    }
}
