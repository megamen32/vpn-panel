//! Plain names for the servers of the panel. Their identifiers are made of a
//! country, a transport and a relay mark; a person needs the first two words.
//! A server that its owner named keeps that name.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Country {
    pub name: &'static str,
    /// "через …": the form a sentence needs.
    pub through: &'static str,
}

const COUNTRIES: [(&str, Country); 14] = [
    ("de", country("Германия", "Германию")),
    ("us", country("США", "США")),
    ("fi", country("Финляндия", "Финляндию")),
    ("ru", country("Россия", "Россию")),
    ("nl", country("Нидерланды", "Нидерланды")),
    ("fr", country("Франция", "Францию")),
    ("gb", country("Великобритания", "Великобританию")),
    ("pl", country("Польша", "Польшу")),
    ("se", country("Швеция", "Швецию")),
    ("ch", country("Швейцария", "Швейцарию")),
    ("tr", country("Турция", "Турцию")),
    ("kz", country("Казахстан", "Казахстан")),
    ("jp", country("Япония", "Японию")),
    ("sg", country("Сингапур", "Сингапур")),
];
const fn country(name: &'static str, through: &'static str) -> Country {
    Country { name, through }
}

/// Words an identifier may consist of. One unknown word means that the
/// identifier is not ours, and guessing from it would mislead.
fn word(part: &str) -> Option<&'static str> {
    Some(match part {
        "hysteria2" => "Hysteria 2",
        "reality" => "Reality",
        "grpc" => "gRPC",
        "xhttp" => "XHTTP",
        "h2" => "HTTP/2",
        "ws" => "WebSocket",
        "httpupgrade" => "HTTP Upgrade",
        "direct" => "прямой вход",
        "cdn" => "CDN",
        "cdn2" => "CDN 2",
        "cloudflare" => "Cloudflare",
        "relay" => "через реле",
        "mobile" => "для мобильных сетей",
        "helsinki" => "Хельсинки",
        "smart" => "Smart",
        "full" => "Full",
        _ => return None,
    })
}

struct Parsed {
    country: Country,
    words: Vec<&'static str>,
}
fn parse(id: &str) -> Option<Parsed> {
    let mut country = None;
    let mut words = Vec::new();
    for part in id.split('-') {
        match COUNTRIES.iter().find(|(code, _)| *code == part) {
            Some((_, found)) if country.is_none() => country = Some(*found),
            _ => words.push(word(part)?),
        }
    }
    // "Smart" and "Full" name the entrance of a relay: the relay goes first.
    words.sort_by_key(|word| match *word {
        "через реле" => 0,
        "Smart" | "Full" => 1,
        "для мобильных сетей" => 3,
        _ => 2,
    });
    Some(Parsed {
        country: country?,
        words,
    })
}

/// The country of a two-letter code, as an observed exit gives it.
pub fn country_name(code: &str) -> Option<&'static str> {
    let code = code.to_ascii_lowercase();
    COUNTRIES
        .iter()
        .find(|(known, _)| *known == code)
        .map(|(_, country)| country.name)
}
pub fn exit_country(id: &str) -> Option<Country> {
    parse(id).map(|parsed| parsed.country)
}

/// `given` is the name from the subscription or the catalog. A name written for
/// a person wins; one that only repeats an identifier does not.
pub fn server_name(id: &str, given: Option<&str>) -> String {
    let written = |name: &&str| *name != id && name.contains(|c: char| c == ' ' || !c.is_ascii());
    if let Some(name) = given.filter(written) {
        return name.into();
    }
    match parse(id) {
        Some(Parsed { country, words }) if !words.is_empty() => {
            format!("{} · {}", country.name, words.join(", "))
        }
        Some(Parsed { country, .. }) => country.name.into(),
        None if id == "bez-system" => "Без VPN".into(),
        None if id == super::home_gateway::TAG => "Через роутер".into(),
        None => given.unwrap_or(id).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_of_the_panel_become_words() {
        for (id, name) in [
            ("de-hysteria2", "Германия · Hysteria 2"),
            ("smart-de-relay", "Германия · через реле, Smart"),
            (
                "smart-de-relay-mobile",
                "Германия · через реле, Smart, для мобильных сетей",
            ),
            ("fi-helsinki-relay", "Финляндия · через реле, Хельсинки"),
            ("us-direct-ws", "США · прямой вход, WebSocket"),
            ("de-cdn2", "Германия · CDN 2"),
            ("bez-system", "Без VPN"),
            ("bez-home-gateway", "Через роутер"),
        ] {
            assert_eq!(server_name(id, Some(id)), name);
            assert_eq!(server_name(id, None), name);
        }
        assert_eq!(exit_country("full-us-relay").unwrap().through, "США");
    }

    #[test]
    fn a_name_that_is_not_ours_is_left_alone() {
        assert_eq!(server_name("src-1-de-fast", Some("Berlin 1")), "Berlin 1");
        assert_eq!(server_name("de-direct", Some("Дом")), "Дом");
        assert_eq!(server_name("src-1-de-fast", None), "src-1-de-fast");
        assert_eq!(server_name("smart-relay", None), "smart-relay");
        assert!(exit_country("de-unknown").is_none());
    }

    #[test]
    fn two_servers_never_get_one_name() {
        let ids = [
            "de-hysteria2",
            "us-hysteria2",
            "fi-hysteria2",
            "de-xhttp-h2",
            "us-xhttp-h2",
            "de-direct",
            "de-direct-ws",
            "de-xhttp",
            "de-cdn",
            "de-cdn2",
            "us-reality",
            "us-httpupgrade",
            "us-direct-ws",
            "us-cdn",
            "us-cdn2",
            "fi-helsinki-relay",
            "smart-de-relay",
            "full-de-relay",
            "smart-us-relay",
            "full-us-relay",
            "smart-de-relay-mobile",
            "full-de-relay-mobile",
            "smart-us-relay-mobile",
            "full-us-relay-mobile",
            "de-grpc",
            "fi-cdn",
            "fi-cdn2",
            "us-cloudflare",
        ];
        let names = ids
            .iter()
            .map(|id| server_name(id, None))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(names.len(), ids.len());
        assert!(names.iter().all(|name| name.contains('·')));
    }
}
