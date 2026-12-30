//! `bezvpn site`: the same choice for one site as the buttons in Chrome.
use super::browser::site::{commit, view};
use super::*;
use bez_core::policy::exit_country::ExitCountry;
use bez_core::policy::site_choice::{own_choices, ChoiceError, SiteChoice, SiteView};
use bez_core::policy::site_rules::SiteHost;

/// Said together with `direct` for a site whose country is checked: a slip or
/// a guess of an agent must not show the real country.
const REAL_COUNTRY: &str = "--real-country";
const PAGE: &str = "http://127.0.0.1:28110/";

fn choice(word: &str) -> Option<SiteChoice> {
    match word {
        "vpn" | "proxy" => Some(SiteChoice::Proxy),
        "direct" => Some(SiteChoice::Direct),
        "default" => Some(SiteChoice::Default),
        country => ExitCountry::parse(country)
            .ok()
            .filter(|country| country.is_real())
            .map(SiteChoice::Only),
    }
}
fn name(choice: SiteChoice) -> &'static str {
    match choice {
        SiteChoice::Proxy => "vpn",
        SiteChoice::Direct | SiteChoice::DirectUnguarded => "direct",
        SiteChoice::Default | SiteChoice::Only(ExitCountry::Auto) => "default",
        SiteChoice::Only(ExitCountry::Us) => "us",
        SiteChoice::Only(ExitCountry::De) => "de",
        SiteChoice::Only(ExitCountry::Fi) => "fi",
    }
}

/// A strict country without a server there would only close the site.
fn refused(site: &SiteView, choice: SiteChoice) -> Option<String> {
    // The country is checked for a group or for this site alone.
    let checked = site.held.as_deref().or(site.country);
    match (choice, checked, &site.held) {
        (SiteChoice::Direct, Some(name), _) => return Some(open(&site.host, name)),
        (SiteChoice::Only(_), _, Some(group)) => return Some(held(group)),
        _ => {}
    }
    let known = |country| {
        site.countries
            .iter()
            .any(|known| known.code == name(SiteChoice::Only(country)))
    };
    match choice {
        // The view offers no country to a site of an ordinary group either.
        SiteChoice::Only(_) if site.countries.is_empty() => Some(match &site.group {
            Some(group) => format!(
                "Сайт в группе «{group}», страну выбирает она. Изменить группу: {PAGE} или bezvpn site-policy"
            ),
            None => format!(
                "Нет сервера, про который известно, что он в стране {}. Список: bezvpn exit-country",
                name(choice)
            ),
        }),
        SiteChoice::Only(country) if !known(country) => Some(format!(
            "В стране {} нет сервера. Есть: {}",
            name(choice),
            site.countries
                .iter()
                .map(|known| known.code)
                .collect::<Vec<_>>()
                .join(", ")
        )),
        _ => None,
    }
}
/// `own` is the word of the person for this site, `for_a_day` is the rule that
/// `heal test` has left.
fn told(site: &SiteView, own: Option<SiteChoice>, for_a_day: bool) -> String {
    let host = &site.host;
    let route = match site.route.as_str() {
        "proxy" => "через VPN",
        "direct" => "напрямую",
        "block" => "закрыт правилом",
        _ => "точный путь зависит от IP-адреса сайта",
    };
    let mut lines = vec![format!("{host}: {route}")];
    if !site.running {
        lines.push("BezVPN сейчас выключен, так будет после: bezvpn on".into());
    }
    if let Some(country) = site.country {
        lines.push(format!("Только страна: {country}"));
        if site.exit_confirmed == Some(false) {
            lines.push(
                "Страна ещё не подтверждена, до этого сайт закрыт. Проверить: bezvpn egress check"
                    .into(),
            );
        }
    }
    if let Some(group) = &site.group {
        lines.push(format!("Группа: {group}"));
    }
    lines.push(match (&site.held, own) {
        (Some(group), Some(SiteChoice::Direct)) if site.route == "direct" => format!(
            "Выбрано лично, мимо проверки страны группы «{group}»: сайт видит вашу настоящую страну. \
             Вернуть: bezvpn site {host} default"
        ),
        (Some(group), _) => held(group),
        (None, Some(own)) => format!(
            "Выбрано лично: {}. Забыть выбор: bezvpn site {host} default",
            name(own)
        ),
        (None, None) if for_a_day => format!(
            "Временное правило после проверки. Оставить насовсем: bezvpn site {host} vpn, убрать: bezvpn heal drop {host}"
        ),
        (None, None) => {
            format!("Решают общие правила. Изменить: bezvpn site {host} vpn|direct")
        }
    });
    lines.join("\n") + "\n"
}
fn held(group: &str) -> String {
    format!(
        "Путь выбирает группа «{group}», она проверяет страну. Другая страна выбирается только \
         для всей группы: {PAGE} или bezvpn site-policy"
    )
}
fn open(host: &str, guard: &str) -> String {
    format!(
        "У сайта проверяется страна («{guard}»). Напрямую он увидит вашу настоящую страну и может \
         ограничить аккаунт. Если человек согласен: bezvpn site {host} direct {REAL_COUNTRY}"
    )
}
fn shown(root: &Path, host: &SiteHost, json: bool) -> Result<String> {
    let site = view(root, host)?;
    Ok(if json {
        format!("{}\n", serde_json::to_string(&site)?)
    } else {
        let own = own(root)?;
        let own = own.iter().find(|(own, _)| own == host).map(|row| row.1);
        let days = healing::state(root)?;
        let for_a_day = days["enabled"] == true
            && days["rules"]
                .as_array()
                .is_some_and(|rules| rules.iter().any(|rule| rule["host"] == host.as_str()));
        told(&site, own, for_a_day && site.route == "proxy")
    })
}
fn own(root: &Path) -> Result<Vec<(SiteHost, SiteChoice)>> {
    Ok(own_choices(
        &configuration::merged_site_policy(root)?,
        &configuration::recommended_site_policy(root)?,
    ))
}
fn list(root: &Path, json: bool) -> Result<String> {
    let own = own(root)?;
    let rows = own
        .iter()
        .map(|(host, choice)| (host.as_str(), name(*choice)));
    Ok(if json {
        let rows = rows
            .map(|(host, choice)| json!({"host":host,"choice":choice}))
            .collect::<Vec<_>>();
        format!("{}\n", json!({"sites":rows}))
    } else if own.is_empty() {
        "Лично выбранных сайтов нет, решают общие правила\n".into()
    } else {
        rows.map(|(host, choice)| format!("{host} {choice}\n"))
            .collect::<Vec<_>>()
            .concat()
    })
}

pub(super) fn execute(root: &Path, words: &[&str]) -> Result<String> {
    let (words, json) = match words {
        [words @ .., "--json"] => (words, true),
        words => (words, false),
    };
    match words {
        [] => list(root, json),
        [host] => shown(root, &SiteHost::parse(host)?, json),
        [host, "direct", REAL_COUNTRY] => save(root, host, SiteChoice::DirectUnguarded, json),
        [host, word] => save(
            root,
            host,
            choice(word).ok_or(reference::WRONG_WORDS)?,
            json,
        ),
        _ => Err(reference::WRONG_WORDS.into()),
    }
}
fn save(root: &Path, host: &str, choice: SiteChoice, json: bool) -> Result<String> {
    let host = SiteHost::parse(host)?;
    if let Some(reason) = refused(&view(root, &host)?, choice) {
        return Err(reason.into());
    }
    match commit(root, std::slice::from_ref(&host), choice)? {
        Ok(()) => {
            if matches!(choice, SiteChoice::Only(_)) {
                // The site stays closed until its exit is seen: ask at once.
                let _ = egress::reconcile_now(root);
            }
            shown(root, &host, json)
        }
        Err(ChoiceError::Held(group)) => Err(held(&group).into()),
        Err(ChoiceError::NotACountry) => Err(reference::WRONG_WORDS.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bez_core::policy::site_choice::Country;

    #[test]
    fn a_choice_is_written_with_the_word_that_is_read() {
        for word in ["vpn", "direct", "default", "us", "de", "fi"] {
            assert_eq!(choice(word).map(name), Some(word));
        }
        assert_eq!(choice("auto"), None);
        assert_eq!(choice("off"), None);
    }

    fn site(route: &str) -> SiteView {
        SiteView {
            host: "a.org".into(),
            route: route.into(),
            running: true,
            group: None,
            country: None,
            chosen: false,
            held: None,
            exit_confirmed: None,
            countries: Vec::new(),
        }
    }

    // Protects: an agent learns from the answer alone what to do next.
    #[test]
    fn the_answer_names_the_next_command() {
        assert_eq!(
            told(&site("direct"), None, false),
            "a.org: напрямую\nРешают общие правила. Изменить: bezvpn site a.org vpn|direct\n"
        );
        let us = SiteChoice::Only(ExitCountry::Us);
        let closed = SiteView {
            country: Some("us"),
            exit_confirmed: Some(false),
            running: false,
            ..site("proxy")
        };
        let closed = told(&closed, Some(us), false);
        for part in ["bezvpn on", "bezvpn egress check", "site a.org default"] {
            assert!(closed.contains(part), "{part}: {closed}");
        }
        assert!(told(&site("proxy"), None, true).contains("bezvpn heal drop a.org"));
        let grouped = SiteView {
            held: Some("Работа".into()),
            ..site("proxy")
        };
        let us = SiteChoice::Only(ExitCountry::Us);
        assert!(refused(&grouped, us).is_some());
        assert!(refused(&grouped, SiteChoice::Direct)
            .unwrap()
            .ends_with("bezvpn site a.org direct --real-country"));
        assert_eq!(refused(&grouped, SiteChoice::DirectUnguarded), None);
        assert_eq!(refused(&grouped, SiteChoice::Proxy), None);
        let open = SiteView {
            route: "direct".into(),
            ..grouped.clone()
        };
        let open = told(&open, Some(SiteChoice::Direct), false);
        assert!(open.contains("настоящую страну") && open.contains("site a.org default"));
        let grouped = told(&grouped, None, false);
        assert!(grouped.contains("«Работа»") && !grouped.contains("vpn|direct"));
    }

    // Protects: a site does not close for good because of a country where this
    // person has no server.
    #[test]
    fn a_country_without_a_server_is_refused() {
        let us = SiteChoice::Only(ExitCountry::Us);
        let mut site = site("direct");
        assert!(refused(&site, us).is_some());
        site.countries = vec![Country {
            code: "de",
            label: "Германия",
        }];
        assert_eq!(
            refused(&site, us).unwrap(),
            "В стране us нет сервера. Есть: de"
        );
        assert_eq!(refused(&site, SiteChoice::Only(ExitCountry::De)), None);
        assert_eq!(refused(&site, SiteChoice::Proxy), None);
    }
}
