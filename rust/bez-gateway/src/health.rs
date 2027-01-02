//! Health check orchestration; DNS and HTTPS probes are supplied by the caller.
use crate::compose::{dns_answer, sample};
use crate::names::Name;
use serde_json::Value;
use std::net::Ipv4Addr;

pub const ORDINARY: &str = "ya.ru";
const CHECK: &str = "www.gstatic.com";

pub fn check(
    config: &Value,
    lan: Ipv4Addr,
    mut ask: impl FnMut(&str) -> Option<Ipv4Addr>,
    mut check_https: impl FnMut(&str) -> Result<bool, String>,
) -> Result<String, String> {
    let site = sample(config).ok_or("Список сайтов пуст.")?;
    let answer = dns_answer(config).ok_or("Не задан DNS-ответ для списка сайтов.")?;
    if ask(&site) != Some(answer) {
        return Err(format!("Не работает: {lan} не отвечает на запросы DNS."));
    }
    if ask(ORDINARY).is_none() {
        return Err("DNS работает, но обычные сайты не находятся: проверьте интернет.".into());
    }
    let count = config["dns"]["hosts"].as_object().map_or(0, |h| h.len());
    let servers = config["burstObservatory"]["subjectSelector"]
        .as_array()
        .map_or(0, Vec::len);
    // DNS-only adoption can sample a denied domain. HTTPS validation cannot:
    // use only the first matching edge domain rule with an actual balancer.
    let listed: Vec<Name> = config["dns"]["hosts"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, _)| Name::parse(name))
        .collect();
    let preferred = listed.iter().any(|name| name.covers(CHECK))
        && route(config, CHECK) == Route::Routed
        && ask(CHECK) == Some(answer);
    let host = if preferred {
        Some(CHECK)
    } else {
        listed
            .iter()
            .map(|name| name.host.as_str())
            .find(|host| route(config, host) == Route::Routed)
    };
    let Some(host) = host else {
        let mut routes = listed
            .iter()
            .map(|name| route(config, &name.host))
            .filter(|route| *route != Route::Direct)
            .peekable();
        if routes.peek().is_some() && routes.all(|route| route == Route::Blocked) {
            return Ok(format!(
                "DNS работает. Все перечисленные VPN-маршруты заблокированы: нет подходящих выходов.\nАдрес шлюза DNS: {lan}."
            ));
        }
        return Err("DNS работает, но список не содержит проверяемого маршрута VPN.".into());
    };
    if host != site && !preferred && ask(host) != Some(answer) {
        return Err("DNS не подтвердил адрес шлюза для проверяемого VPN-маршрута.".into());
    }
    if !check_https(host)? {
        return Err("DNS работает, но ни один сервер VPN не ответил.".into());
    }
    Ok(format!(
        "Работает. Сайтов в списке: {count}, серверов: {servers}.\nАдрес шлюза DNS: {lan}."
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Routed,
    Blocked,
    Direct,
    Missing,
}

fn route(config: &Value, host: &str) -> Route {
    let edge_rule = config["routing"]["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|rule| {
            rule["inboundTag"]
                .as_array()
                .is_some_and(|tags| tags.iter().any(|tag| tag == "edge"))
                && rule["domain"].as_array().is_some_and(|domains| {
                    domains
                        .iter()
                        .filter_map(|domain| domain.as_str().and_then(Name::parse))
                        .any(|name| name.covers(host))
                })
        });
    let Some(rule) = edge_rule else {
        return Route::Missing;
    };
    if let Some(group) = rule["balancerTag"].as_str() {
        let available = config["routing"]["balancers"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|balancer| {
                balancer["tag"] == group
                    && balancer["selector"]
                        .as_array()
                        .is_some_and(|own| !own.is_empty())
            });
        if available {
            return Route::Routed;
        }
    }
    match rule["outboundTag"].as_str() {
        Some("deny") => Route::Blocked,
        Some("direct") => Route::Direct,
        _ => Route::Missing,
    }
}
