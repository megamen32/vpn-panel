//! Health check orchestration; DNS and HTTPS probes are supplied by the caller.
use crate::compose::{dns_answer, sample};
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
    // Google's check page is tiny; when it is not listed, any listed site will do.
    let listed = ask(CHECK) == Some(answer);
    let host = if listed { CHECK } else { &site };
    if !check_https(host)? {
        return Err("DNS работает, но ни один сервер VPN не ответил.".into());
    }
    Ok(format!(
        "Работает. Сайтов в списке: {count}, серверов: {servers}.\nАдрес шлюза DNS: {lan}."
    ))
}
