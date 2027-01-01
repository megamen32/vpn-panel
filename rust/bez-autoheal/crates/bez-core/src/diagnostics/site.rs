//! Says which way one site goes, who decided so and what is wrong with it.
//!
//! The caller brings what it saw; every sentence is made here, so a computer, a
//! phone and the command line tell the same story. What was not seen is called
//! unknown and never guessed.

use super::connection::classify_curl_exit;
use super::lane::Lane;
use crate::policy::server_name::country_name;
use serde::Serialize;

/// Slower than this a person notices, Mbit/s.
const SLOW_MBPS: f64 = 5.0;
/// How many times faster another server must be to be worth a word.
const MUCH_FASTER: f64 = 3.0;
/// One empty round is an accident, three are not.
const EMPTY_ROUNDS: usize = 3;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Way {
    Vpn,
    Direct,
    Blocked,
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Author {
    /// The person's own rule for this site.
    Person,
    /// A rule of the profile about this site.
    Profile,
    /// No rule names the site.
    #[default]
    Default,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    pub id: String,
    pub name: String,
    /// The country its owner declares, as a two-letter code.
    pub country: Option<String>,
    pub lane: Lane,
    pub latency_ms: Option<u32>,
    pub speed_mbps: Option<f64>,
}

/// How the site opened just now, the way programs open it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Opened {
    pub code: Option<u16>,
    pub exit: i32,
    pub first_byte_ms: Option<u64>,
    /// Effective download rate of this site response, not a server benchmark.
    pub download_mbps: Option<f64>,
}

/// What is known about a router above that has a VPN of its own.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HomeRouter {
    /// The engine sends the group to the router now.
    pub leads: bool,
    /// Why it does, or why it does not.
    pub why: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Facts {
    pub host: String,
    pub running: bool,
    /// The client chooses the server itself.
    pub automatic: bool,
    pub way: Way,
    pub author: Author,
    pub group: Option<String>,
    /// The server that carries the site now.
    pub active: Option<String>,
    pub servers: Vec<Server>,
    pub rounds: usize,
    pub empty_rounds: usize,
    pub reason: Option<String>,
    pub router: HomeRouter,
    /// The group accepts only some countries and no server is admitted now.
    pub closed: bool,
    pub opened: Option<Opened>,
    /// A separate TCP connect to the selected server's entry address.
    pub server_connect_ms: Option<u64>,
    pub server_protocol: Option<String>,
    /// The country the site itself sees, and the one a neutral address sees
    /// through the same server.
    pub seen_by_site: Option<String>,
    pub seen_outside: Option<String>,
    /// The speed of the active server just now.
    pub speed_mbps: Option<f64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Trouble {
    Off,
    Blocked,
    NoServer,
    SiteSilent,
    SiteRefuses,
    SlowServer,
    ChecksTakenOver,
    NothingMeasured,
    LeavesElsewhere,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Problem {
    pub code: Trouble,
    pub title: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Line {
    pub label: &'static str,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rival {
    pub id: String,
    pub name: String,
    pub active: bool,
    pub latency_ms: Option<u32>,
    pub speed_mbps: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Diagnosis {
    pub host: String,
    /// The way in one sentence.
    pub title: String,
    /// The most important problem first. Empty: nothing wrong was seen.
    pub problems: Vec<Problem>,
    pub path: Vec<Line>,
    pub servers: Vec<Rival>,
    #[serde(rename = "routePicture", skip_serializing_if = "Option::is_none")]
    pub route_picture: Option<RoutePicture>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutePicture {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<RouteServer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_byte_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_mbps: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteServer {
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approximate_remaining_ms: Option<u64>,
}

fn route_picture(facts: &Facts) -> Option<RoutePicture> {
    if !facts.running || facts.closed {
        return None;
    }
    let first_byte_ms = facts.opened.and_then(|opened| opened.first_byte_ms);
    let server = match facts.way {
        Way::Direct => None,
        Way::Vpn if facts.router.leads => Some(RouteServer {
            label: "Домашний роутер".into(),
            connect_ms: None,
            approximate_remaining_ms: None,
        }),
        Way::Vpn if facts.active.is_some() => {
            let name = facts
                .active()
                .and_then(|server| server.country.as_deref())
                .map_or_else(|| "Сервер".into(), country);
            let label = facts
                .server_protocol
                .as_ref()
                .map_or_else(|| name.clone(), |protocol| format!("{name} · {protocol}"));
            Some(RouteServer {
                label,
                connect_ms: facts.server_connect_ms,
                approximate_remaining_ms: first_byte_ms
                    .zip(facts.server_connect_ms)
                    .and_then(|(whole, connect)| whole.checked_sub(connect))
                    .filter(|remaining| *remaining > 0),
            })
        }
        _ => return None,
    };
    Some(RoutePicture {
        server,
        first_byte_ms,
        download_mbps: facts.opened.and_then(|opened| opened.download_mbps),
    })
}

fn country(code: &str) -> String {
    country_name(code).map_or_else(|| code.to_uppercase(), str::to_owned)
}

fn mbps(value: f64) -> String {
    let digits = usize::from(value < 10.0);
    format!("{value:.digits$} Мбит/с").replace('.', ",")
}

fn numbers(latency: Option<u32>, speed: Option<f64>) -> String {
    let parts = [
        latency.map(|value| format!("ответ за {value} мс")),
        speed.map(mbps),
    ];
    let known = parts.into_iter().flatten().collect::<Vec<_>>();
    if known.is_empty() {
        "замеров нет".into()
    } else {
        known.join(", ")
    }
}

impl Facts {
    fn active(&self) -> Option<&Server> {
        let id = self.active.as_deref()?;
        self.servers.iter().find(|server| server.id == id)
    }
    /// A measurement of this minute is worth more than those of the day.
    fn active_speed(&self) -> Option<f64> {
        self.speed_mbps.or(self.active()?.speed_mbps)
    }
    fn fastest_rival(&self) -> Option<(&Server, f64)> {
        self.servers
            .iter()
            .filter(|server| Some(&server.id) != self.active.as_ref())
            .filter_map(|server| Some((server, server.speed_mbps?)))
            .max_by(|a, b| a.1.total_cmp(&b.1))
    }
    fn through_vpn(&self) -> bool {
        self.running && self.way == Way::Vpn
    }
    fn by_router(&self) -> bool {
        self.through_vpn() && self.router.leads
    }
    /// Only then a comparison of servers is owed at all.
    fn compares(&self) -> bool {
        self.through_vpn() && !self.router.leads && self.automatic && self.servers.len() > 1
    }
    fn taken_over(&self) -> bool {
        self.compares()
            && self.servers.iter().any(|server| {
                Some(&server.id) != self.active.as_ref() && server.lane == Lane::Taken
            })
    }
    fn nothing_measured(&self) -> bool {
        self.compares() && self.empty_rounds >= EMPTY_ROUNDS
    }
}

fn problem(code: Trouble, title: impl Into<String>, detail: impl Into<String>) -> Problem {
    Problem {
        code,
        title: title.into(),
        detail: detail.into(),
    }
}

fn off(facts: &Facts) -> Option<Problem> {
    (!facts.running).then(|| {
        problem(
            Trouble::Off,
            "BezVPN выключен",
            "Сайт открывается как обычно, без VPN. Ниже написано, как он пойдёт, когда вы включите BezVPN.",
        )
    })
}

fn blocked(facts: &Facts) -> Option<Problem> {
    let closed = facts.running && facts.closed;
    if facts.way == Way::Blocked {
        Some(problem(
            Trouble::Blocked,
            "Сайт заблокирован правилом",
            "Правило запрещает открывать его. Кнопки выше меняют это правило.",
        ))
    } else if closed {
        Some(problem(
            Trouble::Blocked,
            "Сайт закрыт, пока не подтверждена страна выхода",
            "Для этой группы разрешены не все страны, а страна ни одного сервера сейчас не подтверждена.",
        ))
    } else {
        None
    }
}

fn no_server(facts: &Facts) -> Option<Problem> {
    (facts.through_vpn() && facts.active.is_none() && !facts.closed).then(|| {
        problem(
            Trouble::NoServer,
            "Не удалось узнать, через какой сервер идёт сайт",
            "Движок не назвал выбранный сервер. Возможно, он ещё запускается.",
        )
    })
}

fn silent(facts: &Facts) -> Option<Problem> {
    let opened = facts.opened.filter(|_| facts.running)?;
    match (classify_curl_exit(opened.exit), opened.code) {
        (Err(error), _) => Some(problem(
            Trouble::SiteSilent,
            "Сайт сейчас не открывается",
            error.detail(),
        )),
        (Ok(()), Some(code @ (451 | 500..=599))) => Some(problem(
            Trouble::SiteRefuses,
            "Сайт отвечает отказом",
            format!("Связь есть, но сайт вернул код {code}."),
        )),
        _ => None,
    }
}

fn slow(facts: &Facts) -> Option<Problem> {
    let speed = facts
        .active_speed()
        .filter(|speed| facts.through_vpn() && *speed < SLOW_MBPS)?;
    let name = facts.active().map_or("Сервер", |server| &server.name);
    let detail = match facts.fastest_rival() {
        Some((rival, faster)) if faster >= speed * MUCH_FASTER => format!(
            "Через «{name}» сейчас {}, а через «{}» обычно {}.",
            mbps(speed),
            rival.name,
            mbps(faster)
        ),
        _ => format!(
            "Через «{name}» сейчас {}. Заметно более быстрого сервера по замерам нет.",
            mbps(speed)
        ),
    };
    Some(problem(Trouble::SlowServer, "Сервер медленный", detail))
}

fn taken_over(facts: &Facts) -> Option<Problem> {
    facts.taken_over().then(|| {
        let through = facts
            .active()
            .map_or(String::new(), |server| format!(", «{}»", server.name));
        problem(
            Trouble::ChecksTakenOver,
            "Проверки серверов для этого сайта неверны",
            format!(
                "Проверка любого сервера уходит через уже выбранный{through}. Серверы выглядят \
                 одинаковыми, и автовыбор не видит, что другой лучше. Это ошибка BezVPN, а не ваших настроек."
            ),
        )
    })
}

fn nothing_measured(facts: &Facts) -> Option<Problem> {
    facts.nothing_measured().then(|| {
        problem(
            Trouble::NothingMeasured,
            "Автовыбор не сравнивает серверы",
            format!(
                "Последние проверки прошли впустую, подряд: {} (всего за сутки {}). Сервер выбран не потому, что он быстрый.",
                facts.empty_rounds, facts.rounds
            ),
        )
    })
}

fn leaves_elsewhere(facts: &Facts) -> Option<Problem> {
    let (site, outside) = facts
        .seen_by_site
        .as_ref()
        .zip(facts.seen_outside.as_ref())
        .filter(|(site, outside)| facts.through_vpn() && !site.eq_ignore_ascii_case(outside))?;
    Some(problem(
        Trouble::LeavesElsewhere,
        "Сайт видит другую страну",
        format!(
            "Сервер выходит в интернет из страны «{}», а сайт видит «{}». Значит, за этим сервером \
             сайт отправляют другим путём.",
            country(outside),
            country(site)
        ),
    ))
}

fn title(facts: &Facts) -> String {
    let host = &facts.host;
    let will = if facts.running {
        "идёт"
    } else {
        "пойдёт"
    };
    if facts.by_router() {
        return format!("{host} идёт через VPN домашнего роутера");
    }
    match (facts.way, facts.active().filter(|_| facts.running)) {
        (Way::Vpn, Some(server)) => format!("{host} {will} через VPN, сервер «{}»", server.name),
        (Way::Vpn, None) => format!("{host} {will} через VPN"),
        (Way::Direct, _) => format!("{host} {will} напрямую, без VPN"),
        (Way::Blocked, _) => format!("{host} не открывается"),
        (Way::Unknown, _) => format!("Путь {host} зависит от адреса или программы"),
    }
}

fn rule(facts: &Facts) -> String {
    match (&facts.group, facts.author) {
        (Some(group), _) => format!("Так решила группа «{group}», в неё входит этот сайт."),
        (None, Author::Person) => "Так решило ваше правило для этого сайта.".into(),
        (None, Author::Profile) => "Так решило правило выбранного режима.".into(),
        (None, Author::Default) => {
            "Отдельного правила для сайта нет, он идёт как все остальные.".into()
        }
    }
}

fn choice(facts: &Facts) -> Option<String> {
    if !facts.through_vpn() || facts.active.is_none() {
        return None;
    }
    if facts.by_router() {
        // The router chooses its server itself and does not tell which.
        return None;
    }
    Some(if !facts.automatic {
        "Сервер выбрали вы, BezVPN его сам не меняет.".into()
    } else if facts.servers.len() == 1 {
        "Для этого сайта подходит только один сервер.".into()
    } else if facts.nothing_measured() || facts.taken_over() {
        // The words of the round would repeat numbers known to be wrong.
        "Не по скорости: верного сравнения с другими серверами нет.".into()
    } else {
        facts.reason.as_deref().map_or_else(
            || "Причина выбора не записана.".into(),
            |reason| format!("{}.", reason.trim_end_matches('.')),
        )
    })
}

/// Silent without a router: most people have none and need not read about it.
fn router(facts: &Facts) -> Option<String> {
    let why = facts.router.why.as_deref().filter(|_| facts.through_vpn());
    match why {
        Some(why) => Some(format!("{}.", why.trim_end_matches('.'))),
        None if facts.by_router() => {
            Some("VPN для этих сайтов держит роутер, сервер выбирает он сам.".into())
        }
        None => None,
    }
}

fn exit(facts: &Facts) -> Option<String> {
    if !facts.through_vpn() {
        return None;
    }
    let declared = facts.active().and_then(|server| server.country.as_ref());
    match (&facts.seen_by_site, &facts.seen_outside, declared) {
        (Some(site), _, _) => Some(format!("Сайт видит вас из страны «{}».", country(site))),
        (None, Some(outside), _) => Some(format!(
            "Сервер выходит из страны «{}». Что видит сам сайт, он не сообщает.",
            country(outside)
        )),
        (None, None, Some(code)) => Some(format!(
            "По описанию сервера это «{}», сейчас проверить не удалось.",
            country(code)
        )),
        (None, None, None) => None,
    }
}

fn opened(facts: &Facts) -> Option<String> {
    let opened = facts.opened.filter(|_| facts.running)?;
    if let Err(error) = classify_curl_exit(opened.exit) {
        return Some(error.detail());
    }
    let time = opened
        .first_byte_ms
        .map_or(String::new(), |ms| format!(" за {ms} мс"));
    Some(match opened.code {
        // Sites ask a program to prove that it is a person; a browser passes.
        Some(code @ (403 | 429)) => format!(
            "Связь есть, сайт ответил{time}. Проверочной программе он отказал (код {code}), \
             в браузере обычно открывается."
        ),
        Some(code) => format!("Сайт ответил{time}, код {code}."),
        None => format!("Сайт ответил{time}."),
    })
}

pub fn diagnose(facts: &Facts) -> Diagnosis {
    let problems = [
        off,
        blocked,
        no_server,
        silent,
        slow,
        taken_over,
        nothing_measured,
        leaves_elsewhere,
    ]
    .into_iter()
    .filter_map(|look| look(facts))
    .collect();
    let speed = facts
        .active_speed()
        .filter(|_| facts.through_vpn())
        .map(|value| format!("{} через этот сервер.", mbps(value)));
    let path = [
        ("Правило", Some(rule(facts))),
        ("Почему этот сервер", choice(facts)),
        ("Домашний роутер", router(facts)),
        ("Выход", exit(facts)),
        ("Ответ сайта", opened(facts)),
        ("Скорость", speed),
    ]
    .into_iter()
    .filter_map(|(label, text)| text.map(|text| Line { label, text }))
    .collect();
    let mut servers = facts
        .servers
        .iter()
        .filter(|_| facts.through_vpn() && !facts.router.leads)
        .map(|server| {
            let active = Some(&server.id) == facts.active.as_ref();
            // An answer that came through another server is not this one's.
            let own = active || server.lane != Lane::Taken;
            Rival {
                id: server.id.clone(),
                name: server.name.clone(),
                active,
                latency_ms: server.latency_ms.filter(|_| own),
                speed_mbps: if active {
                    facts.active_speed()
                } else {
                    server.speed_mbps
                },
            }
        })
        .collect::<Vec<_>>();
    servers.sort_by(|a, b| {
        let speed = |rival: &Rival| rival.speed_mbps.unwrap_or(-1.0);
        b.active
            .cmp(&a.active)
            .then(speed(b).total_cmp(&speed(a)))
            .then(a.id.cmp(&b.id))
    });
    Diagnosis {
        host: facts.host.clone(),
        title: title(facts),
        problems,
        path,
        servers,
        route_picture: route_picture(facts),
    }
}

/// The same for a terminal and for a report.
pub fn as_text(diagnosis: &Diagnosis) -> String {
    let problems = diagnosis
        .problems
        .iter()
        .map(|problem| format!("! {}. {}", problem.title, problem.detail));
    let path = diagnosis
        .path
        .iter()
        .map(|line| format!("{}: {}", line.label, line.text));
    let servers = diagnosis.servers.iter().map(|rival| {
        let mark = if rival.active { "→" } else { " " };
        let numbers = numbers(rival.latency_ms, rival.speed_mbps);
        format!("{mark} {}: {numbers}", rival.name)
    });
    let fine = diagnosis
        .problems
        .is_empty()
        .then(|| "Проблем не видно.".to_owned());
    std::iter::once(diagnosis.title.clone())
        .chain(fine)
        .chain(problems)
        .chain(path)
        .chain(servers)
        .map(|line| line + "\n")
        .collect()
}

#[cfg(test)]
#[path = "site_tests.rs"]
mod tests;
