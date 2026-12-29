use bez_panel_server::restricted_probe::related;
use regex::Regex;
use serde::Deserialize;
use std::{collections::HashSet, net::IpAddr};
use url::Url;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Catalog {
    schema_version: u8,
    pub updated_at: String,
    description: String,
    lan_edge_ip: IpAddr,
    lan_dns_server: Option<IpAddr>,
    public_edges: Vec<Edge>,
    lan_proxies: Vec<Proxy>,
    pub services: Vec<Service>,
    pub sources: Vec<Source>,
}
#[derive(Deserialize)]
struct Edge {
    id: String,
    label: String,
    #[serde(rename = "ip")]
    _ip: IpAddr,
}
#[derive(Deserialize)]
struct Proxy {
    id: String,
    label: String,
    url: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Service {
    pub id: String,
    pub label: String,
    pub route: String,
    pub restriction: String,
    pub domains: Vec<String>,
    pub probe_url: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Source {
    id: String,
    repository: String,
    homepage: String,
    role: String,
    refresh_hours: u64,
    pub feeds: Vec<Feed>,
}
#[derive(Deserialize)]
pub struct Feed {
    pub id: String,
    repository: String,
    pub url: String,
}
#[derive(Deserialize)]
pub struct Infrastructure {
    #[serde(rename = "vpsRegistry")]
    registry: Vec<Vps>,
}
#[derive(Deserialize)]
struct Vps {
    id: String,
    label: String,
    #[serde(rename = "publicIp")]
    ip: IpAddr,
}

pub enum Path {
    Consumer(IpAddr),
    Direct,
    Sni(IpAddr),
    Proxy(String),
}
impl Path {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Consumer(_) => "consumer",
            Self::Direct => "direct",
            Self::Sni(_) => "sni",
            Self::Proxy(_) => "http-proxy",
        }
    }
}
pub struct Lane {
    pub id: String,
    pub label: String,
    pub path: Path,
}
fn lane(id: &str, label: &str, path: Path) -> Lane {
    Lane {
        id: id.into(),
        label: label.into(),
        path,
    }
}

fn unique<'a>(ids: impl Iterator<Item = &'a str>) -> bool {
    let mut seen = HashSet::new();
    ids.into_iter()
        .all(|s| !s.trim().is_empty() && seen.insert(s))
}
fn https(s: &str) -> bool {
    Url::parse(s).is_ok_and(|u| u.scheme() == "https")
}

impl Catalog {
    pub fn lanes(&self, infra: Infrastructure) -> Result<Vec<Lane>, &'static str> {
        let repo = Regex::new(r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$").unwrap();
        let id = Regex::new(r"^[a-z0-9]+(-[a-z0-9]+)*$").unwrap();
        let domain = Regex::new(
            r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$",
        )
        .unwrap();
        let date = chrono::NaiveDate::parse_from_str(&self.updated_at, "%Y-%m-%d").is_ok()
            || (self.updated_at.ends_with('Z')
                && chrono::DateTime::parse_from_rfc3339(&self.updated_at).is_ok());
        if self.schema_version != 1
            || !date
            || self.description.trim().is_empty()
            || self.sources.is_empty()
            || self.services.is_empty()
            || self.lan_proxies.is_empty()
            || self.public_edges.is_empty()
            || !unique(self.sources.iter().map(|s| s.id.as_str()))
            || !unique(
                self.sources
                    .iter()
                    .flat_map(|s| s.feeds.iter().map(|f| f.id.as_str())),
            )
            || self.sources.iter().any(|s| {
                s.role != "evidence-only"
                    || s.refresh_hours == 0
                    || !repo.is_match(&s.repository)
                    || !https(&s.homepage)
                    || s.feeds.is_empty()
                    || s.feeds
                        .iter()
                        .any(|f| !repo.is_match(&f.repository) || !https(&f.url))
            })
        {
            return Err("invalid catalog or external source");
        }
        if !unique(self.services.iter().map(|s| s.id.as_str()))
            || !unique(
                self.services
                    .iter()
                    .flat_map(|s| s.domains.iter().map(String::as_str)),
            )
            || self.services.iter().any(|s| {
                !id.is_match(&s.id)
                    || s.label.trim().is_empty()
                    || s.restriction.trim().is_empty()
                    || !matches!(
                        s.route.as_str(),
                        "proxy" | "local-proxy" | "vusa-proxy" | "monitor"
                    )
                    || s.domains
                        .iter()
                        .any(|d| d.len() > 253 || !domain.is_match(d))
                    || !Url::parse(&s.probe_url).is_ok_and(|u| {
                        u.scheme() == "https"
                            && s.domains
                                .iter()
                                .any(|d| related(u.host_str().unwrap_or("").trim_matches('.'), d))
                    })
            })
        {
            return Err("invalid restricted service");
        }
        if !unique(
            self.public_edges
                .iter()
                .map(|e| e.id.as_str())
                .chain(self.lan_proxies.iter().map(|p| p.id.as_str())),
        ) || self.public_edges.iter().any(|e| e.label.trim().is_empty())
            || self
                .lan_proxies
                .iter()
                .any(|p| !Url::parse(&p.url).is_ok_and(|u| matches!(u.scheme(), "http" | "https")))
        {
            return Err("invalid catalog edge or proxy");
        }
        // Checked-in edge addresses are placeholders. The registry owns the actual lanes.
        let lanes: Vec<_> = [
            lane(
                "lan_consumer",
                "LAN router DNS + HTTPS",
                Path::Consumer(self.lan_dns_server.unwrap_or([192, 168, 2, 1].into())),
            ),
            lane("direct_ru", "RU direct", Path::Direct),
            lane("lan_sni", "LAN SNI gateway", Path::Sni(self.lan_edge_ip)),
        ]
        .into_iter()
        .chain(infra.registry.into_iter().map(|v| {
            lane(
                &format!("{}_sni", v.id),
                &format!("{} SNI", v.label),
                Path::Sni(v.ip),
            )
        }))
        .chain(
            self.lan_proxies
                .iter()
                .map(|p| lane(&p.id, &p.label, Path::Proxy(p.url.clone()))),
        )
        .collect();
        if !unique(lanes.iter().map(|l| l.id.as_str()))
            || lanes.iter().any(|l| l.label.trim().is_empty())
        {
            return Err("invalid or duplicate probe lane");
        }
        Ok(lanes)
    }
}
