//! The plain page of a gateway without the full client.
use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointViewModel {
    pub tag: String,
    pub transport: String,
    pub healthy: bool,
    pub latency_ms: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardViewModel {
    pub version: String,
    pub connection: String,
    pub profile: String,
    pub endpoint: String,
    pub endpoints: Vec<EndpointViewModel>,
    pub notice: Option<String>,
}

/// Convert the platform dashboard snapshot into the web renderer's legacy
/// response model without performing I/O or choosing a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacViewModel {
    pub direct_domains: Vec<String>,
    pub proxy_domains: Vec<String>,
    pub blocked_domains: Vec<String>,
    pub http_port: u16,
    pub socks_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiJsonView<'a> {
    pub route: GetRoute,
    pub body: &'a str,
    pub status: StatusCode,
}

pub fn render_get(
    route: GetRoute,
    view: &DashboardViewModel,
    api: Option<ApiJsonView<'_>>,
    pac: &PacViewModel,
) -> WebResponse {
    match route {
        GetRoute::Dashboard => {
            WebResponse::new(StatusCode::Ok, ContentType::Html, render_dashboard(view))
        }
        GetRoute::Pac => WebResponse::new(StatusCode::Ok, ContentType::Pac, render_pac(pac)),
        api_route => {
            let supplied = api.filter(|payload| payload.route == api_route);
            match supplied {
                Some(payload) => WebResponse::new(payload.status, ContentType::Json, payload.body),
                None => WebResponse::new(
                    StatusCode::ServiceUnavailable,
                    ContentType::Json,
                    "{\"error\":\"view data unavailable\"}",
                ),
            }
        }
    }
}

pub fn render_dashboard(view: &DashboardViewModel) -> String {
    let mut html = String::new();
    html.push_str("<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\">");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    html.push_str("<title>BezVPN</title><style>");
    html.push_str("body{margin:0;background:#10121a;color:#eef0f6;font:14px system-ui,sans-serif}");
    html.push_str("main{max-width:980px;margin:auto;padding:32px}section{margin:18px 0;padding:22px;border:1px solid #303645;border-radius:16px;background:#191c27}");
    html.push_str("a{color:#d0c4ff}table{width:100%;border-collapse:collapse}td,th{padding:9px;border-bottom:1px solid #303645;text-align:left}.ok{color:#b5e9a1}.bad{color:#ffb6b9}.muted{color:#a5aec0}");
    html.push_str("</style></head><body><main><header><h1>BezVPN</h1><p class=\"muted\">");
    let _ = write!(
        html,
        "Версия {} · <a href=\"/proxy.pac\">PAC</a>",
        escape_html(&view.version)
    );
    html.push_str("</p></header><section><h2>Подключение</h2><p>");
    let _ = write!(
        html,
        "Режим <strong>{}</strong> · профиль <strong>{}</strong> · маршрут <strong>{}</strong>",
        escape_html(&view.connection),
        escape_html(&view.profile),
        escape_html(&view.endpoint)
    );
    html.push_str("</p>");
    if let Some(notice) = &view.notice {
        let _ = write!(html, "<p class=\"muted\">{}</p>", escape_html(notice));
    }
    html.push_str("</section><section><h2>Endpoint</h2><table><thead><tr><th>Endpoint</th><th>Транспорт</th><th>Состояние</th><th>Задержка</th></tr></thead><tbody>");
    for endpoint in &view.endpoints {
        let state = if endpoint.healthy {
            "<span class=\"ok\">доступен</span>"
        } else {
            "<span class=\"bad\">ошибка</span>"
        };
        let latency = endpoint
            .latency_ms
            .map_or_else(|| "—".to_owned(), |value| format!("{value} мс"));
        let _ = write!(
            html,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&endpoint.tag),
            escape_html(&endpoint.transport),
            state,
            latency
        );
    }
    html.push_str("</tbody></table></section><nav aria-label=\"API\"><a href=\"/api/status\">Статус</a> · <a href=\"/api/diagnostics\">Диагностика</a> · <a href=\"/api/policy\">Правила</a></nav></main></body></html>");
    html
}

pub fn render_pac(view: &PacViewModel) -> String {
    let direct = render_js_array(&view.direct_domains);
    let proxy = render_js_array(&view.proxy_domains);
    let blocked = render_js_array(&view.blocked_domains);
    format!(
        "var bezDirect={direct};\nvar bezProxy={proxy};\nvar bezBlocked={blocked};\nfunction bezMatch(host, values) {{ for (var i=0;i<values.length;i++) {{ var value=values[i]; if (value.charAt(0)==='=' ? host===value.slice(1) : (host===value || dnsDomainIs(host,'.'+value))) return true; }} return false; }}\nfunction FindProxyForURL(url, host) {{ host=host.toLowerCase().replace(/\\.$/,''); if (bezMatch(host, bezDirect)) return 'DIRECT'; if (bezMatch(host, bezBlocked)) return 'PROXY 127.0.0.1:9'; if (bezMatch(host, bezProxy)) return 'PROXY 127.0.0.1:{http}; SOCKS5 127.0.0.1:{socks}'; if (isPlainHostName(host) || shExpMatch(host,'127.*') || shExpMatch(host,'10.*') || shExpMatch(host,'192.168.*')) return 'DIRECT'; return 'DIRECT'; }}\n",
        http = view.http_port,
        socks = view.socks_port,
    )
}

pub(super) fn render_js_array(values: &[String]) -> String {
    let mut result = String::from("[");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            result.push(',');
        }
        result.push('"');
        for character in value.chars() {
            match character {
                '\\' => result.push_str("\\\\"),
                '"' => result.push_str("\\\""),
                '\n' => result.push_str("\\n"),
                '\r' => result.push_str("\\r"),
                _ => result.push(character),
            }
        }
        result.push('"');
    }
    result.push(']');
    result
}

pub(super) fn escape_json(value: &str) -> String {
    let mut result = String::new();
    for character in value.chars() {
        match character {
            '\\' => result.push_str("\\\\"),
            '"' => result.push_str("\\\""),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            _ => result.push(character),
        }
    }
    result
}

pub(super) fn escape_html(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            '&' => "&amp;".to_owned(),
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\'' => "&#39;".to_owned(),
            _ => character.to_string(),
        })
        .collect()
}
