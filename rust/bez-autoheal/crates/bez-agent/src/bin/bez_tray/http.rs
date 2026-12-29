#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
//! Bounded loopback-only transport for the native tray. Startup only reads state.
use bez_platform::ui::tray::DesktopTraySnapshot;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const MAX_RESPONSE: usize = 2 * 1024 * 1024;
const MAX_HEADER: usize = 32 * 1024;

#[derive(Clone, Copy)]
pub struct Client {
    port: u16,
}

pub enum ActionOutcome {
    Complete(String),
    Confirmation {
        payload: Value,
        message: String,
        confirmation: String,
    },
}

impl Client {
    pub fn from_environment() -> Result<Self, String> {
        let port = match std::env::var("BEZ_WEB_PORT") {
            Ok(value) => value
                .parse::<u16>()
                .ok()
                .filter(|port| *port > 0)
                .ok_or("Некорректный локальный порт BezVPN")?,
            Err(_) => 28110,
        };
        Ok(Self { port })
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn snapshot(&self) -> Result<DesktopTraySnapshot, String> {
        self.observe(false)
    }

    pub fn observe(&self, probing: bool) -> Result<DesktopTraySnapshot, String> {
        let (status, mut body) =
            self.request("GET", "/api/v1/state", None, None, Duration::from_secs(8))?;
        if status != 200 {
            return Err(response_error(status, &body));
        }
        // REMOVE_AFTER(2027-12-31): 1.4 only reports progress on the diagnostics page.
        if probing && body.get("diagnosticProgress").is_none() && body.is_object() {
            if let Ok((200, progress)) = self.request(
                "GET",
                "/api/diagnostics",
                None,
                None,
                Duration::from_secs(2),
            ) {
                body["diagnosticProgress"] = progress;
            }
        }
        Self::menu_snapshot(body)
    }

    fn menu_snapshot(mut body: Value) -> Result<DesktopTraySnapshot, String> {
        let endpoint = body
            .get_mut("endpoint")
            .map(Value::take)
            .unwrap_or_default();
        let progress = body
            .get_mut("diagnosticProgress")
            .map(Value::take)
            .unwrap_or_default();
        let decisions = body
            .pointer_mut("/autoHeal/state/decisions")
            .map(Value::take)
            .unwrap_or_default();
        let detail = body["autoHeal"]["state"]["detail"]
            .as_str()
            .map(display_text);
        let mut snapshot = DesktopTraySnapshot::from_value(body)?;
        if let Some(menu) = snapshot.menu.iter_mut().find(|node| node.id == "endpoint") {
            let candidates = endpoint["candidates"]
                .as_array()
                .map_or(&[][..], Vec::as_slice);
            let manual = candidates
                .iter()
                .any(|c| c["id"].is_string() && c["id"] == endpoint["selected"]);
            let proposal = candidates
                .iter()
                .filter(|c| c["reachable"] == true && c["eligible"] != false)
                .filter_map(|c| Some((c["latencyMs"].as_u64()?, c["label"].as_str()?)))
                .min();
            let reason = if manual {
                "Выход закреплён вручную. Для смены включите Авто".to_owned()
            } else {
                detail
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "Авто учитывает правила групп и доступность".into())
            };
            let explanation = match proposal {
                Some((ms, name)) if !manual => format!(
                    "Предложение по задержке: {} · {ms} мс. Это не подтверждение выбранного маршрута. {reason}",
                    display_text(name)
                ),
                _ => reason,
            };
            for row in &mut menu.children {
                let Some(payload) = &row.payload else {
                    continue;
                };
                match payload["action"].as_str() {
                    Some("endpoint") => {
                        let Some(candidate) =
                            candidates.iter().find(|c| c["id"] == payload["value"])
                        else {
                            continue;
                        };
                        if manual {
                            row.checked = payload["value"] == endpoint["selected"];
                        }
                        let result = match candidate["reachable"].as_bool() {
                            Some(false) => "нет ответа".into(),
                            Some(true) => candidate["latencyMs"]
                                .as_u64()
                                .map_or_else(|| "доступен".into(), |ms| format!("{ms} мс")),
                            None => "нет замера".into(),
                        };
                        row.label = format!("{} · {result}", row.label);
                    }
                    Some(action) if manual && action.starts_with("endpoint-auto-") => {
                        row.checked = false
                    }
                    _ => {}
                }
            }
            if snapshot.connection != "off" {
                let mut why = status_row("probe-choice", explanation);
                if !manual {
                    why.children = decisions
                        .as_object()
                        .into_iter()
                        .flatten()
                        .take(32)
                        .enumerate()
                        .filter_map(|(index, (group, item))| {
                            let reason = item["qualityReason"]
                                .as_str()
                                .or_else(|| item["reason"].as_str())?;
                            let route = item["candidate"].as_str()?;
                            if item["active"].as_str() == Some(route) {
                                return None;
                            }
                            let name = candidates
                                .iter()
                                .find(|candidate| candidate["id"] == route)
                                .and_then(|c| c["label"].as_str())
                                .map(display_text)
                                .unwrap_or_else(|| "другой сервер".into());
                            let group = match group.to_ascii_lowercase().as_str() {
                                "ai" | "claude" | "openai" => "ИИ и Claude",
                                "video" => "Видео",
                                "default" | "other" => "Остальное",
                                _ => "Группа маршрутов",
                            };
                            Some(status_row(
                                &format!("probe-reason-{index}"),
                                display_text(&format!("{group} · предложение: {name}: {reason}")),
                            ))
                        })
                        .collect();
                    if !why.children.is_empty() {
                        why.kind = "submenu".into();
                        why.enabled = true;
                        why.label =
                            format!("Предложения Авто (не активные выходы) · {}", why.label);
                    }
                }
                snapshot.menu.push(why);
                if let (Some(done), Some(total)) =
                    (progress["done"].as_u64(), progress["total"].as_u64())
                {
                    if progress["running"] == true {
                        let phase = if progress["phase"] == "throughput" {
                            "Замер скорости"
                        } else if progress["source"] == "background" {
                            "Фоновая проверка"
                        } else {
                            "Проверка выходов"
                        };
                        snapshot.menu.push(status_row(
                            "probe-progress",
                            format!("{phase} · {done} из {total}"),
                        ));
                    }
                }
            }
        }
        Ok(snapshot)
    }

    fn session(&self) -> Result<String, String> {
        let (status, body) =
            self.request("GET", "/api/v1/session", None, None, Duration::from_secs(5))?;
        if status != 200 {
            return Err(response_error(status, &body));
        }
        body.get("csrfToken")
            .and_then(Value::as_str)
            .filter(|token| {
                !token.is_empty()
                    && token.len() <= 4096
                    && token.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
            })
            .map(str::to_owned)
            .ok_or_else(|| "Локальная сессия BezVPN недоступна".into())
    }

    /// Called only after an explicit menu action. A CSRF mismatch is safe to
    /// retry once because the server rejected the request before dispatch.
    pub fn action(&self, payload: Value) -> Result<ActionOutcome, String> {
        let smart = payload["action"] == "check-smart";
        let empty = json!({});
        let mut result = None;
        for attempt in 0..2 {
            let csrf = self.session()?;
            let response = self.request(
                "POST",
                if smart {
                    "/api/auto-heal/run"
                } else {
                    "/api/v1/actions"
                },
                Some(if smart { &empty } else { &payload }),
                Some(&csrf),
                Duration::from_secs(180),
            )?;
            let mismatch = response.0 == 403
                && response.1.get("code").and_then(Value::as_str) == Some("csrf_mismatch");
            if mismatch && attempt == 0 {
                continue;
            }
            result = Some(response);
            break;
        }
        let (status, body) = result.ok_or("Локальная сессия BezVPN изменилась")?;
        Self::outcome(payload, status, body)
    }

    fn outcome(payload: Value, status: u16, body: Value) -> Result<ActionOutcome, String> {
        // The running round already publishes to the same state we poll.
        if status == 409 && payload["action"] == "check" && body["code"] == "diagnostics_busy" {
            return Ok(ActionOutcome::Complete("Проверка уже выполняется".into()));
        }
        if status == 409
            && body.get("code").and_then(Value::as_str) == Some("confirmation_required")
        {
            let confirmation = body
                .get("confirmation")
                .and_then(Value::as_str)
                .filter(|value| {
                    !value.is_empty()
                        && value.len() <= 80
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                })
                .ok_or("Некорректное подтверждение BezVPN")?
                .to_owned();
            return Ok(ActionOutcome::Confirmation {
                payload,
                message: response_error(status, &body),
                confirmation,
            });
        }
        if !(200..300).contains(&status) {
            return Err(response_error(status, &body));
        }
        let message = if status == 202 {
            "Действие запущено; состояние обновляется".to_owned()
        } else {
            body.get("message")
                .and_then(Value::as_str)
                .map(display_text)
                .unwrap_or_else(|| "Действие выполнено".into())
        };
        Ok(ActionOutcome::Complete(message))
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        payload: Option<&Value>,
        csrf: Option<&str>,
        timeout: Duration,
    ) -> Result<(u16, Value), String> {
        if csrf.is_some_and(|value| {
            value.is_empty() || value.bytes().any(|byte| !(0x21..=0x7e).contains(&byte))
        }) {
            return Err("Некорректная локальная сессия".into());
        }
        let mut stream = TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)),
            Duration::from_millis(750),
        )
        .map_err(|_| "Локальный API BezVPN недоступен".to_owned())?;
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .map_err(|error| error.to_string())?;
        let body = payload.map(Value::to_string).unwrap_or_default();
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nAccept: application/json\r\n",
            self.port
        );
        if let Some(csrf) = csrf {
            request.push_str(&format!(
                "Origin: {}\r\nX-Bez-CSRF: {csrf}\r\nContent-Type: application/json\r\n",
                self.url()
            ));
        }
        request.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        request.push_str(&body);
        stream
            .write_all(request.as_bytes())
            .map_err(|_| "Не удалось передать запрос BezVPN".to_owned())?;
        let deadline = Instant::now() + timeout;
        let mut response = Vec::new();
        let mut expected = None;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or("Локальный API BezVPN не ответил вовремя")?;
            stream
                .set_read_timeout(Some(remaining))
                .map_err(|error| error.to_string())?;
            let mut chunk = [0u8; 8192];
            let count = stream
                .read(&mut chunk)
                .map_err(|_| "Локальный API BezVPN не ответил вовремя".to_owned())?;
            if count == 0 {
                break;
            }
            response.extend_from_slice(&chunk[..count]);
            if response.len() > MAX_RESPONSE {
                return Err("Ответ BezVPN превышает допустимый размер".into());
            }
            if expected.is_none() {
                if let Some(offset) = header_end(&response) {
                    if offset > MAX_HEADER {
                        return Err("Заголовок ответа BezVPN слишком большой".into());
                    }
                    expected =
                        content_length(&response[..offset])?.map(|length| offset + 4 + length);
                    if expected.is_some_and(|size| size > MAX_RESPONSE) {
                        return Err("Ответ BezVPN превышает допустимый размер".into());
                    }
                } else if response.len() > MAX_HEADER {
                    return Err("Заголовок ответа BezVPN слишком большой".into());
                }
            }
            if expected.is_some_and(|size| response.len() >= size) {
                break;
            }
        }
        let offset = header_end(&response).ok_or("Неполный HTTP-ответ BezVPN")?;
        let headers = std::str::from_utf8(&response[..offset])
            .map_err(|_| "Некорректный HTTP-ответ BezVPN")?;
        let status = headers
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|status| (100..600).contains(status))
            .ok_or("Некорректный HTTP-статус BezVPN")?;
        let expected = content_length(&response[..offset])?
            .map(|length| offset + 4 + length)
            .unwrap_or(response.len());
        if response.len() != expected {
            return Err("Неполный HTTP-ответ BezVPN".into());
        }
        let value = serde_json::from_slice(&response[offset + 4..])
            .map_err(|_| format!("BezVPN вернул некорректный JSON (HTTP {status})"))?;
        Ok((status, value))
    }
}

fn status_row(id: &str, label: String) -> bez_platform::ui::tray::DesktopMenuNode {
    bez_platform::ui::tray::DesktopMenuNode {
        id: id.into(),
        kind: "status".into(),
        label: label.chars().take(180).collect(),
        enabled: false,
        checked: false,
        payload: None,
        local: None,
        children: vec![],
    }
}

fn header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn content_length(headers: &[u8]) -> Result<Option<usize>, String> {
    let headers = std::str::from_utf8(headers).map_err(|_| "Некорректный HTTP-заголовок")?;
    let mut length = None;
    for line in headers.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            return Err("Некорректный HTTP-заголовок".into());
        };
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("Неподдерживаемый формат локального HTTP-ответа".into());
        }
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = value
                .trim()
                .parse::<usize>()
                .map_err(|_| "Некорректная длина HTTP-ответа")?;
            if length.replace(parsed).is_some() {
                return Err("Повторная длина HTTP-ответа".into());
            }
        }
    }
    Ok(length)
}

/// Poll fast while a change runs, so its stages show as they happen.
pub fn poll_interval(action_running: bool) -> std::time::Duration {
    std::time::Duration::from_millis(if action_running { 800 } else { 5_000 })
}

pub fn display_text(value: &str) -> String {
    value
        .chars()
        .take(600)
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn response_error(status: u16, body: &Value) -> String {
    body.get("error")
        .and_then(Value::as_str)
        .map(display_text)
        .unwrap_or_else(|| format!("Действие BezVPN завершилось с HTTP {status}"))
}

pub fn confirmed_payload(mut payload: Value, confirmation: &str) -> Value {
    payload["confirmation"] = json!(confirmation);
    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn serve_once(body: Value, assertion: impl FnOnce(&str) + Send + 'static) -> Client {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            while header_end(&request).is_none() {
                let mut chunk = [0u8; 1024];
                let count = stream.read(&mut chunk).unwrap();
                assert!(count > 0);
                request.extend_from_slice(&chunk[..count]);
            }
            assertion(std::str::from_utf8(&request).unwrap());
            let body = body.to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        Client { port }
    }

    #[test]
    fn auto_marks_lowest_ping_and_non_active_group_choice_as_proposals() {
        let s=Client::menu_snapshot(json!({
            "schema":"bez.desktop.state.v1","contractVersion":1,"clientVersion":"1.5.0",
            "connection":"global","statusLabel":"Smart","connectionStatus":"OK",
            "endpoint":{"selected":"auto","candidates":[
                {"id":"us","label":"USA","reachable":true,"latencyMs":123},
                {"id":"de","label":"Germany","reachable":true,"eligible":false,"latencyMs":10}]},
            "autoHeal":{"state":{"decisions":{"AI":{"candidate":"us","reason":"Жду повторной проверки"}}}},
            "menu":[{"id":"endpoint","kind":"submenu","label":"Exit"}]
        })).unwrap();
        let why = s.menu.iter().find(|row| row.id == "probe-choice").unwrap();
        assert!(why.label.contains("Предложение по задержке: USA · 123"));
        assert!(why.label.contains("не подтверждение выбранного маршрута"));
        assert!(why.children.iter().any(|row| row
            .label
            .contains("ИИ и Claude · предложение: USA: Жду повторной проверки")));
        assert!(why
            .label
            .starts_with("Предложения Авто (не активные выходы)"));
    }

    #[test]
    fn an_existing_probe_round_satisfies_only_a_check_request() {
        let busy = json!({"code":"diagnostics_busy","error":"Проверка уже выполняется"});
        assert!(Client::outcome(json!({"action":"check"}), 409, busy.clone()).is_ok());
        assert!(Client::outcome(json!({"action":"endpoint"}), 409, busy).is_err());
        assert!(Client::outcome(json!({"action":"check"}), 409, json!({"code":"other"})).is_err());
    }

    #[test]
    fn manual_exit_has_one_tick_and_last_probe_result() {
        let client = serve_once(
            json!({
                "schema":"bez.desktop.state.v1","contractVersion":1,"clientVersion":"1.4.4",
                "connection":"local","statusLabel":"Smart","connectionStatus":"Local",
                "diagnosticProgress":{"running":true,"done":2,"total":5},"endpoint":{"selected":"us","candidates":[{"id":"us","reachable":true,"latencyMs":123},{"id":"de","reachable":false}]},
                "menu":[{"id":"endpoint","kind":"submenu","label":"Exit","children":[
                    {"id":"auto-ping","label":"Auto","kind":"action","checked":true,"payload":{"action":"endpoint-auto-ping"}},
                    {"id":"endpoint-item:us","label":"US","kind":"action","checked":true,"payload":{"action":"endpoint","value":"us"}},
                    {"id":"endpoint-item:de","label":"DE","kind":"action","payload":{"action":"endpoint","value":"de"}}
                ]}]
            }),
            |_| {},
        );
        let snapshot = client.snapshot().unwrap();
        assert!(snapshot
            .menu
            .iter()
            .any(|n| n.id == "probe-choice" && n.label.contains("вручную")));
        assert!(snapshot
            .menu
            .iter()
            .any(|n| n.id == "probe-progress" && n.label.contains("2 из 5")));
        let rows = &snapshot.menu[0].children;
        assert!(!rows[0].checked && rows[1].checked);
        assert_eq!(rows[1].label, "US · 123 мс");
        assert_eq!(rows[2].label, "DE · нет ответа");
    }

    #[test]
    fn reading_tray_snapshot_never_starts_or_mutates_runtime() {
        let client = serve_once(
            json!({
                "schema":"bez.desktop.state.v1","contractVersion":1,"clientVersion":"1.3.3",
                "connection":"off","statusLabel":"BezVPN: выключено","connectionStatus":"Без подключения","menu":[]
            }),
            |request| {
                assert!(request.starts_with("GET /api/v1/state HTTP/1.1\r\n"));
                assert!(!request.contains("POST"));
                assert!(!request.contains("X-Bez-CSRF"));
            },
        );
        assert_eq!(client.snapshot().unwrap().button_title(), "BezVPN · Off");
    }

    #[test]
    fn rejects_conflicting_or_unbounded_response_lengths() {
        assert!(
            content_length(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4").is_err()
        );
        assert!(content_length(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked").is_err());
        assert!(content_length(b"HTTP/1.1 200 OK\r\nContent-Length: -1").is_err());
    }

    #[test]
    fn confirmation_requires_explicit_payload_construction() {
        let payload = json!({"action":"profile","value":"full"});
        let confirmed = confirmed_payload(payload.clone(), "profile-cache");
        assert!(payload.get("confirmation").is_none());
        assert_eq!(confirmed["confirmation"], "profile-cache");
        assert_eq!(confirmed["value"], "full");
    }
}
