//! The local web server: reads requests from this computer and writes answers.
use super::*;

pub(super) const MAX_REQUEST_BYTES: usize = 1024 * 1024;

/// The common HTTP runtime owns transport and request checks. Platform effects
/// remain behind the command channel and are never reported as successful here.
pub struct WebServer {
    listener: TcpListener,
    state: Arc<RwLock<State>>,
    commands: mpsc::Sender<Command>,
    csrf_token: String,
    page_key: Option<String>,
}

/// On a phone any application can open a local address. Where a key is set,
/// only the one that knows it gets an answer.
pub(super) fn key_fits(key: Option<&str>, cookies: Option<&str>) -> bool {
    key.is_none_or(|key| {
        cookies.is_some_and(|cookies| {
            cookies
                .split(';')
                .any(|cookie| cookie.trim().strip_prefix("bez_key=") == Some(key))
        })
    })
}

#[test]
fn only_the_application_gets_the_page_of_a_phone() {
    assert!(key_fits(None, None));
    assert!(key_fits(Some("abc"), Some("theme=dark; bez_key=abc")));
    for foreign in [
        None,
        Some("bez_key=ab"),
        Some("bez_key=abcd"),
        Some("other=abc"),
    ] {
        assert!(!key_fits(Some("abc"), foreign), "{foreign:?}");
    }
}

impl WebServer {
    pub async fn bind(
        address: impl tokio::net::ToSocketAddrs,
        state: Arc<RwLock<State>>,
        commands: mpsc::Sender<Command>,
        csrf_token: impl Into<String>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            listener: TcpListener::bind(address).await?,
            state,
            commands,
            csrf_token: csrf_token.into(),
            page_key: std::env::var("BEZ_PAGE_KEY")
                .ok()
                .filter(|key| !key.is_empty()),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn run(self, mut shutdown: oneshot::Receiver<()>) -> std::io::Result<()> {
        let background = if self.local_addr()?.port() == DEFAULT_WEB_PORT {
            Some(tokio::spawn(scheduler::run(
                Arc::clone(&self.state),
                self.csrf_token.clone(),
            )))
        } else {
            None
        };
        let fresh_sources = (self.local_addr()?.port() == DEFAULT_WEB_PORT)
            .then(|| tokio::spawn(sources::keep_fresh()));
        let support_worker = if self.local_addr()?.port() == DEFAULT_WEB_PORT {
            Some(tokio::spawn(support::run(
                Arc::clone(&self.state),
                self.csrf_token.clone(),
            )))
        } else {
            None
        };
        let result = loop {
            tokio::select! {
                result = self.listener.accept() => {
                    let (stream, _) = match result {
                        Ok(connection) => connection,
                        Err(error) => break Err(error),
                    };
                    let state = Arc::clone(&self.state);
                    let commands = self.commands.clone();
                    let csrf_token = self.csrf_token.clone();
                    let page_key = self.page_key.clone();
                    tokio::spawn(async move {
                        let _ = handle_connection(
                            stream, state, commands, &csrf_token, page_key.as_deref(),
                        )
                        .await;
                    });
                }
                _ = &mut shutdown => break Ok(()),
            }
        };
        if let Some(background) = background {
            background.abort();
            let _ = background.await;
        }
        if let Some(worker) = fresh_sources {
            worker.abort();
            let _ = worker.await;
        }
        if let Some(worker) = support_worker {
            worker.abort();
            let _ = worker.await;
        }
        result
    }
}

pub(super) async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<RwLock<State>>,
    commands: mpsc::Sender<Command>,
    csrf_token: &str,
    page_key: Option<&str>,
) -> std::io::Result<()> {
    let request = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        read_http_request(&mut stream),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP request timed out"))??;
    let response = match request {
        Ok(request) if !key_fits(page_key, request.cookies.as_deref()) => WebResponse::new(
            StatusCode::Forbidden,
            ContentType::Json,
            "{\"code\":\"foreign_program\",\"error\":\"Страница BezVPN открывается только в приложении\"}",
        ),
        Ok(request) => handle_http_request(request, state, commands, csrf_token).await,
        Err(error) => render_error(&error),
    };
    write_http_response(&mut stream, response).await
}

#[derive(Debug)]
pub(super) struct RawHttpRequest {
    pub(super) local_port: u16,
    pub(super) method: HttpMethod,
    pub(super) target: String,
    pub(super) host: String,
    pub(super) origin: Option<String>,
    pub(super) csrf_token: Option<String>,
    pub(super) bez_csrf: Option<String>,
    pub(super) cookies: Option<String>,
    pub(super) body: Vec<u8>,
}

pub(super) async fn read_http_request(
    stream: &mut TcpStream,
) -> std::io::Result<Result<RawHttpRequest, WebError>> {
    let mut buffer = Vec::with_capacity(4096);
    let header_end = loop {
        let mut chunk = [0_u8; 4096];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(Err(WebError::InvalidTarget));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_REQUEST_BYTES {
            return Ok(Err(WebError::BodyTooLarge));
        }
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let header_text = std::str::from_utf8(&buffer[..header_end - 4])
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid headers"))?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut request_parts = request_line.split_whitespace();
    let method = match request_parts.next() {
        Some("GET") => HttpMethod::Get,
        Some("POST") => HttpMethod::Post,
        _ => HttpMethod::Unsupported,
    };
    let target = request_parts.next().unwrap_or_default().to_owned();
    let mut host = None;
    let mut origin = None;
    let mut csrf_token = None;
    let mut bez_csrf = None;
    let mut cookies = None;
    let mut content_length = 0_usize;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "host" => host = Some(value.trim().to_owned()),
            "origin" => origin = Some(value.trim().to_owned()),
            "x-csrf-token" => csrf_token = Some(value.trim().to_owned()),
            "x-bez-csrf" => bez_csrf = Some(value.trim().to_owned()),
            "cookie" => cookies = Some(value.trim().to_owned()),
            "content-length" => {
                content_length = value.trim().parse().map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid content length")
                })?;
            }
            _ => {}
        }
    }
    if content_length > MAX_REQUEST_BYTES {
        return Ok(Err(WebError::BodyTooLarge));
    }
    while buffer.len() < header_end + content_length {
        let mut chunk = [0_u8; 4096];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(Err(WebError::InvalidTarget));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let host = host.unwrap_or_default();
    Ok(Ok(RawHttpRequest {
        local_port: stream.local_addr()?.port(),
        method,
        target,
        host,
        origin,
        csrf_token,
        bez_csrf,
        cookies,
        body: buffer[header_end..header_end + content_length].to_vec(),
    }))
}

pub(super) fn request_path(target: &str) -> &str {
    target.split_once('?').map_or(target, |(path, _)| path)
}

pub(super) fn is_v1_path(target: &str) -> bool {
    request_path(target).starts_with("/api/v1/")
}

pub(super) fn v1_host_allowed(host: &str, port: u16) -> bool {
    host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}")
}

pub(super) fn v1_origin_allowed(origin: Option<&str>, port: u16) -> bool {
    origin.is_none()
        || origin.is_some_and(|origin| {
            origin == format!("http://127.0.0.1:{port}")
                || origin == format!("http://localhost:{port}")
        })
}

pub(super) async fn write_http_response(
    stream: &mut TcpStream,
    response: WebResponse,
) -> std::io::Result<()> {
    let cache = if response.no_store {
        "no-store"
    } else {
        "no-cache"
    };
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: {}\r\nConnection: close\r\n\r\n",
        response.status.number(), response.content_type.value(), response.body.len(), cache
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(response.body.as_bytes()).await
}
