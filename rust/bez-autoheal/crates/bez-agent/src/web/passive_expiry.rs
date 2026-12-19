//! Under an exact natural STOP this narrow loopback UI never loads ordinary
//! HTTP commands, runtime state, mutation workers, or scheduler tasks.
use super::{ContentType, HttpMethod, StatusCode, WebResponse};
#[cfg(target_os = "macos")]
use {
    super::{read_http_request, write_http_response},
    std::time::Duration,
    tokio::net::TcpListener,
};

fn response(method: HttpMethod, target: &str, host: &str, port: u16) -> WebResponse {
    if host != format!("127.0.0.1:{port}") && host != format!("localhost:{port}") {
        return WebResponse::new(StatusCode::Forbidden, ContentType::Json, "{}");
    }
    if method != HttpMethod::Get {
        return WebResponse::new(StatusCode::MethodNotAllowed, ContentType::Json, "{}");
    }
    match target {
        "/" => WebResponse::new(StatusCode::Ok, ContentType::Html,
            "<!doctype html><meta charset=utf-8><title>BezVPN</title><p>BezVPN на паузе после отката.</p>"),
        "/api/v1/state" => WebResponse::new(StatusCode::Ok, ContentType::Json, serde_json::json!({
            "schema":"bez.desktop.state.v1", "contractVersion":1, "clientVersion":env!("BEZ_RELEASE_VERSION"),
            "connection":"off", "connectionStatus":"off", "statusLabel":"BezVPN на паузе после отката", "menu":[]
        }).to_string()),
        _ => WebResponse::new(StatusCode::NotFound, ContentType::Json, "{}"),
    }
}

#[cfg(target_os = "macos")]
pub(crate) async fn serve(port: u16, stop_still_matches: impl Fn() -> bool) -> std::io::Result<()> {
    if !stop_still_matches() {
        return Err(std::io::Error::other(
            "exact expiry STOP is no longer present",
        ));
    }
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let port = listener.local_addr()?.port();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        if !stop_still_matches() {
            return Ok(());
        }
        tokio::select! {
            _=tick.tick()=>(),
            _=tokio::signal::ctrl_c()=>return Ok(()),
            connection=listener.accept()=>{
                let (mut stream,_)=connection?;
                let _ = tokio::time::timeout(Duration::from_secs(1),async {
                    let request=read_http_request(&mut stream).await?;
                    if !stop_still_matches(){return Ok::<_,std::io::Error>(());}
                    let reply=match request {
                        Ok(request) if request.body.is_empty()=>response(request.method,&request.target,&request.host,port),
                        _=>WebResponse::new(StatusCode::BadRequest,ContentType::Json,"{}"),
                    };
                    write_http_response(&mut stream,reply).await
                }).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_passive_interface_is_tray_compatible_and_has_no_actions() {
        let reply = response(HttpMethod::Get, "/api/v1/state", "127.0.0.1:28110", 28110);
        let state = bez_platform::ui::tray::DesktopTraySnapshot::from_value(
            serde_json::from_str(&reply.body).unwrap(),
        )
        .unwrap();
        assert_eq!(state.connection, "off");
        assert!(state.menu.is_empty());
        assert_eq!(
            response(
                HttpMethod::Post,
                "/api/v1/actions",
                "127.0.0.1:28110",
                28110
            )
            .status,
            StatusCode::MethodNotAllowed
        );
        assert_eq!(
            response(HttpMethod::Get, "/api/v1/session", "127.0.0.1:28110", 28110).status,
            StatusCode::NotFound
        );
        assert_eq!(
            response(
                HttpMethod::Get,
                "/api/v1/state",
                "other.example:28110",
                28110
            )
            .status,
            StatusCode::Forbidden
        );
    }
}
