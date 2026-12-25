use super::*;
#[cfg(feature = "native-install-grants")]
#[path = "account_composed.rs"]
mod composed;
use bez_panel_server::{
    account_pages_http::{
        mount_account_pages, AccountPageSnapshot, AccountPageSource, AccountPageUnavailable,
    },
    presentation::{AccountDnsView, AccountPageView, AccountSubscription, AuthorizedAccountView},
    session_sqlx::SqlxSessionStore,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

struct Snapshot {
    label: String,
    subscription: String,
    dns_enabled: bool,
}

impl AccountPageSnapshot for Snapshot {
    fn with_view<T>(
        &self,
        consume: impl FnOnce(AuthorizedAccountView<'_>) -> T,
    ) -> Result<T, AccountPageUnavailable> {
        Ok(consume(AuthorizedAccountView {
            account: AccountPageView {
                display_name: &self.label,
                slots: &[],
            },
            dns: if self.dns_enabled {
                AccountDnsView::EnabledWithoutProfile
            } else {
                AccountDnsView::Disabled
            },
            subscription: AccountSubscription::parse(&self.subscription, None)
                .map_err(|_| AccountPageUnavailable)?,
            desktop: None,
        }))
    }
}

/// Synthetic approved account projection. Only the authenticated account ID
/// enrolls a record; never accept an account selector from request parameters.
#[derive(Clone)]
struct FixtureSnapshots(PgPool);

impl AccountPageSource for FixtureSnapshots {
    type Snapshot = Snapshot;

    async fn load_account(
        &self,
        account_id: &str,
    ) -> Result<Option<Snapshot>, AccountPageUnavailable> {
        let row: Option<(String, String, bool)> = sqlx::query_as(
            "select label, subscription, dns_enabled from approved_account_snapshot where account_id::text=$1",
        )
        .bind(account_id)
        .fetch_optional(&self.0)
        .await
        .map_err(|_| AccountPageUnavailable)?;
        Ok(row.map(|(label, subscription, dns_enabled)| Snapshot {
            label,
            subscription,
            dns_enabled,
        }))
    }
}

struct Response {
    status: u16,
    headers: header::HeaderMap,
    body: String,
}

async fn send(
    address: std::net::SocketAddr,
    method: &str,
    path: &str,
    accept: &str,
    cookie: Option<&str>,
    body: &str,
) -> Response {
    let mut socket = TcpStream::connect(address).await.unwrap();
    let cookie = cookie.map_or(String::new(), |value| format!("Cookie: {value}\r\n"));
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAccept: {accept}\r\n{cookie}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    );
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), socket.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let received = String::from_utf8(raw).unwrap();
    let (head, body) = received.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = header::HeaderMap::new();
    for line in lines {
        let (name, value) = line.split_once(':').unwrap();
        headers.append(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.trim().parse().unwrap(),
        );
    }
    Response {
        status,
        headers,
        body: body.to_owned(),
    }
}

struct RunningTask(tokio::task::JoinHandle<()>);
impl Drop for RunningTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) async fn qualify(
    owner: &PgPool,
    actor: &PgPool,
    socket: &Path,
    user_password: &str,
    admin_session: &str,
) {
    for statement in [
        "create role fixture_account_reader login noinherit",
        "create table approved_account_snapshot(account_id bigint primary key, label text not null, subscription text not null, dns_enabled boolean not null)",
        "grant usage on schema public to fixture_account_reader",
        "grant select(id,role,enabled) on accounts to fixture_account_reader",
        "grant select(id,account_id,expires_at) on sessions to fixture_account_reader",
        "grant select(account_id,label,subscription,dns_enabled) on approved_account_snapshot to fixture_account_reader",
        "insert into approved_account_snapshot values(1,'Fixture & Customer','https://panel.example.test/sub/customer-fixture/plain',true),(2,'Different fixture account','https://panel.example.test/sub/other-fixture/plain',false)",
        "insert into accounts(id,login,role,enabled,password_hash) select 4,'missing-client','user',true,password_hash from accounts where id=1",
        "insert into sessions values ('account-expired',1,now()-interval '1 minute'),('account-disabled',3,now()+interval '1 hour'),('account-no-client',4,now()+interval '1 hour')",
    ] {
        sqlx::query(statement).execute(owner).await.unwrap();
    }
    let reader = pool(socket, "fixture_account_reader").await;
    let privileges: (bool, bool, bool) = sqlx::query_as(
        "select has_table_privilege('sessions','INSERT'),has_table_privilege('sessions','DELETE'),has_column_privilege('accounts','password_hash','SELECT')",
    ).fetch_one(&reader).await.unwrap();
    assert_eq!(privileges, (false, false, false));

    let app = mount_scoped_session_login(Router::new(), actor.clone())
        .await
        .unwrap();
    let app = mount_account_pages(
        app,
        SqlxSessionStore::from_pool(reader.clone()),
        FixtureSnapshots(reader.clone()),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let running = RunningTask(tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap()
    }));

    let login = send(address, "GET", "/login", "text/html", None, "").await;
    assert_eq!(login.status, 200);
    assert_eq!(
        login.body,
        bez_panel_server::presentation::login_page(
            bez_panel_server::presentation::LoginKind::User,
            None
        )
    );
    let login_required = send(address, "GET", "/account", "text/html", None, "").await;
    assert_eq!(login_required.status, 302);
    assert_eq!(login_required.headers[header::LOCATION], "/login");
    for invalid in [
        format!("vpn_panel_sid={admin_session}"),
        "vpn_panel_sid=account-expired".to_owned(),
        "vpn_panel_sid=account-disabled".to_owned(),
    ] {
        let denied = send(
            address,
            "GET",
            "/account",
            "application/json",
            Some(&invalid),
            "",
        )
        .await;
        assert_eq!(denied.status, 401);
        assert_eq!(denied.body, r#"{"error":"unauthorized"}"#);
    }
    let missing = send(
        address,
        "GET",
        "/account",
        "text/html",
        Some("vpn_panel_sid=account-no-client"),
        "",
    )
    .await;
    assert_eq!(missing.status, 404);
    assert_eq!(missing.body, "vpn client not found");

    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("login", "customer")
        .append_pair("password", user_password)
        .finish();
    let admitted = send(address, "POST", "/api/user/login", "text/html", None, &form).await;
    assert_eq!(admitted.status, 302);
    assert_eq!(admitted.headers[header::LOCATION], "/account");
    let cookie = admitted.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let account = send(
        address,
        "GET",
        "/account?account_id=2",
        "text/html",
        Some(cookie),
        "",
    )
    .await;
    assert_eq!(account.status, 200);
    assert!(account.body.contains("Fixture &amp; Customer"));
    assert!(account
        .body
        .contains("https://panel.example.test/sub/customer-fixture/plain"));
    assert!(!account.body.contains("Different fixture account"));
    assert!(!account.body.contains("other-fixture"));
    let visit_login = send(address, "GET", "/login", "text/html", Some(cookie), "").await;
    assert_eq!(visit_login.status, 302);
    assert_eq!(visit_login.headers[header::LOCATION], "/account");

    sqlx::query("drop table approved_account_snapshot")
        .execute(owner)
        .await
        .unwrap();
    let error = send(address, "GET", "/account", "text/html", Some(cookie), "").await;
    assert_eq!(error.status, 500);
    assert!(!error.body.contains("approved_account_snapshot"));
    assert!(!error.body.contains("customer-fixture"));
    drop(running);
    reader.close().await;
    #[cfg(feature = "native-install-grants")]
    composed::qualify(owner, actor, socket, &form, admin_session).await;
}
