use axum::{
    extract::{FromRequest, Request, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Form, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use bez_panel_server::{
    operator::{self, Site},
    presentation::{login_page, LoginKind},
    session_admission::*,
};
use rand::{rngs::OsRng, RngCore};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
#[path = "accounts.rs"]
mod accounts;
#[path = "admin_deploy.rs"]
mod admin_deploy;
#[path = "bootstrap.rs"]
mod bootstrap;
#[path = "catalog.rs"]
mod catalog;
#[path = "cert.rs"]
mod cert;
#[path = "checks.rs"]
mod checks;
#[path = "converge.rs"]
pub(crate) mod converge;
#[path = "dashboard.rs"]
mod dashboard;
#[path = "deploy_cli.rs"]
pub(crate) mod deploy_cli;
#[path = "devices.rs"]
mod devices;
#[path = "dns.rs"]
pub(crate) mod dns;
mod dns_page;
mod edge_admin;
#[path = "engine_control.rs"]
mod engine_control;
mod engine_read;
#[path = "engine_upgrade.rs"]
mod engine_upgrade;
#[path = "gateway.rs"]
mod gateway;
#[path = "geo_auto.rs"]
mod geo_auto;
#[path = "happ_admin.rs"]
mod happ_admin;
#[path = "health.rs"]
mod health;
#[path = "probe.rs"]
mod probe;
pub(crate) mod reconcile_vps;
#[path = "router_desync.rs"]
pub(crate) mod router_desync;
#[path = "shared_policies.rs"]
mod shared_policies;
#[path = "subscriptions.rs"]
mod subscriptions;
#[path = "telemetry.rs"]
mod telemetry;
#[path = "test_plan.rs"]
pub(crate) mod test_plan;
#[path = "traffic_collect.rs"]
mod traffic_collect;
mod vps_io;
mod vps_page;
#[path = "vps_registry.rs"]
mod vps_registry;
#[path = "xray_generate.rs"]
mod xray_generate;

#[derive(Clone)]
struct Store {
    checks: checks::Jobs,
    probe: probe::Registry,
    base: Arc<str>,
    site: Arc<Site>,
    results: Arc<std::path::PathBuf>,
    mac_key: Option<Arc<str>>,
    policy: Arc<std::path::PathBuf>,
    db: PgPool,
    traffic: traffic_collect::Sources,
    health_key: Option<Arc<str>>,
    workers: Arc<Semaphore>,
}
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

#[path = "startup.rs"]
mod startup;

async fn telemetry_tables(db: &PgPool) -> Result<(), sqlx::Error> {
    let mut connection = db.acquire().await?;
    bez_panel_server::telemetry_migration::migrate_telemetry_schema(&mut connection).await
}
pub async fn configure(
    app: Router,
    url: &str,
    geo: std::path::PathBuf,
    base: String,
) -> std::io::Result<Router> {
    // Named in pg_stat_activity and in endpoint_scope_events.
    let options = url
        .parse::<sqlx::postgres::PgConnectOptions>()
        .map_err(|_| std::io::Error::other("panel database unavailable"))?
        .application_name("bez-panel-server");
    let db = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await
        .map_err(|_| std::io::Error::other("panel database unavailable"))?;
    let app = crate::runtime::configure(app, db.clone());
    let app = crate::releases::configure(app);
    let routes = Router::<Store>::new()
        .route("/login", get(page))
        .route("/api/admin/cert/sweb", post(cert::handle))
        .route("/admin", get(dashboard::home))
        .route(
            "/api/user/login",
            post(|state, request| login(state, request, Role::User)),
        )
        .route(
            "/api/admin/login",
            post(|state, request| login(state, request, Role::Admin)),
        )
        .route("/api/logout", post(logout))
        .route("/api/telemetry/vpn-tests/events", post(telemetry::ingest))
        .route(
            "/api/admin/endpoint-health",
            get(health::list).post(health::update),
        );
    let store = Store {
        checks: Default::default(),
        probe: Default::default(),
        base: Arc::from(base.as_str()),
        site: Arc::new(
            operator::load()
                .await?
                .as_ref()
                .map(operator::site)
                .unwrap_or_default(),
        ),
        results: Arc::new(
            std::env::var_os("BEZ_TEST_RESULTS_ROOT")
                .map(std::path::PathBuf::from)
                .unwrap_or(std::env::current_dir()?),
        ),
        mac_key: std::env::var("MACOS_CONFIG_TOKEN")
            .ok()
            .filter(|s| !s.is_empty())
            .map(Arc::from),
        policy: router_desync::policy_path(),
        db,
        traffic: traffic_collect::load().await,
        health_key: std::env::var("VPN_PANEL_HEALTH_API_KEY")
            .ok()
            .filter(|s| !s.is_empty())
            .map(Arc::from),
        workers: Arc::new(Semaphore::new(4)),
    };
    startup::initialize(&store).await?;
    traffic_collect::start(store.db.clone(), store.traffic.clone());
    if let Err(error) = telemetry_tables(&store.db).await {
        // Without them telemetry answers 503. Subscriptions do not need them.
        eprintln!("telemetry tables are not ready: {error}");
    }
    let sync = Router::new()
        .route("/api/internal/smart-dns/clients", get(dns::sync))
        .with_state(store.clone());
    if let Some(host) = std::env::var("VPN_PANEL_INTERNAL_SYNC_HOST")
        .ok()
        .filter(|s| !s.is_empty())
    {
        let port = std::env::var("VPN_PANEL_INTERNAL_SYNC_PORT").unwrap_or_else(|_| "30130".into());
        let addr = format!("{host}:{port}")
            .parse::<std::net::SocketAddrV4>()
            .map_err(|_| std::io::Error::other("invalid Smart DNS address"))?;
        if !(addr.ip().is_private() || addr.ip().is_loopback()) || addr.port() == 0 {
            return Err(std::io::Error::other(
                "expected LAN or loopback Smart DNS address",
            ));
        }
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let internal = sync.clone();
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, internal).await {
                eprintln!("Smart DNS listener stopped: {e}");
                std::process::exit(1);
            }
        });
    }
    dns::resume(&store).await?;
    let admin = accounts::routes()
        .merge(engine_upgrade::routes())
        .merge(vps_io::routes())
        .route("/api/admin/service-catalog/plan", get(catalog::preview))
        .route("/api/admin/service-catalog", post(catalog::edit))
        .route("/admin/tests", get(dashboard::tests))
        .route("/admin/network", get(dashboard::network::page))
        .route("/admin/vps", get(vps_page::page))
        .merge(admin_deploy::routes(admin_deploy::root()?))
        .route("/api/admin/endpoint-health/check", post(checks::start))
        .route(
            "/api/admin/endpoint-health/check/status",
            get(checks::status),
        )
        .route("/api/admin/endpoint-health/benchmark", post(checks::start))
        .route(
            "/api/admin/endpoint-health/benchmark/status",
            get(checks::status),
        )
        .route("/api/admin/probe/run", post(probe::run))
        .route("/api/admin/probe/status", get(probe::status))
        .route("/api/admin/probe/logs", get(probe::logs))
        .route("/api/admin/probe/results", get(probe::results))
        .route("/admin/users/:id", get(dashboard::detail))
        .merge(happ_admin::routes())
        .merge(vps_registry::routes())
        .merge(xray_generate::routes())
        .merge(engine_control::routes())
        .merge(router_desync::routes())
        .merge(edge_admin::routes())
        .route(
            "/api/admin/endpoint-health/targets/:id",
            axum::routing::patch(test_plan::set),
        )
        .route("/api/admin/geo-auto/status", get(geo_auto::read))
        .route("/admin/smart-dns", get(dns_page::page))
        .route("/admin/smart-dns/allowlist", get(gateway::page))
        .route("/api/admin/smart-dns/allowlist/add", post(gateway::update))
        .route(
            "/api/admin/smart-dns/allowlist/remove",
            post(gateway::update),
        )
        .route(
            "/admin/endpoints",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/admin/tests#current-endpoints")],
                )
            }),
        )
        .route(
            "/admin/xray-policy",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/admin/smart-dns#smart-dns-check")],
                )
            }),
        )
        .merge(devices::routes())
        .merge(engine_read::routes())
        .route("/api/admin/smart-dns/policy", post(dns::write))
        .route("/api/admin/smart-dns/apply", post(dns::write))
        .route("/api/admin/smart-dns/quick-vpn-route", post(dns::write))
        .route("/api/admin/smart-dns/check", get(dns::check))
        .route("/api/admin/smart-dns/delivery", get(dns::delivery))
        .route(
            "/api/admin/xray-policy",
            post(|| async {
                (
                    StatusCode::SEE_OTHER,
                    [(header::LOCATION, "/admin/smart-dns")],
                )
            }),
        )
        .route("/api/admin/vpn-tests/runs", get(telemetry::runs))
        .route(
            "/api/admin/vpn-tests/endpoints/:id/summary",
            get(telemetry::summary),
        )
        .route("/api/admin/vpn-tests/runs/:id", get(telemetry::events))
        .route(
            "/api/admin/vpn-tests/runs/:id/artifact",
            get(telemetry::artifact),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            store.clone(),
            accounts::admin,
        ));
    let app = subscriptions::configure(app, store.clone(), &base, geo.clone()).await?;
    let setup = bootstrap::routes(store.clone(), geo, base)?;
    Ok(app
        .merge(routes.merge(admin).with_state(store))
        .merge(sync)
        .merge(setup))
}

fn matches_password(password: &[u8], stored: Option<&str>) -> bool {
    let fields = stored
        .and_then(|s| s.strip_prefix("scrypt$"))
        .and_then(|s| s.split_once('$'))
        .filter(|(salt, key)| !salt.is_empty() && key.len() == 128);
    let (salt, key) = fields.unwrap_or(("00000000000000000000000000000000", ""));
    let mut actual = [0u8; 64];
    let Ok(params) = scrypt::Params::new(14, 8, 1, 64) else {
        return false;
    };
    if scrypt::scrypt(password, salt.as_bytes(), &params, &mut actual).is_err() {
        return false;
    }
    let mut expected = [0u8; 64];
    hex::decode_to_slice(key, &mut expected).is_ok() && bool::from(actual.ct_eq(&expected))
}

impl SessionIssuer for Store {
    type Error = StatusCode;
    async fn verify_for_role(
        &self,
        login: &str,
        password: &str,
        role: Role,
    ) -> Result<Option<SessionPrincipal>, StatusCode> {
        let permit = self
            .workers
            .clone()
            .try_acquire_owned()
            .map_err(|_| UNAVAILABLE)?;
        let name = match role {
            Role::Admin => "admin",
            Role::User => "user",
        };
        let row = sqlx::query_as::<_, (String, String)>(
            "SELECT id::text,password_hash FROM accounts WHERE login=$1 AND role=$2 AND enabled",
        )
        .bind(login)
        .bind(name)
        .fetch_optional(&self.db)
        .await
        .map_err(|_| UNAVAILABLE)?;
        let password = password.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let valid = matches_password(
                password.as_bytes(),
                row.as_ref().map(|(_, hash)| hash.as_str()),
            );
            row.filter(|_| valid)
                .map(|(account_id, _)| SessionPrincipal { account_id, role })
        })
        .await
        .map_err(|_| UNAVAILABLE)
    }
    fn new_session_token(&self, n: usize) -> Result<String, StatusCode> {
        let mut token = vec![0; n];
        OsRng.try_fill_bytes(&mut token).map_err(|_| UNAVAILABLE)?;
        Ok(URL_SAFE_NO_PAD.encode(token))
    }
    async fn insert_session(
        &self,
        id: SessionId<'_>,
        account: &str,
        ttl: u32,
    ) -> Result<(), StatusCode> {
        sqlx::query("INSERT INTO sessions(id,account_id,expires_at) VALUES($1,$2::text::bigint,now()+make_interval(secs=>$3))")
            .bind(id.as_parameter()).bind(account).bind(f64::from(ttl)).execute(&self.db).await.map_err(|_|UNAVAILABLE)?;
        Ok(())
    }
}

impl SessionStore for Store {
    type Error = StatusCode;
    async fn find_eligible(
        &self,
        id: SessionId<'_>,
    ) -> Result<Option<SessionPrincipal>, StatusCode> {
        let row=sqlx::query_as::<_,(String,String)>("SELECT a.id::text,a.role FROM sessions s JOIN accounts a ON a.id=s.account_id WHERE s.id=$1 AND s.expires_at>now() AND a.enabled")
            .bind(id.as_parameter()).fetch_optional(&self.db).await.map_err(|_|UNAVAILABLE)?;
        Ok(row.and_then(|(account_id, name)| {
            Some(SessionPrincipal {
                account_id,
                role: match name.as_str() {
                    "user" => Role::User,
                    "admin" => Role::Admin,
                    _ => return None,
                },
            })
        }))
    }
    async fn revoke(&self, id: SessionId<'_>) -> Result<(), StatusCode> {
        sqlx::query("DELETE FROM sessions WHERE id=$1")
            .bind(id.as_parameter())
            .execute(&self.db)
            .await
            .map_err(|_| UNAVAILABLE)?;
        Ok(())
    }
}

fn sid(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|s| s.trim().split_once('='))
        .find_map(|(name, value)| (name == COOKIE_NAME).then_some(value))
}

async fn page(State(store): State<Store>, headers: HeaderMap) -> Result<Response, StatusCode> {
    let account = read_session(&store, sid(&headers)).await?;
    Ok(if account.is_some_and(|a| a.role == Role::User) {
        (StatusCode::FOUND, [(header::LOCATION, "/account")]).into_response()
    } else {
        Html(login_page(LoginKind::User, None)).into_response()
    })
}

#[derive(serde::Deserialize)]
struct Credentials {
    login: String,
    password: String,
}

async fn login(
    State(store): State<Store>,
    req: Request,
    role: Role,
) -> Result<Response, StatusCode> {
    // Who came from the client goes back to it.
    let connecting = role == Role::User && req.uri().query() == Some("connect");
    let credentials = if req
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"application/json"))
    {
        Json::<Credentials>::from_request(req, &())
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .0
    } else {
        Form::<Credentials>::from_request(req, &())
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .0
    };
    let kind = match role {
        Role::Admin => LoginKind::Admin,
        Role::User if connecting => LoginKind::Connect,
        Role::User => LoginKind::User,
    };
    let refusal = if connecting {
        "Логин или пароль не подошли"
    } else {
        "bad credentials"
    };
    Ok(
        match issue_session(&store, role, &credentials.login, &credentials.password).await? {
            SessionIssue::Denied => (
                StatusCode::UNAUTHORIZED,
                Html(login_page(kind, Some(refusal))),
            )
                .into_response(),
            SessionIssue::Issued {
                session,
                cookie,
                destination,
            } => {
                let destination = if connecting {
                    "/connect?go"
                } else {
                    destination
                };
                let value = format!(
                    "{}={}; Path={}; Max-Age={}; HttpOnly; Secure; SameSite=Strict",
                    cookie.name,
                    session.as_cookie_value(),
                    cookie.path,
                    cookie.max_age_seconds
                );
                (
                    StatusCode::FOUND,
                    [
                        (header::LOCATION, destination),
                        (header::SET_COOKIE, &value),
                    ],
                )
                    .into_response()
            }
        },
    )
}

async fn logout(State(store): State<Store>, headers: HeaderMap) -> Result<Response, StatusCode> {
    let Logout::ClearCookie { name, path } = end_session(&store, sid(&headers)).await?;
    let clear = format!("{name}=; Path={path}; Max-Age=0");
    Ok((
        StatusCode::FOUND,
        [(header::LOCATION, "/login"), (header::SET_COOKIE, &clear)],
    )
        .into_response())
}
