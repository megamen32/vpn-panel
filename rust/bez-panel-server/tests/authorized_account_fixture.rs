//! Isolated Axum HTTP boundary. The product router does not mount this route.
//! Session handles, data, grant intents and responses are synthetic fixtures.

use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{header, response::Parts, HeaderMap, HeaderValue, Request, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use bez_panel_server::{
    presentation::{
        authorized_account_html, AccountCopyLink, AccountDnsLabel, AccountDnsProfileLink,
        AccountDnsView, AccountPageView, AccountQrReference, AccountSlotView, AccountSubscription,
        AuthorizedAccountView, PreparedAccountInstall,
    },
    session_admission::{
        read_session, require_role, Admission, Role, SessionId, SessionPrincipal, SessionStore,
        COOKIE_NAME,
    },
};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Actor {
    Owner,
    User,
    Admin,
}

impl Actor {
    fn account_id(self) -> &'static str {
        match self {
            Self::Owner => "fixture-owner",
            Self::User => "fixture-user",
            Self::Admin => "fixture-admin",
        }
    }

    fn from_principal(principal: &SessionPrincipal) -> Option<Self> {
        [Self::Owner, Self::User, Self::Admin]
            .into_iter()
            .find(|actor| actor.account_id() == principal.account_id)
    }

    fn principal(self) -> SessionPrincipal {
        SessionPrincipal {
            account_id: self.account_id().into(),
            role: if self == Self::Admin {
                Role::Admin
            } else {
                Role::User
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    SessionRead,
    BundleRead(Actor),
    DnsRead(Actor),
    Prepare(Actor),
    AuthorizeInstall(Actor),
    MacInstallIntent(Actor),
    WindowsInstallIntent(Actor),
    Render(Actor),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scenario {
    Good,
    SessionFailure,
    MissingBundle,
    BundleFailure,
    DnsFailure,
    PrepareFailure,
    InstallDenied,
}

#[derive(Clone)]
struct FixturePorts {
    scenario: Scenario,
    trace: Arc<Mutex<Vec<Step>>>,
}

impl FixturePorts {
    fn record(&self, step: Step) {
        self.trace.lock().unwrap().push(step);
    }

    fn lookup_bundle(&self, actor: Actor) -> Result<Option<Value>, ()> {
        self.record(Step::BundleRead(actor));
        match self.scenario {
            Scenario::MissingBundle => Ok(None),
            Scenario::BundleFailure => Err(()),
            _ => Ok(Some(account_case(actor))),
        }
    }

    fn read_dns(&self, actor: Actor) -> Result<(), ()> {
        self.record(Step::DnsRead(actor));
        if self.scenario == Scenario::DnsFailure {
            Err(())
        } else {
            Ok(())
        }
    }

    fn authorize_install(&self, actor: Actor) -> Result<InstallApproval, ()> {
        self.record(Step::AuthorizeInstall(actor));
        if self.scenario == Scenario::InstallDenied {
            Err(())
        } else {
            Ok(InstallApproval(actor))
        }
    }

    fn describe_install_intents<'a>(
        &self,
        approval: InstallApproval,
        prepared: PreparedAccountInstall<'a>,
    ) -> PreparedAccountInstall<'a> {
        // Recording intents is the entire fake port. No command, token,
        // credential creation, or subprocess is involved.
        self.record(Step::MacInstallIntent(approval.0));
        self.record(Step::WindowsInstallIntent(approval.0));
        prepared
    }
}

struct InstallApproval(Actor);

impl SessionStore for FixturePorts {
    type Error = ();

    async fn find_eligible(&self, id: SessionId<'_>) -> Result<Option<SessionPrincipal>, ()> {
        self.record(Step::SessionRead);
        if self.scenario == Scenario::SessionFailure {
            return Err(());
        }
        let actor = match id.as_parameter() {
            "fixture-owner-handle" => Actor::Owner,
            "fixture-user-handle" => Actor::User,
            "fixture-admin-handle" => Actor::Admin,
            _ => return Ok(None),
        };
        Ok(Some(actor.principal()))
    }

    async fn revoke(&self, _: SessionId<'_>) -> Result<(), ()> {
        panic!("this read-only fixture never revokes sessions")
    }
}

fn account_case(actor: Actor) -> Value {
    let source = include_str!("complete-account-contract.json");
    let cases: Vec<Value> = serde_json::from_str(source).unwrap();
    // Two distinct rows are selected only from the verified account ID.
    let index = if actor == Actor::Owner { 1 } else { 0 };
    cases.into_iter().nth(index).unwrap()
}

// Test-only cookie extraction for controlled fixtures. The existing session
// store and pure require-role policy make the authorization decision.
fn fixture_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .filter_map(|pair| pair.trim_start().split_once('='))
        .find_map(|(name, value)| (name == COOKIE_NAME).then_some(value))
}

fn admission_response(admission: Admission) -> Option<Response> {
    let Admission::Reject {
        status,
        location,
        content_type,
        body,
    } = admission
    else {
        return None;
    };
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::from_u16(status).unwrap();
    if let Some(value) = location {
        response
            .headers_mut()
            .insert(header::LOCATION, HeaderValue::from_static(value));
    }
    if let Some(value) = content_type {
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(value));
    }
    Some(response)
}

fn prepared_desktop(value: &Value) -> Result<Option<PreparedAccountInstall<'_>>, ()> {
    match value.as_object() {
        None => Ok(None),
        Some(desktop) => {
            let ready = desktop.get("ready").and_then(Value::as_array).ok_or(())?;
            let at = |i: usize| ready.get(i).and_then(Value::as_bool).ok_or(());
            Ok(Some(PreparedAccountInstall {
                macos_arm64: at(0)?,
                macos_x64: at(1)?,
                windows_x64: at(2)?,
                windows_arm64: at(3)?,
                macos_command: desktop.get("mac").and_then(Value::as_str).ok_or(())?,
                windows_command: desktop.get("win").and_then(Value::as_str).ok_or(())?,
                invites: false,
            }))
        }
    }
}

type Prepared<'a> = (
    &'a str,
    Vec<AccountSlotView<'a>>,
    AccountDnsView<'a>,
    AccountSubscription<'a>,
    Option<PreparedAccountInstall<'a>>,
);
fn prepare(case: &Value) -> Result<Prepared<'_>, ()> {
    let name = case["name"].as_str().ok_or(())?;
    let slots = case["slots"]
        .as_array()
        .ok_or(())?
        .iter()
        .map(|slot| {
            let link = slot["url"]
                .as_str()
                .map(AccountCopyLink::parse)
                .transpose()
                .map_err(|_| ())?;
            Ok(AccountSlotView {
                label: slot["label"].as_str().ok_or(())?,
                reported_available: slot["available"].as_bool().ok_or(())?,
                link,
                reason: slot["reason"].as_str(),
            })
        })
        .collect::<Result<Vec<_>, ()>>()?;
    let dns = match case["dns"]["state"].as_str().ok_or(())? {
        "absent" => AccountDnsView::Absent,
        "disabled" => AccountDnsView::Disabled,
        "enabled-with-profile" => AccountDnsView::EnabledWithProfile {
            profile: AccountDnsProfileLink::parse(case["dns"]["profile"].as_str().ok_or(())?)
                .map_err(|_| ())?,
            label: AccountDnsLabel::parse(case["dns"]["label"].as_str().ok_or(())?)
                .map_err(|_| ())?,
            host: "dns.example.com",
        },
        _ => return Err(()),
    };
    let qr = case["qr"]
        .as_str()
        .map(AccountQrReference::parse)
        .transpose()
        .map_err(|_| ())?;
    let subscription =
        AccountSubscription::parse(case["subscription"].as_str().ok_or(())?, qr).map_err(|_| ())?;
    Ok((
        name,
        slots,
        dns,
        subscription,
        prepared_desktop(&case["desktop"])?,
    ))
}

async fn account(State(ports): State<FixturePorts>, headers: HeaderMap) -> Response {
    let internal_error = || StatusCode::INTERNAL_SERVER_ERROR.into_response();
    let principal = match read_session(&ports, fixture_cookie(&headers)).await {
        Ok(value) => value,
        Err(()) => return internal_error(),
    };
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok());
    if let Some(rejection) = admission_response(require_role(
        principal.as_ref().map(|p| p.role),
        Role::User,
        accept,
    )) {
        return rejection;
    }
    let Some(actor) = principal.as_ref().and_then(Actor::from_principal) else {
        return internal_error();
    };
    let bundle = match ports.lookup_bundle(actor) {
        Ok(Some(value)) => value,
        Ok(None) => return (StatusCode::NOT_FOUND, "vpn client not found").into_response(),
        Err(()) => return internal_error(),
    };
    if ports.read_dns(actor).is_err() {
        return internal_error();
    }
    ports.record(Step::Prepare(actor));
    if ports.scenario == Scenario::PrepareFailure {
        return internal_error();
    }
    let Ok((display_name, slots, dns, subscription, desktop)) = prepare(&bundle) else {
        return internal_error();
    };
    let desktop = match desktop {
        Some(prepared) => match ports.authorize_install(actor) {
            Ok(approval) => Some(ports.describe_install_intents(approval, prepared)),
            Err(()) => return StatusCode::FORBIDDEN.into_response(),
        },
        None => None,
    };
    ports.record(Step::Render(actor));
    (
        [(header::CONTENT_TYPE, "text/html")],
        authorized_account_html(AuthorizedAccountView {
            account: AccountPageView {
                display_name,
                slots: &slots,
            },
            dns,
            subscription,
            desktop,
        }),
    )
        .into_response()
}

async fn get(
    scenario: Scenario,
    path: &str,
    accept: &str,
    handle: Option<&str>,
) -> (Parts, Vec<u8>, Vec<Step>) {
    let trace = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/account", get_route())
        .with_state(FixturePorts {
            scenario,
            trace: Arc::clone(&trace),
        });
    let mut request = Request::builder().uri(path).header(header::ACCEPT, accept);
    if let Some(handle) = handle {
        request = request.header(header::COOKIE, format!("{COOKIE_NAME}={handle}"));
    }
    let response = app
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, 256 * 1024).await.unwrap().to_vec();
    let steps = trace.lock().unwrap().clone();
    (parts, bytes, steps)
}

fn get_route() -> axum::routing::MethodRouter<FixturePorts> {
    axum::routing::get(account)
}

#[tokio::test]
async fn unauthenticated_and_wrong_role_use_existing_negotiation_without_account_reads() {
    for handle in [
        None,
        Some(""),
        Some("fixture-missing-handle"),
        Some("fixture-admin-handle"),
    ] {
        let expected = if handle.is_some_and(|value| !value.is_empty()) {
            vec![Step::SessionRead]
        } else {
            vec![]
        };
        let (html, body, trace) = get(Scenario::Good, "/account", "text/html", handle).await;
        assert_eq!(html.status, StatusCode::FOUND);
        assert_eq!(html.headers[header::LOCATION], "/login");
        assert!(body.is_empty());
        assert_eq!(trace, expected);
        let (api, body, trace) = get(Scenario::Good, "/account", "application/json", handle).await;
        assert_eq!(api.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            api.headers[header::CONTENT_TYPE],
            "application/json; charset=utf-8"
        );
        assert_eq!(body.as_slice(), br#"{"error":"unauthorized"}"#);
        assert_eq!(trace, expected);
    }
}

#[tokio::test]
async fn failures_short_circuit_before_describing_any_install_intent_or_rendering() {
    let owner = Actor::Owner;
    for (scenario, status, expected) in [
        (
            Scenario::SessionFailure,
            StatusCode::INTERNAL_SERVER_ERROR,
            vec![Step::SessionRead],
        ),
        (
            Scenario::MissingBundle,
            StatusCode::NOT_FOUND,
            vec![Step::SessionRead, Step::BundleRead(owner)],
        ),
        (
            Scenario::BundleFailure,
            StatusCode::INTERNAL_SERVER_ERROR,
            vec![Step::SessionRead, Step::BundleRead(owner)],
        ),
        (
            Scenario::DnsFailure,
            StatusCode::INTERNAL_SERVER_ERROR,
            vec![
                Step::SessionRead,
                Step::BundleRead(owner),
                Step::DnsRead(owner),
            ],
        ),
        (
            Scenario::PrepareFailure,
            StatusCode::INTERNAL_SERVER_ERROR,
            vec![
                Step::SessionRead,
                Step::BundleRead(owner),
                Step::DnsRead(owner),
                Step::Prepare(owner),
            ],
        ),
        (
            Scenario::InstallDenied,
            StatusCode::FORBIDDEN,
            vec![
                Step::SessionRead,
                Step::BundleRead(owner),
                Step::DnsRead(owner),
                Step::Prepare(owner),
                Step::AuthorizeInstall(owner),
            ],
        ),
    ] {
        let (response, body, trace) = get(
            scenario,
            "/account",
            "text/html",
            Some("fixture-owner-handle"),
        )
        .await;
        assert_eq!(response.status, status);
        if scenario == Scenario::MissingBundle {
            assert_eq!(body.as_slice(), b"vpn client not found");
        }
        assert_eq!(trace, expected);
    }
}

#[tokio::test]
async fn exact_account_html_and_intents_follow_the_resolved_user_not_request_parameters() {
    for (handle, actor) in [
        ("fixture-owner-handle", Actor::Owner),
        ("fixture-user-handle", Actor::User),
    ] {
        let (response, body, trace) = get(
            Scenario::Good,
            "/account?account_id=fixture-admin",
            "text/html",
            Some(handle),
        )
        .await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.headers[header::CONTENT_TYPE], "text/html");
        let fixture = account_case(actor);
        let expected = include_str!("../src/presentation_assets/page-shell.html")
            .replace(
                "__BEZ_PAGE_TITLE_45B4__",
                fixture["title"].as_str().unwrap(),
            )
            .replace("__BEZ_PAGE_BODY_45B4__", fixture["body"].as_str().unwrap());
        assert_eq!(body, expected.into_bytes());
        let mut steps = vec![
            Step::SessionRead,
            Step::BundleRead(actor),
            Step::DnsRead(actor),
            Step::Prepare(actor),
        ];
        if actor == Actor::Owner {
            steps.extend([
                Step::AuthorizeInstall(actor),
                Step::MacInstallIntent(actor),
                Step::WindowsInstallIntent(actor),
            ]);
        }
        steps.push(Step::Render(actor));
        assert_eq!(trace, steps);
    }
}

#[tokio::test]
async fn production_router_still_does_not_mount_account() {
    let public_only = bez_panel_server::router(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/panel-geo/assets"),
        "https://panel.fixture.invalid",
    )
    .unwrap();
    let response = public_only
        .oneshot(
            Request::builder()
                .uri("/account")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
