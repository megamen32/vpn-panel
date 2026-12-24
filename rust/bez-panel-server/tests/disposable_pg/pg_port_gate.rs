#[path = "../../src/subscription_pg_port.rs"]
mod subscription_pg_port;
#[path = "../../src/subscription_token.rs"]
mod subscription_token;

use std::{
    future::Future,
    pin::pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Wake, Waker},
};
use subscription_pg_port::*;
use subscription_token::*;

struct Immediate;
impl Wake for Immediate {
    fn wake(self: Arc<Self>) {}
}
fn run<T>(future: impl Future<Output = T>) -> T {
    let waker = Waker::from(Arc::new(Immediate));
    match pin!(future).as_mut().poll(&mut Context::from_waker(&waker)) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("only immediate effects"),
    }
}

struct Driver {
    events: Mutex<Vec<&'static str>>,
    mode: &'static str,
}

impl SubscriptionPgDriver for Driver {
    type Endpoint = u8;
    type Error = &'static str;
    async fn select_optional_enabled(
        &self,
        sql: &'static str,
        params: [&str; 1],
    ) -> Result<Option<PgAdmissionRow>, Self::Error> {
        assert_eq!(sql, FIND_ENABLED_BUNDLE_SQL);
        assert_eq!(params, ["fixture-key"]);
        self.events.lock().unwrap().push("lookup");
        match self.mode {
            "missing" => Ok(None),
            "lookup" => Err("never print raw driver error"),
            _ => Ok(Some(PgAdmissionRow {
                client_id: "fixture-client".into(),
                endpoint_scope: match self.mode {
                    "invalid" => "invalid",
                    "all" => "all",
                    _ => "working",
                }
                .into(),
                details: AccountDetails {
                    account_id: "fixture-account".into(),
                    display_name: "Fixture".into(),
                    login: "fixture".into(),
                    xray_uuid: "fixture-uuid".into(),
                },
            })),
        }
    }
    async fn touch_token(&self, sql: &'static str, params: [&str; 1]) -> Result<u64, Self::Error> {
        assert_eq!(sql, TOUCH_TOKEN_SQL);
        assert_eq!(params, ["fixture-key"]);
        self.events.lock().unwrap().push("touch");
        if self.mode == "touch" {
            Err("never print raw driver error")
        } else {
            Ok(0)
        }
    }
    async fn ordered_scope(
        &self,
        sql: &'static str,
        params: [&str; 1],
        scope: EndpointScope,
    ) -> Result<Vec<u8>, Self::Error> {
        assert_eq!(sql, ASSIGNED_ENDPOINTS_SQL);
        assert!(sql.contains("where cp.client_id = $1\n     order by e.sort_order, e.id"));
        assert_eq!(params, ["fixture-client"]);
        self.events
            .lock()
            .unwrap()
            .push(if scope == EndpointScope::All {
                "scope:all"
            } else {
                "scope:working"
            });
        if self.mode == "scope" {
            Err("never print raw driver error")
        } else {
            Ok(vec![3, 1])
        }
    }
}
fn store(mode: &'static str) -> SubscriptionPgPort<Driver> {
    SubscriptionPgPort(Driver {
        events: Mutex::new(vec![]),
        mode,
    })
}

#[test]
fn rejects_missing_and_invalid_scope_without_writes() {
    let p = store("missing");
    assert!(matches!(
        run(resolve_serving_bundle(&p, "fixture-key")),
        Ok(None)
    ));
    assert_eq!(*p.0.events.lock().unwrap(), ["lookup"]);
    let p = store("invalid");
    assert!(matches!(
        run(resolve_serving_bundle(&p, "fixture-key")),
        Err(PgAdmissionError::InvalidScope)
    ));
    assert_eq!(*p.0.events.lock().unwrap(), ["lookup"]);
}

#[test]
fn propagates_stage_without_driver_error_and_orders_effects() {
    for (mode, err, trace) in [
        ("lookup", PgAdmissionError::Lookup, &["lookup"][..]),
        ("touch", PgAdmissionError::Touch, &["lookup", "touch"][..]),
        (
            "scope",
            PgAdmissionError::Scope,
            &["lookup", "touch", "scope:working"][..],
        ),
    ] {
        let p = store(mode);
        assert!(matches!(run(resolve_serving_bundle(&p,"fixture-key")),Err(actual) if actual==err));
        assert_eq!(*p.0.events.lock().unwrap(), trace);
    }
}

#[test]
fn preserves_legacy_zero_row_touch_and_ordered_scope() {
    for (mode, scope) in [("all", "scope:all"), ("working", "scope:working")] {
        let p = store(mode);
        let b = run(resolve_serving_bundle(&p, "fixture-key"))
            .unwrap()
            .unwrap();
        assert_eq!(b.details.account_id, "fixture-account");
        assert_eq!(b.details.display_name, "Fixture");
        assert_eq!(b.details.login, "fixture");
        assert_eq!(b.details.xray_uuid, "fixture-uuid");
        assert_eq!(b.endpoints, [3, 1]);
        assert_eq!(*p.0.events.lock().unwrap(), ["lookup", "touch", scope]);
    }
}
