#[allow(dead_code)]
#[path = "../../../rust/bez-panel-server/src/subscription_plain.rs"]
mod subscription_plain;
#[path = "../../../rust/bez-panel-server/src/subscription_v2ray.rs"]
mod subscription_v2ray;

use std::cell::RefCell;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use subscription_plain::{PlainReply, PlainSubscriptionPorts};
use subscription_v2ray::read_v2ray_subscription;

struct Fixture(RefCell<Vec<&'static str>>);

impl PlainSubscriptionPorts for Fixture {
    type Bundle = Vec<&'static str>;
    type Endpoint = &'static str;
    type Metadata = &'static str;
    type Error = ();

    async fn find_bundle(&self, token: &str) -> Result<Option<Self::Bundle>, ()> {
        self.0.borrow_mut().push("lookup");
        Ok(match token {
            "empty" => Some(vec![]),
            "utf8" => Some(vec!["fixture.invalid/#Ж", "disabled"]),
            _ => None,
        })
    }
    async fn build_metadata(&self, _: &Self::Bundle) -> Result<Self::Metadata, ()> {
        self.0.borrow_mut().push("metadata");
        Ok("fixture-profile")
    }
    async fn capture_hwid_best_effort(&self, _: &Self::Bundle) -> Result<(), ()> {
        self.0.borrow_mut().push("hwid");
        Ok(())
    }
    fn endpoints<'a>(&self, bundle: &'a Self::Bundle) -> &'a [Self::Endpoint] {
        bundle
    }
    fn endpoint_enabled(&self, endpoint: &Self::Endpoint) -> bool {
        *endpoint != "disabled"
    }
    fn format_endpoint_links(&self, _: &Self::Bundle, endpoint: &Self::Endpoint) -> Vec<String> {
        self.0.borrow_mut().push("plain");
        vec![endpoint.to_string()]
    }
}

struct NoWake;
impl Wake for NoWake {
    fn wake(self: Arc<Self>) {
        unreachable!("fixture returns synchronously")
    }
}
fn run<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(NoWake));
    let Poll::Ready(value) = std::pin::pin!(future).poll(&mut Context::from_waker(&waker)) else {
        panic!("fixture cannot pend")
    };
    value
}

#[test]
fn detached_read_reuses_plain_contract_and_matches_v2ray_http_fixture_bodies() {
    for (token, expected, events) in [
        ("empty", "Cg==", vec!["lookup", "metadata", "hwid"]),
        (
            "utf8",
            "Zml4dHVyZS5pbnZhbGlkLyPQlgo=",
            vec!["lookup", "metadata", "hwid", "plain"],
        ),
    ] {
        let p = Fixture(RefCell::new(vec![]));
        assert_eq!(
            run(read_v2ray_subscription(&p, token)),
            Ok(PlainReply::Found {
                metadata: "fixture-profile",
                body: expected.to_owned(),
            })
        );
        assert_eq!(p.0.into_inner(), events);
    }
    let p = Fixture(RefCell::new(vec![]));
    assert_eq!(
        run(read_v2ray_subscription(&p, "absent")),
        Ok(PlainReply::NotFound)
    );
    assert_eq!(p.0.into_inner(), ["lookup"]);
    assert_eq!(
        subscription_plain::CONTENT_TYPE,
        "text/plain; charset=utf-8"
    );
    assert_eq!(subscription_plain::NOT_FOUND, "subscription not found");
}
