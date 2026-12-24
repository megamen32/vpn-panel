#[path = "../../src/subscription_plain.rs"]
mod plain;
#[path = "../../src/subscription_token.rs"]
mod token;
use plain::*;
use std::{
    cell::RefCell,
    future::Future,
    io::Write,
    os::unix::fs::FileTypeExt,
    path::{Path, PathBuf},
    pin::pin,
    process::{Command, Stdio},
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};
use token::*;
struct WakeOnce;
impl Wake for WakeOnce {
    fn wake(self: Arc<Self>) {}
}
fn run<T>(task: impl Future<Output = T>) -> T {
    let waker = Waker::from(Arc::new(WakeOnce));
    match pin!(task).as_mut().poll(&mut Context::from_waker(&waker)) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("only immediate synthetic ports"),
    }
}
struct Pg {
    socket: PathBuf,
    port: String,
    trace: RefCell<Vec<String>>,
}
impl Pg {
    fn record(&self, effect: &str) {
        self.trace.borrow_mut().push(effect.into());
    }
    fn query(&self, sql: &str, binds: &[&str], deny_lookup: bool) -> Result<String, ()> {
        assert!(binds
            .iter()
            .all(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')));
        let mut script = String::new();
        if deny_lookup {
            script.push_str("SET ROLE fixture_no_select;\n");
        }
        script.push_str(sql);
        script.push_str("\n\\bind ");
        script.push_str(&binds.join(" "));
        script.push_str("\n\\g\n");
        let mut child = Command::new("/usr/lib/postgresql/18/bin/psql")
            .env_clear()
            .args(["-X", "-qAt", "-w", "-v", "ON_ERROR_STOP=1", "-h"])
            .arg(&self.socket)
            .args(["-p", &self.port, "-U", "fixture_owner", "-d", "postgres"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        if out.status.success() {
            Ok(String::from_utf8(out.stdout).unwrap().trim_end().to_owned())
        } else {
            Err(())
        }
    }
}
impl TokenBundleStore for Pg {
    type Details = ();
    type Endpoint = ();
    type Error = ();
    async fn select_enabled(
        &self,
        q: BoundTokenQuery<'_>,
    ) -> Result<Option<EligibleBundleRow<()>>, ()> {
        self.record("lookup");
        let [key] = q.parameters();
        let out = self.query(q.sql(), &[key], key == "fixture-lookup-fails")?;
        if out.is_empty() {
            return Ok(None);
        }
        let row = out.split('|').collect::<Vec<_>>();
        let scope = match row[3] {
            "all" => EndpointScope::All,
            "working" => EndpointScope::Working,
            _ => return Err(()),
        };
        Ok(Some(EligibleBundleRow {
            client_id: row[4].into(),
            scope,
            details: (),
        }))
    }
    async fn touch_last_used(&self, q: BoundTokenQuery<'_>) -> Result<(), ()> {
        self.record("touch");
        self.query(q.sql(), &q.parameters(), false).map(|_| ())
    }
    async fn list_scoped_endpoints(&self, id: &str, scope: EndpointScope) -> Result<Vec<()>, ()> {
        let scope = match scope {
            EndpointScope::All => "all",
            EndpointScope::Working => "working",
        };
        self.record(&format!("scope:{scope}"));
        let out = self.query(
            "select endpoint_scope from fixture_scope where client_id=$1 and endpoint_scope=$2",
            &[id, scope],
            false,
        )?;
        if out == scope {
            Ok(vec![])
        } else {
            Err(())
        }
    }
}
impl PlainSubscriptionPorts for Pg {
    type Bundle = ScopedBundle<(), ()>;
    type Endpoint = ();
    type Metadata = ();
    type Error = ();
    async fn find_bundle(&self, key: &str) -> Result<Option<Self::Bundle>, ()> {
        resolve_serving_bundle(self, key).await
    }
    async fn build_metadata(&self, _: &Self::Bundle) -> Result<(), ()> {
        self.record("metadata");
        Ok(())
    }
    async fn capture_hwid_best_effort(&self, _: &Self::Bundle) -> Result<(), ()> {
        self.record("capture");
        Ok(())
    }
    fn endpoints<'a>(&self, b: &'a Self::Bundle) -> &'a [()] {
        &b.endpoints
    }
    fn endpoint_enabled(&self, _: &()) -> bool {
        true
    }
    fn format_endpoint_links(&self, _: &Self::Bundle, _: &()) -> Vec<String> {
        panic!("empty scoped fixture only")
    }
}
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let lab = Path::new(&args[0]).canonicalize().unwrap();
    let socket = Path::new(&args[1]).canonicalize().unwrap();
    assert!(
        socket.starts_with(&lab)
            && std::fs::metadata(socket.join(format!(".s.PGSQL.{}", args[2])))
                .unwrap()
                .file_type()
                .is_socket()
    );
    let pg = Pg {
        socket,
        port: args[2].clone(),
        trace: RefCell::new(vec![]),
    };
    for (key, code, state, want) in [
        (
            "fixture-known",
            200,
            "t",
            &["lookup", "touch", "scope:working", "metadata", "capture"][..],
        ),
        ("fixture-missing", 404, "", &["lookup"][..]),
        ("fixture-disabled-token", 404, "f", &["lookup"][..]),
        ("fixture-disabled-client", 404, "f", &["lookup"][..]),
        ("fixture-disabled-account", 404, "f", &["lookup"][..]),
        ("fixture-lookup-fails", 500, "f", &["lookup"][..]),
        ("fixture-touch-fails", 500, "f", &["lookup", "touch"][..]),
        (
            "fixture-scope-fails",
            500,
            "t",
            &["lookup", "touch", "scope:working"][..],
        ),
    ] {
        pg.trace.borrow_mut().clear();
        let observed = match run(read_plain_subscription(&pg, key)) {
            Ok(PlainReply::Found { body, .. }) => {
                assert_eq!(body, "\n");
                200
            }
            Ok(PlainReply::NotFound) => 404,
            Err(()) => 500,
        };
        assert_eq!(observed, code, "{key}");
        assert_eq!(*pg.trace.borrow(), want, "{key}");
        let got=pg.query("select last_used_at <> '2000-01-01 UTC'::timestamptz from subscription_tokens where token=$1",&[key],false).unwrap();
        assert_eq!(got, state, "{key}");
        println!("PG + Rust service PASS {key}");
    }
}
