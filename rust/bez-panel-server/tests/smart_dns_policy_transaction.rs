#![cfg(all(feature = "subscription-pg-sqlx", target_os = "linux"))]
use bez_domain::smart_dns_policy_normalize::{normalize_saved, PolicyNormalizationInputs};
use bez_panel_server::{
    smart_dns_policy_reader::{read_smart_dns_policy, TrustedPolicyInputs},
    smart_dns_policy_transaction::{scratch_commit_policy, ScratchPolicyError},
    smart_dns_saved_rules_admission::admit_saved_rules,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt},
    path::PathBuf,
    process::{Command, Stdio},
};
const NAME: &str = "smart-dns-policy.json";
const STAMP: &str = "2024-02-29T11:22:33.123Z";
const N: PolicyNormalizationInputs<'static> = PolicyNormalizationInputs {
    protected_proxy_suffixes: &["protected.test"],
    openai_lan_suffixes: &["ai.test"],
    openai_lan_domains: &[],
};
struct Fixture(PathBuf);
impl Fixture {
    fn new(tag: &str) -> Self {
        let p = PathBuf::from(format!(
            "/tmp/bezvpn-policy-transaction-{}-{tag}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn inputs(defaults: &[bez_domain::routing_policy::RoutingRule]) -> TrustedPolicyInputs<'_> {
    TrustedPolicyInputs {
        default_rules: defaults,
        protected_proxy_suffixes: N.protected_proxy_suffixes,
        openai_lan_suffixes: N.openai_lan_suffixes,
        openai_lan_domains: N.openai_lan_domains,
    }
}
fn form(revision: &str, id: &str) -> Value {
    let rules = json!([{"id":id,"text":"edited.test","match":"suffix","through":["vpn2"],"conditions":["vpn"]}]);
    json!({"revision":revision,"rules":rules.to_string()})
}
#[tokio::test]
async fn atomic_write_conflict_modes_and_symlink_refusal() {
    let f = Fixture::new("write");
    let p = f.0.join(NAME);
    let (defaults, _) = normalize_saved(json!({"rules":[]}), N).unwrap();
    let i = inputs(&defaults);
    let observed = read_smart_dns_policy(&p, i).await.unwrap();
    let rev = observed.prepare_canonical_revision().unwrap();
    let a = admit_saved_rules(&form(rev.revision(), "one")).unwrap();
    let saved = scratch_commit_policy(&f.0, &a, i, STAMP).unwrap();
    let bytes = fs::read_to_string(&p).unwrap();
    assert!(bytes.starts_with("{\n  \"rules\": [\n"));
    assert!(bytes.ends_with(&format!("  \"updatedAt\": \"{STAMP}\"\n}}\n")));
    assert_eq!(
        serde_json::from_str::<Value>(&bytes).unwrap()["revision"],
        saved
    );
    assert_eq!(fs::metadata(&p).unwrap().mode() & 0o777, 0o600);
    let lock = f.0.join(format!("{NAME}.lock"));
    let ino = fs::metadata(&lock).unwrap().ino();
    assert_eq!(
        scratch_commit_policy(&f.0, &a, i, STAMP),
        Err(ScratchPolicyError::RevisionConflict)
    );
    assert_eq!(fs::read_to_string(&p).unwrap(), bytes);
    fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
    let b = admit_saved_rules(&form(&saved, "two")).unwrap();
    scratch_commit_policy(&f.0, &b, i, STAMP).unwrap();
    assert_eq!(fs::metadata(&p).unwrap().mode() & 0o777, 0o640);
    assert_eq!(fs::metadata(lock).unwrap().ino(), ino);
    assert_eq!(fs::read_dir(&f.0).unwrap().count(), 2);
    let target = f.0.join("other");
    fs::rename(&p, &target).unwrap();
    symlink(&target, &p).unwrap();
    assert_eq!(
        scratch_commit_policy(&f.0, &b, i, STAMP),
        Err(ScratchPolicyError::UnsafeFixture)
    );
}
#[tokio::test]
async fn kernel_lock_interop_rechecks_after_legacy_writer() {
    let f = Fixture::new("lock");
    let p = f.0.join(NAME);
    let lock = f.0.join(format!("{NAME}.lock"));
    let ext = f.0.join("ext.json");
    let (defaults, _) = normalize_saved(json!({"rules":[]}), N).unwrap();
    let i = inputs(&defaults);
    let observed = read_smart_dns_policy(&p, i).await.unwrap();
    let rev = observed.prepare_canonical_revision().unwrap();
    let a = admit_saved_rules(&form(rev.revision(), "loser")).unwrap();
    let external="{\"rules\":[{\"id\":\"winner\",\"text\":\"later.test\",\"match\":\"suffix\",\"through\":[\"vpn2\"],\"conditions\":[\"vpn\"]}]}\n";
    fs::write(&ext, external).unwrap();
    let mut cmd = if let Some(tsx) = std::env::var_os("BEZ_POLICY_NODE_TSX") {
        let mut c = Command::new(tsx);
        c.current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        c.args(["-e",r#"import {withFileLock} from "./src/atomic-json.ts"; import {rename} from "node:fs/promises"; const [lock,src,dst]=process.argv.slice(1); withFileLock(lock,async()=>{console.log("locked"); await new Promise(r=>process.stdin.once("data",r)); await rename(src,dst);}).catch(()=>process.exitCode=1);"#]).arg(&lock);
        c
    } else {
        let mut c = Command::new("/usr/bin/flock");
        c.args(["--exclusive", "--timeout", "2"]).arg(&lock).args([
            "/bin/sh",
            "-ec",
            "printf 'locked\\n'; read action; mv -- \"$1\" \"$2\"",
            "fixture",
        ]);
        c
    };
    let mut legacy = cmd
        .arg(&ext)
        .arg(&p)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(legacy.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready, "locked\n");
    let ino = fs::metadata(&lock).unwrap().ino();
    std::thread::scope(|s| {
        let native = s.spawn(|| scratch_commit_policy(&f.0, &a, i, STAMP));
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!native.is_finished());
        legacy
            .stdin
            .take()
            .unwrap()
            .write_all(b"publish\n")
            .unwrap();
        assert!(legacy.wait().unwrap().success());
        assert_eq!(
            native.join().unwrap(),
            Err(ScratchPolicyError::RevisionConflict)
        );
    });
    assert_eq!(fs::read_to_string(p).unwrap(), external);
    assert_eq!(fs::metadata(lock).unwrap().ino(), ino);
}
