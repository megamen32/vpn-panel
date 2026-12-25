use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    process::{Child, Command, Stdio},
    time::Duration,
};

const PG_ENV: &str = "BEZ_TEST_CANDIDATE_PG";
const EXECUTABLE: &str = env!("CARGO_BIN_EXE_bez-panel-server");

fn binary() -> Command {
    let mut command = Command::new(EXECUTABLE);
    command
        .arg(std::env::temp_dir())
        .args(["0", "https://panel.example.test"])
        .env_remove(PG_ENV);
    command
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn listen(command: &mut Command) -> (Running, String) {
    let mut running = Running(command.stdout(Stdio::piped()).spawn().unwrap());
    let mut address = String::new();
    BufReader::new(running.0.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    assert!(address.starts_with("127.0.0.1:"), "{address}");
    (running, address.trim_end().to_owned())
}

fn request(address: &str, path: &str, cookie: Option<&str>) -> (u16, String) {
    let (status, _, body) = request_http(address, path, cookie, None);
    (status, body)
}

fn request_http(
    address: &str,
    path: &str,
    cookie: Option<&str>,
    accept: Option<&str>,
) -> (u16, String, String) {
    request_with_method(address,path,cookie,accept,"GET",None)
}
fn request_with_method(address:&str,path:&str,cookie:Option<&str>,accept:Option<&str>,method:&str,origin:Option<&str>)->(u16,String,String){
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let cookie = cookie.map_or(String::new(), |value| format!("Cookie: {value}\r\n"));
    let accept = accept.map_or(String::new(), |value| format!("Accept: {value}\r\n"));
    let origin=origin.map_or(String::new(),|value|format!("Origin: {value}\r\n"));
    let length=if method=="POST"{"Content-Length: 0\r\n"}else{""};
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n{cookie}{accept}{origin}{length}\r\n"
    )
    .unwrap();
    let mut data = String::new();
    stream.read_to_string(&mut data).unwrap();
    let status = data.split_whitespace().nth(1).unwrap().parse().unwrap();
    let (headers, body) = data.split_once("\r\n\r\n").unwrap();
    (status, headers.to_ascii_lowercase(), body.to_owned())
}

#[test]
fn existing_public_startup_does_not_mount_admin_routes() {
    let (_running, address) = listen(&mut binary().env(PG_ENV, "unused"));
    assert_eq!(request(&address, "/", None).0, 200);
    assert_eq!(request(&address, "/api/admin/users", None).0, 404);
    assert_eq!(
        request(&address, "/candidate/admin/users/3/overview", None).0,
        404
    );
    assert_eq!(request(&address, "/api/admin/endpoint-health", None).0, 404);
    assert_eq!(
        request(&address, "/api/admin/smart-dns/delivery", None).0,
        404
    );
}

#[cfg(feature = "subscription-pg-sqlx")]
#[test]
fn selected_backend_refuses_to_listen_without_explicit_private_socket_configuration() {
    for (value, message) in [
        (None, "admin users database configuration is required"),
        (
            Some("irrelevant#never-log-this"),
            "invalid admin users database configuration",
        ),
        (
            Some(r#"{"socket":"relative","port":5432,"user":"fixture","database":"test"}"#),
            "admin users database requires an absolute Unix socket",
        ),
    ] {
        let mut command = binary();
        command.args(["--admin-users-pg-env", PG_ENV]);
        if let Some(value) = value {
            command.env(PG_ENV, value);
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        assert!(
            output.stdout.is_empty(),
            "must not bind or publish a listener"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{stderr}");
        assert!(!stderr.contains("never-log-this"));
    }
}

#[cfg(all(unix, feature = "subscription-pg-sqlx"))]
mod postgres {
    use super::*;
    use serde_json::{json, Value};
    use std::{
        fs::{self, DirBuilder},
        os::unix::fs::{DirBuilderExt, FileTypeExt},
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    use bez_panel_server::admin_user_context_sqlx::{
        AdminUserContextOutcome, AdminUserContextUnavailable, SqlxAdminUserContext,
    };
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

    const PORT: &str = "55463";
    const OWNER: &str = "fixture_owner";

    struct Lab {
        root: PathBuf,
        bin: PathBuf,
    }

    impl Lab {
        fn command(&self, name: &str) -> Command {
            let mut command = Command::new(self.bin.join(name));
            command.env_clear().current_dir(&self.root);
            command
        }

        fn start() -> Self {
            Self::start_in(std::path::Path::new("/tmp"))
        }

        fn start_in(base: &std::path::Path) -> Self {
            assert!(base.is_absolute());
            assert_ne!(std::env::var("USER").as_deref(), Ok("root"));
            let bin = PathBuf::from(
                std::env::var_os("BEZ_PANEL_DISPOSABLE_PG_BIN")
                    .expect("explicit PostgreSQL fixture binary directory"),
            );
            assert!(bin.is_absolute());
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = base.join(format!("bez-admin-{}-{nonce}", std::process::id()));
            DirBuilder::new().mode(0o700).create(&root).unwrap();
            let lab = Self { root, bin };
            assert!(lab
                .command("initdb")
                .args(["-D", "data", "--no-locale", "-U", OWNER, "-A", "trust"])
                .output()
                .unwrap()
                .status
                .success());
            let options = format!("-k {} -p {PORT} -c listen_addresses=''", lab.root.display());
            let result = lab
                .command("pg_ctl")
                .args([
                    "-D",
                    "data",
                    "-l",
                    "postgres.log",
                    "-w",
                    "-o",
                    &options,
                    "start",
                ])
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert!(fs::metadata(lab.root.join(format!(".s.PGSQL.{PORT}")))
                .unwrap()
                .file_type()
                .is_socket());
            lab
        }

        fn sql(&self, statement: &str) {
            let result = self
                .command("psql")
                .arg("-X")
                .arg("--no-password")
                .arg("-h")
                .arg(&self.root)
                .args([
                    "-p",
                    PORT,
                    "-U",
                    OWNER,
                    "-d",
                    "postgres",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-c",
                    statement,
                ])
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        }

        fn settings(&self) -> String {
            json!({"socket": self.root, "port": PORT.parse::<u16>().unwrap(),
                   "user": OWNER, "database": "postgres"})
            .to_string()
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            let stopped = self
                .command("pg_ctl")
                .args(["-D", "data", "-m", "fast", "-w", "stop"])
                .output()
                .is_ok_and(|output| output.status.success());
            if stopped || !self.root.join("data/postmaster.pid").exists() {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    const SEED: &str = r#"
do $$ begin
  if inet_server_addr() is not null or current_setting('listen_addresses') <> '' then
    raise exception 'not an isolated fixture';
  end if;
end $$;
create table accounts (id bigint primary key, role text, login text, display_name text, enabled bool,
  routing_enabled bool, endpoint_scope text, created_at timestamptz);
create table sessions (id text primary key, account_id bigint, expires_at timestamptz);
create table vpn_clients (id bigint primary key, account_id bigint, xray_uuid uuid, enabled bool);
create table subscription_tokens (client_id bigint, token text, enabled bool, created_at timestamptz);
create table client_profiles (client_id bigint, endpoint_id text);
create table endpoints (id text primary key, sort_order integer);
create table happ_hwids (account_id bigint);
create table happ_installs (account_id bigint, status integer);
create table smart_dns_clients (account_id bigint, client_id text, enabled bool);
insert into accounts values
  (1,'admin','administrator','Fixture Admin',true,false,'all','2000-01-03'),
  (2,'user','old','Old Fixture',false,false,'all','2000-01-01'),
  (3,'user','new','New Fixture',true,true,'working','2000-01-02'),
  (4,'admin','off','Disabled Admin',false,false,'all','2000-01-03');
insert into sessions values
  ('eligible-admin',1,now()+interval '1 hour'),
  ('expired-admin',1,now()-interval '1 hour'),
  ('ordinary-user',3,now()+interval '1 hour'),
  ('disabled-admin',4,now()+interval '1 hour');
insert into vpn_clients values
  (21,2,'11111111-1111-1111-1111-111111111111',false),
  (31,3,'22222222-2222-2222-2222-222222222222',true);
insert into subscription_tokens values
  (31,'fixture-old',true,'2000-01-01'),
  (31,'fixture-current',true,'2000-01-02'),
  (31,'fixture-disabled',false,'2000-01-03');
insert into endpoints values ('second',20),('first',10);
insert into client_profiles values (31,'second'),(31,'first');
insert into happ_hwids values (3),(3);
insert into happ_installs values (3,7);
insert into smart_dns_clients values (3,'dns-fixture',true);
create table endpoint_health (
  endpoint_id text primary key, latency_ms integer, speed_mbps numeric(6,1), exit_ip text,
  pass_count integer not null, fail_count integer not null, sites jsonb not null, checked_at timestamptz not null
);
insert into endpoint_health values
  ('second',null,null,null,0,1,'[]','2026-01-03T22:04:05.0019Z'),
  ('first',132,19.5,'192.0.2.3',2,1,'[{"label":"fixture","code":"200","ms":9,"ok":true}]',
   '2026-01-04T06:04:05.123456+08:00');

"#;

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires explicit PostgreSQL fixture executables; uses native staged install only"]
    fn installed_native_panel_ordinary_start_serves_delivery_without_node() {
        let package = std::env::var_os("BEZ_PANEL_NATIVE_PACKAGE").map(PathBuf::from);
        let lab = if let Some(package) = &package {
            assert!(package.is_absolute());
            Lab::start_in(package.parent().expect("package has a parent directory"))
        } else {
            Lab::start()
        };
        lab.sql(SEED);
        let stage = lab.root.join("native-install");
        let assets = stage.join("assets");
        let empty_path = stage.join("empty-path");
        fs::create_dir_all(&assets).unwrap();
        fs::create_dir(&empty_path).unwrap();
        let policy = stage.join("smart-dns-policy.json");
        let receipt = stage.join("smart-dns-policy.json.delivery.json");
        let manifest = stage.join("delivery-manifest.json");
        fs::write(&policy, r#"{"rules":[]}"#).unwrap();
        let mut start = if let Some(package) = package {
            assert!(package.is_absolute());
            let sha = std::env::var("BEZ_PANEL_NATIVE_PACKAGE_COMMIT")
                .expect("exact staged source commit for package acceptance");
            assert!(sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
            let provenance = fs::read_to_string(package.join("source.receipt")).unwrap();
            assert!(provenance
                .lines()
                .any(|line| line == format!("source_commit={sha}")));
            let verified = Command::new("/usr/bin/sha256sum")
                .current_dir(&package)
                .env_clear()
                .args(["--strict", "--check", "SHA256SUMS"])
                .output()
                .unwrap();
            assert!(
                verified.status.success(),
                "native staging artifact checksum did not verify"
            );
            let mut command = Command::new(package.join("start"));
            command
                .args(["0", "https://panel.example.test", PG_ENV])
                .arg(&manifest);
            command
        } else {
            let executable = stage.join("bez-panel-server");
            fs::copy(EXECUTABLE, &executable).unwrap();
            let mut command = Command::new(executable);
            command
                .arg(&assets)
                .args(["0", "https://panel.example.test"])
                .args(["--admin-users-pg-env", PG_ENV])
                .arg("--smart-dns-delivery-manifest")
                .arg(&manifest);
            command
        };
        start
            .env_clear()
            .env("PATH", &empty_path)
            .env(PG_ENV, lab.settings())
            .current_dir(&stage);
        let invalid = start.output().unwrap();
        assert!(!invalid.status.success());
        assert!(
            invalid.stdout.is_empty(),
            "invalid manifest must fail before bind"
        );
        let fixture_manifest = json!({
            "schemaVersion": 1,
            "policyFile": policy,
            "deliveryEnabled": true,
            "defaultRules": [],
            "protectedProxySuffixes": ["protected.test"],
            "openaiLanSuffixes": ["ai.test"],
            "openaiLanDomains": []
        });
        fs::write(&manifest, fixture_manifest.to_string()).unwrap();
        let (_running, address) = listen(&mut start);
        assert_eq!(request(&address, "/", None).0, 200);
        assert_eq!(request(&address, "/install", None).0, 200);
        let delivery = "/api/admin/smart-dns/delivery";
        assert_eq!(request(&address, delivery, None).0, 401);
        let (status, headers, _) = request_http(
            &address,
            delivery,
            Some("vpn_panel_sid=ordinary-user"),
            Some("text/html"),
        );
        assert_eq!(status, 302);
        assert!(headers.contains("\r\nlocation: /admin"));
        for cookie in ["expired-admin", "disabled-admin"] {
            assert_eq!(
                request(&address, delivery, Some(&format!("vpn_panel_sid={cookie}"))).0,
                401
            );
        }
        let admin = Some("vpn_panel_sid=eligible-admin");
        assert_eq!(request(&address, "/api/admin/users", admin).0, 200);
        let (status, headers, body) = request_http(&address, delivery, admin, None);
        assert_eq!(status, 200);
        assert!(headers.contains("\r\ncache-control: no-store"));
        let pending: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(pending["state"], "pending");
        let now = pending["requestedAt"].as_str().unwrap();
        assert_eq!(now.len(), 24);
        assert!(now.ends_with('Z'));
        let rev = pending["desiredRevision"].as_str().unwrap();
        assert_eq!(rev.len(), 64);
        let active = json!({"desiredRevision": rev, "state":"applied","targets":{
            "haos":{"appliedPolicyRevision":rev},"standby":{"appliedPolicyRevision":rev}
        }});
        fs::write(receipt, active.to_string()).unwrap();
        let (status, body) = request(&address, delivery, admin);
        assert_eq!(status, 200);
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), active);
        const CHECK:&str="/api/admin/smart-dns/check?url=HTTPS%3A%2F%2Fexample.test%2Fpath";
        assert_eq!(request(&address,CHECK,None).0,401);
        let (status,body)=request(&address,CHECK,admin);
        assert_eq!(status,200);
        let check:Value=serde_json::from_str(&body).unwrap();
        assert_eq!(check["ok"],true);
        assert_eq!(check["policy"]["revision"],rev);
        assert_eq!(check["result"]["host"],"example.test");
        assert_eq!(check["result"]["route"],"proxy");
        assert_eq!(check["result"]["localRoute"],"direct");
        assert_eq!(request(&address,"/api/admin/smart-dns/check",admin).0,400);
        assert_eq!(request(&address,"/api/admin/smart-dns/check?url=a&url=b",admin).0,400);
        assert_eq!(request(&address,"/api/admin/smart-dns/check?url=%20",admin).0,500);
        fs::write(&policy, r#"{"rules":[{"id":"fixture","text":"example.test","match":"suffix","through":["vpn2"],"conditions":["internalDns"]}]}"#).unwrap();
        let (status,body)=request(&address,CHECK,admin);
        assert_eq!(status,200);
        let current:Value=serde_json::from_str(&body).unwrap();
        assert_ne!(current["policy"]["revision"],check["policy"]["revision"]);
        assert_eq!(current["result"]["route"],"local-proxy");
        let (status,headers,_)=request_http(&address,"/admin/xray-policy",admin,None);
        assert_eq!(status,302);
        assert!(headers.contains("\r\nlocation: /admin/smart-dns#smart-dns-check"));
        assert_eq!(request(&address,"/admin/xray-policy",None).0,401);
        let post="/api/admin/xray-policy";
        let (status,headers,_)=request_with_method(&address,post,admin,None,"POST",Some("https://panel.example.test"));
        assert_eq!(status,303);
        assert!(headers.contains("\r\nlocation: /admin/smart-dns"));
        assert_eq!(request_with_method(&address,post,admin,None,"POST",Some("https://evil.example.test")).0,403);
        assert_eq!(request_with_method(&address,post,None,None,"POST",Some("https://panel.example.test")).0,401);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires explicit PostgreSQL fixture executables; uses a native staged launcher"]
    fn installed_native_panel_ordinary_start_serves_catalog_plan_without_node() {
        use std::{os::unix::fs::PermissionsExt, path::Path};

        const ROUTE: &str = "/api/admin/service-catalog/plan";
        const ADMIN: Option<&str> = Some("vpn_panel_sid=eligible-admin");

        let lab = Lab::start_in(Path::new("/var/tmp"));
        lab.sql(SEED);
        let stage = lab.root.join("native-catalog-install");
        let assets = stage.join("assets");
        let empty_path = stage.join("empty-path");
        fs::create_dir_all(&assets).unwrap();
        fs::create_dir(&empty_path).unwrap();
        fs::create_dir(stage.join("bin")).unwrap();
        fs::copy(EXECUTABLE, stage.join("bin/bez-panel-server")).unwrap();
        let start = stage.join("start");
        fs::write(
            &start,
            include_bytes!("../../../deploy/native-panel/start.sh"),
        )
        .unwrap();
        fs::set_permissions(&start, fs::Permissions::from_mode(0o700)).unwrap();
        let manifest = stage.join("catalog-manifest.json");
        let generation = stage.join("catalog-generation.json");

        let launch = |with_admin: bool, selected: bool| {
            let mut command = Command::new(&start);
            command.args(["0", "https://panel.example.test"]);
            if with_admin {
                command.args(["--admin-users-pg-env", PG_ENV]);
            }
            if selected {
                command
                    .arg("--service-catalog-plan-manifest")
                    .arg(&manifest);
            }
            command
                .env_clear()
                .env("PATH", &empty_path)
                .env(PG_ENV, lab.settings())
                .current_dir(&stage);
            command
        };

        // Even a present unparseable file must not affect unselected startup.
        fs::write(&manifest, "{broken fixture").unwrap();
        let (unselected, address) = listen(&mut launch(true, false));
        assert_eq!(request(&address, ROUTE, ADMIN).0, 404);
        assert_eq!(request(&address, "/api/admin/users", ADMIN).0, 200);
        drop(unselected);

        let invalid = launch(true, true).output().unwrap();
        assert!(!invalid.status.success());
        assert!(
            invalid.stdout.is_empty(),
            "invalid manifest must fail before bind"
        );
        assert!(String::from_utf8_lossy(&invalid.stderr)
            .contains("invalid staged catalog preview manifest"));

        fs::write(
            &manifest,
            r#"{"schemaVersion":1,"generation":"catalog-generation.json"}"#,
        )
        .unwrap();
        let no_admin = launch(false, true).output().unwrap();
        assert!(!no_admin.status.success());
        assert!(
            no_admin.stdout.is_empty(),
            "catalog is never mounted without admin authority"
        );

        // Generation bytes are not needed before auth or listener startup.
        let (_running, address) = listen(&mut launch(true, true));
        assert_eq!(request(&address, "/", None).0, 200);
        assert_eq!(request(&address, ROUTE, None).0, 401);
        let (status, headers, _) = request_http(
            &address,
            ROUTE,
            Some("vpn_panel_sid=ordinary-user"),
            Some("text/html"),
        );
        assert_eq!(status, 302);
        assert!(headers.contains("\r\nlocation: /admin"));
        for cookie in ["expired-admin", "disabled-admin"] {
            assert_eq!(
                request(&address, ROUTE, Some(&format!("vpn_panel_sid={cookie}"))).0,
                401
            );
        }
        assert_eq!(request(&address, ROUTE, ADMIN).0, 500);

        let document = json!({
            "schemaVersion":1,"edgeState":null,"draft":null,
            "restrictedCatalog":{
                "schemaVersion":1,"updatedAt":"2024-03-01","description":"only fixture routing",
                "services":[{
                    "id":"route-fixture","label":"Fixture","probeUrl":"https://example.test/health",
                    "restriction":"fixture","route":"vusa-proxy","domains":["example.test"]
                }]
            },
            "targetCapabilities":[{"id":"vusa","publicDnsEdge":true,"lanEgress":true,"lanBalancerTag":"us"}]
        });
        let staged = generation.with_extension("pending");
        fs::write(&staged, document.to_string()).unwrap();
        fs::rename(staged, generation).unwrap();
        let (status, headers, body) = request_http(&address, ROUTE, ADMIN, None);
        assert_eq!(status, 200);
        assert!(headers.contains("\r\ncontent-type: application/json; charset=utf-8"));
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({
                "schemaVersion":1,"draftRevision":"2024-03-01","activePublicDnsEdgeId":"vusa",
                "status":"ready","routeCount":1,"diagnostics":[]
            })
        );
    }

    #[test]
    #[ignore = "requires explicit fixture PostgreSQL executables; uses an isolated private socket"]
    fn real_binary_serves_a_disposable_sqlx_user_listing_after_eligible_session() {
        let lab = Lab::start();
        lab.sql(SEED);
        let mut command = binary();
        command
            .env_clear()
            .args(["--admin-users-pg-env", PG_ENV])
            .env(PG_ENV, lab.settings());
        let (_running, address) = listen(&mut command);
        assert_eq!(request(&address, "/", None).0, 200);
        let path = "/api/admin/users";
        assert_eq!(request(&address, path, None).0, 401);
        for cookie in ["expired-admin", "ordinary-user", "disabled-admin"] {
            assert_eq!(
                request(&address, path, Some(&format!("vpn_panel_sid={cookie}"))).0,
                401
            );
        }
        let session = Some("vpn_panel_sid=eligible-admin");
        let (status, data) = request(&address, path, session);
        assert_eq!(status, 200);
        let result: Value = serde_json::from_str(&data).unwrap();
        assert_eq!(
            result,
            json!({"users":[
                {"account_id":"3","login":"new","display_name":"New Fixture","enabled":true,
                 "routing_enabled":true,"endpoint_scope":"working","client_id":"31",
                 "xray_uuid":"22222222-2222-2222-2222-222222222222","client_enabled":true,
                 "token":"fixture-current","profiles":["first","second"],"device_count":2,"happ_status":7,
                 "smart_dns_client_id":"dns-fixture","smart_dns_enabled":true},
                {"account_id":"2","login":"old","display_name":"Old Fixture","enabled":false,
                 "routing_enabled":false,"endpoint_scope":"all","client_id":"21",
                 "xray_uuid":"11111111-1111-1111-1111-111111111111","client_enabled":false,
                 "token":null,"profiles":[],"device_count":0,"happ_status":null,
                 "smart_dns_client_id":null,"smart_dns_enabled":null}
            ]})
        );
        let health_path = "/api/admin/endpoint-health";
        assert_eq!(request(&address, health_path, None).0, 401);
        assert_eq!(
            request(&address, health_path, Some("vpn_panel_sid=ordinary-user")).0,
            401
        );
        let (status, data) = request(&address, health_path, session);
        assert_eq!(status, 200);
        assert_eq!(
            serde_json::from_str::<Value>(&data).unwrap(),
            json!({"health":[
              {"endpoint_id":"first","latency_ms":132,"speed_mbps":"19.5","exit_ip":"192.0.2.3",
               "pass_count":2,"fail_count":1,"sites":[{"label":"fixture","code":"200","ms":9,"ok":true}],
               "checked_at":"2026-01-03T22:04:05.123Z"},
              {"endpoint_id":"second","latency_ms":null,"speed_mbps":null,"exit_ip":null,
               "pass_count":0,"fail_count":1,"sites":[],"checked_at":"2026-01-03T22:04:05.001Z"}
            ]})
        );
        lab.sql("drop table endpoint_health");
        let (status, data) = request(&address, health_path, session);
        assert_eq!(status, 500);
        assert!(!data.contains("endpoint_health"));
        lab.sql("drop table happ_installs");
        let (status, data) = request(&address, path, session);
        assert_eq!(status, 500);
        assert!(!data.contains("happ_installs"));
        assert!(!data.contains("fixture-current"));
    }
    #[tokio::test]
    #[ignore = "requires explicit fixture PostgreSQL executables; uses an isolated private socket"]
    async fn admin_user_context_projects_only_requested_fresh_facts() {
        let lab = Lab::start();
        lab.sql(SEED);
        lab.sql(r#"
          alter table endpoints add column label text not null default 'Fixture', add column kind text not null default 'relay',
            add column enabled bool not null default true;
          update endpoints set label = 'First fixture' where id = 'first';
          update endpoints set label = 'Second fixture', enabled = false where id = 'second';
          alter table happ_installs add column install_limit integer not null default 5;
          insert into smart_dns_clients values (2,'opaque-fixture-id',false);
        "#);
        let options = PgConnectOptions::new_without_pgpass()
            .socket(&lab.root)
            .port(PORT.parse().unwrap())
            .username(OWNER)
            .database("postgres");
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        let data = SqlxAdminUserContext::from_pool(pool.clone());

        for session in [
            None,
            Some("ordinary-user"),
            Some("disabled-admin"),
            Some("expired-admin"),
        ] {
            assert!(matches!(
                data.load(session, "3").await.unwrap(),
                AdminUserContextOutcome::Forbidden
            ));
        }
        let admin = Some("eligible-admin");
        for id in ["1", "999"] {
            assert!(matches!(
                data.load(admin, id).await.unwrap(),
                AdminUserContextOutcome::NotFound
            ));
        }
        let AdminUserContextOutcome::Available(context) = data.load(admin, "3").await.unwrap()
        else {
            panic!("native admin context")
        };
        assert_eq!(
            (context.login.as_str(), context.display_name.as_str()),
            ("new", "New Fixture")
        );
        assert_eq!(
            (
                context.account_enabled,
                context.client_enabled,
                context.happ_routing_enabled
            ),
            (true, true, true)
        );
        assert_eq!(
            (
                context.smart_dns_enabled,
                context
                    .happ
                    .as_ref()
                    .map(|link| (link.status, link.limit, link.registered))
            ),
            (Some(true), Some((7, 5, 2)))
        );
        assert_eq!(
            context
                .assigned_endpoints
                .iter()
                .map(|endpoint| (endpoint.label.as_str(), endpoint.enabled))
                .collect::<Vec<_>>(),
            [("First fixture", true), ("Second fixture", false)]
        );
        assert_eq!(
            context.assigned_endpoints[0]
                .health
                .as_ref()
                .map(|facts| (facts.passed, facts.failed)),
            Some((2, 1))
        );
        assert_eq!(
            context.assigned_endpoints[0]
                .health
                .as_ref()
                .unwrap()
                .checked_at
                .as_deref(),
            Some("2026-01-03T22:04:05.123Z")
        );
        let AdminUserContextOutcome::Available(old) = data.load(admin, "2").await.unwrap() else {
            panic!("disabled user is still an admin target")
        };
        assert!(!old.account_enabled && !old.client_enabled);
        assert!(old.happ.is_none() && old.assigned_endpoints.is_empty());
        assert_eq!(old.smart_dns_enabled, Some(false));

        lab.sql("update accounts set display_name='Changed fixture' where id=3; update endpoint_health set pass_count=4 where endpoint_id='first'");
        let AdminUserContextOutcome::Available(fresh) = data.load(admin, "3").await.unwrap() else {
            panic!("must read fresh fields")
        };
        assert_eq!(fresh.display_name, "Changed fixture");
        assert_eq!(
            fresh.assigned_endpoints[0].health.as_ref().unwrap().passed,
            4
        );
        lab.sql("drop table endpoint_health");
        assert!(matches!(
            data.load(admin, "3").await,
            Err(AdminUserContextUnavailable)
        ));
        assert!(matches!(
            data.load(Some("ordinary-user"), "3").await.unwrap(),
            AdminUserContextOutcome::Forbidden
        ));
        pool.close().await;
    }
    #[test]
    #[ignore = "requires explicit fixture PostgreSQL executables; uses an isolated private socket"]
    fn candidate_overview_uses_trusted_session_and_never_replaces_the_interactive_route() {
        let lab = Lab::start();
        lab.sql(SEED);
        lab.sql(r#"
          alter table endpoints add column label text not null default 'Fixture', add column kind text not null default 'relay',
            add column enabled bool not null default true;
          update endpoints set label = 'First fixture' where id = 'first';
          update endpoints set label = 'Second fixture', enabled = false where id = 'second';
          alter table happ_installs add column install_limit integer not null default 5;
          insert into endpoints values
            ('unknown',30,'Unknown fixture','relay',true),('stale',40,'Stale fixture','relay',true),
            ('failed',50,'Failed fixture','relay',true);
          insert into client_profiles values (31,'unknown'),(31,'stale'),(31,'failed');
          update endpoint_health set pass_count=3, fail_count=0, checked_at=now()-interval '10 minutes' where endpoint_id='first';
          insert into endpoint_health values
            ('stale',null,null,null,3,0,'[]',now()-interval '76 minutes'),
            ('failed',null,null,null,1,2,'[]',now()-interval '10 minutes');
          update accounts set display_name='<Real & scoped>' where id=3;
        "#);
        let mut command = binary();
        command
            .env_clear()
            .args(["--admin-users-pg-env", PG_ENV])
            .env(PG_ENV, lab.settings());
        let (_running, address) = listen(&mut command);
        let section = "/candidate/admin/users/3/overview";
        let admin = Some("vpn_panel_sid=eligible-admin");
        assert_eq!(request(&address, "/admin/users/3", admin).0, 404);
        let (status, denied) = request(&address, section, None);
        assert_eq!(status, 401);
        assert!(!denied.contains("scoped"));
        for cookie in ["expired-admin", "ordinary-user", "disabled-admin"] {
            assert_eq!(
                request(&address, section, Some(&format!("vpn_panel_sid={cookie}"))).0,
                401
            );
        }
        let (status, headers, body) = request_http(&address, section, None, Some("text/html"));
        assert_eq!(status, 302);
        assert!(headers.contains("\r\nlocation: /admin\r\n"));
        assert!(headers.contains("cache-control: no-store"));
        assert!(body.is_empty());
        let (status, headers, html) = request_http(&address, section, admin, Some("text/html"));
        assert_eq!(status, 200);
        assert!(headers.contains("content-type: text/html; charset=utf-8"));
        assert!(headers.contains("cache-control: no-store"));
        assert!(html.contains("&lt;Real &amp; scoped&gt;"));
        assert!(!html.contains("<Real & scoped>"));
        assert!(!html.contains("fixture-current"));
        assert!(!html.contains("dns-fixture"));
        assert!(html.contains("Device report summary not loaded."));
        for (label, badge) in [
            ("First fixture", "Works"),
            ("Second fixture", "Disabled"),
            ("Unknown fixture", "Not checked"),
            ("Stale fixture", "Not checked"),
            ("Failed fixture", "Error"),
        ] {
            let at = html.find(label).unwrap();
            let item = html[at..].split("</li>").next().unwrap();
            assert!(item.contains(badge), "{item}");
        }
        assert_eq!(
            request(&address, "/candidate/admin/users/999/overview", admin).0,
            404
        );
        lab.sql("drop table endpoint_health");
        let (status, error) = request(&address, section, admin);
        assert_eq!(status, 500);
        assert!(!error.contains("endpoint_health") && !error.contains("scoped"));
        assert_eq!(request(&address, section, None).0, 401);
    }
}
