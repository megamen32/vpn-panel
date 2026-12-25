#![cfg(all(unix, feature = "subscription-pg-sqlx"))]

use serde_json::json;
use std::{
    fs::{self, DirBuilder},
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const OWNER: &str = "fixture_owner";
const ACTOR: &str = "fixture_logout";
const PORT: &str = "55474";

struct Lab {
    root: PathBuf,
    pg: PathBuf,
}
impl Lab {
    fn command(&self, binary: &str) -> Command {
        let mut command = Command::new(self.pg.join(binary));
        command.env_clear().current_dir(&self.root);
        command
    }
    fn start(parent: &Path, pg: PathBuf) -> Self {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = parent.join(format!("logout-{}-{nonce}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let lab = Self { root, pg };
        let result = lab.command("initdb").args(["-D","data","--no-locale","-U",OWNER,"-A","trust"]).output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        let options = format!("-k {} -p {PORT} -c listen_addresses=''", lab.root.display());
        let result = lab.command("pg_ctl").args(["-D","data","-l","postgres.log","-w","-o",&options,"start"]).output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        lab
    }
    fn sql(&self, input: &str) -> String {
        let result = self.command("psql").arg("-h").arg(&self.root)
            .args(["-X","--no-password","-p",PORT,"-U",OWNER,"-d","postgres","-At","-v","ON_ERROR_STOP=1","-c",input])
            .output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        String::from_utf8(result.stdout).unwrap()
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let stopped = self.command("pg_ctl").args(["-D","data","-m","fast","-w","stop"])
            .output().is_ok_and(|output| output.status.success());
        if stopped || !self.root.join("data/postmaster.pid").exists() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

struct Panel(Child);
impl Drop for Panel {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn post(address: &str, cookie: Option<&str>) -> (String, String) {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let cookie = cookie.map_or(String::new(), |value| format!("Cookie: vpn_panel_sid={value}\r\n"));
    write!(stream, "POST /api/logout HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Length: 0\r\n{cookie}\r\n").unwrap();
    let mut result = String::new();
    stream.read_to_string(&mut result).unwrap();
    let (headers, body) = result.split_once("\r\n\r\n").unwrap();
    (headers.to_owned(), body.to_owned())
}

#[test]
#[ignore = "requires an explicitly staged executable and fresh local PostgreSQL fixture"]
fn installed_binary_revokes_only_its_parsed_session_with_the_dedicated_sql_actor() {
    let root = fs::canonicalize(std::env::var_os("BEZ_PANEL_LOGOUT_FIXTURE_ROOT").unwrap()).unwrap();
    assert!(root.starts_with("/var/tmp") && root.file_name().unwrap().to_string_lossy().starts_with("bezvpn-logout-build."));
    assert!(root.to_string_lossy().bytes().all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b)));
    let pg = fs::canonicalize(std::env::var_os("BEZ_PANEL_DISPOSABLE_PG_BIN").unwrap()).unwrap();
    let staged = root.join("installed/bez-panel-server");
    assert!(staged.is_file() && !staged.is_symlink());
    let lab = Lab::start(&root, pg);
    lab.sql(r#"
        do $$ begin
            if inet_server_addr() is not null or current_setting('listen_addresses') <> '' then
                raise exception 'not an isolated fixture';
            end if;
        end $$;
        create role fixture_logout login noinherit;
        create table sessions(id text primary key);
        create table retained(sid text references sessions(id) on delete restrict);
        insert into sessions values ('fixture-delete'), ('fixture-retained'), ('fixture-other');
        insert into retained values ('fixture-retained');
        grant select(id), delete on sessions to fixture_logout;
    "#);
    assert_eq!(lab.sql("select has_table_privilege('fixture_logout','sessions','INSERT'),has_table_privilege('fixture_logout','sessions','UPDATE')").trim(), "f|f");
    let config = json!({"socket":lab.root,"port":55474,"user":ACTOR,"database":"postgres"}).to_string();
    let mut panel = Panel(Command::new(staged).env_clear().env("BEZ_TEST_LOGOUT_PG", config)
        .arg(&lab.root).args(["0","https://panel.example.test","--session-logout-pg-env","BEZ_TEST_LOGOUT_PG"])
        .stdout(Stdio::piped()).spawn().unwrap());
    let mut address = String::new();
    BufReader::new(panel.0.stdout.take().unwrap()).read_line(&mut address).unwrap();
    let address = address.trim();
    assert!(address.starts_with("127.0.0.1:"));
    for cookie in [None, Some("fixture%2Ddelete"), Some("fixture-delete")] {
        let (header, body) = post(address, cookie);
        assert!(header.starts_with("HTTP/1.1 302 "));
        assert!(header.contains("\r\nlocation: /login"));
        assert!(header.contains("\r\nset-cookie: vpn_panel_sid=; Max-Age=0; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=Lax"));
        assert!(body.is_empty());
    }
    let (headers, body) = post(address, Some("fixture-retained"));
    assert!(headers.starts_with("HTTP/1.1 500 "));
    assert!(!headers.contains("set-cookie:"));
    assert!(!headers.contains("location:"));
    assert!(!body.contains("fixture-retained"));
    assert_eq!(lab.sql("select id from sessions order by id"), "fixture-other\nfixture-retained\n");
}

#[test]
fn dedicated_startup_rejects_missing_invalid_or_shared_settings_before_listen() {
    let binary = env!("CARGO_BIN_EXE_bez-panel-server");
    for (flags, input, expected) in [
        (vec!["--session-logout-pg-env", "BEZ_TEST_LOGOUT_PG"], None, "session logout database configuration is required"),
        (vec!["--session-logout-pg-env", "BEZ_TEST_LOGOUT_PG"], Some("unreadable-fixture"), "invalid session logout database configuration"),
        (vec!["--admin-users-pg-env","BEZ_TEST_LOGOUT_PG","--session-logout-pg-env","BEZ_TEST_LOGOUT_PG"], None, "usage: bez-panel-server"),
    ] {
        let mut command = Command::new(binary);
        command.env_clear().arg(std::env::temp_dir()).args(["0","https://panel.example.test"]).args(flags);
        if let Some(input) = input { command.env("BEZ_TEST_LOGOUT_PG", input); }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty(), "invalid startup must not advertise a listener");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{stderr}");
        assert!(!stderr.contains("unreadable-fixture"));
    }
}
