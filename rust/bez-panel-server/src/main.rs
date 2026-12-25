mod vps_config_plan_cli;
use std::{io, net::Ipv4Addr, path::PathBuf};
use tokio::net::TcpListener;

#[cfg(all(feature="subscription-pg-sqlx",target_os="linux"))]
type DeliveryRuntime=bez_panel_server::smart_dns_delivery_http::SmartDnsDeliveryConfig;
#[cfg(not(all(feature="subscription-pg-sqlx",target_os="linux")))]
type DeliveryRuntime=();

const USAGE: &str = "usage: bez-panel-server <asset-directory> <loopback-port> <public-base-url> [--admin-users-pg-env NAME [--smart-dns-delivery-manifest FILE]] [--diagnostic-mobileconfig-ascii-pg-env NAME] [--session-logout-pg-env NAME] [--session-login-pg-env NAME] [--diagnostic-sing-box-ascii-pg-env NAME --sing-box-settings FILE] [--service-catalog-plan-manifest FILE [--service-catalog-source-manifest FILE [--catalog-legacy-owner-path FILE [--smart-dns-page-manifest FILE]]]] [--account-settings-manifest FILE] [--vpn-tests-read-pg-env NAME [--vpn-tests-artifact-root DIRECTORY [--probe-results-read]] [--admin-tests-page-manifest FILE [--admin-tests-targets-write]]] [--probe-fixture-owner DIRECTORY] [--admin-account-writer-pg-env NAME [--admin-account-settings-write]] [--admin-happ-settings-pg-env NAME] [--admin-detail-manifest FILE] [--geo-auto-status [--admin-dashboard-manifest FILE]] [--smart-dns-allowlist-manifest FILE] [--admin-account-create-pg-env NAME] [--admin-token-rotate-pg-env NAME] [--diagnostic-macos-config] [--admin-smart-dns-writer-pg-env NAME] [--admin-account-delete-fixture-pg-env NAME] [--admin-endpoint-health-fixture-pg-env NAME]";

struct Startup {
    asset_root: PathBuf,
    port: u16,
    public_base_url: String,
    pg_env: Option<String>,
    mobileconfig_pg_env: Option<String>,
    delivery_manifest: Option<PathBuf>,
    session_logout_env: Option<String>,
    session_login_env: Option<String>,
    sing_box: Option<(String, PathBuf)>,
    catalog_plan_manifest: Option<PathBuf>,
    catalog_source_manifest: Option<PathBuf>,
    catalog_legacy_owner_path: Option<PathBuf>,
    smart_dns_page_manifest: Option<PathBuf>,
    account_settings_manifest: Option<PathBuf>,
    vpn_tests_read_env: Option<String>,
    vpn_tests_artifact_root: Option<PathBuf>,
    probe_results_read: bool,
    admin_tests_page_manifest: Option<PathBuf>,
    admin_tests_targets_write: bool,
    probe_fixture_owner: Option<PathBuf>,
    admin_account_writer_env: Option<String>,
    admin_account_settings_write: bool,
    admin_happ_settings_env: Option<String>,
    admin_detail_manifest: Option<PathBuf>,
    geo_auto_status: bool,
    admin_dashboard_manifest: Option<PathBuf>,
    smart_dns_allowlist_manifest: Option<PathBuf>,
    admin_account_create_env: Option<String>,
    admin_token_rotate_env: Option<String>,
    diagnostic_macos_config: bool,
    admin_smart_dns_writer_env: Option<String>,
    admin_account_delete_fixture_env: Option<String>,
    admin_endpoint_health_fixture_env: Option<String>,
}

fn args() -> io::Result<Startup> {
    let mut args = std::env::args_os().skip(1).peekable();
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    let root = PathBuf::from(
        args.next()
            .filter(|arg| !arg.is_empty())
            .ok_or_else(invalid)?,
    );
    let port = args
        .next()
        .and_then(|arg| arg.to_str()?.parse::<u16>().ok())
        .ok_or_else(invalid)?;
    let public_base_url = args
        .next()
        .and_then(|arg| arg.into_string().ok())
        .ok_or_else(invalid)?;
    fn pg_env_name(args: &mut impl Iterator<Item = std::ffi::OsString>) -> io::Result<String> {
        args.next()
            .and_then(|arg| arg.into_string().ok())
            .filter(|name| {
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, USAGE))
    }
    let selected = if args
        .peek()
        .is_some_and(|flag| flag == "--admin-users-pg-env")
    {
        args.next();
        Some(pg_env_name(&mut args)?)
    } else {
        None
    };
    let delivery_manifest = if args
        .peek()
        .is_some_and(|flag| flag == "--smart-dns-delivery-manifest")
    {
        if selected.is_none() {
            return Err(invalid());
        }
        args.next();
        Some(PathBuf::from(
            args.next()
                .filter(|arg| !arg.is_empty())
                .ok_or_else(invalid)?,
        ))
    } else {
        None
    };
    let mobileconfig_pg_env = if args
        .peek()
        .is_some_and(|flag| flag == "--diagnostic-mobileconfig-ascii-pg-env")
    {
        args.next();
        Some(pg_env_name(&mut args)?)
    } else {
        None
    };
    if selected.is_some() && selected == mobileconfig_pg_env {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "admin and mobileconfig database configuration must use distinct environment names",
        ));
    }
    let session_logout_env = if args
        .peek()
        .is_some_and(|flag| flag == "--session-logout-pg-env")
    {
        args.next();
        Some(pg_env_name(&mut args)?)
    } else {
        None
    };
    let session_login_env = if args
        .peek()
        .is_some_and(|flag| flag == "--session-login-pg-env")
    {
        args.next();
        Some(pg_env_name(&mut args)?)
    } else {
        None
    };
    let sing_box = if args
        .peek()
        .is_some_and(|flag| flag == "--diagnostic-sing-box-ascii-pg-env")
    {
        args.next();
        let name = pg_env_name(&mut args)?;
        if !args
            .next()
            .is_some_and(|flag| flag == "--sing-box-settings")
            || [
                selected.as_ref(),
                mobileconfig_pg_env.as_ref(),
                session_logout_env.as_ref(),
                session_login_env.as_ref(),
            ]
            .into_iter()
            .flatten()
            .any(|other| other == &name)
        {
            return Err(invalid());
        }
        let settings = PathBuf::from(
            args.next()
                .filter(|arg| !arg.is_empty())
                .ok_or_else(invalid)?,
        );
        Some((name, settings))
    } else {
        None
    };
    let catalog_plan_manifest = if args
        .peek()
        .is_some_and(|flag| flag == "--service-catalog-plan-manifest")
    {
        if selected.is_none() {
            return Err(invalid());
        }
        args.next();
        Some(PathBuf::from(
            args.next()
                .filter(|arg| !arg.is_empty())
                .ok_or_else(invalid)?,
        ))
    } else {
        None
    };
    let catalog_source_manifest = if args.peek().is_some_and(|flag| flag == "--service-catalog-source-manifest") {
        if catalog_plan_manifest.is_none() { return Err(invalid()); }
        args.next();
        Some(PathBuf::from(args.next().filter(|arg| !arg.is_empty()).ok_or_else(invalid)?))
    } else { None };
    let catalog_legacy_owner_path = if args.peek().is_some_and(|flag| flag == "--catalog-legacy-owner-path") {
        if catalog_source_manifest.is_none() { return Err(invalid()); }
        args.next();
        Some(PathBuf::from(args.next().filter(|arg| !arg.is_empty()).ok_or_else(invalid)?))
    } else { None };
    let smart_dns_page_manifest=if args.peek().is_some_and(|flag|flag=="--smart-dns-page-manifest"){
        if catalog_legacy_owner_path.is_none()||delivery_manifest.is_none(){return Err(invalid())}
        args.next();
        Some(PathBuf::from(args.next().filter(|arg|!arg.is_empty()).ok_or_else(invalid)?))
    }else{None};
    let account_settings_manifest = if args.peek().is_some_and(|flag| flag == "--account-settings-manifest") {
        if session_login_env.is_none() {
            return Err(invalid());
        }
        args.next();
        Some(PathBuf::from(args.next().filter(|arg| !arg.is_empty()).ok_or_else(invalid)?))
    } else {
        None
    };
    let vpn_tests_read_env = if args.peek().is_some_and(|flag| flag == "--vpn-tests-read-pg-env") {
        if selected.is_none(){return Err(invalid())}
        args.next();
        let name=pg_env_name(&mut args)?;
        if [selected.as_ref(),mobileconfig_pg_env.as_ref(),session_logout_env.as_ref(),
            session_login_env.as_ref(),sing_box.as_ref().map(|(name,_)|name)]
            .into_iter().flatten().any(|other|other==&name){return Err(invalid())}
        Some(name)
    }else{None};
    let vpn_tests_artifact_root=if args.peek().is_some_and(|flag|flag=="--vpn-tests-artifact-root"){
        if vpn_tests_read_env.is_none(){return Err(invalid())}
        args.next();
        Some(PathBuf::from(args.next().filter(|arg|!arg.is_empty()).ok_or_else(invalid)?))
    }else{None};
    let probe_results_read=if args.peek().is_some_and(|flag|flag=="--probe-results-read"){
        if vpn_tests_artifact_root.is_none(){return Err(invalid())}
        args.next();true
    }else{false};
    let admin_tests_page_manifest=if args.peek().is_some_and(|flag|flag=="--admin-tests-page-manifest"){
        if vpn_tests_read_env.is_none(){return Err(invalid())}
        args.next();
        Some(PathBuf::from(args.next().filter(|arg|!arg.is_empty()).ok_or_else(invalid)?))
    }else{None};
    let admin_tests_targets_write=if args.peek().is_some_and(|flag|flag=="--admin-tests-targets-write"){
        if admin_tests_page_manifest.is_none(){return Err(invalid())}
        args.next();true
    }else{false};
    let probe_fixture_owner=if args.peek().is_some_and(|flag|flag=="--probe-fixture-owner"){
        if selected.is_none(){return Err(invalid())}
        args.next();
        Some(PathBuf::from(args.next().filter(|arg|!arg.is_empty()).ok_or_else(invalid)?))
    }else{None};
    let admin_account_writer_env=if args.peek().is_some_and(|flag|flag=="--admin-account-writer-pg-env"){
        if selected.is_none(){return Err(invalid())}
        args.next();
        let name=pg_env_name(&mut args)?;
        if [selected.as_ref(),mobileconfig_pg_env.as_ref(),session_logout_env.as_ref(),
            session_login_env.as_ref(),sing_box.as_ref().map(|(name,_)|name),vpn_tests_read_env.as_ref()]
            .into_iter().flatten().any(|other|other==&name){return Err(invalid())}
        Some(name)
    }else{None};
    let admin_account_settings_write=if args.peek().is_some_and(|flag|flag=="--admin-account-settings-write"){
        if admin_account_writer_env.is_none(){return Err(invalid())}
        args.next();true
    }else{false};
    let admin_happ_settings_env=if args.peek().is_some_and(|flag|flag=="--admin-happ-settings-pg-env"){
        if selected.is_none(){return Err(invalid())}
        args.next();
        let name=pg_env_name(&mut args)?;
        if [selected.as_ref(),mobileconfig_pg_env.as_ref(),session_logout_env.as_ref(),
            session_login_env.as_ref(),sing_box.as_ref().map(|(name,_)|name),vpn_tests_read_env.as_ref(),admin_account_writer_env.as_ref()]
            .into_iter().flatten().any(|other|other==&name){return Err(invalid())}
        Some(name)
    }else{None};
    let admin_detail_manifest=if args.peek().is_some_and(|flag|flag=="--admin-detail-manifest"){
        if selected.is_none()||account_settings_manifest.is_none(){return Err(invalid())}
        args.next();
        let path=PathBuf::from(args.next().filter(|v|!v.is_empty()).ok_or_else(invalid)?);
        if !path.is_absolute(){return Err(invalid())}
        Some(path)
    }else{None};
    let geo_auto_status=if args.peek().is_some_and(|flag|flag=="--geo-auto-status"){
        if selected.is_none(){return Err(invalid())}
        args.next();true
    }else{false};
    let admin_dashboard_manifest=if args.peek().is_some_and(|flag|flag=="--admin-dashboard-manifest"){
        if selected.is_none()||account_settings_manifest.is_none()||!geo_auto_status{return Err(invalid())}
        args.next();
        let path=PathBuf::from(args.next().filter(|v|!v.is_empty()).ok_or_else(invalid)?);
        if !path.is_absolute(){return Err(invalid())}
        Some(path)
    }else{None};
    let smart_dns_allowlist_manifest=if args.peek().is_some_and(|flag|flag=="--smart-dns-allowlist-manifest"){
        if selected.is_none(){return Err(invalid())}
        args.next();
        let path=PathBuf::from(args.next().filter(|v|!v.is_empty()).ok_or_else(invalid)?);
        if !path.is_absolute(){return Err(invalid())}
        Some(path)
    }else{None};
    let admin_account_create_env=if args.peek().is_some_and(|flag|flag=="--admin-account-create-pg-env"){
        if selected.is_none(){return Err(invalid())}
        args.next();let name=pg_env_name(&mut args)?;
        if [selected.as_ref(),session_login_env.as_ref(),session_logout_env.as_ref(),mobileconfig_pg_env.as_ref(),sing_box.as_ref().map(|(n,_)|n),vpn_tests_read_env.as_ref(),admin_account_writer_env.as_ref(),admin_happ_settings_env.as_ref()].into_iter().flatten().any(|other|other==&name){return Err(invalid())}
        Some(name)
    }else{None};
    let admin_token_rotate_env=if args.peek().is_some_and(|flag|flag=="--admin-token-rotate-pg-env"){
        if selected.is_none(){return Err(invalid())}
        args.next();let name=pg_env_name(&mut args)?;
        if [selected.as_ref(),session_login_env.as_ref(),session_logout_env.as_ref(),mobileconfig_pg_env.as_ref(),sing_box.as_ref().map(|(n,_)|n),vpn_tests_read_env.as_ref(),admin_account_writer_env.as_ref(),admin_happ_settings_env.as_ref(),admin_account_create_env.as_ref()].into_iter().flatten().any(|other|other==&name){return Err(invalid())}
        Some(name)
    }else{None};
    let diagnostic_macos_config=if args.peek().is_some_and(|flag|flag=="--diagnostic-macos-config"){
        if sing_box.is_none()||delivery_manifest.is_none()||selected.is_none(){return Err(invalid())}
        args.next();true
    }else{false};
    let admin_smart_dns_writer_env=if args.peek().is_some_and(|flag|flag=="--admin-smart-dns-writer-pg-env"){
        if selected.is_none(){return Err(invalid())}
        args.next();let name=pg_env_name(&mut args)?;
        if [selected.as_ref(),session_login_env.as_ref(),session_logout_env.as_ref(),mobileconfig_pg_env.as_ref(),sing_box.as_ref().map(|(n,_)|n),vpn_tests_read_env.as_ref(),admin_account_writer_env.as_ref(),admin_happ_settings_env.as_ref(),admin_account_create_env.as_ref(),admin_token_rotate_env.as_ref()].into_iter().flatten().any(|other|other==&name){return Err(invalid())}
        Some(name)
    }else{None};
    let admin_account_delete_fixture_env=if args.peek().is_some_and(|flag|flag=="--admin-account-delete-fixture-pg-env"){
        if selected.is_none(){return Err(invalid())}
        args.next();let name=pg_env_name(&mut args)?;
        if [selected.as_ref(),session_login_env.as_ref(),session_logout_env.as_ref(),mobileconfig_pg_env.as_ref(),sing_box.as_ref().map(|(n,_)|n),vpn_tests_read_env.as_ref(),admin_account_writer_env.as_ref(),admin_happ_settings_env.as_ref(),admin_account_create_env.as_ref(),admin_token_rotate_env.as_ref(),admin_smart_dns_writer_env.as_ref()].into_iter().flatten().any(|other|other==&name){return Err(invalid())}
        Some(name)
    }else{None};
    let admin_endpoint_health_fixture_env=if args.peek().is_some_and(|flag|flag=="--admin-endpoint-health-fixture-pg-env"){
        if selected.is_none(){return Err(invalid())}
        args.next();let name=pg_env_name(&mut args)?;
        if [selected.as_ref(),session_login_env.as_ref(),session_logout_env.as_ref(),mobileconfig_pg_env.as_ref(),sing_box.as_ref().map(|(n,_)|n),vpn_tests_read_env.as_ref(),admin_account_writer_env.as_ref(),admin_happ_settings_env.as_ref(),admin_account_create_env.as_ref(),admin_token_rotate_env.as_ref(),admin_smart_dns_writer_env.as_ref(),admin_account_delete_fixture_env.as_ref()].into_iter().flatten().any(|other|other==&name){return Err(invalid())}
        Some(name)
    }else{None};
    if args.next().is_some()
        || session_login_env.as_ref().is_some_and(|name| {
            [selected.as_ref(), mobileconfig_pg_env.as_ref(), session_logout_env.as_ref()]
                .into_iter().flatten().any(|other| other == name)
        })
        || session_logout_env.as_ref().is_some_and(|name| {
            selected.as_ref() == Some(name) || mobileconfig_pg_env.as_ref() == Some(name)
        })
    {
        return Err(invalid());
    }
    Ok(Startup {
        asset_root: root,
        port,
        public_base_url,
        pg_env: selected,
        mobileconfig_pg_env,
        delivery_manifest,
        session_logout_env,
        session_login_env,
        sing_box,
        catalog_plan_manifest,
        catalog_source_manifest,
        catalog_legacy_owner_path,
        smart_dns_page_manifest,
        account_settings_manifest,
        vpn_tests_read_env,
        vpn_tests_artifact_root,
        probe_results_read,
        admin_tests_page_manifest,
        admin_tests_targets_write,
        probe_fixture_owner,
        admin_account_writer_env,
        admin_account_settings_write,
        admin_happ_settings_env,
        admin_detail_manifest,
        geo_auto_status,
        admin_dashboard_manifest,
        smart_dns_allowlist_manifest,
        admin_account_create_env,
        admin_token_rotate_env,
        diagnostic_macos_config,
        admin_smart_dns_writer_env,
        admin_account_delete_fixture_env,
        admin_endpoint_health_fixture_env,
    })
}

fn probe_fixture_owner_cli() -> Option<io::Result<()>> {
    let mut args=std::env::args_os().skip(1);
    let command=args.next()?;
    if command!="--initialize-probe-fixture-owner"&&command!="--rollback-probe-fixture-owner"{return None}
    Some((|| {
        let path=PathBuf::from(args.next().ok_or_else(||io::Error::other("probe fixture directory required"))?);
        if args.next().is_some(){return Err(io::Error::other("unexpected probe fixture arguments"))}
        #[cfg(all(target_os="linux",feature="subscription-pg-sqlx"))]
        {
            use bez_panel_server::probe_persistent_fixture::{initialize_fixture,rollback_fixture};
            let result=if command=="--initialize-probe-fixture-owner"{initialize_fixture(&path)}else{rollback_fixture(&path)};
            result.map_err(|_|io::Error::other("probe fixture owner transition rejected"))
        }
        #[cfg(not(all(target_os="linux",feature="subscription-pg-sqlx")))]
        {let _=path;Err(io::Error::other("probe fixture owner requires Linux SQLx native build"))}
    })())
}
fn test_plan_owner_cli() -> Option<io::Result<()>> {
    let mut args=std::env::args_os().skip(1);
    let command=args.next()?;
    if command!="--fence-test-plan"&&command!="--rollback-test-plan"{return None}
    Some((|| {
        let path=PathBuf::from(args.next().ok_or_else(||io::Error::other("test plan owner path required"))?);
        let sha=args.next().and_then(|v|v.into_string().ok()).filter(|v|v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())).ok_or_else(||io::Error::other("exact test plan SHA256 required"))?;
        if args.next().is_some(){return Err(io::Error::other("unexpected test plan owner arguments"))}
        #[cfg(all(target_os="linux",feature="subscription-pg-sqlx"))]
        {
            use bez_panel_server::test_plan_owner::{TestPlanOwner,cli_error};
            let result=if command=="--fence-test-plan"{TestPlanOwner::fence(&path,&sha)}else{TestPlanOwner::rollback(&path,&sha)};
            result.map_err(cli_error)
        }
        #[cfg(not(all(target_os="linux",feature="subscription-pg-sqlx")))]
        {let _=(path,sha);Err(io::Error::other("test plan owner requires Linux SQLx native build"))}
    })())
}
fn catalog_publication() -> Option<io::Result<()>> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next()?;
    if command == "--plan-vps-config" {
        return Some(if args.next().is_none() {
            vps_config_plan_cli::run(io::stdin().lock(), io::stdout().lock())
        } else {
            Err(io::Error::new(io::ErrorKind::InvalidInput,
                "usage: bez-panel-server --plan-vps-config < REQUEST.json"))
        });
    }
    if ["--fence-legacy-catalog", "--activate-catalog-fence", "--rollback-catalog-fence"].iter().any(|flag| command == *flag) {
        let legacy = args.next().map(PathBuf::from);
        let manifest = args.next().map(PathBuf::from);
        return Some(match (legacy, manifest, args.next()) {
            (Some(legacy), Some(manifest), None) => owner_handoff_cli(&command, &legacy, &manifest),
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput,
                "catalog handoff requires absolute legacy draft and generation manifest paths")),
        });
    }
    if command == "--capture-catalog-sources" {
        return Some(if args.next().is_none() { capture_sources_cli() }
            else { Err(io::Error::new(io::ErrorKind::InvalidInput, "usage: bez-panel-server --capture-catalog-sources < PATHS.json")) });
    }
    if command == "--publish-catalog-sources" {
        let generation = args.next().map(PathBuf::from);
        let source = args.next().map(PathBuf::from);
        return Some(match (generation, source, args.next()) {
            (Some(generation), Some(source), None) => publish_sources_cli(generation, source),
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput,
                "usage: bez-panel-server --publish-catalog-sources ABS_GENERATION_MANIFEST ABS_SOURCE_MANIFEST")),
        });
    }
    let publishing = command == "--publish-catalog-generation";
    if !publishing && command != "--save-catalog-draft" {
        return None;
    }
    let path = args.next().map(PathBuf::from);
    if path.is_none() || args.next().is_some() {
        return Some(Err(io::Error::new(io::ErrorKind::InvalidInput,
            "usage: bez-panel-server --publish-catalog-generation | --save-catalog-draft ABS_MANIFEST < REQUEST.json")));
    }
    let path=path.expect("explicit manifest");
    Some(if publishing { publish_generation_cli(path) } else { save_draft_cli(path) })
}

#[cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
fn owner_handoff_cli(command: &std::ffi::OsStr, legacy: &std::path::Path, manifest: &std::path::Path) -> io::Result<()> {
    use bez_panel_server::service_catalog_plan_http::{catalog_owner_handoff,CatalogOwnerHandoff as Mode};
    let mode=match command.to_str(){
        Some("--fence-legacy-catalog")=>Mode::Fence,
        Some("--activate-catalog-fence")=>Mode::Activate,
        Some("--rollback-catalog-fence")=>Mode::Rollback,
        Some("--verify-catalog-fence")=>Mode::Verify,
        _=>return Err(io::Error::new(io::ErrorKind::InvalidInput,"invalid catalog owner handoff command")),
    };
    catalog_owner_handoff(mode,legacy,manifest)
      .map_err(|error|io::Error::other(format!("catalog owner handoff: {error:?}")))
}
#[cfg(not(all(target_os = "linux", feature = "subscription-pg-sqlx")))]
fn owner_handoff_cli(_: &std::ffi::OsStr, _: &std::path::Path, _: &std::path::Path) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported,"catalog owner handoff requires Linux SQLx feature"))
}

#[cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
fn capture_sources_cli() -> io::Result<()> {
    use std::io::Write;
    let manifest = bez_panel_server::service_catalog_plan_http::capture_catalog_sources(io::stdin().lock())
        .map_err(|error| io::Error::other(format!("catalog source capture: {error:?}")))?;
    writeln!(io::stdout().lock(), "{manifest}")
}

#[cfg(not(all(target_os = "linux", feature = "subscription-pg-sqlx")))]
fn capture_sources_cli() -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "catalog source capture requires Linux SQLx feature"))
}

#[cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
fn publish_sources_cli(generation: PathBuf, source: PathBuf) -> io::Result<()> {
    use std::io::Write;
    bez_panel_server::service_catalog_plan_http::publish_catalog_sources(&generation, &source)
        .map_err(|error| io::Error::other(format!("catalog source publication: {error:?}")))?;
    io::stdout().lock().write_all(b"{\"status\":\"published\"}\n")
}

#[cfg(not(all(target_os = "linux", feature = "subscription-pg-sqlx")))]
fn publish_sources_cli(_: PathBuf, _: PathBuf) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported,
        "catalog source publication requires Linux SQLx feature"))
}

#[cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
fn publish_generation_cli(path: PathBuf) -> io::Result<()> {
    use std::io::Write;
    bez_panel_server::service_catalog_plan_http::publish_catalog_generation(&path, io::stdin().lock())
        .map_err(|error| io::Error::other(format!("catalog generation publication: {error:?}")))?;
    io::stdout().lock().write_all(b"{\"status\":\"published\"}\n")
}

#[cfg(not(all(target_os = "linux", feature = "subscription-pg-sqlx")))]
fn publish_generation_cli(_: PathBuf) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported,
        "catalog generation publication requires Linux SQLx feature"))
}

#[cfg(all(target_os = "linux", feature = "subscription-pg-sqlx"))]
fn save_draft_cli(path: PathBuf) -> io::Result<()> {
    use std::io::Write;
    let result=bez_panel_server::service_catalog_plan_http::save_catalog_draft(&path,io::stdin().lock())
        .map_err(|error|io::Error::other(format!("catalog draft write: {error:?}")))?;
    writeln!(io::stdout().lock(), "{result}")
}

#[cfg(not(all(target_os = "linux", feature = "subscription-pg-sqlx")))]
fn save_draft_cli(_: PathBuf) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported,
        "catalog draft write requires Linux SQLx feature"))
}

fn inspect_admin_test_plan() -> io::Result<()> {
    use std::io::{Read, Write};
    const LIMIT: u64 = 1024 * 1024;
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid admin test plan input");
    if std::env::args_os().len() != 2 { return Err(invalid()); }
    let mut bytes = Vec::new();
    io::stdin().lock().take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT { return Err(invalid()); }
    let input = serde_json::from_slice(&bytes).map_err(|_|invalid())?;
    writeln!(io::stdout().lock(), "{}", bez_panel_server::admin_test_plan::inspect(&input))
}

mod production_readiness;

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    if std::env::args_os().nth(1).is_some_and(|argument| argument == "--verify-production-readiness") {
        let args=std::env::args().skip(2).collect::<Vec<_>>();
        let expected=args.first().filter(|v| args.len()==1 && v.len()<=32 &&
            v.split('.').count()==3 && v.split('.').all(|part| !part.is_empty() && part.bytes().all(|b|b.is_ascii_digit())))
            .ok_or_else(||io::Error::new(io::ErrorKind::InvalidInput,"usage: --verify-production-readiness CLIENT_VERSION"))?;
        let report=production_readiness::report(expected).map_err(|e|io::Error::new(io::ErrorKind::InvalidData,e))?;
        println!("{report}");
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,"production qualification incomplete"));
    }

    if std::env::args_os().nth(1).is_some_and(|argument| argument == "--inspect-admin-test-plan") {
        return inspect_admin_test_plan();
    }
    if let Some(result) = probe_fixture_owner_cli() { return result; }
    if let Some(result) = test_plan_owner_cli() { return result; }
    if let Some(result) = catalog_publication() {
        return result;
    }
    let Startup {
        asset_root,
        port,
        public_base_url,
        pg_env,
        mobileconfig_pg_env,
        delivery_manifest,
        session_logout_env,
        session_login_env,
        sing_box,
        catalog_plan_manifest,
        catalog_source_manifest,
        catalog_legacy_owner_path,
        smart_dns_page_manifest,
        account_settings_manifest,
        vpn_tests_read_env,
        vpn_tests_artifact_root,
        probe_results_read,
        admin_tests_page_manifest,
        admin_tests_targets_write,
        probe_fixture_owner,
        admin_account_writer_env,
        admin_account_settings_write,
        admin_happ_settings_env,
        admin_detail_manifest,
        geo_auto_status,
        admin_dashboard_manifest,
        smart_dns_allowlist_manifest,
        admin_account_create_env,
        admin_token_rotate_env,
        diagnostic_macos_config,
        admin_smart_dns_writer_env,
        admin_account_delete_fixture_env,
        admin_endpoint_health_fixture_env,
    } = args()?;
    if let Some(legacy)=catalog_legacy_owner_path.as_deref() {
        owner_handoff_cli(std::ffi::OsStr::new("--verify-catalog-fence"),legacy,
          catalog_plan_manifest.as_deref().ok_or_else(||io::Error::other("missing catalog owner manifest"))?)?;
    }
    let app = bez_panel_server::router(asset_root.clone(), &public_base_url).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid configured public base URL",
        )
    })?;
    if !tokio::fs::metadata(&asset_root).await?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "asset directory is required",
        ));
    }
    #[cfg(all(feature="subscription-pg-sqlx",target_os="linux"))]
    let delivery:Option<DeliveryRuntime>=delivery_manifest.as_deref().map(bez_panel_server::runtime_delivery::load_manifest).transpose()?;
    #[cfg(not(all(feature="subscription-pg-sqlx",target_os="linux")))]
    let delivery:Option<DeliveryRuntime>={
        if delivery_manifest.is_some(){return Err(io::Error::other("delivery manifest requires Linux startup"))}
        None
    };
    let app = match pg_env.as_deref() {
        Some(name) => with_admin_users(
            app,
            name,
            delivery.clone(),
            catalog_plan_manifest.as_deref(),
            catalog_source_manifest.as_deref(),
            smart_dns_page_manifest.as_deref(),
            vpn_tests_read_env.as_deref(),
            vpn_tests_artifact_root.as_deref(),
            probe_results_read,
            admin_tests_page_manifest.as_deref(),
            admin_tests_targets_write,
            probe_fixture_owner.as_deref(),
            account_settings_manifest.as_deref(),
            admin_account_writer_env.as_deref(),
            admin_account_settings_write,
            admin_happ_settings_env.as_deref(),
            geo_auto_status,
            admin_dashboard_manifest.as_deref(),
            smart_dns_allowlist_manifest.as_deref(),
            admin_account_create_env.as_deref(),
            admin_token_rotate_env.as_deref(),
            admin_smart_dns_writer_env.as_deref(),
            admin_account_delete_fixture_env.as_deref(),
            admin_endpoint_health_fixture_env.as_deref(),
            &public_base_url,
        ).await?,
        None => app,
    };
    let app = match session_logout_env.as_deref() {
        Some(name) => with_session_logout(app, name, pg_env.as_deref()).await?,
        None => app,
    };
    let app = if let Some(name) = mobileconfig_pg_env.as_deref() {
        with_diagnostic_mobileconfig(app, name).await?
    } else {
        app
    };
    let app = match session_login_env.as_deref() {
        Some(name) => with_session_login(
            app,
            name,
            [pg_env.as_deref(), mobileconfig_pg_env.as_deref(), session_logout_env.as_deref()],
        ).await?,
        None => app,
    };
    let app = if let Some((name, settings)) = sing_box.as_ref() {
        with_diagnostic_sing_box(app, name, settings, &public_base_url, if diagnostic_macos_config{delivery}else{None}).await?
    } else {
        app
    };
    let app = if let Some(settings) = account_settings_manifest.as_deref() {
        with_native_account(app, settings, &public_base_url, [
            session_login_env.as_deref(),
            pg_env.as_deref(),
            mobileconfig_pg_env.as_deref(),
            session_logout_env.as_deref(),
            sing_box.as_ref().map(|(name, _)| name.as_str()),
        ],admin_detail_manifest.as_deref()).await?
    } else {
        app
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    println!("{}", listener.local_addr()?);
    axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await
}

#[cfg(feature = "subscription-pg-sqlx")]
struct LocalAdminDatabase {
    socket: PathBuf,
    port: u16,
    user: String,
    database: String,
}

#[cfg(feature = "subscription-pg-sqlx")]
fn parse_admin_database(raw: &str) -> io::Result<LocalAdminDatabase> {
    use serde_json::Value;

    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid admin users database configuration",
        )
    };
    let value: Value = serde_json::from_str(raw).map_err(|_| invalid())?;
    let fields = value
        .as_object()
        .filter(|fields| fields.len() == 4)
        .ok_or_else(invalid)?;
    let text = |key| {
        fields
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty() && !value.bytes().any(|byte| byte.is_ascii_control()))
            .ok_or_else(invalid)
    };
    let socket = PathBuf::from(text("socket")?);
    if !socket.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "admin users database requires an absolute Unix socket",
        ));
    }
    let port = fields
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .filter(|port| *port != 0)
        .ok_or_else(invalid)?;
    Ok(LocalAdminDatabase {
        socket,
        port,
        user: text("user")?.to_owned(),
        database: text("database")?.to_owned(),
    })
}

#[cfg(feature = "subscription-pg-sqlx")]
async fn connect_local_database(database: LocalAdminDatabase, unavailable: &'static str) -> io::Result<sqlx::PgPool> {
    use sqlx::{
        postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
        ConnectOptions,
    };
    use std::time::Duration;

    // Candidate startup takes an explicit local socket, without libpq defaults or passwords.
    reject_ambient_pg()?;
    let options = PgConnectOptions::new_without_pgpass()
        .socket(database.socket)
        .port(database.port)
        .username(&database.user)
        .database(&database.database)
        .ssl_mode(PgSslMode::Disable)
        .disable_statement_logging();
    PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(options)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                unavailable,
            )
        })
}

#[cfg(all(target_os = "linux", feature = "native-login-runtime", feature = "native-install-grants"))]
async fn with_native_account(
    app: axum::Router,
    path: &std::path::Path,
    base: &str,
    other_envs: [Option<&str>; 5],
    detail_path: Option<&std::path::Path>,
) -> io::Result<axum::Router> {
    use bez_panel_server::runtime_account;
    let manifest = runtime_account::load_manifest(path, base)?;
    let bad_database = || io::Error::new(io::ErrorKind::InvalidInput, "invalid account read database configuration");
    let separate = || io::Error::new(io::ErrorKind::InvalidInput, "native account requires a separate account read database role");
    let raw = std::env::var(&manifest.read_pg_env).map_err(|_| bad_database())?;
    let database = parse_admin_database(&raw).map_err(|_| bad_database())?;
    for name in other_envs.into_iter().flatten() {
        let other = std::env::var(name).ok().and_then(|raw| parse_admin_database(&raw).ok());
        if name == manifest.read_pg_env || other.as_ref().is_none_or(|other| other.user == database.user) {
            return Err(separate());
        }
    }
    let app=if let Some(detail_path)=detail_path{
        use bez_panel_server::{runtime_admin_detail,admin_users_sqlx::SqlxAdminUsers};
        let detail=runtime_admin_detail::load_manifest(detail_path)?;
        let admin_env=other_envs[1].ok_or_else(||io::Error::other("admin detail requires admin database"))?;
        let read_db=|name:&str|std::env::var(name).map_err(|_|io::Error::other("admin detail database configuration is required")).and_then(|raw|parse_admin_database(&raw));
        let admin_db=read_db(admin_env)?;
        let detail_db=read_db(&detail.read_pg_env)?;
        let same_db=|a:&LocalAdminDatabase,b:&LocalAdminDatabase|a.socket==b.socket&&a.port==b.port&&a.database==b.database;
        if !same_db(&database,&admin_db)||!same_db(&admin_db,&detail_db)||detail_db.user==database.user||detail_db.user==admin_db.user{
          return Err(io::Error::other("admin detail requires a separate role on the same account and admin database"));
        }
        for name in other_envs.into_iter().flatten(){
          if name==detail.read_pg_env||read_db(name)?.user==detail_db.user{return Err(io::Error::other("admin detail requires independent reader role"))}
        }
        let admin=SqlxAdminUsers::from_pool(connect_local_database(admin_db,"admin session database is unavailable").await?);
        let reader=connect_local_database(detail_db,"admin detail reader database is unavailable").await?;
        runtime_admin_detail::mount_explicit(app,admin,reader,manifest.detail_settings(),detail).await?
    }else{app};
    let pool = connect_local_database(database, "account read database is unavailable").await?;
    runtime_account::mount_explicit(app, pool, manifest).await
}

#[cfg(not(all(target_os = "linux", feature = "native-login-runtime", feature = "native-install-grants")))]
async fn with_native_account(
    _app: axum::Router,
    _path: &std::path::Path,
    _base: &str,
    _other_envs: [Option<&str>; 5],
    _detail_path: Option<&std::path::Path>,
) -> io::Result<axum::Router> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "account settings require Linux native login and installer-grant features"))
}

#[cfg(feature = "native-login-runtime")]
async fn with_session_login(
    app: axum::Router,
    env_name: &str,
    other_envs: [Option<&str>; 3],
) -> io::Result<axum::Router> {
    use bez_panel_server::runtime_session_login::mount_scoped_session_login;
    let raw = std::env::var(env_name).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "session login database configuration is required")
    })?;
    let database = parse_admin_database(&raw).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid session login database configuration")
    })?;
    for name in other_envs.into_iter().flatten() {
        let other = std::env::var(name).ok().and_then(|raw| parse_admin_database(&raw).ok());
        if other.as_ref().is_none_or(|other| other.user == database.user) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "session login requires a separate database role"));
        }
    }
    let pool = connect_local_database(database, "session login database is unavailable").await?;
    mount_scoped_session_login(app, pool).await.map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "session login requires a scoped database role")
    })
}

#[cfg(not(feature = "native-login-runtime"))]
async fn with_session_login(
    _app: axum::Router,
    _env_name: &str,
    _other_envs: [Option<&str>; 3],
) -> io::Result<axum::Router> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "session login startup requires native-login-runtime"))
}

#[cfg(feature = "subscription-pg-sqlx")]
async fn with_session_logout(app: axum::Router, env_name: &str, admin_env: Option<&str>) -> io::Result<axum::Router> {
    use bez_panel_server::{session_logout_http::mount_session_logout, session_sqlx::SqlxSessionStore};
    let raw = std::env::var(env_name).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "session logout database configuration is required")
    })?;
    let database = parse_admin_database(&raw).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid session logout database configuration")
    })?;
    if let Some(name) = admin_env {
        let admin = std::env::var(name).ok().and_then(|raw| parse_admin_database(&raw).ok());
        if admin.as_ref().is_none_or(|admin| admin.user == database.user) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "session logout requires a separate database role"));
        }
    }
    let pool = connect_local_database(database, "session logout database is unavailable").await?;
    Ok(mount_session_logout(app, SqlxSessionStore::from_pool(pool)))
}

#[cfg(not(feature = "subscription-pg-sqlx"))]
async fn with_session_logout(_app: axum::Router, _env_name: &str, _admin_env: Option<&str>) -> io::Result<axum::Router> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "session logout startup requires the SQLx feature"))
}

#[cfg(feature = "subscription-pg-sqlx")]
async fn with_admin_users(
    app: axum::Router,
    env_name: &str,
    delivery: Option<DeliveryRuntime>,
    catalog_plan_manifest: Option<&std::path::Path>,
    catalog_source_manifest: Option<&std::path::Path>,
    smart_dns_page_manifest: Option<&std::path::Path>,
    vpn_tests_read_env: Option<&str>,
    vpn_tests_artifact_root: Option<&std::path::Path>,
    probe_results_read: bool,
    admin_tests_page_manifest: Option<&std::path::Path>,
    admin_tests_targets_write: bool,
    probe_fixture_owner: Option<&std::path::Path>,
    account_settings_manifest: Option<&std::path::Path>,
    admin_account_writer_env: Option<&str>,
    admin_account_settings_write: bool,
    admin_happ_settings_env: Option<&str>,
    geo_auto_status: bool,
    admin_dashboard_manifest: Option<&std::path::Path>,
    smart_dns_allowlist_manifest: Option<&std::path::Path>,
    admin_account_create_env: Option<&str>,
    admin_token_rotate_env: Option<&str>,
    admin_smart_dns_writer_env: Option<&str>,
    admin_account_delete_fixture_env: Option<&str>,
    admin_endpoint_health_fixture_env: Option<&str>,
    public_base_url: &str,
) -> io::Result<axum::Router> {
    #[cfg(not(target_os = "linux"))]
    if catalog_plan_manifest.is_some() || catalog_source_manifest.is_some() || smart_dns_page_manifest.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "catalog preview manifest requires Linux startup",
        ));
    }

    use bez_panel_server::{
        admin_user_context_sqlx::SqlxAdminUserContext,
        admin_users_http::{mount_admin_reads, mount_admin_user_overview},
        admin_users_sqlx::SqlxAdminUsers,
    };
    let raw = std::env::var(env_name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "admin users database configuration is required",
        )
    })?;
    let database = parse_admin_database(&raw)?;
    let admin_identity=(database.socket.clone(),database.port,database.user.clone(),database.database.clone());
    let pool = connect_local_database(database, "admin users database is unavailable").await?;
    #[cfg(target_os = "linux")]
    if let Some(sources) = catalog_source_manifest {
        let generation = catalog_plan_manifest.ok_or_else(||io::Error::other("catalog manifest is required"))?;
        bez_panel_server::service_catalog_plan_http::refresh_catalog_sources(generation,sources)
            .map_err(|error|io::Error::other(format!("catalog source startup: {error:?}")))?;
    }
    #[cfg(target_os = "linux")]
    let catalog_plan = catalog_plan_manifest
        .map(bez_panel_server::runtime_catalog_plan::load_runtime)
        .transpose()?;
    let admin = SqlxAdminUsers::from_pool(pool.clone());
    let app = mount_admin_reads(app, admin.clone());
    #[cfg(target_os="linux")]
    let geo_provider=if geo_auto_status{Some(bez_panel_server::runtime_geo_auto_status::GeoAutoProvider::from_system()?)}else{None};
    #[cfg(target_os="linux")]
    let app=if let Some(provider)=geo_provider.as_ref(){bez_panel_server::runtime_geo_auto_status::mount(app,admin.clone(),provider.clone())}else{app};
    #[cfg(not(target_os="linux"))]
    if geo_auto_status{return Err(io::Error::other("native GeoAuto status requires Linux startup"))}

    #[cfg(all(target_os="linux",feature="native-login-runtime",feature="native-install-grants"))]
    let app=if let Some(path)=admin_dashboard_manifest{
        let geo=geo_provider.as_ref().ok_or_else(||io::Error::other("native dashboard requires shared GeoAuto provider"))?;
        let account=account_settings_manifest.ok_or_else(||io::Error::other("native dashboard requires canonical account settings"))?;
        bez_panel_server::runtime_admin_dashboard::mount(app,admin.clone(),geo.clone(),path,account,public_base_url)?
    }else{app};
    #[cfg(not(all(target_os="linux",feature="native-login-runtime",feature="native-install-grants")))]
    if admin_dashboard_manifest.is_some(){return Err(io::Error::other("native dashboard requires Linux native build"))}

    #[cfg(target_os="linux")]
    let app=if let Some(path)=smart_dns_allowlist_manifest{
        bez_panel_server::runtime_smart_dns_allowlist::mount(app,admin.clone(),path,public_base_url)?
    }else{app};
    #[cfg(not(target_os="linux"))]
    if smart_dns_allowlist_manifest.is_some(){return Err(io::Error::other("native allowlist requires Linux startup"))}

    #[cfg(feature="native-login-runtime")]
    let app={
        let create_db=if let Some(name)=admin_account_create_env{
            let raw=std::env::var(name).map_err(|_|io::Error::other("account create configuration is required"))?;Some(parse_admin_database(&raw)?)
        }else{None};
        let rotate_db=if let Some(name)=admin_token_rotate_env{
            let raw=std::env::var(name).map_err(|_|io::Error::other("token rotate configuration is required"))?;Some(parse_admin_database(&raw)?)
        }else{None};
        for db in create_db.iter().chain(rotate_db.iter()){
            if db.socket!=admin_identity.0||db.port!=admin_identity.1||db.database!=admin_identity.3||db.user==admin_identity.2{
                return Err(io::Error::other("lifecycle requires separate roles on same admin database"))
            }
        }
        if create_db.as_ref().zip(rotate_db.as_ref()).is_some_and(|(a,b)|a.user==b.user){return Err(io::Error::other("create and rotate require distinct roles"))}
        let app=if let Some(db)=create_db{let writer=connect_local_database(db,"account create database unavailable").await?;
            bez_panel_server::runtime_account_lifecycle::mount_create(app,admin.clone(),writer,public_base_url).await?
        }else{app};
        if let Some(db)=rotate_db{let writer=connect_local_database(db,"token rotate database unavailable").await?;
            bez_panel_server::runtime_account_lifecycle::mount_rotate(app,admin.clone(),writer,public_base_url).await?
        }else{app}
    };
    #[cfg(feature="native-login-runtime")]
    let app=if let Some(name)=admin_smart_dns_writer_env{
        let raw=std::env::var(name).map_err(|_|io::Error::other("SmartDNS writer configuration is required"))?;
        let db=parse_admin_database(&raw)?;
        if db.socket!=admin_identity.0||db.port!=admin_identity.1||db.database!=admin_identity.3||db.user==admin_identity.2{return Err(io::Error::other("SmartDNS writer requires separate role on same admin database"))}
        let writer=connect_local_database(db,"SmartDNS writer database unavailable").await?;
        bez_panel_server::runtime_smart_dns_clients::mount(app,admin.clone(),writer,public_base_url).await?
    }else{app};
    #[cfg(all(feature="native-login-runtime",target_os="linux"))]
    let app=if let Some(name)=admin_account_delete_fixture_env{
        let raw=std::env::var(name).map_err(|_|io::Error::other("account delete fixture configuration is required"))?;
        let db=parse_admin_database(&raw)?;
        if db.socket!=admin_identity.0||db.port!=admin_identity.1||db.database!=admin_identity.3||db.user==admin_identity.2{return Err(io::Error::other("account delete fixture requires separate role on same admin database"))}
        let writer=connect_local_database(db,"account delete fixture database unavailable").await?;
        bez_panel_server::runtime_account_delete_fixture::mount(app,admin.clone(),writer,public_base_url).await?
    }else{app};
    #[cfg(not(all(feature="native-login-runtime",target_os="linux")))]
    if admin_account_delete_fixture_env.is_some(){return Err(io::Error::other("account delete fixture requires Linux native runtime"))}
    #[cfg(all(feature="native-login-runtime",target_os="linux"))]
    let app=if let Some(name)=admin_endpoint_health_fixture_env{
        let raw=std::env::var(name).map_err(|_|io::Error::other("endpoint health fixture configuration is required"))?;
        let db=parse_admin_database(&raw)?;
        if db.socket!=admin_identity.0||db.port!=admin_identity.1||db.database!=admin_identity.3||db.user==admin_identity.2{return Err(io::Error::other("endpoint health fixture requires separate role on same admin database"))}
        let writer=connect_local_database(db,"endpoint health fixture database unavailable").await?;
        bez_panel_server::runtime_endpoint_health_fixture::mount(app,admin.clone(),writer,public_base_url).await?
    }else{app};
    #[cfg(not(all(feature="native-login-runtime",target_os="linux")))]
    if admin_endpoint_health_fixture_env.is_some(){return Err(io::Error::other("endpoint health fixture requires Linux native runtime"))}
    #[cfg(not(feature="native-login-runtime"))]
    if admin_account_create_env.is_some()||admin_token_rotate_env.is_some()||admin_smart_dns_writer_env.is_some(){return Err(io::Error::other("lifecycle requires native login runtime"))}

    #[cfg(all(target_os="linux",feature="native-login-runtime",feature="native-install-grants"))]
    let app=if let Some(path)=probe_fixture_owner{
        bez_panel_server::probe_runner_fixture_http::mount_persistent_probe_fixture(app,admin.clone(),public_base_url,path)?
    }else{app};
    #[cfg(not(all(target_os="linux",feature="native-login-runtime",feature="native-install-grants")))]
    if probe_fixture_owner.is_some(){return Err(io::Error::other("persistent probe fixture requires Linux native build"))}

    #[cfg(target_os="linux")]
    let app=if let Some(path)=smart_dns_page_manifest{
        let config=bez_panel_server::runtime_smart_dns_page::load_manifest(path)?;
        let generation=catalog_plan.as_ref().ok_or_else(||io::Error::other("catalog generation is required for native page"))?;
        let delivery=delivery.as_ref().ok_or_else(||io::Error::other("policy sources are required for native page"))?;
        app.merge(bez_panel_server::runtime_smart_dns_page::mount(admin.clone(),generation.source.clone(),delivery,config).await?)
    }else{app};
    let app = app.merge(bez_panel_server::routing_compat_http::xray_policy_compat_router(admin.clone(),public_base_url)
        .map_err(|_|io::Error::other("invalid routing compatibility origin"))?);
    #[cfg(feature="native-login-runtime")]
    let app=if let Some(name)=admin_account_writer_env{
        let raw=std::env::var(name).map_err(|_|io::Error::other("account writer configuration is required"))?;
        let database=parse_admin_database(&raw)?;
        if (&database.socket,database.port,&database.user,&database.database)==(&admin_identity.0,admin_identity.1,&admin_identity.2,&admin_identity.3){
            return Err(io::Error::other("account writer requires its own database role"));
        }
        let writer=connect_local_database(database,"account writer database is unavailable").await?;
        bez_panel_server::runtime_account_mutation::mount_explicit(app,admin.clone(),writer,public_base_url,admin_account_settings_write).await?
    }else{app};
    #[cfg(not(feature="native-login-runtime"))]
    if admin_account_writer_env.is_some()||admin_account_settings_write{
        return Err(io::Error::other("account writer startup requires native login runtime"));
    }
    let app=if let Some(name)=admin_happ_settings_env{
        let raw=std::env::var(name).map_err(|_|io::Error::other("Happ settings writer configuration is required"))?;
        let database=parse_admin_database(&raw)?;
        if database.socket!=admin_identity.0||database.port!=admin_identity.1||database.database!=admin_identity.3||database.user==admin_identity.2{
            return Err(io::Error::other("Happ settings writer requires a separate role on the same admin database"))
        }
        let writer=connect_local_database(database,"Happ settings writer database is unavailable").await?;
        bez_panel_server::runtime_happ_settings::mount_explicit(app,admin.clone(),writer,public_base_url).await?
    }else{app};
    let app = if let Some(name) = vpn_tests_read_env {
        let raw=std::env::var(name).map_err(|_|io::Error::other("telemetry reader configuration is required"))?;
        let database=parse_admin_database(&raw)?;
        if (&database.socket,database.port,&database.user,&database.database)==(&admin_identity.0,admin_identity.1,&admin_identity.2,&admin_identity.3){
            return Err(io::Error::other("telemetry reader requires its own database role"));
        }
        let reader=connect_local_database(database,"telemetry reader database is unavailable").await?;
        let artifacts=vpn_tests_artifact_root.map(bez_panel_server::vpn_tests_read::ArtifactRoot::open).transpose()?;
        let app=bez_panel_server::vpn_tests_read::mount_vpn_tests_read(app,admin.clone(),reader.clone(),artifacts,probe_results_read);
        #[cfg(target_os="linux")]
        let app=if let Some(path)=admin_tests_page_manifest{
            let config=bez_panel_server::runtime_admin_tests_page::PageConfig::load(path,account_settings_manifest)?;
            bez_panel_server::runtime_admin_tests_page::mount(app,admin.clone(),pool.clone(),reader,config,admin_tests_targets_write,public_base_url)?
        }else{app};
        #[cfg(not(target_os="linux"))]
        if admin_tests_page_manifest.is_some(){return Err(io::Error::other("admin tests page requires Linux startup"))}
        app
    }else{app};
    #[cfg(target_os = "linux")]
    let app = if let Some(runtime) = catalog_plan {
        use bez_panel_server::service_catalog_plan_http::{catalog_draft_write_router,service_catalog_plan_router};
        let app=app.merge(service_catalog_plan_router(admin.clone(),runtime.source));
        match runtime.writer {
            Some(writer)=>app.merge(catalog_draft_write_router(
                admin.clone(),writer,public_base_url,bez_panel_server::runtime_delivery::current_utc_millis
            ).map_err(|_|io::Error::new(io::ErrorKind::InvalidInput,"invalid catalog write origin"))?),
            None=>app,
        }
    } else {
        app
    };
    #[cfg(target_os = "linux")]
    let app = if let Some(config) = delivery {
        use bez_panel_server::{
            runtime_delivery, smart_dns_delivery_http::smart_dns_delivery_runtime_router,
        };
        app.merge(smart_dns_delivery_runtime_router(admin, config, || {
            runtime_delivery::current_utc_millis().ok_or(())
        }))
    } else {
        app
    };

    Ok(mount_admin_user_overview(
        app,
        SqlxAdminUserContext::from_pool(pool),
    ))
}

#[cfg(not(feature = "subscription-pg-sqlx"))]
async fn with_admin_users(
    _: axum::Router,
    _: &str,
    _: Option<DeliveryRuntime>,
    _: Option<&std::path::Path>,
    _: Option<&std::path::Path>,
    _: Option<&std::path::Path>,
    _: Option<&str>,
    _: Option<&std::path::Path>,
    _: bool,
    _: Option<&std::path::Path>,
    _: bool,
    _: Option<&std::path::Path>,
    _: Option<&std::path::Path>,
    _: Option<&str>,
    _: bool,
    _: Option<&str>,
    _: bool,
    _: Option<&std::path::Path>,
    _: Option<&std::path::Path>,
    _: Option<&str>,
    _: Option<&str>,
    _: Option<&str>,
    _: Option<&str>,
    _: Option<&str>,
    _: &str,
) -> io::Result<axum::Router> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "admin users startup requires the SQLx feature",
    ))
}

#[cfg(feature = "subscription-pg-sqlx")]
fn reject_ambient_pg() -> io::Result<()> {
    const AMBIENT: &[&str] = &[
        "PGHOST",
        "PGHOSTADDR",
        "PGPORT",
        "PGUSER",
        "PGDATABASE",
        "PGPASSWORD",
        "PGPASSFILE",
        "PGSSLROOTCERT",
        "PGSSLCERT",
        "PGSSLKEY",
        "PGSSLMODE",
        "PGAPPNAME",
        "PGOPTIONS",
        "PGSERVICE",
        "PGSERVICEFILE",
    ];
    if AMBIENT.iter().any(|name| std::env::var_os(name).is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ambient PostgreSQL configuration is not accepted",
        ));
    }
    Ok(())
}

#[cfg(feature = "subscription-pg-sqlx")]
async fn with_diagnostic_mobileconfig(
    app: axum::Router,
    env_name: &str,
) -> io::Result<axum::Router> {
    use bez_panel_server::subscription_sqlx::mobileconfig_producer::diagnostic_ascii_mobileconfig_sqlx_router;
    use sqlx::{
        postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
        ConnectOptions,
    };
    let raw = std::env::var(env_name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "mobileconfig database configuration is required",
        )
    })?;
    let database = parse_admin_database(&raw).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid mobileconfig database configuration",
        )
    })?;
    reject_ambient_pg()?;
    let options = PgConnectOptions::new_without_pgpass()
        .socket(database.socket)
        .port(database.port)
        .username(&database.user)
        .database(&database.database)
        .ssl_mode(PgSslMode::Disable)
        .disable_statement_logging();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(3))
        .connect_with(options)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "mobileconfig database is unavailable",
            )
        })?;
    Ok(app.merge(diagnostic_ascii_mobileconfig_sqlx_router(&pool)))
}

#[cfg(not(feature = "subscription-pg-sqlx"))]
async fn with_diagnostic_mobileconfig(_: axum::Router, _: &str) -> io::Result<axum::Router> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "mobileconfig startup requires the SQLx feature",
    ))
}

#[cfg(all(feature = "subscription-pg-sqlx", target_os = "linux"))]
async fn with_diagnostic_sing_box(
    app: axum::Router,
    env_name: &str,
    settings: &std::path::Path,
    base: &str,
    macos_policy:Option<DeliveryRuntime>,
) -> io::Result<axum::Router> {
    use bez_panel_server::subscription_sqlx::{
        sing_box_producer::{diagnostic_ascii_sing_box_sqlx_router,diagnostic_ascii_macos_config_router}, sing_box_startup::load_settings,
    };
    use sqlx::{
        postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
        ConnectOptions,
    };
    let approved = load_settings(settings, base)?;
    let raw = std::env::var(env_name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "sing-box database configuration is required",
        )
    })?;
    let database = parse_admin_database(&raw).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid sing-box database configuration",
        )
    })?;
    reject_ambient_pg()?;
    let options = PgConnectOptions::new_without_pgpass()
        .socket(database.socket)
        .port(database.port)
        .username(&database.user)
        .database(&database.database)
        .ssl_mode(PgSslMode::Disable)
        .disable_statement_logging();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(3))
        .connect_with(options)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "sing-box database is unavailable",
            )
        })?;
    let app=if let Some(policy)=macos_policy{
        app.merge(diagnostic_ascii_macos_config_router(&pool,approved.clone(),policy))
    }else{app};
    Ok(app.merge(diagnostic_ascii_sing_box_sqlx_router(&pool, approved)))
}

#[cfg(not(all(feature = "subscription-pg-sqlx", target_os = "linux")))]
async fn with_diagnostic_sing_box(
    _: axum::Router,
    _: &str,
    _: &std::path::Path,
    _: &str,
    _: Option<DeliveryRuntime>,
) -> io::Result<axum::Router> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "sing-box startup requires Linux and the SQLx feature",
    ))
}
