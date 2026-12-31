//! The full VPN and Smart DNS of this user: asks the administrator's part, which was allowed
//! once, to open or close the tunnel.
use super::*;
use bez_core::policy::full_tunnel::{servers, NameRule, Request, LONGEST_REQUEST};
use bez_core::policy::release::{Release, TUNNEL_PROGRAM, XRAY};
use bez_platform::release_files;

#[cfg(target_os = "linux")]
#[path = "linux_administrator.rs"]
mod administrator;
#[cfg(windows)]
#[path = "windows_administrator.rs"]
mod administrator;

/// The version of the administrator's part this client can talk to.
const PROTOCOL: &str = "4";
/// The first part that can take a new version of itself. An older one has to be
/// allowed once more, and the page offers just that.
const RENEWS_ITSELF: u32 = 4;
/// What this user asked for. While it is there the engine keeps out of the
/// tunnel it carries.
const REQUEST: &str = "full-tunnel.json";
const KILL_SWITCH: &str = "kill-switch";

pub(crate) fn vpn_installed() -> bool {
    administrator::protocol().is_ok_and(|found| found.trim() == PROTOCOL)
}
pub(super) fn requested(root: &Path) -> Result<Option<Request>> {
    let path = root.join(REQUEST);
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_slice(&read_file(
        &path,
        LONGEST_REQUEST,
        true,
    )?)?))
}
/// What should go into the tunnel.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Everything,
    ChosenSites,
}
fn wanted(root: &Path, names: Option<Vec<NameRule>>) -> Result<Request> {
    let config: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    Request {
        socks_port: DesktopSnapshot::read(root)?.socks_port,
        servers: servers(&config),
        kill_switch: names.is_none() && kill_switch(root),
        names,
    }
    .checked()
    .map_err(Into::into)
}
/// Which sites need the VPN, by the engine's own rules. A profile that sends
/// everything through the VPN names none, so the ordinary list helps out.
fn chosen_sites(root: &Path) -> Result<Vec<NameRule>> {
    names(configuration::chosen_sites(root)?)
}
fn names(rules: Vec<Value>) -> Result<Vec<NameRule>> {
    let plain = |list: Vec<String>| {
        list.into_iter()
            .map(|name| name.trim_matches('.').to_ascii_lowercase())
            .filter(|name| bez_core::policy::full_tunnel::is_name(name))
            .collect::<Vec<_>>()
    };
    let rules = serde_json::from_value::<Vec<NameRule>>(rules.into())?;
    Ok(rules
        .into_iter()
        .map(|(way, below, alone)| (way, plain(below), plain(alone)))
        .filter(|(_, below, alone)| !below.is_empty() || !alone.is_empty())
        .collect())
}
fn phase(expected: &str) -> bool {
    administrator::status().is_some_and(|value| value["phase"] == expected)
}
fn open() -> bool {
    phase("open")
}
/// Open, and for this very wish: a tunnel of another mode does not count.
fn open_for(request: &[u8]) -> bool {
    let asked = bez_platform::runtime_update::hash_bytes(request);
    administrator::status().is_some_and(|value| value["phase"] == "open" && value["asked"] == asked)
}
/// The mode that the tunnel was asked for, as the page calls it.
pub(super) fn mode(root: &Path) -> &'static str {
    match requested(root) {
        Ok(Some(request)) if request.names.is_some() => "smart-dns",
        _ => "vpn",
    }
}
/// What the page shows about Smart DNS here.
pub(super) fn smart_dns_state(root: &Path) -> Value {
    let asked = requested(root).ok().flatten().is_some() && mode(root) == "smart-dns";
    let works = asked && open();
    json!({"configured":asked,"active":works,"running":works,"scoped":false,
        "state":if works { "running" } else if asked { "configured" } else { "off" }})
}
/// `None` while no tunnel is asked for, else whether it works.
pub(super) fn observed(root: &Path) -> Option<bool> {
    match requested(root) {
        Ok(None) => None,
        Ok(Some(_)) => Some(open()),
        Err(_) => Some(false),
    }
}

fn ask(root: &Path, request: &Request) -> Result<()> {
    let bytes = serde_json::to_vec(request)?;
    atomic_write(&root.join(REQUEST), &bytes)?;
    administrator::on(&bytes)
}

pub(crate) fn vpn_status() -> Result<VpnStatus> {
    Ok(match observed(&state_dir()?) {
        Some(true) => administrator::running(),
        Some(false) => VpnStatus::Configured,
        None if vpn_installed() => VpnStatus::Disabled,
        None => VpnStatus::Unavailable,
    })
}
pub(super) fn vpn_on(root: &Path, requested: &str) -> Result<()> {
    if !["auto", administrator::BACKEND].contains(&requested) {
        let backend = administrator::BACKEND;
        return Err(format!("на этой системе полный VPN включается через {backend}").into());
    }
    switch_on(root, Kind::Everything)
}
/// Only the sites that need the VPN go into the tunnel.
pub(super) fn smart_dns_on(root: &Path, service: Option<&str>) -> Result<()> {
    if service.is_some() {
        return Err("Smart DNS для отдельной сетевой службы есть только на macOS".into());
    }
    switch_on(root, Kind::ChosenSites)?;
    restore_proxy(root)
}
fn switch_on(root: &Path, kind: Kind) -> Result<()> {
    let sites = (kind == Kind::ChosenSites)
        .then(|| chosen_sites(root))
        .transpose()?;
    if sites.as_ref().is_some_and(Vec::is_empty) {
        return Err(
            "Smart DNS открывает через VPN только выбранные сайты, а их пока нет. Добавьте сайт на странице или включите VPN".into(),
        );
    }
    let request = wanted(root, sites)?;
    let bytes = serde_json::to_vec(&request)?;
    atomic_write(&root.join(REQUEST), &bytes)?;
    let result = ensure_daemon(root).and_then(|()| {
        if open_for(&bytes) {
            Ok(())
        } else {
            administrator::on(&bytes)
        }
    });
    if let Err(error) = result {
        // The administrator's part holds the internet closed and goes on trying.
        if !(request.kill_switch && phase("waiting")) {
            vpn_off_mode(root, true)?;
        }
        return Err(error);
    }
    Ok(())
}
pub(super) fn vpn_off_mode(root: &Path, resume_local: bool) -> Result<()> {
    if !root.join(REQUEST).exists() {
        return Ok(());
    }
    administrator::off()?;
    remove_if_exists(&root.join(REQUEST))?;
    if resume_local && loaded(root)? {
        ensure_daemon(root)?;
    }
    Ok(())
}
/// Another subscription or port: the tunnel has to know the new servers.
pub(super) fn follow_servers(root: &Path) -> Result<()> {
    let Some(before) = requested(root)? else {
        return Ok(());
    };
    // A list that came from the panel stays until the mode is chosen again.
    let profile = DesktopSnapshot::read(root)?.profile;
    let from_panel = (profile == "all"
        || bez_domain::except_country::ExceptCountry::from_profile(&profile).is_some())
        && super::sources::has_account(root);
    let names = match &before.names {
        Some(_) if !from_panel => Some(chosen_sites(root)?),
        names => names.clone(),
    };
    let now = wanted(root, names)?;
    if now == before {
        return Ok(());
    }
    ask(root, &now)
}

pub(super) fn kill_switch(root: &Path) -> bool {
    text(&root.join(KILL_SWITCH)).is_ok_and(|value| value.trim() == "enabled=1")
}
/// The tunnel was asked for and nothing may go around it.
pub(super) fn guarded(root: &Path) -> bool {
    kill_switch(root) && observed(root).is_some() && mode(root) == "vpn"
}
pub(super) fn set_kill_switch(root: &Path, on: bool) -> Result<()> {
    let value = format!("enabled={}\n", u8::from(on));
    atomic_write(&root.join(KILL_SWITCH), value.as_bytes())?;
    follow_servers(root)
}

/// Asks the administrator once and installs their part.
pub(super) fn vpn_setup(root: &Path) -> Result<()> {
    let engine = root.join("bin").join(administrator::ENGINE_NAME);
    if !engine.is_file() {
        return Err(
            "в этой установке нет ядра туннеля: скачайте BezVPN заново и установите поверх".into(),
        );
    }
    administrator::setup(&engine)
}
pub(super) fn tunnel_offer(root: &Path) -> VpnOffer {
    let engine = root.join("bin").join(administrator::ENGINE_NAME);
    if vpn_installed() {
        VpnOffer {
            kill_switch: Some(kill_switch(root)),
            ..VpnOffer::default()
        }
    } else if engine.is_file() {
        VpnOffer {
            setup: Some(administrator::SETUP),
            setup_here: administrator::ASKS_IN_A_WINDOW,
            ..VpnOffer::default()
        }
    } else {
        VpnOffer::default()
    }
}
/// Why the full VPN cannot be switched on here yet.
pub(super) fn vpn_refusal() -> Option<&'static str> {
    (!vpn_installed()).then_some(administrator::NOT_SET_UP)
}
fn renews_itself(protocol: &str) -> bool {
    protocol
        .trim()
        .parse::<u32>()
        .is_ok_and(|number| number >= RENEWS_ITSELF)
}
/// Lets the administrator's part take the same signed version, without a
/// password. `lay` puts the named files of the version into a folder.
pub(crate) fn renew(release: &Release, lay: impl Fn(&Path) -> Result<()>) -> Result<()> {
    let behind = || -> Result<bool> {
        let programs = administrator::programs()?;
        let same = |part, name| release_files::is_part(release, part, &programs.join(name));
        Ok(!same(TUNNEL_PROGRAM, administrator::PROGRAM_NAME)
            || !same(XRAY, administrator::ENGINE_NAME))
    };
    let able = administrator::protocol().is_ok_and(|found| renews_itself(&found));
    if !able || !behind()? {
        return Ok(());
    }
    let folder = administrator::renewal_folder()?;
    let result = lay(&folder).and_then(|()| administrator::renew(&folder));
    let _ = fs::remove_dir_all(&folder);
    result?;
    if behind()? {
        return Err("на диске осталась прежняя версия".into());
    }
    Ok(())
}
/// Takes the administrator's part away together with its rights.
pub(crate) fn uninstall() -> Result<()> {
    if vpn_installed() {
        administrator::uninstall()?;
    }
    Ok(())
}
