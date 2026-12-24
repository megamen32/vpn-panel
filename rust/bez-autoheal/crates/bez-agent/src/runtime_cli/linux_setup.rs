//! `setup` of the unpacked Linux archive: settings, engine, services. Nothing
//! needs administrator rights and an existing installation keeps its settings.
use super::*;
use std::os::unix::fs::PermissionsExt;

const LARGEST_FILE: u64 = 128 * 1024 * 1024;
/// The engine and the lists it reads, next to the programs in the archive.
const ENGINE: [(&str, u32); 3] = [
    ("xray", 0o700),
    ("geoip.dat", 0o600),
    ("geosite.dat", 0o600),
];
/// Carries the full VPN. An archive without it still gives a proxy.
const TUNNEL: &str = "sing-box";
/// What a new installation starts with.
const FIRST_SETTINGS: [(&str, &str); 5] = [
    ("auto-update", "enabled=1\n"),
    ("state", "mode=smart\n"),
    ("endpoint", "auto-balanced\n"),
    ("proxy-mode", "mode=http\n"),
    ("ports", "socks=10808\nhttp=10809\n"),
];

fn engine_folder(programs: &Path) -> Result<PathBuf> {
    let folder = programs
        .parent()
        .ok_or("не найдена папка распакованного архива")?
        .join("engine");
    match ENGINE.iter().find(|(name, _)| !folder.join(name).is_file()) {
        None => Ok(folder),
        Some((name, _)) => Err(format!(
            "в распакованном архиве нет файла engine/{name}: распакуйте архив целиком и запустите setup из него"
        )
        .into()),
    }
}
/// The receipt of an installation is for programs.
fn for_people(output: &str) -> String {
    output
        .split_inclusive('\n')
        .filter(|line| !line.starts_with('{'))
        .collect()
}
/// Replaces a file as a whole: the running engine keeps the old one.
fn place(from: &Path, to: &Path, mode: u32) -> Result<()> {
    let bytes = read_small(from, LARGEST_FILE)?;
    if !fs::read(to).is_ok_and(|old| old == bytes) {
        write_private(to, &bytes)?;
    }
    Ok(fs::set_permissions(to, fs::Permissions::from_mode(mode))?)
}

pub(super) fn setup(link: Option<&str>) -> Result<String> {
    stop_latch()?;
    let programs = std::env::current_exe()?
        .canonicalize()?
        .parent()
        .ok_or("не найдена папка с программой")?
        .to_owned();
    let engine = engine_folder(&programs)?;
    let root = native_cli::state_dir()?;
    fs::create_dir_all(root.join("bin"))?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    for (name, text) in FIRST_SETTINGS {
        if root.join(name).symlink_metadata().is_err() {
            write_private(&root.join(name), text.as_bytes())?;
        }
    }
    for (name, mode) in ENGINE {
        place(&engine.join(name), &root.join("bin").join(name), mode)?;
    }
    if engine.join(TUNNEL).is_file() {
        place(&engine.join(TUNNEL), &root.join("bin").join(TUNNEL), 0o700)?;
    }
    let command = |words: &[&str]| {
        native_cli::execute(&words.iter().map(|word| (*word).into()).collect::<Vec<_>>())
    };
    let added = link.map_or(Ok(String::new()), |link| command(&["source", "add", link]))?;
    let started = for_people(&bootstrap(&programs)?);
    // Updates come from the panel; without its account there is nobody to ask.
    if native_cli::client_configuration().is_ok() && update_enabled()? {
        ensure_service(UPDATE_LABEL, false)?;
    }
    let everything = if native_cli::vpn_installed() {
        ""
    } else {
        "Весь компьютер через VPN: один раз выполните bezvpn vpn setup, нужен пароль администратора\n"
    };
    Ok(format!(
        "{added}{started}BezVPN установлен. Страница управления: http://127.0.0.1:28110/\nВ терминале: bezvpn on, bezvpn off, bezvpn status\n{everything}"
    ))
}

/// Stops everything and removes the programs. Settings stay unless asked for.
pub(super) fn remove(settings_too: bool) -> Result<String> {
    native_cli::execute(&["off".into()])?;
    native_cli::linux_tunnel::uninstall()?;
    for label in [UPDATE_LABEL, WEB_LABEL] {
        stop_service(label)?;
    }
    native_cli::linux_services::forget()?;
    let launcher = home()?.join(".local/bin").join(system::LAUNCHER);
    let programs = runtime_root()?;
    if fs::read_link(&launcher).is_ok_and(|target| target.starts_with(&programs)) {
        fs::remove_file(&launcher)?;
    }
    if programs.exists() {
        fs::remove_dir_all(&programs)?;
    }
    let root = native_cli::state_dir()?;
    Ok(if settings_too {
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        "BezVPN удалён вместе с настройками.\n".into()
    } else {
        format!(
            "BezVPN удалён. Настройки и подписки остались в {}\n",
            root.display()
        )
    })
}

#[cfg(test)]
mod tests {
    // Protects: an incomplete archive is named before anything is changed.
    use super::*;

    #[test]
    fn an_incomplete_archive_is_refused() {
        let root = std::env::temp_dir().join(format!("bez-setup-{}", std::process::id()));
        fs::create_dir_all(root.join("client")).unwrap();
        fs::create_dir_all(root.join("engine")).unwrap();
        for (name, _) in &ENGINE[..2] {
            fs::write(root.join("engine").join(name), "x").unwrap();
        }
        let error = engine_folder(&root.join("client")).unwrap_err().to_string();
        assert!(error.contains("engine/geosite.dat"), "{error}");
        fs::write(root.join("engine/geosite.dat"), "x").unwrap();
        assert_eq!(
            engine_folder(&root.join("client")).unwrap(),
            root.join("engine")
        );
        place(&root.join("engine/xray"), &root.join("bin/xray"), 0o700).unwrap();
        assert_eq!(
            fs::metadata(root.join("bin/xray"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        fs::remove_dir_all(root).unwrap();
    }
}
