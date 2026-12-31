//! `setup` of a downloaded package: settings, engine, services. It runs from the
//! unpacked folder, needs no administrator, and keeps the settings and the
//! subscriptions of an existing installation.
//!
//! On Linux a person starts it, on Windows and macOS the packed installer does.
use super::*;
use bez_platform::policy::join_link::{self, Invitation};

const LARGEST_FILE: u64 = 128 * 1024 * 1024;
/// The engine and the lists it reads.
const ENGINE: [&str; 3] = if cfg!(windows) {
    ["xray.exe", "geoip.dat", "geosite.dat"]
} else {
    ["xray", "geoip.dat", "geosite.dat"]
};
/// What a new installation starts with.
const FIRST_SETTINGS: [(&str, &str); 5] = [
    ("auto-update", "enabled=1\n"),
    ("state", "mode=smart\n"),
    ("endpoint", "auto-balanced\n"),
    ("proxy-mode", "mode=http\n"),
    ("ports", "socks=10808\nhttp=10809\n"),
];

/// Where the subscription comes from.
#[derive(Clone, Copy)]
pub(super) enum From<'a> {
    Link(&'a str),
    /// The site gave the file a name with a one-time code in it.
    Package {
        file: &'a str,
        site: &'a str,
    },
    /// The person signs in later, on the page.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Site(&'a str),
    Nothing,
}

/// Linux keeps the engine in a folder of its own beside the programs.
fn engine_folder(programs: &Path) -> Result<PathBuf> {
    let folder = if cfg!(target_os = "linux") {
        programs
            .parent()
            .ok_or("не найдена папка распакованного архива")?
            .join("engine")
    } else {
        programs.to_owned()
    };
    match ENGINE.iter().find(|name| !folder.join(name).is_file()) {
        None => Ok(folder),
        Some(name) => Err(format!(
            "в распакованном архиве нет файла {name}: распакуйте архив целиком и запустите setup из него"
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
/// The files of the engine that are not in `bin` yet or are of another version.
fn new_engine(engine: &Path, bin: &Path) -> Result<Vec<String>> {
    let same = |name: &str| -> Result<bool> {
        let bytes = read_small(&engine.join(name), LARGEST_FILE)?;
        Ok(fs::read(bin.join(name)).is_ok_and(|old| old == bytes))
    };
    ENGINE
        .into_iter()
        .filter_map(|name| match same(name) {
            Ok(true) => None,
            Ok(false) => Some(Ok(name.to_owned())),
            Err(error) => Some(Err(error)),
        })
        .collect()
}
fn private_folder(path: &Path) -> Result<()> {
    #[cfg(windows)]
    bez_platform::adapters::windows_native::secure_directory(path)?;
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}
pub(super) fn older_than_installed(package: &str) -> Result<bool> {
    Ok(runtime_update::current_manifest(&runtime_root()?)?
        .is_some_and(|installed| bez_platform::policy::release::newer(&installed.version, package)))
}
/// The application brings its programs only to a person who has none or older
/// ones. The same version of another build is no reason to install it again.
#[cfg(any(target_os = "macos", test))]
pub(super) fn only_opens(installed: Option<&str>, shipped: &str) -> bool {
    installed.is_some_and(|installed| !bez_platform::policy::release::newer(shipped, installed))
}

pub(super) fn setup(words: &[&str]) -> Result<String> {
    let programs = programs()?;
    let answer = match words {
        [] => install(&programs, From::Nothing, true),
        ["--no-desktop"] => install(&programs, From::Nothing, false),
        ["--package", file, site] => install(&programs, From::Package { file, site }, true),
        [link] => install(&programs, From::Link(link), true),
        _ => Err("setup [ссылка]".into()),
    };
    if let (["--package", ..], Err(error)) = (words, &answer) {
        tell(&programs, &error.to_string().replace(['\r', '\n'], " "));
    }
    answer
}
/// Windows: the packed installer has a window and we do not, so it shows this.
fn tell(programs: &Path, line: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = programs;
        macos::show_failure(line);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = fs::write(programs.join("error.txt"), wide_text(line));
}
/// As the installer reads it: UTF-16 with its mark.
#[cfg_attr(target_os = "macos", allow(dead_code))]
fn wide_text(line: &str) -> Vec<u8> {
    format!("\u{feff}{line}")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect()
}
fn programs() -> Result<PathBuf> {
    let own = std::env::current_exe()?;
    // Windows would turn the path into a form that other programs do not take.
    let own = if cfg!(windows) {
        own
    } else {
        own.canonicalize()?
    };
    Ok(own
        .parent()
        .ok_or("не найдена папка с программой")?
        .to_owned())
}

pub(super) fn install(programs: &Path, from: From, desktop: bool) -> Result<String> {
    stop_latch()?;
    let engine = engine_folder(programs)?;
    let package = runtime_update::verify_bundle(programs)?;
    if older_than_installed(&package.version)? {
        return Err(format!(
            "Здесь уже стоит более новая версия BezVPN, чем {}",
            package.version
        )
        .into());
    }
    let root = native_cli::state_dir()?;
    let bin = root.join("bin");
    private_folder(&root)?;
    private_folder(&bin)?;
    for (name, text) in FIRST_SETTINGS {
        if root.join(name).symlink_metadata().is_err() {
            write_private(&root.join(name), text.as_bytes())?;
        }
    }
    engine_files::copy(&bin, &engine, &new_engine(&engine, &bin)?)?;
    let done = subscribe(&root, from).and_then(|added| {
        #[cfg(windows)]
        let started = windows::bootstrap(programs, desktop)?;
        #[cfg(not(windows))]
        let started = bootstrap(programs)?;
        Ok(format!("{added}{}", for_people(&started)))
    });
    let done = match done {
        Ok(done) => {
            engine_files::finish(&bin)?;
            done
        }
        Err(error) => {
            engine_files::undo(&bin)?;
            return Err(error);
        }
    };
    if desktop && update_enabled()? {
        ensure_service(UPDATE_LABEL, false)?;
    }
    if desktop && matches!(from, From::Package { .. } | From::Site(_)) {
        system::open_dashboard(if native_cli::signed_in() {
            ""
        } else {
            "#sources"
        })?;
    }
    let everything = if native_cli::vpn_installed() {
        ""
    } else {
        "Весь компьютер через VPN: один раз выполните bezvpn vpn setup, нужен пароль администратора\n"
    };
    Ok(format!(
        "{done}BezVPN установлен. Страница управления: http://127.0.0.1:28110/\nВ терминале: {name} on, {name} off, {name} status\n{everything}",
        name = system::LAUNCHER
    ))
}

fn subscribe(root: &Path, from: From) -> Result<String> {
    let command = |words: &[&str]| {
        native_cli::execute(&words.iter().map(|word| (*word).into()).collect::<Vec<_>>())
    };
    match from {
        From::Nothing => Ok(String::new()),
        From::Link(link) => command(&["source", "add", link]),
        From::Site(site) => {
            let origin = join_link::site(site).ok_or("в установщике нет адреса сайта")?;
            write_private(&root.join(native_cli::HOME_SITE), origin.as_bytes())?;
            Ok(String::new())
        }
        From::Package { file, site } => {
            let origin = join_link::site(site).ok_or("в установщике нет адреса сайта")?;
            let invitation = Invitation::from_file_name(&origin, file);
            let home = invitation.as_ref().map_or(&origin, |found| &found.origin);
            write_private(&root.join(native_cli::HOME_SITE), home.as_bytes())?;
            let Some(invitation) = invitation else {
                return Ok(String::new());
            };
            // A person who has downloaded this very file wants this very account.
            // But a name alone must not move a computer to another site: a
            // subscription of another site stays until the person replaces it.
            // Without it BezVPN works all the same: the page takes another link.
            let address = invitation.address();
            let mut words = vec!["source", "join", address.as_str()];
            let elsewhere = invitation.origin != origin
                && native_cli::site().is_some_and(|now| now != invitation.host());
            if !elsewhere {
                words.push("--replace");
            }
            command(&words).or_else(|error| {
                write_private(
                    &root.join(native_cli::INVITATION_PROBLEM),
                    error.to_string().as_bytes(),
                )?;
                Ok(String::new())
            })
        }
    }
}

#[cfg(test)]
mod tests {
    // Protects: an incomplete package is named before anything is changed, and
    // only what differs is replaced.
    use super::*;

    #[test]
    fn an_incomplete_package_is_refused() {
        let root = std::env::temp_dir().join(format!("bez-setup-{}", std::process::id()));
        let programs = root.join("client");
        let engine = if cfg!(target_os = "linux") {
            root.join("engine")
        } else {
            programs.clone()
        };
        for folder in [&programs, &engine, &root.join("bin")] {
            fs::create_dir_all(folder).unwrap();
        }
        for name in &ENGINE[..2] {
            fs::write(engine.join(name), "x").unwrap();
        }
        let error = engine_folder(&programs).unwrap_err().to_string();
        assert!(error.contains("geosite.dat"), "{error}");
        fs::write(engine.join("geosite.dat"), "x").unwrap();
        assert_eq!(engine_folder(&programs).unwrap(), engine);

        let bin = root.join("bin");
        fs::write(bin.join("geoip.dat"), "x").unwrap();
        fs::write(bin.join(ENGINE[0]), "older").unwrap();
        let new = new_engine(&engine, &bin).unwrap();
        assert_eq!(new, [ENGINE[0], "geosite.dat"]);
        engine_files::copy(&bin, &engine, &new).unwrap();
        assert_eq!(fs::read(bin.join(ENGINE[0])).unwrap(), b"x");
        assert!(engine.join(ENGINE[0]).is_file(), "the package lost a file");
        engine_files::undo(&bin).unwrap();
        assert_eq!(fs::read(bin.join(ENGINE[0])).unwrap(), b"older");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_installer_gets_the_reason_in_its_own_letters() {
        assert_eq!(wide_text("Нет"), [0xff, 0xfe, 0x1d, 4, 0x35, 4, 0x42, 4]);
    }
}
