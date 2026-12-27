//! macOS: launchd jobs, the packaged root programs and the default browser.
use super::*;

pub(super) fn authorize_components() -> Result<String> {
    stop_latch()?;
    let setup = Path::new("/Library/Application Support/BezVPN/runtime/bezvpn-setup");
    trusted_packaged_file(setup)
        .map_err(|_| "установите актуальный пакет BezVPN для регистрации системных компонентов")?;
    // Explicit setup/repair only. This is the fixed root-owned package payload;
    // normal DNS, VPN and hosts controls stay in native Rust.
    let script="do shell script \"/bin/bash '/Library/Application Support/BezVPN/runtime/bezvpn-setup'\" with administrator privileges with prompt \"BezVPN: разрешить системные компоненты VPN и DNS\"";
    checked("/usr/bin/osascript", &["-e", script], None, 180)?;
    let value: Value = serde_json::from_str(&checked(
        "/usr/bin/sudo",
        &[
            "-n",
            bez_platform::adapters::macos_xray::HELPER,
            "proxy-capabilities",
        ],
        None,
        15,
    )?)?;
    let owner: u32 = uid()?.parse()?;
    if value["schema"] != "bez.proxy-control.v1"
        || value["ok"] != true
        || value["durableRestore"] != true
        || value["uid"].as_u64() != Some(u64::from(owner))
    {
        return Err(
            "системные компоненты не подтвердили регистрацию для текущего пользователя".into(),
        );
    }
    Ok("BezVPN: системные компоненты настроены и проверены\n".into())
}
/// Whether the installed package takes signed versions by itself.
#[cfg(target_os = "macos")]
pub(super) fn package_renews_itself() -> bool {
    native_cli::ask_package("renewal-check", None, 15).is_ok()
}
/// Gives the folder with a signed version to the package.
#[cfg(target_os = "macos")]
pub(super) fn renew_package(folder: &Path) -> Result<()> {
    let folder = folder.to_str().ok_or("нечитаемый путь")?;
    native_cli::ask_package("renew", Some(folder.as_bytes()), 180)
}
/// The package follows the client of the new version: it stays with a good one
/// and goes back with a bad one.
#[cfg(target_os = "macos")]
pub(super) fn package_follows(works: bool) -> Result<()> {
    let action = if works {
        "renewal-done"
    } else {
        "renewal-back"
    };
    native_cli::ask_package(action, None, 60)
}
pub(super) fn run_launch(args: &[&str], seconds: u64) -> Result<native_cli::ProcessResult> {
    native_cli::run(Path::new("/bin/launchctl"), args, None, seconds)
}
fn job(label: &str) -> Result<String> {
    Ok(format!("gui/{}/{label}", uid()?))
}
pub(super) fn plist(label: &str) -> Result<PathBuf> {
    Ok(home()?
        .join("Library/LaunchAgents")
        .join(format!("{label}.plist")))
}
pub(super) fn loaded(label: &str) -> Result<bool> {
    Ok(run_launch(&["print", &job(label)?], 4)?.status == 0)
}
pub(super) fn stop_service(label: &str) -> Result<()> {
    if loaded(label)? && run_launch(&["bootout", &job(label)?], 8)?.status != 0 {
        return Err("cannot stop native desktop service".into());
    }
    Ok(())
}
fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
pub(super) fn service_plist(label: &str) -> Result<Vec<u8>> {
    let directory = native_cli::state_dir()?;
    let logs = home()?.join("Library/Logs");
    let contents = service_plist_with(label, &directory, &logs, stable_binary)?;
    fs::create_dir_all(&logs)?;
    Ok(contents)
}
pub(super) fn service_plist_with(
    label: &str,
    directory: &Path,
    logs: &Path,
    resolve_binary: impl FnOnce(&str) -> Result<PathBuf>,
) -> Result<Vec<u8>> {
    let (binary,args,extra,log)=match label{
        // The tray and dashboard synchronously depend on this HTTP job; do not throttle its OS readbacks.
        WEB_LABEL=>("bez",vec!["serve","--port","28110"],"<key>KeepAlive</key><true/><key>ProcessType</key><string>Interactive</string>","BezVPN-web.log"),
        TRAY_LABEL=>("bez-tray",vec![],"<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict><key>LimitLoadToSessionType</key><string>Aqua</string><key>ProcessType</key><string>Interactive</string>","BezVPN-tray.log"),
        UPDATE_LABEL=>("bez",vec!["auto-update","run"],"<key>StartInterval</key><integer>900</integer><key>ProcessType</key><string>Background</string>","BezVPN-auto-update.log"),
        _=>return Err("invalid native service label".into()),
    };
    let executable = resolve_binary(binary)?;
    let mut arguments = format!("<string>{}</string>", xml(&executable.to_string_lossy()));
    for arg in args {
        arguments.push_str(&format!("<string>{}</string>", xml(arg)));
    }
    let out = xml(&logs.join(log).to_string_lossy());
    Ok(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>Label</key><string>{label}</string><key>ProgramArguments</key><array>{arguments}</array><key>RunAtLoad</key><true/>{extra}<key>ThrottleInterval</key><integer>10</integer><key>EnvironmentVariables</key><dict><key>BEZ_DESKTOP_STATE_DIR</key><string>{}</string><key>BEZ_XRAY_CONFIG</key><string>{}</string></dict><key>StandardOutPath</key><string>{out}</string><key>StandardErrorPath</key><string>{out}</string></dict></plist>",xml(&directory.to_string_lossy()),xml(&directory.join("config.json").to_string_lossy())).into_bytes())
}
pub(super) fn ensure_service(label: &str, enable: bool) -> Result<()> {
    stop_latch()?;
    let target = plist(label)?;
    let contents = service_plist(label)?;
    let same = fs::read(&target).is_ok_and(|v| v == contents);
    let was_loaded = loaded(label)?;
    if !same {
        if was_loaded && label == UPDATE_LABEL {
            let job_state = run_launch(&["print", &job(label)?], 4)?;
            if job_state.status != 0 || keep_loaded_updater(&job_state.stdout) {
                return Ok(());
            }
        }
        if was_loaded {
            let r = run_launch(&["bootout", &job(label)?], 5)?;
            if r.status != 0 {
                return Err("cannot unload old native service".into());
            }
        }
        write_private(&target, &contents)?;
    }
    if enable {
        let r = run_launch(&["enable", &job(label)?], 4)?;
        if r.status != 0 {
            return Err("cannot enable native service".into());
        }
    }
    if was_loaded && same && enable {
        let r = run_launch(&["kickstart", &job(label)?], 5)?;
        if r.status != 0 {
            return Err("cannot start native service".into());
        }
    }
    if !was_loaded || !same {
        let domain = format!("gui/{}", uid()?);
        let path = target.to_string_lossy();
        let r = run_launch(&["bootstrap", &domain, &path], 8)?;
        if r.status != 0 {
            return Err(format!(
                "cannot bootstrap native service: {}",
                r.stderr.chars().take(200).collect::<String>()
            )
            .into());
        }
    }
    Ok(())
}
/// The application in /Applications is this very program, started by the Finder.
pub(super) fn opened_as_application(args: &[String]) -> bool {
    let inside = || {
        std::env::current_exe()
            .is_ok_and(|own| own.to_string_lossy().contains(".app/Contents/MacOS/"))
    };
    args.is_empty() && inside()
}
/// The application stays as it was installed, while the package next to it goes
/// on to new versions, so it only starts the program of the package.
#[cfg(target_os = "macos")]
pub(super) fn application() -> Result<String> {
    use std::os::unix::process::CommandExt;
    let program = Path::new(ROOT_PACKAGE).join(LAUNCHER);
    let error = std::process::Command::new(&program)
        .arg("open-application")
        .exec();
    show_failure(&format!(
        "{}: {error}. Установите BezVPN заново.",
        program.display()
    ));
    Err(error.into())
}
/// Opens the page. The package could have been installed while nobody was signed
/// in to the computer, or by another person: then it is set up for this one first.
#[cfg(target_os = "macos")]
pub(super) fn open_application() -> Result<String> {
    let package = Path::new(ROOT_PACKAGE);
    let ready = || -> Result<bool> {
        let shipped = runtime_update::read_manifest(package)?;
        let own = runtime_update::current_manifest(&runtime_root()?)?;
        Ok(
            own.is_some_and(|own| own.source_commit == shipped.source_commit)
                || setup::older_than_installed(&shipped.version)?,
        )
    };
    let done = ready().and_then(|ready| {
        if ready {
            execute(&["web".into()])
        } else {
            let site = String::from_utf8(read_small(&package.join("site"), 256)?)?;
            setup::install(package, setup::From::Site(site.trim()), true)
        }
    });
    if let Err(error) = &done {
        show_failure(&error.to_string());
    }
    done
}
/// Nobody reads the output of an installer, so the reason gets a window.
#[cfg(target_os = "macos")]
pub(super) fn show_failure(line: &str) {
    const SHOW: &str = "on run words\nactivate\ndisplay alert \"BezVPN не установился\" message (item 1 of words) as critical giving up after 600\nend run";
    let shown = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", SHOW, line])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    if let Err(error) = shown {
        eprintln!("{error}");
    }
}
use super::command;
#[cfg(target_os = "macos")]
pub(super) use super::command::LAUNCHER;
pub(super) const WITH_TRAY: bool = true;
#[cfg(target_os = "macos")]
pub(super) use super::macos_services::{capture, reload, restore};

pub(super) fn open_dashboard(place: &str) -> Result<()> {
    let page = format!("http://127.0.0.1:28110/{place}");
    checked("/usr/bin/open", &[&page], None, 5).map(|_| ())
}
// REMOVE_AFTER(2027-12-31): the update service of 1.4. It may be what installs
// this version, so it goes only when it does nothing.
#[cfg(target_os = "macos")]
pub(crate) fn forget_old_updater() -> Result<()> {
    const OLD: &str = "com.bezrabotnyi.bez-auto-update";
    let (seen, file) = (run_launch(&["print", &job(OLD)?], 4)?, plist(OLD)?);
    let there = seen.status == 0;
    if !there && !file.exists() {
        return Ok(());
    }
    if there && native_cli::desktop_service_process(&seen.stdout)?.is_some() {
        return Ok(());
    }
    // An update installs the program without its update service.
    replace_updater(
        update_enabled()?,
        || ensure_service(UPDATE_LABEL, false),
        || {
            if there {
                stop_service(OLD)?;
            }
            match fs::remove_file(file) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
                _ => Ok(()),
            }
        },
    )
}
/// The earlier service goes only after the new one is there to update.
fn replace_updater(
    updates: bool,
    register: impl FnOnce() -> Result<()>,
    forget: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if updates {
        register()?;
    }
    forget()
}
pub(super) fn kick_update() -> Result<()> {
    if run_launch(&["kickstart", &job(UPDATE_LABEL)?], 5)?.status != 0 {
        return Err("cannot start native updater".into());
    }
    Ok(())
}
pub(super) fn after_first_start() -> Result<String> {
    command::keep_old_too()?;
    Ok(String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: a client with updates on is never left without a service that
    // looks for them.
    #[test]
    fn the_earlier_updater_goes_only_after_the_new_one_is_registered() {
        for (updates, registers, expected) in [
            (true, true, "register forget "),
            (true, false, "register "),
            (false, true, "forget "),
        ] {
            let steps = std::cell::RefCell::new(String::new());
            let done = replace_updater(
                updates,
                || {
                    steps.borrow_mut().push_str("register ");
                    if registers {
                        Ok(())
                    } else {
                        Err("not registered".into())
                    }
                },
                || {
                    steps.borrow_mut().push_str("forget ");
                    Ok(())
                },
            );
            assert_eq!(done.is_ok(), registers || !updates);
            assert_eq!(steps.into_inner(), expected);
        }
    }

    fn rendered_service(label: &str) -> String {
        String::from_utf8(
            service_plist_with(
                label,
                Path::new("/fixture/Application Support/BezVPN"),
                Path::new("/fixture/Library/Logs"),
                |binary| Ok(Path::new("/fixture/runtime/current").join(binary)),
            )
            .unwrap(),
        )
        .unwrap()
    }

    fn process_type(plist: &str) -> &str {
        assert_eq!(plist.matches("<key>ProcessType</key>").count(), 1);
        plist
            .split_once("<key>ProcessType</key><string>")
            .unwrap()
            .1
            .split_once("</string>")
            .unwrap()
            .0
    }

    #[test]
    fn native_web_launchd_contract_is_interactive_for_its_http_consumers() {
        let plist = rendered_service(WEB_LABEL);
        assert_eq!(
            process_type(&plist),
            "Interactive",
            "the tray and dashboard synchronously depend on this HTTP service; Background throttles its native OS readbacks",
        );
        assert!(plist.contains("<key>Label</key><string>com.bezrabotnyi.bezvpn-web</string>"));
        assert!(plist.contains("<key>ProgramArguments</key><array><string>/fixture/runtime/current/bez</string><string>serve</string><string>--port</string><string>28110</string></array>"));
        assert!(plist.contains("<key>KeepAlive</key><true/>"));
        assert!(plist.contains("<key>RunAtLoad</key><true/>"));
        assert!(plist.contains(
            "<key>BEZ_DESKTOP_STATE_DIR</key><string>/fixture/Application Support/BezVPN</string>"
        ));
    }

    #[test]
    fn native_other_jobs_keep_their_own_launchd_resource_and_lifecycle_contracts() {
        let tray = rendered_service(TRAY_LABEL);
        assert_eq!(process_type(&tray), "Interactive");
        assert!(tray.contains("<key>ProgramArguments</key><array><string>/fixture/runtime/current/bez-tray</string></array>"));
        assert!(tray.contains("<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>"));
        assert!(tray.contains("<key>LimitLoadToSessionType</key><string>Aqua</string>"));

        let update = rendered_service(UPDATE_LABEL);
        assert_eq!(process_type(&update), "Background");
        assert!(update.contains("<key>ProgramArguments</key><array><string>/fixture/runtime/current/bez</string><string>auto-update</string><string>run</string></array>"));
        assert!(update.contains("<key>StartInterval</key><integer>900</integer>"));
        assert!(!update.contains("<key>KeepAlive</key>"));
        assert!(update.contains("<key>RunAtLoad</key><true/>"));
    }
}

// Do not unload the updater installing us. Only replace the idle pre-rename job.
fn keep_loaded_updater(job: &str) -> bool {
    job.lines()
        .any(|line| line.trim_start().starts_with("pid ="))
        || !job
            .lines()
            .filter_map(|line| line.trim().strip_prefix("program = "))
            .any(|path| Path::new(path).ends_with(".local/lib/bez-rust/current/bez"))
}

#[test]
fn mac152_only_replaces_the_stale_idle_updater() {
    let old = "program = /Users/example/.local/lib/bez-rust/current/bez\nstate = spawn scheduled";
    assert!(!keep_loaded_updater(old));
    assert!(keep_loaded_updater(&format!("{old}\npid = 123")));
    assert!(keep_loaded_updater(
        "program = /Users/example/.local/lib/bez-rust/current/bezvpn"
    ));
    assert!(keep_loaded_updater(""));
}
