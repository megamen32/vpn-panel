//! Starts Codex so that it goes through BezVPN.
use super::*;

pub fn launch_codex(arguments: &[String]) -> Result<()> {
    check_stop()?;
    let root = state_dir()?;
    let codex = locate_codex()?;
    let desktop = {
        let _lock = RuntimeLock::acquire(&root)?;
        ensure_daemon(&root)?;
        DesktopSnapshot::read(&root)?
    };
    let http = format!("http://127.0.0.1:{}", desktop.http_port);
    let socks = format!("socks5h://127.0.0.1:{}", desktop.socks_port);
    let mut command = Command::new(codex);
    command
        .args(arguments)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    for name in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"] {
        command.env(name, &http);
    }
    for name in ["all_proxy", "ALL_PROXY"] {
        command.env(name, &socks);
    }
    // This is the explicitly requested foreground application. Replacing the
    // process preserves terminal signals and does not leave a lock-holding
    // background wrapper or a subprocess with an artificial session timeout.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(command.exec().into())
    }
    #[cfg(not(unix))]
    {
        let status = command.status()?;
        if status.success() {
            Ok(())
        } else {
            Err("Codex exited unsuccessfully".into())
        }
    }
}
pub(super) fn locate_codex() -> Result<PathBuf> {
    let own = std::env::current_exe()?.canonicalize()?;
    let mut paths = vec![home()?.join(".local/bin/codex")];
    if let Some(path) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&path).map(|path| path.join("codex")));
    }
    for path in paths {
        let Ok(resolved) = path.canonicalize() else {
            continue;
        };
        let Ok(meta) = fs::metadata(&resolved) else {
            continue;
        };
        if resolved == own || !meta.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }
        return Ok(resolved);
    }
    Err("Codex не установлен. Установите официальный Codex или восстановите приватный пакет; затем повторите bezvpn codex.".into())
}
