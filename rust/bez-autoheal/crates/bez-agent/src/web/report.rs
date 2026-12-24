//! Collects the support report on this computer. Nothing is sent: the page
//! saves the text as a file and the person decides who receives it.
use super::{operations, support, ContentType, StatusCode, WebResponse};
use bez_platform::policy::support_report::{compose, Log};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const LOG_BYTES: u64 = 256 * 1024;
const LOG_LINES: usize = 150;
const MAX_LOGS: usize = 16;

/// The page asks for the current snapshot first, so the report describes the
/// same state the person sees.
pub(super) async fn read(snapshot: Value) -> WebResponse {
    let text = tokio::task::spawn_blocking(move || {
        let home = home();
        compose(
            &facts(&snapshot),
            &logs(&home),
            &home.to_string_lossy(),
            LOG_LINES,
        )
    })
    .await;
    match text {
        Ok(text) => WebResponse::new(
            StatusCode::Ok,
            ContentType::Json,
            json!({"name":format!("BezVPN-отчёт-{}.txt",&operations::utc_stamp()[..10]),"text":text})
                .to_string(),
        ),
        Err(_) => super::native_failure("report_failed", "Не удалось собрать отчёт"),
    }
}

fn facts(snapshot: &Value) -> Vec<(&'static str, String)> {
    let state = support::device_state(snapshot);
    let shown = |value: &Value| match value {
        Value::Null => "нет".to_owned(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    vec![
        ("Собран", operations::utc_stamp()),
        ("Версия", shown(&state["version"])),
        (
            "Сборка",
            env!("BEZ_SOURCE_COMMIT").chars().take(8).collect(),
        ),
        (
            "Система",
            format!(
                "{} {}, {}",
                shown(&state["platform"]),
                shown(&state["arch"]),
                system_version()
            ),
        ),
        ("Режим", shown(&state["connection"])),
        ("Профиль", shown(&state["profile"])),
        ("Выбор сервера", shown(&state["strategy"])),
        ("Серверы сейчас", shown(&state["activeRoutes"])),
        ("Работает", shown(&state["running"])),
        ("Проверка подключения", shown(&snapshot["connectionCheck"])),
        ("Последняя ошибка", shown(&state["lastError"])),
        ("Самовосстановление", shown(&state["diagnostics"])),
        ("Smart DNS", shown(&snapshot["smartDns"]["state"])),
        ("Системный прокси", shown(&snapshot["proxyDiagnostics"])),
    ]
}

fn home() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_default()
}
fn system_version() -> String {
    let (program, args): (&str, &[&str]) = if cfg!(target_os = "macos") {
        ("/usr/bin/sw_vers", &["-productVersion"])
    } else if cfg!(windows) {
        ("cmd.exe", &["/d", "/c", "ver"])
    } else {
        ("/bin/uname", &["-sr"])
    };
    let mut command = std::process::Command::new(program);
    command.args(args);
    #[cfg(windows)]
    {
        // CREATE_NO_WINDOW: the background service must not flash a console.
        std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
    }
    command
        .output()
        .ok()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "версия неизвестна".into())
}

fn logs(home: &Path) -> Vec<Log> {
    let state = crate::native_cli::state_dir().ok();
    let folders = [
        cfg!(target_os = "macos").then(|| home.join("Library/Logs")),
        cfg!(target_os = "macos").then(|| PathBuf::from("/Library/Logs")),
        state.as_ref().map(|root| root.join("runtime-jobs")),
        state,
    ];
    folders
        .into_iter()
        .flatten()
        .flat_map(|folder| own_logs(&folder))
        .take(MAX_LOGS)
        .filter_map(|path| {
            Some(Log {
                name: path.file_name()?.to_string_lossy().into_owned(),
                text: newest(&path)?,
            })
        })
        .collect()
}
/// Shared folders hold logs of other programs, only ours are read.
fn own_logs(folder: &Path) -> Vec<PathBuf> {
    let shared = folder.ends_with("Library/Logs");
    let mut found = fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|value| value == "log"))
        .filter(|path| {
            !shared
                || path
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("BezVPN"))
        })
        .collect::<Vec<_>>();
    found.sort();
    found
}
fn newest(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let length = file.metadata().ok()?.len();
    file.seek(SeekFrom::Start(length.saturating_sub(LOG_BYTES)))
        .ok()?;
    let mut bytes = Vec::new();
    file.take(LOG_BYTES).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    // Protects: the report reads only our own logs and their newest part.
    use super::*;

    #[test]
    fn a_shared_folder_gives_only_our_logs_and_the_newest_part() {
        let folder = std::env::temp_dir()
            .join(format!("bez-report-{}", std::process::id()))
            .join("Library/Logs");
        fs::create_dir_all(&folder).unwrap();
        fs::write(
            folder.join("BezVPN.log"),
            "x".repeat(LOG_BYTES as usize) + "\nlast",
        )
        .unwrap();
        fs::write(folder.join("Other.log"), "private").unwrap();
        fs::write(folder.join("BezVPN.json"), "{}").unwrap();
        let found = own_logs(&folder);
        assert_eq!(found, [folder.join("BezVPN.log")]);
        let text = newest(&found[0]).unwrap();
        assert_eq!(text.len() as u64, LOG_BYTES);
        assert!(text.ends_with("\nlast"));
        fs::remove_dir_all(folder.parent().unwrap().parent().unwrap()).unwrap();
    }
}
