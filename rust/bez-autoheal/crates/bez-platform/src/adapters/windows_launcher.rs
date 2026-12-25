//! The programs with a constant place, `bin\bezvpn.exe` and `bin\bezvpnw.exe`.
//!
//! The programs themselves live in a folder that changes with every version, so
//! the command line, the start with Windows and the shortcut need a name that
//! stays. A launcher is a copy of the program of that kind: started from `bin`,
//! it only passes the call on to the installed version.
use super::windows_desktop::tell;
use crate::runtime_update;
use std::ffi::OsString;
use std::fs::{self, File};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use windows_sys::core::BOOL;
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

type Result<T> = std::result::Result<T, String>;

/// For the command line: answers in the same console.
pub const FOR_COMMANDS: &str = "bezvpn.exe";
/// For Windows itself: without a console window.
pub const WITHOUT_CONSOLE: &str = "bezvpnw.exe";

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, PartialEq, Eq)]
enum Launcher {
    ForCommands,
    WithoutConsole,
}

/// Which launcher this program is and the folder of the client.
fn launcher(program: &Path) -> Option<(Launcher, PathBuf)> {
    let name = program.file_name()?.to_str()?;
    let kind = [
        (FOR_COMMANDS, Launcher::ForCommands),
        (WITHOUT_CONSOLE, Launcher::WithoutConsole),
    ]
    .into_iter()
    .find_map(|(known, kind)| name.eq_ignore_ascii_case(known).then_some(kind))?;
    let bin = program.parent()?;
    let inside = bin.file_name()?.eq_ignore_ascii_case("bin");
    inside.then_some((kind, bin.parent()?.to_path_buf()))
}

/// Passes the call on when this program is a launcher; the answer is the code
/// to end with.
pub fn dispatch() -> Option<i32> {
    let (kind, root) = launcher(&std::env::current_exe().ok()?)?;
    let words = std::env::args_os().skip(1).collect::<Vec<_>>();
    Some(match kind {
        Launcher::ForCommands => pass_on(&root, &words).unwrap_or_else(|error| {
            eprintln!("BezVPN: {error}");
            1
        }),
        Launcher::WithoutConsole => without_console(&root, words),
    })
}

fn installed(root: &Path) -> Result<Command> {
    let runtime = std::env::var_os("BEZ_RUNTIME_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("runtime"));
    let mut command = Command::new(runtime_update::current_program(&runtime, "bez")?);
    command
        .env("BEZ_DESKTOP_STATE_DIR", root)
        .env("BEZ_XRAY_CONFIG", root.join("config.json"))
        .env("BEZ_RUNTIME_ROOT", runtime);
    Ok(command)
}

fn pass_on(root: &Path, words: &[OsString]) -> Result<i32> {
    // Ctrl+C is for the program that works: it gives the network back first.
    unsafe extern "system" fn leave_it_to_the_program(_event: u32) -> BOOL {
        1
    }
    // SAFETY: the handler touches nothing.
    unsafe { SetConsoleCtrlHandler(Some(leave_it_to_the_program), 1) };
    let ended = installed(root)?
        .args(words)
        .status()
        .map_err(|error| error.to_string())?;
    Ok(ended.code().unwrap_or(1))
}

fn without_console(root: &Path, words: Vec<OsString>) -> i32 {
    let words = if words.is_empty() {
        vec!["web".into()]
    } else {
        words
    };
    // Nobody waits for the start with Windows, so it does not open a window.
    let started_by_a_person = words[0] == "web" || words[0] == "remove";
    let (code, complaint) = quietly(root, &words).unwrap_or_else(|error| (1, error));
    if code != 0 && started_by_a_person {
        tell("BezVPN", &readable(&complaint));
    }
    code
}

fn quietly(root: &Path, words: &[OsString]) -> Result<(i32, String)> {
    // A file and not a pipe: what the program leaves running would hold a pipe
    // open for ever.
    let complaints = root.join("last-start-errors.txt");
    let file = File::create(&complaints).map_err(|error| error.to_string())?;
    let ended = installed(root)?
        .args(words)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(file)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|error| error.to_string())?;
    let text = fs::read(&complaints).unwrap_or_default();
    Ok((
        ended.code().unwrap_or(1),
        String::from_utf8_lossy(&text).into_owned(),
    ))
}

/// The last words of the program without what only a programmer needs.
fn readable(complaint: &str) -> String {
    let last = complaint
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("программа закрылась без объяснения");
    last.trim()
        .trim_start_matches("Error: ")
        .trim_matches('"')
        .replace("\\n", "\n")
        .replace("\\\"", "\"")
}

/// Puts the launchers of this version into `bin`. A launcher that works right
/// now cannot be overwritten, but it can be moved aside.
pub fn put(bin: &Path, release: &Path) -> Result<()> {
    sweep(bin);
    [(FOR_COMMANDS, "bez"), (WITHOUT_CONSOLE, "bez-tray")]
        .into_iter()
        .try_for_each(|(name, source)| {
            let program = fs::read(runtime_update::artifact_path(release, source))
                .map_err(|error| error.to_string())?;
            put_bytes(&bin.join(name), &program)
        })
}

pub fn put_bytes(place: &Path, bytes: &[u8]) -> Result<()> {
    if fs::read(place).is_ok_and(|old| old == bytes) {
        return Ok(());
    }
    let aside = place.with_extension(format!("{}.old", std::process::id()));
    let moved = place.exists();
    if moved {
        fs::rename(place, &aside).map_err(|error| error.to_string())?;
    }
    let written = super::windows_native::atomic_write(place, bytes);
    if written.is_err() && moved {
        fs::rename(&aside, place).map_err(|error| error.to_string())?;
    }
    // Stays for the next time when the old launcher still works.
    let _ = fs::remove_file(&aside);
    written
}

fn sweep(bin: &Path) {
    fs::read_dir(bin)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|kind| kind == "old"))
        // The one that still works stays.
        .for_each(|path| drop(fs::remove_file(path)));
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: a program of a release never passes the call on to itself.
    #[test]
    fn only_a_program_from_bin_is_a_launcher() {
        let root = Path::new(r"C:\Users\Тест\AppData\Local\BezVPN");
        assert_eq!(
            launcher(&root.join(r"bin\BezVPN.exe")),
            Some((Launcher::ForCommands, root.to_path_buf()))
        );
        assert_eq!(
            launcher(&root.join(r"bin\bezvpnw.exe")),
            Some((Launcher::WithoutConsole, root.to_path_buf()))
        );
        for other in [
            r"runtime\releases\a\bez.exe",
            r"runtime\releases\a\bezvpn.exe",
            r"bin\bez.exe",
        ] {
            assert_eq!(launcher(&root.join(other)), None, "{other}");
        }
    }

    #[test]
    fn a_person_reads_the_last_words_only() {
        assert_eq!(
            readable("note\nError: \"порт занят\\nзакройте \\\"X\\\"\"\n\n"),
            "порт занят\nзакройте \"X\""
        );
        assert!(!readable("").is_empty());
    }

    #[test]
    fn launchers_come_from_the_release_and_replace_older_ones() {
        let root =
            std::env::temp_dir().join(format!("bezvpn launcher тест {}", std::process::id()));
        let (bin, release) = (root.join("bin"), root.join("release"));
        super::super::windows_native::secure_directory(&bin).unwrap();
        fs::create_dir_all(&release).unwrap();
        let source = |name: &str| runtime_update::artifact_path(&release, name);
        fs::write(source("bez"), "new").unwrap();
        fs::write(source("bez-tray"), "new window").unwrap();
        fs::write(bin.join(FOR_COMMANDS), "old").unwrap();
        fs::write(bin.join("bezvpn.1.old"), "older").unwrap();
        put(&bin, &release).unwrap();
        put(&bin, &release).unwrap();
        assert_eq!(fs::read(bin.join(FOR_COMMANDS)).unwrap(), b"new");
        assert_eq!(fs::read(bin.join(WITHOUT_CONSOLE)).unwrap(), b"new window");
        assert_eq!(fs::read_dir(&bin).unwrap().count(), 2);
        fs::remove_dir_all(root).unwrap();
    }
}
