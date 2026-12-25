//! Asks every place BezVPN is taken from which version it really gives, over
//! the same public addresses that people and installed clients use.
use bez_release::places::Places;
use bez_release::{judge, notice, settled, Verdict};
use clap::Parser;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::Duration;

#[derive(Parser)]
#[command(about = "Проверяет, что все места раздают одну версию BezVPN")]
struct Arguments {
    /// Address of the site, for example https://vpn.example.com
    #[arg(long)]
    site: String,
    /// GitHub repository with the published releases
    #[arg(long)]
    github: String,
    /// File with a client token: updates are given only to signed-in clients.
    /// Without it only what everybody can download is checked
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// Version being released. Without it the newest version found is expected
    #[arg(long)]
    expect: Option<String>,
    /// Program that opens and closes the alert, called like `notify-producer`
    #[arg(long)]
    notice: Option<PathBuf>,
}

/// Several places may answer slowly at once, for example during a restart.
const ATTEMPTS: u32 = 3;
const PAUSE: Duration = Duration::from_secs(60);

fn main() -> ExitCode {
    let arguments = Arguments::parse();
    let token = match arguments.token_file.as_ref().map(std::fs::read_to_string) {
        None => None,
        Some(Ok(token)) => Some(token.trim().to_owned()),
        Some(Err(error)) => {
            eprintln!("Не удалось прочитать файл с ключом клиента: {error}");
            return ExitCode::from(2);
        }
    };
    let places = Places {
        site: arguments.site.trim_end_matches('/'),
        github: &arguments.github,
        token: token.as_deref(),
    };
    let expected = arguments.expect.as_deref();
    let look = || judge(expected, &places.look(expected));
    let verdict = if arguments.notice.is_some() {
        settled(look, || thread::sleep(PAUSE), ATTEMPTS)
    } else {
        look()
    };
    println!("{}", verdict.text());
    if let Some(program) = &arguments.notice {
        if let Err(reason) = tell(program, &verdict) {
            eprintln!("Уведомление не отправлено: {reason}");
            return ExitCode::from(3);
        }
    }
    ExitCode::from(verdict.exit_code())
}

/// The alert program reads its own access settings from the environment.
fn tell(program: &Path, verdict: &Verdict) -> Result<(), String> {
    let status = Command::new(program)
        .args(notice(verdict))
        .stdin(Stdio::null())
        .status()
        .map_err(|error| error.to_string())?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| status.to_string())
}
