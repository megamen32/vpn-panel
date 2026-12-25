//! Makes the signed list of files of a version. The secret key stays in a file
//! that only the person who releases can read; it is never printed.
//!
//!   bez-release-sign key FILE            makes a new key, prints its public half
//!   bez-release-sign public FILE         prints the public half
//!   bez-release-sign pack KEY VERSION COMMIT PLATFORM FOLDER OUT [PACKAGE]
//!     FOLDER holds the programs, the engine and sing-box under their own names.
//!     PACKAGE is the installer of a Mac, for clients before 1.5.0.
//!     Refuses programs that would not take the next version signed by KEY
//!   bez-release-sign pack-for-test       the same without that check
//!   bez-release-sign check PLATFORM FOLDER
//!     reads a finished folder the way an installed client does
use bez_platform::policy::release::PLATFORMS;
use bez_platform::release_files::trusted_names;
use bez_release::signing::{all_for_people, check, new_key, pack, public, Result};
use std::path::Path;
use std::process::ExitCode;

fn run(words: &[&str]) -> Result<String> {
    match words {
        ["key", file] => new_key(file),
        ["public", file] => public(file),
        ["trusted"] => Ok(trusted_names().join("\n")),
        [word @ ("pack" | "pack-for-test"), secret, version, commit, platform, from, out, package @ ..]
            if PLATFORMS.contains(platform) && package.len() < 2 =>
        {
            if *word == "pack" {
                all_for_people(&public(secret)?, platform, Path::new(from))?;
            }
            let package = package.first().map(Path::new);
            pack(secret, version, commit, platform, Path::new(from), Path::new(out), package)
        }
        ["check", platform, folder] => check(platform, Path::new(folder)),
        _ => Err("bez-release-sign key FILE | public FILE | trusted | pack KEY VERSION COMMIT PLATFORM FOLDER OUT [PACKAGE] | check PLATFORM FOLDER".into()),
    }
}
fn main() -> ExitCode {
    let words = std::env::args().skip(1).collect::<Vec<_>>();
    let words = words.iter().map(String::as_str).collect::<Vec<_>>();
    match run(&words) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
