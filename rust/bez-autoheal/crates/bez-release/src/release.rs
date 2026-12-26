//! Releases a version of BezVPN with one command: takes what the public checks
//! built from one commit of main, signs it, shows what changed, and after a yes
//! gives it everywhere at once. Stops at the first thing that is not right.
//! Every step may be repeated: `bez-release 1.5.0` goes on where it stopped.
use bez_platform::policy::release::{file_name, newer, parts, PLATFORMS};
use bez_platform::release_files::{hash, LIST, SIGNATURE};
use bez_release::places::Places;
use bez_release::publish::{
    archive, artifact, assets, builder, changes, next, source_version, Build, Next,
};
use bez_release::signing::{all_for_people, pack, Result, Seal, Signatures};
use bez_release::site::{give, given, keep_the_step, lay_out, Folders, Ready};
use bez_release::{judge, settled, version, Verdict};
use clap::Parser;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread::sleep;
use std::time::Duration;

#[derive(Parser)]
#[command(about = "Выпускает версию BezVPN одной командой")]
struct Arguments {
    /// The version, for example 1.5.0
    version: String,
    /// Where everything lies; an example is in docs/bez-release.md
    #[arg(long)]
    config: PathBuf,
    /// Commit of the public main. The newest one when it is not given
    #[arg(long)]
    commit: Option<String>,
    /// Do not ask before giving the version to people
    #[arg(long)]
    yes: bool,
    /// Only build, check and show what would be released
    #[arg(long)]
    prepare: bool,
    /// Signatures made by `--prepare` on the computer with the key, for a
    /// computer without it
    #[arg(long)]
    signatures: Option<PathBuf>,
    /// Builds that another computer has downloaded (its folder `zips`), for a
    /// computer without `gh`. Taken only when GitHub itself names the same sums
    #[arg(long)]
    zips: Option<PathBuf>,
}
/// No secrets in here, only where they lie.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    github: String,
    /// A folder of its own for downloads.
    work: PathBuf,
    /// The secret key of the signature. Better not on the computer of the site.
    key: Option<PathBuf>,
    /// Not there on a computer that only signs.
    site: Option<Site>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Site {
    address: String,
    /// Token of a client, to see what signed-in clients are given.
    token_file: PathBuf,
    /// Restarts the panel, so that it reads the new version.
    restart: Vec<String>,
    folders: Folders,
}
const LONGEST_CHECK: Duration = Duration::from_secs(3 * 3600);
const PAUSE: Duration = Duration::from_secs(30);

fn say(text: &str) {
    println!("{text}");
}
fn output(program: &str, words: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new(program)
        .args(words)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| format!("не запускается {program}: {error}"))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        let reason = String::from_utf8_lossy(&output.stderr);
        Err(format!("{program} {}: {}", words[0], reason.trim()).into())
    }
}
struct GitHub<'a> {
    repository: &'a str,
    /// Asks like any visitor, without `gh` and without an account.
    visitor: bool,
}
impl GitHub<'_> {
    fn read(&self, path: &str, kind: &str) -> Result<Vec<u8>> {
        let address = format!("repos/{}/{path}", self.repository);
        let kind = format!("Accept: {kind}");
        if !self.visitor {
            return output("gh", &["api", "-H", &kind, &address]);
        }
        let address = format!("https://api.github.com/{address}");
        let words = "-q --proto =https --fail --silent --show-error --max-time 60 --header";
        let words = words.split(' ').chain([kind.as_str(), &address]);
        output("curl", &words.collect::<Vec<_>>())
    }
    fn ask(&self, path: &str) -> Result<Value> {
        Ok(serde_json::from_slice(
            &self.read(path, "application/vnd.github+json")?,
        )?)
    }
    fn file(&self, commit: &str, path: &str) -> Result<String> {
        let path = format!("contents/{path}?ref={commit}");
        let raw = "application/vnd.github.raw+json";
        Ok(String::from_utf8(self.read(&path, raw)?)?)
    }
    fn commit(&self, name: &str) -> Result<String> {
        let answer = self.ask(&format!("commits/{name}"))?;
        Ok(answer["sha"].as_str().ok_or("нет такой сборки")?.to_owned())
    }
    /// `None` when there is no release at all, or none with a number.
    fn latest(&self) -> Option<String> {
        let release = self.ask("releases/latest").ok()?;
        version(release["tag_name"].as_str()?).map(str::to_owned)
    }
    fn on(&self, words: &[&str]) -> Result<Vec<u8>> {
        output("gh", &[words, &["--repo", self.repository]].concat())
    }
}

/// Waits until everything that has to pass has passed for this very commit.
fn checked(github: &GitHub, commit: &str, newest: bool) -> Result<Vec<u64>> {
    let mut started = Vec::new();
    let mut waited = Duration::ZERO;
    loop {
        let runs = github.ask(&format!("actions/runs?head_sha={commit}&per_page=100"))?;
        match next(&runs) {
            Next::Build(runs) => return Ok(runs),
            Next::Stop(failed) => {
                return Err(format!("проверки не прошли:\n- {}", failed.join("\n- ")).into())
            }
            // Without an account nothing can be started, and few questions are
            // answered in an hour.
            Next::Start(files) | Next::Wait(files) if github.visitor => {
                return Err(format!("проверки ещё не закончились: {}", files.join(", ")).into())
            }
            // A run is not listed at once after its start.
            Next::Start(files) if files.iter().any(|file| !started.contains(file)) => {
                if !newest {
                    let files = files.join(", ");
                    return Err(format!(
                        "для этой сборки не запускались проверки: {files}. Выпускай самую новую сборку main"
                    )
                    .into());
                }
                for file in files.into_iter().filter(|file| !started.contains(file)) {
                    say(&format!("Запускаю {file}"));
                    github.on(&["workflow", "run", file, "--ref", "main"])?;
                }
                started.extend(bez_release::publish::CHECKS);
            }
            Next::Start(files) | Next::Wait(files) => {
                if waited.is_zero() {
                    say(&format!("Жду проверки: {}", files.join(", ")));
                }
            }
        }
        if waited > LONGEST_CHECK {
            return Err("проверки не закончились за три часа".into());
        }
        sleep(PAUSE);
        waited += PAUSE;
    }
}
/// The very file that GitHub kept: from `zips` when it lies there already.
fn kept(github: &GitHub, run: u64, name: &str, zips: &Path) -> Result<PathBuf> {
    let list = github.ask(&format!("actions/runs/{run}/artifacts?per_page=100"))?;
    let (id, sum) =
        archive(&list, name).ok_or_else(|| format!("на GitHub нет сборки {name} или её суммы"))?;
    let zip = zips.join(format!("{name}.zip"));
    if !zip.is_file() {
        if github.visitor {
            return Err(format!("нет файла {}", zip.display()).into());
        }
        let half = zips.join(format!(".{name}.zip"));
        let path = format!("actions/artifacts/{id}/zip");
        fs::write(&half, github.read(&path, "application/vnd.github+json")?)?;
        fs::rename(half, &zip)?;
    }
    if hash(&zip)?.1 != sum {
        return Err(format!("{} не тот, что собрал GitHub", zip.display()).into());
    }
    Ok(zip)
}
/// What GitHub kept of every system, each in a folder of its own.
fn download(github: &GitHub, runs: &[u64], zips: &Path, built: &Path) -> Result<()> {
    for platform in PLATFORMS {
        let to = built.join(platform);
        if to.is_dir() {
            continue;
        }
        say(&format!("Беру сборку {platform}"));
        let at = bez_release::publish::CHECKS
            .iter()
            .position(|file| *file == builder(platform))
            .ok_or("нет такой сборки")?;
        let half = built.join(format!(".{platform}"));
        if half.exists() {
            fs::remove_dir_all(&half)?;
        }
        let zip = kept(github, runs[at], &artifact(platform), zips)?;
        let folder = half.to_str().ok_or("непонятное имя папки")?;
        let zip = zip.to_str().ok_or("непонятное имя файла")?;
        output("unzip", &["-q", zip, "-d", folder])?;
        fs::rename(half, to)?;
    }
    Ok(())
}
fn json(path: &Path) -> Result<Value> {
    let bytes = fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(serde_json::from_slice(&bytes)?)
}
/// The files are of this version, of this commit and for people.
fn verify(build: &Build, platform: &str, folder: &Path, key: &str) -> Result<PathBuf> {
    let (_, names) = bez_release::installer_names(build.version, platform);
    let installer = folder.join("installer").join(&names[0]);
    let receipt = json(&folder.join("installer").join(format!("{}.json", names[0])))?;
    let (bytes, sum) = hash(&installer)?;
    build.installer(platform, &names[0], &receipt, bytes, &sum)?;
    let files = folder.join("parts");
    let sum = |part: &str| Some(hash(&files.join(file_name(platform, part))).ok()?.1);
    build.programs(platform, &json(&files.join("runtime-manifest.json"))?, sum)?;
    all_for_people(key, platform, &files)?;
    Ok(installer)
}
/// The key of this computer, or what the computer with the key has made.
fn seal(key: Option<&Path>, made: Option<Signatures>, build: &Build) -> Result<Seal> {
    match (made, key) {
        (Some(made), _) if made.version != build.version || made.commit != build.commit => {
            Err(format!(
                "подписи сделаны для {} из сборки {}",
                made.version, made.commit
            )
            .into())
        }
        (Some(made), _) => Ok(Seal::Made(made)),
        (None, Some(key)) => Seal::from_key(key.to_str().ok_or("непонятное имя ключа")?),
        (None, None) => Err("здесь нет ключа: нужны готовые подписи, --signatures ФАЙЛ".into()),
    }
}
/// Signs every system and lays everything for GitHub into one folder.
fn sign(build: &Build, seal: &Seal, work: &Path) -> Result<(Vec<PathBuf>, Signatures)> {
    let (built, signed, github) = (work.join("built"), work.join("signed"), work.join("github"));
    let mut lists = BTreeMap::new();
    for folder in [&signed, &github] {
        if folder.exists() {
            fs::remove_dir_all(folder)?;
        }
    }
    fs::create_dir_all(&github)?;
    for platform in PLATFORMS {
        let folder = built.join(platform);
        let installer = verify(build, platform, &folder, &seal.key())?;
        let files = folder.join("parts");
        let package = platform
            .starts_with("macos-")
            .then_some(installer.as_path());
        let signature = pack(
            seal,
            build.version,
            build.commit,
            platform,
            &files,
            &signed,
            package,
        )?;
        lists.insert(platform.to_owned(), signature);
        say(&format!(
            "{platform}: проверено, файлов {}",
            parts(platform).count()
        ));
        let name = installer.file_name().ok_or("нет имени")?;
        fs::copy(&installer, github.join(name))?;
        for (from, ending) in [(LIST, "json"), (SIGNATURE, "sig")] {
            let to = github.join(format!("{platform}.{ending}"));
            fs::copy(signed.join(platform).join(from), to)?;
        }
    }
    let mut sums = Vec::new();
    for file in fs::read_dir(signed.join("files"))? {
        let file = file?;
        fs::copy(file.path(), github.join(file.file_name()))?;
        sums.push(file.file_name().to_string_lossy().into_owned());
    }
    sums.sort();
    let all = assets(build.version, sums)
        .iter()
        .map(|name| github.join(name))
        .collect::<Vec<_>>();
    match all.iter().find(|file| !file.is_file()) {
        Some(file) => Err(format!("нет файла {}", file.display()).into()),
        None => Ok((
            all,
            Signatures {
                version: build.version.to_owned(),
                commit: build.commit.to_owned(),
                key: seal.key(),
                lists,
            },
        )),
    }
}
/// All files lie on GitHub, but nobody sees them before `show`.
fn upload(github: &GitHub, build: &Build, files: &[PathBuf], notes: &Path) -> Result<()> {
    let tag = format!("v{}", build.version);
    let known = github
        .on(&[
            "release",
            "view",
            &tag,
            "--json",
            "isDraft,assets,targetCommitish",
        ])
        .ok()
        .map(|answer| serde_json::from_slice::<Value>(&answer))
        .transpose()?;
    let there = |name: &str| {
        known.as_ref().is_some_and(|release| {
            let assets = release["assets"].as_array();
            assets.is_some_and(|assets| {
                assets
                    .iter()
                    .any(|asset| asset["name"] == name && asset["state"] == "uploaded")
            })
        })
    };
    match &known {
        None => {
            let (title, notes) = (
                format!("BezVPN {}", build.version),
                notes.to_str().ok_or("непонятное имя файла")?,
            );
            github.on(&[
                "release",
                "create",
                &tag,
                "--draft",
                "--target",
                build.commit,
                "--title",
                &title,
                "--notes-file",
                notes,
            ])?;
        }
        Some(release) if release["targetCommitish"] != build.commit => {
            return Err(format!("{tag} на GitHub уже есть, и она из другой сборки").into())
        }
        Some(_) => {}
    }
    for file in files {
        let name = file.file_name().unwrap_or_default().to_string_lossy();
        if !there(&name) {
            let path = file.to_str().ok_or("непонятное имя файла")?;
            github.on(&["release", "upload", &tag, path, "--clobber"])?;
        }
    }
    Ok(())
}
fn agreed(version: &str) -> Result<bool> {
    print!("\nЧтобы выпустить, напиши {version}: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(answer.trim() == version)
}

fn run(arguments: &Arguments) -> Result<ExitCode> {
    let number = version(&arguments.version).ok_or("версия пишется так: 1.5.0")?;
    let config: Config = serde_json::from_slice(&fs::read(&arguments.config)?)?;
    if config.site.is_none() && !arguments.prepare {
        return Err("в настройках нет сайта, на этом компьютере можно только --prepare".into());
    }
    let made = arguments
        .signatures
        .as_ref()
        .map(|file| Ok::<_, Box<dyn std::error::Error>>(serde_json::from_slice(&fs::read(file)?)?))
        .transpose()?;
    if arguments.zips.is_some() && !arguments.prepare {
        return Err("--zips только вместе с --prepare".into());
    }
    let github = GitHub {
        repository: &config.github,
        visitor: arguments.zips.is_some(),
    };
    // A client never goes back, so an older version would reach only new people.
    let here = config.site.as_ref().and_then(|site| given(&site.folders));
    for known in [here, github.latest()].into_iter().flatten() {
        if newer(&known, number) {
            return Err(format!("люди уже получают {known}, а это версия старше").into());
        }
    }
    let main = github.commit("main")?;
    let signed = made.as_ref().map(|made: &Signatures| &made.commit);
    let commit = match arguments.commit.as_ref().or(signed) {
        Some(commit) => github.commit(commit)?,
        None => main.clone(),
    };
    let place = github.ask(&format!("compare/{commit}...{main}"))?;
    if !matches!(place["status"].as_str(), Some("ahead" | "identical")) {
        return Err("выпускать можно только из main".into());
    }
    let source = github.file(&commit, "src/bez-version.ts")?;
    if source_version(&source) != Some(number) {
        let found = source_version(&source).unwrap_or("неизвестно какую");
        return Err(format!("в этой сборке записана версия {found}, а не {number}").into());
    }
    let text = changes(&github.file(&commit, "CHANGELOG.md")?, number)?;
    let build = Build {
        version: number,
        commit: &commit,
    };
    let runs = checked(&github, &commit, commit == main)?;
    let work = config.work.join(format!("{number}-{commit}"));
    let (built, notes) = (work.join("built"), work.join("notes.md"));
    fs::create_dir_all(&built)?;
    fs::write(&notes, format!("{text}\n"))?;
    let own = work.join("zips");
    fs::create_dir_all(&own)?;
    download(
        &github,
        &runs,
        arguments.zips.as_ref().unwrap_or(&own),
        &built,
    )?;
    // After the download: a computer without the key brings the builds to it.
    let seal = seal(config.key.as_deref(), made, &build)?;
    let (files, signatures) = sign(&build, &seal, &work)?;
    let list = work.join("signatures.json");
    fs::write(&list, serde_json::to_vec_pretty(&signatures)?)?;
    say(&format!(
        "\nBezVPN {number}, что изменится у людей:\n\n{text}"
    ));
    let (false, Some(site)) = (arguments.prepare, &config.site) else {
        say(&format!(
            "\nГотово к выпуску: {}\nПодписи: {}",
            work.display(),
            list.display()
        ));
        return Ok(ExitCode::SUCCESS);
    };
    let token = fs::read_to_string(&site.token_file)?;
    if !arguments.yes && !agreed(number)? {
        say("Ничего не выпущено.");
        return Ok(ExitCode::from(4));
    }
    let ready = Ready {
        version: number,
        commit: &commit,
        built: &built,
        signed: &work.join("signed"),
    };
    keep_the_step(&site.folders)?;
    say("Загружаю на GitHub");
    upload(&github, &build, &files, &notes)?;
    say("Кладу файлы на сайт");
    lay_out(&site.folders, &ready)?;
    say("Открываю новую версию всем");
    let tag = format!("v{number}");
    github.on(&["release", "edit", &tag, "--draft=false", "--latest"])?;
    give(&site.folders, &ready)?;
    let (program, words) = site
        .restart
        .split_first()
        .ok_or("не сказано, как перезапустить панель")?;
    if !Command::new(program).args(words).status()?.success() {
        return Err("панель не перезапустилась".into());
    }
    let places = Places {
        site: site.address.trim_end_matches('/'),
        github: &config.github,
        token: Some(token.trim()),
    };
    let verdict = settled(
        || judge(Some(number), &places.look(Some(number))),
        || sleep(PAUSE),
        4,
    );
    say(&verdict.text());
    Ok(match verdict {
        Verdict::Delivered { .. } => ExitCode::SUCCESS,
        other => ExitCode::from(other.exit_code()),
    })
}
fn main() -> ExitCode {
    run(&Arguments::parse()).unwrap_or_else(|error| {
        eprintln!("Не выпущено до конца: {error}");
        ExitCode::FAILURE
    })
}
