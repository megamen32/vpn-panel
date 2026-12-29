//! What a published version of BezVPN consists of, and when a client may take
//! it. The list of the files is signed, so it does not matter which server the
//! files come from. Reading, checking and comparing only, no files and no net.
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

pub const SCHEMA: &str = "bez.release.v1";
/// The list itself is small, whatever it lists.
pub const LONGEST_LIST: u64 = 64 * 1024;
const LARGEST_FILE: u64 = 256 * 1024 * 1024;

/// Programs of the client, replaced together.
pub const PROGRAMS: [&str; 4] = ["bez", "bez-tray", "bez-native-xray", "bez-native-dns"];
/// The engine and the lists it reads.
pub const ENGINE: [&str; 3] = ["xray", "geoip.dat", "geosite.dat"];
/// Speaks to servers that Xray cannot reach, and carries the full VPN on
/// Windows and the Mac.
pub const TUNNEL: &str = "sing-box";
/// Which file of the version carries the tunnel for the administrator's part.
pub fn carrier(platform: &str) -> &'static str {
    if platform.starts_with("linux-") {
        "xray"
    } else {
        TUNNEL
    }
}
/// Sets up the administrator's part of the Mac.
pub const MAC_SYSTEM: &str = "bez-setup-root";
/// The whole installer of the Mac. Clients of 1.5 leave it alone; 1.4.5 opens
/// it, because it cannot change its system part by itself.
pub const MAC_PACKAGE: &str = "package";
/// The program that the administrator's part is a copy of.
pub const TUNNEL_PROGRAM: &str = "bez-native-xray";

pub const PLATFORMS: [&str; 6] = [
    "macos-arm64",
    "macos-x64",
    "linux-arm64",
    "linux-x64",
    "windows-arm64",
    "windows-x64",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Part {
    pub sha256: String,
    pub bytes: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub schema: String,
    pub version: String,
    pub commit: String,
    pub platform: String,
    pub parts: BTreeMap<String, Part>,
}

fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|letter| matches!(letter, b'0'..=b'9' | b'a'..=b'f'))
}
/// The three numbers of a version, `None` for anything else.
fn numbers(version: &str) -> Option<[u64; 3]> {
    let parts = version
        .split('.')
        .map(|part| {
            ((1..=9).contains(&part.len()) && part.bytes().all(|letter| letter.is_ascii_digit()))
                .then(|| part.parse().ok())
                .flatten()
        })
        .collect::<Option<Vec<u64>>>()?;
    parts.try_into().ok()
}
fn is_mac(platform: &str) -> bool {
    platform.starts_with("macos-")
}
/// What the client itself runs next to its programs. On the Mac the full VPN
/// belongs to the administrator's part alone.
pub fn engine(platform: &str) -> impl Iterator<Item = &'static str> {
    ENGINE
        .into_iter()
        .chain((!is_mac(platform)).then_some(TUNNEL))
}
/// Which files a system gets.
pub fn parts(platform: &str) -> impl Iterator<Item = &'static str> {
    PROGRAMS
        .into_iter()
        .chain(ENGINE)
        .chain([TUNNEL])
        .chain(is_mac(platform).then_some(MAC_SYSTEM))
}
fn is_plain_name(name: &str) -> bool {
    !name.starts_with('.')
        && name
            .bytes()
            .all(|letter| letter.is_ascii_alphanumeric() || matches!(letter, b'-' | b'.' | b'_'))
}
/// How a part is called on the disk and in the list of processes. The names in
/// the lists of a version are the ones that clients of 1.4 ask for.
pub fn disk_name(part: &str) -> &str {
    match part {
        "bez" => "bezvpn",
        "bez-tray" => "bezvpn-tray",
        TUNNEL_PROGRAM => "bezvpn-engine",
        "bez-native-dns" => "bezvpn-dns",
        MAC_SYSTEM => "bezvpn-setup",
        other => other,
    }
}
/// Whether the path leads to this program, also as 1.4 called it.
// REMOVE_AFTER(2027-12-31): the names of 1.4.
pub fn is_program(path: &str, part: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    name == disk_name(part) || name == part
}
/// The name of the file on the disk.
pub fn file_name(platform: &str, part: &str) -> String {
    let program = !part.ends_with(".dat");
    let part = disk_name(part);
    let ending = if program && platform.starts_with("windows-") {
        ".exe"
    } else {
        ""
    };
    format!("{part}{ending}")
}

impl Release {
    /// Reads a list whose signature was already checked. It still has to be
    /// complete and for this very system. A later version may have files that
    /// this one does not know: they are left for that version to fetch.
    pub fn read(text: &[u8], platform: &str) -> Result<Self, String> {
        let mut release = serde_json::from_slice::<Self>(text)
            .map_err(|error| format!("непонятный список файлов обновления: {error}"))?;
        if release.platform != platform {
            return Err(format!(
                "обновление для {}, а не для этой системы",
                release.platform.chars().take(20).collect::<String>()
            ));
        }
        let complete = parts(platform).all(|name| release.parts.contains_key(name))
            && release.parts.keys().all(|name| is_plain_name(name));
        let sound = release
            .parts
            .values()
            .all(|part| is_hex(&part.sha256, 64) && (1..=LARGEST_FILE).contains(&part.bytes));
        if release.schema != SCHEMA
            || numbers(&release.version).is_none()
            || !is_hex(&release.commit, 40)
            || !complete
            || !sound
        {
            return Err("список файлов обновления неполный".into());
        }
        release
            .parts
            .retain(|name, _| parts(platform).any(|known| known == name));
        Ok(release)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offer {
    /// Take it.
    New,
    /// This very build is already here.
    Same,
    /// A server gives a version that was already replaced: never go back.
    Old,
}
/// Whether one published version came after another.
pub fn newer(version: &str, than: &str) -> bool {
    numbers(version) > numbers(than)
}
/// `version` and `commit` are of what is installed now.
pub fn offer(release: &Release, version: &str, commit: &str) -> Offer {
    if release.commit == commit {
        return Offer::Same;
    }
    match numbers(&release.version).cmp(&numbers(version)) {
        Ordering::Less => Offer::Old,
        _ => Offer::New,
    }
}

/// Where versions are published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// The site of the person's own account.
    Site(String),
    /// The public releases: anybody may take them, also without an account.
    GitHub(String),
}
impl Place {
    pub fn list(&self, platform: &str) -> String {
        match self {
            Self::Site(site) => format!("{site}/install/bezvpn/{platform}/release.json"),
            Self::GitHub(name) => {
                format!("https://github.com/{name}/releases/latest/download/{platform}.json")
            }
        }
    }
    pub fn signature(&self, platform: &str) -> String {
        let list = self.list(platform);
        format!("{}.sig", list.trim_end_matches(".json"))
    }
    pub fn part(&self, release: &Release, part: &Part) -> String {
        match self {
            Self::Site(site) => format!("{site}/install/bezvpn/files/{}", part.sha256),
            Self::GitHub(name) => format!(
                "https://github.com/{name}/releases/download/v{}/{}",
                release.version, part.sha256
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_as_numbers() {
        assert!(newer("1.10.0", "1.9.3"));
        assert!(!newer("1.5.0", "1.5.0"));
        assert!(!newer("a build of my own", "1.5.0"));
    }

    fn release(version: &str) -> Release {
        let part = Part {
            sha256: "ab".repeat(32),
            bytes: 7,
        };
        Release {
            schema: SCHEMA.into(),
            version: version.into(),
            commit: "1".repeat(40),
            platform: "linux-x64".into(),
            parts: parts("linux-x64")
                .map(|name| (name.to_owned(), part.clone()))
                .collect(),
        }
    }
    fn read(release: &Release) -> Result<Release, String> {
        Release::read(&serde_json::to_vec(release).unwrap(), "linux-x64")
    }

    // Protects: a list that names less, a strange place or another system is
    // refused whole.
    #[test]
    fn a_list_is_complete_or_nothing() {
        let good = release("1.5.0");
        assert_eq!(read(&good).unwrap(), good);
        assert!(Release::read(&serde_json::to_vec(&good).unwrap(), "linux-arm64").is_err());
        let broken: [fn(&mut Release); 7] = [
            |list| drop(list.parts.remove("sing-box")),
            |list| {
                drop(
                    list.parts
                        .insert("../bez".into(), list.parts["bez"].clone()),
                )
            },
            |list| list.parts.get_mut("bez").unwrap().sha256 = "AB".repeat(32),
            |list| list.parts.get_mut("bez").unwrap().bytes = 0,
            |list| list.version = "1.5".into(),
            |list| list.version = "1.5.0-beta".into(),
            |list| list.commit = "main".into(),
        ];
        for change in broken {
            let mut list = good.clone();
            change(&mut list);
            assert!(read(&list).is_err(), "{list:?}");
        }
    }
    // Protects: a client of today can take a version that has one more file.
    #[test]
    fn a_file_of_a_later_version_is_left_for_it() {
        let good = release("1.5.0");
        let mut later = good.clone();
        let part = later.parts["bez"].clone();
        later.parts.insert("bez-something-new".into(), part);
        assert_eq!(read(&later).unwrap(), good);
    }
    // Protects: nobody can bring an old version with a known hole back.
    #[test]
    fn a_client_never_goes_back() {
        let installed = "2".repeat(40);
        let answer = |version| offer(&release(version), "1.9.0", &installed);
        assert_eq!(answer("1.10.0"), Offer::New);
        assert_eq!(answer("1.9.0"), Offer::New);
        assert_eq!(answer("1.8.9"), Offer::Old);
        assert_eq!(
            offer(&release("1.9.0"), "1.9.0", &"1".repeat(40)),
            Offer::Same
        );
    }
    #[test]
    fn each_place_has_its_own_addresses() {
        let list = release("1.5.0");
        let part = &list.parts["bez"];
        let site = Place::Site("https://vpn.example".into());
        assert_eq!(
            site.signature("linux-x64"),
            "https://vpn.example/install/bezvpn/linux-x64/release.sig"
        );
        assert!(site.part(&list, part).ends_with(&part.sha256));
        let public = Place::GitHub("somebody/bezvpn".into());
        assert_eq!(
            public.list("macos-x64"),
            "https://github.com/somebody/bezvpn/releases/latest/download/macos-x64.json"
        );
        assert!(public.part(&list, part).contains("/download/v1.5.0/"));
    }
    #[test]
    fn windows_programs_have_an_ending() {
        assert_eq!(file_name("windows-x64", "xray"), "xray.exe");
        assert_eq!(file_name("windows-x64", "bez-tray"), "bezvpn-tray.exe");
        assert_eq!(file_name("macos-arm64", MAC_SYSTEM), "bezvpn-setup");
        assert!(is_program("/runtime/bezvpn-engine", TUNNEL_PROGRAM));
        assert!(is_program("/runtime/bez-native-xray", TUNNEL_PROGRAM));
        assert!(!is_program("/runtime/not-bezvpn-engine", TUNNEL_PROGRAM));
        assert_eq!(file_name("windows-x64", "geoip.dat"), "geoip.dat");
        assert_eq!(file_name("linux-x64", "sing-box"), "sing-box");
    }
    #[test]
    fn the_client_of_the_mac_does_not_take_the_administrators_files() {
        assert!(!engine("macos-arm64").any(|name| name == TUNNEL));
        assert!(parts("macos-arm64").any(|name| name == TUNNEL));
        assert!(engine("linux-x64").any(|name| name == TUNNEL));
        assert!(!parts("linux-x64").any(|name| name == MAC_SYSTEM));
    }
}
