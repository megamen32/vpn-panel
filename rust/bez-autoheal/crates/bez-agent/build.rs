use std::{env, fs, path::PathBuf, process::Command};

/// Icons of the Windows programs; the first one is what Explorer shows.
const ICONS: [&str; 2] = ["../../assets/icon/app.ico", "../../assets/icon/app-off.ico"];

/// One resource of a compiled Windows resource file.
fn resource(kind: u16, id: u16, data: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend((data.len() as u32).to_le_bytes());
    bytes.extend(32u32.to_le_bytes());
    for value in [0xffff, kind, 0xffff, id] {
        bytes.extend(value.to_le_bytes());
    }
    bytes.extend(0u32.to_le_bytes());
    // Movable, pure and discardable, English: the values rc.exe writes.
    for value in [0x1030u16, 0x0409] {
        bytes.extend(value.to_le_bytes());
    }
    bytes.extend([0; 8]);
    bytes.extend(data);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}

/// The resources of one icon. Every image of the .ico becomes a numbered
/// resource, and the group lists them: the same 16-byte record as in the file,
/// but with a resource number in place of the offset.
fn icon_resources(id: u16, ico: &[u8]) -> Vec<u8> {
    const RT_ICON: u16 = 3;
    const RT_GROUP_ICON: u16 = 14;
    let word = |at: usize| u16::from_le_bytes([ico[at], ico[at + 1]]);
    let long = |at: usize| u32::from_le_bytes(ico[at..at + 4].try_into().unwrap()) as usize;
    assert!(word(0) == 0 && word(2) == 1, "the icon file is not an icon");
    let records: Vec<(usize, u16)> = (0..usize::from(word(4)))
        .map(|index| 6 + 16 * index)
        .zip(id * 100..)
        .collect();
    let images = records.iter().flat_map(|&(at, number)| {
        let start = long(at + 12);
        resource(RT_ICON, number, &ico[start..start + long(at + 8)])
    });
    let group: Vec<u8> = ico[..6]
        .iter()
        .copied()
        .chain(records.iter().flat_map(|&(at, number)| {
            let mut record = ico[at..at + 12].to_vec();
            record.extend(number.to_le_bytes());
            record
        }))
        .collect();
    images.chain(resource(RT_GROUP_ICON, id, &group)).collect()
}

/// Give every Windows program of the client the application icon.
fn link_icon() {
    for icon in ICONS {
        println!("cargo:rerun-if-changed={icon}");
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    // The file starts with an empty resource that marks the 32-bit format.
    let mut file = vec![0; 32];
    file[4..16].copy_from_slice(&[32, 0, 0, 0, 0xff, 0xff, 0, 0, 0xff, 0xff, 0, 0]);
    for (icon, id) in ICONS.iter().zip(1u16..) {
        let ico = fs::read(icon).expect("the application icon is readable");
        file.extend(icon_resources(id, &ico));
    }
    let resource = out.join("icon.res");
    fs::write(&resource, file).expect("icon resource is writable");
    let linked = if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
        // The GNU linker takes only object files.
        let object = out.join("icon.o");
        let status = Command::new("x86_64-w64-mingw32-windres")
            .args(["--input-format=res", "--output-format=coff", "--input"])
            .arg(&resource)
            .arg("--output")
            .arg(&object)
            .status()
            .expect("windres is required for a GNU Windows build");
        assert!(status.success(), "windres cannot read the icon resource");
        object
    } else {
        resource
    };
    println!("cargo:rustc-link-arg-bins={}", linked.display());
}

fn main() {
    link_icon();
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../../../..");
    let version_path = root.join("src/bez-version.ts");
    println!("cargo:rerun-if-changed={}", version_path.display());
    println!("cargo:rerun-if-env-changed=BEZ_RELEASE_VERSION");
    println!("cargo:rerun-if-env-changed=BEZ_SOURCE_COMMIT");
    let version = env::var("BEZ_RELEASE_VERSION").unwrap_or_else(|_| {
        let source =
            fs::read_to_string(&version_path).expect("canonical BezVPN version is readable");
        let line = source
            .lines()
            .find(|line| line.contains("BEZ_CLIENT_VERSION"))
            .expect("canonical BezVPN version exists");
        let value = line.split('=').nth(1).expect("version assignment").trim();
        value
            .trim_matches(|c: char| c == ';' || c == '"' || c == '\'' || c.is_whitespace())
            .to_owned()
    });
    assert!(
        version.split('.').count() == 3
            && version
                .split('.')
                .all(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())),
        "invalid release version"
    );
    let commit = env::var("BEZ_SOURCE_COMMIT").unwrap_or_else(|_| {
        let output = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&root)
            .output()
            .expect("git source receipt");
        assert!(
            output.status.success(),
            "source commit is required for native build"
        );
        String::from_utf8(output.stdout)
            .expect("git source receipt")
            .trim()
            .to_owned()
    });
    assert!(
        commit.len() == 40 && commit.bytes().all(|v| v.is_ascii_hexdigit()),
        "invalid source commit"
    );
    println!("cargo:rustc-env=BEZ_RELEASE_VERSION={version}");
    println!("cargo:rustc-env=BEZ_SOURCE_COMMIT={commit}");
    // Git HEAD changes are not Cargo source changes. Build recipes also pass
    // BEZ_SOURCE_COMMIT, so immutable release builds always refresh this value.
    println!(
        "cargo:rerun-if-changed={}",
        root.join(".git/HEAD").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        root.join(".git/refs/heads/main").display()
    );
}
