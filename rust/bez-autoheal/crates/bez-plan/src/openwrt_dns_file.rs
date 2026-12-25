use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn parse_args(args: &[String]) -> io::Result<(PathBuf, Option<PathBuf>)> {
    let bad = || {
        io::Error::other("usage: openwrt-dns-rules-file --file NORMALIZED_REQUEST [--output PATH]")
    };
    let mut input = None;
    let mut output = None;
    let mut remaining = args.iter();
    while let Some(flag) = remaining.next() {
        let path = remaining
            .next()
            .filter(|value| !value.is_empty() && !value.starts_with("--"))
            .ok_or_else(bad)?;
        match flag.as_str() {
            "--file" if input.is_none() => input = Some(PathBuf::from(path)),
            "--output" if output.is_none() => output = Some(PathBuf::from(path)),
            _ => return Err(bad()),
        }
    }
    Ok((input.ok_or_else(bad)?, output))
}

fn existing_output(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(Some(meta)),
        Ok(_) => Err(io::Error::other("OpenWrt output must be an ordinary file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn publish(path: &Path, rendered: &[u8], current: Option<&Metadata>) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut filename = path.as_os_str().to_os_string();
    filename.push(format!(".tmp-{}", std::process::id()));
    let temporary = PathBuf::from(filename);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if current.is_some() {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let result = (|| {
        file.write_all(rendered)?;
        if let Some(meta) = current {
            file.set_permissions(meta.permissions())?;
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

pub fn execute(args: &[String]) -> Result<String> {
    let (input, output) = parse_args(args)?;
    let request = File::open(&input)?;
    if !request.metadata()?.is_file() {
        return Err(io::Error::other("normalized OpenWrt request must be an ordinary file").into());
    }
    let rendered = render_request(request)?;
    write_candidate(rendered, output, &[input])
}

fn render_request(request: impl Read) -> Result<String> {
    Ok(
        bez_plan::execute(&["openwrt-dns-rules".into(), "--json".into()], request)?
            .ok_or_else(|| io::Error::other("OpenWrt renderer returned no candidate"))?,
    )
}

fn write_candidate(
    rendered: String,
    output: Option<PathBuf>,
    inputs: &[PathBuf],
) -> Result<String> {
    let Some(output) = output else {
        return Ok(rendered);
    };
    let current = existing_output(&output)?;
    if current.is_some() {
        let destination = fs::canonicalize(&output)?;
        for input in inputs {
            if fs::canonicalize(input)? == destination {
                return Err(io::Error::other("OpenWrt output must not replace the input").into());
            }
        }
    }
    let identical = if current
        .as_ref()
        .is_some_and(|meta| meta.len() == rendered.len() as u64)
    {
        let mut bytes = Vec::new();
        File::open(&output)?
            .take(rendered.len() as u64 + 1)
            .read_to_end(&mut bytes)?;
        bytes == rendered.as_bytes()
    } else {
        false
    };
    if identical {
        return Ok(format!(
            "Unchanged OpenWrt SmartDNS rules at {}\n",
            output.display()
        ));
    }
    publish(&output, rendered.as_bytes(), current.as_ref())?;
    let lines = rendered.trim().split('\n').count();
    Ok(format!(
        "Rendered {lines} OpenWrt SmartDNS rules to {}\n",
        output.display()
    ))
}

const MAX_POLICY_INPUT: u64 = 4 * 1024 * 1024;

fn read_policy_input(path: &Path) -> Result<serde_json::Value> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::other("OpenWrt policy input must be an ordinary file").into());
    }
    let mut buffer = Vec::new();
    File::open(path)?
        .take(MAX_POLICY_INPUT + 1)
        .read_to_end(&mut buffer)?;
    if buffer.len() as u64 > MAX_POLICY_INPUT {
        return Err(io::Error::other("OpenWrt policy input exceeds 4 MiB").into());
    }
    Ok(serde_json::from_str(&String::from_utf8_lossy(&buffer))?)
}

fn parse_policy_args(args: &[String]) -> io::Result<([PathBuf; 3], Option<PathBuf>)> {
    let bad = || {
        io::Error::other(
        "usage: openwrt-dns-policy-file --policy PATH --protected-policy PATH --openai-lan-policy PATH [--output PATH]",
    )
    };
    let [mut policy, mut protected, mut openai, mut output] = [None, None, None, None];
    let mut remaining = args.iter();
    while let Some(flag) = remaining.next() {
        let slot = match flag.as_str() {
            "--policy" => &mut policy,
            "--protected-policy" => &mut protected,
            "--openai-lan-policy" => &mut openai,
            "--output" => &mut output,
            _ => return Err(bad()),
        };
        if slot.is_some() {
            return Err(bad());
        }
        let path = remaining
            .next()
            .filter(|value| !value.is_empty() && !value.starts_with("--"))
            .ok_or_else(bad)?;
        *slot = Some(PathBuf::from(path));
    }
    Ok((
        [
            policy.ok_or_else(bad)?,
            protected.ok_or_else(bad)?,
            openai.ok_or_else(bad)?,
        ],
        output,
    ))
}

fn source_names<'a>(document: &'a serde_json::Value, key: &str) -> io::Result<Vec<&'a str>> {
    let bad = || io::Error::other("invalid Smart DNS policy authority inputs");
    document[key]
        .as_array()
        .ok_or_else(bad)?
        .iter()
        .map(|value| value.as_str().ok_or_else(bad))
        .collect()
}

fn canonical_lan_name(name: &str) -> bool {
    name.contains('.')
        && name.split('.').all(|label| {
            let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
            label.len() <= 63
                && label.as_bytes().first().copied().is_some_and(plain)
                && label.as_bytes().last().copied().is_some_and(plain)
                && label.bytes().all(|byte| plain(byte) || byte == b'-')
        })
}

pub(crate) fn normalize_with_authorities(
    policy: serde_json::Value,
    protected_path: &Path,
    openai_path: &Path,
) -> Result<(Vec<bez_domain::routing_policy::RoutingRule>, Option<String>)> {
    use bez_domain::smart_dns_policy_normalize::{normalize_saved, PolicyNormalizationInputs};

    let protected = read_policy_input(protected_path)?;
    let openai = read_policy_input(openai_path)?;
    let proxy_suffixes = source_names(&protected, "proxyOnlySuffixes")?;
    let lan_suffixes = source_names(&openai, "suffixes")?;
    let lan_domains = source_names(&openai, "domains")?;
    if openai["schemaVersion"] != 2
        || openai["preferredCountry"] != "auto"
        || openai["fallback"] != "healthy-tunnel"
        || !lan_suffixes
            .iter()
            .chain(&lan_domains)
            .all(|name| canonical_lan_name(name))
    {
        return Err(io::Error::other("invalid Smart DNS LAN policy authority inputs").into());
    }
    normalize_saved(
        policy,
        PolicyNormalizationInputs {
            protected_proxy_suffixes: &proxy_suffixes,
            openai_lan_suffixes: &lan_suffixes,
            openai_lan_domains: &lan_domains,
        },
    )
    .map_err(|_| {
        io::Error::other("invalid saved Smart DNS policy or policy authority inputs").into()
    })
}

pub fn execute_policy(args: &[String]) -> Result<String> {
    let (paths, output) = parse_policy_args(args)?;
    let policy = read_policy_input(&paths[0])?;
    let (rules, _) = normalize_with_authorities(policy, &paths[1], &paths[2])?;
    let projected_rules: Vec<_> = rules
        .into_iter()
        .map(|rule| {
            serde_json::json!({
                "text": rule.text,
                "match": rule.match_kind,
                "through": rule.through,
                "conditions": rule.conditions,
            })
        })
        .collect();
    let request =
        serde_json::to_vec(&serde_json::json!({"schemaVersion": 1, "rules": projected_rules}))?;
    write_candidate(render_request(request.as_slice())?, output, &paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_normalized_file_and_optional_output_are_supported() {
        let args = ["--output", "file", "--file", "request"].map(str::to_owned);
        assert_eq!(
            parse_args(&args).unwrap(),
            (PathBuf::from("request"), Some(PathBuf::from("file")))
        );
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["--file".into(), "--output".into()]).is_err());
    }
}
