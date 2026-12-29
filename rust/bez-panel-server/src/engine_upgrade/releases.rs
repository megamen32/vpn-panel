use super::*;

// Match the common prefix accepted by the panel for version banners and targets.
fn prefix(s: &str) -> Option<&str> {
    let mut rest = s;
    for i in 0..3 {
        if i > 0 {
            rest = rest.strip_prefix('.')?;
        }
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        rest = &rest[digits..];
    }
    if let Some(suffix) = rest.strip_prefix(['-', '+']) {
        let n = suffix
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            .count();
        if n > 0 {
            rest = &suffix[n..];
        }
    }
    Some(&s[..s.len() - rest.len()])
}

pub(super) fn target(s: &str) -> Option<&str> {
    let s = s.trim();
    let s = s.strip_prefix('v').unwrap_or(s);
    prefix(s).filter(|p| *p == s)
}

pub(super) fn clean(s: &str) -> &str {
    let mut words = s.split_whitespace();
    while let Some(word) = words.next() {
        if matches!(word.to_ascii_lowercase().as_str(), "xray" | "sing-box") {
            let mut next = words.clone();
            let version = next.next().unwrap_or_default();
            let value = if version.eq_ignore_ascii_case("version") {
                next.next().unwrap_or_default()
            } else {
                version
            };
            if let Some(v) = prefix(value.strip_prefix(['v', 'V']).unwrap_or(value)) {
                return v;
            }
        }
    }
    s.split_whitespace().next().unwrap_or_default()
}

fn repository(engine: Engine) -> &'static str {
    match engine {
        Engine::Xray => "XTLS/Xray-core",
        Engine::SingBox => "SagerNet/sing-box",
    }
}

fn release(engine: Engine, item: &Value, tag: &str) -> Value {
    let version = tag.strip_prefix('v').unwrap_or(tag);
    let archive = match engine {
        Engine::Xray => "Xray-linux-64.zip".to_owned(),
        Engine::SingBox => format!("sing-box-{version}-linux-amd64.tar.gz"),
    };
    let asset = |name: &str| {
        item["assets"]
            .as_array()?
            .iter()
            .find(|a| a["name"] == name)?["browser_download_url"]
            .as_str()
            .filter(|s| !s.is_empty())
    };
    let url = asset(&archive)
        .or_else(|| asset("Xray-linux-64.zip"))
        .map(str::to_owned)
        .unwrap_or_else(|| {
            format!(
                "https://github.com/{}/releases/download/{tag}/{archive}",
                repository(engine)
            )
        });
    let mut result = json!({"version":version,"tag":tag,"download_url":url,"release_notes":item["body"].as_str().unwrap_or_default()});
    for key in ["prerelease", "published_at"] {
        if let Some(value) = item.get(key) {
            result[key] = value.clone();
        }
    }
    result
}

fn releases(engine: Engine, raw: Value) -> Result<Vec<Value>, String> {
    if raw.is_null() || raw == false || raw == 0 || raw == "" {
        return Ok(vec![]);
    }
    raw.as_array()
        .ok_or("TypeError: (raw || []).filter is not a function")?
        .iter()
        .filter_map(|item| match &item["tag_name"] {
            Value::String(tag) if !tag.is_empty() => Some(Ok(release(engine, item, tag))),
            Value::Null if item.is_null() => Some(Err(
                "TypeError: Cannot read properties of null (reading 'tag_name')".into(),
            )),
            Value::Null | Value::String(_) | Value::Bool(false) => None,
            _ => Some(Err("TypeError: r.tag_name.replace is not a function".into())),
        })
        .collect()
}

pub(super) async fn check(vps: &Target, engine: Engine) -> Result<Value, String> {
    let current = engine_read::version(vps, engine).await?;
    // Keep HTTP error bodies: the original check parses them as release JSON.
    let output = tokio::process::Command::new("curl")
        .args(["-q", "-sS", "-A", "vpn-panel"])
        .arg(format!(
            "https://api.github.com/repos/{}/releases?per_page=20",
            repository(engine)
        ))
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| format!("Error: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "Error: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let raw = serde_json::from_slice(&output.stdout).map_err(|e| format!("SyntaxError: {e}"))?;
    Ok(json!({"current_version":clean(&current),"releases":releases(engine,raw)?}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keeps_order_prereleases_and_fallbacks() {
        let items = releases(
            Engine::SingBox,
            json!([{},{"tag_name":"v1.2.3","prerelease":true,"assets":[
            {"name":"Xray-linux-64.zip","browser_download_url":"fallback"},
            {"name":"sing-box-1.2.3-linux-amd64.tar.gz","browser_download_url":"preferred"}]},
            {"tag_name":"1.0.0","body":"older"}]),
        )
        .unwrap();
        assert_eq!(
            items[0],
            json!({"tag":"v1.2.3","version":"1.2.3","download_url":"preferred","prerelease":true,"release_notes":""})
        );
        assert_eq!(items[1]["download_url"],"https://github.com/SagerNet/sing-box/releases/download/1.0.0/sing-box-1.0.0-linux-amd64.tar.gz");
        assert!(releases(Engine::Xray, json!({"message":"rate limited"})).is_err());
    }
}
