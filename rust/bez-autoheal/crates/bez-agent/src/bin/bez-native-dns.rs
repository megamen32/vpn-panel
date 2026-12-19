#[cfg(unix)]
#[path = "../desktop_dns_bundle.rs"]
#[allow(dead_code)]
mod desktop_dns_bundle;
#[cfg(unix)]
#[path = "native_dns/macos.rs"]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod macos;
#[path = "native_dns/model.rs"]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod model;

#[cfg(any(windows, test))]
#[path = "native_dns/tailscale_windows.rs"]
mod tailscale_windows;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = if args == ["validate-health"] {
        validate_health()
    } else if args == ["--help"] {
        println!("bez-native-dns validate-health | <check|on|off|service-on|service-off|sync-hosts|health|health-config|hosts-*|vpn-on|vpn-off|tailscale-smart-*> --owner-uid <uid>");
        Ok(0)
    } else {
        #[cfg(target_os = "macos")]
        {
            macos::execute(&args)
        }
        #[cfg(windows)]
        {
            tailscale_windows::execute(&args)
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            Err("Native DNS lifecycle requires macOS; Tailscale Smart also supports an elevated Windows terminal".into())
        }
    };
    match result {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("bez: native network: {error}");
            std::process::exit(if error.starts_with("BEZ_CONFIRM_HOSTS_UNVERIFIED:") {
                75
            } else {
                1
            });
        }
    }
}
fn validate_health() -> Result<i32, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 65536 {
        return Err("Health settings are too large".into());
    }
    let value = serde_json::from_slice(&bytes).map_err(|_| "Invalid health settings JSON")?;
    let settings = model::HealthSettings::parse(value)?;
    println!(
        "{}",
        serde_json::to_string(&settings).map_err(|e| e.to_string())?
    );
    Ok(0)
}
