//! Native macOS TUN broker and user-owned Xray supervisor. Xray stays in Go.
#[cfg(target_os = "android")]
#[path = "native_xray/android_tun.rs"]
mod android_tun;
#[path = "native_xray/guard.rs"]
mod guard;
#[cfg(target_os = "macos")]
#[path = "native_xray/macos.rs"]
mod macos;
#[cfg(any(target_os = "macos", all(test, unix)))]
#[path = "native_xray/package_renewal.rs"]
mod package_renewal;
#[path = "native_xray/policy.rs"]
mod policy;
#[path = "native_xray/proxy.rs"]
mod proxy;
#[path = "native_xray/second.rs"]
mod second;
#[cfg(any(target_os = "linux", windows))]
#[path = "native_xray/tunnel.rs"]
mod tunnel;
#[cfg(windows)]
#[path = "native_xray/windows_job.rs"]
mod windows_job;

#[cfg(any(target_os = "macos", all(test, unix)))]
type Result<T> = std::result::Result<T, String>;

fn main() {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments == ["plan-routes"] {
        use std::io::Read;
        let mut bytes = Vec::new();
        let result = (|| -> std::result::Result<(), String> {
            std::io::stdin()
                .take(65537)
                .read_to_end(&mut bytes)
                .map_err(|error| error.to_string())?;
            if bytes.len() > 65536 {
                return Err("native policy exceeds size limit".into());
            }
            let policy: policy::Policy =
                serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
            let routes = policy.routes()?;
            println!(
                "{}",
                serde_json::to_string(&routes.iter().map(ToString::to_string).collect::<Vec<_>>())
                    .map_err(|error| error.to_string())?
            );
            Ok(())
        })();
        if let Err(error) = result {
            eprintln!("bezvpn-engine: {error}");
            std::process::exit(1);
        }
        return;
    }
    let words = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    #[cfg(any(target_os = "linux", windows))]
    if let ["tunnel", rest @ ..] = words.as_slice() {
        if let Err(error) = tunnel::execute(rest) {
            eprintln!("BezVPN: {error}");
            std::process::exit(1);
        }
        return;
    }
    let past_tunnels = words.get(3) == Some(&"past-tunnels");
    if let [mode, binary, config] = &words[..words.len() - usize::from(past_tunnels)] {
        if *mode == "proxy" {
            let binary = std::path::Path::new(binary);
            match proxy::run(binary, std::path::Path::new(config), past_tunnels) {
                Ok(code) => std::process::exit(code),
                Err(error) => {
                    eprintln!("bezvpn-engine: {error}");
                    std::process::exit(1);
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    match macos::execute(&arguments) {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("bezvpn-engine: {error}");
            std::process::exit(1);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        eprintln!(
            "Usage: bezvpn-engine proxy <xray> <config> | plan-routes; TUN commands require macOS"
        );
        std::process::exit(64);
    }
}
