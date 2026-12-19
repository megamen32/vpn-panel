//! Native macOS TUN broker and user-owned Xray supervisor. Xray stays in Go.
#[path = "native_xray/guard.rs"]
mod guard;
#[cfg(target_os = "macos")]
#[path = "native_xray/macos.rs"]
mod macos;
#[path = "native_xray/policy.rs"]
mod policy;
#[path = "native_xray/proxy.rs"]
mod proxy;
#[cfg(any(test, target_os = "macos"))]
#[path = "native_xray/route_preimage.rs"]
mod route_preimage;
#[cfg(any(test, target_os = "macos"))]
#[path = "native_xray/watchdog_enrollment.rs"]
mod watchdog_enrollment;

fn main() {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments == ["plan-routes"] {
        use std::io::Read;
        let mut bytes = Vec::new();
        let result = (|| -> Result<(), String> {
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
            eprintln!("bez-native-xray: {error}");
            std::process::exit(1);
        }
        return;
    }
    if let [mode, binary, config] = arguments.as_slice() {
        if mode == "proxy" {
            match proxy::run(std::path::Path::new(binary), std::path::Path::new(config)) {
                Ok(code) => std::process::exit(code),
                Err(error) => {
                    eprintln!("bez-native-xray: {error}");
                    std::process::exit(1);
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    match macos::execute(&arguments) {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("bez-native-xray: {error}");
            std::process::exit(1);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        eprintln!("Usage: bez-native-xray proxy <xray> <config> | plan-routes; TUN commands require macOS");
        std::process::exit(64);
    }
}
