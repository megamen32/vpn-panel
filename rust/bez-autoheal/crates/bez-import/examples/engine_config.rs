//! Reads a subscription from stdin and prints a complete config with all its
//! servers, so that the engine itself can judge it:
//! `engine_config xray < list.txt | xray run -test`
use serde_json::{json, Value};
use std::io::Read as _;

fn main() -> Result<(), String> {
    let sing_box = std::env::args().nth(1).as_deref() == Some("sing-box");
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|error| error.to_string())?;
    let found = bez_import::read(&text)?;
    for item in &found.skipped {
        eprintln!("{}: {}", item.name, item.reason);
    }
    let outbound = if sing_box {
        bez_import::sing_box_outbound
    } else {
        bez_import::xray_outbound
    };
    let outbounds = found
        .servers
        .iter()
        .filter_map(outbound)
        .collect::<Vec<Value>>();
    println!("{}", json!({ "outbounds": outbounds }));
    Ok(())
}
