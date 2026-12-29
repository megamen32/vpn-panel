//! Reads a subscription from stdin and prints a complete config with all its
//! servers, so that the engine itself can judge it:
//! `engine_config < list.txt | xray run -test`
use serde_json::{json, Value};
use std::io::Read as _;

fn main() -> Result<(), String> {
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|error| error.to_string())?;
    let found = bez_import::read(&text)?;
    for item in &found.skipped {
        eprintln!("{}: {}", item.name, item.reason);
    }
    let outbounds = found
        .servers
        .iter()
        .map(bez_import::outbound)
        .collect::<Vec<Value>>();
    println!("{}", json!({ "outbounds": outbounds }));
    Ok(())
}
