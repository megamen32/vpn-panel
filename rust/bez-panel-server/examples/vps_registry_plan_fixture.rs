//! Fixture-only adapter of the same pure domain render function called by
//! bez-plan vps-registry-plan. Not the actual workspace/package executable.
use std::io::{self, Read};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args != ["vps-registry-plan", "--json"] {
        return Err(io::Error::other("fixture registry command required").into());
    }
    const MAX_BYTES: u64 = 64 * 1024;
    let mut input = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_BYTES + 1)
        .read_to_end(&mut input)?;
    if input.len() as u64 > MAX_BYTES {
        return Err(io::Error::other("VPS registry plan exceeds 64 KiB").into());
    }
    println!("{}", bez_domain::vps_reconcile::render(&input)?);
    Ok(())
}
