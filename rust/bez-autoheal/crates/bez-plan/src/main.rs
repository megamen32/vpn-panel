mod benchmark_cli;
mod benchmark_plan;

use std::io::{self, Write};

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments
        .first()
        .is_some_and(|command| command == "benchmark-test-plan")
    {
        if let Err(error) = benchmark_cli::run(&arguments[1..]) {
            eprintln!("bez-plan: {error}");
            std::process::exit(2);
        }
        return;
    }
    let result = bez_plan::execute(&arguments, io::stdin().lock());
    let result = result.and_then(|output| {
        let output = output.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected infrastructure-plan --json, xray-readback --json or engine-version --json",
            )
        })?;
        io::stdout().lock().write_all(output.as_bytes())?;
        Ok(())
    });
    if let Err(error) = result {
        eprintln!("bez-plan: {error}");
        std::process::exit(2);
    }
}
