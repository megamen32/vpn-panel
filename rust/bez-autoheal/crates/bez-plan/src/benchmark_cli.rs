use serde_json::Value;
use std::{env, fs, io, path::PathBuf};

use crate::benchmark_plan;

const DEFAULT: &str = "vpn-testing/test-plan.json";
const USAGE: &str = "bez-plan benchmark-test-plan --fixture FILE [OUTPUT [TEMPLATE]]";

fn options(args: &[String]) -> Result<(&str, &str, &str), &'static str> {
    match args {
        [flag, fixture, rest @ ..] if flag == "--fixture" && !fixture.is_empty() => match rest {
            [] => Ok((fixture, DEFAULT, DEFAULT)),
            [output] => Ok((fixture, nonempty(output), DEFAULT)),
            [output, template] => Ok((fixture, nonempty(output), nonempty(template))),
            _ => Err(USAGE),
        },
        _ => Err(USAGE),
    }
}

fn nonempty(value: &str) -> &str {
    if value.is_empty() {
        DEFAULT
    } else {
        value
    }
}

fn absolute(path: &str) -> io::Result<PathBuf> {
    let path = PathBuf::from(path);
    let absolute = if path.is_absolute() {
        path
    } else {
        env::current_dir()?.join(path)
    };
    Ok(absolute.components().fold(PathBuf::new(), |mut acc, part| {
        use std::path::Component::*;
        match part {
            CurDir => (),
            ParentDir => {
                if acc.parent().is_some() {
                    acc.pop();
                }
            }
            part => acc.push(part.as_os_str()),
        }
        acc
    }))
}

fn read_json(path: &PathBuf) -> io::Result<Value> {
    let data = fs::read(path)?;
    serde_json::from_slice(&data)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid JSON input"))
}

pub fn run(args: &[String]) -> io::Result<()> {
    let bad = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
    if let [lookup, option, path] = args {
        if lookup == "--lookups" && option == "--fixture" && !path.is_empty() {
            let fixture = read_json(&absolute(path)?)?;
            let requests = benchmark_plan::lookup_requests(&fixture).map_err(bad)?;
            println!("{}", serde_json::to_string(&requests)?);
            return Ok(());
        }
    }
    let (fixture, output, template) = options(args).map_err(bad)?;
    let fixture = absolute(fixture)?;
    let output = absolute(output)?;
    if fixture == output
        || fs::canonicalize(&output)
            .ok()
            .is_some_and(|p| fs::canonicalize(&fixture).ok().as_ref() == Some(&p))
    {
        return Err(bad("output must not overwrite the fixture"));
    }
    let template = read_json(&absolute(template)?)?;
    let (plan, enabled) = benchmark_plan::render(template, &read_json(&fixture)?).map_err(bad)?;
    let mut encoded = serde_json::to_string_pretty(&plan)?;
    encoded.push('\n');
    fs::write(&output, encoded)?;
    println!(
        "rendered {} from {} enabled endpoints",
        output.display(),
        enabled
    );
    Ok(())
}
