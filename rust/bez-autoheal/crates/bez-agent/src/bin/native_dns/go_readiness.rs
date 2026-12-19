//! Runtime evidence gate. An independent platform observer must witness
//! creation identity and executable bytes for the child created by the
//! admitted launcher. A PID file or checkpoint claiming its own PID is
//! not evidence. This module has no mutating or service-start API.
use super::{Context, Result, PROBE};
use std::time::Instant;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Owner {
    pid: u32,
    started: u64,
    generation: [u8; 32],
    executable: [u8; 32],
}

#[derive(Clone, Copy)]
enum Protocol {
    Udp,
    Tcp,
}

fn check(
    expected: &Owner,
    mut observe: impl FnMut() -> Result<Owner>,
    mut cancel: impl FnMut() -> Result<()>,
    mut dns: impl FnMut(Protocol) -> Result<Vec<String>>,
) -> Result<()> {
    if expected.pid < 2
        || expected.started == 0
        || expected.generation == [0; 32]
        || expected.executable == [0; 32]
    {
        return Err("unadmitted Go resolver identity".into());
    }
    let mut owned = || -> Result<()> {
        cancel()?;
        if observe()? != *expected {
            return Err("Go resolver ownership changed".into());
        }
        Ok(())
    };
    owned()?;
    for protocol in [Protocol::Udp, Protocol::Tcp] {
        if dns(protocol)?.as_slice() != ["127.0.0.1"] {
            return Err("Go resolver did not answer the fixed localhost probe exactly".into());
        }
        owned()?;
    }
    Ok(())
}

// The existing helper owns bounded subprocess handling/STOP support. Once
// a guarded launcher exists its independent observer feeds this read-only
// seam; a failure leaves the existing durable recovery checkpoint intact.
#[allow(dead_code)]
fn read_only(
    context: &Context,
    expected: &Owner,
    observe: impl FnMut() -> Result<Owner>,
    deadline: Instant,
) -> Result<()> {
    check(
        expected,
        observe,
        || context.cancellation(),
        |protocol| {
            context.dig_at(
                21553,
                PROBE,
                matches!(protocol, Protocol::Tcp),
                Some(deadline),
            )
        },
    )
}

#[test]
fn rejects_socket_only_wrong_data_restart_and_cancel() {
    let owner = Owner {
        pid: 42,
        started: 7,
        generation: [1; 32],
        executable: [2; 32],
    };
    let good = |_| Ok(vec!["127.0.0.1".into()]);
    assert!(check(&owner, || Ok(owner), || Ok(()), good).is_ok());
    for answers in [
        vec![],
        vec!["203.0.113.1".into()],
        vec!["127.0.0.1".into(), "203.0.113.1".into()],
    ] {
        assert!(check(&owner, || Ok(owner), || Ok(()), |_| Ok(answers.clone())).is_err());
    }
    let different = Owner {
        started: 8,
        ..owner
    };
    assert!(check(
        &owner,
        || Ok(different),
        || Ok(()),
        |_| panic!("foreign child not queried")
    )
    .is_err());
    let mut calls = 0;
    assert!(check(
        &owner,
        || {
            calls += 1;
            Ok(if calls == 1 { owner } else { different })
        },
        || Ok(()),
        good
    )
    .is_err());
    assert!(check(
        &owner,
        || Ok(owner),
        || Err("cancel".into()),
        |_| panic!("cancelled probe")
    )
    .is_err());
}

#[test]
fn independent_process_observer_refuses_duplicates_and_replacement() {
    let owner = Owner {
        pid: 42,
        started: 7,
        generation: [1; 32],
        executable: [2; 32],
    };
    let path = std::path::Path::new(
        "/Library/Application Support/BezVPN/runtime/go-dns-candidate/bez-smart-dns-go",
    );
    let image = ProcessImage {
        pid: 42,
        started: 7,
        path: path.to_owned(),
        device: 1,
        inode: 2,
    };
    let installed = InstalledImage {
        device: 1,
        inode: 2,
        digest: [2; 32],
    };
    let good = format!("{GO_SERVICE} = {{\n\tstate = running\n\tpid = 42\n}}\n");
    assert_eq!(launchd_pid(&good).unwrap(), 42);
    assert!(launchd_pid(&good.replace("pid = 42", "pid = 42\n\tpid = 42")).is_err());
    assert!(launchd_pid(&good.replace("running", "waiting")).is_err());
    assert!(observe_identity(
        &owner,
        path,
        || Ok(good.clone()),
        |_| Ok(image.clone()),
        || Ok(installed)
    )
    .is_ok());
    let mut reads = 0;
    assert!(observe_identity(
        &owner,
        path,
        || Ok(good.clone()),
        |_| {
            reads += 1;
            Ok(ProcessImage {
                inode: if reads == 1 { 2 } else { 3 },
                ..image.clone()
            })
        },
        || Ok(installed)
    )
    .is_err());
    assert!(observe_identity(
        &owner,
        path,
        || Ok(good.clone()),
        |_| Ok(image.clone()),
        || Ok(InstalledImage {
            digest: [3; 32],
            ..installed
        })
    )
    .is_err());
}

const GO_SERVICE: &str = "system/com.bezrabotnyi.bez-smart-dns.go";

#[derive(Clone, Debug, Eq, PartialEq)]
struct ProcessImage {
    pid: u32,
    started: u64,
    path: std::path::PathBuf,
    device: u64,
    inode: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct InstalledImage {
    device: u64,
    inode: u64,
    digest: [u8; 32],
}

fn launchd_pid(output: &str) -> Result<u32> {
    let mut lines = output.lines();
    let header = format!("{GO_SERVICE} = {{");
    if lines.next().map(str::trim) != Some(header.as_str()) {
        return Err("unrelated Go launchd service".into());
    }
    let mut pid = None;
    let mut running = None;
    // launchctl print top-level fields use one tab; never confuse nested
    // environment/program argv entries for service identity.
    for line in lines {
        let Some(field) = line.strip_prefix('\t').filter(|s| !s.starts_with('\t')) else {
            continue;
        };
        if let Some(value) = field.strip_prefix("pid = ") {
            let value = value
                .parse::<u32>()
                .ok()
                .filter(|v| *v >= 2)
                .ok_or("invalid Go service pid")?;
            if pid.replace(value).is_some() {
                return Err("ambiguous Go service pid".into());
            }
        }
        if let Some(value) = field.strip_prefix("state = ") {
            if running.replace(value == "running").is_some() {
                return Err("ambiguous Go service state".into());
            }
        }
    }
    if running != Some(true) {
        return Err("Go launchd service is not running".into());
    }
    pid.ok_or_else(|| "Go launchd PID is absent".into())
}

/// OS port must observe the process executable vnode (not just stat a path
/// returned by PID lookup), and the installed port must hash a root-owned
/// frozen file. Neither callback may synthesize facts from the journal.
#[allow(dead_code)]
fn observe_identity(
    expected: &Owner,
    admitted_path: &std::path::Path,
    mut service: impl FnMut() -> Result<String>,
    mut image: impl FnMut(u32) -> Result<ProcessImage>,
    mut installed: impl FnMut() -> Result<InstalledImage>,
) -> Result<Owner> {
    if admitted_path
        != std::path::Path::new(
            "/Library/Application Support/BezVPN/runtime/go-dns-candidate/bez-smart-dns-go",
        )
        || expected.generation == [0; 32]
        || expected.started == 0
        || expected.executable == [0; 32]
    {
        return Err("invalid admitted Go process binding".into());
    }
    let pid = launchd_pid(&service()?)?;
    if pid != expected.pid {
        return Err("Go launchd owner changed".into());
    }
    let first = image(pid)?;
    let frozen = installed()?;
    if first.pid != pid
        || first.started != expected.started
        || first.path != admitted_path
        || first.device == 0
        || first.inode == 0
        || (first.device, first.inode) != (frozen.device, frozen.inode)
        || frozen.digest != expected.executable
    {
        return Err("Go process does not own the admitted executable vnode".into());
    }
    if installed()? != frozen || image(pid)? != first || launchd_pid(&service()?)? != pid {
        return Err("Go owner replaced during readback".into());
    }
    Ok(*expected)
}
