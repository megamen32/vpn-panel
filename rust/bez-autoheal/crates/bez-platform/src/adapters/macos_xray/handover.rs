//! The open tunnel goes from the administrator's program to the engine.
use super::*;

#[cfg(target_os = "macos")]
pub(super) fn wait_for_helper(helper: &mut Child, timeout: Duration) -> Result<(), MacosXrayError> {
    let deadline = Instant::now() + timeout;
    loop {
        match helper.try_wait().map_err(|source| MacosXrayError::Io {
            operation: "poll Xray helper",
            path: None,
            source,
        })? {
            Some(status) if status.success() => return Ok(()),
            Some(status) => {
                return Err(MacosXrayError::Command {
                    operation: "run Xray helper",
                    program: PathBuf::from("native-fd"),
                    status: Some(status),
                    stderr: String::new(),
                })
            }
            None if Instant::now() >= deadline => {
                return Err(MacosXrayError::Timeout("waiting for the Xray helper"))
            }
            None => std::thread::sleep(DEFAULT_POLL_INTERVAL),
        }
    }
}

#[cfg(unix)]
pub struct TunLease {
    pub name: String,
    pub fd: std::os::fd::OwnedFd,
}

#[cfg(target_os = "macos")]
pub(super) fn receive_tun(
    plan: &MacosXrayPlan,
) -> Result<(std::os::unix::net::UnixStream, Child, TunLease), MacosXrayError> {
    use std::os::unix::net::UnixStream;
    let (channel, sender) = UnixStream::pair().map_err(|source| MacosXrayError::Io {
        operation: "create Xray helper channel",
        path: None,
        source,
    })?;
    channel
        .set_read_timeout(Some(plan.prepare_timeout))
        .map_err(|source| MacosXrayError::Io {
            operation: "configure Xray helper channel",
            path: None,
            source,
        })?;
    channel
        .set_write_timeout(Some(plan.prepare_timeout))
        .map_err(|source| MacosXrayError::Io {
            operation: "configure Xray helper channel",
            path: None,
            source,
        })?;
    let sender: std::os::fd::OwnedFd = sender.into();
    let mut helper = Command::new("/usr/bin/sudo")
        .args(["-k", "-n"])
        .arg(&plan.helper)
        .arg("native-fd")
        .stdin(Stdio::null())
        .stdout(Stdio::from(sender))
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|source| MacosXrayError::Io {
            operation: "start Xray helper",
            path: Some(plan.helper.clone()),
            source,
        })?;
    match receive_tun_fd(&channel) {
        Ok(tun) => Ok((channel, helper, tun)),
        Err(error) => {
            drop(channel);
            let _ = wait_for_helper(&mut helper, Duration::from_secs(2));
            Err(error)
        }
    }
}

/// Receive exactly one descriptor. libc supplies each target's msghdr layout
/// and CMSG alignment; Darwin's control length is not Linux's size_t.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)] // C ABI field widths differ on Darwin and Linux.
pub fn receive_tun_fd(
    channel: &std::os::unix::net::UnixStream,
) -> Result<TunLease, MacosXrayError> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let mut name = [0u8; 64];
    let mut control = [0usize; 32];
    let mut iovec = libc::iovec {
        iov_base: name.as_mut_ptr().cast(),
        iov_len: name.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iovec;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = std::mem::size_of_val(&control) as _;
    let count = unsafe { libc::recvmsg(channel.as_raw_fd(), &mut message, 0) };
    if count < 0 {
        return Err(MacosXrayError::Io {
            operation: "receive Xray TUN",
            path: None,
            source: io::Error::last_os_error(),
        });
    }
    let mut descriptors = Vec::<OwnedFd>::new();
    let mut invalid = false;
    let mut header = unsafe { libc::CMSG_FIRSTHDR(&message) };
    while !header.is_null() {
        let offset = header as usize - message.msg_control as usize;
        let length = unsafe { (*header).cmsg_len as usize };
        let prefix = unsafe { libc::CMSG_LEN(0) } as usize;
        if length < prefix
            || offset
                .checked_add(length)
                .is_none_or(|end| end > message.msg_controllen as usize)
        {
            invalid = true;
            break;
        }
        if unsafe {
            (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS
        } {
            let bytes = length - prefix;
            if bytes % std::mem::size_of::<i32>() != 0 {
                invalid = true;
            }
            for index in 0..bytes / std::mem::size_of::<i32>() {
                let fd = unsafe {
                    std::ptr::read_unaligned(
                        libc::CMSG_DATA(header)
                            .add(index * std::mem::size_of::<i32>())
                            .cast::<i32>(),
                    )
                };
                if fd < 0 {
                    invalid = true;
                    continue;
                }
                let descriptor = unsafe { OwnedFd::from_raw_fd(fd) };
                if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                    invalid = true;
                }
                descriptors.push(descriptor);
            }
        }
        header = unsafe { libc::CMSG_NXTHDR(&message, header) };
    }
    if invalid || message.msg_flags & libc::MSG_CTRUNC != 0 || descriptors.len() != 1 {
        return Err(MacosXrayError::Protocol(
            "helper must supply exactly one complete TUN descriptor",
        ));
    }
    let count = usize::try_from(count).unwrap_or(0);
    let name = std::str::from_utf8(&name[..count.min(name.len())])
        .map_err(|_| MacosXrayError::Protocol("invalid kernel TUN name"))?
        .to_owned();
    if count > 64 || !is_utun_name(&name) {
        return Err(MacosXrayError::Protocol("invalid kernel TUN name"));
    }
    Ok(TunLease {
        name,
        fd: descriptors.remove(0),
    })
}

#[cfg(unix)]
pub fn send_tun_fd(
    channel: &std::os::unix::net::UnixStream,
    name: &str,
    fd: std::os::fd::RawFd,
) -> Result<(), MacosXrayError> {
    use std::os::fd::AsRawFd;
    if !is_utun_name(name) {
        return Err(MacosXrayError::Protocol("invalid kernel TUN name"));
    }
    let mut control = [0usize; 8];
    let mut iovec = libc::iovec {
        iov_base: name.as_ptr().cast_mut().cast(),
        iov_len: name.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iovec;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as _) } as _;
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as _) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<i32>(), fd);
    }
    let sent = unsafe { libc::sendmsg(channel.as_raw_fd(), &message, 0) };
    if sent != name.len() as isize {
        return Err(MacosXrayError::Io {
            operation: "send Xray TUN",
            path: None,
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}
