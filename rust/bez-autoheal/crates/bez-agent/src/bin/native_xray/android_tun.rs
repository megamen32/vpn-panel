//! Takes the tunnel from the application, which alone may open one, and hands
//! it over to the engine as an open file.
use bez_core::policy::{android_tunnel, own_entrances};
use serde_json::Value;
use std::io::Write;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const APPLICATION: &str = "application.sock";
/// The engine looks for the number of the open file here.
const PLACE: &str = "XRAY_TUN_FD";
const FILE_SIZE: u32 = size_of::<libc::c_int>() as u32;

/// Reads one answer and the file that came with it.
fn receive(socket: &UnixStream) -> Result<(String, Option<OwnedFd>), String> {
    let mut words = [0u8; 512];
    // Room for one file with its header, aligned as the header wants it.
    let mut attached = [0u64; 8];
    // SAFETY: every pointer refers to a live local buffer of the stated size,
    // and a received descriptor is owned from the moment it is read.
    unsafe {
        let mut place = libc::iovec {
            iov_base: words.as_mut_ptr().cast(),
            iov_len: words.len(),
        };
        let mut message: libc::msghdr = zeroed();
        message.msg_iov = &mut place;
        message.msg_iovlen = 1;
        message.msg_control = attached.as_mut_ptr().cast();
        message.msg_controllen = libc::CMSG_SPACE(FILE_SIZE) as _;
        let length = libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC);
        if length < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let header = libc::CMSG_FIRSTHDR(&message);
        let file = (!header.is_null()
            && (*header).cmsg_level == libc::SOL_SOCKET
            && (*header).cmsg_type == libc::SCM_RIGHTS)
            .then(|| {
                OwnedFd::from_raw_fd(
                    libc::CMSG_DATA(header)
                        .cast::<libc::c_int>()
                        .read_unaligned(),
                )
            });
        let text = String::from_utf8_lossy(&words[..length as usize]);
        Ok((text.trim().to_owned(), file))
    }
}
/// What the engine reads: with the tunnel when it is asked for, and closed to
/// the other programs of the phone.
pub(super) fn engine(root: &Path, source: &Value, tunnel: bool) -> Result<Value, String> {
    let password = std::env::var(bez_probes::PASSWORD).map_err(|_| "the engine has no password")?;
    let control = root.join(own_entrances::CONTROL);
    // The engine refuses a file that the previous one has left behind.
    match std::fs::remove_file(&control) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.to_string()),
        _ => {}
    }
    let wanted = if tunnel {
        android_tunnel::engine(source)?
    } else {
        source.clone()
    };
    Ok(own_entrances::closed(
        &wanted,
        &password,
        &control.to_string_lossy(),
    ))
}
fn open(root: &Path) -> Result<OwnedFd, String> {
    let mut socket = UnixStream::connect(root.join(APPLICATION))
        .map_err(|_| "приложение BezVPN не отвечает".to_owned())?;
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .and_then(|()| socket.write_all(b"open\n"))
        .map_err(|error| error.to_string())?;
    match receive(&socket)? {
        (answer, Some(tunnel)) if answer == "ok" => Ok(tunnel),
        (answer, _) if answer.is_empty() => Err("Android не открыл туннель".into()),
        (answer, _) => Err(answer),
    }
}
/// The engine gets the tunnel under its present number. The caller keeps the
/// file until the engine has started.
pub(super) fn hand_over(root: &Path, engine: &mut Command) -> Result<OwnedFd, String> {
    let tunnel = open(root)?;
    let number = tunnel.as_raw_fd();
    engine.env(PLACE, number.to_string());
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        engine.pre_exec(move || {
            if libc::fcntl(number, libc::F_SETFD, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(tunnel)
}
