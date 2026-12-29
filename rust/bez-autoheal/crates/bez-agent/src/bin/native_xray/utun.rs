use super::Result;
use std::os::fd::{FromRawFd, OwnedFd};

pub(super) fn create_utun() -> Result<(String, OwnedFd)> {
    let raw = unsafe { libc::socket(libc::AF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if raw < 0 {
        return Err(format!(
            "cannot create utun: {}",
            std::io::Error::last_os_error()
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    if unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err("cannot protect utun descriptor".into());
    }
    let mut info: libc::ctl_info = unsafe { std::mem::zeroed() };
    let control = b"com.apple.net.utun_control";
    for (target, source) in info.ctl_name.iter_mut().zip(control) {
        *target = *source as _;
    }
    if unsafe { libc::ioctl(raw, libc::CTLIOCGINFO, &mut info) } < 0 {
        return Err(format!(
            "cannot resolve utun control: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut address: libc::sockaddr_ctl = unsafe { std::mem::zeroed() };
    address.sc_len = std::mem::size_of_val(&address) as _;
    address.sc_family = libc::AF_SYSTEM as _;
    address.ss_sysaddr = libc::AF_SYS_CONTROL as _;
    address.sc_id = info.ctl_id;
    address.sc_unit = 0;
    if unsafe {
        libc::connect(
            raw,
            (&address as *const libc::sockaddr_ctl).cast(),
            std::mem::size_of_val(&address) as _,
        )
    } < 0
    {
        return Err(format!(
            "cannot connect utun: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut name = [0u8; 64];
    let mut length = name.len() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            raw,
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            name.as_mut_ptr().cast(),
            &mut length,
        )
    } < 0
    {
        return Err("cannot read utun name".into());
    }
    let end = name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len());
    let name = std::str::from_utf8(&name[..end])
        .map_err(|_| "invalid kernel utun name")?
        .to_owned();
    if !bez_platform::adapters::macos_xray::is_utun_name(&name) {
        return Err("invalid kernel utun name".into());
    }
    Ok((name, fd))
}
