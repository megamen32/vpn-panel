//! Reads packet headers from a network card of macOS through /dev/bpf.
//! What to read is decided by `bez_core::policy::direct_watch::filter`.
use bez_core::policy::direct_watch::{
    filter::{self, Instruction},
    packets,
    stalls::{Stalled, Watch},
    Link,
};
use std::ffi::{c_int, c_ulong, CStr};
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::time::Instant;

const BUFFER: u32 = 256 * 1024;
/// How long the kernel collects packets before it wakes this program.
const COLLECT_MS: i32 = 500;

/// `struct bpf_program`.
#[repr(C)]
struct Program {
    length: u32,
    instructions: *const Instruction,
}

/// `_IOC` of sys/ioccom.h for the group of BPF.
const fn request(direction: c_ulong, number: c_ulong, size: usize) -> c_ulong {
    direction | ((size as c_ulong & 0x1fff) << 16) | ((b'B' as c_ulong) << 8) | number
}
const READ: c_ulong = 0x4000_0000;
const WRITE: c_ulong = 0x8000_0000;
const SET_BUFFER: c_ulong = request(READ | WRITE, 102, size_of::<u32>());
const SET_FILTER: c_ulong = request(WRITE, 103, size_of::<Program>());
const GET_LINK: c_ulong = request(READ, 106, size_of::<u32>());
const SET_INTERFACE: c_ulong = request(WRITE, 108, size_of::<libc::ifreq>());
const SET_TIMEOUT: c_ulong = request(WRITE, 109, size_of::<libc::timeval>());

pub struct Capture {
    device: File,
    link: Link,
    buffer: Vec<u8>,
}

fn control<T>(device: &File, request: c_ulong, value: *const T) -> io::Result<()> {
    // Each request above carries the size of the structure it is given.
    if unsafe { libc::ioctl(device.as_raw_fd(), request, value) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn free_device() -> io::Result<File> {
    for number in 0..256 {
        match File::options()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(format!("/dev/bpf{number}"))
        {
            Err(error) if error.raw_os_error() == Some(libc::EBUSY) => (),
            other => return other,
        }
    }
    Err(io::Error::from_raw_os_error(libc::EBUSY))
}

impl Capture {
    pub fn open(interface: &str) -> io::Result<Self> {
        let device = free_device()?;
        let mut name: libc::ifreq = unsafe { std::mem::zeroed() };
        if interface.is_empty() || interface.len() >= name.ifr_name.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        for (to, from) in name.ifr_name.iter_mut().zip(interface.bytes()) {
            *to = from as _;
        }
        let mut size = BUFFER;
        control(&device, SET_BUFFER, &mut size)?;
        // Set before the interface, so that nothing passes unfiltered.
        let link = if interface.starts_with("lo") {
            Link::Loopback
        } else {
            Link::Ethernet
        };
        let instructions = filter::program(link);
        control(
            &device,
            SET_FILTER,
            &Program {
                length: instructions.len() as u32,
                instructions: instructions.as_ptr(),
            },
        )?;
        control(
            &device,
            SET_TIMEOUT,
            &libc::timeval {
                tv_sec: 0,
                tv_usec: COLLECT_MS * 1000,
            },
        )?;
        control(&device, SET_INTERFACE, &name)?;
        let mut kind = 0u32;
        control(&device, GET_LINK, &mut kind)?;
        // DLT_NULL and DLT_EN10MB. A tunnel as the default route is a VPN of
        // the whole computer: nothing goes directly there.
        if kind != u32::from(link == Link::Ethernet) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(Self {
            device,
            link,
            buffer: vec![0; size as usize],
        })
    }

    /// Waits for packets at most half a second.
    pub fn read(&mut self, mut each: impl FnMut(Link, &[u8])) -> io::Result<()> {
        let length = match self.device.read(&mut self.buffer) {
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => 0,
            Err(error) => return Err(error),
        };
        frames(&self.buffer[..length]).for_each(|frame| each(self.link, frame));
        Ok(())
    }
}

/// `struct bpf_hdr` is a 32-bit time, both lengths and its own size.
fn frames(mut bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let captured = u32::from_ne_bytes(bytes.get(8..12)?.try_into().ok()?) as usize;
        let header = usize::from(u16::from_ne_bytes(bytes.get(16..18)?.try_into().ok()?));
        let frame = bytes.get(header..header + captured)?;
        bytes = bytes
            .get((header + captured).next_multiple_of(4)..)
            .unwrap_or_default();
        Some(frame)
    })
}

/// The card through which this computer reaches the internet now. Nothing is
/// sent: connecting a datagram socket only asks the routing table.
pub fn default_interface() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("1.1.1.1:443").ok()?;
    let IpAddr::V4(own) = socket.local_addr().ok()?.ip() else {
        return None;
    };
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } as c_int != 0 {
        return None;
    }
    let mut found = None;
    let mut next = list;
    // The list stays valid until it is freed below.
    while let Some(entry) = unsafe { next.as_ref() } {
        next = entry.ifa_next;
        let Some(address) = (unsafe { entry.ifa_addr.as_ref() }) else {
            continue;
        };
        if i32::from(address.sa_family) != libc::AF_INET {
            continue;
        }
        let address = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
        if address.sin_addr.s_addr.to_ne_bytes() == own.octets() {
            let name = unsafe { CStr::from_ptr(entry.ifa_name) };
            found = Some(name.to_string_lossy().into_owned());
            break;
        }
    }
    unsafe { libc::freeifaddrs(list) };
    found
}

/// Watches the card that leads to the internet and the answers of the local
/// DNS. Ends when `proceed` says so or when another card takes over.
pub fn watch(mut proceed: impl FnMut() -> bool, mut found: impl FnMut(Stalled)) -> io::Result<()> {
    let interface = default_interface().ok_or(io::ErrorKind::NotConnected)?;
    let mut captures = [Capture::open(&interface)?, Capture::open("lo0")?];
    // This clock stands still while the computer sleeps, as connections do.
    let started = Instant::now();
    let mut state = Watch::default();
    while proceed() && default_interface().as_ref() == Some(&interface) {
        for capture in &mut captures {
            capture.read(|link, frame| {
                if let Some(packet) = packets::read(link, frame) {
                    let now = started.elapsed().as_millis() as u64;
                    let (next, stalled) = std::mem::take(&mut state).see(now, &packet);
                    state = next;
                    stalled.into_iter().for_each(&mut found);
                }
            })?;
        }
        let now = started.elapsed().as_millis() as u64;
        let (next, stalled) = std::mem::take(&mut state).tick(now);
        state = next;
        stalled.into_iter().for_each(&mut found);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_batch_splits_into_its_frames() {
        let record = |data: &[u8]| {
            let mut bytes = [
                &[0; 8][..],
                &(data.len() as u32).to_ne_bytes(),
                &1500u32.to_ne_bytes(),
                &18u16.to_ne_bytes(),
                data,
            ]
            .concat();
            bytes.resize(bytes.len().next_multiple_of(4), 0);
            bytes
        };
        let batch = [record(b"first"), record(b"second!")].concat();
        assert_eq!(
            frames(&batch).collect::<Vec<_>>(),
            [&b"first"[..], b"second!"]
        );
        assert_eq!(frames(&batch[..30]).count(), 1);
        assert_eq!(frames(&[]).count(), 0);
    }

    #[test]
    fn requests_match_the_headers_of_macos() {
        assert_eq!(SET_BUFFER, 0xc004_4266);
        assert_eq!(SET_FILTER, 0x8010_4267);
        assert_eq!(GET_LINK, 0x4004_426a);
        assert_eq!(SET_INTERFACE, 0x8020_426c);
        assert_eq!(SET_TIMEOUT, 0x8010_426d);
    }

    /// On a Mac whose account may read /dev/bpf: open a blocked site twice
    /// while this runs. `BEZ_WATCH_SECONDS=30 cargo test -p bez-platform
    /// stalled_sites_of_this_mac -- --ignored --nocapture`
    #[test]
    #[ignore = "watches the real network card"]
    fn stalled_sites_of_this_mac() {
        let seconds = std::env::var("BEZ_WATCH_SECONDS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(30);
        let until = Instant::now() + std::time::Duration::from_secs(seconds);
        watch(|| Instant::now() < until, |site| println!("{site:?}")).unwrap();
    }
}
