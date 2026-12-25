use super::*;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
#[test]
fn scm_rights_roundtrip_keeps_one_owned_cloexec_descriptor() {
    let (receiver, sender) = UnixStream::pair().unwrap();
    let (tun, wire) = UnixDatagram::pair().unwrap();
    send_tun_fd(&sender, "utun123", tun.as_raw_fd()).unwrap();
    let received = receive_tun_fd(&receiver).unwrap();
    assert_eq!(received.name, "utun123");
    assert_ne!(
        unsafe { libc::fcntl(received.fd.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
        0
    );
    let mut file = std::fs::File::from(received.fd);
    file.write_all(b"packet").unwrap();
    let mut buffer = [0u8; 6];
    assert_eq!(wire.recv(&mut buffer).unwrap(), 6);
    assert_eq!(&buffer, b"packet");
}
#[test]
fn scm_rights_rejects_missing_descriptor_and_invalid_interface() {
    let (receiver, mut sender) = UnixStream::pair().unwrap();
    sender.write_all(b"utun123").unwrap();
    assert!(receive_tun_fd(&receiver).is_err());
    let (tun, _) = UnixDatagram::pair().unwrap();
    assert!(send_tun_fd(&sender, "en0", tun.as_raw_fd()).is_err());
}
#[test]
fn received_descriptor_lifetime_ends_when_the_lease_drops() {
    let (receiver, sender) = UnixStream::pair().unwrap();
    let (tun, mut wire) = UnixStream::pair().unwrap();
    send_tun_fd(&sender, "utun1", tun.as_raw_fd()).unwrap();
    let lease = receive_tun_fd(&receiver).unwrap();
    // macOS refuses to change a socket whose other end is already closed.
    wire.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    drop(tun);
    drop(lease);
    assert_eq!(wire.read(&mut [0u8; 1]).unwrap(), 0);
}
