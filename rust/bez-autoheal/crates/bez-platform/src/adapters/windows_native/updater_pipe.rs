//! Local candidate readiness transport; no standalone command opens this pipe.
#![allow(dead_code)]
use super::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use super::{failure, user_sid, wide, Handle, LocalFree, OwnedHandle, Result};
use std::{
    ffi::{c_void, OsStr},
    mem::size_of,
    ptr,
};

#[cfg(test)]
use std::os::windows::io::AsHandle;
use std::os::windows::io::{AsRawHandle, BorrowedHandle};

const PIPE_ACCESS_INBOUND: u32 = 0x0000_0001;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;
const PIPE_TYPE_MESSAGE: u32 = 0x0000_0004;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buffer_size: u32,
        in_buffer_size: u32,
        default_timeout: u32,
        attributes: *mut SecurityAttributes,
    ) -> Handle;
    fn CreateEventW(
        attributes: *const c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> Handle;
    fn ConnectNamedPipe(pipe: Handle, operation: *mut Overlapped) -> i32;
    fn CancelIoEx(handle: Handle, operation: *mut Overlapped) -> i32;
    fn GetOverlappedResult(
        handle: Handle,
        operation: *mut Overlapped,
        transferred: *mut u32,
        wait: i32,
    ) -> i32;
    fn ReadFile(
        handle: Handle,
        buffer: *mut c_void,
        len: u32,
        transferred: *mut u32,
        operation: *mut Overlapped,
    ) -> i32;
    fn WriteFile(
        handle: Handle,
        buffer: *const c_void,
        len: u32,
        transferred: *mut u32,
        operation: *mut Overlapped,
    ) -> i32;
    fn GetNamedPipeClientProcessId(pipe: Handle, pid: *mut u32) -> i32;
    fn GetProcessId(handle: Handle) -> u32;
    fn GetHandleInformation(handle: Handle, flags: *mut u32) -> i32;
}

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: [u32; 2],
    event: Handle,
}

const FRAME_LIMIT: usize = 512;

fn ack_pipe_name(transaction: &str, generation: u64, nonce: &str) -> Result<String> {
    let lower_hex = |value: &str, len: usize| {
        value.len() == len
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    };
    if generation == 0 || !lower_hex(transaction, 32) || !lower_hex(nonce, 64) {
        return Err("invalid updater acknowledgment scope".into());
    }
    Ok(format!(
        r"\\.\pipe\BezVPN.UpdaterAck.v1.{transaction}.{generation:016x}.{nonce}"
    ))
}

struct LocalDescriptor(Handle);
impl Drop for LocalDescriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

// One fresh instance owned by this scope. The raw handle has no public escape.
pub(super) struct OwnedAckPipe(OwnedHandle, String);

impl OwnedAckPipe {
    pub(super) fn matches_attempt(&self, transaction: &str, generation: u64, nonce: &str) -> bool {
        ack_pipe_name(transaction, generation, nonce).is_ok_and(|name| name == self.1)
    }

    pub(super) fn create(transaction: &str, generation: u64, nonce: &str) -> Result<Self> {
        let local = ack_pipe_name(transaction, generation, nonce)?;
        let name = wide(OsStr::new(&local))?;
        let sid = user_sid()?;
        // Closed DACL at creation, not a later path ACL mutation. Even same-SID
        // access is not process authorization; no frame is read in this slice.
        let sddl = wide(OsStr::new(&format!("O:{sid}D:P(A;;GA;;;{sid})")))?;
        let mut raw = ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut raw,
                ptr::null_mut(),
            )
        } == 0
            || raw.is_null()
        {
            return Err(failure("create updater acknowledgment security descriptor"));
        }
        let descriptor = LocalDescriptor(raw);
        let mut attributes = SecurityAttributes {
            length: size_of::<SecurityAttributes>() as u32,
            descriptor: descriptor.0,
            inherit_handle: 0,
        };
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                0,
                FRAME_LIMIT as u32,
                0,
                &mut attributes,
            )
        };
        if handle.is_null() || handle as isize == -1 {
            return Err(failure(
                "create first local updater acknowledgment pipe instance",
            ));
        }
        let handle = OwnedHandle(handle);
        let mut flags = 0;
        if unsafe { GetHandleInformation(handle.0, &mut flags) } == 0 || flags & 1 != 0 {
            return Err("updater acknowledgment pipe inheritance could not be excluded".into());
        }
        Ok(Self(handle, local))
    }
}

// Consumes the single server instance. No caller receives a connected pipe
// until the exact retained process is compared inside the live connection.
impl OwnedAckPipe {
    pub(super) fn connect(self, timeout_ms: u32) -> Result<ConnectedAckPipe> {
        if !(1..=5_000).contains(&timeout_ms) {
            return Err("invalid updater acknowledgment connect deadline".into());
        }
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(failure("create updater acknowledgment connect event"));
        }
        let event = OwnedHandle(event);
        let mut operation = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: [0; 2],
            event: event.0,
        };
        let pipe = self.0 .0;
        if unsafe { ConnectNamedPipe(pipe, &mut operation) } != 0 {
            return Ok(ConnectedAckPipe(self));
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(535) => return Ok(ConnectedAckPipe(self)), // ERROR_PIPE_CONNECTED
            Some(997) => (),                                // ERROR_IO_PENDING
            _ => return Err(failure("connect updater acknowledgment pipe")),
        }
        let waited = unsafe { super::WaitForSingleObject(event.0, timeout_ms) };
        let mut transferred = 0;
        if waited == 0 {
            if unsafe { GetOverlappedResult(pipe, &mut operation, &mut transferred, 0) } != 0 {
                return Ok(ConnectedAckPipe(self));
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(996) {
                return Err(failure("complete updater acknowledgment pipe connect"));
            }
        }
        // Timeout or unexpected event never authorizes a peer, even if an
        // actual connection wins the cancellation race. Microsoft requires
        // draining the exact OVERLAPPED before dropping its event/storage.
        // Admission is bounded; kernel cancellation cleanup can take longer.
        unsafe {
            CancelIoEx(pipe, &mut operation);
            GetOverlappedResult(pipe, &mut operation, &mut transferred, 1);
        }
        Err("updater acknowledgment pipe did not connect by its deadline".into())
    }
}

pub(super) struct ConnectedAckPipe(OwnedAckPipe);

pub(super) struct PeerExpectation<'a> {
    pub(super) process: &'a super::ProcessRecord,
    pub(super) owner_sid: &'a str,
    pub(super) image_sha256: &'a str,
}

impl ConnectedAckPipe {
    pub(super) fn verify_peer(
        &self,
        retained: BorrowedHandle<'_>,
        expected: PeerExpectation<'_>,
    ) -> Result<()> {
        let handle = retained.as_raw_handle();
        let mut peer_pid = 0;
        if unsafe { GetNamedPipeClientProcessId(self.0 .0 .0, &mut peer_pid) } == 0
            || peer_pid == 0
            || unsafe { GetProcessId(handle) } != peer_pid
            || expected.process.pid != peer_pid
            || unsafe { super::WaitForSingleObject(handle, 0) } != 258
        {
            return Err("updater acknowledgment peer is not the held candidate".into());
        }
        let observed = super::process_snapshot(handle, peer_pid)?;
        if observed.created != expected.process.created
            || !super::same_path(&observed.executable, &expected.process.executable)
            || super::process_user_sid(handle)? != expected.owner_sid
            || crate::runtime_update::file_hash(&observed.executable)?.1 != expected.image_sha256
            || unsafe { super::WaitForSingleObject(handle, 0) } != 258
        {
            return Err(
                "updater acknowledgment peer identity disagrees with expected release".into(),
            );
        }
        Ok(())
    }
}

impl ConnectedAckPipe {
    /// Read exactly one bounded pipe message. On timeout, cancel and confirm
    /// terminal completion before releasing the Windows event, overlapped
    /// state or buffer. Kernel teardown may outlast the admission deadline.
    pub(super) fn read_frame(&self, deadline: std::time::Instant) -> Result<Vec<u8>> {
        use std::{io::Error, time::Instant};

        let remaining = |until: Instant| -> Option<u32> {
            let time = until.checked_duration_since(Instant::now())?;
            (!time.is_zero()).then(|| time.as_millis().clamp(1, 5_000) as u32)
        };
        if remaining(deadline).is_none() {
            return Err("updater readiness deadline expired before reading".into());
        }
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(failure("create updater readiness read event"));
        }
        let event = OwnedHandle(event);
        let mut operation = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: [0; 2],
            event: event.0,
        };
        // One sentinel byte makes even an exactly 513-byte message invalid.
        let mut bytes = [0u8; FRAME_LIMIT + 1];
        let mut transferred = 0;
        let pipe = self.0 .0 .0;
        let immediate = unsafe {
            ReadFile(
                pipe,
                bytes.as_mut_ptr().cast(),
                bytes.len() as u32,
                &mut transferred,
                &mut operation,
            )
        };
        if immediate == 0 {
            if Error::last_os_error().raw_os_error() != Some(997) {
                return Err("updater readiness read did not return a complete message".into());
            }
            let waited =
                remaining(deadline).map(|ms| unsafe { super::WaitForSingleObject(event.0, ms) });
            let complete = waited == Some(0)
                && unsafe { GetOverlappedResult(pipe, &mut operation, &mut transferred, 0) } != 0;
            if !complete {
                // A failed completed read (e.g. ERROR_MORE_DATA or broken
                // pipe) is rejected as well. Cancellation of an already
                // completed operation is harmless; a pending one is drained.
                unsafe {
                    CancelIoEx(pipe, &mut operation);
                    GetOverlappedResult(pipe, &mut operation, &mut transferred, 1);
                }
                return Err("updater readiness message failed or missed its deadline".into());
            }
        }
        if Instant::now() >= deadline || !(1..=FRAME_LIMIT as u32).contains(&transferred) {
            return Err("invalid or late updater readiness frame".into());
        }
        Ok(bytes[..transferred as usize].to_vec())
    }
}

/// Candidate sends exactly one JSON message, without performing any update work.
pub(super) fn write_readiness(
    transaction: &str,
    generation: u64,
    nonce: &str,
    bytes: &[u8],
    deadline: std::time::Instant,
) -> Result<std::fs::File> {
    use std::{
        io::Error,
        os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
        time::Instant,
    };

    if bytes.is_empty() || bytes.len() > FRAME_LIMIT || Instant::now() >= deadline {
        return Err("invalid or late outgoing updater readiness".into());
    }
    let name = ack_pipe_name(transaction, generation, nonce)?;
    let writer = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .open(name)
        .map_err(|e| e.to_string())?;
    let handle = writer.as_raw_handle();
    let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if raw.is_null() {
        return Err(failure("create updater readiness write event"));
    }
    let event = OwnedHandle(raw);
    let mut operation = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: [0; 2],
        event: event.0,
    };
    let mut transferred = 0;
    let immediate = unsafe {
        WriteFile(
            handle,
            bytes.as_ptr().cast(),
            bytes.len() as u32,
            &mut transferred,
            &mut operation,
        )
    };
    if immediate == 0 {
        if Error::last_os_error().raw_os_error() != Some(997) {
            return Err(failure("send updater readiness"));
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .map(|t| t.as_millis().clamp(1, 5_000) as u32);
        let done = remaining.map(|ms| unsafe { super::WaitForSingleObject(event.0, ms) })
            == Some(0)
            && unsafe { GetOverlappedResult(handle, &mut operation, &mut transferred, 0) } != 0;
        if !done {
            unsafe {
                CancelIoEx(handle, &mut operation);
                GetOverlappedResult(handle, &mut operation, &mut transferred, 1);
            }
            return Err("updater readiness write failed or missed its deadline".into());
        }
    }
    if transferred as usize != bytes.len() || Instant::now() >= deadline {
        return Err("incomplete or late updater readiness write".into());
    }
    Ok(writer)
}

#[test]
fn runtime_update_native_owned_pipe_connect_checks_retained_identity_and_timeout() {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut random = [0; 32];
    SystemRandom::new().fill(&mut random).unwrap();
    let nonce = random
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let transaction = "1".repeat(32);
    let absent = OwnedAckPipe::create(&transaction, 1, &nonce).unwrap();
    assert!(matches!(absent.connect(5), Err(e) if e.contains("deadline")));
    let server = OwnedAckPipe::create(&transaction, 2, &nonce).unwrap();
    let name = ack_pipe_name(&transaction, 2, &nonce).unwrap();
    let _client = std::fs::OpenOptions::new().write(true).open(name).unwrap();
    let connected = server.connect(500).unwrap();
    let pid = std::process::id();
    let raw = unsafe { super::OpenProcess(super::QUERY | super::SYNCHRONIZE, 0, pid) };
    assert!(!raw.is_null());
    let owned = OwnedHandle(raw);
    // SAFETY: this test owns a real OpenProcess handle for the entire borrow.
    let retained = unsafe { BorrowedHandle::borrow_raw(owned.0) };
    let mut expected = super::process_snapshot(retained.as_raw_handle(), pid).unwrap();
    let owner = user_sid().unwrap();
    let digest = crate::runtime_update::file_hash(&expected.executable)
        .unwrap()
        .1;
    let check = |process, owner_sid, image_sha256| {
        connected.verify_peer(
            retained,
            PeerExpectation {
                process,
                owner_sid,
                image_sha256,
            },
        )
    };
    assert!(check(&expected, &owner, &digest).is_ok());
    assert!(check(&expected, "S-1-0-0", &digest).is_err());
    let wrong = "0".repeat(64);
    assert!(check(&expected, &owner, &wrong).is_err());
    let incorrect = super::ProcessRecord {
        created: expected.created + 1,
        ..expected.clone()
    };
    assert!(check(&incorrect, &owner, &digest).is_err());
    assert!(check(&incorrect, &owner, &wrong).is_err());
    expected.pid = pid.wrapping_add(1);
    // Construct separately to avoid extending the closure's earlier borrows.
    assert!(connected
        .verify_peer(
            retained,
            PeerExpectation {
                process: &expected,
                owner_sid: &owner,
                image_sha256: &digest,
            }
        )
        .is_err());
}

#[test]
fn runtime_update_native_owned_pipe_is_exclusive_noninheritable_and_releases_name() {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut random = [0; 32];
    SystemRandom::new().fill(&mut random).unwrap();
    let nonce = random
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let transaction = "1".repeat(32);
    assert!(ack_pipe_name("different scope", 1, &nonce).is_err());
    assert!(ack_pipe_name(&transaction, 0, &nonce).is_err());
    let first = OwnedAckPipe::create(&transaction, 1, &nonce).unwrap();
    let mut flags = 0;
    assert_ne!(unsafe { GetHandleInformation(first.0 .0, &mut flags) }, 0);
    assert_eq!(flags & 1, 0);
    assert!(OwnedAckPipe::create(&transaction, 1, &nonce).is_err());
    drop(first);
    assert!(OwnedAckPipe::create(&transaction, 1, &nonce).is_ok());
}

const CHILD_PIPE_NONCE: &str = "BEZ_TEST_UPDATER_PIPE_CHILD_NONCE";

#[test]
#[ignore = "dedicated disposable subprocess, invoked by the parent test"]
fn updater_owned_pipe_fixture_child() {
    use std::io::Read;
    let nonce = std::env::var(CHILD_PIPE_NONCE).unwrap();
    let name = ack_pipe_name(&"1".repeat(32), 3, &nonce).unwrap();
    let _client = std::fs::OpenOptions::new().write(true).open(name).unwrap();
    // Hold the exact client connection until the parent closes its stdin.
    assert_eq!(std::io::stdin().read(&mut [0u8; 1]).unwrap(), 0);
}

#[test]
fn runtime_update_native_owned_pipe_checks_actual_child_handle() {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::{
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };
    struct DisposeChild(Child);
    impl Drop for DisposeChild {
        fn drop(&mut self) {
            drop(self.0.stdin.take());
            if !matches!(self.0.try_wait(), Ok(Some(_))) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    let mut random = [0; 32];
    SystemRandom::new().fill(&mut random).unwrap();
    let nonce = random
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let pipe = OwnedAckPipe::create(&"1".repeat(32), 3, &nonce).unwrap();
    let executable = std::env::current_exe().unwrap();
    let expected_hash = crate::runtime_update::file_hash(&executable).unwrap().1;
    let expected_sid = user_sid().unwrap();
    let mut child = DisposeChild(
        Command::new(&executable)
            .args([
                "--exact",
                "adapters::windows_native::updater_pipe::updater_owned_pipe_fixture_child",
                "--ignored",
            ])
            .env(CHILD_PIPE_NONCE, &nonce)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let connected = pipe.connect(5_000).unwrap();
    let retained = child.0.as_handle();
    let expected = super::process_snapshot(retained.as_raw_handle(), child.0.id()).unwrap();
    assert!(super::same_path(&expected.executable, &executable));
    assert_ne!(expected.pid, std::process::id());
    assert!(connected
        .verify_peer(
            retained,
            PeerExpectation {
                process: &expected,
                owner_sid: &expected_sid,
                image_sha256: &expected_hash,
            }
        )
        .is_ok());

    // The parent runs the exact same image under the same SID, but is not
    // the kernel-observed peer and may not satisfy any part of the transfer.
    let wrong =
        unsafe { super::OpenProcess(super::QUERY | super::SYNCHRONIZE, 0, std::process::id()) };
    assert!(!wrong.is_null());
    let wrong = OwnedHandle(wrong);
    assert!(connected
        .verify_peer(
            unsafe { BorrowedHandle::borrow_raw(wrong.0) },
            PeerExpectation {
                process: &expected,
                owner_sid: &expected_sid,
                image_sha256: &expected_hash
            },
        )
        .is_err());

    drop(child.0.stdin.take());
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(result) = child.0.try_wait().unwrap() {
            assert!(result.success());
            break;
        }
        assert!(
            Instant::now() < until,
            "disposable updater pipe child did not exit"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
