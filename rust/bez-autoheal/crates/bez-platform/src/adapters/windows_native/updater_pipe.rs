//! Windows-only test build. No updater, command, or production caller uses this.
use super::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use super::{failure, user_sid, wide, Handle, LocalFree, OwnedHandle, Result};
use std::{
    ffi::{c_void, OsStr},
    mem::size_of,
    ptr,
};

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
    fn GetHandleInformation(handle: Handle, flags: *mut u32) -> i32;
}

fn pipe_name(transaction: &str, generation: u64, nonce: &str) -> Result<String> {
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
struct OwnedAckPipe(OwnedHandle);

impl OwnedAckPipe {
    fn create(transaction: &str, generation: u64, nonce: &str) -> Result<Self> {
        let local = pipe_name(transaction, generation, nonce)?;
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
                512,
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
        Ok(Self(handle))
    }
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
    assert!(pipe_name("different scope", 1, &nonce).is_err());
    assert!(pipe_name(&transaction, 0, &nonce).is_err());
    let first = OwnedAckPipe::create(&transaction, 1, &nonce).unwrap();
    let mut flags = 0;
    assert_ne!(unsafe { GetHandleInformation(first.0 .0, &mut flags) }, 0);
    assert_eq!(flags & 1, 0);
    assert!(OwnedAckPipe::create(&transaction, 1, &nonce).is_err());
    drop(first);
    assert!(OwnedAckPipe::create(&transaction, 1, &nonce).is_ok());
}
