//! Windows services: what an ordinary user may ask of one, and the frame that
//! a service of our own runs in.
use super::windows_native::{failure, wide};
use std::ffi::{c_void, OsStr, OsString};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;
use std::time::{Duration, Instant};

type Handle = *mut c_void;
type Result<T> = std::result::Result<T, String>;
type Main = unsafe extern "system" fn(u32, *mut *mut u16);
type Control = unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32;

const STOPPED: u32 = 1;
const STOP_PENDING: u32 = 3;
const RUNNING: u32 = 4;
const NOT_INSTALLED: i32 = 1060;
const ALREADY_RUNNING: i32 = 1056;
/// Already on its way down, or not up yet: there is only to wait.
const BETWEEN_STATES: i32 = 1061;
const NOT_RUNNING: i32 = 1062;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Status {
    kind: u32,
    state: u32,
    accepted: u32,
    exit: u32,
    specific: u32,
    checkpoint: u32,
    hint: u32,
}
#[repr(C)]
struct Entry {
    name: *const u16,
    main: Option<Main>,
}
#[repr(C)]
struct Guid(u32, u16, u16, [u8; 8]);
const PROGRAM_FILES: Guid = Guid(
    0x905e_63b6,
    0xc1bf,
    0x494e,
    [0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0xd2, 0x1a],
);
const PROGRAM_DATA: Guid = Guid(
    0x62ab_5d82,
    0xfdc1,
    0x4dc3,
    [0xa9, 0xdd, 0x07, 0x0d, 0x1d, 0x49, 0x5d, 0x97],
);
const START_MENU: Guid = Guid(
    0xa77f_5d77,
    0x2e2b,
    0x44c3,
    [0xa6, 0xa2, 0xab, 0xa6, 0x01, 0x05, 0x4a, 0x51],
);

#[link(name = "Advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> Handle;
    fn OpenServiceW(manager: Handle, name: *const u16, access: u32) -> Handle;
    fn CloseServiceHandle(handle: Handle) -> i32;
    fn QueryServiceStatus(service: Handle, status: *mut Status) -> i32;
    fn StartServiceW(service: Handle, count: u32, arguments: *const *const u16) -> i32;
    fn ControlService(service: Handle, control: u32, status: *mut Status) -> i32;
    fn StartServiceCtrlDispatcherW(table: *const Entry) -> i32;
    fn RegisterServiceCtrlHandlerExW(
        name: *const u16,
        handler: Option<Control>,
        context: *mut c_void,
    ) -> Handle;
    fn SetServiceStatus(service: Handle, status: *const Status) -> i32;
}
#[link(name = "Kernel32")]
unsafe extern "system" {
    fn CreateEventW(security: *const c_void, manual: i32, set: i32, name: *const u16) -> Handle;
    fn SetEvent(event: Handle) -> i32;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
}
#[link(name = "Shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(id: *const Guid, flags: u32, token: Handle, path: *mut *mut u16)
        -> i32;
}
#[link(name = "Ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(memory: *mut c_void);
}

/// Where only an administrator may write. Asked from Windows itself: the
/// environment belongs to whoever starts the program.
pub fn program_files() -> Result<PathBuf> {
    known_folder(&PROGRAM_FILES)
}
/// Data of all users of this computer.
pub fn program_data() -> Result<PathBuf> {
    known_folder(&PROGRAM_DATA)
}
/// The programs of this person in the Start menu.
pub fn start_menu() -> Result<PathBuf> {
    known_folder(&START_MENU)
}
fn known_folder(id: &Guid) -> Result<PathBuf> {
    let mut text = ptr::null_mut();
    let code = unsafe { SHGetKnownFolderPath(id, 0, ptr::null_mut(), &mut text) };
    if code != 0 || text.is_null() {
        return Err(format!("a folder of Windows is not found: {code}"));
    }
    let path = unsafe {
        let length = (0..32768).take_while(|at| *text.add(*at) != 0).count();
        let path = OsString::from_wide(std::slice::from_raw_parts(text, length));
        CoTaskMemFree(text.cast());
        PathBuf::from(path)
    };
    Ok(path)
}

struct ServiceHandle(Handle);
impl Drop for ServiceHandle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
/// `None` when there is no such service.
fn open(name: &str, access: u32) -> Result<Option<ServiceHandle>> {
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), 1) };
    if manager.is_null() {
        return Err(failure("ask Windows about services"));
    }
    let manager = ServiceHandle(manager);
    let name = wide(OsStr::new(name))?;
    let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), access) };
    if !service.is_null() {
        return Ok(Some(ServiceHandle(service)));
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(NOT_INSTALLED) {
        return Ok(None);
    }
    Err(format!("open a Windows service: {error}"))
}
fn state(service: &ServiceHandle) -> Result<u32> {
    let mut status = Status::default();
    if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 {
        return Err(failure("read the state of a Windows service"));
    }
    Ok(status.state)
}
pub fn exists(name: &str) -> Result<bool> {
    Ok(open(name, 4)?.is_some())
}
pub fn running(name: &str) -> Result<bool> {
    let Some(service) = open(name, 4)? else {
        return Ok(false);
    };
    Ok(state(&service)? == RUNNING)
}
pub fn start(name: &str) -> Result<()> {
    let service = open(name, 0x10 | 4)?.ok_or("the Windows service is not installed")?;
    if unsafe { StartServiceW(service.0, 0, ptr::null()) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ALREADY_RUNNING) {
            return Err(format!("start a Windows service: {error}"));
        }
    }
    Ok(())
}
/// Returns once the service has ended. A missing one counts as stopped.
pub fn stop(name: &str) -> Result<()> {
    let Some(service) = open(name, 0x20 | 4)? else {
        return Ok(());
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match state(&service)? {
            STOPPED => return Ok(()),
            RUNNING => {
                let mut status = Status::default();
                if unsafe { ControlService(service.0, 1, &mut status) } == 0 {
                    let error = std::io::Error::last_os_error();
                    if !matches!(error.raw_os_error(), Some(NOT_RUNNING | BETWEEN_STATES)) {
                        return Err(format!("stop a Windows service: {error}"));
                    }
                }
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err("the Windows service does not stop".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Waits for a service that ends by itself.
pub fn ended(name: &str, patience: Duration) -> Result<bool> {
    let service = open(name, 4)?.ok_or("the Windows service is not installed")?;
    let deadline = Instant::now() + patience;
    while state(&service)? != STOPPED {
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(true)
}

/// The wish of Windows that the service ends.
pub struct Stop(Handle);
impl Stop {
    pub fn within(&self, time: Duration) -> bool {
        let time = u32::try_from(time.as_millis()).unwrap_or(u32::MAX - 1);
        unsafe { WaitForSingleObject(self.0, time) == 0 }
    }
}
/// A service of our own.
pub trait Service {
    const NAME: &'static str;
    /// Works until `stop` and says whether all went well. After a failure
    /// Windows starts the service again.
    fn run(stop: &Stop) -> bool;
}
fn tell(service: Handle, state: u32, failed: bool) {
    let status = Status {
        kind: 0x10,
        state,
        // Stop and the shutdown of the computer.
        accepted: if state == RUNNING { 1 | 4 } else { 0 },
        exit: u32::from(failed),
        hint: if state == STOP_PENDING { 15_000 } else { 0 },
        checkpoint: u32::from(state == STOP_PENDING),
        ..Status::default()
    };
    unsafe {
        SetServiceStatus(service, &status);
    }
}
unsafe extern "system" fn control(
    word: u32,
    _event: u32,
    _data: *mut c_void,
    stop: *mut c_void,
) -> u32 {
    match word {
        1 | 5 => {
            unsafe {
                SetEvent(stop);
            }
            0
        }
        4 => 0,
        _ => 120,
    }
}
unsafe extern "system" fn main<S: Service>(_count: u32, _words: *mut *mut u16) {
    let Ok(name) = wide(OsStr::new(S::NAME)) else {
        return;
    };
    // Lives as long as the process: Windows may still hold it at the end.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return;
    }
    let service = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), event) };
    if service.is_null() {
        return;
    }
    tell(service, RUNNING, false);
    let well = S::run(&Stop(event));
    tell(service, STOPPED, !well);
}
/// Gives this process to Windows as the service `S` until it ends.
pub fn dispatch<S: Service>() -> Result<()> {
    let name = wide(OsStr::new(S::NAME))?;
    let table = [
        Entry {
            name: name.as_ptr(),
            main: Some(main::<S>),
        },
        Entry {
            name: ptr::null(),
            main: None,
        },
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(failure("start as a Windows service"));
    }
    Ok(())
}
