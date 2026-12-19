//! Windows effects for the shared native client. Jobs belong to one user and
//! are identified by executable and creation time, never by a recycled PID.
use serde::{Deserialize, Serialize};
use std::ffi::{c_void, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::{
    ffi::OsStrExt,
    fs::{MetadataExt, OpenOptionsExt},
};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

type Handle = *mut c_void;
type Result<T> = std::result::Result<T, String>;
const REPARSE: u32 = 0x400;
const QUERY: u32 = 0x1000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
static NEXT: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
#[derive(Default)]
struct FileTime {
    low: u32,
    high: u32,
}
#[repr(C)]
struct ProcessEntry {
    size: u32,
    usage: u32,
    pid: u32,
    heap: usize,
    module: u32,
    threads: u32,
    parent: u32,
    priority: i32,
    flags: u32,
    name: [u16; 260],
}
#[repr(C)]
struct TcpRow {
    state: u32,
    local_address: u32,
    local_port: u32,
    remote_address: u32,
    remote_port: u32,
    pid: u32,
}
#[repr(C)]
struct ShellExecuteInfo {
    size: u32,
    mask: u32,
    hwnd: Handle,
    verb: *const u16,
    file: *const u16,
    parameters: *const u16,
    directory: *const u16,
    show: i32,
    instance: Handle,
    id_list: *mut c_void,
    class: *const u16,
    class_key: Handle,
    hot_key: u32,
    icon: Handle,
    process: Handle,
}
#[repr(C)]
struct StartupInfo {
    size: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    columns: u32,
    rows: u32,
    fill: u32,
    flags: u32,
    show: u16,
    reserved_bytes: u16,
    reserved_data: *mut u8,
    stdin: Handle,
    stdout: Handle,
    stderr: Handle,
}
#[repr(C)]
struct StartupInfoEx {
    startup: StartupInfo,
    attributes: *mut c_void,
}
#[repr(C)]
struct ProcessInformation {
    process: Handle,
    thread: Handle,
    pid: u32,
    tid: u32,
}
#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteExW(info: *mut ShellExecuteInfo) -> i32;
}
#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        table: *mut c_void,
        bytes: *mut u32,
        order: i32,
        family: u32,
        class: u32,
        reserved: u32,
    ) -> u32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn GetStdHandle(kind: u32) -> Handle;
    fn SetHandleInformation(handle: Handle, mask: u32, flags: u32) -> i32;
    #[cfg(test)]
    fn GetHandleInformation(handle: Handle, flags: *mut u32) -> i32;
    fn DuplicateHandle(
        source_process: Handle,
        source: Handle,
        target_process: Handle,
        target: *mut Handle,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    fn InitializeProcThreadAttributeList(
        list: *mut c_void,
        count: u32,
        flags: u32,
        bytes: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        list: *mut c_void,
        flags: u32,
        attribute: usize,
        value: *mut c_void,
        bytes: usize,
        previous: *mut c_void,
        returned_bytes: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_security: *mut c_void,
        thread_security: *mut c_void,
        inherit_handles: i32,
        flags: u32,
        environment: *mut c_void,
        directory: *const u16,
        startup: *mut StartupInfo,
        information: *mut ProcessInformation,
    ) -> i32;
    fn CompareStringOrdinal(
        first: *const u16,
        first_length: i32,
        second: *const u16,
        second_length: i32,
        ignore_case: i32,
    ) -> i32;
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn CloseHandle(handle: Handle) -> i32;
    fn LocalFree(pointer: Handle) -> Handle;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn GetProcessTimes(
        process: Handle,
        creation: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> i32;
    fn QueryFullProcessImageNameW(
        process: Handle,
        flags: u32,
        name: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn WaitForSingleObject(handle: Handle, timeout: u32) -> u32;
    fn TerminateProcess(process: Handle, exit_code: u32) -> i32;
    fn GetExitCodeProcess(process: Handle, code: *mut u32) -> i32;
    fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
    fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry) -> i32;
    fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry) -> i32;
}
#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        class: u32,
        buffer: *mut c_void,
        bytes: u32,
        needed: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: Handle, text: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut Handle,
        size: *mut u32,
    ) -> i32;
    fn SetFileSecurityW(path: *const u16, information: u32, descriptor: Handle) -> i32;
}
#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(algorithm: Handle, bytes: *mut u8, count: u32, flags: u32) -> i32;
}
struct OwnedHandle(Handle);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
fn failure(operation: &str) -> String {
    format!("{operation}: {}", std::io::Error::last_os_error())
}
fn wide(value: &OsStr) -> Result<Vec<u16>> {
    let mut result = value.encode_wide().collect::<Vec<_>>();
    if result.contains(&0) {
        return Err("Windows path contains NUL".into());
    }
    result.push(0);
    Ok(result)
}
pub fn random_bytes(bytes: &mut [u8]) -> Result<()> {
    let count = u32::try_from(bytes.len()).map_err(|_| "random request is too large")?;
    if unsafe { BCryptGenRandom(ptr::null_mut(), bytes.as_mut_ptr(), count, 2) } < 0 {
        return Err("Windows secure random generator failed".into());
    }
    Ok(())
}
pub fn default_state_dir() -> Result<PathBuf> {
    let path = std::env::var_os("BEZ_DESKTOP_STATE_DIR")
        .or_else(|| std::env::var_os("BEZ_HOME"))
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(|v| PathBuf::from(v).join("BezVPN")))
        .ok_or("LOCALAPPDATA is unavailable")?;
    if !path.is_absolute() {
        return Err("Bez state path must be absolute".into());
    }
    Ok(path)
}
pub fn system_executable(name: &str) -> Result<PathBuf> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'.'))
    {
        return Err("invalid Windows system executable".into());
    }
    let mut system = vec![0u16; 32768];
    let length = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) };
    if length == 0 || length as usize >= system.len() {
        return Err(failure("locate Windows system directory"));
    }
    let path = PathBuf::from(
        String::from_utf16(&system[..length as usize])
            .map_err(|_| "invalid Windows system directory")?,
    )
    .join(name);
    if !path.is_absolute() {
        return Err("Windows system directory is not absolute".into());
    }
    Ok(path)
}
fn quote_argument(argument: &str) -> Result<String> {
    if argument.contains('\0') {
        return Err("Windows argument contains NUL".into());
    }
    let mut result = String::from("\"");
    let mut slashes = 0;
    for character in argument.chars() {
        if character == '\\' {
            slashes += 1;
            continue;
        }
        result.extend(std::iter::repeat('\\').take(if character == '"' {
            2 * slashes + 1
        } else {
            slashes
        }));
        slashes = 0;
        result.push(character);
    }
    result.extend(std::iter::repeat('\\').take(2 * slashes));
    result.push('"');
    Ok(result)
}
/// UAC is requested only for a fixed explicit DNS apply/restore action. The
/// result travels through a nonce-bound existing file, never stdout or a shell.
pub fn run_elevated(executable: &Path, arguments: &[String], directory: &Path) -> Result<u32> {
    let file = wide(executable.as_os_str())?;
    let parameters = arguments
        .iter()
        .map(|value| quote_argument(value))
        .collect::<Result<Vec<_>>>()?
        .join(" ");
    let parameters = wide(OsStr::new(&parameters))?;
    let directory = wide(directory.as_os_str())?;
    let verb = wide(OsStr::new("runas"))?;
    let mut info: ShellExecuteInfo = unsafe { std::mem::zeroed() };
    info.size = std::mem::size_of::<ShellExecuteInfo>() as u32;
    info.mask = 0x40 | 0x100;
    info.verb = verb.as_ptr();
    info.file = file.as_ptr();
    info.parameters = parameters.as_ptr();
    info.directory = directory.as_ptr();
    info.show = 0;
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(failure("Windows administrator confirmation"));
    }
    if info.process.is_null() {
        return Err(
            "elevated helper returned no process identity; inspect Smart status before retrying"
                .into(),
        );
    }
    let process = OwnedHandle(info.process);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(125);
    loop {
        match unsafe { WaitForSingleObject(process.0, 250) } {
            0 => {
                let mut code = 1;
                if unsafe { GetExitCodeProcess(process.0, &mut code) } == 0 {
                    return Err(failure("read elevated helper result"));
                }
                return Ok(code);
            }
            258 if std::time::Instant::now() < deadline => {}
            258 => {
                return Err(
                    "elevated Smart operation is still running; inspect status before retrying"
                        .into(),
                )
            }
            _ => return Err(failure("wait for elevated Smart operation")),
        }
    }
}
pub fn reject_reparse(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_attributes() & REPARSE != 0 {
        return Err("Bez state must not be a reparse point".into());
    }
    Ok(())
}
fn user_sid() -> Result<String> {
    process_user_sid(unsafe { GetCurrentProcess() })
}
fn process_user_sid(process: Handle) -> Result<String> {
    let mut token = ptr::null_mut();
    if unsafe { OpenProcessToken(process, 8, &mut token) } == 0 {
        return Err(failure("read user token"));
    }
    let token = OwnedHandle(token);
    let mut needed = 0;
    unsafe {
        GetTokenInformation(token.0, 1, ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > 4096 {
        return Err("invalid Windows user token".into());
    }
    let mut buffer = vec![0u8; needed as usize];
    if unsafe { GetTokenInformation(token.0, 1, buffer.as_mut_ptr().cast(), needed, &mut needed) }
        == 0
    {
        return Err(failure("read user SID"));
    }
    let sid = unsafe { ptr::read_unaligned(buffer.as_ptr().cast::<Handle>()) };
    let mut text = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(failure("format user SID"));
    }
    let mut len = 0;
    while len < 192 && unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    let value = String::from_utf16(unsafe { std::slice::from_raw_parts(text, len) })
        .map_err(|e| e.to_string());
    unsafe {
        LocalFree(text.cast());
    }
    let value = value?;
    if !value.starts_with("S-1-")
        || !value
            .bytes()
            .all(|v| v.is_ascii_digit() || matches!(v, b'S' | b'-'))
    {
        return Err("invalid Windows user SID".into());
    }
    Ok(value)
}
pub fn secure_path(path: &Path, directory: bool) -> Result<()> {
    reject_reparse(path)?;
    let sid = user_sid()?;
    let inheritance = if directory { "OICI" } else { "" };
    let sddl = format!(
        "O:{sid}D:P(A;{inheritance};FA;;;SY)(A;{inheritance};FA;;;BA)(A;{inheritance};FA;;;{sid})"
    );
    let mut descriptor = ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(OsStr::new(&sddl))?.as_ptr(),
            1,
            &mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(failure("prepare private Bez ACL"));
    }
    let result =
        if unsafe { SetFileSecurityW(wide(path.as_os_str())?.as_ptr(), 0x8000_0005, descriptor) }
            == 0
        {
            Err(failure("set private Bez ACL"))
        } else {
            Ok(())
        };
    unsafe {
        LocalFree(descriptor);
    }
    result
}
pub fn secure_directory(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err("Bez state path must be absolute".into());
    }
    fs::create_dir_all(path).map_err(|e| e.to_string())?;
    if !path.is_dir() {
        return Err("Bez state path is not a directory".into());
    }
    secure_path(path, true)
}
pub fn replace_file(from: &Path, to: &Path) -> Result<()> {
    if unsafe {
        MoveFileExW(
            wide(from.as_os_str())?.as_ptr(),
            wide(to.as_os_str())?.as_ptr(),
            1 | 8,
        )
    } == 0
    {
        return Err(failure("replace Bez state"));
    }
    Ok(())
}
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if path.exists() {
        reject_reparse(path)?;
    }
    let root = path.parent().ok_or("state parent missing")?;
    let temp = root.join(format!(
        ".windows-{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|e| e.to_string())?;
        secure_path(&temp, false)?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())?;
        drop(file);
        replace_file(&temp, path)
    })();
    let _ = fs::remove_file(temp);
    result
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProcessRecord {
    schema: String,
    pid: u32,
    executable: PathBuf,
    created: u64,
}
fn process_snapshot(handle: Handle, pid: u32) -> Result<ProcessRecord> {
    let (mut creation, mut exit, mut kernel, mut user) = (
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
    );
    if unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(failure("read process identity"));
    }
    let mut buffer = vec![0u16; 32768];
    let mut len = buffer.len() as u32;
    if unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut len) } == 0 {
        return Err(failure("read process executable"));
    }
    let executable =
        PathBuf::from(String::from_utf16(&buffer[..len as usize]).map_err(|e| e.to_string())?);
    Ok(ProcessRecord {
        schema: "bez.windows.process.v1".into(),
        pid,
        executable,
        created: (u64::from(creation.high) << 32) | u64::from(creation.low),
    })
}
fn same_path(left: &Path, right: &Path) -> bool {
    let normalize = |p: &Path| {
        p.to_string_lossy()
            .trim_start_matches("\\\\?\\")
            .replace('/', "\\")
            .to_lowercase()
    };
    normalize(left) == normalize(right)
}
fn process(record: &ProcessRecord, terminate: bool) -> Result<Option<OwnedHandle>> {
    let handle = unsafe {
        OpenProcess(
            QUERY | SYNCHRONIZE | if terminate { 1 } else { 0 },
            0,
            record.pid,
        )
    };
    if handle.is_null() {
        let e = std::io::Error::last_os_error();
        return if e.raw_os_error() == Some(87) {
            Ok(None)
        } else {
            Err(format!("inspect owned process: {e}"))
        };
    }
    let handle = OwnedHandle(handle);
    if unsafe { WaitForSingleObject(handle.0, 0) } != 258 {
        return Ok(None);
    }
    let observed = process_snapshot(handle.0, record.pid)?;
    if observed.created != record.created || !same_path(&observed.executable, &record.executable) {
        return Ok(None);
    }
    Ok(Some(handle))
}
fn job_path(root: &Path, label: &str) -> Result<PathBuf> {
    if label.is_empty()
        || label.len() > 96
        || !label
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'.' | b'-' | b'_'))
    {
        return Err("invalid managed job label".into());
    }
    Ok(root.join("runtime-jobs").join(format!("{label}.json")))
}
fn record(path: &Path) -> Result<Option<ProcessRecord>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if !meta.is_file() || meta.file_attributes() & REPARSE != 0 || meta.len() > 8192 {
        return Err("unsafe managed process record".into());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|e| e.to_string())?
        .take(8193)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let record: ProcessRecord = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if record.schema != "bez.windows.process.v1"
        || record.pid == 0
        || record.created == 0
        || !record.executable.is_absolute()
    {
        return Err("invalid managed process identity".into());
    }
    Ok(Some(record))
}
fn lock_job(path: &Path) -> Result<File> {
    let lock = path.with_extension("lock");
    if lock.exists() {
        reject_reparse(&lock)?;
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(lock)
        .map_err(|e| format!("managed job is busy: {e}"))
}
/// Read-only snapshot for an operator-facing recommendation, never termination authority.
pub enum UpdaterJobReadback {
    Absent,
    Current,
    DifferentOwned,
    Unverified,
}

pub fn inspect_installed_updater(root: &Path, current: &Path) -> Result<UpdaterJobReadback> {
    let path = job_path(root, "com.bezrabotnyi.bez-auto-update")?;
    let Some(record) = record(&path)? else {
        return Ok(UpdaterJobReadback::Absent);
    };
    if process(&record, false)?.is_none() {
        return Ok(UpdaterJobReadback::Unverified);
    }
    let expected = current.canonicalize().map_err(|error| error.to_string())?;
    if same_path(&record.executable, &expected) {
        Ok(UpdaterJobReadback::Current)
    } else {
        Ok(UpdaterJobReadback::DifferentOwned)
    }
}

pub fn job_running(root: &Path, label: &str) -> Result<Option<u32>> {
    let Some(record) = record(&job_path(root, label)?)? else {
        return Ok(None);
    };
    Ok(process(&record, false)?.map(|_| record.pid))
}
pub fn job_uses_executable(root: &Path, label: &str, executable: &Path) -> Result<bool> {
    let Some(record) = record(&job_path(root, label)?)? else {
        return Ok(false);
    };
    Ok(process(&record, false)?.is_some()
        && same_path(
            &record.executable,
            &executable.canonicalize().map_err(|e| e.to_string())?,
        ))
}
pub fn process_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let h = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
    if h.is_null() {
        return false;
    }
    let h = OwnedHandle(h);
    unsafe { WaitForSingleObject(h.0, 0) == 258 }
}
pub fn tcp_listeners_owned(pid: u32, ports: &[u16]) -> Result<bool> {
    let mut needed = 0;
    unsafe {
        GetExtendedTcpTable(ptr::null_mut(), &mut needed, 0, 2, 5, 0);
    }
    if needed < 4 || needed > 16 * 1024 * 1024 {
        return Err("invalid Windows TCP ownership table".into());
    }
    let mut buffer = vec![0u32; (needed as usize + 3) / 4];
    let code = unsafe { GetExtendedTcpTable(buffer.as_mut_ptr().cast(), &mut needed, 0, 2, 5, 0) };
    if code != 0 {
        return Err(format!("read TCP ownership: {code}"));
    }
    let count = buffer[0] as usize;
    if count > (needed as usize - 4) / std::mem::size_of::<TcpRow>() {
        return Err("invalid Windows TCP row count".into());
    }
    let rows =
        unsafe { std::slice::from_raw_parts(buffer.as_ptr().add(1).cast::<TcpRow>(), count) };
    Ok(ports.iter().all(|port| {
        rows.iter().any(|row| {
            row.pid == pid
                && row.state == 2
                && row.local_address.to_ne_bytes() == [127, 0, 0, 1]
                && u16::from_be(row.local_port as u16) == *port
        })
    }))
}
/// Verify that the observed engine is still the actual child of our recorded
/// supervisor. A state JSON or a matching process name is not sufficient.
pub fn managed_child(root: &Path, label: &str, pid: u32, executable: &Path) -> Result<bool> {
    let Some(parent) = record(&job_path(root, label)?)? else {
        return Ok(false);
    };
    if pid == 0 || process(&parent, false)?.is_none() {
        return Ok(false);
    }
    let handle = unsafe { OpenProcess(QUERY | SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return Ok(false);
    }
    let handle = OwnedHandle(handle);
    if unsafe { WaitForSingleObject(handle.0, 0) } != 258 {
        return Ok(false);
    }
    let child = process_snapshot(handle.0, pid)?;
    if child.created < parent.created
        || !same_path(
            &child.executable,
            &executable.canonicalize().map_err(|e| e.to_string())?,
        )
    {
        return Ok(false);
    }
    let snapshot = unsafe { CreateToolhelp32Snapshot(2, 0) };
    if snapshot as isize == -1 {
        return Err(failure("inspect process tree"));
    }
    let snapshot = OwnedHandle(snapshot);
    let mut entry: ProcessEntry = unsafe { std::mem::zeroed() };
    entry.size = std::mem::size_of::<ProcessEntry>() as u32;
    let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) } != 0;
    while more {
        if entry.pid == pid {
            return Ok(entry.parent == parent.pid && process(&parent, false)?.is_some());
        }
        more = unsafe { Process32NextW(snapshot.0, &mut entry) } != 0;
    }
    Ok(false)
}
fn isolate_inherited_standard_handles() -> Result<()> {
    // Rust creates inheritable duplicates for explicitly requested Stdio. An
    // already inherited installer pipe is a different handle: leaving it
    // inheritable also passes that unused pipe to every long-lived job, so the
    // installer's output reader never reaches EOF after this command exits.
    // Keep the original handles and current I/O intact; only remove inheritance.
    for kind in [-10i32, -11, -12] {
        let handle = unsafe { GetStdHandle(kind as u32) };
        if !handle.is_null()
            && handle as isize != -1
            && unsafe { SetHandleInformation(handle, 1, 0) } == 0
        {
            return Err(failure("isolate managed job standard handles"));
        }
    }
    Ok(())
}

fn inheritable_duplicate(handle: Handle) -> Result<OwnedHandle> {
    let process = unsafe { GetCurrentProcess() };
    let mut duplicate = ptr::null_mut();
    if unsafe { DuplicateHandle(process, handle, process, &mut duplicate, 0, 1, 2) } == 0 {
        return Err(failure("duplicate managed job I/O handle"));
    }
    Ok(OwnedHandle(duplicate))
}

struct ProcessAttributes<'a>(Vec<u128>, std::marker::PhantomData<&'a mut [Handle; 3]>);
impl<'a> ProcessAttributes<'a> {
    fn for_handles(handles: &'a mut [Handle; 3]) -> Result<Self> {
        let mut bytes = 0;
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut bytes) };
        if bytes == 0 || bytes > 65_536 {
            return Err("invalid managed process attribute size".into());
        }
        // HeapAlloc's Windows 64-bit alignment is 16. The backing allocation
        // stays in place until after CreateProcessW and attribute cleanup.
        let mut storage = vec![0u128; (bytes + 15) / 16];
        if unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 1, 0, &mut bytes)
        } == 0
        {
            return Err(failure("initialize managed process attributes"));
        }
        let mut list = Self(storage, std::marker::PhantomData);
        // PROC_THREAD_ATTRIBUTE_HANDLE_LIST excludes every unrelated inherited
        // handle, including outer installer pipe aliases that are not STD_*.
        if unsafe {
            UpdateProcThreadAttribute(
                list.0.as_mut_ptr().cast(),
                0,
                0x0002_0002,
                handles.as_mut_ptr().cast(),
                std::mem::size_of_val(handles),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(failure("restrict managed process inherited handles"));
        }
        Ok(list)
    }
}
impl Drop for ProcessAttributes<'_> {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) };
    }
}

fn environment_name_order(first: &[u16], second: &[u16]) -> std::cmp::Ordering {
    // Both names have already been bounded by managed_environment. Windows
    // environment keys use ordinal, case-insensitive ordering, not a locale.
    match unsafe {
        CompareStringOrdinal(
            first.as_ptr(),
            first.len() as i32,
            second.as_ptr(),
            second.len() as i32,
            1,
        )
    } {
        1 => std::cmp::Ordering::Less,
        2 => std::cmp::Ordering::Equal,
        3 => std::cmp::Ordering::Greater,
        _ => unreachable!("bounded environment names are valid ordinal strings"),
    }
}

fn managed_environment(root: &Path, overrides: &[(String, String)]) -> Result<Vec<u16>> {
    let mut entries: Vec<(Vec<u16>, Vec<u16>)> = Vec::new();
    let additions = overrides
        .iter()
        .map(|(key, value)| {
            if key.is_empty() || key.contains('=') {
                return Err("invalid managed environment name".into());
            }
            Ok((OsString::from(key), OsString::from(value)))
        })
        .collect::<Result<Vec<_>>>()?;
    for (key, value) in std::env::vars_os().chain(additions).chain([
        (
            OsString::from("BEZ_DESKTOP_STATE_DIR"),
            root.as_os_str().to_owned(),
        ),
        (OsString::from("BEZ_HOME"), root.as_os_str().to_owned()),
    ]) {
        let mut key = wide(&key)?;
        key.pop();
        let mut value = wide(&value)?;
        value.pop();
        if key.is_empty() || key.len() > 32_767 || value.len() > 32_767 {
            return Err("invalid managed environment entry size".into());
        }
        if let Some(entry) = entries
            .iter_mut()
            .find(|entry| environment_name_order(&entry.0, &key).is_eq())
        {
            *entry = (key, value);
        } else {
            entries.push((key, value));
        }
    }
    entries.sort_unstable_by(|first, second| environment_name_order(&first.0, &second.0));
    let mut block = Vec::new();
    for (key, value) in entries {
        block.extend(key);
        block.push(b'=' as u16);
        block.extend(value);
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

fn spawn_managed_process(
    executable: &Path,
    args: &[String],
    root: &Path,
    environment: &[(String, String)],
    stdout: &File,
    stderr: &File,
) -> Result<(OwnedHandle, u32)> {
    use std::os::windows::io::AsRawHandle;
    let application = wide(executable.as_os_str())?;
    // The executable path is passed separately and may contain Unicode. Windows
    // filenames cannot contain a quote; reject one rather than reinterpret it.
    if application.contains(&(b'"' as u16)) {
        return Err("invalid managed executable name".into());
    }
    let mut command_line = vec![b'"' as u16];
    command_line.extend_from_slice(&application[..application.len() - 1]);
    command_line.push(b'"' as u16);
    for argument in args {
        command_line.push(b' ' as u16);
        command_line.extend(quote_argument(argument)?.encode_utf16());
    }
    command_line.push(0);
    if command_line.len() > 32_767 {
        return Err("managed Windows command line is too long".into());
    }
    let directory = wide(root.as_os_str())?;
    let mut environment = managed_environment(root, environment)?;
    let stdin = File::open("NUL").map_err(|error| error.to_string())?;
    let stdin = inheritable_duplicate(stdin.as_raw_handle())?;
    let stdout = inheritable_duplicate(stdout.as_raw_handle())?;
    let stderr = inheritable_duplicate(stderr.as_raw_handle())?;
    let mut handles = [stdin.0, stdout.0, stderr.0];
    let mut attributes = ProcessAttributes::for_handles(&mut handles)?;
    let mut startup: StartupInfoEx = unsafe { std::mem::zeroed() };
    startup.startup.size = std::mem::size_of::<StartupInfoEx>() as u32;
    startup.startup.flags = 0x100; // STARTF_USESTDHANDLES
    startup.startup.stdin = stdin.0;
    startup.startup.stdout = stdout.0;
    startup.startup.stderr = stderr.0;
    startup.attributes = attributes.0.as_mut_ptr().cast();
    let mut information: ProcessInformation = unsafe { std::mem::zeroed() };
    // Rust's stable Command API cannot supply an explicit handle list. Keep the
    // narrow native boundary here instead of changing every parent pipe handle.
    if unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            1,
            CREATE_NO_WINDOW | 0x200 | 0x400 | 0x0008_0000,
            environment.as_mut_ptr().cast(),
            directory.as_ptr(),
            &mut startup.startup,
            &mut information,
        )
    } == 0
    {
        return Err(failure("start isolated managed process"));
    }
    let _thread = OwnedHandle(information.thread);
    Ok((OwnedHandle(information.process), information.pid))
}

fn secure_updater_launch_directory(root: &Path) -> Result<PathBuf> {
    secure_updater_proof_directory(super::updater_spawn_receipt::launch_directory(root))
}

fn secure_updater_proof_directory(directory: PathBuf) -> Result<PathBuf> {
    match fs::create_dir(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.to_string()),
    }
    let metadata = fs::symlink_metadata(&directory).map_err(|error| error.to_string())?;
    super::updater_spawn_receipt::validate_launch_directory(
        metadata.is_dir(),
        metadata.file_attributes() & REPARSE != 0,
    )?;
    secure_path(&directory, true)?;
    Ok(directory)
}

pub fn start_job(
    root: &Path,
    label: &str,
    executable: &Path,
    args: &[String],
    environment: &[(String, String)],
) -> Result<u32> {
    start_job_inner(root, label, executable, args, environment, None)
}

/// Record a pending claim only after this watcher's verified child success.
/// The result grants no authority to stop or start anything.
pub fn claim_installed_updater_successor(
    root: &Path,
    runtime_root: &Path,
    launched_worker: &Path,
    floor: u64,
) -> Result<Option<u64>> {
    use super::updater_handoff_receipt::{plan_claim, Claim, Pending};
    use super::updater_spawn_receipt::{
        launch_directory, successor_generation, validate_launch_directory, SuccessorEvidence,
    };
    use crate::runtime_update::{
        artifact_path, hash_bytes, verify_bundle, with_committed_transition,
    };

    let job = job_path(root, "com.bezrabotnyi.bez-auto-update")?;
    let _job_lock = lock_job(&job)?;
    let Some(registered) = record(&job)? else {
        return Ok(None);
    };
    let actor = process_snapshot(unsafe { GetCurrentProcess() }, std::process::id())?;
    let matches_actor = |receipt: &ProcessRecord| {
        receipt.schema == actor.schema
            && receipt.pid == actor.pid
            && receipt.created == actor.created
            && same_path(&receipt.executable, &actor.executable)
    };
    if !matches_actor(&registered) || !same_path(launched_worker, &actor.executable) {
        return Ok(None);
    }
    let directory = launch_directory(root);
    let metadata = match fs::symlink_metadata(&directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    validate_launch_directory(metadata.is_dir(), metadata.file_attributes() & REPARSE != 0)?;
    let path = directory.join(format!("{}.updater-launch.json", actor.created));
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    if !metadata.is_file() || metadata.file_attributes() & REPARSE != 0 || metadata.len() > 8192 {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|error| error.to_string())?
        .take(8193)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > 8192 {
        return Ok(None);
    }
    let Ok(receipt) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Ok(None);
    };
    let Ok(launch_actor) = serde_json::from_value::<ProcessRecord>(receipt["process"].clone())
    else {
        return Ok(None);
    };
    let matches_path = |key: &str, path: &Path| {
        receipt[key]
            .as_str()
            .is_some_and(|value| same_path(Path::new(value), path))
    };
    let app = root.canonicalize().map_err(|error| error.to_string())?;
    let runtime = runtime_root
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let sid = user_sid()?;
    let scope_matches = receipt["schema"] == "bez.windows.updater-launch.v1"
        && receipt["role"] == "updater-watcher"
        && receipt["ownerSid"] == sid
        && matches_path("appRoot", &app)
        && matches_path("runtimeRoot", &runtime);
    if !scope_matches || !matches_actor(&launch_actor) {
        return Ok(None);
    }
    Ok(
        with_committed_transition(&runtime, floor, None, |transition| {
            let Some(prior) = transition.previous_slot.as_ref() else {
                return Ok(None);
            };
            let prior = runtime
                .join(prior)
                .canonicalize()
                .map_err(|error| error.to_string())?;
            let manifest = verify_bundle(&prior)?;
            let manifest_sha256 =
                hash_bytes(&serde_json::to_vec(&manifest).map_err(|error| error.to_string())?);
            let prior_matches = matches_path("slot", &prior)
                && receipt["sourceCommit"] == manifest.source_commit
                && receipt["manifestSha256"] == manifest_sha256
                && manifest
                    .artifacts
                    .get("bez")
                    .is_some_and(|image| receipt["imageSha256"] == image.sha256)
                && transition.previous_manifest_sha256.as_deref() == Some(manifest_sha256.as_str());
            let latest_actor_matches = record(&job)?.as_ref().is_some_and(matches_actor);
            let Some(generation) = successor_generation(
                floor,
                SuccessorEvidence {
                    actor_matches: latest_actor_matches,
                    receipt_scope_matches: scope_matches,
                    transaction_prior_matches: prior_matches,
                    launched_worker_matches_prior: same_path(
                        launched_worker,
                        &artifact_path(&prior, "bez"),
                    ),
                    current_verified: true,
                    generation: transition.generation,
                },
            ) else {
                return Ok(None);
            };
            let claim = Claim {
                role: "updater-watcher".into(),
                owner_sid: sid,
                app_root: app,
                runtime_root: runtime.clone(),
                generation,
                transaction_id: transition.transaction_id,
                prior_slot: prior,
                prior_manifest_sha256: manifest_sha256,
                candidate_slot: runtime.join(transition.current_slot),
                candidate_manifest_sha256: transition.current_manifest_sha256,
                old_pid: actor.pid,
                old_created: actor.created,
            };
            let path = secure_updater_proof_directory(app_handoff_path(root))?.join("pending.json");
            let existing: Option<Pending> = match fs::symlink_metadata(&path) {
                Ok(info) => {
                    if !info.is_file() || info.len() > 8192 || info.file_attributes() & REPARSE != 0
                    {
                        return Err("unsafe updater handoff checkpoint".into());
                    }
                    let mut raw = Vec::new();
                    File::open(&path)
                        .map_err(|error| error.to_string())?
                        .take(8193)
                        .read_to_end(&mut raw)
                        .map_err(|error| error.to_string())?;
                    if raw.len() > 8192 {
                        return Err("oversized updater handoff checkpoint".into());
                    }
                    Some(
                        serde_json::from_slice(&raw)
                            .map_err(|_| "invalid updater handoff checkpoint")?,
                    )
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.to_string()),
            };
            if let Some(pending) = plan_claim(existing.as_ref(), claim)? {
                let bytes = serde_json::to_vec(&pending).map_err(|error| error.to_string())?;
                if bytes.len() > 8192 {
                    return Err("oversized pending updater handoff".into());
                }
                atomic_write(&path, &bytes)?;
            }
            Ok(Some(generation))
        })?
        .flatten(),
    )
}

fn app_handoff_path(root: &Path) -> PathBuf {
    root.join("runtime-updater-handoff")
}

/// Start the fixed updater role from the fully verified installed slot.
/// Existing managed processes are never assigned a retrospective receipt.
pub fn start_installed_updater(
    root: &Path,
    runtime_root: &Path,
    environment: &[(String, String)],
) -> Result<u32> {
    use crate::runtime_update::{artifact_path, current_directory, hash_bytes, verify_bundle};

    let slot = current_directory(runtime_root)?.ok_or("no installed updater runtime")?;
    let manifest = verify_bundle(&slot)?;
    let image = manifest
        .artifacts
        .get("bez")
        .ok_or("installed updater artifact missing")?;
    let manifest_sha256 = hash_bytes(&serde_json::to_vec(&manifest).map_err(|e| e.to_string())?);
    let executable = artifact_path(&slot, "bez");
    let proof = serde_json::json!({
        "schema": "bez.windows.updater-launch.v1",
        "role": "updater-watcher",
        "ownerSid": user_sid()?,
        "appRoot": root.canonicalize().map_err(|e| e.to_string())?,
        "runtimeRoot": runtime_root.canonicalize().map_err(|e| e.to_string())?,
        "slot": slot.canonicalize().map_err(|e| e.to_string())?,
        "sourceCommit": manifest.source_commit,
        "manifestSha256": manifest_sha256,
        "imageSha256": image.sha256,
    });
    start_job_inner(
        root,
        "com.bezrabotnyi.bez-auto-update",
        &executable,
        &["auto-update".into(), "watch".into()],
        environment,
        Some(proof),
    )
}

fn start_job_inner(
    root: &Path,
    label: &str,
    executable: &Path,
    args: &[String],
    environment: &[(String, String)],
    updater_proof: Option<serde_json::Value>,
) -> Result<u32> {
    let path = job_path(root, label)?;
    secure_directory(root)?;
    secure_directory(path.parent().ok_or("job directory missing")?)?;
    let _lock = lock_job(&path)?;
    let executable = executable.canonicalize().map_err(|e| e.to_string())?;
    reject_reparse(&executable)?;
    if !executable.is_file() {
        return Err("managed executable is not a file".into());
    }
    if let Some(record) = record(&path)? {
        if process(&record, false)?.is_some() {
            if !same_path(&record.executable, &executable) {
                return Err("managed job still runs another release".into());
            }
            return Ok(record.pid);
        }
    }
    let log_path = path.with_extension("stdout.log");
    let error_path = path.with_extension("stderr.log");
    for path in [&log_path, &error_path] {
        if path.exists() {
            reject_reparse(path)?;
        }
    }
    let stdout = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| e.to_string())?;
    let stderr = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&error_path)
        .map_err(|e| e.to_string())?;
    isolate_inherited_standard_handles()?;
    let (child, pid) =
        spawn_managed_process(&executable, args, root, environment, &stdout, &stderr)?;
    let result = (|| {
        let record = process_snapshot(child.0, pid)?;
        let job_bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
        if let Some(mut proof) = updater_proof {
            // Validate the newly observed image before creating evidence.
            if !same_path(&record.executable, &executable) {
                return Err("new managed updater image did not match".into());
            }
            let runtime = Path::new(
                proof["runtimeRoot"]
                    .as_str()
                    .ok_or("missing updater runtime identity")?,
            );
            let slot = crate::runtime_update::current_directory(runtime)?
                .ok_or("installed updater slot disappeared")?;
            if !same_path(
                &slot.canonicalize().map_err(|e| e.to_string())?,
                Path::new(
                    proof["slot"]
                        .as_str()
                        .ok_or("missing verified updater slot")?,
                ),
            ) {
                return Err("installed updater slot changed during launch".into());
            }
            let verified = crate::runtime_update::verify_bundle(&slot)?;
            let digest = crate::runtime_update::hash_bytes(
                &serde_json::to_vec(&verified).map_err(|e| e.to_string())?,
            );
            if proof["manifestSha256"].as_str() != Some(digest.as_str()) {
                return Err("installed updater manifest changed during launch".into());
            }
            proof["process"] = serde_json::to_value(&record).map_err(|e| e.to_string())?;
            let receipt = secure_updater_launch_directory(root)?
                .join(format!("{}.updater-launch.json", record.created));
            match fs::symlink_metadata(&receipt) {
                Ok(_) => return Err("managed updater launch receipt already exists".into()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.to_string()),
            }
            let bytes = serde_json::to_vec(&proof).map_err(|e| e.to_string())?;
            super::updater_spawn_receipt::publish_new(
                || atomic_write(&path, &job_bytes),
                || atomic_write(&receipt, &bytes),
                || {
                    let _ = fs::remove_file(&path);
                },
            )?;
        } else {
            atomic_write(&path, &job_bytes)?;
        }
        Ok(record.pid)
    })();
    if result.is_err() {
        unsafe {
            TerminateProcess(child.0, 1);
            WaitForSingleObject(child.0, 5000);
        }
    }
    result
}
pub fn stop_job(root: &Path, label: &str) -> Result<()> {
    let path = job_path(root, label)?;
    if !path.exists() {
        return Ok(());
    }
    let _lock = lock_job(&path)?;
    if let Some(record) = record(&path)? {
        if let Some(handle) = process(&record, true)? {
            if unsafe { TerminateProcess(handle.0, 0) } == 0 {
                return Err(failure("stop managed job"));
            }
            if unsafe { WaitForSingleObject(handle.0, 5000) } != 0 {
                return Err("managed job did not stop".into());
            }
        }
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    const CAPTURE_FIXTURE: &str = "adapters::windows_native::tests::managed_job_child_fixture";
    const CAPTURE_JOB: &str = "owned-captured-launcher-fixture";
    const QUOTED_ARGUMENT: &str = "not-this-fixture: пробел \"quoted\" trailing\\";

    fn fixture_arguments() -> Vec<String> {
        [
            "--exact",
            CAPTURE_FIXTURE,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
            "--skip",
            QUOTED_ARGUMENT,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    #[test]
    #[ignore = "owned subprocess entrypoint, executed by the managed-job regression"]
    fn managed_job_child_fixture() {
        let root = PathBuf::from(std::env::var_os("BEZ_TEST_JOB_ROOT").unwrap());
        match std::env::var("BEZ_TEST_JOB_MODE").unwrap().as_str() {
            "worker" => {
                assert_eq!(std::env::current_dir().unwrap(), root);
                assert_eq!(PathBuf::from(std::env::var_os("BEZ_HOME").unwrap()), root);
                assert_eq!(
                    PathBuf::from(std::env::var_os("BEZ_DESKTOP_STATE_DIR").unwrap()),
                    root
                );
                assert_eq!(std::env::var("BEZ_TEST_CASE").unwrap(), QUOTED_ARGUMENT);
                assert_eq!(
                    std::env::vars_os()
                        .filter(|(key, _)| key
                            .to_string_lossy()
                            .eq_ignore_ascii_case("BEZ_TEST_CASE"))
                        .count(),
                    1
                );
                assert!(std::env::args().any(|arg| arg == QUOTED_ARGUMENT));
                assert_eq!(std::io::stdin().read(&mut [0u8; 1]).unwrap(), 0);
                println!("managed-worker-log");
                eprintln!("managed-worker-error-log");
                fs::write(root.join("worker-ready"), b"exact worker fixture").unwrap();
                // The parent normally stops the identity-bound job immediately;
                // this fallback also bounds a failed test's lifetime.
                thread::sleep(Duration::from_secs(20));
            }
            "echo" => {
                println!("explicit-inherited-stdout");
                eprintln!("explicit-inherited-stderr");
            }
            mode @ ("launcher" | "launcher-extra-aliases") => {
                let handles = [-10i32, -11, -12].map(|kind| unsafe {
                    let handle = GetStdHandle(kind as u32);
                    assert!(!handle.is_null() && handle as isize != -1);
                    // Model the inheritable standard handles supplied by the
                    // real PowerShell installer without changing our parent.
                    assert_ne!(SetHandleInformation(handle, 1, 1), 0);
                    handle
                });
                // Nested capture can leave additional inheritable aliases to
                // the outer installer's pipes. They are intentionally NOT any
                // GetStdHandle value and must remain usable by this launcher.
                let aliases = if mode == "launcher-extra-aliases" {
                    handles[1..]
                        .iter()
                        .map(|&handle| inheritable_duplicate(handle).unwrap())
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                for alias in &aliases {
                    assert!(!handles.contains(&alias.0));
                }
                start_job(
                    &root,
                    CAPTURE_JOB,
                    &std::env::current_exe().unwrap(),
                    &fixture_arguments(),
                    &[
                        ("BEZ_TEST_JOB_MODE".into(), "worker".into()),
                        ("Bez_Test_Case".into(), "superseded".into()),
                        ("BEZ_TEST_CASE".into(), QUOTED_ARGUMENT.into()),
                    ],
                )
                .unwrap();
                for (kind, expected) in [-10i32, -11, -12].into_iter().zip(handles) {
                    let actual = unsafe { GetStdHandle(kind as u32) };
                    assert_eq!(actual, expected, "standard handle value changed");
                    let mut flags = 0;
                    assert_ne!(unsafe { GetHandleInformation(actual, &mut flags) }, 0);
                    assert_eq!(flags & 1, 0, "installer handle remained inheritable");
                }
                for alias in &aliases {
                    let mut flags = 0;
                    assert_ne!(unsafe { GetHandleInformation(alias.0, &mut flags) }, 0);
                    assert_eq!(flags & 1, 1, "unrelated launcher handle was changed");
                }
                let echo = Command::new(std::env::current_exe().unwrap())
                    .args(fixture_arguments())
                    .env("BEZ_TEST_JOB_MODE", "echo")
                    .stdin(Stdio::null())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit())
                    .status()
                    .unwrap();
                assert!(echo.success(), "explicit Stdio inheritance stopped working");
                println!("managed-launcher-complete");
            }
            other => panic!("unexpected owned fixture mode: {other}"),
        }
    }

    #[test]
    fn managed_job_outlives_launcher_without_retaining_captured_pipes() {
        assert_managed_job_releases_capture("launcher");
    }

    #[test]
    fn managed_job_outlives_launcher_without_retaining_unrelated_pipe_aliases() {
        assert_managed_job_releases_capture("launcher-extra-aliases");
    }

    fn assert_managed_job_releases_capture(mode: &str) {
        let root = std::env::temp_dir().join(format!(
            "bez managed capture Юникод-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let mut launcher = Command::new(std::env::current_exe().unwrap())
            .args(fixture_arguments())
            .env("BEZ_TEST_JOB_ROOT", &root)
            .env("BEZ_TEST_JOB_MODE", mode)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (sender, receiver) = mpsc::channel();
        let stdout = launcher.stdout.take().unwrap();
        let stderr = launcher.stderr.take().unwrap();
        let readers = [
            ("stdout", Box::new(stdout) as Box<dyn Read + Send>),
            ("stderr", Box::new(stderr) as Box<dyn Read + Send>),
        ]
        .into_iter()
        .map(|(name, stream)| {
            let sender = sender.clone();
            thread::spawn(move || {
                let mut bytes = vec![];
                let result = stream.take(65_537).read_to_end(&mut bytes);
                let _ = sender.send((name, result, bytes));
            })
        })
        .collect::<Vec<_>>();
        drop(sender);
        let result = (|| -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(7);
            loop {
                if let Some(status) = launcher.try_wait().map_err(|e| e.to_string())? {
                    if !status.success() {
                        return Err(format!("owned launcher failed: {status}"));
                    }
                    break;
                }
                if Instant::now() >= deadline {
                    return Err("owned launcher exceeded its deadline".into());
                }
                thread::sleep(Duration::from_millis(20));
            }
            let mut stdout = String::new();
            let mut stderr = String::new();
            for _ in 0..2 {
                let (name, read, bytes) = receiver
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .map_err(|_| "live managed job retained a launcher output pipe".to_owned())?;
                read.map_err(|e| e.to_string())?;
                if bytes.len() > 65_536 {
                    return Err("owned fixture output exceeded its bound".into());
                }
                let text = String::from_utf8(bytes).map_err(|e| e.to_string())?;
                if name == "stdout" {
                    stdout = text;
                } else {
                    stderr = text;
                }
            }
            if !stdout.contains("managed-launcher-complete")
                || !stdout.contains("explicit-inherited-stdout")
                || !stderr.contains("explicit-inherited-stderr")
            {
                return Err(format!(
                    "fixture entrypoint or explicit I/O failed: {stdout}; {stderr}"
                ));
            }
            loop {
                if job_running(&root, CAPTURE_JOB)?.is_none() {
                    return Err("managed worker did not survive successful launcher exit".into());
                }
                if fs::read(root.join("worker-ready")).ok().as_deref()
                    == Some(b"exact worker fixture")
                {
                    let job = job_path(&root, CAPTURE_JOB)?;
                    if !fs::read_to_string(job.with_extension("stdout.log"))
                        .map_err(|error| error.to_string())?
                        .contains("managed-worker-log")
                        || !fs::read_to_string(job.with_extension("stderr.log"))
                            .map_err(|error| error.to_string())?
                            .contains("managed-worker-error-log")
                    {
                        return Err("managed worker lost its explicitly allowed log handles".into());
                    }
                    break;
                }
                if Instant::now() >= deadline {
                    return Err("exact managed worker did not execute".into());
                }
                thread::sleep(Duration::from_millis(20));
            }
            Ok(())
        })();
        // Clean up before reporting a regression, using the existing creation-
        // time/executable admission instead of terminating a process by PID.
        let cleanup = stop_job(&root, CAPTURE_JOB);
        if launcher.try_wait().unwrap().is_none() {
            let _ = launcher.kill();
        }
        let until = Instant::now() + Duration::from_secs(5);
        while (launcher.try_wait().unwrap().is_none() || readers.iter().any(|r| !r.is_finished()))
            && Instant::now() < until
        {
            thread::sleep(Duration::from_millis(20));
        }
        let drained = readers.iter().all(|r| r.is_finished());
        for reader in readers {
            if reader.is_finished() {
                reader.join().unwrap();
            }
        }
        cleanup.unwrap();
        fs::remove_dir_all(root).unwrap();
        assert!(drained, "owned fixture pipes did not close after cleanup");
        result.unwrap();
    }

    #[test]
    fn process_identity_requires_time_and_executable_not_only_pid() {
        assert!(same_path(
            Path::new(r"\\?\C:\Users\Me\Bez.exe"),
            Path::new(r"c:\users\me\bez.exe")
        ));
        assert!(!same_path(
            Path::new(r"C:\Bez\bez.exe"),
            Path::new(r"C:\Other\bez.exe")
        ));
        assert!(job_path(Path::new(r"C:\Bez"), "../other").is_err());
    }
    #[test]
    fn secure_random_is_not_constant() {
        let mut first = [0; 32];
        let mut second = [0; 32];
        random_bytes(&mut first).unwrap();
        random_bytes(&mut second).unwrap();
        assert_ne!(first, second);
        assert_ne!(first, [0; 32]);
    }
}

mod updater_pipe;

mod updater_role_admission;

// Leave disabled until the native fresh-release recovery suite witnesses the
// complete two-process ownership transfer. No environment toggle can enable it.
#[cfg(not(feature = "fresh-updater-disposable-test"))]
pub const FRESH_UPDATER_HANDOFF_ENABLED: bool = false;
#[cfg(feature = "fresh-updater-disposable-test")]
pub const FRESH_UPDATER_HANDOFF_ENABLED: bool = true;

pub fn verify_disposable_updater_root(root: &Path, runtime: &Path) -> Result<()> {
    // The test feature exists only in Windows debug builds and still cannot
    // operate on the user's actual installation or outside the hosted fixture.
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
        || std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted")
    {
        return Err("fresh updater acceptance requires a hosted fixture".into());
    }
    reject_reparse(root)?;
    reject_reparse(runtime)?;
    let temp = std::env::temp_dir().canonicalize().map_err(|e| e.to_string())?;
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let runtime = runtime.canonicalize().map_err(|e| e.to_string())?;
    let scratch = root.parent().ok_or("missing fresh updater scratch root")?;
    let scope = scratch.file_name().and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("bez-native-update-"))
        .ok_or("invalid fresh updater scratch scope")?;
    if scratch.parent().is_none_or(|parent| !same_path(parent, &temp))
        || root.file_name().and_then(|n| n.to_str()) != Some("installed Тест client")
        || !same_path(&runtime, &root.join("runtime"))
        || scope.len() != 32
        || !scope.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err("fresh updater acceptance root is not the disposable installation".into());
    }
    Ok(())
}

pub fn updater_candidate_startup_gate(root: &Path, runtime: &Path) -> Result<()> {
    if !FRESH_UPDATER_HANDOFF_ENABLED {
        return Ok(());
    }
    verify_disposable_updater_root(root, runtime)?;
    updater_role_admission::candidate_startup_from_environment(root, runtime)
}

pub fn try_updater_successor_handoff(root: &Path, runtime: &Path, generation: u64) -> Result<bool> {
    if !FRESH_UPDATER_HANDOFF_ENABLED {
        return Ok(false);
    }
    verify_disposable_updater_root(root, runtime)?;
    updater_role_admission::start_and_admit_successor(root, runtime, generation)
}
