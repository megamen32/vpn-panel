//! What a person sees of the client in Windows itself: the shortcut in the
//! Start menu and a message.
use super::windows_native::wide;
use std::ffi::{c_void, OsStr};
use std::path::Path;
use std::ptr;
use windows_sys::core::{GUID, HRESULT, PCWSTR};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::UI::Shell::ShellLink;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, SendMessageTimeoutW, HWND_BROADCAST, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND,
    SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};

type Result<T> = std::result::Result<T, String>;

pub struct Shortcut<'a> {
    pub program: &'a Path,
    pub arguments: &'a str,
    pub folder: &'a Path,
    pub icon: &'a Path,
}

const SHELL_LINK: GUID = GUID::from_u128(0x000214f9_0000_0000_c000_000000000046);
const PERSIST_FILE: GUID = GUID::from_u128(0x0000010b_0000_0000_c000_000000000046);

type This = *mut c_void;
type SetText = unsafe extern "system" fn(This, PCWSTR) -> HRESULT;
/// A method that is not called from here, only its place counts.
type Unused = usize;

#[repr(C)]
struct Unknown {
    query: unsafe extern "system" fn(This, *const GUID, *mut This) -> HRESULT,
    _add: Unused,
    release: unsafe extern "system" fn(This) -> u32,
}

/// `IShellLinkW` in the order of the Windows headers.
#[repr(C)]
struct ShellLinkMethods {
    unknown: Unknown,
    _path: Unused,
    _items: [Unused; 2],
    _description: [Unused; 2],
    _folder: Unused,
    set_folder: SetText,
    _arguments: Unused,
    set_arguments: SetText,
    _hot_key: [Unused; 2],
    _show: [Unused; 2],
    _icon: Unused,
    set_icon: unsafe extern "system" fn(This, PCWSTR, i32) -> HRESULT,
    _relative: Unused,
    _resolve: Unused,
    set_path: SetText,
}

/// `IPersistFile` in the order of the Windows headers.
#[repr(C)]
struct PersistFileMethods {
    unknown: Unknown,
    _class: Unused,
    _dirty: Unused,
    _load: Unused,
    save: unsafe extern "system" fn(This, PCWSTR, i32) -> HRESULT,
}

/// An object of the shell; it is released once.
struct Object(This);
impl Object {
    /// SAFETY: the object must have been asked for by the interface of `T`.
    unsafe fn methods<T>(&self) -> &T {
        &**self.0.cast::<*const T>()
    }
}
impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: every interface starts with the methods of `IUnknown`.
        unsafe { (self.methods::<Unknown>().release)(self.0) };
    }
}

struct Apartment(bool);
impl Apartment {
    fn enter() -> Self {
        // SAFETY: balanced below; a thread that has another kind works as well.
        Self(unsafe { CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32) } >= 0)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: this thread entered once.
            unsafe { CoUninitialize() };
        }
    }
}

fn done(code: HRESULT) -> Result<()> {
    if code >= 0 {
        return Ok(());
    }
    let error = std::io::Error::from_raw_os_error(code);
    Err(format!("the shortcut cannot be made: {error}"))
}

/// Writes the shortcut, over an older one too.
pub fn save_shortcut(shortcut: &Shortcut, place: &Path) -> Result<()> {
    let program = wide(shortcut.program.as_os_str())?;
    let arguments = wide(OsStr::new(shortcut.arguments))?;
    let folder = wide(shortcut.folder.as_os_str())?;
    let icon = wide(shortcut.icon.as_os_str())?;
    let place = wide(place.as_os_str())?;
    // Left last, after both objects.
    let _apartment = Apartment::enter();
    let mut link: This = ptr::null_mut();
    // SAFETY: the texts end with a zero and live to the end; every table of
    // methods belongs to the interface that the object was asked for by.
    unsafe {
        done(CoCreateInstance(
            &ShellLink,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &SHELL_LINK,
            &mut link,
        ))?;
        let link = Object(link);
        let set = link.methods::<ShellLinkMethods>();
        done((set.set_path)(link.0, program.as_ptr()))?;
        done((set.set_arguments)(link.0, arguments.as_ptr()))?;
        done((set.set_folder)(link.0, folder.as_ptr()))?;
        done((set.set_icon)(link.0, icon.as_ptr(), 0))?;
        let mut file: This = ptr::null_mut();
        done((set.unknown.query)(link.0, &PERSIST_FILE, &mut file))?;
        let file = Object(file);
        let save = file.methods::<PersistFileMethods>().save;
        done(save(file.0, place.as_ptr(), 1))
    }
}

/// Tells open programs that the variables of this person have changed, so a new
/// console finds the command at once.
pub fn variables_changed() {
    let what = "Environment\0".encode_utf16().collect::<Vec<_>>();
    // SAFETY: the text ends with a zero and lives longer than the call.
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            what.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            2000,
            ptr::null_mut(),
        )
    };
}

/// A message in a window of its own, for a program without a console.
pub fn tell(title: &str, text: &str) {
    let words = |text: &str| {
        text.chars()
            .filter(|letter| *letter != '\0')
            .collect::<String>()
            .encode_utf16()
            .chain([0])
            .collect::<Vec<_>>()
    };
    let (title, text) = (words(title), words(text));
    // SAFETY: both texts end with a zero and live longer than the call.
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONWARNING | MB_SETFOREGROUND,
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    // Protects: a Russian account name on an English Windows, where the older
    // object of the shell wrote "????" into the shortcut.
    #[test]
    fn a_shortcut_keeps_letters_of_any_language() {
        let folder = std::env::temp_dir().join(format!("bezvpn ярлык {}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let place = folder.join("BezVPN.lnk");
        let program = folder.join("программа.exe");
        std::fs::write(&program, "").unwrap();
        let shortcut = Shortcut {
            program: &program,
            arguments: "web",
            folder: &folder,
            icon: &folder.join("bez.ico"),
        };
        save_shortcut(&shortcut, &place).unwrap();
        save_shortcut(&shortcut, &place).unwrap();
        let bytes = std::fs::read(&place).unwrap();
        let name = "программа.exe"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        assert!(bytes.windows(name.len()).any(|part| part == name));
        std::fs::remove_dir_all(folder).unwrap();
    }
}
