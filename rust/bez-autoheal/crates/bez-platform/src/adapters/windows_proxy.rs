//! Per-user WinINet proxy settings. Reads include automatic proxy flags so
//! enabling BezVPN cannot silently leave PAC/autodetection bypassing its proxy.
pub use super::proxy_ownership::{
    restore_owned_native_proxy as restore_owned, NativeProxySettings as Settings,
};
use std::{ffi::c_void, ptr};

#[repr(C)]
union OptionValue {
    number: u32,
    string: *mut u16,
    time: [u32; 2],
}
#[repr(C)]
struct OptionEntry {
    kind: u32,
    value: OptionValue,
}
#[repr(C)]
struct OptionList {
    size: u32,
    connection: *mut u16,
    count: u32,
    error: u32,
    options: *mut OptionEntry,
}
#[link(name = "wininet")]
unsafe extern "system" {
    fn InternetQueryOptionW(
        internet: *mut c_void,
        option: u32,
        buffer: *mut c_void,
        bytes: *mut u32,
    ) -> i32;
    fn InternetSetOptionW(
        internet: *mut c_void,
        option: u32,
        buffer: *mut c_void,
        bytes: u32,
    ) -> i32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalFree(memory: *mut c_void) -> *mut c_void;
}
fn wide(text: &str) -> Result<Vec<u16>, String> {
    if text.contains('\0') || text.len() > 32768 {
        return Err("invalid Windows proxy setting".into());
    }
    Ok(text.encode_utf16().chain(Some(0)).collect())
}
unsafe fn read_string(pointer: *mut u16) -> Result<String, String> {
    if pointer.is_null() {
        return Ok(String::new());
    }
    let mut len = 0;
    while len < 32768 && *pointer.add(len) != 0 {
        len += 1;
    }
    let result = if len == 32768 {
        Err("Windows proxy setting exceeds limit".into())
    } else {
        String::from_utf16(std::slice::from_raw_parts(pointer, len)).map_err(|e| e.to_string())
    };
    GlobalFree(pointer.cast());
    result
}
/// Reads what is set now. The page lives for days, and Windows would answer it
/// from the memory of that process although another one has changed the proxy.
pub fn read() -> Result<Settings, String> {
    unsafe {
        InternetSetOptionW(ptr::null_mut(), 37, ptr::null_mut(), 0);
    }
    let mut options = [
        OptionEntry {
            kind: 10,
            value: OptionValue { number: 0 },
        },
        OptionEntry {
            kind: 2,
            value: OptionValue {
                string: ptr::null_mut(),
            },
        },
        OptionEntry {
            kind: 3,
            value: OptionValue {
                string: ptr::null_mut(),
            },
        },
        OptionEntry {
            kind: 4,
            value: OptionValue {
                string: ptr::null_mut(),
            },
        },
    ];
    let mut list = OptionList {
        size: std::mem::size_of::<OptionList>() as u32,
        connection: ptr::null_mut(),
        count: options.len() as u32,
        error: 0,
        options: options.as_mut_ptr(),
    };
    let mut size = list.size;
    if unsafe {
        InternetQueryOptionW(
            ptr::null_mut(),
            75,
            (&mut list as *mut OptionList).cast(),
            &mut size,
        )
    } == 0
    {
        return Err(format!(
            "read Windows proxy: {}",
            std::io::Error::last_os_error()
        ));
    }
    let flags = unsafe { options[0].value.number };
    // Free every returned allocation even when an individual value is invalid.
    let server = unsafe { read_string(options[1].value.string) };
    let bypass = unsafe { read_string(options[2].value.string) };
    let auto_config_url = unsafe { read_string(options[3].value.string) };
    Ok(Settings {
        flags,
        server: server?,
        bypass: bypass?,
        auto_config_url: auto_config_url?,
    })
}
pub fn write(value: &Settings) -> Result<(), String> {
    if value.flags & !0x0f != 0 {
        return Err("invalid Windows proxy flags".into());
    }
    let (mut server, mut bypass, mut auto_url) = (
        wide(&value.server)?,
        wide(&value.bypass)?,
        wide(&value.auto_config_url)?,
    );
    let mut options = [
        OptionEntry {
            kind: 1,
            value: OptionValue {
                number: value.flags,
            },
        },
        OptionEntry {
            kind: 2,
            value: OptionValue {
                string: server.as_mut_ptr(),
            },
        },
        OptionEntry {
            kind: 3,
            value: OptionValue {
                string: bypass.as_mut_ptr(),
            },
        },
        OptionEntry {
            kind: 4,
            value: OptionValue {
                string: auto_url.as_mut_ptr(),
            },
        },
    ];
    let mut list = OptionList {
        size: std::mem::size_of::<OptionList>() as u32,
        connection: ptr::null_mut(),
        count: options.len() as u32,
        error: 0,
        options: options.as_mut_ptr(),
    };
    if unsafe {
        InternetSetOptionW(
            ptr::null_mut(),
            75,
            (&mut list as *mut OptionList).cast(),
            list.size,
        )
    } == 0
    {
        return Err(format!(
            "set Windows proxy: {}",
            std::io::Error::last_os_error()
        ));
    }
    for option in [39, 37] {
        if unsafe { InternetSetOptionW(ptr::null_mut(), option, ptr::null_mut(), 0) } == 0 {
            return Err(format!(
                "notify Windows proxy: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    if read()? != *value {
        return Err("Windows proxy readback differs from requested settings".into());
    }
    Ok(())
}
