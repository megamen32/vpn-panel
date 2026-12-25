//! Reading the registry: what PowerShell would tell in twenty seconds.
use super::windows_native::wide;
use std::ffi::OsStr;
use std::ptr;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ,
};

type Result<T> = std::result::Result<T, String>;

pub struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key was opened here and is closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

fn failure(what: &str, code: u32) -> String {
    let error = std::io::Error::from_raw_os_error(code as i32);
    format!("{what}: {error}")
}

/// A key of the whole computer, nothing where there is none.
pub fn machine(path: &str) -> Result<Option<Key>> {
    open(HKEY_LOCAL_MACHINE, path)
}

fn open(parent: HKEY, path: &str) -> Result<Option<Key>> {
    let name = wide(OsStr::new(path))?;
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: the name ends with a zero and the key is written on success only.
    match unsafe { RegOpenKeyExW(parent, name.as_ptr(), 0, KEY_READ, &mut key) } {
        ERROR_SUCCESS => Ok(Some(Key(key))),
        ERROR_FILE_NOT_FOUND => Ok(None),
        code => Err(failure("the registry cannot be read", code)),
    }
}

impl Key {
    pub fn child(&self, name: &str) -> Result<Option<Key>> {
        open(self.0, name)
    }

    pub fn children(&self) -> Result<Vec<String>> {
        (0..)
            .map(|index| self.name_at(index).transpose())
            .take_while(Option::is_some)
            .flatten()
            .collect()
    }

    fn name_at(&self, index: u32) -> Result<Option<String>> {
        // A name of a key has at most 255 characters.
        let mut name = [0u16; 256];
        let mut length = name.len() as u32;
        // SAFETY: the buffer holds as many characters as its length says.
        let code = unsafe {
            RegEnumKeyExW(
                self.0,
                index,
                name.as_mut_ptr(),
                &mut length,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        match code {
            ERROR_SUCCESS => Ok(Some(String::from_utf16_lossy(&name[..length as usize]))),
            ERROR_NO_MORE_ITEMS => Ok(None),
            code => Err(failure("the registry cannot be listed", code)),
        }
    }

    /// A text or a list of texts, empty where the value is absent.
    pub fn texts(&self, value: &str) -> Result<Vec<String>> {
        let name = wide(OsStr::new(value))?;
        let mut bytes = 0u32;
        loop {
            let mut text = vec![0u16; bytes.div_ceil(2) as usize];
            // SAFETY: the buffer holds as many bytes as is said, or is absent.
            let code = unsafe {
                RegGetValueW(
                    self.0,
                    ptr::null(),
                    name.as_ptr(),
                    RRF_RT_REG_SZ | RRF_RT_REG_MULTI_SZ,
                    ptr::null_mut(),
                    if text.is_empty() {
                        ptr::null_mut()
                    } else {
                        text.as_mut_ptr().cast()
                    },
                    &mut bytes,
                )
            };
            match code {
                ERROR_SUCCESS if !text.is_empty() => return Ok(split(&text)),
                ERROR_SUCCESS if bytes == 0 => return Ok(Vec::new()),
                // The size is known now, or grew since the last look.
                ERROR_SUCCESS | ERROR_MORE_DATA => {}
                ERROR_FILE_NOT_FOUND => return Ok(Vec::new()),
                code => return Err(failure("a value of the registry cannot be read", code)),
            }
        }
    }
}

fn split(text: &[u16]) -> Vec<String> {
    text.split(|unit| *unit == 0)
        .filter(|part| !part.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_registry_of_this_computer_is_read() {
        let version = machine(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
            .unwrap()
            .unwrap();
        assert_eq!(version.texts("SystemRoot").unwrap().len(), 1);
        assert!(version.texts("no such value").unwrap().is_empty());
        assert!(version.children().unwrap().len() > 10);
        assert!(version.child("no such key").unwrap().is_none());
        assert!(machine(r"SOFTWARE\no such key").unwrap().is_none());
    }
}
