//! The registry: what PowerShell and `reg.exe` would do in seconds.
use super::windows_native::wide;
use std::ffi::OsStr;
use std::ptr;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegGetValueW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_READ, KEY_WRITE, REG_DWORD, REG_EXPAND_SZ, REG_SZ, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ,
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

/// A key of this person, nothing where there is none.
pub fn user(path: &str) -> Result<Option<Key>> {
    open(HKEY_CURRENT_USER, path)
}

/// A key of this person that may be written, made where there is none.
pub fn user_to_change(path: &str) -> Result<Key> {
    let name = wide(OsStr::new(path))?;
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: the name ends with a zero and the key is written on success only.
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            name.as_ptr(),
            0,
            ptr::null(),
            0,
            KEY_READ | KEY_WRITE,
            ptr::null(),
            &mut key,
            ptr::null_mut(),
        )
    };
    match code {
        ERROR_SUCCESS => Ok(Key(key)),
        code => Err(failure("the registry cannot be changed", code)),
    }
}

/// Deletes a key of this person with everything in it.
pub fn forget_user(path: &str) -> Result<()> {
    let name = wide(OsStr::new(path))?;
    // SAFETY: the name ends with a zero.
    gone(unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, name.as_ptr()) })
}

fn gone(code: u32) -> Result<()> {
    match code {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        code => Err(failure("the registry cannot be changed", code)),
    }
}

/// A value as it is written: variables in a text are not opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value {
    kind: u32,
    bytes: Vec<u8>,
}
impl Value {
    pub fn text(text: &str) -> Self {
        Self::of_text(REG_SZ, text)
    }
    /// A text with variables such as `%USERPROFILE%`.
    pub fn text_with_variables(text: &str) -> Self {
        Self::of_text(REG_EXPAND_SZ, text)
    }
    pub fn number(number: u32) -> Self {
        Self {
            kind: REG_DWORD,
            bytes: number.to_le_bytes().to_vec(),
        }
    }
    /// The same kind of text with other words.
    pub fn with_text(&self, text: &str) -> Self {
        Self::of_text(self.kind, text)
    }
    fn of_text(kind: u32, text: &str) -> Self {
        let units = text.encode_utf16().chain([0]);
        Self {
            kind,
            bytes: units.flat_map(u16::to_le_bytes).collect(),
        }
    }
    pub fn as_text(&self) -> Option<String> {
        matches!(self.kind, REG_SZ | REG_EXPAND_SZ).then(|| {
            let units = self
                .bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .take_while(|unit| *unit != 0)
                .collect::<Vec<_>>();
            String::from_utf16_lossy(&units)
        })
    }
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

    pub fn value(&self, name: &str) -> Result<Option<Value>> {
        let name = wide(OsStr::new(name))?;
        let (mut kind, mut length) = (0u32, 0u32);
        loop {
            let mut bytes = vec![0u8; length as usize];
            let place = if bytes.is_empty() {
                ptr::null_mut()
            } else {
                bytes.as_mut_ptr()
            };
            // SAFETY: the buffer holds as many bytes as is said, or is absent.
            let code = unsafe {
                RegQueryValueExW(
                    self.0,
                    name.as_ptr(),
                    ptr::null(),
                    &mut kind,
                    place,
                    &mut length,
                )
            };
            match code {
                ERROR_SUCCESS if length as usize <= bytes.len() => {
                    bytes.truncate(length as usize);
                    return Ok(Some(Value { kind, bytes }));
                }
                // The size is known now, or grew since the last look.
                ERROR_SUCCESS | ERROR_MORE_DATA => {}
                ERROR_FILE_NOT_FOUND => return Ok(None),
                code => return Err(failure("a value of the registry cannot be read", code)),
            }
        }
    }

    pub fn set(&self, name: &str, value: &Value) -> Result<()> {
        let name = wide(OsStr::new(name))?;
        let length = u32::try_from(value.bytes.len()).map_err(|error| error.to_string())?;
        // SAFETY: the value holds as many bytes as is said.
        let code = unsafe {
            RegSetValueExW(
                self.0,
                name.as_ptr(),
                0,
                value.kind,
                value.bytes.as_ptr(),
                length,
            )
        };
        gone(code)
    }

    pub fn forget(&self, name: &str) -> Result<()> {
        let name = wide(OsStr::new(name))?;
        // SAFETY: the name ends with a zero.
        gone(unsafe { RegDeleteValueW(self.0, name.as_ptr()) })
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

    #[test]
    fn a_value_is_kept_as_it_was_written_and_the_key_goes_away() {
        let path = format!(r"Software\BezVPN test {}", std::process::id());
        let list = Value::text_with_variables(r"%USERPROFILE%\bin;C:\Тест");
        let key = user_to_change(&path).unwrap();
        assert_eq!(key.value("Path").unwrap(), None);
        key.set("Path", &list).unwrap();
        key.set("Number", &Value::number(1)).unwrap();
        let read = user(&path).unwrap().unwrap().value("Path").unwrap();
        assert_eq!(read.as_ref(), Some(&list));
        assert_eq!(
            read.unwrap().as_text().unwrap(),
            r"%USERPROFILE%\bin;C:\Тест"
        );
        assert_eq!(key.value("Number").unwrap().unwrap().as_text(), None);
        key.forget("Path").unwrap();
        key.forget("Path").unwrap();
        assert_eq!(key.value("Path").unwrap(), None);
        drop(key);
        forget_user(&path).unwrap();
        forget_user(&path).unwrap();
        assert!(user(&path).unwrap().is_none());
    }
}
