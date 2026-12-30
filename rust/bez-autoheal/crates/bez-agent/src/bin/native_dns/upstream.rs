//! One lasting HTTPS connection to the public DNS, through the OS library.
//! A new connection for every question costs about 90 ms, a busy computer asks
//! faster than that.
use super::Result;
use bez_core::policy::smart_dns::native::DOH;
use std::ffi::{c_char, c_int, c_long, c_void, CStr, CString};
use std::sync::Once;

type Handle = *mut c_void;
#[cfg_attr(
    target_os = "linux",
    link(name = "libcurl.so.4", kind = "dylib", modifiers = "+verbatim")
)]
#[cfg_attr(not(target_os = "linux"), link(name = "curl"))]
unsafe extern "C" {
    fn curl_global_init(flags: c_long) -> c_int;
    fn curl_easy_init() -> Handle;
    fn curl_easy_reset(h: Handle);
    fn curl_easy_cleanup(h: Handle);
    fn curl_easy_setopt(h: Handle, opt: c_int, ...) -> c_int;
    fn curl_easy_getinfo(h: Handle, key: c_int, ...) -> c_int;
    fn curl_easy_perform(h: Handle) -> c_int;
    fn curl_slist_append(list: Handle, value: *const c_char) -> Handle;
    fn curl_slist_free_all(list: Handle);
}
static LIBRARY: Once = Once::new();

/// A kept connection dies silently when the network changes, so it gets less
/// time than a new one.
const KEPT_MS: c_long = 1500;
const NEW_MS: c_long = 4000;

/// Belongs to one thread. The connection opens with the first question.
pub(super) struct Upstream(Handle);

impl Default for Upstream {
    fn default() -> Self {
        Self(std::ptr::null_mut())
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { curl_easy_cleanup(self.0) };
        }
    }
}

impl Upstream {
    pub(super) fn ask(&mut self, raw: &[u8]) -> Result<Vec<u8>> {
        if !self.0.is_null() {
            if let Some(reply) = post(self.0, raw, KEPT_MS) {
                return Ok(reply);
            }
        }
        *self = Self::default();
        LIBRARY.call_once(|| {
            unsafe { curl_global_init(3) };
        });
        self.0 = unsafe { curl_easy_init() };
        if self.0.is_null() {
            return Err("HTTPS initialization failed".into());
        }
        match post(self.0, raw, NEW_MS) {
            Some(reply) => Ok(reply),
            None => {
                *self = Self::default();
                Err("direct DoH failed".into())
            }
        }
    }
}

extern "C" fn receive(p: *const u8, size: usize, count: usize, ctx: Handle) -> usize {
    let n = size.saturating_mul(count);
    let bytes = unsafe { &mut *ctx.cast::<Vec<u8>>() };
    if n == 0 || n > 65535 - bytes.len() {
        return 0;
    }
    bytes.extend_from_slice(unsafe { std::slice::from_raw_parts(p, n) });
    n
}

/// Certificate and hostname verification stay enabled, redirects disabled.
fn post(h: Handle, raw: &[u8], timeout: c_long) -> Option<Vec<u8>> {
    let (ip, host) = DOH;
    let url = CString::new(format!("https://{host}/dns-query")).unwrap();
    #[cfg(test)]
    let url = std::env::var("BEZ_DNS_TEST_PORT")
        .ok()
        .map(|port| CString::new(format!("http://127.0.0.1:{port}/dns-query")).unwrap())
        .unwrap_or(url);
    let entry = CString::new(format!("{host}:443:{ip}")).unwrap();
    let mut bytes = Vec::<u8>::new();
    // Every borrowed buffer and list outlives perform; reset forgets them and
    // keeps the connection.
    unsafe {
        let resolve = curl_slist_append(std::ptr::null_mut(), entry.as_ptr());
        let content = curl_slist_append(
            std::ptr::null_mut(),
            c"Content-Type: application/dns-message".as_ptr(),
        );
        let headers = if content.is_null() {
            content
        } else {
            curl_slist_append(content, c"Accept: application/dns-message".as_ptr())
        };
        let mut status: c_long = 0;
        let mut media: *const c_char = std::ptr::null();
        let ok = !resolve.is_null() && !headers.is_null()
            && curl_easy_setopt(h,10002,url.as_ptr())==0 // URL
            && curl_easy_setopt(h,10004,c"".as_ptr())==0 // disable environment proxies
            && curl_easy_setopt(h,10203,resolve)==0 // RESOLVE
            && curl_easy_setopt(h,99,1 as c_long)==0 // NOSIGNAL, there are threads
            && curl_easy_setopt(h,155,timeout)==0 // TIMEOUT_MS
            && curl_easy_setopt(h,10023,headers)==0 // HTTPHEADER
            && curl_easy_setopt(h,60,raw.len() as c_long)==0 // POSTFIELDSIZE
            && curl_easy_setopt(h,10015,raw.as_ptr())==0 // POSTFIELDS
            && curl_easy_setopt(h,10001,&mut bytes as *mut Vec<u8>)==0 // WRITEDATA
            && curl_easy_setopt(h,20011,receive as extern "C" fn(_,_,_,_)->_)==0
            && curl_easy_perform(h)==0
            && curl_easy_getinfo(h,0x200002,&mut status)==0 && status==200
            && curl_easy_getinfo(h,0x100012,&mut media)==0 && !media.is_null()
            && CStr::from_ptr(media).to_bytes().eq_ignore_ascii_case(b"application/dns-message");
        curl_easy_reset(h);
        curl_slist_free_all(resolve);
        curl_slist_free_all(if headers.is_null() { content } else { headers });
        ok.then_some(bytes)
    }
}
