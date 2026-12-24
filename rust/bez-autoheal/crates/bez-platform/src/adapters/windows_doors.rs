//! Puts the doors of the kill switch into the filtering platform of Windows.
//! They are kept there over restarts until somebody takes them away.
use bez_core::policy::doors::{Door, When};
use std::ffi::c_void;
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::{mem, path::Path, ptr};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

type Result<T> = std::result::Result<T, String>;

const OURS: u128 = 0x6265_7a76_706e_4b53_9d1e_5c3f_7a20_0000;
const LAYERS: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
];
/// Never fewer than there are doors in both layers.
const FILTERS: u128 = 64;
const fn provider() -> GUID {
    GUID::from_u128(OURS)
}
const fn sublayer() -> GUID {
    GUID::from_u128(OURS + 1)
}
const fn filter(at: u128) -> GUID {
    GUID::from_u128(OURS + 0x100 + at)
}

fn done(action: &str, code: u32) -> Result<()> {
    if code == 0 {
        return Ok(());
    }
    Err(format!("kill switch: {action}: Windows ответила {code:#x}"))
}
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

struct Engine(HANDLE);
impl Engine {
    fn open() -> Result<Self> {
        let mut handle = ptr::null_mut();
        // 10: whoever is signed in to Windows.
        let code =
            unsafe { FwpmEngineOpen0(ptr::null(), 10, ptr::null(), ptr::null(), &mut handle) };
        done("открыть фильтры", code)?;
        Ok(Self(handle))
    }
    /// All or nothing: there is never a moment with half of the doors.
    fn at_once(&self, work: impl FnOnce() -> Result<()>) -> Result<()> {
        done("начать", unsafe { FwpmTransactionBegin0(self.0, 0) })?;
        if let Err(reason) = work() {
            unsafe {
                FwpmTransactionAbort0(self.0);
            }
            return Err(reason);
        }
        done("закончить", unsafe {
            FwpmTransactionCommit0(self.0)
        })
    }
    fn clear(&self) -> Result<()> {
        let gone = |code: u32, absent: i32| {
            if code == absent as u32 {
                Ok(())
            } else {
                done("убрать", code)
            }
        };
        for at in 0..FILTERS {
            let code = unsafe { FwpmFilterDeleteByKey0(self.0, &filter(at)) };
            gone(code, FWP_E_FILTER_NOT_FOUND)?;
        }
        let code = unsafe { FwpmSubLayerDeleteByKey0(self.0, &sublayer()) };
        gone(code, FWP_E_SUBLAYER_NOT_FOUND)?;
        let code = unsafe { FwpmProviderDeleteByKey0(self.0, &provider()) };
        gone(code, FWP_E_PROVIDER_NOT_FOUND)
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

/// The name under which Windows knows the file of a program.
struct Program(*mut FWP_BYTE_BLOB);
impl Program {
    fn of(path: &str) -> Result<Self> {
        let path = Path::new(path)
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>();
        let mut name = ptr::null_mut();
        let code = unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut name) };
        done("узнать программу", code)?;
        Ok(Self(name))
    }
}
impl Drop for Program {
    fn drop(&mut self) {
        unsafe {
            FwpmFreeMemory0((&mut self.0 as *mut *mut FWP_BYTE_BLOB).cast::<*mut c_void>());
        }
    }
}
/// What a condition points to has to live until Windows has read it.
#[allow(clippy::large_enum_variant)]
enum Held {
    Flag,
    Card(Box<u64>),
    Program(Program),
    Port(u16),
    Four(Box<FWP_V4_ADDR_AND_MASK>),
    Six(Box<FWP_V6_ADDR_AND_MASK>),
}
/// `None` for a network that this layer never sees.
fn hold(when: &When, layer: usize) -> Result<Option<Held>> {
    Ok(Some(match when {
        When::Loopback => Held::Flag,
        When::Card(number) => Held::Card(Box::new(*number)),
        When::Program(path) => Held::Program(Program::of(path)?),
        When::Port(port) => Held::Port(*port),
        When::Network(IpAddr::V4(address), length) if layer == 0 => {
            Held::Four(Box::new(FWP_V4_ADDR_AND_MASK {
                addr: address.to_bits(),
                mask: u32::MAX << (32 - u32::from(*length)),
            }))
        }
        When::Network(IpAddr::V6(address), length) if layer == 1 => {
            Held::Six(Box::new(FWP_V6_ADDR_AND_MASK {
                addr: address.octets(),
                prefixLength: *length,
            }))
        }
        When::Network(..) => return Ok(None),
    }))
}
fn condition(held: &mut Held) -> FWPM_FILTER_CONDITION0 {
    let mut value = FWP_CONDITION_VALUE0::default();
    let (field, matches) = match held {
        Held::Flag => {
            value.r#type = FWP_UINT32;
            value.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            (FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET)
        }
        Held::Card(number) => {
            value.r#type = FWP_UINT64;
            value.Anonymous.uint64 = &mut **number;
            (FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_MATCH_EQUAL)
        }
        Held::Program(program) => {
            value.r#type = FWP_BYTE_BLOB_TYPE;
            value.Anonymous.byteBlob = program.0;
            (FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL)
        }
        Held::Port(port) => {
            value.r#type = FWP_UINT16;
            value.Anonymous.uint16 = *port;
            (FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL)
        }
        Held::Four(network) => {
            value.r#type = FWP_V4_ADDR_MASK;
            value.Anonymous.v4AddrMask = &mut **network;
            (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL)
        }
        Held::Six(network) => {
            value.r#type = FWP_V6_ADDR_MASK;
            value.Anonymous.v6AddrMask = &mut **network;
            (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL)
        }
    };
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: matches,
        conditionValue: value,
    }
}

/// Replaces all doors by these. Connections that are already there are judged
/// again.
pub fn keep(doors: &[Door]) -> Result<()> {
    let engine = Engine::open()?;
    let mut name = wide("BezVPN: kill switch");
    let mut provider = provider();
    engine.at_once(|| {
        engine.clear()?;
        let shown = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        };
        let owner = FWPM_PROVIDER0 {
            providerKey: provider,
            displayData: shown,
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            ..unsafe { mem::zeroed() }
        };
        let code = unsafe { FwpmProviderAdd0(engine.0, &owner, ptr::null_mut()) };
        done("назвать себя", code)?;
        let layer = FWPM_SUBLAYER0 {
            subLayerKey: sublayer(),
            displayData: shown,
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut provider,
            weight: u16::MAX,
            ..unsafe { mem::zeroed() }
        };
        let code = unsafe { FwpmSubLayerAdd0(engine.0, &layer, ptr::null_mut()) };
        done("занять место", code)?;
        let places = LAYERS
            .iter()
            .enumerate()
            .flat_map(|(layer, key)| doors.iter().map(move |door| (layer, key, door)));
        for (at, (layer, key, door)) in (0..FILTERS).zip(places) {
            let mut held = door
                .when
                .iter()
                .filter_map(|when| hold(when, layer).transpose())
                .collect::<Result<Vec<_>>>()?;
            // Without a condition the door would be everybody's.
            if held.is_empty() && !door.when.is_empty() {
                continue;
            }
            let mut conditions = held.iter_mut().map(condition).collect::<Vec<_>>();
            let mut rule = FWPM_FILTER0 {
                filterKey: filter(at),
                displayData: shown,
                flags: FWPM_FILTER_FLAG_PERSISTENT,
                providerKey: &mut provider,
                layerKey: *key,
                subLayerKey: sublayer(),
                numFilterConditions: conditions.len() as u32,
                filterCondition: conditions.as_mut_ptr(),
                ..unsafe { mem::zeroed() }
            };
            rule.weight.r#type = FWP_UINT8;
            rule.weight.Anonymous.uint8 = door.weight;
            rule.action.r#type = if door.open {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            };
            let code = unsafe { FwpmFilterAdd0(engine.0, &rule, ptr::null_mut(), ptr::null_mut()) };
            done("закрыть интернет", code)?;
        }
        Ok(())
    })
}
/// Gives the ordinary internet back.
pub fn remove() -> Result<()> {
    let engine = Engine::open()?;
    engine.at_once(|| engine.clear())
}
