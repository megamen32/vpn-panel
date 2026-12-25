//! The network settings of macOS, through its own SystemConfiguration. Nothing
//! is decided here. Any call may take long, so only programs that somebody
//! waits for with a limit come here.
use super::mac_proxy::{failure, progress, Codec, Failure, Network, Result};
use bez_core::policy::mac_proxy::{
    dns_off, dns_on, matches, merged, Fields, Plan, Service as Row, Snapshot, Values,
    DNS_ADDRESSES, DNS_PORT, GROUPS,
};
use core_foundation::array::CFArray;
use core_foundation::base::{CFType, CFTypeRef, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::number::CFNumber;
use core_foundation::propertylist;
use core_foundation::string::{CFString, CFStringRef};
use serde_json::{json, Value};
use std::os::raw::{c_int, c_void};
use std::ptr::{null, null_mut};
use system_configuration_sys::dynamic_store::{SCDynamicStoreCopyValue, SCDynamicStoreCreate};
use system_configuration_sys::network_configuration::*;
use system_configuration_sys::preferences::*;
use system_configuration_sys::schema_definitions::{kSCEntNetDNS, kSCEntNetProxies};

extern "C" {
    fn SCError() -> c_int;
}
#[link(name = "Security", kind = "framework")]
extern "C" {
    fn AuthorizationCreate(
        rights: *const c_void,
        environment: *const c_void,
        flags: u32,
        authorization: *mut AuthorizationRef,
    ) -> i32;
    fn AuthorizationFree(authorization: AuthorizationRef, flags: u32) -> i32;
}
const ACCESS_ERROR: c_int = 1003;

fn refused(stage: &str) -> Failure {
    let native = unsafe { SCError() };
    let code = if native == ACCESS_ERROR {
        "permission_denied"
    } else {
        "system_settings_error"
    };
    Failure {
        native: Some(native.into()),
        ..failure(code, stage)
    }
}
fn done(answer: u8, stage: &str) -> Result<()> {
    (answer != 0).then_some(()).ok_or_else(|| refused(stage))
}
fn owned(item: CFTypeRef) -> Option<CFType> {
    (!item.is_null()).then(|| unsafe { CFType::wrap_under_create_rule(item) })
}
fn borrowed(item: CFTypeRef) -> Option<CFType> {
    (!item.is_null()).then(|| unsafe { CFType::wrap_under_get_rule(item) })
}
fn text(item: CFStringRef) -> Option<String> {
    (!item.is_null()).then(|| unsafe { CFString::wrap_under_get_rule(item) }.to_string())
}

fn pairs(item: &CFDictionary) -> Vec<(String, CFType)> {
    let (keys, values) = item.get_keys_and_values();
    keys.into_iter()
        .zip(values)
        .filter_map(|(key, value)| {
            let key = borrowed(key)?.downcast::<CFString>()?.to_string();
            Some((key, borrowed(value)?))
        })
        .collect()
}
fn from_system(item: &CFType) -> Value {
    if let Some(item) = item.downcast::<CFString>() {
        json!(item.to_string())
    } else if let Some(item) = item.downcast::<CFBoolean>() {
        json!(bool::from(item))
    } else if let Some(item) = item.downcast::<CFNumber>() {
        item.to_i64()
            .map_or_else(|| json!(item.to_f64()), Value::from)
    } else if let Some(item) = item.downcast::<CFArray>() {
        item.get_all_values()
            .into_iter()
            .filter_map(borrowed)
            .map(|item| from_system(&item))
            .collect()
    } else if let Some(item) = item.downcast::<CFDictionary>() {
        Value::Object(fields(&item))
    } else {
        Value::Null
    }
}
fn fields(item: &CFDictionary) -> Fields {
    let pairs = pairs(item);
    pairs
        .iter()
        .map(|(key, value)| (key.clone(), from_system(value)))
        .collect()
}
fn to_system(value: &Value) -> Option<CFType> {
    Some(match value {
        Value::Null => return None,
        Value::Bool(value) => CFBoolean::from(*value).as_CFType(),
        Value::Number(value) => match value.as_i64() {
            Some(value) => CFNumber::from(value).as_CFType(),
            None => CFNumber::from(value.as_f64()?).as_CFType(),
        },
        Value::String(value) => CFString::new(value).as_CFType(),
        Value::Array(values) => {
            let values = values.iter().filter_map(to_system).collect::<Vec<_>>();
            CFArray::from_CFTypes(&values).as_CFType()
        }
        Value::Object(fields) => {
            let pairs = fields
                .iter()
                .filter_map(|(key, value)| Some((key.clone(), to_system(value)?)));
            dictionary(pairs).as_CFType()
        }
    })
}
fn dictionary(pairs: impl IntoIterator<Item = (String, CFType)>) -> CFDictionary<CFString, CFType> {
    let pairs = pairs
        .into_iter()
        .map(|(key, value)| (CFString::new(&key), value))
        .collect::<Vec<_>>();
    CFDictionary::from_CFType_pairs(&pairs)
}

/// The files that earlier versions wrote are property lists, so they stay so.
pub const PLIST: Codec = Codec {
    write: |value| {
        let item = to_system(value).ok_or("nothing to write")?;
        propertylist::create_data(
            item.as_CFTypeRef(),
            propertylist::kCFPropertyListBinaryFormat_v1_0,
        )
        .map(|data| data.bytes().to_vec())
        .map_err(|error| error.to_string())
    },
    read: |bytes| {
        let data = CFData::from_buffer(bytes);
        let (item, _) =
            propertylist::create_with_data(data, propertylist::kCFPropertyListImmutable)
                .map_err(|error| error.to_string())?;
        let item = owned(item).ok_or("an empty property list")?;
        Ok(from_system(&item))
    },
};

pub struct Preferences {
    item: CFType,
    authorization: AuthorizationRef,
    locked: bool,
}
impl Preferences {
    /// For the administrator's part, and for everybody to look.
    pub fn open(name: &str) -> Result<Self> {
        let name = CFString::new(name);
        let item = unsafe { SCPreferencesCreate(null(), name.as_concrete_TypeRef(), null()) };
        Ok(Self {
            item: owned(item).ok_or_else(|| refused("sc-open"))?,
            authorization: null(),
            locked: false,
        })
    }
    /// For a person: macOS lets an administrator of the computer change the
    /// network of the place they are in, and refuses everybody else.
    pub fn open_to_change(name: &str) -> Result<Self> {
        let name = CFString::new(name);
        let mut authorization = null();
        let answer = unsafe { AuthorizationCreate(null(), null(), 0, &mut authorization) };
        if answer != 0 {
            return Err(Failure {
                native: Some(answer.into()),
                ..failure("permission_denied", "authorization")
            });
        }
        let item = unsafe {
            SCPreferencesCreateWithAuthorization(
                null(),
                name.as_concrete_TypeRef(),
                null(),
                authorization,
            )
        };
        match owned(item) {
            Some(item) => Ok(Self {
                item,
                authorization,
                locked: false,
            }),
            None => {
                let error = refused("sc-open");
                unsafe { AuthorizationFree(authorization, 0) };
                Err(error)
            }
        }
    }
    fn raw(&self) -> SCPreferencesRef {
        self.item.as_CFTypeRef()
    }
    /// What was read before the lock is read again after it.
    pub fn lock(&mut self, wait: bool) -> Result<()> {
        done(
            unsafe { SCPreferencesLock(self.raw(), u8::from(wait)) },
            "sc-lock",
        )?;
        self.locked = true;
        unsafe { SCPreferencesSynchronize(self.raw()) };
        Ok(())
    }
    pub fn unlock(&mut self) {
        if std::mem::take(&mut self.locked) {
            unsafe { SCPreferencesUnlock(self.raw()) };
        }
    }
    pub fn commit(&self) -> Result<()> {
        done(
            unsafe { SCPreferencesCommitChanges(self.raw()) },
            "sc-commit",
        )
    }
    pub fn apply(&self) -> Result<()> {
        done(unsafe { SCPreferencesApplyChanges(self.raw()) }, "sc-apply")
    }
    /// Every service, also of other places than the present one.
    pub fn all(&self) -> Result<Vec<Service>> {
        services(unsafe { SCNetworkServiceCopyAll(self.raw()) }.cast())
    }
    /// Of the place this Mac is in now, in the order that macOS prefers them.
    pub fn present(&self) -> Result<Vec<Service>> {
        let place = owned(unsafe { SCNetworkSetCopyCurrent(self.raw()) })
            .ok_or_else(|| refused("sc-read"))?;
        services(unsafe { SCNetworkSetCopyServices(place.as_CFTypeRef()) }.cast())
    }
}
impl Drop for Preferences {
    fn drop(&mut self) {
        self.unlock();
        if !self.authorization.is_null() {
            unsafe { AuthorizationFree(self.authorization, 0) };
        }
    }
}
fn services(list: CFTypeRef) -> Result<Vec<Service>> {
    let list = owned(list).ok_or_else(|| refused("sc-read"))?;
    let list = list
        .downcast::<CFArray>()
        .ok_or_else(|| refused("sc-read"))?;
    Ok(list
        .get_all_values()
        .into_iter()
        .filter_map(|item| {
            let item = borrowed(item)?;
            let id = text(unsafe { SCNetworkServiceGetServiceID(item.as_CFTypeRef()) })?;
            Some(Service { id, item })
        })
        .collect())
}
pub struct Service {
    pub id: String,
    item: CFType,
}
impl Service {
    pub fn name(&self) -> String {
        text(unsafe { SCNetworkServiceGetName(self.item.as_CFTypeRef()) })
            .unwrap_or_else(|| self.id.clone())
    }
    pub fn enabled(&self) -> bool {
        unsafe { SCNetworkServiceGetEnabled(self.item.as_CFTypeRef()) != 0 }
    }
    /// `Ethernet`, `IEEE80211`, `VPN` and so on.
    pub fn kind(&self) -> String {
        let interface = unsafe { SCNetworkServiceGetInterface(self.item.as_CFTypeRef()) };
        if interface.is_null() {
            return String::new();
        }
        text(unsafe { SCNetworkInterfaceGetInterfaceType(interface) }).unwrap_or_default()
    }
    fn part(&self, kind: CFStringRef) -> Option<Part> {
        let item = unsafe { SCNetworkServiceCopyProtocol(self.item.as_CFTypeRef(), kind) };
        owned(item).map(Part)
    }
    pub fn proxies(&self) -> Option<Part> {
        self.part(unsafe { kSCEntNetProxies })
    }
    pub fn dns(&self) -> Option<Part> {
        self.part(unsafe { kSCEntNetDNS })
    }
}
/// The proxies or the DNS of one service.
pub struct Part(CFType);
impl Part {
    fn dictionary(&self) -> Option<CFDictionary> {
        let item = unsafe { SCNetworkProtocolGetConfiguration(self.0.as_CFTypeRef()) };
        borrowed(item.cast())?.downcast::<CFDictionary>()
    }
    pub fn read(&self) -> Fields {
        self.dictionary()
            .map(|item| fields(&item))
            .unwrap_or_default()
    }
    /// Takes `keys` from `next`, a missing one goes away. Whatever else is
    /// there stays as macOS keeps it, also what is not understood here.
    pub fn write(&self, keys: &[&str], next: &Fields) -> Result<()> {
        let kept = self
            .dictionary()
            .map(|item| pairs(&item))
            .unwrap_or_default()
            .into_iter()
            .filter(|(key, _)| !keys.contains(&key.as_str()));
        let new = keys
            .iter()
            .filter_map(|key| Some(((*key).to_owned(), to_system(next.get(*key)?)?)));
        let item = dictionary(kept.chain(new));
        let item = if item.is_empty() {
            null()
        } else {
            item.as_concrete_TypeRef()
        };
        let answer = unsafe {
            SCNetworkProtocolSetConfiguration(self.0.as_CFTypeRef(), item as CFDictionaryRef)
        };
        done(answer, "sc-set")
    }
}

/// What the network is right now, as opposed to how it is set up.
pub struct Now(CFType);
impl Now {
    pub fn open(name: &str) -> Result<Self> {
        let name = CFString::new(name);
        let item =
            unsafe { SCDynamicStoreCreate(null(), name.as_concrete_TypeRef(), None, null_mut()) };
        owned(item.cast())
            .map(Self)
            .ok_or_else(|| refused("sc-read"))
    }
    pub fn read(&self, key: &str) -> Fields {
        let key = CFString::new(key);
        let item = unsafe {
            SCDynamicStoreCopyValue(self.0.as_CFTypeRef().cast(), key.as_concrete_TypeRef())
        };
        owned(item)
            .and_then(|item| item.downcast::<CFDictionary>())
            .map(|item| fields(&item))
            .unwrap_or_default()
    }
    pub fn of(&self, service: &str, what: &str) -> Fields {
        self.read(&format!("State:/Network/Service/{service}/{what}"))
    }
    pub fn connected(&self, service: &str) -> bool {
        ["IPv4", "IPv6"]
            .iter()
            .any(|kind| !self.of(service, kind).is_empty())
    }
    /// The services that the default route goes through.
    pub fn primary(&self) -> Vec<String> {
        ["IPv4", "IPv6"]
            .iter()
            .filter_map(|kind| {
                let row = self.read(&format!("State:/Network/Global/{kind}"));
                Some(row.get("PrimaryService")?.as_str()?.to_owned())
            })
            .collect()
    }
}

/// A tunnel or a bridge belongs to somebody else, also when it is connected.
fn is_physical(kind: &str) -> bool {
    matches!(kind, "Ethernet" | "IEEE80211")
}
const NAME: &str = "Bez durable proxy";

/// The system proxy, for the administrator's part.
pub struct SystemProxy(Preferences);
impl SystemProxy {
    pub fn open() -> Result<Self> {
        Preferences::open(NAME).map(Self)
    }
    fn look(preferences: &Preferences) -> Result<Snapshot> {
        let now = Now::open(NAME)?;
        let primary = now.primary();
        let snapshot = preferences
            .all()?
            .iter()
            .filter_map(|service| {
                let proxy = service.proxies()?.read();
                let used = primary.contains(&service.id) || now.connected(&service.id);
                let eligible = service.enabled() && is_physical(&service.kind()) && used;
                Some((service.id.clone(), Row { proxy, eligible }))
            })
            .collect::<Snapshot>();
        (snapshot.len() <= 128)
            .then_some(snapshot)
            .ok_or_else(|| failure("system_settings_error", "sc-read"))
    }
}
impl Network for SystemProxy {
    fn read(&mut self) -> Result<Snapshot> {
        Self::look(&self.0)
    }
    fn lock(&mut self) -> Result<()> {
        self.0.lock(false)
    }
    fn unlock(&mut self) {
        self.0.unlock();
    }
    fn write(&mut self, plan: &Plan, veto: &dyn Fn() -> bool) -> Result<()> {
        if !matches(&self.read()?, &plan.before) {
            return Err(failure("concurrent_change", "sc-cas"));
        }
        if plan.changed() == 0 {
            return Ok(());
        }
        let wanted = |stage: &str| {
            let stop = veto();
            (!stop)
                .then_some(())
                .ok_or_else(|| failure("manual_stop", stage))
        };
        let keys = GROUPS.concat();
        for service in self.0.all()? {
            if let (Some(after), Some(part)) = (plan.after.get(&service.id), service.proxies()) {
                part.write(&keys, &merged(&part.read(), after))?;
            }
        }
        wanted("before-commit")?;
        progress("sc-commit");
        self.0.commit()?;
        wanted("after-commit")?;
        progress("sc-apply");
        self.0.apply()?;
        wanted("after-apply")
    }
    fn verify(&mut self) -> Result<Snapshot> {
        Self::look(&Preferences::open(NAME)?)
    }
}

/// Sends the DNS of the present place, or of one service, to `port` of this
/// computer, or gives it back. `keep` writes down what was there before; it is
/// called before anything changes, and once more when everything is back.
pub fn change_dns(
    on: bool,
    port: u16,
    only: Option<&str>,
    saved: &mut Values,
    keep: &dyn Fn(&Values) -> Result<()>,
) -> Result<()> {
    let mut preferences = Preferences::open("Bez Smart DNS")?;
    preferences.lock(true)?;
    let services = if on {
        let mut services = preferences.present()?;
        services.retain(Service::enabled);
        services
    } else {
        preferences.all()?
    };
    let parts = services
        .iter()
        .filter(|service| only.map_or(true, |only| service.id == only))
        .filter_map(|service| Some((service.id.clone(), service.dns()?)))
        .collect::<Vec<_>>();
    if only.is_some() && parts.is_empty() {
        return Err(failure("service_gone", "sc-read"));
    }
    let now = parts
        .iter()
        .map(|(id, part)| (id.clone(), part.read()))
        .collect::<Values>();
    let changes = if on {
        dns_on(&now, saved, port)
    } else {
        dns_off(&now, saved, port)
    };
    if on {
        keep(saved)?;
    }
    for (id, part) in &parts {
        if let Some(next) = changes.get(id) {
            part.write(&[DNS_ADDRESSES, DNS_PORT], next)?;
        }
    }
    if !changes.is_empty() {
        preferences.commit()?;
        preferences.apply()?;
    }
    if on {
        Ok(())
    } else {
        keep(saved)
    }
}

#[cfg(test)]
mod tests {
    // Protects: files of earlier versions are read, and nothing is lost or
    // changes its kind on the way into macOS and back.
    use super::*;

    #[test]
    fn values_survive_a_property_list() {
        let value = json!({"schema": "x", "uid": 501, "records": {"a": {"original": {"HTTPEnable": 0},
            "applied": {"HTTPProxy": "127.0.0.1", "ExceptionList": ["*.local", "169.254/16"]}}}, "yes": true, "empty": {}});
        let bytes = (PLIST.write)(&value).unwrap();
        assert!(bytes.starts_with(b"bplist00"));
        assert_eq!((PLIST.read)(&bytes).unwrap(), value);
        let old = br#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>a</key><dict><key>ServerPort</key><integer>53</integer></dict></dict></plist>"#;
        assert_eq!((PLIST.read)(old).unwrap(), json!({"a": {"ServerPort": 53}}));
        assert!((PLIST.read)(b"not a list").is_err());
    }

    #[test]
    fn this_mac_can_be_looked_at_without_any_right() {
        let preferences = Preferences::open("BezVPN test").unwrap();
        for service in preferences.present().unwrap() {
            assert!(!service.id.is_empty() && !service.name().is_empty());
            let _ = (service.kind(), service.enabled());
            let _ = service.proxies().map(|part| part.read());
        }
        SystemProxy::open().unwrap().read().unwrap();
    }

    #[test]
    fn only_real_networks_are_ours_to_change() {
        assert!(is_physical("Ethernet") && is_physical("IEEE80211"));
        for kind in ["VPN", "IPSec", "PPP", "Bridge", "Bond", "VLAN", ""] {
            assert!(!is_physical(kind), "{kind}");
        }
    }
}
