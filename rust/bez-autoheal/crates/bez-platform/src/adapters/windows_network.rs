//! Read-only route identity from the Windows IP Helper API. Any observed route
//! table change invalidates old egress evidence; no route is created here.
use crate::runtime_update::hash_bytes;
use bez_core::policy::full_tunnel::CARD;
use serde_json::{json, Value};
use socket2::{Domain, Socket, Type};
use std::{
    ffi::c_void,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ptr,
    time::Duration,
};

// Layouts follow netioapi.h / ws2ipdef.h (SOCKADDR_INET and MIB_IPFORWARD_ROW2).
#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct Address {
    bytes: [u8; 28],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Prefix {
    address: Address,
    length: u8,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Route {
    luid: u64,
    index: u32,
    destination: Prefix,
    next_hop: Address,
    site_prefix: u8,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    metric: u32,
    protocol: u32,
    loopback: u8,
    autoconfigure: u8,
    publish: u8,
    immortal: u8,
    age: u32,
    origin: u32,
}
#[repr(C)]
struct Table {
    count: u32,
    rows: [Route; 1],
}
/// MIB_IPINTERFACE_ROW. Only the metric is read from it.
#[repr(C)]
struct Interface {
    family: u16,
    luid: u64,
    index: u32,
    between: [u32; 32],
    metric: u32,
    rest: [u32; 4],
}
const _: [(); 148] = [(); std::mem::offset_of!(Interface, metric)];
const _: [(); 168] = [(); std::mem::size_of::<Interface>()];
const _: [(); 28] = [(); std::mem::size_of::<Address>()];
const _: [(); 32] = [(); std::mem::size_of::<Prefix>()];
const _: [(); 104] = [(); std::mem::size_of::<Route>()];
#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetIpForwardTable2(family: u16, table: *mut *mut Table) -> u32;
    fn FreeMibTable(table: *mut c_void);
    fn GetBestRoute2(
        luid: *const u64,
        index: u32,
        source: *const Address,
        destination: *const Address,
        options: u32,
        route: *mut Route,
        source_address: *mut Address,
    ) -> u32;
    fn ConvertInterfaceAliasToLuid(alias: *const u16, luid: *mut u64) -> u32;
    fn GetIpInterfaceEntry(row: *mut Interface) -> u32;
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *const c_void,
        addresses: *mut Adapter,
        size: *mut u32,
    ) -> u32;
    fn ConvertInterfaceLuidToAlias(luid: *const u64, alias: *mut u16, length: usize) -> u32;
}
fn address(value: &Address) -> Result<IpAddr, String> {
    match u16::from_ne_bytes([value.bytes[0], value.bytes[1]]) {
        2 => Ok(Ipv4Addr::new(
            value.bytes[4],
            value.bytes[5],
            value.bytes[6],
            value.bytes[7],
        )
        .into()),
        23 => Ok(Ipv6Addr::from(
            <[u8; 16]>::try_from(&value.bytes[8..24]).map_err(|_| "invalid IPv6 route")?,
        )
        .into()),
        _ => Err("unrecognized Windows route family".into()),
    }
}
fn route_value(route: &Route) -> Result<Value, String> {
    Ok(
        json!({"interface":route.index,"luid":route.luid,"destination":format!("{}/{}",address(&route.destination.address)?,route.destination.length),
        "nextHop":address(&route.next_hop)?.to_string(),"metric":route.metric,"protocol":route.protocol}),
    )
}
fn alias(luid: u64) -> Option<String> {
    let mut text = [0u16; 257];
    let code = unsafe { ConvertInterfaceLuidToAlias(&luid, text.as_mut_ptr(), text.len()) };
    let end = text.iter().position(|letter| *letter == 0)?;
    (code == 0 && end > 0).then(|| String::from_utf16_lossy(&text[..end]))
}
/// The number Windows gave to the network card, `None` while there is none.
pub fn card_number(name: &str) -> Option<u64> {
    let name = name.encode_utf16().chain([0]).collect::<Vec<_>>();
    let mut luid = 0;
    (unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) } == 0).then_some(luid)
}
/// The part of IP_ADAPTER_ADDRESSES_LH that is read here.
#[repr(C)]
struct Adapter {
    head: u64,
    next: *const Adapter,
    before: [*const c_void; 4],
    name_server: *const NameServer,
    between: [*const c_void; 2],
    alias: *const u16,
    physical: [u8; 8],
    numbers: [u32; 6],
    zones: [u32; 16],
    prefix: *const c_void,
    speeds: [u64; 2],
    wins: *const c_void,
    gateway: *const c_void,
    metrics: [u32; 2],
    luid: u64,
}
const _: [(); 48] = [(); std::mem::offset_of!(Adapter, name_server)];
const _: [(); 72] = [(); std::mem::offset_of!(Adapter, alias)];
const _: [(); 112] = [(); std::mem::offset_of!(Adapter, zones)];
const _: [(); 224] = [(); std::mem::offset_of!(Adapter, luid)];
/// IP_ADAPTER_DNS_SERVER_ADDRESS_XP.
#[repr(C)]
struct NameServer {
    head: u64,
    next: *const NameServer,
    address: *const u8,
    length: i32,
}
/// Looks at every network card that is here now.
fn adapters<T>(look: impl Fn(&Adapter) -> T) -> Vec<T> {
    // Leave out the addresses of other kinds: they are not read.
    const FLAGS: u32 = 0x1 | 0x2 | 0x4;
    const TOO_SMALL: u32 = 111;
    let mut size = 32 * 1024;
    // u64 keeps the start aligned for the structures inside.
    let mut buffer = Vec::<u64>::new();
    let mut code = TOO_SMALL;
    for _ in 0..4 {
        buffer = vec![0; size as usize / 8 + 1];
        size = (buffer.len() * 8) as u32;
        code = unsafe {
            GetAdaptersAddresses(0, FLAGS, ptr::null(), buffer.as_mut_ptr().cast(), &mut size)
        };
        if code != TOO_SMALL {
            break;
        }
    }
    if code != 0 {
        return Vec::new();
    }
    let first = buffer.as_ptr().cast::<Adapter>();
    // SAFETY: Windows filled the buffer with lists that end with a null, and
    // the buffer outlives every look at them.
    std::iter::successors(unsafe { first.as_ref() }, |now| unsafe {
        now.next.as_ref()
    })
    .map(look)
    .collect()
}
/// Whether the card is here. Windows knows its name a little longer.
pub fn card_is_here(name: &str) -> bool {
    card_number(name).is_some_and(|card| adapters(|adapter| adapter.luid == card).contains(&true))
}
/// Whom Windows asks for names through this network card.
pub fn name_servers(card: u64) -> Vec<IpAddr> {
    adapters(|adapter| (adapter.luid == card).then(|| servers_of(adapter)))
        .into_iter()
        .flatten()
        .flatten()
        .collect()
}
fn servers_of(adapter: &Adapter) -> Vec<IpAddr> {
    // SAFETY: the list belongs to the adapter that is looked at.
    let first = unsafe { adapter.name_server.as_ref() };
    std::iter::successors(first, |now| unsafe { now.next.as_ref() })
        .filter_map(|server| {
            let mut found = Address { bytes: [0; 28] };
            let length = usize::try_from(server.length).ok()?.min(found.bytes.len());
            unsafe { ptr::copy_nonoverlapping(server.address, found.bytes.as_mut_ptr(), length) };
            address(&found).ok()
        })
        .collect()
}
/// The same of the card that carries the internet when our own is left out.
pub fn outer_name_servers() -> Vec<IpAddr> {
    outer_card()
        .map(|(card, _)| name_servers(card))
        .unwrap_or_default()
}
pub fn card_exists(name: &str) -> bool {
    card_number(name).is_some()
}
fn metric(luid: u64) -> Option<u32> {
    let mut row = Interface {
        family: 2,
        luid,
        index: 0,
        between: [0; 32],
        metric: 0,
        rest: [0; 4],
    };
    (unsafe { GetIpInterfaceEntry(&mut row) } == 0).then_some(row.metric)
}
/// The network card that carries the internet when our own tunnel is left out.
fn outer_card() -> Option<(u64, String)> {
    let table = routes(2).ok()?;
    rows(&table)
        .ok()?
        .iter()
        .filter(|route| route.loopback == 0 && route.destination.length == 0)
        .filter_map(|route| {
            let name = alias(route.luid).filter(|name| name != CARD)?;
            let cost = route.metric.saturating_add(metric(route.luid)?);
            Some((cost, route.luid, name))
        })
        .min()
        .map(|(_, luid, name)| (luid, name))
}
pub fn card() -> Option<String> {
    outer_card().map(|(_, name)| name)
}
/// The path to the internet and our own address on it, past our own tunnel.
fn best_route() -> Result<(Route, IpAddr), String> {
    let mut destination = Address { bytes: [0; 28] };
    destination.bytes[..2].copy_from_slice(&2u16.to_ne_bytes());
    destination.bytes[4..8].copy_from_slice(&[1, 1, 1, 1]);
    let mut selected: Route = unsafe { std::mem::zeroed() };
    let mut source = Address { bytes: [0; 28] };
    let card = if card_exists(CARD) {
        outer_card()
    } else {
        None
    };
    let card = card
        .as_ref()
        .map_or(ptr::null(), |(luid, _)| ptr::from_ref(luid));
    let code = unsafe {
        GetBestRoute2(
            card,
            0,
            ptr::null(),
            &destination,
            0,
            &mut selected,
            &mut source,
        )
    };
    if code != 0 || selected.loopback != 0 {
        return Err(format!("Windows default path is unavailable: {code}"));
    }
    Ok((selected, address(&source)?))
}
/// Opens a connection past our own tunnel: Windows keeps a connection on the
/// card whose address it starts from.
pub fn connects_directly(target: SocketAddr, timeout: Duration) -> bool {
    let connected = || {
        let (_, source) = best_route().ok()?;
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None).ok()?;
        socket.bind(&SocketAddr::new(source, 0).into()).ok()?;
        socket.connect_timeout(&target.into(), timeout).ok()
    };
    connected().is_some()
}
struct Owned(*mut Table);
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe {
            FreeMibTable(self.0.cast());
        }
    }
}
fn routes(family: u16) -> Result<Owned, String> {
    let mut table = ptr::null_mut();
    let code = unsafe { GetIpForwardTable2(family, &mut table) };
    if code != 0 || table.is_null() {
        return Err(format!("Windows route observation failed: {code}"));
    }
    Ok(Owned(table))
}
fn rows(table: &Owned) -> Result<&[Route], String> {
    let count = unsafe { (*table.0).count as usize };
    if count > 32768 {
        return Err("Windows route table exceeds observation limit".into());
    }
    Ok(
        unsafe {
            std::slice::from_raw_parts(ptr::addr_of!((*table.0).rows).cast::<Route>(), count)
        },
    )
}
pub fn observe() -> Result<Value, String> {
    let table = routes(0)?;
    let mut routes = rows(&table)?
        .iter()
        .filter(|row| row.loopback == 0)
        .map(route_value)
        .collect::<Result<Vec<_>, _>>()?;
    routes.sort_by_cached_key(Value::to_string);
    let (selected, source) = best_route()?;
    let name = alias(selected.luid).unwrap_or_else(|| format!("Interface {}", selected.index));
    let ip = source.to_string();
    let identity = json!({"luid":selected.luid,"source":ip,"nextHop":address(&selected.next_hop)?.to_string()});
    let key = format!(
        "windows:{}",
        &hash_bytes(identity.to_string().as_bytes())[..24]
    );
    let path = format!(
        "windows-route:{}",
        hash_bytes(
            json!({"routes":routes,"selected":route_value(&selected)?,"source":ip})
                .to_string()
                .as_bytes()
        )
    );
    Ok(
        json!({"key":key,"kind":"windows","label":name,"interface":name,"ip":ip,"evidence":"windows-ip-helper","path":path,"defaultRoute":route_value(&selected)?}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_route_layout_and_ipv4_network_order_match_windows() {
        assert_eq!(std::mem::offset_of!(Table, rows), 8);
        let mut v = Address { bytes: [0; 28] };
        v.bytes[..2].copy_from_slice(&2u16.to_ne_bytes());
        v.bytes[4..8].copy_from_slice(&[100, 64, 0, 1]);
        assert_eq!(address(&v).unwrap().to_string(), "100.64.0.1");
    }
}
