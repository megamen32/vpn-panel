//! Read-only route identity from the Windows IP Helper API. Any observed route
//! table change invalidates old egress evidence; no route is created here.
use crate::runtime_update::hash_bytes;
use serde_json::{json, Value};
use std::{
    ffi::c_void,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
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
pub fn observe() -> Result<Value, String> {
    let mut table = ptr::null_mut();
    let code = unsafe { GetIpForwardTable2(0, &mut table) };
    if code != 0 || table.is_null() {
        return Err(format!("Windows route observation failed: {code}"));
    }
    struct Owned(*mut Table);
    impl Drop for Owned {
        fn drop(&mut self) {
            unsafe {
                FreeMibTable(self.0.cast());
            }
        }
    }
    let table = Owned(table);
    let count = unsafe { (*table.0).count as usize };
    if count > 32768 {
        return Err("Windows route table exceeds observation limit".into());
    }
    let rows = unsafe {
        std::slice::from_raw_parts(ptr::addr_of!((*table.0).rows).cast::<Route>(), count)
    };
    let mut routes = rows
        .iter()
        .filter(|row| row.loopback == 0)
        .map(route_value)
        .collect::<Result<Vec<_>, _>>()?;
    routes.sort_by_cached_key(Value::to_string);
    let mut destination = Address { bytes: [0; 28] };
    destination.bytes[..2].copy_from_slice(&2u16.to_ne_bytes());
    destination.bytes[4..8].copy_from_slice(&[1, 1, 1, 1]);
    let mut selected: Route = unsafe { std::mem::zeroed() };
    let mut source = Address { bytes: [0; 28] };
    let code = unsafe {
        GetBestRoute2(
            ptr::null(),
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
    let mut alias = [0u16; 257];
    let name =
        if unsafe { ConvertInterfaceLuidToAlias(&selected.luid, alias.as_mut_ptr(), alias.len()) }
            == 0
        {
            String::from_utf16_lossy(
                &alias[..alias.iter().position(|v| *v == 0).unwrap_or(alias.len())],
            )
        } else {
            format!("Interface {}", selected.index)
        };
    let ip = address(&source)?.to_string();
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
