//! Narrow, on-link multicast routes. Never modify the default route or an
//! administrator's existing host routes. Short leases survive a helper crash
//! for at most two minutes. The UI's regular status calls renew them.
use std::{
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
    Networking::WinSock::*,
};

const GROUPS: [[u8; 4]; 3] = [[224, 0, 0, 167], [224, 0, 0, 251], [239, 255, 255, 250]];
const TTL: u32 = 120;

fn addr(ip: [u8; 4]) -> SOCKADDR_INET {
    let mut a = SOCKADDR_IN::default();
    a.sin_family = AF_INET;
    a.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip);
    SOCKADDR_INET { Ipv4: a }
}
fn routes() -> Vec<MIB_IPFORWARD_ROW2> {
    unsafe {
        let mut table = ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return Vec::new();
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
                .to_vec();
        FreeMibTable(table.cast());
        rows
    }
}
fn physical_cost(r: &MIB_IPFORWARD_ROW2) -> Option<u32> {
    if r.DestinationPrefix.PrefixLength != 0 || r.Loopback {
        return None;
    }
    unsafe {
        let mut info = MIB_IF_ROW2 {
            InterfaceLuid: r.InterfaceLuid,
            ..Default::default()
        };
        let mut ip = MIB_IPINTERFACE_ROW {
            Family: AF_INET,
            InterfaceLuid: r.InterfaceLuid,
            ..Default::default()
        };
        if GetIfEntry2(&mut info) != 0
            || info.OperStatus != IfOperStatusUp
            || !matches!(info.Type, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
            || info.InterfaceAndOperStatusFlags._bitfield & 1 == 0
            || GetIpInterfaceEntry(&mut ip) != 0
            || !ip.Connected
        {
            return None;
        }
        Some(r.Metric.saturating_add(ip.Metric))
    }
}

/// Compare only in process. Neither the interface nor the gateway is exported.
pub fn physical_route() -> Option<(u32, u32)> {
    routes()
        .iter()
        .filter_map(|r| Some((physical_cost(r)?, r)))
        .min_by_key(|(cost, _)| *cost)
        .map(|(_, r)| {
            (r.InterfaceIndex, unsafe {
                r.NextHop.Ipv4.sin_addr.S_un.S_addr
            })
        })
}

#[derive(Default)]
pub struct Discovery {
    owned: Vec<MIB_IPFORWARD_ROW2>,
    checked: Option<Instant>,
    pub note: String,
}
fn ours(key: &MIB_IPFORWARD_ROW2) -> bool {
    let mut current = *key;
    unsafe {
        GetIpForwardEntry2(&mut current) == 0
            && current.Protocol == MIB_IPPROTO_NETMGMT
            && current.Metric == key.Metric
            && current.ValidLifetime <= TTL
            && !current.Immortal
    }
}
impl Discovery {
    pub fn clear(&mut self) {
        for r in self.owned.drain(..) {
            if ours(&r) {
                unsafe {
                    DeleteIpForwardEntry2(&r);
                }
            }
        }
        self.note.clear();
        self.checked = None;
    }
    pub fn refresh(&mut self) {
        if self
            .checked
            .is_some_and(|t| t.elapsed() < Duration::from_secs(30))
        {
            return;
        }
        let mut table = routes();
        let Some((_, nic)) = table
            .iter()
            .filter_map(|r| Some((physical_cost(r)?, r)))
            .min_by_key(|p| p.0)
            .map(|(cost, r)| (cost, *r))
        else {
            self.clear();
            self.checked = Some(Instant::now());
            self.note = "未找到可用的以太网或 Wi-Fi 默认网卡".into();
            return;
        };
        if self
            .owned
            .iter()
            .any(|r| r.InterfaceIndex != nic.InterfaceIndex)
        {
            self.clear();
            table = routes();
        }
        self.checked = Some(Instant::now());
        self.owned.retain(|r| {
            if !ours(r) {
                return false;
            }
            // A failed renewal can leave the original short lease alive.
            // Keep the key for explicit cleanup in that case.
            unsafe { SetIpForwardEntry2(r) == 0 || ours(r) }
        });
        let mut covered = 0;
        let mut local_send = String::new();
        for group in GROUPS {
            let existing = table.iter().find(|r| {
                r.DestinationPrefix.PrefixLength == 32
                    && unsafe { r.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr }
                        == u32::from_ne_bytes(group)
            });
            if let Some(r) = existing {
                if r.InterfaceIndex == nic.InterfaceIndex {
                    covered += 1
                } else if group == GROUPS[0] {
                    local_send = " · LocalSend 已有其他路由".into();
                }
                continue;
            }
            let mut r = MIB_IPFORWARD_ROW2::default();
            unsafe {
                InitializeIpForwardEntry(&mut r);
            }
            r.InterfaceLuid = nic.InterfaceLuid;
            r.InterfaceIndex = nic.InterfaceIndex;
            r.DestinationPrefix.Prefix = addr(group);
            r.DestinationPrefix.PrefixLength = 32;
            r.NextHop = addr([0; 4]);
            r.Protocol = MIB_IPPROTO_NETMGMT;
            r.Metric = 4;
            r.ValidLifetime = TTL;
            r.PreferredLifetime = TTL;
            r.Immortal = false;
            let code = unsafe { CreateIpForwardEntry2(&r) };
            if code == 0 {
                self.owned.push(r);
                covered += 1;
            } else if group == GROUPS[0] {
                local_send = format!(" · LocalSend 路由错误 {code}");
            }
        }
        self.note = format!(
            "网卡 #{} · 发现路由 {covered}/3{local_send}",
            nic.InterfaceIndex
        );
    }
}
impl Drop for Discovery {
    fn drop(&mut self) {
        self.clear()
    }
}
#[test]
fn local_routes_read_only() {
    let table = routes();
    let count = table.iter().filter_map(physical_cost).count();
    eprintln!("Eligible default routes: {count}");
    assert!(!table.is_empty());
}
#[test]
fn local_groups_only() {
    assert!(GROUPS
        .iter()
        .all(|g| std::net::Ipv4Addr::from(*g).is_multicast()));
    assert_eq!(
        unsafe { addr(GROUPS[0]).Ipv4.sin_addr.S_un.S_addr.to_ne_bytes() },
        [224, 0, 0, 167]
    );
}
