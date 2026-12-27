//! /flows exposes cumulative counts for connections handled by the core.
//! For system-routed IPv4 TCP sockets without counters, sample only matching
//! PID + remote endpoints. Never send command lines, exe paths or PIDs to UI.
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    mem::size_of,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    ptr::null_mut,
};
use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::AF_INET};

fn cn(ip: Ipv4Addr) -> bool {
    static DATA: &[u8] = include_bytes!("../../engine/cn-v4.bin");
    let address = u32::from(ip);
    let prefix = |i: usize| u32::from_be_bytes(DATA[i * 5..i * 5 + 4].try_into().unwrap());
    let (mut a, mut b) = (0, DATA.len() / 5);
    while a < b {
        let m = (a + b) / 2;
        if prefix(m) <= address {
            a = m + 1
        } else {
            b = m
        }
    }
    if a == 0 {
        return false;
    }
    let i = a - 1;
    (address ^ prefix(i)).leading_zeros() >= DATA[i * 5 + 4] as u32
}

#[derive(Copy, Clone, Hash, Eq, PartialEq)]
struct Key {
    pid: u32,
    local: u32,
    port: u32,
    remote: u32,
    dest: u32,
}
impl Key {
    fn row(self) -> MIB_TCPROW_LH {
        MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 { dwState: 5 },
            dwLocalAddr: self.local,
            dwLocalPort: self.port,
            dwRemoteAddr: self.remote,
            dwRemotePort: self.dest,
        }
    }
    fn dest(self) -> SocketAddrV4 {
        SocketAddrV4::new(
            Ipv4Addr::from(self.remote.to_ne_bytes()),
            u16::from_be(self.dest as u16),
        )
    }
    fn set(self, enabled: bool) -> bool {
        let flag = TCP_ESTATS_DATA_RW_v0 {
            EnableCollection: enabled,
        };
        unsafe {
            SetPerTcpConnectionEStats(
                &self.row(),
                TcpConnectionEstatsData,
                (&flag as *const TCP_ESTATS_DATA_RW_v0).cast(),
                0,
                size_of_val(&flag) as u32,
                0,
            ) == 0
        }
    }
    fn sample(self) -> Option<(bool, u64, u64)> {
        let mut flag = TCP_ESTATS_DATA_RW_v0::default();
        let mut data = TCP_ESTATS_DATA_ROD_v0::default();
        let rc = unsafe {
            GetPerTcpConnectionEStats(
                &self.row(),
                TcpConnectionEstatsData,
                (&mut flag as *mut TCP_ESTATS_DATA_RW_v0).cast(),
                0,
                size_of_val(&flag) as u32,
                null_mut(),
                0,
                0,
                (&mut data as *mut TCP_ESTATS_DATA_ROD_v0).cast(),
                0,
                size_of_val(&data) as u32,
            )
        };
        (rc == 0).then_some((flag.EnableCollection, data.DataBytesOut, data.DataBytesIn))
    }
}
fn sockets() -> Option<Vec<Key>> {
    socket_rows(5)
}
pub fn listener_owned(port: u16, pid: u32) -> bool {
    socket_rows(2).is_some_and(|rows| {
        rows.iter().any(|k| {
            k.pid == pid
                && k.local.to_ne_bytes() == [127, 0, 0, 1]
                && u16::from_be(k.port as u16) == port
        })
    })
}
fn socket_rows(state: u32) -> Option<Vec<Key>> {
    let mut bytes = 65536u32;
    for _ in 0..3 {
        if bytes > 8_000_000 {
            return None;
        }
        let mut buf = vec![0u32; (bytes as usize).div_ceil(4)];
        let code = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut bytes,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if code == 122 {
            continue;
        }
        if code != 0 || buf.is_empty() {
            return None;
        }
        let n = buf[0] as usize;
        if n * size_of::<MIB_TCPROW_OWNER_PID>() > buf.len() * 4 - 4 {
            return None;
        }
        let rows = unsafe {
            std::slice::from_raw_parts(buf[1..].as_ptr().cast::<MIB_TCPROW_OWNER_PID>(), n)
        };
        return Some(
            rows.iter()
                .filter(|r| r.dwState == state)
                .map(|r| Key {
                    pid: r.dwOwningPid,
                    local: r.dwLocalAddr,
                    port: r.dwLocalPort,
                    remote: r.dwRemoteAddr,
                    dest: r.dwRemotePort,
                })
                .collect(),
        );
    }
    None
}

#[derive(Default)]
pub struct Meter {
    // Only disable counters we enabled. Pre-existing counters are left alone.
    armed: HashSet<Key>,
    token: HashMap<Key, u64>,
    seq: u64,
}
impl Meter {
    pub fn reset(&mut self) {
        if !self.armed.is_empty() {
            for k in sockets().unwrap_or_default() {
                if self.armed.contains(&k) {
                    k.set(false);
                }
            }
        }
        self.armed.clear();
        self.token.clear();
    }
    pub fn collect(&mut self, doc: &Value) -> Value {
        let mut items = Vec::new();
        let mut targets = HashMap::new();
        let mut partial = false;
        let Some(flows) = doc["flows"].as_array() else {
            return Value::Null;
        };
        for f in flows {
            let raw = f["addr"].as_str().unwrap_or("");
            let Ok(addr) = raw.parse::<SocketAddr>() else {
                // The SOCKS ingress preserves host:port rather than an IP.
                if let Some((name, port)) = raw.rsplit_once(':') {
                    let id = f["id"].as_str().unwrap_or("");
                    if f["counted"] == true
                        && !id.is_empty()
                        && id.len() <= 24
                        && id.bytes().all(|b| b.is_ascii_digit())
                        && port.parse::<u16>().is_ok()
                        && name.len() <= 253
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
                    {
                        let app = f["app"]
                            .as_str()
                            .unwrap_or("")
                            .rsplit(['/', '\\'])
                            .next()
                            .unwrap_or("");
                        items.push(json!([
                            id,
                            name.to_ascii_lowercase(),
                            app,
                            f["exit"].as_str().is_some_and(|x| !x.is_empty()),
                            f["up"],
                            f["down"],
                            false
                        ]));
                    }
                }
                continue;
            };
            let ip = addr.ip();
            if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
                continue;
            }
            let app = f["app"]
                .as_str()
                .unwrap_or("")
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("");
            let app = if app.len() <= 100 { app } else { "" };
            let name = f["name"]
                .as_str()
                .filter(|n| !n.is_empty() && n.len() <= 253 && n.is_ascii())
                .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
                .unwrap_or_else(|| ip.to_string());
            let proxy = f["exit"].as_str().is_some_and(|s| !s.is_empty());
            let candidate = proxy
                && matches!(ip,std::net::IpAddr::V4(v) if cn(v))
                && name.parse::<std::net::IpAddr>().is_err();
            if f["counted"] == true {
                let Some(id) = f["id"].as_str() else { continue };
                if id.len() > 24 || !id.bytes().all(|x| x.is_ascii_digit()) {
                    continue;
                }
                items.push(json!([id, name, app, proxy, f["up"], f["down"], candidate]));
            } else if !proxy
                && f["proto"]
                    .as_str()
                    .is_some_and(|p| p.eq_ignore_ascii_case("tcp"))
            {
                if let (Some(pid), SocketAddr::V4(dst)) = (f["pid"].as_u64(), addr) {
                    targets.insert((pid as u32, dst), (name, app));
                }
            }
        }
        if !targets.is_empty() || !self.armed.is_empty() {
            if let Some(rows) = sockets() {
                let live: HashSet<_> = rows.iter().copied().collect();
                self.armed.retain(|k| live.contains(k));
                self.token.retain(|k, _| live.contains(k));
                for k in rows {
                    let Some((host, app)) = targets.get(&(k.pid, k.dest())) else {
                        continue;
                    };
                    let Some((enabled, up, down)) = k.sample() else {
                        partial = true;
                        continue;
                    };
                    if !enabled {
                        if !k.set(true) {
                            partial = true;
                            continue;
                        }
                        self.armed.insert(k);
                    }
                    let id = self.token.entry(k).or_insert_with(|| {
                        self.seq += 1;
                        self.seq
                    });
                    items.push(json!([format!("w{id}"), host, app, false, up, down, false]));
                }
            } else {
                partial = true
            }
        }
        // Budget under the helper pipe limit including the status envelope.
        let mut budget = 420_000usize;
        items.retain(|row| {
            let n = row.to_string().len() + 1;
            if n > budget {
                partial = true;
                return false;
            }
            budget -= n;
            true
        });
        json!({"rows":items,"partial":partial})
    }
}
impl Drop for Meter {
    fn drop(&mut self) {
        self.reset()
    }
}
#[test]
fn local_socket_table() {
    use std::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    assert!(listener_owned(addr.port(), std::process::id()));
    assert!(!listener_owned(addr.port(), 0));
    let client = TcpStream::connect(addr).unwrap();
    let (_other, _) = listener.accept().unwrap();
    let key = sockets()
        .unwrap()
        .into_iter()
        .find(|k| k.pid == std::process::id() && SocketAddr::V4(k.dest()) == addr)
        .unwrap();
    assert_eq!(
        u16::from_be(key.port as u16),
        client.local_addr().unwrap().port()
    );
    // Some systems deny EStats to an unelevated client or on loopback.
    if let Some((false, _, _)) = key.sample() {
        if key.set(true) {
            let counters = key.sample();
            key.set(false);
            assert!(matches!(counters, Some((true, _, _))));
        }
    }
}
#[test]
fn traffic_projection() {
    assert!(cn(Ipv4Addr::new(223, 5, 5, 5)));
    assert!(!cn(Ipv4Addr::new(8, 8, 8, 8)));
    let mut m = Meter::default();
    let data=m.collect(&json!({"flows":[{"id":"18446744073709551612","addr":"223.5.5.5:443","name":"A.EXAMPLE.","exe":"hidden-path","app":"Test.exe","counted":true,"up":1,"down":2,"exit":"current"},{"id":"23","addr":"[2001:db8::1]:443","counted":true,"up":7,"down":3}]}));
    assert_eq!(
        data["rows"][0],
        json!([
            "18446744073709551612",
            "a.example",
            "Test.exe",
            true,
            1,
            2,
            true
        ])
    );
    assert_eq!(data["rows"][1][1], "2001:db8::1");
    assert!(!data.to_string().contains("hidden-path"));
}
