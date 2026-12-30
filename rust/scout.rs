//! What is in the real network this computer is in. It only asks: is anybody there, which doors are open, and what a
//! device says about itself and its neighbours (SNMP). Nothing is changed, and only private addresses are asked.
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr as Ip, SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DOORS: &[(u16, &str)] = &[(22, "ssh"), (23, "telnet"), (53, "dns"), (80, "http"), (443, "https"), (445, "files"), (3389, "remote desktop"), (9100, "printer"), (554, "camera"), (8291, "winbox")];

/// The address of this computer towards the others.
pub fn me() -> Option<Ip> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    // Nothing is sent: the system only decides which card it would take.
    s.connect("192.0.2.1:9").ok()?;
    match s.local_addr().ok()? {
        SocketAddr::V4(a) if !a.ip().is_unspecified() => Some(*a.ip()),
        _ => None,
    }
}

/// `192.168.1.0/24`, `192.168.1.10-60` or one address.
pub fn range(t: &str) -> Result<Vec<Ip>, String> {
    let wrong = || format!("{t} is not a range like 192.168.1.0/24 or 192.168.1.10-60");
    let (from, to) = if let Some((a, l)) = t.split_once('/') {
        let (a, l): (Ip, u32) = (a.parse().map_err(|_| wrong())?, l.parse().map_err(|_| wrong())?);
        if !(20..=32).contains(&l) {
            return Err("at most 4096 addresses at once: /20 or smaller".into());
        }
        let mask = if l == 0 { 0 } else { u32::MAX << (32 - l) };
        let net = u32::from(a) & mask;
        if l >= 31 { (net, net | !mask) } else { (net + 1, (net | !mask) - 1) }
    } else if let Some((a, b)) = t.split_once('-') {
        let a: Ip = a.parse().map_err(|_| wrong())?;
        let o = a.octets();
        let b = b.parse::<u8>().map(|x| Ip::new(o[0], o[1], o[2], x)).or(b.parse()).map_err(|_| wrong())?;
        (u32::from(a), u32::from(b))
    } else {
        let a: Ip = t.parse().map_err(|_| wrong())?;
        (u32::from(a), u32::from(a))
    };
    if to < from || to - from >= 4096 {
        return Err(wrong());
    }
    let own = |i: Ip| i.is_private() || i.is_link_local() || i.is_loopback() || i.octets()[0] == 100 && (64..128).contains(&i.octets()[1]);
    if !own(from.into()) || !own(to.into()) {
        return Err("only private addresses: this looks into your own network, not into those of others".into());
    }
    Ok((from..=to).map(Ip::from).collect())
}

fn quiet(cmd: &str, args: &[&str]) -> Option<(bool, String)> {
    let mut c = Command::new(cmd);
    c.args(args).stdin(Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000);
    let o = c.output().ok()?;
    Some((o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned()))
}

fn pings(ip: Ip) -> bool {
    let a = ip.to_string();
    let args: &[&str] = if cfg!(windows) { &["-n", "1", "-w", "700", &a] } else if cfg!(target_os = "macos") { &["-c", "1", "-t", "1", &a] } else { &["-c", "1", "-W", "1", &a] };
    // Windows calls "unreachable" a success; an answer has a TTL.
    quiet("ping", args).is_some_and(|(ok, t)| ok && t.to_lowercase().contains("ttl"))
}

/// Which network card has which address, as far as this computer has heard.
fn cards() -> BTreeMap<Ip, String> {
    let text = std::fs::read_to_string("/proc/net/arp").ok().or_else(|| quiet("arp", &["-a"]).map(|x| x.1)).unwrap_or_default();
    let mut m = BTreeMap::new();
    for l in text.lines() {
        let w: Vec<&str> = l.split(|c: char| c.is_whitespace() || "()".contains(c)).filter(|x| !x.is_empty()).collect();
        let ip = w.iter().find_map(|x| x.parse::<Ip>().ok());
        let mac = w.iter().find_map(|x| {
            let p: Vec<&str> = x.split([':', '-']).collect();
            (p.len() == 6 && p.iter().all(|h| (1..=2).contains(&h.len()) && u8::from_str_radix(h, 16).is_ok())).then(|| p.iter().map(|h| format!("{:0>2}", h.to_lowercase())).collect::<Vec<_>>().join(":"))
        });
        if let (Some(i), Some(m2)) = (ip, mac.filter(|m| m != "00:00:00:00:00:00" && m != "ff:ff:ff:ff:ff:ff")) {
            m.insert(i, m2);
        }
    }
    m
}

// ---- SNMP version 2c, reading only ----

fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
    let mut b = vec![tag];
    match v.len() {
        n if n < 128 => b.push(n as u8),
        n if n < 256 => b.extend([0x81, n as u8]),
        n => b.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    b.extend(v);
    b
}

fn oid_bytes(o: &[u32]) -> Vec<u8> {
    let mut b = vec![(o[0] * 40 + o[1]) as u8];
    for &x in &o[2..] {
        let mut part = vec![(x & 127) as u8];
        let mut x = x >> 7;
        while x > 0 {
            part.push((x & 127) as u8 | 128);
            x >>= 7;
        }
        b.extend(part.iter().rev());
    }
    b
}

/// Tag, contents and what follows. None when the answer is cut off.
fn open(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&n, rest) = rest.split_first()?;
    let (len, rest) = if n < 128 {
        (n as usize, rest)
    } else {
        let k = (n & 127) as usize;
        if k == 0 || k > 3 || rest.len() < k {
            return None;
        }
        (rest[..k].iter().fold(0usize, |a, x| a << 8 | *x as usize), &rest[k..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

fn read_oid(b: &[u8]) -> Vec<u32> {
    let mut o = vec![];
    let mut x = 0u32;
    for (i, c) in b.iter().enumerate() {
        if i == 0 {
            o.extend([*c as u32 / 40, *c as u32 % 40]);
            continue;
        }
        x = x << 7 | (c & 127) as u32;
        if c & 128 == 0 {
            o.push(x);
            x = 0;
        }
    }
    o
}

struct Snmp {
    s: UdpSocket,
    word: String,
    id: i32,
}

impl Snmp {
    fn new(ip: Ip, port: u16, word: &str) -> Option<Snmp> {
        let s = UdpSocket::bind("0.0.0.0:0").ok()?;
        s.connect((ip, port)).ok()?;
        s.set_read_timeout(Some(Duration::from_millis(700))).ok()?;
        Some(Snmp { s, word: word.into(), id: 1000 })
    }
    /// One value: exactly this one, or the next after it.
    fn ask(&mut self, o: &[u32], next: bool) -> Option<(Vec<u32>, Vec<u8>)> {
        self.id += 1;
        let id = self.id.to_be_bytes();
        let list = tlv(0x30, &tlv(0x30, &[tlv(6, &oid_bytes(o)), vec![5, 0]].concat()));
        let pdu = tlv(if next { 0xa1 } else { 0xa0 }, &[tlv(2, &id), vec![2, 1, 0, 2, 1, 0], list].concat());
        let m = tlv(0x30, &[vec![2, 1, 1], tlv(4, self.word.as_bytes()), pdu].concat());
        for _ in 0..2 {
            self.s.send(&m).ok()?;
            let mut b = [0u8; 4096];
            let Ok(n) = self.s.recv(&mut b) else { continue };
            let (_, m, _) = open(&b[..n])?;
            let (_, _, r) = open(m)?;
            let (_, _, r) = open(r)?;
            let (_, pdu, _) = open(r)?;
            let (_, _, r) = open(pdu)?;
            let (_, err, r) = open(r)?;
            let (_, _, r) = open(r)?;
            let (_, list, _) = open(r)?;
            let (_, one, _) = open(list)?;
            let (_, name, r) = open(one)?;
            let (tag, v, _) = open(r)?;
            // 0x80 to 0x82: there is no such value.
            return (err == [0] && tag < 0x80).then(|| (read_oid(name), v.to_vec()));
        }
        None
    }
    fn text(&mut self, o: &[u32]) -> Option<String> {
        self.ask(o, false).map(|x| clean(&x.1))
    }
    /// A column of a table: what follows the number of the column, and the value.
    fn walk(&mut self, base: &[u32]) -> Vec<(Vec<u32>, Vec<u8>)> {
        let mut out = vec![];
        let mut at = base.to_vec();
        while out.len() < 300 {
            let Some((o, v)) = self.ask(&at, true) else { break };
            if !o.starts_with(base) || o <= at {
                break;
            }
            out.push((o[base.len()..].to_vec(), v));
            at = o;
        }
        out
    }
}

/// Text of a device, without what could upset a terminal.
fn clean(b: &[u8]) -> String {
    if !b.is_empty() && b.len() == 6 && b.iter().any(|c| !(32..127).contains(c)) {
        return b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":");
    }
    let t: String = String::from_utf8_lossy(b).chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    t.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(300).collect()
}

/// Whose device it is, from what it says about itself.
fn vendor(about: &str) -> Option<&'static str> {
    let t = about.to_lowercase();
    [("arista", "arista"), ("cisco", "cisco"), ("huawei", "huawei"), ("comware", "comware"), ("h3c", "comware"), ("junos", "juniper"), ("juniper", "juniper"), ("routeros", "mikrotik"), ("mikrotik", "mikrotik"), ("arubaos-cx", "aruba"), ("aruba", "aruba"), ("nokia", "nokia"), ("sr linux", "nokia"), ("timos", "nokia")]
        .into_iter()
        .find(|x| t.contains(x.0))
        .map(|x| x.1)
}

const SYS: [u32; 7] = [1, 3, 6, 1, 2, 1, 1];
const LLDP: [u32; 10] = [1, 0, 8802, 1, 1, 2, 1, 4, 1, 1];

fn look(ip: Ip, word: &str, port: u16) -> Option<Value> {
    let mut doors = vec![];
    let mut alive = false;
    let hits: Mutex<Vec<usize>> = Mutex::default();
    let refused = AtomicBool::new(false);
    std::thread::scope(|s| {
        for (i, (p, _)) in DOORS.iter().enumerate() {
            let (hits, refused) = (&hits, &refused);
            s.spawn(move || match TcpStream::connect_timeout(&(ip, *p).into(), Duration::from_millis(600)) {
                Ok(_) => hits.lock().unwrap().push(i),
                // Whoever says no is there.
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => refused.store(true, Ordering::Relaxed),
                Err(_) => {}
            });
        }
    });
    let mut open = hits.into_inner().unwrap();
    open.sort();
    for i in open {
        alive = true;
        doors.push(json!({"port": DOORS[i].0, "name": DOORS[i].1}));
    }
    alive = alive || refused.load(Ordering::Relaxed) || pings(ip);
    let mut s = Snmp::new(ip, port, word)?;
    let at = |n: u32| [&SYS[..], &[n, 0]].concat();
    let about = s.text(&at(1));
    if !alive && about.is_none() {
        return None;
    }
    let mut v = json!({"address": ip.to_string(), "doors": doors, "kind": null, "vendor": null, "name": null, "about": about, "neighbors": []});
    if let Some(a) = &about {
        v["name"] = json!(s.text(&at(5)).filter(|n| !n.is_empty()));
        v["vendor"] = json!(vendor(a));
        // What it can do: 2 is a bridge, 4 a router.
        let does = s.ask(&at(7), false).map(|x| x.1.iter().fold(0u32, |a, b| a << 8 | *b as u32)).unwrap_or(0);
        v["kind"] = json!(match (does & 2 != 0, does & 4 != 0) {
            (true, true) => "l3switch",
            (true, false) => "switch",
            (false, true) if vendor(a).is_some() => "router",
            _ if a.to_lowercase().contains("printer") || a.to_lowercase().contains("jetdirect") => "printer",
            _ => "server",
        });
        let col = |n: u32| [&LLDP[..], &[n]].concat();
        let names = s.walk(&col(9));
        let there = s.walk(&col(7));
        let here = s.walk(&[1, 0, 8802, 1, 1, 2, 1, 3, 7, 1, 3]);
        v["neighbors"] = json!(names
            .iter()
            .map(|(k, n)| {
                // Time, own port, number: the own port finds its name.
                let own = k.get(1).and_then(|p| here.iter().find(|h| h.0 == [*p])).map(|h| clean(&h.1));
                json!({"name": clean(n), "port": own, "their_port": there.iter().find(|t| t.0 == *k).map(|t| clean(&t.1))})
            })
            .collect::<Vec<_>>());
    }
    if v["kind"].is_null() {
        let has = |p: u16| v["doors"].as_array().unwrap().iter().any(|d| d["port"] == p);
        v["kind"] = json!(if has(9100) { "printer" } else if has(8291) { "router" } else if has(53) && (has(80) || has(443)) { "router" } else if has(80) || has(443) || has(53) { "server" } else { "host" });
    }
    Some(v)
}

#[derive(Default)]
pub struct Search {
    pub total: usize,
    pub asked: AtomicUsize,
    pub found: Mutex<Vec<Value>>,
    pub stop: AtomicBool,
    pub done: AtomicBool,
}

impl Search {
    /// Begins to look, in the background.
    pub fn start(area: Option<&str>, word: &str, port: u16) -> Result<(Arc<Search>, String), String> {
        let own = me();
        let area = match (area, own) {
            (Some(a), _) => a.to_string(),
            (None, Some(m)) => {
                let o = m.octets();
                format!("{}.{}.{}.0/24", o[0], o[1], o[2])
            }
            _ => return Err("this computer is in no network; name a range, for example 192.168.1.0/24".into()),
        };
        let list = Arc::new(range(&area)?);
        let s = Arc::new(Search { total: list.len(), ..Default::default() });
        let next = Arc::new(AtomicUsize::new(0));
        let left = Arc::new(AtomicUsize::new(0));
        let n = 48.min(list.len());
        left.store(n, Ordering::Relaxed);
        for _ in 0..n {
            let (s, list, next, left, word) = (s.clone(), list.clone(), next.clone(), left.clone(), word.to_string());
            std::thread::spawn(move || {
                while !s.stop.load(Ordering::Relaxed) {
                    let Some(ip) = list.get(next.fetch_add(1, Ordering::Relaxed)) else { break };
                    if let Some(mut v) = look(*ip, &word, port) {
                        v["me"] = json!(own == Some(*ip));
                        s.found.lock().unwrap().push(v);
                    }
                    s.asked.fetch_add(1, Ordering::Relaxed);
                }
                if left.fetch_sub(1, Ordering::Relaxed) == 1 {
                    let cards = cards();
                    for v in s.found.lock().unwrap().iter_mut() {
                        v["mac"] = json!(v["address"].as_str().and_then(|a| a.parse().ok()).and_then(|a: Ip| cards.get(&a)));
                    }
                    s.done.store(true, Ordering::Relaxed);
                }
            });
        }
        Ok((s, area))
    }

    pub fn state(&self) -> Value {
        let mut l = self.found.lock().unwrap().clone();
        l.sort_by_key(|v| v["address"].as_str().and_then(|a| a.parse::<Ip>().ok()));
        json!({"total": self.total, "asked": self.asked.load(Ordering::Relaxed), "done": self.done.load(Ordering::Relaxed), "found": l})
    }
}
