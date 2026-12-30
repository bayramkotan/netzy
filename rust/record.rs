//! Recordings of Wireshark and tcpdump, read back: who said what to whom. The frames come from anywhere, so every
//! length is doubted.
use serde_json::{json, Value};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

/// Frames with the time in microseconds and their full length.
type Frames = Vec<(u64, Vec<u8>, usize)>;
const MOST: usize = 20_000;

pub fn open(b: &[u8]) -> Result<Frames, String> {
    let le = |a: usize| b.get(a..a + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()));
    match le(0) {
        Some(0xa1b2_c3d4 | 0xa1b2_3c4d | 0xd4c3_b2a1 | 0x4d3c_b2a1) => old(b),
        Some(0x0a0d_0d0a) => new(b),
        _ => Err("this is not a recording of Wireshark (pcap or pcapng)".into()),
    }
}

fn number(b: &[u8], at: usize, big: bool) -> Option<u32> {
    let x: [u8; 4] = b.get(at..at + 4)?.try_into().ok()?;
    Some(if big { u32::from_be_bytes(x) } else { u32::from_le_bytes(x) })
}

fn ethernet(link: u32) -> Result<(), String> {
    if link == 1 { Ok(()) } else { Err(format!("only recordings of Ethernet can be read; this one has link type {link}")) }
}

fn old(b: &[u8]) -> Result<Frames, String> {
    let magic = u32::from_le_bytes(b[..4].try_into().unwrap());
    let big = matches!(magic, 0xd4c3_b2a1 | 0x4d3c_b2a1);
    let nano = matches!(magic, 0xa1b2_3c4d | 0x4d3c_b2a1);
    ethernet(number(b, 20, big).ok_or("the file is cut off")? & 0xffff)?;
    let mut out = vec![];
    let mut at = 24;
    while out.len() < MOST {
        let (Some(s), Some(f), Some(n), Some(full)) = (number(b, at, big), number(b, at + 4, big), number(b, at + 8, big), number(b, at + 12, big)) else { break };
        let Some(x) = b.get(at + 16..(at + 16).saturating_add(n as usize)) else { break };
        out.push((s as u64 * 1_000_000 + if nano { f / 1000 } else { f } as u64, x.to_vec(), full as usize));
        at += 16 + n as usize;
    }
    Ok(out)
}

fn new(b: &[u8]) -> Result<Frames, String> {
    let mut out: Frames = vec![];
    let (mut at, mut big) = (0, false);
    // Link type and ticks per second of every card.
    let mut cards: Vec<(u32, u64)> = vec![];
    while out.len() < MOST {
        let Some(kind) = number(b, at, big) else { break };
        if kind == 0x0a0d_0d0a {
            big = number(b, at + 8, false) == Some(0x4d3c_2b1a);
            cards.clear();
        }
        let Some(len) = number(b, at + 4, big).map(|x| x as usize).filter(|n| *n >= 12) else { break };
        let Some(x) = b.get(at..at.saturating_add(len)) else { break };
        match kind {
            1 => {
                let link = number(x, 8, big).unwrap_or(0);
                let link = if big { link >> 16 } else { link & 0xffff };
                let mut ticks = 1_000_000;
                let mut o = 16;
                while let Some(h) = number(x, o, big) {
                    let (code, n) = if big { (h >> 16, h & 0xffff) } else { (h & 0xffff, h >> 16) };
                    if code == 0 {
                        break;
                    }
                    if code == 9 {
                        let r = x.get(o + 4).copied().unwrap_or(6);
                        ticks = if r & 128 != 0 { 1u64 << (r & 63) } else { 10u64.pow((r as u32).min(18)) };
                    }
                    o += 4 + (n as usize).div_ceil(4) * 4;
                }
                cards.push((link, ticks));
            }
            6 => {
                let (Some(i), Some(hi), Some(lo), Some(n), Some(full)) = (number(x, 8, big), number(x, 12, big), number(x, 16, big), number(x, 20, big), number(x, 24, big)) else { break };
                let (link, ticks) = cards.get(i as usize).copied().unwrap_or((1, 1_000_000));
                if link == 1 {
                    if let Some(d) = x.get(28..28usize.saturating_add(n as usize)) {
                        let t = (hi as u128) << 32 | lo as u128;
                        out.push(((t * 1_000_000 / ticks as u128) as u64, d.to_vec(), full as usize));
                    }
                }
            }
            _ => {}
        }
        at += len;
    }
    if out.is_empty() {
        ethernet(cards.iter().map(|c| c.0).find(|l| *l != 1).unwrap_or(1))?;
    }
    Ok(out)
}

struct See<'a> {
    b: &'a [u8],
    layers: Vec<Value>,
    from: String,
    to: String,
    proto: String,
    info: String,
}

const PORTS: &[(u16, &str)] = &[
    (20, "ftp"), (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"), (53, "dns"), (67, "dhcp"), (68, "dhcp"), (69, "tftp"), (80, "http"), (110, "pop3"), (123, "ntp"), (143, "imap"), (161, "snmp"), (162, "snmp"), (179, "bgp"), (389, "ldap"),
    (443, "https"), (445, "smb"), (500, "ipsec"), (514, "syslog"), (520, "rip"), (587, "smtp"), (853, "dns"), (993, "imap"), (1812, "radius"), (1813, "radius"), (1900, "ssdp"), (3306, "mysql"), (3389, "rdp"), (4500, "ipsec"), (5060, "sip"), (5353, "mdns"), (5355, "llmnr"), (51820, "wireguard"),
];

impl See<'_> {
    fn u8(&self, at: usize) -> u8 {
        self.b.get(at).copied().unwrap_or(0)
    }
    fn u16(&self, at: usize) -> u16 {
        (self.u8(at) as u16) << 8 | self.u8(at + 1) as u16
    }
    fn u32(&self, at: usize) -> u32 {
        (self.u16(at) as u32) << 16 | self.u16(at + 2) as u32
    }
    fn mac(&self, at: usize) -> String {
        (0..6).map(|i| format!("{:02x}", self.u8(at + i))).collect::<Vec<_>>().join(":")
    }
    fn v4(&self, at: usize) -> String {
        Ipv4Addr::from(self.u32(at)).to_string()
    }
    fn v6(&self, at: usize) -> String {
        let b: [u8; 16] = std::array::from_fn(|i| self.u8(at + i));
        Ipv6Addr::from(b).to_string()
    }
    fn layer(&mut self, name: &str, at: usize, len: usize) {
        let len = len.min(self.b.len().saturating_sub(at));
        self.layers.push(json!({"name": name, "at": at, "len": len, "fields": []}));
    }
    fn f(&mut self, key: &str, name: &str, at: usize, len: usize, value: impl Into<String>) {
        let len = len.min(self.b.len().saturating_sub(at));
        if len == 0 {
            return; // the recording ends before it
        }
        let v = json!({"key": key, "name": name, "value": value.into(), "at": at, "len": len});
        self.layers.last_mut().unwrap()["fields"].as_array_mut().unwrap().push(v);
    }

    fn frame(&mut self) {
        (self.from, self.to) = (self.mac(6), self.mac(0));
        let mut at = 12;
        self.layer("Ethernet", 0, 14);
        let (d, s) = (self.to.clone(), self.from.clone());
        self.f("mac.dst", "Destination", 0, 6, d);
        self.f("mac.src", "Source", 6, 6, s);
        while matches!(self.u16(at), 0x8100 | 0x88a8) && at < 24 {
            let v = self.u16(at + 2) & 0xfff;
            self.f("vlan", "802.1Q Tag", at, 4, format!("VLAN {v}"));
            at += 4;
        }
        let kind = self.u16(at);
        let body = at + 2;
        self.layers[0]["len"] = json!(body.min(self.b.len()));
        if kind < 0x600 {
            self.f("length", "Length", at, 2, kind.to_string());
            self.proto = "llc".into();
            self.info = match (self.u8(body), self.u16(body + 6)) {
                (0x42, _) => "spanning tree: BPDU".into(),
                (0xaa, 0x2000) => "CDP: a Cisco device introduces itself".into(),
                (0xaa, 0x010b) => "spanning tree: BPDU".into(),
                _ => "802.3 frame".into(),
            };
            if self.info.starts_with("spanning") {
                self.proto = "stp".into();
            }
            return;
        }
        let what = match kind { 0x800 => "IPv4", 0x806 => "ARP", 0x86dd => "IPv6", 0x88cc => "LLDP", 0x8809 => "LACP", 0x888e => "802.1X", _ => "other" };
        self.f("type", "Type", at, 2, format!("0x{kind:04x} ({what})"));
        match kind {
            0x800 => self.ip4(body),
            0x86dd => self.ip6(body),
            0x806 => self.arp(body),
            _ => {
                self.proto = what.to_lowercase();
                self.info = match kind {
                    0x88cc => "a device tells its neighbours who it is".into(),
                    _ => format!("type 0x{kind:04x}"),
                };
                self.rest(what, body);
            }
        }
    }

    fn rest(&mut self, name: &str, at: usize) {
        let n = self.b.len().saturating_sub(at);
        if n > 0 {
            self.layer(name, at, n);
            self.f("data", "Data", at, n, format!("{n} bytes"));
        }
    }

    fn arp(&mut self, a: usize) {
        self.layer("ARP", a, 28);
        let (op, sm, si, tm, ti) = (self.u16(a + 6), self.mac(a + 8), self.v4(a + 14), self.mac(a + 18), self.v4(a + 24));
        self.info = if op == 1 { format!("who has {ti}? tell {si}") } else { format!("{si} is at {sm}") };
        (self.from, self.to, self.proto) = (si.clone(), ti.clone(), "arp".into());
        self.f("ask", "Operation", a + 6, 2, if op == 1 { "1 (request)".to_string() } else { format!("{op} (reply)") });
        self.f("mac.src", "Sender MAC", a + 8, 6, sm);
        self.f("ip.src", "Sender IP", a + 14, 4, si);
        self.f("arp.tmac", "Target MAC", a + 18, 6, tm);
        self.f("ip.dst", "Target IP", a + 24, 4, ti);
    }

    fn ip4(&mut self, a: usize) {
        let head = ((self.u8(a) & 15) as usize * 4).max(20);
        let total = self.u16(a + 2) as usize;
        let p = self.u8(a + 9);
        (self.from, self.to) = (self.v4(a + 12), self.v4(a + 16));
        self.layer("IPv4", a, head);
        self.f("ip.version", "Version, Header Length", a, 1, format!("{}, {head} bytes", self.u8(a) >> 4));
        self.f("ip.dscp", "DSCP, ECN", a + 1, 1, format!("{}, {}", self.u8(a + 1) >> 2, self.u8(a + 1) & 3));
        self.f("length", "Total Length", a + 2, 2, format!("{total} bytes"));
        self.f("ip.id", "Identification, Flags", a + 4, 4, format!("0x{:04x}, 0x{:04x}", self.u16(a + 4), self.u16(a + 6)));
        self.f("ip.ttl", "Time to Live", a + 8, 1, self.u8(a + 8).to_string());
        self.f("ip.protocol", "Protocol", a + 9, 1, p.to_string());
        self.f("checksum", "Header Checksum", a + 10, 2, format!("0x{:04x}", self.u16(a + 10)));
        let (s, d) = (self.from.clone(), self.to.clone());
        self.f("ip.src", "Source Address", a + 12, 4, s);
        self.f("ip.dst", "Destination Address", a + 16, 4, d);
        if self.u16(a + 6) & 0x1fff != 0 {
            (self.proto, self.info) = ("ip".into(), "a later piece of a packet that was cut".into());
            return self.rest("Data", a + head);
        }
        // Padding of short frames does not belong to the packet.
        let end = if total >= head { a + total } else { self.b.len() };
        self.b = &self.b[..end.min(self.b.len())];
        self.inside(p, a + head);
    }

    fn ip6(&mut self, a: usize) {
        (self.from, self.to) = (self.v6(a + 8), self.v6(a + 24));
        let len = self.u16(a + 4) as usize;
        self.layer("IPv6", a, 40);
        self.f("length", "Payload Length", a + 4, 2, format!("{len} bytes"));
        self.f("ip.protocol", "Next Header", a + 6, 1, self.u8(a + 6).to_string());
        self.f("ip.ttl", "Hop Limit", a + 7, 1, self.u8(a + 7).to_string());
        let (s, d) = (self.from.clone(), self.to.clone());
        self.f("ip.src", "Source Address", a + 8, 16, s);
        self.f("ip.dst", "Destination Address", a + 24, 16, d);
        self.b = &self.b[..(a + 40 + len).min(self.b.len())];
        let (mut p, mut at) = (self.u8(a + 6), a + 40);
        while matches!(p, 0 | 43 | 60) && at < self.b.len() {
            (p, at) = (self.u8(at), at + (self.u8(at + 1) as usize + 1) * 8);
        }
        self.inside(p, at);
    }

    fn inside(&mut self, p: u8, a: usize) {
        match p {
            6 => self.tcp(a),
            17 => self.udp(a),
            1 | 58 => {
                let (t, c) = (self.u8(a), self.u8(a + 1));
                let four = p == 1;
                let what = match (four, t) {
                    (true, 8) => format!("echo request {}", self.u16(a + 6)),
                    (true, 0) => format!("echo reply {}", self.u16(a + 6)),
                    (true, 11) => "time exceeded".into(),
                    (true, 3) if c == 3 => "port unreachable".into(),
                    (true, 3) => "host unreachable".into(),
                    (false, 128) => "echo request over IPv6".into(),
                    (false, 129) => "echo reply over IPv6".into(),
                    (false, 133) => "router solicitation: is there a router?".into(),
                    (false, 134) => "router advertisement".into(),
                    (false, 135) => format!("neighbor solicitation: who has {}?", self.v6(a + 8)),
                    (false, 136) => format!("neighbor advertisement: {}", self.v6(a + 8)),
                    _ => format!("type {t}, code {c}"),
                };
                self.proto = if four { "icmp" } else { "ipv6" }.into();
                self.layer(if four { "ICMP" } else { "ICMPv6" }, a, usize::MAX);
                self.f("step", "Type, Code", a, 2, format!("{t}, {c} ({what})"));
                self.f("checksum", "Checksum", a + 2, 2, format!("0x{:04x}", self.u16(a + 2)));
                let n = self.b.len().saturating_sub(a + 8);
                self.f("data", "Data", a + 8, n, format!("{n} bytes"));
                self.info = what;
            }
            _ => {
                let name = match p { 2 => "igmp", 47 => "gre", 50 => "esp", 51 => "ah", 88 => "eigrp", 89 => "ospf", 112 => "vrrp", _ => "ip" };
                (self.proto, self.info) = (name.into(), match p { 89 => format!("OSPF type {}", self.u8(a + 1)), 50 => "encrypted packet".into(), _ => format!("IP protocol {p}") });
                self.rest(&name.to_uppercase(), a);
            }
        }
    }

    fn known(s: u16, d: u16) -> Option<&'static str> {
        PORTS.iter().find(|p| p.0 == d).or(PORTS.iter().find(|p| p.0 == s)).map(|p| p.1)
    }

    fn doors(&mut self, a: usize) -> (u16, u16) {
        let (s, d) = (self.u16(a), self.u16(a + 2));
        self.f("port.src", "Source Port", a, 2, s.to_string());
        self.f("port.dst", "Destination Port", a + 2, 2, d.to_string());
        (s, d)
    }

    fn udp(&mut self, a: usize) {
        self.layer("UDP", a, 8);
        let (s, d) = self.doors(a);
        self.f("length", "Length", a + 4, 2, format!("{} bytes", self.u16(a + 4)));
        self.f("checksum", "Checksum", a + 6, 2, format!("0x{:04x}", self.u16(a + 6)));
        let n = self.b.len().saturating_sub(a + 8);
        self.proto = Self::known(s, d).unwrap_or("udp").into();
        if (s == 443 || d == 443) && n > 0 {
            self.proto = "quic".into();
        }
        self.info = format!("{s} to {d}, {n} bytes");
        self.upper(a + 8, n);
    }

    fn tcp(&mut self, a: usize) {
        let head = ((self.u8(a + 12) >> 4) as usize * 4).max(20);
        self.layer("TCP", a, head);
        let (s, d) = self.doors(a);
        let flags = crate::apps::flags(self.u8(a + 13));
        self.f("tcp.seq", "Sequence Number", a + 4, 4, self.u32(a + 4).to_string());
        self.f("tcp.ack", "Acknowledgment Number", a + 8, 4, self.u32(a + 8).to_string());
        self.f("tcp.flags", "Header Length, Flags", a + 12, 2, format!("{head} bytes, {flags}"));
        self.f("tcp.window", "Window", a + 14, 2, self.u16(a + 14).to_string());
        self.f("checksum", "Checksum", a + 16, 2, format!("0x{:04x}", self.u16(a + 16)));
        let n = self.b.len().saturating_sub(a + head);
        self.proto = if n > 0 { Self::known(s, d).unwrap_or("tcp") } else { "tcp" }.into();
        self.info = format!("{s} to {d} [{flags}]{}", if n > 0 { format!(" Len={n}") } else { String::new() });
        self.upper(a + head, n);
    }

    /// What programs say, as far as it can be read.
    fn upper(&mut self, a: usize, n: usize) {
        if n == 0 {
            return;
        }
        let p = self.proto.clone();
        self.layer(&p.to_uppercase(), a, n);
        match p.as_str() {
            "dns" | "mdns" | "llmnr" => {
                // Over TCP two bytes of length come first.
                let a = if self.u16(a) as usize == n - 2.min(n) { a + 2 } else { a };
                let answer = self.u8(a + 2) & 128 != 0;
                self.f("id", "Transaction ID", a, 2, format!("0x{:04x}", self.u16(a)));
                self.f("ask", "Flags", a + 2, 2, if answer { "response" } else { "query" });
                let (mut at, mut name) = (a + 12, vec![]);
                while name.len() < 30 {
                    let k = self.u8(at) as usize;
                    if k == 0 || k > 63 || at + 1 + k > self.b.len() {
                        break;
                    }
                    name.push(String::from_utf8_lossy(&self.b[at + 1..at + 1 + k]).chars().filter(|c| !c.is_control()).collect::<String>());
                    at += k + 1;
                }
                let name = name.join(".");
                self.f("dns.name", "Question", a + 12, at + 5 - (a + 12), name.clone());
                self.info = format!("{} {name}", if answer { "answer" } else { "query" });
            }
            "dhcp" if self.u32(a + 236) == 0x6382_5363 => {
                let mut at = a + 240;
                while self.u8(at) != 255 && at < self.b.len() {
                    if self.u8(at) == 53 {
                        let k = self.u8(at + 2);
                        let word = ["", "discover: is there a DHCP server?", "offer", "request", "decline", "ack", "nak", "release", "inform"].get(k as usize).copied().unwrap_or("");
                        self.f("dhcp.type", "Message Type", at, 3, format!("{k} ({word})"));
                        self.info = format!("DHCP {word}");
                    }
                    at += if self.u8(at) == 0 { 1 } else { 2 + self.u8(at + 1) as usize };
                }
                let ip = self.v4(a + 16);
                self.f("dhcp.yours", "Your Address", a + 16, 4, ip.clone());
                if ip != "0.0.0.0" {
                    self.info += &format!(" {ip}");
                }
            }
            "https" | "imap" | "smtp" if self.u8(a + 1) == 3 && (20..24).contains(&self.u8(a)) => {
                self.proto = "tls".into();
                self.f("step", "Content Type", a, 1, self.u8(a).to_string());
                self.f("length", "Length", a + 3, 2, format!("{} bytes", self.u16(a + 3)));
                self.info = match (self.u8(a), self.u8(a + 5)) { (22, 1) => "Client Hello".into(), (22, 2) => "Server Hello".into(), (23, _) => "Application Data".into(), (21, _) => "Alert".into(), _ => "TLS".to_string() };
                if let Some(h) = self.site(a) {
                    self.f("tls.name", "Server Name", h.1, h.2, h.0.clone());
                    self.info = format!("Client Hello, for {}", h.0);
                }
            }
            "http" | "smtp" | "ftp" | "sip" | "pop3" | "imap" | "syslog" | "ssdp" | "telnet" | "ssh" => {
                let part = &self.b[a..(a + n.min(3000)).min(self.b.len())];
                let text = |l: &[u8]| String::from_utf8_lossy(l).trim_end().chars().map(|c| if c.is_control() { '.' } else { c }).take(200).collect::<String>();
                let good = part.iter().take(60).filter(|c| (32..127).contains(*c) || matches!(c, 9 | 10 | 13)).count() * 10 >= part.len().min(60) * 9;
                if !good {
                    self.f(if p == "ssh" { "secret" } else { "data" }, "Data", a, n, format!("{n} bytes"));
                    return;
                }
                let lines: Vec<(usize, usize, String)> = part.split_inclusive(|c| *c == b'\n').scan(a, |at, l| { let x = (*at, l.len(), text(l)); *at += l.len(); Some(x) }).filter(|l| !l.2.is_empty()).take(40).collect();
                if let Some(l) = lines.first() {
                    self.info = l.2.clone();
                }
                for (i, (at, len, t)) in lines.into_iter().enumerate() {
                    self.f("line", if i == 0 { "First Line" } else { "Line" }, at, len, t);
                }
            }
            "quic" | "wireguard" | "ipsec" => self.f("secret", "Encrypted Data", a, n, format!("{n} bytes")),
            _ => self.f("data", "Data", a, n, format!("{n} bytes")),
        }
    }

    /// The name in a Client Hello, and where it stands.
    fn site(&self, a: usize) -> Option<(String, usize, usize)> {
        if self.u8(a) != 22 || self.u8(a + 5) != 1 {
            return None;
        }
        let mut at = a + 43;
        at += 1 + self.u8(at) as usize;
        at += 2 + self.u16(at) as usize;
        at += 1 + self.u8(at) as usize;
        let end = (at + 2 + self.u16(at) as usize).min(self.b.len());
        at += 2;
        while at + 4 <= end {
            let n = self.u16(at + 2) as usize;
            if self.u16(at) == 0 {
                let k = self.u16(at + 7) as usize;
                let t = self.b.get(at + 9..at + 9 + k)?;
                return Some((String::from_utf8_lossy(t).chars().filter(|c| !c.is_control()).collect(), at, 9 + k));
            }
            at += 4 + n;
        }
        None
    }
}

fn see(b: &[u8]) -> See<'_> {
    let mut s = See { b, layers: vec![], from: String::new(), to: String::new(), proto: "eth".into(), info: String::new() };
    if b.len() >= 14 {
        s.frame();
    }
    s
}

/// One line for every frame: number, time in milliseconds, from, to, protocol, info, bytes.
pub fn list(f: &Frames) -> Vec<Value> {
    let start = f.first().map(|x| x.0).unwrap_or(0);
    f.iter()
        .enumerate()
        .map(|(i, (t, b, full))| {
            let s = see(b);
            json!({"no": i + 1, "ms": t.saturating_sub(start) as f64 / 1000.0, "from": s.from, "to": s.to, "protocol": s.proto, "info": s.info, "bytes": full})
        })
        .collect()
}

/// The same as `decode::read`, for a frame from outside.
pub fn read(b: &[u8]) -> Value {
    json!({"hex": b.iter().map(|x| format!("{x:02x}")).collect::<String>(), "layers": see(b).layers})
}

/// The recording that is open, so that a program does not hand it over again for every packet.
static OPEN: Mutex<Frames> = Mutex::new(vec![]);

pub fn ask(q: &Value) -> Result<Value, String> {
    let mut o = OPEN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(t) = q["base64"].as_str() {
        *o = open(&bytes(t).ok_or("this is not base64")?)?;
        if o.is_empty() {
            return Err("there is no frame in this recording".into());
        }
        return Ok(json!({"rows": list(&o), "cut": o.len() >= MOST}));
    }
    let n = q["packet"].as_u64().ok_or("\"base64\" or \"packet\" is missing")? as usize;
    n.checked_sub(1).and_then(|i| o.get(i)).map(|f| read(&f.1)).ok_or(format!("there are {} packets", o.len()))
}

pub(crate) fn bytes(t: &str) -> Option<Vec<u8>> {
    let (mut out, mut n, mut k) = (Vec::with_capacity(t.len() * 3 / 4), 0u32, 0);
    for c in t.bytes().filter(|c| !matches!(c, b'=' | b'\n' | b'\r')) {
        let v = match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52, b'+' | b'-' => 62, b'/' | b'_' => 63, _ => return None };
        (n, k) = (n << 6 | v as u32, k + 6);
        if k >= 8 {
            k -= 8;
            out.push((n >> k) as u8);
        }
    }
    Some(out)
}
