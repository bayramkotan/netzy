//! Addresses, VLAN lists and the frames that travel between devices.
use std::fmt;
use std::net::Ipv4Addr;

pub type Ip = Ipv4Addr;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Mac(pub u64);

impl Mac {
    pub const BROADCAST: Mac = Mac(0xffff_ffff_ffff);
    pub fn is_group(self) -> bool {
        self.0 >> 40 & 1 == 1
    }
    /// `024e.5a00.0101`, the way Cisco writes it.
    pub fn dotted(self) -> String {
        let h = format!("{:012x}", self.0);
        format!("{}.{}.{}", &h[..4], &h[4..8], &h[8..])
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let b = self.0.to_be_bytes();
        write!(f, "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", b[2], b[3], b[4], b[5], b[6], b[7])
    }
}

/// An address together with its prefix length.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Net {
    pub ip: Ip,
    pub len: u8,
}

pub fn mask_of(len: u8) -> Ip {
    Ip::from(if len == 0 { 0 } else { u32::MAX << (32 - len as u32) })
}

/// Prefix length of a mask, or nothing when its ones are not contiguous.
pub fn len_of(mask: Ip) -> Option<u8> {
    let m = u32::from(mask);
    (m.leading_ones() + m.trailing_zeros() >= 32).then(|| m.leading_ones() as u8)
}

impl Net {
    pub fn new(ip: Ip, len: u8) -> Net {
        Net { ip, len }
    }
    pub fn parse(s: &str) -> Option<Net> {
        let (a, l) = s.split_once('/')?;
        let len: u8 = l.parse().ok()?;
        (len <= 32).then_some(Net { ip: a.parse().ok()?, len })
    }
    pub fn mask(self) -> Ip {
        mask_of(self.len)
    }
    pub fn network(self) -> Ip {
        Ip::from(u32::from(self.ip) & u32::from(self.mask()))
    }
    pub fn broadcast(self) -> Ip {
        Ip::from(u32::from(self.ip) | !u32::from(self.mask()))
    }
    pub fn contains(self, ip: Ip) -> bool {
        u32::from(ip) & u32::from(self.mask()) == u32::from(self.network())
    }
    pub fn overlaps(self, o: Net) -> bool {
        if self.len <= o.len { self.contains(o.ip) } else { o.contains(self.ip) }
    }
    /// Can a device carry this address? Not the network, the broadcast, or a reserved address.
    pub fn is_host(self) -> bool {
        usable(self.ip) && (self.len >= 31 || (self.ip != self.network() && self.ip != self.broadcast()))
    }
}

pub fn usable(ip: Ip) -> bool {
    let a = ip.octets()[0];
    a != 0 && a != 127 && a < 224
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.ip, self.len)
    }
}

/// A set of VLAN numbers, 1-4094.
#[derive(Clone, PartialEq)]
pub struct Vlans([u64; 64]);

impl Vlans {
    pub fn none() -> Vlans {
        Vlans([0; 64])
    }
    pub fn all() -> Vlans {
        let mut v = Vlans([u64::MAX; 64]);
        v.set(0, false);
        v.set(4095, false);
        v
    }
    pub fn has(&self, v: u16) -> bool {
        self.0[v as usize / 64] >> (v % 64) & 1 == 1
    }
    pub fn set(&mut self, v: u16, on: bool) {
        let bit = 1u64 << (v % 64);
        if on { self.0[v as usize / 64] |= bit } else { self.0[v as usize / 64] &= !bit }
    }
    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        (1..4095).filter(|v| self.has(*v))
    }
    /// `10,20,30-35`
    pub fn parse(s: &str) -> Option<Vlans> {
        let mut out = Vlans::none();
        for part in s.split(',') {
            let (a, b) = part.split_once('-').unwrap_or((part, part));
            let (a, b): (u16, u16) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
            if a == 0 || b > 4094 || a > b {
                return None;
            }
            (a..=b).for_each(|v| out.set(v, true));
        }
        Some(out)
    }
}

impl fmt::Display for Vlans {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut parts: Vec<String> = vec![];
        let mut v = 1u16;
        while v < 4095 {
            if self.has(v) {
                let a = v;
                while v < 4094 && self.has(v + 1) {
                    v += 1;
                }
                parts.push(match v - a {
                    0 => a.to_string(),
                    1 => format!("{a},{v}"),
                    _ => format!("{a}-{v}"),
                });
            }
            v += 1;
        }
        f.write_str(if parts.is_empty() { "none".into() } else { parts.join(",") }.as_str())
    }
}

#[derive(Clone, Debug)]
pub struct Arp {
    pub request: bool,
    pub smac: Mac,
    pub sip: Ip,
    pub tip: Ip,
}

#[derive(Clone, Debug, PartialEq)]
pub enum L4 {
    Echo { id: u16, seq: u16 },
    Reply { id: u16, seq: u16 },
    /// Traceroute probe: UDP to a port nobody listens on.
    Udp { id: u16, seq: u16 },
    /// ICMP time exceeded, about the probe (id, seq).
    /// `to` and `probe`: where the packet it is about went, and whether that was UDP.
    Exceeded { id: u16, seq: u16, to: Ip, probe: bool },
    /// ICMP destination unreachable: code 1 host, 3 port.
    Unreachable { code: u8, id: u16, seq: u16, to: Ip, probe: bool },
    /// An address is asked for or given.
    Dhcp(Box<crate::services::Dhcp>),
    /// Programs: names, pages, mail, management.
    App(Box<crate::apps::App>),
    /// A packet of a tunnel, with another one inside.
    Wrap(Box<crate::tunnel::Wrap>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Packet {
    pub src: Ip,
    pub dst: Ip,
    pub ttl: u8,
    pub size: u16,
    pub l4: L4,
}

#[derive(Clone, Debug)]
pub enum Payload {
    Arp(Arp),
    Ip(Packet),
    /// A message between devices themselves.
    Say(Box<crate::chat::Said>),
}

#[derive(Clone, Debug)]
pub struct Frame {
    pub src: Mac,
    pub dst: Mac,
    pub vlan: Option<u16>,
    pub hops: u8,
    pub payload: Payload,
}

impl Frame {
    pub fn size(&self) -> u64 {
        let body = match &self.payload {
            Payload::Arp(_) => 28,
            Payload::Ip(p) => p.size as u64,
            Payload::Say(s) => s.body.len() as u64 + match s.proto {
                "ospf" | "vrrp" | "eigrp" => 20,
                "rip" => 28,
                "stp" | "isis" => 3,
                "cdp" => 8,
                _ => 0,
            },
        };
        (body + 14).max(60) + if self.vlan.is_some() { 4 } else { 0 }
    }
    pub fn proto(&self) -> &'static str {
        match &self.payload {
            Payload::Arp(_) => "arp",
            Payload::Ip(Packet { l4: L4::Dhcp(_), .. }) => "dhcp",
            Payload::Ip(Packet { l4: L4::App(a), .. }) => a.proto,
            Payload::Ip(Packet { l4: L4::Udp { .. }, .. }) => "udp",
            Payload::Ip(Packet { l4: L4::Wrap(w), .. }) => if w.esp.is_some() { "esp" } else { "gre" },
            Payload::Ip(_) => "icmp",
            Payload::Say(s) => s.proto,
        }
    }
    pub fn ends(&self) -> (Ip, Ip) {
        match &self.payload {
            Payload::Arp(a) => (a.sip, a.tip),
            Payload::Ip(p) => (p.src, p.dst),
            Payload::Say(s) => (s.src, s.dst),
        }
    }
    pub fn info(&self) -> String {
        match &self.payload {
            Payload::Arp(a) if a.request => format!("who has {}? tell {}", a.tip, a.sip),
            Payload::Arp(a) => format!("{} is at {}", a.sip, a.smac),
            Payload::Ip(p) => p.info(),
            Payload::Say(s) => s.text.clone(),
        }
    }
}

impl Packet {
    pub fn info(&self) -> String {
        match &self.l4 {
            L4::Dhcp(m) => format!("DHCP {}{}", m.say.name(), if m.yours.len > 0 { format!(" {}", m.yours.ip) } else { String::new() }),
            L4::App(a) => a.text.clone(),
            L4::Wrap(w) => w.info(),
            L4::Echo { seq, .. } => format!("echo request {seq}"),
            L4::Reply { seq, .. } => format!("echo reply {seq}"),
            L4::Udp { seq, .. } => format!("traceroute probe {seq}"),
            L4::Exceeded { .. } => "time exceeded".into(),
            L4::Unreachable { code: 3, .. } => "port unreachable".into(),
            L4::Unreachable { .. } => "host unreachable".into(),
        }
    }
    pub fn probe(&self) -> (u16, u16) {
        match self.l4 {
            L4::Dhcp(_) | L4::Wrap(_) => (0, 0),
            L4::App(ref a) => (a.client, 0),
            L4::Echo { id, seq } | L4::Reply { id, seq } | L4::Udp { id, seq }
            | L4::Exceeded { id, seq, .. } | L4::Unreachable { id, seq, .. } => (id, seq),
        }
    }
    pub fn l4(&self) -> crate::acl::Proto {
        use crate::acl::Proto;
        match &self.l4 {
            L4::Udp { .. } | L4::Dhcp(_) => Proto::Udp,
            L4::App(a) => if a.tcp.is_some() { Proto::Tcp } else { Proto::Udp },
            L4::Wrap(w) => if w.esp.is_some() { Proto::Esp } else { Proto::Gre },
            _ => Proto::Icmp,
        }
    }
    /// The ports, where there are any.
    pub fn ports(&self) -> Option<(u16, u16)> {
        match &self.l4 {
            L4::Udp { seq, .. } => Some((49152, 33433 + (*seq % 1000))),
            L4::Dhcp(m) => Some(if matches!(m.say, crate::services::Say::Discover | crate::services::Say::Request) { (68, 67) } else { (67, 68) }),
            L4::App(a) if a.raw == 0 => Some((a.sport, a.dport)),
            _ => None,
        }
    }
    /// Not a question of ICMP: an error about it carries the head of a UDP packet.
    pub fn carries(&self) -> bool {
        matches!(self.l4, L4::Udp { .. } | L4::App(_))
    }
    pub fn is_error(&self) -> bool {
        matches!(self.l4, L4::Exceeded { .. } | L4::Unreachable { .. })
    }
}
