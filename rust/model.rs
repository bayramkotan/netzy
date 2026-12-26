//! The vendor-neutral state of a lab. Command dialects read and change this and nothing else.
use crate::net::*;
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Router,
    /// Layer 2 switch with a management address.
    Switch,
    /// Switch that also routes.
    L3Switch,
    Host,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        Some(match s.to_lowercase().as_str() {
            "router" => Kind::Router,
            "switch" => Kind::Switch,
            "l3switch" | "l3-switch" => Kind::L3Switch,
            "host" | "pc" => Kind::Host,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Kind::Router => "router",
            Kind::Switch => "switch",
            Kind::L3Switch => "l3switch",
            Kind::Host => "host",
        }
    }
    pub fn switches(self) -> bool {
        matches!(self, Kind::Switch | Kind::L3Switch)
    }
    pub fn default_ports(self) -> usize {
        match self {
            Kind::Router => 4,
            Kind::Host => 1,
            _ => 24,
        }
    }
    pub fn port_name(self, i: usize) -> String {
        match self {
            Kind::Router => format!("GigabitEthernet0/{i}"),
            Kind::Switch => format!("GigabitEthernet0/{}", i + 1),
            Kind::L3Switch => format!("GigabitEthernet1/0/{}", i + 1),
            Kind::Host => format!("eth{i}"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum PortKind {
    Physical,
    Sub { parent: usize },
    Svi(u16),
    Loopback,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Mode {
    Routed,
    Access,
    Trunk,
    /// Negotiated: a trunk when the other end wants one.
    Auto,
    Desirable,
}

#[derive(Clone, Default)]
pub struct Counters {
    pub rx: u64,
    pub rx_bytes: u64,
    pub tx: u64,
    pub tx_bytes: u64,
}

#[derive(Clone)]
pub struct Iface {
    pub name: String,
    pub kind: PortKind,
    pub mac: Mac,
    pub shutdown: bool,
    pub desc: String,
    /// The first address is the primary one.
    pub ips: Vec<Net>,
    pub mode: Mode,
    pub negotiate: bool,
    pub access: u16,
    pub native: u16,
    pub allowed: Vlans,
    /// 802.1Q number of a subinterface, and whether it takes untagged frames.
    pub tag: Option<(u16, bool)>,
    pub speed: String,
    pub duplex: String,
    pub count: Counters,
    /// The other end of the cable: device, port, one-way delay in microseconds.
    pub peer: Option<(usize, usize, u64)>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Static {
    /// Always a network address.
    pub net: Net,
    pub via: Option<Ip>,
    /// Interface name; "Null0" discards.
    pub out: Option<String>,
    pub distance: u8,
    pub name: String,
}

#[derive(Clone, Copy)]
pub struct Learned {
    pub mac: Mac,
    pub iface: usize,
    pub at: u64,
}

#[derive(Clone)]
pub struct Device {
    pub name: String,
    pub id: u16,
    pub kind: Kind,
    pub on: bool,
    pub hostname: String,
    pub ports: usize,
    pub pos: Option<(f64, f64)>,
    pub ifaces: Vec<Iface>,
    pub vlans: BTreeMap<u16, String>,
    pub routes: Vec<Static>,
    pub gateway: Option<Ip>,
    pub ip_routing: bool,
    pub domain_lookup: bool,
    pub banner: String,
    pub startup: Option<Vec<String>>,
    pub booted: u64,
    pub arp: BTreeMap<Ip, Learned>,
    pub macs: BTreeMap<(u16, Mac), Learned>,
    /// Packets of a host waiting for an ARP answer.
    pub waiting: Vec<(usize, Ip, Packet)>,
}

pub struct Route {
    pub code: char,
    pub net: Net,
    pub distance: u8,
    pub via: Option<Ip>,
    pub out: Option<String>,
    /// Where packets really leave: interface and the neighbour to ask for (none: the destination itself).
    pub hop: Option<(usize, Option<Ip>)>,
}

impl Device {
    pub fn new(name: &str, id: u16, kind: Kind, ports: usize) -> Device {
        let mut d = Device {
            name: name.into(),
            id,
            kind,
            on: true,
            hostname: name.into(),
            ports,
            pos: None,
            ifaces: vec![],
            vlans: BTreeMap::new(),
            routes: vec![],
            gateway: None,
            ip_routing: kind == Kind::Router,
            domain_lookup: true,
            banner: String::new(),
            startup: None,
            booted: 0,
            arp: BTreeMap::new(),
            macs: BTreeMap::new(),
            waiting: vec![],
        };
        d.factory();
        d
    }

    /// Back to an empty configuration. Cables stay in.
    pub fn factory(&mut self) {
        let peers: Vec<_> = self.ifaces.iter().map(|i| i.peer).collect();
        self.ifaces.clear();
        self.hostname = self.name.clone();
        for i in 0..self.ports {
            let mut f = self.blank(self.kind.port_name(i), PortKind::Physical);
            f.mac = Mac(f.mac.0 + 1 + i as u64);
            f.shutdown = self.kind == Kind::Router;
            f.mode = if self.kind.switches() { Mode::Auto } else { Mode::Routed };
            f.peer = peers.get(i).copied().flatten();
            self.ifaces.push(f);
        }
        self.vlans.clear();
        if self.kind.switches() {
            self.vlans.insert(1, "default".into());
            let mut v = self.blank("Vlan1".into(), PortKind::Svi(1));
            v.shutdown = true;
            self.ifaces.push(v);
        }
        self.routes.clear();
        self.gateway = None;
        self.ip_routing = self.kind == Kind::Router;
        self.domain_lookup = true;
        self.banner.clear();
        self.forget();
    }

    pub fn forget(&mut self) {
        self.arp.clear();
        self.macs.clear();
        self.waiting.clear();
    }

    pub fn base_mac(&self) -> Mac {
        Mac(0x024e_5a00_0000 | (self.id as u64) << 8)
    }

    pub fn blank(&self, name: String, kind: PortKind) -> Iface {
        Iface {
            name,
            kind,
            mac: self.base_mac(),
            shutdown: false,
            desc: String::new(),
            ips: vec![],
            mode: Mode::Routed,
            negotiate: true,
            access: 1,
            native: 1,
            allowed: Vlans::all(),
            tag: None,
            speed: "auto".into(),
            duplex: "auto".into(),
            count: Counters::default(),
            peer: None,
        }
    }

    pub fn iface(&self, name: &str) -> Option<usize> {
        self.ifaces.iter().position(|i| i.name.eq_ignore_ascii_case(name))
    }

    /// Full name for what a person typed: `g0/1`, `Gi0/1`, `gigabitethernet 0/1.10`, `vlan10`, `lo0`.
    pub fn iface_name(&self, s: &str) -> Option<String> {
        let s = s.replace(' ', "");
        let cut = s.find(|c: char| c.is_ascii_digit())?;
        let (word, num) = (s[..cut].to_lowercase(), &s[cut..]);
        let types: &[&str] = match self.kind {
            Kind::Host => &["eth"],
            Kind::Router => &["GigabitEthernet", "Loopback", "Null"],
            Kind::Switch => &["GigabitEthernet", "Vlan"],
            Kind::L3Switch => &["GigabitEthernet", "Vlan", "Loopback", "Null"],
        };
        let t = types.iter().find(|t| !word.is_empty() && t.to_lowercase().starts_with(&word))?;
        let number = |s: &str, max: u32| s.parse::<u32>().ok().filter(|n| *n <= max);
        match *t {
            "GigabitEthernet" | "eth" => {
                let (port, sub) = match num.split_once('.') {
                    Some((p, s)) => (p, Some(s)),
                    None => (num, None),
                };
                let name = format!("{t}{port}");
                self.iface(&name)?;
                match sub {
                    None => Some(name),
                    Some(s) if self.kind == Kind::Router => {
                        number(s, u32::MAX - 1).filter(|n| *n > 0).map(|n| format!("{name}.{n}"))
                    }
                    _ => None,
                }
            }
            "Vlan" => number(num, 4094).filter(|n| *n > 0).map(|n| format!("Vlan{n}")),
            "Loopback" => number(num, i32::MAX as u32).map(|n| format!("Loopback{n}")),
            _ => (num == "0").then(|| "Null0".into()),
        }
    }

    /// Short name as shown in tables: `Gi0/1`, `Vl10`, `Lo0`.
    pub fn short(name: &str) -> String {
        for (l, s) in [("GigabitEthernet", "Gi"), ("Vlan", "Vl"), ("Loopback", "Lo")] {
            if let Some(r) = name.strip_prefix(l) {
                return format!("{s}{r}");
            }
        }
        name.into()
    }

    /// Finds the interface or creates a virtual one (subinterface, VLAN, loopback).
    pub fn ensure_iface(&mut self, full: &str) -> usize {
        if let Some(i) = self.iface(full) {
            return i;
        }
        let kind = if let Some(v) = full.strip_prefix("Vlan") {
            PortKind::Svi(v.parse().unwrap_or(1))
        } else if full.starts_with("Loopback") {
            PortKind::Loopback
        } else {
            let parent = full.split('.').next().and_then(|p| self.iface(p)).unwrap_or(0);
            PortKind::Sub { parent }
        };
        let mut f = self.blank(full.into(), kind);
        if let PortKind::Sub { parent } = kind {
            f.mac = self.ifaces[parent].mac;
        }
        self.ifaces.push(f);
        self.ifaces.len() - 1
    }

    /// Removes a virtual interface. ARP entries point at interfaces by position, so they are cleared.
    pub fn drop_iface(&mut self, i: usize) {
        if self.ifaces[i].kind != PortKind::Physical {
            self.ifaces.remove(i);
            self.arp.clear();
            self.waiting.clear();
        }
    }

    pub fn is_switchport(&self, i: usize) -> bool {
        self.ifaces[i].kind == PortKind::Physical && self.ifaces[i].mode != Mode::Routed
    }

    pub fn routes_packets(&self) -> bool {
        self.ip_routing && matches!(self.kind, Kind::Router | Kind::L3Switch)
    }

    /// Interfaces in the order a device lists them.
    pub fn ordered(&self) -> Vec<usize> {
        let mut v: Vec<usize> = (0..self.ifaces.len()).collect();
        v.sort_by_key(|&i| match self.ifaces[i].kind {
            PortKind::Physical => (0, i as u64, 0),
            PortKind::Sub { parent } => (0, parent as u64, tail(&self.ifaces[i].name)),
            PortKind::Loopback => (1, tail(&self.ifaces[i].name), 0),
            PortKind::Svi(n) => (2, n as u64, 0),
        });
        v
    }
}

fn tail(name: &str) -> u64 {
    let n = name.rsplit(|c: char| !c.is_ascii_digit()).next().unwrap_or("");
    n.parse::<u64>().unwrap_or(0) + 1
}

#[derive(Clone, Copy)]
pub struct Link {
    pub a: (usize, usize),
    pub b: (usize, usize),
    pub us: u64,
}

/// One thing that happened, for a trace or an animation.
#[derive(Clone)]
pub struct Event {
    pub seq: u64,
    pub at: u64,
    pub device: String,
    pub iface: String,
    pub kind: &'static str,
    pub text: String,
    pub frame: Option<Frame>,
}

pub struct Lab {
    pub name: String,
    pub devices: Vec<Device>,
    pub links: Vec<Link>,
    /// Simulated time in microseconds.
    pub now: u64,
    pub events: VecDeque<Event>,
    pub next_seq: u64,
    pub next_id: u16,
    pub(crate) sim: crate::sim::Queue,
}

pub const KEEP_EVENTS: usize = 20_000;

impl Lab {
    pub fn new(name: &str) -> Lab {
        Lab {
            name: name.into(),
            devices: vec![],
            links: vec![],
            now: 0,
            events: VecDeque::new(),
            next_seq: 1,
            next_id: 1,
            sim: Default::default(),
        }
    }

    pub fn find(&self, name: &str) -> Result<usize, String> {
        self.devices
            .iter()
            .position(|d| d.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("there is no device called {name}"))
    }

    pub fn log(&mut self, dev: usize, iface: Option<usize>, kind: &'static str, text: String, frame: Option<&Frame>) {
        let d = &self.devices[dev];
        self.events.push_back(Event {
            seq: self.next_seq,
            at: self.now,
            device: d.name.clone(),
            iface: iface.map(|i| d.ifaces[i].name.clone()).unwrap_or_default(),
            kind,
            text,
            frame: frame.cloned(),
        });
        self.next_seq += 1;
        if self.events.len() > KEEP_EVENTS {
            self.events.pop_front();
        }
    }

    pub fn check_name(&self, name: &str) -> Result<(), String> {
        let ok = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && name.len() <= 63
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !ok {
            return Err(format!("\"{name}\" cannot be a device name: start with a letter, then letters, digits, - or _"));
        }
        if self.find(name).is_ok() {
            return Err(format!("there is already a device called {name}"));
        }
        Ok(())
    }

    pub fn add_device(&mut self, name: &str, kind: Kind, ports: Option<usize>) -> Result<usize, String> {
        self.check_name(name)?;
        let ports = ports.unwrap_or(kind.default_ports());
        if !(1..=200).contains(&ports) {
            return Err("a device has between 1 and 200 ports".into());
        }
        let mut d = Device::new(name, self.next_id, kind, ports);
        d.booted = self.now;
        self.next_id = self.next_id.checked_add(1).ok_or("the lab is full")?;
        self.devices.push(d);
        Ok(self.devices.len() - 1)
    }

    pub fn remove_device(&mut self, i: usize) {
        self.links.retain(|l| l.a.0 != i && l.b.0 != i);
        self.devices.remove(i);
        let fix = |x: &mut (usize, usize)| if x.0 > i { x.0 -= 1 };
        for l in &mut self.links {
            fix(&mut l.a);
            fix(&mut l.b);
        }
        self.rewire();
    }

    pub fn rename_device(&mut self, i: usize, name: &str) -> Result<(), String> {
        if !self.devices[i].name.eq_ignore_ascii_case(name) {
            self.check_name(name)?;
        }
        let d = &mut self.devices[i];
        if d.hostname == d.name {
            d.hostname = name.into();
        }
        d.name = name.into();
        Ok(())
    }

    fn rewire(&mut self) {
        for d in &mut self.devices {
            for f in &mut d.ifaces {
                f.peer = None;
            }
        }
        for l in self.links.clone() {
            self.devices[l.a.0].ifaces[l.a.1].peer = Some((l.b.0, l.b.1, l.us));
            self.devices[l.b.0].ifaces[l.b.1].peer = Some((l.a.0, l.a.1, l.us));
        }
    }

    /// `R1:g0/0`, or `R1` for its first free port.
    pub fn endpoint(&self, s: &str) -> Result<(usize, usize), String> {
        let (dev, port) = s.split_once(':').unwrap_or((s, ""));
        let d = self.find(dev)?;
        let dv = &self.devices[d];
        if port.is_empty() {
            let i = (0..dv.ports).find(|&i| dv.ifaces[i].peer.is_none());
            return i.map(|i| (d, i)).ok_or_else(|| format!("{} has no free port", dv.name));
        }
        let full = dv.iface_name(port).ok_or_else(|| format!("{} has no port {port}", dv.name))?;
        match dv.iface(&full) {
            Some(i) if i < dv.ports => Ok((d, i)),
            _ => Err(format!("{full} is not a port a cable fits in")),
        }
    }

    pub fn label(&self, e: (usize, usize)) -> String {
        format!("{}:{}", self.devices[e.0].name, self.devices[e.0].ifaces[e.1].name)
    }

    pub fn link(&mut self, a: (usize, usize), b: (usize, usize), us: u64) -> Result<(), String> {
        if a.0 == b.0 {
            return Err("a cable needs two different devices".into());
        }
        for e in [a, b] {
            if self.devices[e.0].ifaces[e.1].peer.is_some() {
                return Err(format!("{} already has a cable", self.label(e)));
            }
        }
        self.links.push(Link { a, b, us });
        self.rewire();
        Ok(())
    }

    pub fn unlink(&mut self, e: (usize, usize)) -> Result<(), String> {
        let n = self.links.len();
        self.links.retain(|l| l.a != e && l.b != e);
        if n == self.links.len() {
            return Err(format!("{} has no cable", self.label(e)));
        }
        self.rewire();
        Ok(())
    }

    // ---- state derived from the configuration ----

    pub fn up(&self, d: usize, i: usize) -> bool {
        let dev = &self.devices[d];
        let f = &dev.ifaces[i];
        if f.shutdown || !dev.on {
            return false;
        }
        match f.kind {
            PortKind::Loopback => true,
            PortKind::Physical => f.peer.is_some_and(|(pd, pi, _)| {
                let p = &self.devices[pd];
                p.on && !p.ifaces[pi].shutdown
            }),
            PortKind::Sub { parent } => self.up(d, parent),
            PortKind::Svi(v) => {
                dev.vlans.contains_key(&v)
                    && (0..dev.ports).any(|p| dev.is_switchport(p) && self.up(d, p) && self.carries(d, p, v))
            }
        }
    }

    /// Is this switch port working as a trunk?
    pub fn trunking(&self, d: usize, i: usize) -> bool {
        let f = &self.devices[d].ifaces[i];
        let peer = f.peer.map(|(pd, pi, _)| &self.devices[pd].ifaces[pi]).filter(|p| p.negotiate);
        match f.mode {
            Mode::Trunk => true,
            Mode::Auto => peer.is_some_and(|p| matches!(p.mode, Mode::Trunk | Mode::Desirable)),
            Mode::Desirable => peer.is_some_and(|p| matches!(p.mode, Mode::Trunk | Mode::Desirable | Mode::Auto)),
            _ => false,
        }
    }

    pub fn carries(&self, d: usize, i: usize, vlan: u16) -> bool {
        let f = &self.devices[d].ifaces[i];
        if self.trunking(d, i) { f.allowed.has(vlan) } else { f.access == vlan }
    }

    /// The routing table: the best working route for every prefix.
    pub fn table(&self, d: usize) -> Vec<Route> {
        let dev = &self.devices[d];
        let mut out: Vec<Route> = vec![];
        for i in 0..dev.ifaces.len() {
            if dev.ifaces[i].ips.is_empty() || !self.up(d, i) {
                continue;
            }
            for n in &dev.ifaces[i].ips {
                let hop = Some((i, None));
                let name = Some(dev.ifaces[i].name.clone());
                let net = Net::new(n.network(), n.len);
                out.push(Route { code: 'C', net, distance: 0, via: None, out: name.clone(), hop });
                if n.len < 32 && dev.kind != Kind::Host {
                    out.push(Route { code: 'L', net: Net::new(n.ip, 32), distance: 0, via: None, out: name, hop });
                }
            }
        }
        if dev.routes_packets() {
            // A next hop may itself be reached through a static route, so repeat until nothing is added.
            let mut left: Vec<&Static> = dev.routes.iter().filter(|r| r.distance < 255).collect();
            left.sort_by_key(|r| r.distance);
            loop {
                let mut ready = vec![];
                left.retain(|r| match self.static_hop(d, r, &out) {
                    Some(h) => {
                        ready.push((*r, h));
                        false
                    }
                    None => true,
                });
                if ready.is_empty() {
                    break;
                }
                for (r, hop) in ready {
                    out.push(Route {
                        code: 'S',
                        net: r.net,
                        distance: r.distance,
                        via: r.via,
                        out: r.out.clone(),
                        hop,
                    });
                }
            }
        } else if let Some(g) = dev.gateway {
            let hit = out.iter().find(|r| r.net.contains(g)).and_then(|r| r.hop);
            if let Some((i, _)) = hit {
                out.push(Route { code: 'S', net: Net::new(Ip::UNSPECIFIED, 0), distance: 1, via: Some(g), out: None, hop: Some((i, Some(g))) });
            }
        }
        let best: BTreeMap<Net, u8> = out.iter().fold(BTreeMap::new(), |mut m, r| {
            let e = m.entry(r.net).or_insert(r.distance);
            *e = (*e).min(r.distance);
            m
        });
        out.retain(|r| best[&r.net] == r.distance);
        out.sort_by_key(|r| (r.net, r.code));
        out
    }

    /// The outer nothing: not usable now. The inner nothing: usable, and discards.
    #[allow(clippy::option_option)]
    fn static_hop(&self, d: usize, r: &Static, have: &[Route]) -> Option<Option<(usize, Option<Ip>)>> {
        let dev = &self.devices[d];
        if let Some(name) = &r.out {
            if name == "Null0" {
                return Some(None);
            }
            let i = dev.iface(name)?;
            return (self.up(d, i) && !dev.ifaces[i].ips.is_empty()).then_some(Some((i, r.via)));
        }
        let via = r.via?;
        // Never through the default route, and never through the network this route itself provides.
        let best = have.iter().filter(|h| h.net.len > 0 && h.net != r.net && h.net.contains(via)).max_by_key(|h| h.net.len)?;
        if best.code == 'L' {
            return None;
        }
        best.hop.map(|(i, nh)| Some((i, Some(nh.unwrap_or(via)))))
    }

    /// Longest match. Equal routes share the traffic by source and destination.
    pub fn lookup(&self, d: usize, src: Ip, dst: Ip) -> Option<Route> {
        let mut t = self.table(d);
        let len = t.iter().filter(|r| r.net.contains(dst)).map(|r| r.net.len).max()?;
        t.retain(|r| r.net.len == len && r.net.contains(dst));
        let n = (u32::from(src) ^ u32::from(dst)) as usize % t.len();
        Some(t.swap_remove(n))
    }

    pub fn owns(&self, d: usize, ip: Ip) -> Option<usize> {
        let dev = &self.devices[d];
        (0..dev.ifaces.len()).find(|&i| dev.ifaces[i].ips.iter().any(|n| n.ip == ip) && self.up(d, i))
    }
}
