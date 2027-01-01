//! IPv6: addresses a device makes itself or gets by hand, neighbours that are asked for instead of shouted for,
//! routers that say which network this is, static routes and OSPFv3. The packets are real ones, byte by byte.
use crate::chat::{checksum, Said};
use crate::ios::{At, Reply, Session};
use crate::model::*;
use crate::net::*;
use crate::sim::Answer;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::sync::Arc;

pub type Ip6 = Ipv6Addr;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Net6 {
    pub ip: Ip6,
    pub len: u8,
}

fn mask6(len: u8) -> u128 {
    if len == 0 { 0 } else { u128::MAX << (128 - len as u32) }
}

impl Net6 {
    pub fn new(ip: Ip6, len: u8) -> Net6 {
        Net6 { ip, len }
    }
    pub fn parse(s: &str) -> Option<Net6> {
        let (a, l) = s.split_once('/')?;
        let len: u8 = l.parse().ok()?;
        (len <= 128).then_some(Net6 { ip: a.parse().ok()?, len })
    }
    /// The network the address is in.
    pub fn network(self) -> Net6 {
        Net6 { ip: Ip6::from(u128::from(self.ip) & mask6(self.len)), len: self.len }
    }
    pub fn contains(self, ip: Ip6) -> bool {
        u128::from(ip) & mask6(self.len) == u128::from(self.ip) & mask6(self.len)
    }
    pub fn overlaps(self, o: Net6) -> bool {
        if self.len <= o.len { self.contains(o.ip) } else { o.contains(self.ip) }
    }
}

impl std::fmt::Display for Net6 {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}/{}", self.ip, self.len)
    }
}

/// What an interface knows of IPv6.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Six {
    /// Switched on without an address: it has its link-local one.
    pub on: bool,
    pub nets: Vec<Net6>,
    /// A link-local address chosen by hand.
    pub local: Option<Ip6>,
    /// Makes itself an address from what the router says.
    pub auto: bool,
    /// Says which network this is. None: what the vendor does by itself.
    pub ra: Option<bool>,
    pub area: Option<u32>,
    pub cost: Option<u16>,
    pub quiet: bool,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Static6 {
    pub net: Net6,
    pub via: Option<Ip6>,
    pub out: Option<String>,
    pub distance: u8,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Ospf6 {
    pub process: u16,
    pub id: Option<Ip>,
    /// Tells the others a default route: always, or only when it has one.
    pub default: Option<bool>,
    pub statics: bool,
    pub connected: bool,
}

impl Ospf6 {
    pub fn new(process: u16) -> Ospf6 {
        Ospf6 { process, id: None, default: None, statics: false, connected: false }
    }
}

#[derive(Clone, Debug)]
pub struct Route6 {
    pub code: &'static str,
    pub net: Net6,
    pub distance: u8,
    pub metric: u32,
    pub via: Option<Ip6>,
    /// None: thrown away.
    pub out: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct Near6 {
    pub iface: usize,
    pub dev: usize,
    pub id: Ip,
    pub ip: Ip6,
    pub area: u32,
}

/// What follows from the configuration of all devices together.
#[derive(Default)]
pub struct State6 {
    /// Addresses made from what a router said, and that router.
    pub autos: BTreeMap<(usize, usize), Vec<(Net6, Ip6, usize)>>,
    /// Routers that offer to be the way out.
    pub ways: BTreeMap<(usize, usize), Vec<(Ip6, usize)>>,
    pub ids: BTreeMap<usize, Ip>,
    pub neighbors: BTreeMap<usize, Vec<Near6>>,
    pub problems: BTreeMap<usize, Vec<(usize, String)>>,
    pub routes: BTreeMap<usize, Vec<Route6>>,
}

#[derive(Clone, Copy, Debug)]
pub struct Probe6 {
    pub seq: u16,
    pub answer: Answer,
    pub from: Option<Ip6>,
    pub ttl: u8,
    pub us: u64,
}

/// The question a device waits for an answer to.
pub(crate) struct Asked6 {
    dev: usize,
    id: u16,
    seq: u16,
    answer: Option<(Answer, Ip6, u8, u64)>,
}

/// A packet of ICMPv6.
#[derive(Clone, Debug, PartialEq)]
pub struct P6 {
    pub src: Ip6,
    pub dst: Ip6,
    pub hop: u8,
    pub kind: u8,
    pub code: u8,
    pub rest: Vec<u8>,
}

impl P6 {
    pub fn bytes(&self) -> Vec<u8> {
        let mut m = [&[self.kind, self.code, 0, 0][..], &self.rest].concat();
        let sum = checksum(&[&self.src.octets()[..], &self.dst.octets(), &(m.len() as u32).to_be_bytes(), &[0, 0, 0, 58], &m].concat());
        m[2..4].copy_from_slice(&sum.to_be_bytes());
        [&[0x60, 0, 0, 0][..], &(m.len() as u16).to_be_bytes(), &[58, self.hop], &self.src.octets(), &self.dst.octets(), &m].concat()
    }
    pub fn read(b: &[u8]) -> Option<P6> {
        if b.len() < 44 || b[0] >> 4 != 6 || b[6] != 58 {
            return None;
        }
        let ip = |a: usize| -> Ip6 { <[u8; 16]>::try_from(&b[a..a + 16]).unwrap().into() };
        Some(P6 { src: ip(8), dst: ip(24), hop: b[7], kind: b[40], code: b[41], rest: b[44..].to_vec() })
    }
    fn probe(&self) -> Option<(u16, u16)> {
        let two = |b: &[u8], a: usize| Some(u16::from_be_bytes([*b.get(a)?, *b.get(a + 1)?]));
        match self.kind {
            128 | 129 => two(&self.rest, 0).zip(two(&self.rest, 2)),
            // Inside an error is the packet it is about.
            1 | 3 => P6::read(self.rest.get(4..)?).filter(|p| p.kind > 127)?.probe(),
            _ => None,
        }
    }
    pub fn text(&self) -> String {
        let seq = self.probe().map(|p| p.1).unwrap_or(0);
        let about = || self.rest.get(4..20).and_then(|b| <[u8; 16]>::try_from(b).ok()).map(Ip6::from).unwrap_or(Ip6::UNSPECIFIED);
        match self.kind {
            128 => format!("echo request {seq}"),
            129 => format!("echo reply {seq}"),
            135 => format!("neighbor solicitation: who has {}?", about()),
            136 => format!("neighbor advertisement: {} is here", about()),
            3 => "time exceeded".into(),
            1 => "host unreachable".into(),
            k => format!("ICMPv6 {k}"),
        }
    }
}

pub fn is_local(a: Ip6) -> bool {
    a.segments()[0] & 0xffc0 == 0xfe80
}

/// Can a device carry it?
pub fn usable6(a: Ip6) -> bool {
    !a.is_unspecified() && !a.is_loopback() && !a.is_multicast()
}

/// The address a network card makes itself: its number with ff:fe in the middle.
pub fn local6(m: Mac) -> Ip6 {
    let b = m.0.to_be_bytes();
    Ip6::from([0xfe, 0x80, 0, 0, 0, 0, 0, 0, b[2] ^ 2, b[3], b[4], 0xff, 0xfe, b[5], b[6], b[7]])
}

/// The same behind the number of a network.
pub fn made6(net: Net6, m: Mac) -> Ip6 {
    Ip6::from(u128::from(net.network().ip) | u128::from(local6(m)) & u64::MAX as u128)
}

/// The group everybody listens to who has an address with these last three bytes.
pub fn asked6(a: Ip6) -> Ip6 {
    let s = a.segments();
    Ip6::new(0xff02, 0, 0, 0, 0, 1, 0xff00 | s[6] & 0xff, s[7])
}

pub fn group6(a: Ip6) -> Mac {
    let s = a.segments();
    Mac(0x3333_0000_0000 | (s[6] as u64) << 16 | s[7] as u64)
}

/// Does a router of this vendor say by itself which network this is?
pub fn tells(v: Vendor) -> bool {
    matches!(v, Vendor::Cisco | Vendor::Arista | Vendor::Mikrotik)
}

/// Does it pass on IPv6 without being told to?
pub fn passes_on(v: Vendor) -> bool {
    !matches!(v, Vendor::Cisco | Vendor::Arista | Vendor::Huawei)
}

/// Whose OSPFv3 is simulated.
pub fn speaks3(v: Vendor) -> bool {
    // Everybody by now.
    let _ = v;
    true
}

impl Device {
    /// Does this interface take part in IPv6?
    pub fn has6(&self, i: usize) -> bool {
        let s = &self.ifaces[i].six;
        s.on || s.auto || !s.nets.is_empty() || s.local.is_some()
    }
    pub fn local(&self, i: usize) -> Ip6 {
        self.ifaces[i].six.local.unwrap_or(local6(self.ifaces[i].mac))
    }
    pub fn routes6(&self) -> bool {
        self.six_routing && matches!(self.kind, Kind::Router | Kind::L3Switch)
    }
    pub fn tells6(&self, i: usize) -> bool {
        let s = &self.ifaces[i].six;
        self.routes6() && !s.nets.is_empty() && s.ra.unwrap_or(tells(self.vendor))
    }
    /// Is there anything about IPv6 in the configuration?
    pub fn speaks6(&self) -> bool {
        let host = self.kind == Kind::Host;
        !self.routes6.is_empty() || self.ospf6.is_some() || self.gateway6.is_some() || !host && self.six_routing != passes_on(self.vendor) || self.ifaces.iter().any(|f| if host { !f.six.auto || !f.six.nets.is_empty() } else { f.six != Six::default() })
    }
    pub fn no_six(&mut self) {
        self.six_routing = passes_on(self.vendor);
        self.routes6.clear();
        self.ospf6 = None;
        self.gateway6 = None;
        let host = self.kind == Kind::Host;
        for f in &mut self.ifaces {
            f.six = Six { auto: host, ..Default::default() };
        }
    }
}

impl Lab {
    pub fn six(&self) -> Arc<State6> {
        if !self.devices.iter().any(|d| d.kind != Kind::Host && d.speaks6()) {
            return Default::default();
        }
        if let Some(s) = &self.memo.lock().unwrap().six {
            return s.clone();
        }
        let s = Arc::new(self.at_rest(|l| l.converge6()));
        let mut m = self.memo.lock().unwrap();
        if m.keep > 0 {
            m.six = Some(s.clone());
        }
        s
    }

    /// The addresses an interface has, without the link-local one.
    pub fn addrs6(&self, d: usize, i: usize) -> Vec<Net6> {
        let mut v = self.devices[d].ifaces[i].six.nets.clone();
        if self.devices[d].ifaces[i].six.auto {
            v.extend(self.six().autos.get(&(d, i)).into_iter().flatten().map(|a| a.0).filter(|a| !self.devices[d].ifaces[i].six.nets.contains(a)));
        }
        v
    }

    /// The first address others can reach this device at.
    pub fn first6(&self, d: usize) -> Option<Ip6> {
        let dev = &self.devices[d];
        let o = dev.ordered();
        o.iter().filter(|&&i| self.up(d, i)).chain(o.iter()).find_map(|&i| self.addrs6(d, i).first().map(|n| n.ip))
    }

    pub fn owns6(&self, d: usize, ip: Ip6, at: Option<usize>) -> Option<usize> {
        let dev = &self.devices[d];
        (0..dev.ifaces.len()).find(|&i| at.is_none_or(|a| a == i) && dev.has6(i) && self.up(d, i) && (dev.local(i) == ip || self.addrs6(d, i).iter().any(|n| n.ip == ip)))
    }

    fn converge6(&self) -> State6 {
        let mut s = State6::default();
        for (d, dev) in self.devices.iter().enumerate().filter(|x| x.1.on) {
            for i in (0..dev.ifaces.len()).filter(|&i| dev.ifaces[i].six.auto && self.up(d, i)) {
                let mut near = self.segment(d, i);
                near.sort();
                for (e, j) in near {
                    let r = &self.devices[e];
                    if !r.tells6(j) {
                        continue;
                    }
                    s.ways.entry((d, i)).or_default().push((r.local(j), e));
                    // Only networks of 64 bits leave room for an address of one's own.
                    for n in r.ifaces[j].six.nets.iter().filter(|n| n.len == 64) {
                        let own = Net6::new(made6(*n, dev.ifaces[i].mac), 64);
                        let list = s.autos.entry((d, i)).or_default();
                        if !list.iter().any(|x| x.0 == own) {
                            list.push((own, r.local(j), e));
                        }
                    }
                }
            }
        }
        self.converge3(&mut s);
        s
    }

    // ---- OSPFv3 ----

    fn id6(&self, d: usize) -> Option<Ip> {
        let dev = &self.devices[d];
        let best = |loops: bool| (0..dev.ifaces.len()).filter(|&i| (dev.ifaces[i].kind == PortKind::Loopback) == loops && self.up(d, i)).flat_map(|i| dev.ifaces[i].ips.iter().map(|n| n.ip)).max();
        dev.ospf6.as_ref()?.id.or_else(|| best(true)).or_else(|| best(false))
    }

    fn converge3(&self, s: &mut State6) {
        let mut active: BTreeMap<(usize, usize), u32> = BTreeMap::new();
        for (d, dev) in self.devices.iter().enumerate().filter(|x| x.1.on && x.1.routes6()) {
            let Some(id) = self.id6(d) else { continue };
            s.ids.insert(d, id);
            active.extend((0..dev.ifaces.len()).filter(|&i| dev.has6(i) && self.up(d, i) && self.carries6(d, i)).filter_map(|i| Some(((d, i), dev.ifaces[i].six.area?))));
        }
        let quiet = |d: usize, i: usize| self.devices[d].ifaces[i].six.quiet || self.devices[d].ifaces[i].kind == PortKind::Loopback;
        let mut links: BTreeMap<usize, Vec<Near6>> = BTreeMap::new();
        for (&(d, i), &area) in active.iter().filter(|x| !quiet(x.0 .0, x.0 .1)) {
            for (e, j) in self.segment(d, i) {
                let Some(&there) = active.get(&(e, j)).filter(|_| !quiet(e, j)) else { continue };
                let name = &self.devices[e].name;
                if there != area {
                    s.problems.entry(d).or_default().push((i, format!("{name} is in area {there} here, this device in area {area}")));
                } else if s.ids[&d] == s.ids[&e] {
                    s.problems.entry(d).or_default().push((i, format!("{name} has the same router id {}", s.ids[&e])));
                } else {
                    links.entry(d).or_default().push(Near6 { iface: i, dev: e, id: s.ids[&e], ip: self.devices[e].local(j), area });
                }
            }
        }
        let cost = |d: usize, i: usize| self.devices[d].ifaces[i].six.cost.map(u32::from).unwrap_or(1);
        for &d in s.ids.keys() {
            // Where one stands, and whether the backbone was crossed: routes go up to area 0 once and down once.
            type Place = (usize, Option<u32>, u8);
            type Hops = BTreeSet<(usize, Ip6)>;
            let mut best: BTreeMap<Place, (u32, Hops)> = BTreeMap::new();
            let mut todo: BTreeSet<(u32, Place)> = BTreeSet::new();
            best.insert((d, None, 0), (0, Hops::new()));
            todo.insert((0, (d, None, 0)));
            let step = |at: Option<u32>, phase: u8, to: u32| -> Option<(Option<u32>, u8)> {
                match (at, phase) {
                    (None, _) => Some((Some(to), if to == 0 { 1 } else { 0 })),
                    (Some(a), p) if a == to => Some((Some(a), p)),
                    (Some(_), 0) if to == 0 => Some((Some(0), 1)),
                    (Some(0), 1) => Some((Some(to), 2)),
                    _ => None,
                }
            };
            while let Some((c, at)) = todo.pop_first() {
                if best[&at].0 < c {
                    continue;
                }
                let hops = best[&at].1.clone();
                for n in links.get(&at.0).into_iter().flatten() {
                    let Some((area, phase)) = step(at.1, at.2, n.area) else { continue };
                    let new = (n.dev, area, phase);
                    let total = c + cost(at.0, n.iface);
                    let first: Hops = if at.0 == d && at.1.is_none() { [(n.iface, n.ip)].into() } else { hops.clone() };
                    let old = best.get(&new);
                    if old.is_none_or(|o| total < o.0) {
                        best.insert(new, (total, first));
                        todo.insert((total, new));
                    } else if old.is_some_and(|o| o.0 == total && !first.is_subset(&o.1)) {
                        best.get_mut(&new).unwrap().1.extend(first);
                        todo.insert((total, new));
                    }
                }
            }
            // From every router: its networks, and what it brings in from outside.
            let mut found: BTreeMap<Net6, (u8, u32, &'static str, Hops)> = BTreeMap::new();
            let mut put = |net: Net6, rank: u8, cost: u32, code: &'static str, hops: &Hops| match found.get_mut(&net) {
                Some(f) if (f.0, f.1) < (rank, cost) => {}
                Some(f) if (f.0, f.1) == (rank, cost) => f.3.extend(hops.iter().copied()),
                _ => {
                    found.insert(net, (rank, cost, code, hops.clone()));
                }
            };
            for (&(e, area, phase), (c, hops)) in best.iter().filter(|x| x.0 .0 != d) {
                let dev = &self.devices[e];
                for (&(_, i), &a) in active.range((e, 0)..(e + 1, 0)) {
                    let Some((_, end)) = step(area, phase, a) else { continue };
                    let inside = area == Some(a) && phase < 2 && (a != 0 || !links.get(&d).into_iter().flatten().all(|n| n.area != 0));
                    let _ = end;
                    for n in &dev.ifaces[i].six.nets {
                        let lone = dev.ifaces[i].kind == PortKind::Loopback;
                        let net = if lone { Net6::new(n.ip, 128) } else { n.network() };
                        put(net, if inside { 0 } else { 1 }, c + if lone { 0 } else { cost(e, i) }, if inside { "O" } else { "OI" }, hops);
                    }
                }
                let o = dev.ospf6.as_ref().unwrap();
                let any = Net6::new(Ip6::UNSPECIFIED, 0);
                if o.default == Some(true) || o.default == Some(false) && dev.routes6.iter().any(|r| r.net == any && self.works6(e, r)) {
                    put(any, 2, 1_000_000 + c, "OE2", hops);
                }
                if o.statics {
                    dev.routes6.iter().filter(|r| r.net.len > 0 && self.works6(e, r)).for_each(|r| put(r.net, 2, 20_000_000 + c, "OE2", hops));
                }
                if o.connected {
                    for i in (0..dev.ifaces.len()).filter(|&i| !active.contains_key(&(e, i)) && self.up(e, i)) {
                        dev.ifaces[i].six.nets.iter().for_each(|n| put(n.network(), 2, 20_000_000 + c, "OE2", hops));
                    }
                }
            }
            let list = found.into_iter().flat_map(|(net, (_, c, code, hops))| hops.into_iter().map(move |(i, ip)| Route6 { code, net, distance: 110, metric: if c >= 1_000_000 { c / 1_000_000 } else { c }, via: Some(ip), out: Some(i) })).collect();
            s.routes.insert(d, list);
        }
        s.neighbors = links;
    }

    /// Can a static route be used now, as far as the interfaces say?
    fn works6(&self, d: usize, r: &Static6) -> bool {
        let dev = &self.devices[d];
        match (&r.out, r.via) {
            (Some(o), _) => is_null(o) || dev.iface(o).is_some_and(|i| self.up(d, i)),
            (None, Some(v)) => (0..dev.ifaces.len()).any(|i| self.up(d, i) && dev.ifaces[i].six.nets.iter().any(|n| n.contains(v))),
            _ => false,
        }
    }

    // ---- the table ----

    pub fn table6(&self, d: usize) -> Vec<Route6> {
        let dev = &self.devices[d];
        let st = self.six();
        let mut out: Vec<Route6> = vec![];
        for i in (0..dev.ifaces.len()).filter(|&i| self.up(d, i)) {
            for n in self.addrs6(d, i) {
                out.push(Route6 { code: "C", net: n.network(), distance: 0, metric: 0, via: None, out: Some(i) });
                if n.len < 128 && dev.kind != Kind::Host {
                    out.push(Route6 { code: "L", net: Net6::new(n.ip, 128), distance: 0, metric: 0, via: None, out: Some(i) });
                }
            }
        }
        if let Some(g) = dev.gateway6 {
            let i = if is_local(g) { Some(0) } else { out.iter().find(|r| r.net.contains(g)).and_then(|r| r.out) };
            if let Some(i) = i {
                out.push(Route6 { code: "S", net: Net6::new(Ip6::UNSPECIFIED, 0), distance: 1, metric: 0, via: Some(g), out: Some(i) });
            }
        } else if !dev.routes6() {
            for ((_, i), l) in st.ways.range((d, 0)..(d + 1, 0)) {
                out.extend(l.iter().map(|w| Route6 { code: "ND", net: Net6::new(Ip6::UNSPECIFIED, 0), distance: 2, metric: 0, via: Some(w.0), out: Some(*i) }));
            }
        }
        if dev.routes6() {
            out.extend(st.routes.get(&d).into_iter().flatten().cloned());
        }
        let mut left: Vec<&Static6> = dev.routes6.iter().collect();
        left.sort_by_key(|r| r.distance);
        loop {
            let n = left.len();
            left.retain(|r| {
                let hop = match (&r.out, r.via) {
                    (Some(o), _) if is_null(o) => Some(None),
                    (Some(o), v) => dev.iface(o).filter(|&i| self.up(d, i) && dev.has6(i)).map(|i| Some((i, v))),
                    (None, Some(v)) if !is_local(v) => {
                        let best = out.iter().filter(|h| h.net.len > 0 && h.net != r.net && h.net.contains(v)).max_by_key(|h| h.net.len);
                        best.filter(|b| b.code != "L").and_then(|b| b.out.map(|i| Some((i, b.via.or(Some(v))))))
                    }
                    _ => None,
                };
                let Some(h) = hop else { return true };
                out.push(Route6 { code: "S", net: r.net, distance: r.distance, metric: 0, via: h.and_then(|h| h.1), out: h.map(|h| h.0) });
                false
            });
            if left.len() == n || left.is_empty() {
                break;
            }
        }
        let best: BTreeMap<Net6, u8> = out.iter().fold(BTreeMap::new(), |mut m, r| {
            let e = m.entry(r.net).or_insert(r.distance);
            *e = (*e).min(r.distance);
            m
        });
        out.retain(|r| best[&r.net] == r.distance);
        out.sort_by_key(|r| (r.net, r.code));
        out
    }

    pub fn lookup6(&self, d: usize, src: Ip6, dst: Ip6) -> Option<Route6> {
        let mut t = self.table6(d);
        let len = t.iter().filter(|r| r.net.contains(dst)).map(|r| r.net.len).max()?;
        t.retain(|r| r.net.len == len && r.net.contains(dst));
        let n = ((u128::from(src) ^ u128::from(dst)) % t.len() as u128) as usize;
        Some(t.swap_remove(n))
    }

    /// Where a link-local address can be meant.
    fn beside(&self, d: usize, dst: Ip6) -> Option<usize> {
        let dev = &self.devices[d];
        let mine: Vec<usize> = (0..dev.ifaces.len()).filter(|&i| dev.has6(i) && self.up(d, i) && dev.ifaces[i].kind != PortKind::Loopback).collect();
        mine.iter().copied().find(|&i| self.segment(d, i).into_iter().any(|(e, j)| self.owns6(e, dst, Some(j)).is_some())).or(mine.first().copied())
    }

    /// The address a device sends from when it talks to `dst`.
    pub fn source6(&self, d: usize, dst: Ip6) -> Option<Ip6> {
        if self.owns6(d, dst, None).is_some() {
            return Some(dst);
        }
        if is_local(dst) {
            return self.beside(d, dst).map(|i| self.devices[d].local(i));
        }
        let i = self.lookup6(d, dst, dst)?.out?;
        self.addrs6(d, i).first().map(|n| n.ip).or_else(|| self.first6(d))
    }

    // ---- packets ----

    pub fn ping6(&mut self, d: usize, dst: Ip6, src: Option<Ip6>, count: u16, hop: Option<u8>, size: u16) -> Vec<Probe6> {
        self.hold();
        self.sim.probe_id = self.sim.probe_id.wrapping_add(1);
        let id = self.sim.probe_id;
        let mut out = vec![];
        for seq in 1..=count {
            let none = |answer| Probe6 { seq, answer, from: None, ttl: 0, us: 0 };
            let Some(src) = src.or_else(|| self.source6(d, dst)) else {
                self.log(d, None, "drop", format!("no route to {dst}"), None);
                out.push(none(Answer::NoRoute));
                continue;
            };
            let fill: Vec<u8> = (0..size.saturating_sub(48)).map(|n| b'a' + (n % 23) as u8).collect();
            let p = P6 { src, dst, hop: hop.unwrap_or(64), kind: 128, code: 0, rest: [&id.to_be_bytes()[..], &seq.to_be_bytes(), &fill].concat() };
            let start = self.now;
            self.sim.asked6 = Some(Asked6 { dev: d, id, seq, answer: None });
            self.send6(d, p);
            self.settle();
            out.push(match self.sim.asked6.take().and_then(|a| a.answer) {
                Some((answer, from, ttl, at)) if at - start <= 2_000_000 => Probe6 { seq, answer, from: Some(from), ttl, us: at - start },
                _ => {
                    self.now = self.now.max(start + 2_000_000);
                    none(Answer::Timeout)
                }
            });
        }
        self.release();
        out
    }

    pub fn trace6(&mut self, d: usize, dst: Ip6, tries: u16, max: u8) -> Vec<Vec<Probe6>> {
        let mut hops = vec![];
        for hop in 1..=max {
            let h = self.ping6(d, dst, None, tries, Some(hop), 80);
            let end = h.iter().any(|p| matches!(p.answer, Answer::Reply | Answer::Unreachable(_) | Answer::NoRoute));
            hops.push(h);
            if end {
                break;
            }
        }
        hops
    }

    fn say6(&mut self, d: usize, i: usize, to: Mac, p: &P6) {
        let text = p.text();
        let text = if p.kind == 136 { text.replace("is here", &format!("is at {}", self.devices[d].ifaces[i].mac)) } else { text };
        self.l2_out(d, i, to, Payload::Say(Box::new(Said { proto: "ipv6", src: Ip::UNSPECIFIED, dst: Ip::UNSPECIFIED, text, body: p.bytes() })));
    }

    fn send6(&mut self, d: usize, p: P6) {
        if let Some(i) = self.owns6(d, p.dst, None) {
            self.log(d, Some(i), "deliver", format!("{} for this device: {}", p.dst, p.text()), None);
            return self.deliver6(d, i, p);
        }
        if is_local(p.dst) {
            // Such an address is only good on its own cable, which is where the sender lives.
            let at = self.owns6(d, p.src, None).filter(|_| is_local(p.src)).or_else(|| self.beside(d, p.dst));
            return match at {
                Some(i) => self.via6(d, i, p.dst, p),
                None => self.log(d, None, "drop", format!("no route to {}", p.dst), None),
            };
        }
        match self.lookup6(d, p.src, p.dst) {
            Some(Route6 { out: Some(i), via, .. }) => self.via6(d, i, via.unwrap_or(p.dst), p),
            Some(_) => self.log(d, None, "drop", format!("{} is routed to the null interface", p.dst), None),
            None => self.log(d, None, "drop", format!("no route to {}", p.dst), None),
        }
    }

    fn via6(&mut self, d: usize, i: usize, next: Ip6, p: P6) {
        if self.devices[d].ifaces[i].tunnel.is_some() {
            // Two ends, nobody to ask for.
            return self.wrap6(d, i, p);
        }
        if let Some(m) = self.devices[d].near6.get(&(i, next)).copied() {
            return self.say6(d, i, m, &p);
        }
        // Asked with an address of the same network, or the link-local one.
        let me = self.addrs6(d, i).into_iter().find(|n| n.contains(next)).map(|n| n.ip).unwrap_or(self.devices[d].local(i));
        self.devices[d].waiting6.push((i, next, p));
        if self.devices[d].waiting6.iter().filter(|w| (w.0, w.1) == (i, next)).count() == 1 {
            let mac = self.devices[d].ifaces[i].mac;
            let q = P6 { src: me, dst: asked6(next), hop: 255, kind: 135, code: 0, rest: [&[0; 4][..], &next.octets(), &[1, 1], &mac.0.to_be_bytes()[2..]].concat() };
            self.say6(d, i, group6(q.dst), &q);
        }
    }

    /// Nobody had these addresses.
    pub(crate) fn give_up6(&mut self) -> bool {
        let mut any = false;
        for d in 0..self.devices.len() {
            for (i, next, p) in std::mem::take(&mut self.devices[d].waiting6) {
                any = true;
                self.log(d, Some(i), "drop", format!("nobody answered the neighbor solicitation for {next}"), None);
                self.complain6(d, i, &p, 1, 3);
            }
        }
        any
    }

    fn complain6(&mut self, d: usize, i: usize, about: &P6, kind: u8, code: u8) {
        if about.kind < 128 || !usable6(about.src) {
            return;
        }
        if self.owns6(d, about.src, None).is_some() {
            let (now, me) = (self.now, about.src);
            if let (Some(o), Some(k)) = (&mut self.sim.asked6, about.probe()) {
                if o.dev == d && (o.id, o.seq) == k && o.answer.is_none() {
                    o.answer = Some((Answer::Unreachable(1), me, 0, now));
                }
            }
            return;
        }
        let src = if is_local(about.src) { Some(self.devices[d].local(i)) } else { self.addrs6(d, i).first().map(|n| n.ip).or_else(|| self.first6(d)) };
        if let Some(src) = src {
            let b = about.bytes();
            self.send6(d, P6 { src, dst: about.src, hop: 64, kind, code, rest: [&[0; 4][..], &b[..b.len().min(1232)]].concat() });
        }
    }

    pub(crate) fn six_in(&mut self, d: usize, i: usize, from: Mac, body: &[u8]) {
        let Some(p) = P6::read(body) else { return };
        if !self.devices[d].has6(i) {
            return;
        }
        let target = p.rest.get(4..20).and_then(|b| <[u8; 16]>::try_from(b).ok()).map(Ip6::from);
        match (p.kind, target) {
            (135, Some(t)) => {
                if self.owns6(d, t, Some(i)).is_none() || p.src.is_unspecified() {
                    return;
                }
                self.know6(d, i, p.src, from);
                let mac = self.devices[d].ifaces[i].mac;
                let router = if self.devices[d].routes6() { 0xe0 } else { 0x60 };
                let a = P6 { src: t, dst: p.src, hop: 255, kind: 136, code: 0, rest: [&[router, 0, 0, 0][..], &t.octets(), &[2, 1], &mac.0.to_be_bytes()[2..]].concat() };
                return self.say6(d, i, from, &a);
            }
            (136, Some(t)) => {
                self.know6(d, i, t, from);
                let (go, wait) = std::mem::take(&mut self.devices[d].waiting6).into_iter().partition(|w: &(usize, Ip6, P6)| (w.0, w.1) == (i, t));
                self.devices[d].waiting6 = wait;
                let go: Vec<(usize, Ip6, P6)> = go;
                return go.iter().for_each(|w| self.say6(d, i, from, &w.2));
            }
            _ => {}
        }
        if p.dst.is_multicast() {
            return;
        }
        if !self.passes6(d, i, true, &p) {
            return if matches!(self.devices[d].vendor.kin(), Vendor::Cisco | Vendor::Arista) { self.complain6(d, i, &p, 1, 1) };
        }
        if self.owns6(d, p.dst, if is_local(p.dst) { Some(i) } else { None }).is_some() {
            self.log(d, Some(i), "deliver", format!("{} for this device: {}", p.dst, p.text()), None);
            return self.deliver6(d, i, p);
        }
        if !self.devices[d].routes6() || is_local(p.dst) || is_local(p.src) {
            return self.log(d, Some(i), "drop", format!("{} is not an address of this device, and it does not route", p.dst), None);
        }
        if p.hop <= 1 {
            self.log(d, Some(i), "drop", format!("TTL of the packet to {} ran out", p.dst), None);
            return self.complain6(d, i, &p, 3, 0);
        }
        match self.lookup6(d, p.src, p.dst) {
            Some(Route6 { out: Some(o), via, net, code, .. }) => {
                let next = via.map(|v| format!("next hop {v}")).unwrap_or("directly connected".into());
                self.log(d, Some(o), "route", format!("{} matches {code} {net}, {next}", p.dst), None);
                if !self.passes6(d, o, false, &p) {
                    return;
                }
                let hop = p.hop - 1;
                self.via6(d, o, via.unwrap_or(p.dst), P6 { hop, ..p })
            }
            r => {
                let why = if r.is_some() { format!("{} is routed to the null interface", p.dst) } else { format!("no route to {}", p.dst) };
                self.log(d, Some(i), "drop", why, None);
                self.complain6(d, i, &p, 1, 0)
            }
        }
    }

    fn know6(&mut self, d: usize, i: usize, ip: Ip6, mac: Mac) {
        if self.devices[d].near6.insert((i, ip), mac) != Some(mac) {
            self.log(d, Some(i), "arp", format!("{ip} is at {mac}"), None);
        }
    }

    fn deliver6(&mut self, d: usize, _i: usize, p: P6) {
        let answer = match p.kind {
            128 => return self.send6(d, P6 { src: p.dst, dst: p.src, hop: 64, kind: 129, code: 0, rest: p.rest }),
            129 => Answer::Reply,
            3 => Answer::Exceeded,
            1 => Answer::Unreachable(1),
            _ => return,
        };
        let now = self.now;
        if let (Some(o), Some(k)) = (&mut self.sim.asked6, p.probe()) {
            if o.dev == d && (o.id, o.seq) == k && o.answer.is_none() {
                o.answer = Some((answer, p.src, p.hop, now));
            }
        }
    }

    // ---- commands ----

    pub(crate) fn six_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Reply {
        let v = self.devices[d].vendor;
        let vrp = v.family() == Vendor::Huawei;
        let no = |t: String| Reply { out: if vrp { format!("Error: {t}") } else { format!("% {t}") }, error: Some("rejected"), closed: false };
        let ok = Reply::default;
        let (off, what) = match id.split_once('-').map(|x| x.1).unwrap_or("") {
            w if w.starts_with("no-") => (true, &w[3..]),
            w => (false, w),
        };
        if id.starts_with("v6i-") {
            let At::If(names) = &s.at else { return ok() };
            for name in names.clone() {
                if let Some(i) = self.devices[d].iface(&name) {
                    if let Err(e) = self.set6(d, i, off, what, a) {
                        return no(e);
                    }
                }
            }
            return ok();
        }
        if id.starts_with("v6x-") {
            let Some(o) = &mut self.devices[d].ospf6 else { return ok() };
            match what {
                "id" => o.id = if off { None } else { a[0].parse().ok() },
                "default" => o.default = (!off).then_some(false),
                "always" => o.default = (!off).then_some(true),
                "static" => o.statics = !off,
                "connected" => o.connected = !off,
                "quiet" => {
                    if let Some(i) = self.devices[d].iface(&a[0]) {
                        self.devices[d].ifaces[i].six.quiet = !off;
                    }
                }
                _ => {}
            }
            return ok();
        }
        match what {
            "routing" => {
                self.devices[d].six_routing = !off;
                ok()
            }
            "ospf" if off => {
                self.devices[d].ospf6 = None;
                for f in &mut self.devices[d].ifaces {
                    f.six.area = None;
                    f.six.quiet = false;
                }
                ok()
            }
            "ospf" => {
                let n: u16 = a.first().and_then(|x| x.parse().ok()).unwrap_or(1);
                match &self.devices[d].ospf6 {
                    Some(o) if o.process != n => return no(format!("netzy runs one OSPFv3 process, here number {}", o.process)),
                    Some(_) => {}
                    None => self.devices[d].ospf6 = Some(Ospf6::new(n)),
                }
                s.at = At::Ospf6(n);
                if self.id6(d).is_none() && !vrp {
                    return Reply { out: format!("%OSPFv3-4-NORTRID: OSPFv3 process {n} could not pick a router-id, please configure manually"), ..Default::default() };
                }
                ok()
            }
            // route, route-pair (address and length apart), with what follows: v via, o interface, d distance.
            _ => {
                let mut a = a.iter();
                let net = if what.starts_with("pair") { a.next().zip(a.next()).and_then(|(x, l)| Net6::parse(&format!("{x}/{l}"))) } else { a.next().and_then(|x| Net6::parse(x)) };
                let Some(net) = net else { return no("Invalid prefix".into()) };
                if net != net.network() {
                    return no(format!("{net} is not a network: its first address is {}", net.network()));
                }
                let mut r = Static6 { net, via: None, out: None, distance: v.static_distance() };
                let how = what.rsplit('-').next().unwrap_or("");
                for c in how.chars() {
                    match c {
                        'v' => r.via = a.next().and_then(|x| x.parse().ok()),
                        'o' => r.out = a.next().cloned(),
                        'z' => r.out = Some(v.null().into()),
                        'd' => r.distance = a.next().and_then(|x| x.parse().ok()).unwrap_or(1),
                        _ => {}
                    }
                }
                let dev = &mut self.devices[d];
                let n = dev.routes6.len();
                if off {
                    dev.routes6.retain(|x| !(x.net == r.net && (r.via.is_none() || x.via == r.via) && (r.out.is_none() || x.out == r.out)));
                    return if n == dev.routes6.len() && !vrp { no("No matching route to delete".into()) } else { ok() };
                }
                if r.via.is_some_and(is_local) && r.out.is_none() {
                    return no("Interface has to be specified for a link-local nexthop".into());
                }
                if r.via.is_some_and(|x| !usable6(x) || dev.ifaces.iter().any(|f| f.six.nets.iter().any(|n| n.ip == x))) {
                    return no("Invalid next hop address (it's this router)".into());
                }
                dev.routes6.retain(|x| !(x.net == r.net && x.via == r.via && x.out == r.out));
                dev.routes6.push(r);
                ok()
            }
        }
    }

    fn set6(&mut self, d: usize, i: usize, off: bool, what: &str, a: &[String]) -> Result<(), String> {
        let dev = &self.devices[d];
        let v = dev.vendor;
        if dev.is_switchport(i) && !off {
            return Err("This is a layer 2 port. Give the address to the interface of the VLAN.".into());
        }
        if !off && matches!(dev.ifaces[i].kind, PortKind::Sub { .. }) && dev.ifaces[i].tag.is_none() {
            return Err("The subinterface needs its VLAN first.".into());
        }
        if v == Vendor::Huawei && !off && matches!(what, "addr" | "eui" | "local" | "auto") && !dev.ifaces[i].six.on {
            return Err("IPv6 is not enabled on this interface: ipv6 enable".into());
        }
        let mac = dev.ifaces[i].mac;
        let net = || -> Option<Net6> {
            match a {
                [x, l, ..] if !x.contains('/') => Net6::parse(&format!("{x}/{l}")),
                [x, ..] => Net6::parse(x),
                _ => None,
            }
        };
        match what {
            "addr" | "eui" => {
                let n = net().ok_or("Invalid address")?;
                let n = if what == "eui" { Net6::new(made6(n, mac), n.len) } else { n };
                if off {
                    self.devices[d].ifaces[i].six.nets.retain(|x| *x != n);
                } else {
                    if !usable6(n.ip) || is_local(n.ip) || n.len == 0 {
                        return Err(format!("{n} is not an address an interface can have"));
                    }
                    if n.len < 127 && n.ip == n.network().ip {
                        return Err(format!("{n} is the network itself, not an address in it"));
                    }
                    if let Some(o) = dev.ifaces.iter().enumerate().find(|(o, f)| f.six.nets.iter().any(|x| x.overlaps(n) && (*o != i || x.ip == n.ip && x.len != n.len))) {
                        return Err(format!("{} overlaps with {}", n.network(), o.1.name));
                    }
                    let list = &mut self.devices[d].ifaces[i].six.nets;
                    if !list.contains(&n) {
                        list.push(n);
                    }
                }
            }
            "local" => {
                let ip: Option<Ip6> = a.first().and_then(|x| x.parse().ok());
                if !off && !ip.is_some_and(is_local) {
                    return Err("A link-local address begins with fe80".into());
                }
                self.devices[d].ifaces[i].six.local = if off { None } else { ip };
            }
            "none" => {
                let f = &mut self.devices[d].ifaces[i].six;
                *f = Six { on: f.on, ra: f.ra, area: f.area, cost: f.cost, quiet: f.quiet, ..Default::default() };
            }
            "on" if off => {
                let f = &mut self.devices[d].ifaces[i].six;
                f.on = false;
                if v == Vendor::Huawei {
                    *f = Six::default();
                }
            }
            "on" => self.devices[d].ifaces[i].six.on = true,
            "auto" => self.devices[d].ifaces[i].six.auto = !off,
            // Said or not said: kept only when it is not what the vendor does anyway.
            "quiet" | "speak" => {
                let speak = (what == "speak") != off;
                self.devices[d].ifaces[i].six.ra = Some(speak).filter(|x| *x != tells(v));
            }
            "area" if off => self.devices[d].ifaces[i].six.area = None,
            "area" => {
                let n: u16 = a[0].parse().unwrap_or(1);
                let area = a[1].parse().ok().or_else(|| a[1].parse::<Ip>().ok().map(u32::from)).unwrap_or(0);
                match &dev.ospf6 {
                    Some(o) if o.process != n => return Err(format!("netzy runs one OSPFv3 process, here number {}", o.process)),
                    None if v.family() == Vendor::Huawei => return Err(format!("OSPFv3 process {n} does not exist yet: ospfv3 {n}")),
                    None => self.devices[d].ospf6 = Some(Ospf6::new(n)),
                    _ => {}
                }
                self.devices[d].ifaces[i].six.area = Some(area);
            }
            "cost" => self.devices[d].ifaces[i].six.cost = if off { None } else { a[0].parse().ok() },
            "ifquiet" => self.devices[d].ifaces[i].six.quiet = !off,
            _ => {}
        }
        self.devices[d].near6.clear();
        Ok(())
    }

    /// `ping` and `tracert` to an address of IPv6, in the words of the vendor.
    pub(crate) fn ping_six(&mut self, d: usize, dst: Ip6, count: u16, size: u16) -> Reply {
        let probes = self.ping6(d, dst, None, count, None, size);
        let ms = |us: u64| us.div_ceil(1000).max(1);
        let good: Vec<u64> = probes.iter().filter(|p| p.answer == Answer::Reply).map(|p| ms(p.us)).collect();
        let (n, avg) = (good.len(), good.iter().sum::<u64>() / good.len().max(1) as u64);
        let (lo, hi) = (good.iter().min().copied().unwrap_or(0), good.iter().max().copied().unwrap_or(0));
        let v = self.devices[d].vendor;
        let lost = (count as usize - n) * 100 / count.max(1) as usize;
        let each = |t: &mut String, reply: &dyn Fn(&Probe6, Ip6) -> String| {
            for p in &probes {
                *t += &match (p.answer, p.from) {
                    (Answer::Reply, Some(f)) => reply(p, f),
                    (Answer::Unreachable(_), Some(f)) => format!("\nFrom {f}: destination unreachable"),
                    (Answer::Exceeded, Some(f)) => format!("\nFrom {f}: time exceeded"),
                    (Answer::NoRoute, _) => "\nno route to host".into(),
                    _ => "\nrequest timed out".into(),
                };
            }
        };
        let mut t;
        match v {
            Vendor::Cisco | Vendor::Aruba | Vendor::Ruijie | Vendor::Dell | Vendor::Zte => {
                let marks: String = probes.iter().map(|p| match p.answer { Answer::Reply => '!', Answer::Unreachable(_) => 'U', Answer::Exceeded => 'T', Answer::NoRoute => 'N', Answer::Timeout => '.' }).collect();
                if probes.iter().all(|p| p.answer == Answer::NoRoute) {
                    return Reply { out: format!("% No valid route for destination {dst}"), error: Some("rejected"), closed: false };
                }
                t = format!("Type escape sequence to abort.\nSending {count}, {size}-byte ICMP Echos to {dst}, timeout is 2 seconds:\n{marks}\nSuccess rate is {} percent ({n}/{count})", n * 100 / count.max(1) as usize);
                if n > 0 {
                    t += &format!(", round-trip min/avg/max = {lo}/{avg}/{hi} ms");
                }
            }
            Vendor::Huawei | Vendor::Comware => {
                t = format!("  PING {dst} : {}  data bytes, press CTRL_C to break", size.saturating_sub(48));
                each(&mut t, &|p, f| format!("\n    Reply from {f}\n    bytes={} Sequence={} hop limit={}  time = {} ms", size.saturating_sub(48), p.seq, p.ttl, ms(p.us)));
                t += &format!("\n\n  --- {dst} ping statistics ---\n    {count} packet(s) transmitted\n    {n} packet(s) received\n    {lost}.00% packet loss\n    round-trip min/avg/max = {lo}/{avg}/{hi} ms");
            }
            _ => {
                t = format!("PING {dst} ({dst}) {} data bytes", size.saturating_sub(48));
                each(&mut t, &|p, f| format!("\n{} bytes from {f}: icmp_seq={} ttl={} time={:.2} ms", size.saturating_sub(40), p.seq, p.ttl, p.us as f64 / 1000.0));
                t += &format!("\n\n--- {dst} ping statistics ---\n{count} packets transmitted, {n} received, {lost}% packet loss");
            }
        }
        Reply { out: t, ..Default::default() }
    }

    pub(crate) fn trace_six(&mut self, d: usize, dst: Ip6) -> Reply {
        let hops = self.trace6(d, dst, 3, 30);
        let mut t = format!("Tracing the route to {dst}\n");
        for (n, h) in hops.iter().enumerate() {
            let times: Vec<String> = h.iter().map(|p| if p.from.is_some() { format!("{:.1} ms", p.us as f64 / 1000.0) } else { "*".into() }).collect();
            let who = h.iter().find_map(|p| p.from).map(|f| f.to_string()).unwrap_or_default();
            t += &format!("\n{:>3}  {who} {}", n + 1, times.join("  "));
        }
        Reply { out: t, ..Default::default() }
    }

    pub(crate) fn six_show(&self, d: usize, id: &str, a: &[String]) -> Reply {
        self.hold();
        let t = self.told6(d, id, a);
        self.release();
        Reply { out: t.join("\n"), ..Default::default() }
    }

    fn told6(&self, d: usize, id: &str, a: &[String]) -> Vec<String> {
        let dev = &self.devices[d];
        let v = dev.vendor;
        let st = self.six();
        let hw = v.family() == Vendor::Huawei;
        let word = |i: usize| match (self.status(d, i), self.up(d, i)) {
            ("administratively down", _) => ("*down", "administratively down"),
            (_, true) => ("up", "up"),
            _ => ("down", "down"),
        };
        let list: Vec<usize> = dev.ordered().into_iter().filter(|&i| !dev.is_switchport(i)).collect();
        let mut t: Vec<String> = vec![];
        match id {
            "s6-brief" if hw => {
                t.push(format!("*down: administratively down\n{:<29}{:<21}{}\n{:<29}{}", "Interface", "Physical", "Protocol", "", "").trim_end().to_string());
                for i in list.into_iter().filter(|&i| dev.has6(i)) {
                    t.push(format!("{:<29}{:<21}{}", dev.ifaces[i].name, word(i).0, if self.up(d, i) { "up" } else { "down" }));
                    let nets = self.addrs6(d, i);
                    t.push(format!("[IPv6 Address] {}", nets.first().map(|n| n.ip).unwrap_or(dev.local(i))));
                }
            }
            "s6-brief" if v.family() == Vendor::Cisco && !v.written() => {
                for i in list {
                    let state = word(i).1;
                    t.push(format!("{:<23}[{state}/{}]", Device::short(&dev.ifaces[i].name), if self.up(d, i) { "up" } else { "down" }));
                    if dev.has6(i) {
                        t.push(format!("    {}", dev.local(i)));
                        t.extend(self.addrs6(d, i).iter().map(|n| format!("    {}", n.ip)));
                    } else {
                        t.push("    unassigned".into());
                    }
                }
            }
            "s6-brief" => {
                for i in list.into_iter().filter(|&i| dev.has6(i)) {
                    t.extend(self.addrs6(d, i).iter().map(|n| n.to_string()).chain([format!("{}/64", dev.local(i))]).map(|x| format!("{:<24}{:<6}{x}", dev.ifaces[i].name, word(i).1)));
                }
            }
            "s6-if" => {
                for i in list.into_iter().filter(|&i| dev.has6(i) && a.first().is_none_or(|n| *n == dev.ifaces[i].name)) {
                    let f = &dev.ifaces[i];
                    t.push(format!("{} is {}, line protocol is {}", f.name, word(i).1, if self.up(d, i) { "up" } else { "down" }));
                    t.push(format!("  IPv6 is enabled, link-local address is {}", dev.local(i)));
                    let nets = self.addrs6(d, i);
                    t.push(if nets.is_empty() { "  No global unicast address is configured".into() } else { "  Global unicast address(es):".to_string() });
                    t.extend(nets.iter().map(|n| format!("    {}, subnet is {}", n.ip, n.network())));
                    t.push("  Joined group address(es):\n    ff02::1".into());
                    if dev.routes6() {
                        t.push("    ff02::2".into());
                    }
                    let mut groups: Vec<Ip6> = nets.iter().map(|n| asked6(n.ip)).chain([asked6(dev.local(i))]).collect();
                    groups.sort();
                    groups.dedup();
                    t.extend(groups.iter().map(|g| format!("    {g}")));
                    t.push(format!("  Router advertisements are {}", if dev.tells6(i) { "sent: computers here make themselves an address" } else { "not sent" }));
                }
            }
            "s6-route" => {
                let rows = self.table6(d);
                let name = |r: &Route6| r.out.map(|i| dev.ifaces[i].name.clone()).unwrap_or(v.null().into());
                if hw {
                    t.push(format!("Routing Table : Public\n         Destinations : {}        Routes : {}\n", rows.iter().map(|r| r.net).collect::<BTreeSet<_>>().len(), rows.len()));
                    for r in &rows {
                        let proto = match r.code { "C" | "L" => "Direct", "S" => "Static", "ND" => "Unr", _ => "OSPFv3" };
                        t.push(format!(" Destination  : {:<40}PrefixLength : {}\n NextHop      : {:<40}Preference   : {}\n Cost         : {:<40}Protocol     : {proto}\n Interface    : {}\n", r.net.ip.to_string(), r.net.len, r.via.map(|x| x.to_string()).unwrap_or("::".into()), match r.distance { 110 => 10, x => x }, r.metric, name(r)));
                    }
                } else {
                    t.push(format!("IPv6 Routing Table - {} entries\nCodes: C - Connected, L - Local, S - Static, ND - from a router\n       O - OSPF Intra, OI - OSPF Inter, OE2 - OSPF ext 2", rows.len()));
                    for r in &rows {
                        t.push(format!("{:<4}{} [{}/{}]", r.code, r.net, r.distance, r.metric));
                        t.push(match r.via {
                            Some(x) => format!("     via {x}, {}", name(r)),
                            None => format!("     via {}, {}", name(r), if r.code == "L" { "receive" } else { "directly connected" }),
                        });
                    }
                }
            }
            "s6-near" => {
                t.push(format!("{:<42}{:<19}{:<8}{}", "IPv6 Address", "Link-layer Addr", "State", "Interface"));
                t.extend(dev.near6.iter().filter(|x| x.0 .0 < dev.ifaces.len()).map(|((i, ip), m)| format!("{:<42}{:<19}{:<8}{}", ip.to_string(), if v == Vendor::Cisco { m.dotted() } else { m.to_string() }, "REACH", Device::short(&dev.ifaces[*i].name))));
            }
            "s6-ospf-near" => {
                match (&dev.ospf6, st.ids.get(&d)) {
                    (None, _) => return vec!["OSPFv3 is not running".into()],
                    (Some(o), Some(id)) => t.push(format!("OSPFv3 Process {} with Router ID {id}\n", o.process)),
                    (Some(o), None) => return vec![format!("OSPFv3 process {} has no router id and does nothing: router-id", o.process)],
                }
                t.push(format!("{:<18}{:<8}{:<12}{}", "Neighbor ID", "Area", "State", "Interface"));
                t.extend(st.neighbors.get(&d).into_iter().flatten().map(|n| format!("{:<18}{:<8}{:<12}{}", n.id.to_string(), n.area, "FULL", dev.ifaces[n.iface].name)));
                t.extend(st.problems.get(&d).into_iter().flatten().map(|(i, w)| format!("% netzy: {}: {w}", dev.ifaces[*i].name)));
            }
            _ => {}
        }
        t
    }
}

fn is_null(o: &str) -> bool {
    Vendor::ALL.iter().any(|v| v.null().eq_ignore_ascii_case(o))
}

// ---- configuration text ----

/// What stands before the interfaces.
pub fn config(d: &Device) -> Vec<String> {
    let mut t = vec![];
    let end = if d.vendor.family() == Vendor::Huawei { "#" } else { "!" };
    let aruba = d.vendor == Vendor::Aruba;
    if d.six_routing != passes_on(d.vendor) && d.kind != Kind::Switch {
        t.push(match (d.vendor, d.six_routing) {
            (Vendor::Cisco | Vendor::Arista, _) => "ipv6 unicast-routing",
            (_, true) => "ipv6",
            _ => return t,
        }.to_string());
        t.push(end.into());
    }
    if let Some(o) = &d.ospf6 {
        let (head, pad) = match d.vendor {
            Vendor::Huawei | Vendor::Comware => ("ospfv3", " "),
            Vendor::Aruba => ("router ospfv3", "    "),
            Vendor::Arista => ("ipv6 router ospf", "   "),
            _ => ("ipv6 router ospf", " "),
        };
        t.push(format!("{head} {}", o.process));
        let hw = end == "#";
        let mut p = |x: &str| t.push(format!("{pad}{x}"));
        if let Some(id) = o.id {
            p(&format!("router-id {id}"));
        }
        match (o.default, hw) {
            (Some(always), true) => p(if always { "default-route-advertise always" } else { "default-route-advertise" }),
            (Some(always), _) => p(if always { "default-information originate always" } else { "default-information originate" }),
            _ => {}
        }
        if o.statics {
            p(if hw { "import-route static" } else { "redistribute static" });
        }
        if o.connected {
            p(if hw { "import-route direct" } else { "redistribute connected" });
        }
        if !hw && !aruba {
            d.ifaces.iter().filter(|f| f.six.quiet).for_each(|f| p(&format!("passive-interface {}", f.name)));
        }
        t.push(end.into());
    }
    if aruba {
        t.retain(|l| l != "!");
    }
    t
}

pub fn iface_config(d: &Device, i: usize) -> Vec<String> {
    let s = &d.ifaces[i].six;
    let hw = d.vendor.family() == Vendor::Huawei;
    let mut t = vec![];
    if s.on || d.vendor == Vendor::Huawei && d.has6(i) {
        t.push(if d.vendor == Vendor::Comware { "ipv6 address auto link-local".into() } else if d.vendor == Vendor::Aruba { "ipv6 address link-local".into() } else { "ipv6 enable".to_string() });
    }
    if let Some(l) = s.local {
        t.push(format!("ipv6 address {l} link-local"));
    }
    if s.auto {
        t.push(match d.vendor { Vendor::Huawei => "ipv6 address auto global", Vendor::Comware => "ipv6 address auto", _ => "ipv6 address autoconfig" }.into());
    }
    t.extend(s.nets.iter().map(|n| format!("ipv6 address {n}")));
    if let Some(x) = s.ra {
        t.push(match (d.vendor, x) {
            (Vendor::Huawei | Vendor::Comware, true) => "undo ipv6 nd ra halt",
            (Vendor::Aruba | Vendor::Ruijie | Vendor::Zte, true) => "no ipv6 nd suppress-ra",
            (Vendor::Dell, true) => "ipv6 nd send-ra",
            (Vendor::Arista, false) => "ipv6 nd ra disabled",
            _ => "ipv6 nd ra suppress",
        }.into());
    }
    if let (Some(a), Some(o)) = (s.area, &d.ospf6) {
        t.push(match d.vendor {
            Vendor::Huawei | Vendor::Comware => format!("ospfv3 {} area {}", o.process, crate::proto::area_text(a)),
            Vendor::Aruba => format!("ipv6 ospfv3 {} area {}", o.process, crate::proto::area_text(a)),
            _ => format!("ipv6 ospf {} area {a}", o.process),
        });
        if s.quiet && hw {
            t.push(format!("ospfv3 {} silent", o.process));
        }
        if s.quiet && d.vendor == Vendor::Aruba {
            t.push("ipv6 ospfv3 passive".into());
        }
        if s.quiet && d.vendor == Vendor::Dell {
            t.push("ipv6 ospf passive".into());
        }
    }
    if let Some(c) = s.cost {
        t.push(match d.vendor { Vendor::Huawei | Vendor::Comware => format!("ospfv3 cost {c}"), Vendor::Aruba => format!("ipv6 ospfv3 cost {c}"), _ => format!("ipv6 ospf cost {c}") });
    }
    t
}

/// Static routes.
pub fn routes_config(d: &Device) -> Vec<String> {
    let hw = d.vendor.family() == Vendor::Huawei;
    d.routes6
        .iter()
        .map(|r| {
            let to = [r.out.clone(), r.via.map(|v| v.to_string())].into_iter().flatten().collect::<Vec<_>>().join(" ");
            let far = r.distance != d.vendor.static_distance();
            if hw {
                format!("ipv6 route-static {} {} {to}{}", r.net.ip, r.net.len, if far { format!(" preference {}", r.distance) } else { String::new() })
            } else {
                format!("ipv6 route {} {to}{}", r.net, if far { format!("{} {}", if d.vendor == Vendor::Aruba { " distance" } else { "" }, r.distance) } else { String::new() })
            }
        })
        .collect()
}

/// From one vendor to another. `names`: the old and the new names of the interfaces.
pub fn convert(n: &mut Device, from: Vendor, names: &[(String, String)], notes: &mut Vec<String>) {
    let to = n.vendor;
    let routed = n.six_routing;
    let used = n.ifaces.iter().any(|f| f.six != Six::default()) || !n.routes6.is_empty();
    if passes_on(to) && !routed && used && n.kind != Kind::Switch {
        notes.push(format!("IPv6 routing was off; {} always passes IPv6 on", to.language()));
    }
    n.six_routing = passes_on(to) || routed && (used || !passes_on(from));
    for f in &mut n.ifaces {
        let six = &mut f.six;
        if *six == Six::default() {
            continue;
        }
        six.ra = Some(six.ra.unwrap_or(tells(from)) && !six.nets.is_empty()).filter(|x| *x != tells(to) && !six.nets.is_empty());
        // Only Huawei has to be told so; elsewhere an address says enough.
        let more = !six.nets.is_empty() || six.auto || six.local.is_some();
        six.on = if to == Vendor::Huawei { true } else { six.on && !more };
        if to.written() && (six.auto || six.on || six.local.is_some()) {
            notes.push(format!("{}: an IPv6 address without a network of its own was left out: netzy does not write it for {} yet", f.name, to.language()));
            (six.auto, six.on, six.local) = (false, false, None);
        }
    }
    for r in &mut n.routes6 {
        if let Some(o) = &mut r.out {
            if let Some((_, new)) = names.iter().find(|(old, _)| old == o) {
                *o = new.clone();
            }
        }
        if r.distance == from.static_distance() {
            r.distance = to.static_distance();
        }
    }
    if n.ospf6.is_some() && !speaks3(to) {
        notes.push(format!("OSPFv3 was left out: netzy does not write it for {} yet", to.language()));
        n.ospf6 = None;
        n.ifaces.iter_mut().for_each(|f| (f.six.area, f.six.cost, f.six.quiet) = (None, None, false));
    }
    if to.written() && n.kind == Kind::Switch && !n.routes6.is_empty() {
        // The same as with IPv4: their switches have static routes.
    }
}
