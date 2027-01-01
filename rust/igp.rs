//! RIP, EIGRP and IS-IS: what is configured, who hears whom, the routes, commands, tables and texts.
use crate::ios::{At, Reply, Session};
use crate::model::*;
use crate::net::*;
use crate::proto::OspfState;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum P {
    Rip,
    Eigrp,
    Isis,
}
impl P {
    pub const ALL: [P; 3] = [P::Rip, P::Eigrp, P::Isis];
    pub fn name(self) -> &'static str {
        match self {
            P::Rip => "rip",
            P::Eigrp => "eigrp",
            P::Isis => "isis",
        }
    }
    pub fn plain(self) -> &'static str {
        match self {
            P::Rip => "RIP",
            P::Eigrp => "EIGRP",
            P::Isis => "IS-IS",
        }
    }
    fn src(self) -> Src {
        match self {
            P::Rip => Src::Rip,
            P::Eigrp => Src::Eigrp,
            P::Isis => Src::Isis,
        }
    }
}

/// Where a protocol takes routes from to tell them on.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Src {
    Connected,
    Static,
    Ospf,
    Rip,
    Eigrp,
    Isis,
}
impl Src {
    const ALL: [Src; 6] = [Src::Connected, Src::Static, Src::Ospf, Src::Rip, Src::Eigrp, Src::Isis];
    pub(crate) fn read(s: &str) -> Option<Src> {
        Some(match s {
            "connected" | "direct" => Src::Connected,
            "static" => Src::Static,
            "ospf" => Src::Ospf,
            "rip" => Src::Rip,
            "eigrp" => Src::Eigrp,
            "isis" => Src::Isis,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Src::Connected => "connected",
            Src::Static => "static",
            Src::Ospf => "ospf",
            Src::Rip => "rip",
            Src::Eigrp => "eigrp",
            Src::Isis => "isis",
        }
    }
    fn protocol(self) -> Option<P> {
        P::ALL.into_iter().find(|p| p.src() == self)
    }
}

/// One process.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Igp {
    /// The AS of EIGRP, the name or number of the others.
    pub tag: String,
    pub id: Option<Ip>,
    /// Address and wildcard bits.
    pub nets: Vec<(Ip, Ip)>,
    pub quiet: bool,
    pub default: bool,
    /// With the metric they get: bandwidth and delay at EIGRP.
    pub share: BTreeMap<Src, Option<(u32, u32)>>,
    /// RIP: 0 when nobody said it.
    pub version: u8,
    /// RIP, EIGRP: whole classes are told at the edge of a class.
    pub summary: bool,
    /// EIGRP: how much worse a way may be and still carry packets.
    pub variance: u8,
    /// IS-IS: 49.0001.0000.0000.0001.00
    pub net: String,
    /// IS-IS: 1, 2, or 0 for both.
    pub level: u8,
    pub wide: bool,
    /// RIP at Juniper: no policy lets anything out.
    pub mute: bool,
}

/// What an interface says about a protocol itself.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct On {
    pub on: bool,
    pub quiet: Option<bool>,
    pub cost: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct Near {
    pub iface: usize,
    pub dev: usize,
    pub there: usize,
    pub ip: Ip,
    /// IS-IS: on which levels.
    pub levels: Vec<u8>,
}

/// A way in the topology of EIGRP.
#[derive(Clone, Debug)]
pub struct Path {
    pub iface: usize,
    pub via: Option<Ip>,
    pub metric: u32,
    /// What the neighbour itself pays.
    pub told: u32,
}

#[derive(Default)]
pub struct State {
    pub near: BTreeMap<(P, usize), Vec<Near>>,
    pub problems: BTreeMap<(P, usize), Vec<(usize, String)>>,
    pub routes: BTreeMap<(P, usize), Vec<Route>>,
    pub topology: BTreeMap<usize, BTreeMap<Net, Vec<Path>>>,
}

pub fn class(ip: Ip) -> Net {
    let n = Net::new(ip, match ip.octets()[0] { 0..=127 => 8, 128..=191 => 16, _ => 24 });
    Net::new(n.network(), n.len)
}
fn wild(n: Net) -> (Ip, Ip) {
    (n.network(), Ip::from(!u32::from(n.mask())))
}
fn net_of(n: &(Ip, Ip)) -> Option<Net> {
    len_of(Ip::from(!u32::from(n.1))).map(|l| Net::new(n.0, l))
}

impl Vendor {
    pub fn routes_with(self, p: P) -> bool {
        match p {
            P::Eigrp => self == Vendor::Cisco,
            P::Rip => !matches!(self, Vendor::Nokia | Vendor::Dell | Vendor::Fortinet),
            P::Isis => !matches!(self, Vendor::Aruba | Vendor::Dell | Vendor::Fortinet),
        }
    }
    /// RIP by networks, or by interface?
    fn by_nets(self) -> bool {
        !(self.written() || self == Vendor::Aruba)
    }
    fn classes(self) -> bool {
        matches!(self, Vendor::Cisco | Vendor::Huawei)
    }
    fn distance_of(self, p: P, sub: &str) -> u8 {
        let old = matches!(self, Vendor::Huawei | Vendor::Comware | Vendor::Juniper);
        match (p, sub) {
            (P::Rip, _) => if old { 100 } else { 120 },
            (P::Eigrp, "EX") => 170,
            (P::Eigrp, _) => 90,
            (P::Isis, "L2") if matches!(self, Vendor::Juniper | Vendor::Nokia) => 18,
            (P::Isis, _) => if old || self == Vendor::Nokia { 15 } else { 115 },
        }
    }
}

impl Igp {
    pub fn new(v: Vendor, p: P, tag: &str) -> Igp {
        Igp {
            tag: tag.into(),
            version: if p == P::Rip && (v.written() || matches!(v, Vendor::Aruba | Vendor::Arista)) { 2 } else { 0 },
            summary: p == P::Rip && matches!(v, Vendor::Cisco | Vendor::Ruijie | Vendor::Zte),
            variance: 1,
            level: if v == Vendor::Nokia { 2 } else { 0 },
            ..Default::default()
        }
    }
    /// 49.0001 and 0000.0000.0001
    pub fn split_net(&self) -> Option<(String, String)> {
        let hex: String = self.net.chars().filter(|c| *c != '.').collect::<String>().to_lowercase();
        if hex.len() < 16 || hex.len() > 40 || hex.len() % 2 > 0 || !hex.chars().all(|c| c.is_ascii_hexdigit()) || !hex.ends_with("00") {
            return None;
        }
        let (area, sys) = hex[..hex.len() - 2].split_at(hex.len() - 14);
        let dots = |s: &str| s.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(".");
        Some((format!("{}{}", &area[..2], if area.len() > 2 { format!(".{}", dots(&area[2..])) } else { String::new() }), dots(sys)))
    }
    fn levels(&self) -> Vec<u8> {
        if self.level == 0 { vec![1, 2] } else { vec![self.level] }
    }
}

impl Device {
    pub fn igp_on(&self, p: P, i: usize) -> bool {
        let Some(o) = self.igp.get(&p) else { return false };
        let f = &self.ifaces[i];
        let Some(ip) = f.ips.first().map(|n| u32::from(n.ip)) else { return false };
        f.igp.get(&p).is_some_and(|x| x.on) || o.nets.iter().any(|n| (u32::from(n.0) ^ ip) & !u32::from(n.1) == 0)
    }
    pub fn igp_quiet(&self, p: P, i: usize) -> bool {
        let f = &self.ifaces[i];
        f.kind == PortKind::Loopback || f.igp.get(&p).and_then(|x| x.quiet).unwrap_or(self.igp.get(&p).is_some_and(|o| o.quiet))
    }
    /// Kilobits a second, and tens of microseconds.
    pub fn speed_of(&self, i: usize) -> (u32, u32) {
        let f = &self.ifaces[i];
        let (b, y) = match (f.kind, f.speed.as_str()) {
            (PortKind::Loopback, _) => (8_000_000, 500),
            (PortKind::Tunnel(_), _) => (100, 5000),
            (_, "10") => (10_000, 100),
            (_, "100") => (100_000, 10),
            _ => (1_000_000, 1),
        };
        (f.bandwidth.unwrap_or(b), f.delay.unwrap_or(y))
    }
    pub fn isis_cost(&self, i: usize) -> u32 {
        let f = &self.ifaces[i];
        let free = f.kind == PortKind::Loopback && !matches!(self.vendor, Vendor::Arista | Vendor::Mikrotik);
        f.igp.get(&P::Isis).and_then(|x| x.cost).unwrap_or(if free { 0 } else if self.vendor == Vendor::Mikrotik { 20 } else { 10 })
    }
}

type Hop = (usize, Ip);
#[derive(Clone, Debug, PartialEq)]
struct Way {
    cost: u32,
    /// EIGRP: the slowest line and the sum of the delays.
    line: (u32, u32),
    ext: bool,
    hops: BTreeSet<Hop>,
}
fn composite(l: (u32, u32)) -> u32 {
    l.0.saturating_add(l.1).saturating_mul(256)
}
fn line(s: (u32, u32)) -> (u32, u32) {
    (10_000_000 / s.0.max(1), s.1)
}

/// A route from another protocol: network and its metric, if one was said.
type Told = Vec<(Net, Option<(u32, u32)>, Src)>;

impl State {
    /// The routes, short, to see whether something has changed.
    fn print(&self) -> Vec<((P, usize), Net, u32, Option<Ip>, &'static str)> {
        self.routes.iter().flat_map(|(k, l)| l.iter().map(|r| (*k, r.net, r.metric, r.via, r.sub))).collect()
    }
}

impl Lab {
    pub fn igp(&self) -> Arc<State> {
        if !self.devices.iter().any(|d| !d.igp.is_empty()) {
            return Default::default();
        }
        if let Some(s) = &self.memo.lock().unwrap().igp {
            return s.clone();
        }
        let s = Arc::new(self.at_rest(|l| {
            let both = l.devices.iter().any(|d| d.ospf.as_ref().is_some_and(|o| !o.share.is_empty()));
            if !both {
                return l.igp_with(&l.ospf());
            }
            // OSPF may carry what these know, and hand it on to them elsewhere: in turns, until nobody hears anything new.
            let mut s = l.igp_with(&l.converge(None));
            for _ in 0..6 {
                let next = l.igp_with(&l.converge(Some(&s)));
                let same = next.print() == s.print();
                s = next;
                if same {
                    break;
                }
            }
            s
        }));
        let mut m = self.memo.lock().unwrap();
        if m.keep > 0 {
            m.igp = Some(s.clone());
        }
        s
    }

    fn igp_with(&self, ospf: &OspfState) -> State {
        let mut s = State::default();
        for p in P::ALL {
            self.meet_igp(p, &mut s);
        }
        // First everybody for himself, then with what the others have to tell, as far as it goes.
        for round in 0..self.devices.len().min(16) + 2 {
            let was = s.print();
            let before = std::mem::take(&mut s.routes);
            for p in P::ALL {
                let told: BTreeMap<usize, Told> = self.runs(p).into_iter().map(|d| (d, self.igp_told(d, p, (round > 0).then_some(&before), ospf))).collect();
                match p {
                    P::Isis => self.isis_ways(&told, &mut s),
                    _ => self.vector_ways(p, &told, &mut s),
                }
            }
            if round > 0 && s.print() == was {
                break;
            }
        }
        s
    }

    fn runs(&self, p: P) -> Vec<usize> {
        (0..self.devices.len()).filter(|&d| self.devices[d].on && self.devices[d].routes_packets() && self.devices[d].igp.get(&p).is_some_and(|o| p != P::Isis || o.split_net().is_some())).collect()
    }
    fn takes_part(&self, d: usize, p: P) -> Vec<usize> {
        (0..self.devices[d].ifaces.len()).filter(|&i| self.up(d, i) && self.devices[d].igp_on(p, i)).collect()
    }

    /// Networks a source knows here, for somebody else to tell.
    pub(crate) fn known_to(&self, d: usize, src: Src, routes: Option<&BTreeMap<(P, usize), Vec<Route>>>, o: &OspfState) -> Vec<Net> {
        let dev = &self.devices[d];
        let own = |l: Vec<usize>| -> Vec<Net> { l.into_iter().flat_map(|i| dev.ifaces[i].ips.iter().map(|n| Net::new(n.network(), n.len)).collect::<Vec<_>>()).collect() };
        let mut l = match src {
            Src::Connected => own((0..dev.ifaces.len()).filter(|&i| self.up(d, i)).collect()),
            Src::Static => dev.routes.iter().filter(|r| r.distance < 255 && r.net.len > 0 && self.static_works(d, r)).map(|r| r.net).collect(),
            Src::Ospf if dev.ospf.is_some() => {
                let mut l = own(o.active.keys().filter(|k| k.0 == d).map(|k| k.1).collect());
                l.extend(o.routes.get(&d).into_iter().flatten().map(|r| r.net));
                l
            }
            Src::Ospf => vec![],
            _ => {
                let p = src.protocol().unwrap();
                if !dev.igp.contains_key(&p) {
                    return vec![];
                }
                let mut l = own(self.takes_part(d, p));
                l.extend(routes.and_then(|r| r.get(&(p, d))).into_iter().flatten().map(|r| r.net));
                l
            }
        };
        l.retain(|n| n.len > 0);
        if !matches!(src, Src::Connected | Src::Static) {
            // Only what stands in the table is told on, not what another protocol knows better.
            let mine = |n: &Net| dev.vendor.distance_of(src.protocol().unwrap_or(P::Rip), if src == Src::Eigrp && routes.and_then(|r| r.get(&(P::Eigrp, d))).into_iter().flatten().any(|r| r.net == *n && r.sub == "EX") { "EX" } else { "" });
            let ours = |n: &Net| if src == Src::Ospf { o.routes.get(&d).into_iter().flatten().find(|r| r.net == *n).map(|r| r.distance).unwrap_or(0) } else { mine(n) };
            l.retain(|n| {
                let here = dev.ifaces.iter().enumerate().any(|(i, f)| self.up(d, i) && f.ips.iter().any(|x| (x.network(), x.len) == (n.ip, n.len)));
                let better = |r: &Route| r.net == *n && r.distance < ours(n);
                let other = routes.into_iter().flatten().filter(|x| x.0 .1 == d && Some(x.0 .0) != src.protocol()).flat_map(|x| x.1).any(better) || src != Src::Ospf && dev.ospf.is_some() && o.routes.get(&d).into_iter().flatten().any(better);
                here || !other
            });
        }
        l.sort();
        l.dedup();
        l
    }

    /// Junos and SR Linux tell of a default route only while they have one.
    fn gives_default(&self, d: usize, o: &Igp) -> bool {
        let dev = &self.devices[d];
        o.default && (!matches!(dev.vendor, Vendor::Juniper | Vendor::Nokia) || dev.routes.iter().any(|r| r.net.len == 0 && self.static_works(d, r)))
    }

    pub(crate) fn static_works(&self, d: usize, r: &Static) -> bool {
        let dev = &self.devices[d];
        match &r.out {
            Some(n) if n.eq_ignore_ascii_case("null0") || n == dev.vendor.null() => true,
            Some(n) => dev.iface(n).is_some_and(|i| self.up(d, i)),
            None => r.via.is_some_and(|v| (0..dev.ifaces.len()).any(|i| self.up(d, i) && dev.ifaces[i].ips.iter().any(|n| n.contains(v)))),
        }
    }

    pub(crate) fn igp_told(&self, d: usize, p: P, routes: Option<&BTreeMap<(P, usize), Vec<Route>>>, ospf: &OspfState) -> Told {
        let dev = &self.devices[d];
        let o = &dev.igp[&p];
        let mut t: Told = vec![];
        for (src, seed) in &o.share {
            // Cisco wants to know what a route of another protocol costs, or does not tell it.
            let needs = matches!(p, P::Rip | P::Eigrp) && matches!(dev.vendor, Vendor::Cisco | Vendor::Ruijie) && !matches!(src, Src::Connected | Src::Static);
            if needs && seed.is_none() || *src == p.src() {
                continue;
            }
            t.extend(self.known_to(d, *src, routes, ospf).into_iter().map(|n| (n, *seed, *src)));
        }
        t
    }

    fn meet_igp(&self, p: P, s: &mut State) {
        let run = self.runs(p);
        for (d, dev) in self.devices.iter().enumerate().filter(|d| d.1.on && d.1.routes_packets()) {
            if p == P::Isis && !run.contains(&d) && dev.igp.contains_key(&p) {
                s.problems.entry((p, d)).or_default().push((0, "IS-IS needs the address of this router, a NET like 49.0001.0000.0000.0001.00".into()));
            }
        }
        for &d in &run {
            let (dev, o) = (&self.devices[d], &self.devices[d].igp[&p]);
            if o.mute {
                s.problems.entry((p, d)).or_default().push((self.takes_part(d, p).first().copied().unwrap_or(0), "Junos tells nothing over RIP until a policy lets it out: set protocols rip group ... export ...".into()));
            }
            for i in self.takes_part(d, p) {
                if dev.ifaces[i].kind == PortKind::Loopback {
                    continue;
                }
                for (e, j) in self.segment(d, i) {
                    let other = &self.devices[e];
                    if !run.contains(&e) || !other.igp_on(p, j) || other.ifaces[j].ips.is_empty() {
                        continue;
                    }
                    let x = &other.igp[&p];
                    let (me, you) = (dev.ifaces[i].ips[0], other.ifaces[j].ips[0]);
                    let name = &other.name;
                    let (q, r) = (dev.igp_quiet(p, i), other.igp_quiet(p, j));
                    let mut levels = vec![];
                    let why = if (me.network(), me.len) != (you.network(), you.len) {
                        format!("no neighbour {name}: {me} here and {you} there are not the same network")
                    } else if p == P::Rip {
                        // RIP has no neighbours: whoever is not silent is heard.
                        if r {
                            format!("no neighbour {name}: {name} is silent here (passive interface)")
                        } else if o.version == 2 && x.version < 2 {
                            format!("no neighbour {name}: {name} speaks RIP version 1, this device hears only version 2")
                        } else {
                            s.near.entry((p, d)).or_default().push(Near { iface: i, dev: e, there: j, ip: you.ip, levels });
                            continue;
                        }
                    } else if q || r {
                        format!("no neighbour {name}: {} is silent here (passive interface)", if q { &dev.name } else { name })
                    } else if p == P::Eigrp && o.tag != x.tag {
                        format!("no neighbour {name}: AS {} here, AS {} there", o.tag, x.tag)
                    } else if p == P::Isis {
                        let ((a, m), (b, n)) = (o.split_net().unwrap(), x.split_net().unwrap());
                        levels = o.levels().into_iter().filter(|l| x.levels().contains(l) && (*l == 2 || a == b)).collect();
                        if m == n {
                            format!("no neighbour {name}: both have the system ID {m}")
                        } else if !levels.is_empty() {
                            s.near.entry((p, d)).or_default().push(Near { iface: i, dev: e, there: j, ip: you.ip, levels });
                            continue;
                        } else if a != b && o.levels().contains(&1) && x.levels().contains(&1) {
                            format!("no neighbour {name}: area {a} here, area {b} there, and only level 2 joins areas")
                        } else {
                            format!("no neighbour {name}: level {} here, level {} there", o.level, x.level)
                        }
                    } else {
                        s.near.entry((p, d)).or_default().push(Near { iface: i, dev: e, there: j, ip: you.ip, levels });
                        continue;
                    };
                    s.problems.entry((p, d)).or_default().push((i, why));
                }
            }
        }
    }

    /// RIP and EIGRP: everybody believes what the neighbours say, until nothing new is said.
    fn vector_ways(&self, p: P, told: &BTreeMap<usize, Told>, s: &mut State) {
        let rip = p == P::Rip;
        let mut own: BTreeMap<usize, BTreeMap<Net, Way>> = BTreeMap::new();
        for (&d, t) in told {
            let dev = &self.devices[d];
            let o = &dev.igp[&p];
            let m = own.entry(d).or_default();
            for i in self.takes_part(d, p) {
                for n in &dev.ifaces[i].ips {
                    m.insert(Net::new(n.network(), n.len), Way { cost: 0, line: line(dev.speed_of(i)), ext: false, hops: BTreeSet::new() });
                }
            }
            for (n, seed, _) in t {
                let l = seed.filter(|_| !rip).map(line).unwrap_or((10, 1));
                m.entry(*n).or_insert(Way { cost: if rip { seed.map(|x| x.0).unwrap_or(1).max(1) - 1 } else { 0 }, line: l, ext: true, hops: BTreeSet::new() });
            }
            if self.gives_default(d, o) {
                m.insert(Net::new(Ip::UNSPECIFIED, 0), Way { cost: 0, line: (10, 1), ext: true, hops: BTreeSet::new() });
            }
        }
        let rank = |w: &Way| (w.ext && !rip, if rip { w.cost } else { composite(w.line) });
        let mut now = own.clone();
        let mut paths: BTreeMap<usize, BTreeMap<Net, Vec<Path>>> = BTreeMap::new();
        for _ in 0..self.devices.len() * 2 + 20 {
            let mut next = own.clone();
            paths.clear();
            for (&d, m) in next.iter_mut() {
                let dev = &self.devices[d];
                for n in s.near.get(&(p, d)).into_iter().flatten() {
                    let from = &self.devices[n.dev];
                    let edge = class(from.ifaces[n.there].ips[0].ip);
                    let o = &from.igp[&p];
                    if o.mute {
                        continue;
                    }
                    let mut heard: BTreeMap<Net, Way> = BTreeMap::new();
                    for (net, w) in &now[&n.dev] {
                        // Nobody tells a way back to where it came from.
                        if w.hops.iter().any(|h| h.0 == n.there) {
                            continue;
                        }
                        let mut net = *net;
                        let old = rip && o.version < 2 && !matches!(from.vendor, Vendor::Juniper | Vendor::Mikrotik);
                        if net.len > 0 {
                            let c = class(net.ip);
                            if (o.summary || old) && net.len > c.len && c != edge {
                                net = c;
                            } else if old && net.len != from.ifaces[n.there].ips[0].len && net.len != c.len {
                                continue; // version 1 has no word for the length
                            }
                        }
                        let mut x = w.clone();
                        let mine = line(dev.speed_of(n.iface));
                        x.cost += 1;
                        x.line = (w.line.0.max(mine.0), w.line.1.saturating_add(mine.1));
                        if rip && x.cost > 15 {
                            continue;
                        }
                        if !rip {
                            x.cost = composite(w.line);
                        }
                        x.hops = BTreeSet::from([(n.iface, n.ip)]);
                        if heard.get(&net).is_none_or(|h| rank(&x) < rank(h)) {
                            heard.insert(net, x);
                        }
                    }
                    for (net, x) in heard {
                        if !rip {
                            paths.entry(d).or_default().entry(net).or_default().push(Path { iface: n.iface, via: Some(n.ip), metric: composite(x.line), told: x.cost });
                        }
                        match m.get_mut(&net) {
                            Some(w) if w.hops.is_empty() => {}
                            Some(w) if rank(w) < rank(&x) => {}
                            Some(w) if rank(w) == rank(&x) => w.hops.extend(x.hops),
                            _ => {
                                m.insert(net, x);
                            }
                        }
                    }
                }
            }
            let same = next == now;
            now = next;
            if same {
                break;
            }
        }
        for (&d, m) in &now {
            let dev = &self.devices[d];
            let o = &dev.igp[&p];
            let mut out = vec![];
            for (net, w) in m.iter().filter(|x| !x.1.hops.is_empty()) {
                let sub = if w.ext && !rip { "EX" } else { "" };
                let best = if rip { w.cost } else { composite(w.line) };
                let mut hops: Vec<(Hop, u32)> = w.hops.iter().map(|h| (*h, best)).collect();
                if o.variance > 1 {
                    // Worse ways carry packets too, as long as the neighbour is nearer to the goal than we are.
                    hops = paths[&d][net].iter().filter(|x| x.metric < best.saturating_mul(o.variance as u32) && x.told < best).map(|x| ((x.iface, x.via.unwrap()), x.metric)).collect();
                }
                for ((i, via), metric) in hops {
                    out.push(Route { code: if rip { 'R' } else { 'D' }, sub, metric, net: *net, distance: dev.vendor.distance_of(p, sub), via: Some(via), out: Some(dev.ifaces[i].name.clone()), hop: Some((i, Some(via))) });
                }
            }
            if !rip {
                let t = s.topology.entry(d).or_default();
                t.clear();
                for (net, w) in m {
                    let l = if w.hops.is_empty() { vec![Path { iface: self.takes_part(d, p).into_iter().find(|&i| dev.ifaces[i].ips.iter().any(|n| (n.network(), n.len) == (net.ip, net.len))).unwrap_or(usize::MAX), via: None, metric: composite(w.line), told: 0 }] } else { let mut l = paths[&d][net].clone(); l.sort_by_key(|x| x.metric); l };
                    t.insert(*net, l);
                }
            }
            s.routes.insert((p, d), out);
        }
    }

    /// IS-IS: a map for each level, and the shortest way on it.
    fn isis_ways(&self, told: &BTreeMap<usize, Told>, s: &mut State) {
        let p = P::Isis;
        let level = |d: usize| self.devices[d].igp[&p].levels();
        let area = |d: usize| self.devices[d].igp[&p].split_net().unwrap().0;
        let near = |d: usize, l: u8| s.near.get(&(p, d)).into_iter().flatten().filter(move |n| n.levels.contains(&l));
        type Map = BTreeMap<usize, (u32, BTreeSet<Hop>)>;
        let spf = |d: usize, l: u8| -> Map {
            let mut w: Map = BTreeMap::from([(d, (0, BTreeSet::new()))]);
            let mut todo = vec![d];
            while let Some(x) = todo.pop() {
                let from = w[&x].clone();
                for n in near(x, l).filter(|n| n.dev != d) {
                    let hops = if x == d { BTreeSet::from([(n.iface, n.ip)]) } else { from.1.clone() };
                    let c = from.0 + self.devices[x].isis_cost(n.iface);
                    match w.get_mut(&n.dev) {
                        Some(o) if o.0 < c => {}
                        Some(o) if o.0 == c => {
                            let k = o.1.len();
                            o.1.extend(hops);
                            if o.1.len() > k {
                                todo.push(n.dev);
                            }
                        }
                        _ => {
                            w.insert(n.dev, (c, hops));
                            todo.push(n.dev);
                        }
                    }
                }
            }
            w
        };
        let own = |d: usize, l: u8| -> Vec<(Net, u32)> {
            let dev = &self.devices[d];
            let mut v: Vec<(Net, u32)> = vec![];
            if level(d).contains(&l) {
                v.extend(self.takes_part(d, p).into_iter().flat_map(|i| dev.ifaces[i].ips.iter().map(move |n| (Net::new(n.network(), n.len), dev.isis_cost(i))).collect::<Vec<_>>()));
                // From outside: into level 2 where there is one.
                if l == 2 || !level(d).contains(&2) {
                    v.extend(told[&d].iter().map(|(n, seed, _)| (*n, seed.map(|x| x.0).unwrap_or(0))));
                    if self.gives_default(d, &dev.igp[&p]) {
                        v.push((Net::new(Ip::UNSPECIFIED, 0), 0));
                    }
                }
            }
            v
        };
        let run: Vec<usize> = told.keys().copied().collect();
        let mut first: BTreeMap<usize, BTreeMap<Net, (u32, BTreeSet<Hop>)>> = BTreeMap::new();
        let add = |m: &mut BTreeMap<Net, (u32, BTreeSet<Hop>)>, n: Net, c: u32, h: &BTreeSet<Hop>| match m.get_mut(&n) {
            Some(o) if o.0 < c => {}
            Some(o) if o.0 == c => o.1.extend(h.iter().copied()),
            _ => {
                m.insert(n, (c, h.clone()));
            }
        };
        let maps: BTreeMap<(usize, u8), Map> = run.iter().flat_map(|&d| level(d).into_iter().map(move |l| (d, l))).map(|k| (k, spf(k.0, k.1))).collect();
        for &d in run.iter().filter(|&&d| level(d).contains(&1)) {
            let m = first.entry(d).or_default();
            for (e, (c, h)) in &maps[&(d, 1)] {
                own(*e, 1).into_iter().for_each(|(n, x)| add(m, n, c + x, h));
            }
        }
        // Who joins areas: both levels, and somebody of another area on level 2.
        let joins = |d: usize| level(d).len() == 2 && maps[&(d, 2)].keys().any(|e| area(*e) != area(d));
        for &d in &run {
            let dev = &self.devices[d];
            let one = first.get(&d).cloned().unwrap_or_default();
            let mut two: BTreeMap<Net, (u32, BTreeSet<Hop>)> = BTreeMap::new();
            if let Some(map) = maps.get(&(d, 2)) {
                for (e, (c, h)) in map {
                    own(*e, 2).into_iter().for_each(|(n, x)| add(&mut two, n, c + x, h));
                    // Level 1 is told on in level 2.
                    if *e != d {
                        first.get(e).into_iter().flatten().for_each(|(n, (x, _))| add(&mut two, *n, c + x, h));
                    }
                }
            }
            let mut out = vec![];
            let mut push = |n: Net, c: u32, h: &BTreeSet<Hop>, sub: &'static str| {
                out.extend(h.iter().map(|(i, via)| Route { code: 'i', sub, metric: c, net: n, distance: dev.vendor.distance_of(p, sub), via: Some(*via), out: Some(dev.ifaces[*i].name.clone()), hop: Some((*i, Some(*via))) }));
            };
            for (n, (c, h)) in &one {
                push(*n, *c, h, "L1");
            }
            for (n, (c, h)) in two.iter().filter(|x| !one.contains_key(x.0)) {
                push(*n, *c, h, "L2");
            }
            // Inside an area everything unknown goes to the nearest one that joins areas.
            if level(d).contains(&1) && !joins(d) {
                let exits: Vec<_> = maps[&(d, 1)].iter().filter(|(e, _)| **e != d && joins(**e)).map(|x| x.1).collect();
                if let Some(c) = exits.iter().map(|x| x.0).min() {
                    let h: BTreeSet<Hop> = exits.iter().filter(|x| x.0 == c).flat_map(|x| x.1.iter().copied()).collect();
                    push(Net::new(Ip::UNSPECIFIED, 0), c, &h, "L1");
                }
            }
            s.routes.insert((p, d), out);
        }
    }

    // ---- commands: `ig-…` in the tables ----

    pub(crate) fn igp_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Reply {
        let v = self.devices[d].vendor;
        let vrp = v.family() == Vendor::Huawei;
        let no = |t: String| Reply { out: if vrp { format!("Error: {t}") } else { format!("% {t}") }, error: Some("rejected"), closed: false };
        let ok = Reply::default();
        let num = |k: usize| a.get(k).and_then(|x| x.parse::<u32>().ok());
        let ip = |k: usize| a.get(k).and_then(|x| x.parse::<Ip>().ok());
        let id = &id[3..];
        let which = |w: &str| P::ALL.into_iter().find(|p| p.name() == w);
        // The sections themselves.
        if let Some(p) = which(id) {
            if !vrp && !self.devices[d].routes_packets() {
                return no("IP routing not enabled: ip routing".into());
            }
            let tag = a.first().cloned().unwrap_or(if vrp || v == Vendor::Aruba { "1".into() } else { String::new() });
            let o = self.devices[d].igp.entry(p).or_insert(Igp::new(v, p, &tag));
            if o.tag != tag {
                return no(format!("netzy runs one {} on a device, here {}", p.plain(), if o.tag.is_empty() { "without a name" } else { &o.tag }));
            }
            s.at = At::Igp(p, tag);
            return ok;
        }
        if let Some(p) = id.strip_prefix("no-").and_then(which) {
            if self.devices[d].igp.remove(&p).is_none() {
                return no(format!("{} does not run here", p.plain()));
            }
            let dev = &mut self.devices[d];
            dev.ifaces.iter_mut().for_each(|f| drop(f.igp.remove(&p)));
            // Nobody can tell on what is not there any more.
            dev.igp.values_mut().for_each(|o| { o.share.remove(&p.src()); });
            dev.ospf.iter_mut().for_each(|o| { o.share.remove(&p.src()); });
            dev.bgp.iter_mut().for_each(|b| { b.share.remove(&p.src()); });
            s.at = At::Config;
            return ok;
        }
        // OSPF and BGP take routes from these.
        for (w, ospf) in [("os-", true), ("bs-", false)] {
            let (off, r) = id.strip_prefix("no-").map(|r| (true, r)).unwrap_or((false, id));
            if let Some(src) = r.strip_prefix(w).and_then(Src::read) {
                let dev = &mut self.devices[d];
                let set = if ospf { dev.ospf.as_mut().map(|o| &mut o.share) } else { dev.bgp.as_mut().map(|b| &mut b.share) };
                if let Some(set) = set {
                    if off { set.remove(&src); } else { set.insert(src); }
                }
                return ok;
            }
        }
        // At an interface.
        if let At::If(names) = &s.at {
            for n in names.clone() {
                let Some(i) = self.devices[d].iface(&n) else { continue };
                let dev = &mut self.devices[d];
                if dev.is_switchport(i) {
                    return no("this needs an interface with an address, not a switch port".into());
                }
                let (word, p) = id.rsplit_once('-').and_then(|(w, p)| Some((w, which(p)?))).unwrap_or((id, P::Isis));
                if word == "on" {
                    let tag = a.first().cloned().unwrap_or(if vrp || v == Vendor::Aruba { "1".into() } else { String::new() });
                    if dev.igp.get(&p).is_some_and(|o| o.tag != tag && !(a.is_empty() && vrp)) {
                        return no(format!("netzy runs one {} on a device, here {}", p.plain(), dev.igp[&p].tag));
                    }
                    dev.igp.entry(p).or_insert(Igp::new(v, p, &tag));
                }
                let f = &mut dev.ifaces[i];
                match word {
                    "bw" => f.bandwidth = num(0),
                    "no-bw" => f.bandwidth = None,
                    "delay" => f.delay = num(0),
                    "no-delay" => f.delay = None,
                    _ => {
                        let x = f.igp.entry(p).or_default();
                        match word {
                            "on" => x.on = true,
                            "off" => x.on = false,
                            "hush" => x.quiet = Some(true),
                            "no-hush" => x.quiet = None,
                            "cost" => x.cost = num(0),
                            "no-cost" => x.cost = None,
                            _ => {}
                        }
                        if *x == On::default() {
                            f.igp.remove(&p);
                        }
                    }
                }
            }
            return ok;
        }
        let At::Igp(p, _) = s.at else { return ok };
        if id == "af" {
            s.path = vec!["ipv4".into()];
            return ok;
        }
        let dev = &mut self.devices[d];
        let near = a.first().and_then(|n| dev.iface(n));
        let Some(o) = dev.igp.get_mut(&p) else { return ok };
        match id {
            "ver" => o.version = num(0).unwrap_or(2) as u8,
            "no-ver" => o.version = 0,
            "net" | "no-net" => {
                let at = ip(0).unwrap_or(Ip::UNSPECIFIED);
                let row = match a.get(1).and_then(|w| w.parse::<Ip>().ok()) {
                    Some(w) => (Ip::from(u32::from(at) & !u32::from(w)), w),
                    None => a.first().and_then(|x| Net::parse(x)).map(|n| wild(Net::new(n.network(), n.len))).filter(|_| a[0].contains('/')).unwrap_or(wild(class(at))),
                };
                let had = o.nets.len();
                o.nets.retain(|n| *n != row);
                if id == "net" {
                    o.nets.push(row);
                } else if had == o.nets.len() {
                    return no("There is no such network here.".into());
                }
            }
            "quiet" | "no-quiet" => {
                let Some(i) = near else { return no("There is no such interface.".into()) };
                let on = id == "quiet";
                let same = o.quiet == on;
                let x = dev.ifaces[i].igp.entry(p).or_default();
                x.quiet = (!same).then_some(on);
                if *x == On::default() {
                    dev.ifaces[i].igp.remove(&p);
                }
            }
            "quiet-all" | "no-quiet-all" => {
                o.quiet = id == "quiet-all";
                for f in &mut dev.ifaces {
                    if let Some(x) = f.igp.get_mut(&p) {
                        x.quiet = None;
                        if *x == On::default() {
                            f.igp.remove(&p);
                        }
                    }
                }
            }
            "sum" => o.summary = true,
            "no-sum" => o.summary = false,
            "def" => o.default = true,
            "no-def" => o.default = false,
            "rid" => o.id = ip(0),
            "no-rid" => o.id = None,
            "var" => o.variance = num(0).unwrap_or(1) as u8,
            "no-var" => o.variance = 1,
            "wide" => o.wide = true,
            "no-wide" => o.wide = false,
            "lv1" => o.level = 1,
            "lv2" => o.level = 2,
            "lv12" | "no-lv" => o.level = 0,
            "nsap" => {
                let old = std::mem::replace(&mut o.net, a[0].to_lowercase());
                if o.split_net().is_none() {
                    o.net = old;
                    return no("This is not a NET: 49.0001.0000.0000.0001.00, area, system ID and 00 at the end.".into());
                }
            }
            "no-nsap" => o.net.clear(),
            "no-af" => {
                o.share.clear();
                o.default = false;
            }
            // ZTE and RouterOS say it in two parts.
            "area" | "sysid" => {
                let (x, y) = o.split_net().unwrap_or(("49".into(), "0000.0000.0000".into()));
                let old = std::mem::replace(&mut o.net, if id == "area" { format!("{}.{y}.00", a[0]) } else { format!("{x}.{}.00", a[0]) });
                if o.split_net().is_none() {
                    o.net = old;
                    return no(if id == "area" { "This is not an area, like 49.0001." } else { "This is not a system ID, like 0000.0000.0001." }.into());
                }
            }
            _ => {
                if let Some(src) = id.strip_prefix("no-sh-").and_then(Src::read) {
                    o.share.remove(&src);
                } else if let Some(src) = id.strip_prefix("sh-").and_then(Src::read) {
                    let mut n: Vec<u32> = a.iter().filter_map(|x| x.parse().ok()).collect();
                    // The number of the process comes first.
                    if matches!(src, Src::Ospf | Src::Eigrp) && !n.is_empty() || vrp && src.protocol().is_some() && !n.is_empty() {
                        n.remove(0);
                    }
                    o.share.insert(src, match n[..] {
                        [b, y, ..] => Some((b, y)),
                        [m] => Some((m, 0)),
                        _ => None,
                    });
                }
            }
        }
        ok
    }

    // ---- tables: `gs-…` ----

    pub(crate) fn igp_show(&self, d: usize, id: &str) -> Reply {
        let dev = &self.devices[d];
        let st = self.igp();
        let mut t: Vec<String> = vec![];
        let (what, p) = id[3..].split_once('-').map(|(w, p)| (w, P::ALL.into_iter().find(|x| x.name() == p).unwrap_or(P::Rip))).unwrap_or(("near", P::Rip));
        let Some(o) = dev.igp.get(&p) else { return Reply { out: format!("{} does not run here", p.plain()), ..Default::default() } };
        let near: Vec<&Near> = st.near.get(&(p, d)).into_iter().flatten().collect();
        let sys = |e: usize| self.devices[e].igp.get(&p).and_then(|o| o.split_net()).map(|x| x.1).unwrap_or_default();
        let kind = |n: &Near| match n.levels[..] { [1] => "L1", [2] => "L2", _ => "L1L2" };
        let port = |i: usize| if dev.vendor.written() { self.unit(d, i) } else { dev.ifaces[i].name.clone() };
        match (what, p) {
            ("near", P::Isis) if dev.vendor.family() == Vendor::Huawei => {
                t.push(format!("\n                          Peer information for ISIS({})\n\n  System Id     Interface          Circuit Id        State HoldTime Type     PRI\n{}", o.tag, "-".repeat(79)));
                t.extend(near.iter().map(|n| format!("{:<16}{:<19}{:<18}Up    25s      {:<9}64", sys(n.dev), dev.ifaces[n.iface].name, format!("{}.01", sys(n.dev)), kind(n))));
                t.push(format!("\nTotal Peer(s): {}", near.len()));
            }
            ("near", P::Isis) if dev.vendor == Vendor::Juniper => {
                t.push("Interface             System         L State        Hold (secs) SNPA".into());
                for n in &near {
                    t.extend(n.levels.iter().map(|l| format!("{:<22}{:<15}{l} Up                    23 {}", port(n.iface), self.devices[n.dev].hostname, self.devices[n.dev].ifaces[n.there].mac)));
                }
            }
            ("near", P::Isis) => {
                t.push(format!("{:<16}{:<6}{:<14}{:<17}{:<7}{:<10}{}", "System Id", "Type", "Interface", "IP Address", "State", "Holdtime", "Circuit Id"));
                t.extend(near.iter().map(|n| format!("{:<16}{:<6}{:<14}{:<17}{:<7}{:<10}{}.01", if dev.vendor == Vendor::Cisco { self.devices[n.dev].hostname.clone() } else { sys(n.dev) }, kind(n), Device::short(&port(n.iface)), n.ip.to_string(), "UP", 25, sys(n.dev))));
            }
            ("near", P::Eigrp) => {
                t.push(format!("EIGRP-IPv4 Neighbors for AS({})\nH   Address                 Interface              Hold Uptime   SRTT   RTO  Q  Seq\n                                                   (sec)         (ms)       Cnt Num", o.tag));
                t.extend(near.iter().enumerate().map(|(k, n)| format!("{k:<4}{:<24}{:<23}{:>4} 00:05:00    1   100  0  {}", n.ip.to_string(), Device::short(&dev.ifaces[n.iface].name), 12, k + 3)));
            }
            ("near", P::Rip) => {
                t.push(format!("{:<20}{:<24}{}", "Source", "Interface", "Version"));
                t.extend(near.iter().map(|n| format!("{:<20}{:<24}{}", n.ip.to_string(), port(n.iface), self.devices[n.dev].igp[&p].version.max(1))));
            }
            ("topo", _) => {
                let id = o.id.or_else(|| self.takes_part(d, p).into_iter().flat_map(|i| dev.ifaces[i].ips.first()).map(|n| n.ip).max()).unwrap_or(Ip::UNSPECIFIED);
                t.push(format!("EIGRP-IPv4 Topology Table for AS({})/ID({id})\nCodes: P - Passive, A - Active, U - Update, Q - Query, R - Reply,\n       r - reply Status, s - sia Status\n", o.tag));
                for (net, l) in st.topology.get(&d).into_iter().flatten() {
                    let best = l.iter().map(|x| x.metric).min().unwrap_or(0);
                    // A way is only a spare one when the neighbour is nearer than this device ever was.
                    let good: Vec<&Path> = l.iter().filter(|x| x.via.is_none() || x.told < best).collect();
                    t.push(format!("P {net}, {} successors, FD is {best}", l.iter().filter(|x| x.metric == best).count()));
                    t.extend(good.iter().map(|x| match x.via {
                        Some(v) => format!("        via {v} ({}/{}), {}", x.metric, x.told, dev.ifaces[x.iface].name),
                        None if x.iface == usize::MAX => "        via Redistributed".into(),
                        None => format!("        via Connected, {}", dev.ifaces[x.iface].name),
                    }));
                }
            }
            ("if", _) => {
                t.push(format!("{:<26}{:<22}{:<10}{}", "Interface", "Address", "Neighbors", if p == P::Isis { "Metric" } else { "" }).trim_end().into());
                t.extend(self.takes_part(d, p).into_iter().map(|i| format!("{:<26}{:<22}{:<10}{}", format!("{}{}", port(i), if dev.igp_quiet(p, i) { " (passive)" } else { "" }), dev.ifaces[i].ips[0].to_string(), near.iter().filter(|n| n.iface == i).count(), if p == P::Isis { dev.isis_cost(i).to_string() } else { String::new() }).trim_end().to_string()));
            }
            ("base", P::Isis) => {
                for l in o.levels() {
                    t.push(format!("IS-IS Level-{l} Link State Database:\n{:<24}{:<14}{:<14}{}", "LSPID", "LSP Seq Num", "LSP Holdtime", "ATT/P/OL"));
                    let mut seen = BTreeSet::from([d]);
                    let mut todo = vec![d];
                    while let Some(x) = todo.pop() {
                        for n in st.near.get(&(p, x)).into_iter().flatten().filter(|n| n.levels.contains(&l)) {
                            if seen.insert(n.dev) {
                                todo.push(n.dev);
                            }
                        }
                    }
                    t.extend(seen.iter().map(|&e| format!("{:<24}{:<14}{:<14}{}", format!("{}.00-00{}", self.devices[e].hostname, if e == d { " *" } else { "" }), "0x00000005", 1100, "0/0/0")));
                }
            }
            _ => {
                for i in self.takes_part(d, p) {
                    t.extend(dev.ifaces[i].ips.iter().map(|n| format!("{:<20} directly connected, {}", Net::new(n.network(), n.len).to_string(), port(i))));
                }
                t.extend(st.routes.get(&(p, d)).into_iter().flatten().map(|r| format!("{:<20} [{}] via {}, {}", r.net.to_string(), r.metric, r.via.unwrap(), port(r.hop.unwrap().0))));
            }
        }
        let sign = if vrp_like(dev) { "" } else { "% " };
        t.extend(self.igp_hints(p, d).into_iter().map(|w| format!("{sign}{w}")));
        Reply { out: t.join("\n"), ..Default::default() }
    }

    pub(crate) fn igp_hints(&self, p: P, d: usize) -> Vec<String> {
        self.igp().problems.get(&(p, d)).into_iter().flatten().map(|(i, w)| format!("netzy: {}: {w}", if w.starts_with("IS-IS needs") { "IS-IS" } else { &self.devices[d].ifaces[*i].name })).collect()
    }
}
fn vrp_like(d: &Device) -> bool {
    d.vendor.family() == Vendor::Huawei
}

// ---- configuration text ----

fn seed(p: P, m: &Option<(u32, u32)>, word: &str) -> String {
    match m {
        Some((b, y)) if p == P::Eigrp => format!(" {word} {b} {y} 255 1 1500"),
        Some((m, _)) => format!(" {word} {m}"),
        None => String::new(),
    }
}

/// The process another protocol runs under, for `redistribute ospf 1`.
fn number(d: &Device, s: Src) -> String {
    match s {
        Src::Ospf => format!(" {}", d.ospf.as_ref().map(|o| o.process).unwrap_or(1)),
        _ => s.protocol().and_then(|p| d.igp.get(&p)).filter(|o| !o.tag.is_empty()).map(|o| format!(" {}", o.tag)).unwrap_or_default(),
    }
}

/// Cisco, Arista, Aruba, Ruijie and ZTE.
pub fn ios_config(d: &Device) -> Vec<String> {
    let v = d.vendor;
    let pad = match v { Vendor::Arista => "   ", Vendor::Aruba => "    ", _ => " " };
    let mut t = vec![];
    for (p, o) in &d.igp {
        t.push(format!("router {}{}", p.name(), if o.tag.is_empty() { String::new() } else { format!(" {}", o.tag) }));
        let mut l: Vec<String> = vec![];
        match p {
            P::Rip => {
                if o.version > 0 && !matches!(v, Vendor::Aruba | Vendor::Arista) {
                    l.push(format!("version {}", o.version));
                }
                if v == Vendor::Arista {
                    l.push("no shutdown".into());
                }
            }
            P::Eigrp => l.extend(o.id.map(|i| format!("eigrp router-id {i}"))),
            P::Isis if v == Vendor::Zte => {
                if let Some((a, s)) = o.split_net() {
                    l.extend([format!("area {a}"), format!("system-id {s}")]);
                }
            }
            P::Isis => {
                if !o.net.is_empty() {
                    l.push(format!("net {}", o.net));
                }
            }
        }
        if *p == P::Isis {
            match o.level {
                1 => l.push("is-type level-1".into()),
                2 => l.push(if v == Vendor::Arista { "is-type level-2" } else { "is-type level-2-only" }.into()),
                _ => {}
            }
            if o.wide && v != Vendor::Arista {
                l.push("metric-style wide".into());
            }
        }
        for (s, m) in &o.share {
            let n = if v == Vendor::Arista { String::new() } else { number(d, *s) };
            l.push(format!("redistribute {}{n}{}", s.name(), if matches!(v, Vendor::Arista | Vendor::Aruba) { String::new() } else { seed(*p, m, "metric") }));
        }
        if v.by_nets() {
            if o.quiet {
                l.push("passive-interface default".into());
            }
            if !(v == Vendor::Arista && *p == P::Isis) {
                l.extend(d.ordered().into_iter().filter_map(|i| d.ifaces[i].igp.get(p).and_then(|x| x.quiet).map(|q| format!("{}passive-interface {}", if q { "" } else { "no " }, d.ifaces[i].name))));
            }
            l.extend(o.nets.iter().map(|n| match (v, net_of(n)) {
                (Vendor::Arista, Some(n)) => format!("network {n}"),
                (Vendor::Zte | Vendor::Ruijie, _) => format!("network {} {}", n.0, n.1),
                (_, Some(m)) if m == class(m.ip) => format!("network {}", n.0),
                _ => format!("network {} {}", n.0, n.1),
            }));
        }
        if o.default {
            l.push("default-information originate".into());
        }
        if o.variance > 1 {
            l.push(format!("variance {}", o.variance));
        }
        if *p == P::Rip && matches!(v, Vendor::Cisco | Vendor::Ruijie | Vendor::Zte) && !o.summary {
            l.push("no auto-summary".into());
        } else if *p == P::Eigrp && o.summary {
            l.push("auto-summary".into());
        }
        if *p == P::Isis && v == Vendor::Arista {
            l.push("address-family ipv4 unicast".into());
        }
        t.extend(l.into_iter().map(|x| format!("{pad}{x}")));
        if v != Vendor::Aruba {
            t.push("!".into());
        }
    }
    t
}

pub fn ios_iface(d: &Device, i: usize) -> Vec<String> {
    let f = &d.ifaces[i];
    let v = d.vendor;
    let mut t = vec![];
    t.extend(f.bandwidth.filter(|_| v == Vendor::Cisco).map(|b| format!("bandwidth {b}")));
    t.extend(f.delay.filter(|_| v == Vendor::Cisco).map(|b| format!("delay {b}")));
    for (p, x) in &f.igp {
        let Some(o) = d.igp.get(p) else { continue };
        let tag = if o.tag.is_empty() { String::new() } else { format!(" {}", o.tag) };
        match (p, v) {
            (P::Isis, Vendor::Arista) => {
                if x.on {
                    t.push(format!("isis enable{tag}"));
                }
                if x.quiet == Some(true) {
                    t.push("isis passive".into());
                }
                t.extend(x.cost.map(|c| format!("isis metric {c}")));
            }
            (P::Isis, _) => {
                if x.on {
                    t.push(format!("ip router isis{tag}"));
                }
                t.extend(x.cost.map(|c| format!("isis metric {c}")));
            }
            (P::Rip, Vendor::Aruba) => {
                if x.on {
                    t.push(format!("ip rip{tag} all-ip"));
                }
                if x.quiet == Some(true) {
                    t.push(format!("ip rip{tag} all-ip send disable"));
                }
            }
            _ => {}
        }
    }
    t
}

pub fn vrp_config(d: &Device) -> Vec<String> {
    let hp = d.vendor == Vendor::Comware;
    let mut t = vec![];
    for (p, o) in d.igp.iter().filter(|x| *x.0 != P::Eigrp) {
        t.push(format!("{} {}", p.name(), o.tag));
        let mut l: Vec<String> = vec![];
        if *p == P::Rip {
            if !o.summary && hp && o.version == 2 {
                l.push("undo summary".into());
            }
            if o.version > 0 {
                l.push(format!("version {}", o.version));
            }
            if o.quiet {
                l.push("silent-interface all".into());
            }
            l.extend(d.ordered().into_iter().filter_map(|i| d.ifaces[i].igp.get(p).and_then(|x| x.quiet).map(|q| format!("{}silent-interface {}", if q { "" } else { "undo " }, d.ifaces[i].name))));
            l.extend(o.nets.iter().map(|n| if net_of(n).is_some_and(|m| m == class(m.ip)) { format!("network {}", n.0) } else { format!("network {} {}", n.0, n.1) }));
        } else {
            match o.level {
                1 => l.push("is-level level-1".into()),
                2 => l.push("is-level level-2".into()),
                _ => {}
            }
            if o.wide {
                l.push("cost-style wide".into());
            }
            if !o.net.is_empty() {
                l.push(format!("network-entity {}", o.net));
            }
        }
        if o.default {
            l.push(if *p == P::Rip { "default-route originate" } else { "default-route-advertise always" }.into());
        }
        let deep = hp && *p == P::Isis && !o.share.is_empty();
        if deep {
            l.push("address-family ipv4 unicast".into());
        }
        for (s, m) in &o.share {
            l.push(format!("{}import-route {}{}{}", if deep { " " } else { "" }, if *s == Src::Connected { "direct" } else { s.name() }, number(d, *s), seed(*p, m, "cost")));
        }
        t.extend(l.into_iter().map(|x| format!(" {x}")));
        t.push("#".into());
    }
    t
}

pub fn vrp_iface(d: &Device, i: usize) -> Vec<String> {
    let Some((x, o)) = d.ifaces[i].igp.get(&P::Isis).zip(d.igp.get(&P::Isis)) else { return vec![] };
    let mut t = vec![];
    if x.on {
        t.push(format!("isis enable {}", o.tag));
    }
    t.extend(x.cost.map(|c| format!("isis cost {c}")));
    if x.quiet == Some(true) {
        t.push("isis silent".into());
    }
    t
}

/// What OSPF and BGP take from these protocols.
pub fn shares(d: &Device, l: &BTreeSet<Src>) -> Vec<String> {
    let v = d.vendor;
    l.iter()
        .map(|s| match v.family() {
            Vendor::Huawei => format!("import-route {}{}", s.name(), number(d, *s)),
            _ => format!("redistribute {}{}", s.name(), if v == Vendor::Arista { String::new() } else { number(d, *s) }),
        })
        .collect()
}

// ---- another vendor ----

pub fn convert(n: &mut Device, from: Vendor, notes: &mut Vec<String>) {
    let to = n.vendor;
    let lang = to.language();
    for p in P::ALL {
        if !to.routes_with(p) {
            if n.igp.remove(&p).is_some() {
                notes.push(format!("{} was left out: {lang} does not have it", p.plain()));
            }
            let mut told = false;
            for l in [n.ospf.as_mut().map(|o| &mut o.share), n.bgp.as_mut().map(|b| &mut b.share)].into_iter().flatten() {
                told |= l.remove(&p.src());
            }
            n.igp.values_mut().for_each(|o| told |= o.share.remove(&p.src()).is_some());
            let _ = told;
            n.ifaces.iter_mut().for_each(|f| drop(f.igp.remove(&p)));
        }
    }
    if to != Vendor::Cisco {
        n.ifaces.iter_mut().for_each(|f| (f.bandwidth, f.delay) = (None, None));
    }
    if to == from {
        return;
    }
    if n.igp.get_mut(&P::Rip).is_some_and(|o| std::mem::take(&mut o.mute)) {
        notes.push("RIP: before, no policy let anything out; now the own networks are told".into());
    }
    let numbers = to.family() == Vendor::Huawei || to == Vendor::Aruba;
    for (p, o) in n.igp.iter_mut().filter(|x| *x.0 != P::Eigrp) {
        o.tag = match (p, to) {
            (P::Rip, _) if !numbers => String::new(),
            _ if numbers => o.tag.parse::<u16>().ok().filter(|n| (1..64).contains(n)).unwrap_or(1).to_string(),
            (_, Vendor::Zte | Vendor::Juniper) => String::new(),
            (_, Vendor::Arista | Vendor::Nokia | Vendor::Mikrotik) if o.tag.is_empty() || o.tag == "1" => "CORE".into(),
            _ if o.tag == "CORE" || o.tag == "1" => String::new(),
            _ => o.tag.clone(),
        };
    }
    if n.igp.contains_key(&P::Rip) {
        let p = P::Rip;
        let modern = |v: Vendor| v.written() || matches!(v, Vendor::Aruba | Vendor::Arista);
        let o = n.igp.get_mut(&p).unwrap();
        if modern(from) {
            (o.version, o.summary) = (2, false);
        } else if modern(to) && o.version < 2 {
            notes.push(format!("RIP: {lang} speaks version 2, before it was version 1; at the neighbours it has to be the same"));
            o.version = 2;
        }
        if to == Vendor::Aruba && std::mem::take(&mut o.default) {
            notes.push("RIP: AOS-CX has no word to announce a default route".into());
        }
        if !matches!(to, Vendor::Cisco | Vendor::Ruijie | Vendor::Zte) {
            if o.summary && !n.ifaces.is_empty() && modern(to) {
                notes.push("RIP: networks are told as they are, not as whole classes any more".into());
            }
            o.summary = false;
        } else if !matches!(from, Vendor::Cisco | Vendor::Ruijie | Vendor::Zte) {
            o.summary = o.version < 2;
        }
        let on: Vec<(bool, bool)> = (0..n.ifaces.len()).map(|i| (n.igp_on(p, i), n.igp_quiet(p, i))).collect();
        if !to.by_nets() {
            for (f, (on, quiet)) in n.ifaces.iter_mut().zip(&on) {
                f.igp.remove(&p);
                if *on {
                    f.igp.insert(p, On { on: true, quiet: (*quiet && f.kind != PortKind::Loopback).then_some(true), cost: None });
                }
            }
            let o = n.igp.get_mut(&p).unwrap();
            o.nets.clear();
            o.quiet = false;
        } else if !from.by_nets() || to.classes() && !from.classes() {
            let mut nets: Vec<(Ip, Ip)> = vec![];
            for (f, _) in n.ifaces.iter().zip(&on).filter(|x| x.1 .0) {
                let m = f.ips[0];
                let w = wild(if to.classes() { class(m.ip) } else { Net::new(m.network(), m.len) });
                if !nets.contains(&w) {
                    nets.push(w);
                }
            }
            n.igp.get_mut(&p).unwrap().nets = nets;
            for (i, (was, quiet)) in on.iter().enumerate() {
                n.ifaces[i].igp.remove(&p);
                let extra = !was && n.igp_on(p, i) && n.ifaces[i].kind != PortKind::Loopback;
                if extra {
                    notes.push(format!("{}: RIP takes whole classes here, so this network is told as well", n.ifaces[i].name));
                }
                let all = n.igp[&p].quiet;
                if (*was && *quiet || extra) && n.ifaces[i].kind != PortKind::Loopback && !all {
                    n.ifaces[i].igp.insert(p, On { quiet: Some(true), ..Default::default() });
                }
            }
        }
    }
    if n.igp.contains_key(&P::Isis) {
        let p = P::Isis;
        // Who is silent is said once for all at some, at each interface at the others.
        let quiet: Vec<bool> = (0..n.ifaces.len()).map(|i| n.igp_quiet(p, i)).collect();
        n.igp.get_mut(&p).unwrap().quiet = false;
        for (f, q) in n.ifaces.iter_mut().zip(quiet) {
            let loopback = f.kind == PortKind::Loopback;
            if let Some(x) = f.igp.get_mut(&p).filter(|x| x.on) {
                x.quiet = (q && !loopback).then_some(true);
            }
        }
    }
    // A metric in the numbers of EIGRP means nothing elsewhere; from outside a route gets a small one.
    for (p, o) in n.igp.iter_mut() {
        if to.written() || matches!(to, Vendor::Arista | Vendor::Aruba) {
            o.share.values_mut().for_each(|m| *m = None);
        } else if *p == P::Rip && matches!(to, Vendor::Cisco | Vendor::Ruijie) {
            o.share.iter_mut().filter(|x| !matches!(x.0, Src::Connected | Src::Static)).for_each(|x| *x.1 = x.1.or(Some((1, 0))));
        }
    }
}

// ---- the words of each vendor ----

pub fn commands(v: Vendor) -> &'static [crate::grammar::Cmd] {
    use std::sync::OnceLock;
    static T: [OnceLock<Vec<crate::grammar::Cmd>>; 16] = [const { OnceLock::new() }; 16];
    T[v as usize].get_or_init(|| if v.family() == Vendor::Huawei { vrp_words(v) } else { ios_words(v) })
}

pub(crate) struct Words(Vec<crate::grammar::Cmd>, &'static str);
impl Words {
    pub(crate) fn one(&mut self, modes: &str, pat: &str, id: &str) {
        let keep = |s: &str| -> &'static str { Box::leak(s.to_string().into_boxed_str()) };
        self.0.push(crate::grammar::Cmd { modes: keep(modes), only: "rl", pat: keep(pat), id: keep(&format!("ig-{id}")) });
    }
    /// And how it is taken back.
    pub(crate) fn both(&mut self, modes: &str, pat: &str, id: &str) {
        self.one(modes, pat, id);
        self.one(modes, &format!("{} {pat}", self.1), &format!("no-{id}"));
    }
    pub(crate) fn see(&mut self, modes: &str, pat: &str, id: &str) {
        self.one(modes, pat, "x");
        self.0.last_mut().unwrap().id = Box::leak(id.to_string().into_boxed_str());
    }
}

fn ios_words(v: Vendor) -> Vec<crate::grammar::Cmd> {
    let mut w = Words(vec![], "no");
    let cisco = v == Vendor::Cisco;
    let (rip, isis) = (v.routes_with(P::Rip), v.routes_with(P::Isis));
    let sources = |me: P| -> Vec<(Src, Vec<&'static str>)> {
        Src::ALL
            .into_iter()
            .filter(|s| *s != me.src() && s.protocol().is_none_or(|p| v.routes_with(p)))
            .map(|s| {
                let words: Vec<&str> = match s {
                    Src::Ospf if v == Vendor::Arista => vec!["ospf"],
                    Src::Ospf => vec!["ospf <1-65535>"],
                    Src::Eigrp => vec!["eigrp <1-65535>"],
                    Src::Rip if v == Vendor::Aruba => vec!["rip", "rip <1-63>"],
                    Src::Isis => vec!["isis", "isis WORD"],
                    _ => vec![s.name()],
                };
                (s, words)
            })
            .collect()
    };
    let mut parts: Vec<(P, &str)> = vec![];
    if rip {
        parts.push((P::Rip, "6"));
        if v == Vendor::Aruba {
            w.both("C", "router rip <1-63>", "rip");
            w.one("I", "ip rip <1-63> all-ip", "on-rip");
            w.one("I", "no ip rip <1-63> all-ip", "off-rip");
            w.one("I", "ip rip <1-63> all-ip send disable", "hush-rip");
            w.one("I", "no ip rip <1-63> all-ip send disable", "no-hush-rip");
            w.one("I", "ip rip <1-63> all-ip send enable", "no-hush-rip");
        } else {
            w.both("C", "router rip", "rip");
            if v == Vendor::Arista {
                w.both("6", "network PREFIX", "net");
                w.see("6", "no shutdown", "nothing");
            } else {
                w.one("6", "version <1-2>", "ver");
                w.one("6", "no version", "no-ver");
                w.both("6", "auto-summary", "sum");
            }
            w.both("6", "network A.B.C.D", "net");
            w.both("6", "network A.B.C.D A.B.C.D", "net");
            w.both("6", "default-information originate", "def");
        }
    }
    if cisco {
        parts.push((P::Eigrp, "7"));
        w.both("C", "router eigrp <1-65535>", "eigrp");
        w.both("7", "network A.B.C.D", "net");
        w.both("7", "network A.B.C.D A.B.C.D", "net");
        w.both("7", "auto-summary", "sum");
        w.one("7", "eigrp router-id A.B.C.D", "rid");
        w.one("7", "no eigrp router-id", "no-rid");
        w.one("7", "variance <1-128>", "var");
        w.one("7", "no variance", "no-var");
        w.one("I", "bandwidth <1-10000000>", "bw");
        w.one("I", "no bandwidth", "no-bw");
        w.one("I", "delay <1-16777215>", "delay");
        w.one("I", "no delay", "no-delay");
    }
    if isis {
        parts.push((P::Isis, "8"));
        if v != Vendor::Arista {
            w.both("C", "router isis", "isis");
        }
        if v != Vendor::Zte {
            w.both("C", "router isis WORD", "isis");
        }
        if v == Vendor::Zte {
            w.one("8", "area WORD", "area");
            w.one("8", "system-id WORD", "sysid");
        } else {
            w.one("8", "net WORD", "nsap");
            w.one("8", "no net", "no-nsap");
            w.one("8", "no net WORD", "no-nsap");
        }
        w.one("8", "is-type level-1", "lv1");
        w.one("8", "is-type level-1-2", "lv12");
        w.one("8", if v == Vendor::Arista { "is-type level-2" } else { "is-type level-2-only" }, "lv2");
        w.one("8", "no is-type", "no-lv");
        w.both("8", "default-information originate", "def");
        w.see("8", "log-adjacency-changes", "nothing");
        if v == Vendor::Arista {
            w.see("8", "address-family ipv4 unicast", "nothing");
            w.see("8", "no shutdown", "nothing");
            w.one("I", "isis enable WORD", "on-isis");
            w.one("I", "no isis enable", "off-isis");
            w.one("I", "no isis enable WORD", "off-isis");
            w.one("I", "isis passive", "hush-isis");
            w.one("I", "no isis passive", "no-hush-isis");
        } else {
            w.both("8", "metric-style wide", "wide");
            w.one("8", "metric-style narrow", "no-wide");
            w.one("I", "ip router isis", "on-isis");
            w.one("I", "no ip router isis", "off-isis");
            if v != Vendor::Zte {
                w.one("I", "ip router isis WORD", "on-isis");
                w.one("I", "no ip router isis WORD", "off-isis");
            }
        }
        w.one("I", "isis metric <1-16777214>", "cost-isis");
        w.one("I", "no isis metric", "no-cost-isis");
        w.see("UP", "show isis neighbors", "gs-near-isis");
        if v != Vendor::Arista {
            w.see("UP", "show clns neighbors", "gs-near-isis");
        }
        w.see("UP", "show isis interface", "gs-if-isis");
        w.see("UP", "show isis database", "gs-base-isis");
    }
    for (p, m) in &parts {
        if v.by_nets() && !(v == Vendor::Arista && *p == P::Isis) {
            w.both(m, "passive-interface IFACE", "quiet");
            w.both(m, "passive-interface default", "quiet-all");
        }
        for (s, words) in sources(*p) {
            for x in words {
                w.both(m, &format!("redistribute {x}"), &format!("sh-{}", s.name()));
                if !matches!(v, Vendor::Arista | Vendor::Aruba) {
                    let metric = if *p == P::Eigrp { "metric <1-4294967295> <0-4294967295> <0-255> <1-255> <1-65535>" } else { "metric <0-16777214>" };
                    w.one(m, &format!("redistribute {x} {metric}"), &format!("sh-{}", s.name()));
                }
            }
        }
        // And the other way round.
        let subs: &[&str] = if matches!(v, Vendor::Cisco | Vendor::Ruijie) { &["", " subnets"] } else { &[""] };
        let words: &[&str] = match p {
            P::Rip if v == Vendor::Aruba => &["rip", "rip <1-63>"],
            P::Rip => &["rip"],
            P::Eigrp => &["eigrp <1-65535>"],
            P::Isis if v == Vendor::Zte => &["isis"],
            P::Isis => &["isis", "isis WORD"],
        };
        for x in words {
            for s in subs {
                w.both("R", &format!("redistribute {x}{s}"), &format!("os-{}", p.name()));
            }
            w.both("B", &format!("redistribute {x}"), &format!("bs-{}", p.name()));
        }
        let c = match p { P::Rip => "r", P::Eigrp => "e", P::Isis => "i" };
        if v == Vendor::Zte {
            w.see("UP", &format!("show ip forwarding route {}", p.name()), &format!("kz-route-{c}"));
        } else {
            w.see("UP", &format!("show ip route {}", p.name()), &format!("sh-route-{c}"));
        }
    }
    if rip {
        w.see("UP", "show ip rip database", "gs-base-rip");
        w.see("UP", "show ip rip neighbors", "gs-near-rip");
        w.see("UP", "show ip rip interface", "gs-if-rip");
    }
    if cisco {
        w.see("UP", "show ip eigrp neighbors", "gs-near-eigrp");
        w.see("UP", "show ip eigrp topology", "gs-topo-eigrp");
        w.see("UP", "show ip eigrp interfaces", "gs-if-eigrp");
    }
    // How many equally good ways BGP uses at once.
    let words: &[(&str, &str)] = match v {
        Vendor::Cisco | Vendor::Zte => &[("maximum-paths", "multi"), ("maximum-paths ibgp", "multi-i")],
        Vendor::Arista | Vendor::Aruba => &[("maximum-paths", "multi-all")],
        _ => &[("maximum-paths ebgp", "multi-e"), ("maximum-paths ibgp", "multi-i")],
    };
    for (x, id) in words {
        w.see("B", &format!("{x} <1-64>"), &format!("bg-{id}"));
        w.see("B", &format!("no {x}"), &format!("bg-no-{id}"));
        w.see("B", &format!("no {x} <1-64>"), &format!("bg-no-{id}"));
    }
    crate::extra::words(&mut w, v);
    w.0
}

fn vrp_words(v: Vendor) -> Vec<crate::grammar::Cmd> {
    let hp = v == Vendor::Comware;
    let all = "USIVRALDBXKTYZWM689";
    let mut w = Words(vec![], "undo");
    for (p, m) in [("rip", "6"), ("isis", "8")] {
        w.both("S", p, p);
        w.both("S", &format!("{p} <1-65535>"), p);
        for (x, s) in [("direct", "connected"), ("static", "static"), ("ospf", "ospf"), ("ospf <1-65535>", "ospf"), ("rip", "rip"), ("rip <1-65535>", "rip"), ("isis", "isis"), ("isis <1-65535>", "isis")] {
            if !x.starts_with(p) {
                w.both(m, &format!("import-route {x}"), &format!("sh-{s}"));
                w.one(m, &format!("import-route {x} cost <0-16777214>"), &format!("sh-{s}"));
            }
        }
        for x in [p.to_string(), format!("{p} <1-65535>")] {
            w.both("R", &format!("import-route {x}"), &format!("os-{p}"));
            w.both("B", &format!("import-route {x}"), &format!("bs-{p}"));
        }
        w.see(all, &format!("display ip routing-table protocol {p}"), &format!("d-route-{}", &p[..1]));
        for n in ["", " <1-65535>"] {
            w.see(all, &format!("display {p}{n} {}", if p == "rip" { "neighbor" } else { "peer" }), &format!("gs-near-{p}"));
            w.see(all, &format!("display {p}{n} interface"), &format!("gs-if-{p}"));
            w.see(all, &format!("display {p}{n} route"), &format!("gs-route-{p}"));
            w.see(all, &format!("display {p}{n} {}", if p == "rip" { "database" } else { "lsdb" }), &format!("gs-base-{p}"));
        }
    }
    w.one("6", "version <1-2>", "ver");
    w.one("6", "undo version", "no-ver");
    w.both("6", "network A.B.C.D", "net");
    if hp {
        w.both("6", "network A.B.C.D A.B.C.D", "net");
    }
    w.both("6", "summary", "sum");
    w.both("6", "silent-interface IFACE", "quiet");
    w.both("6", "silent-interface all", "quiet-all");
    w.one("6", "default-route originate", "def");
    w.one("6", "undo default-route originate", "no-def");
    w.one("6", "undo default-route", "no-def");
    w.one("8", "network-entity WORD", "nsap");
    w.one("8", "undo network-entity", "no-nsap");
    w.one("8", "undo network-entity WORD", "no-nsap");
    w.one("8", "is-level level-1", "lv1");
    w.one("8", "is-level level-2", "lv2");
    w.one("8", "is-level level-1-2", "lv12");
    w.one("8", "undo is-level", "no-lv");
    w.one("8", "cost-style wide", "wide");
    w.one("8", "cost-style narrow", "no-wide");
    w.one("8", "undo cost-style", "no-wide");
    w.one("8", "default-route-advertise always", "def");
    w.one("8", "default-route-advertise", "def");
    w.one("8", "undo default-route-advertise", "no-def");
    let x = if hp { "balance" } else { "maximum load-balancing" };
    for (k, id) in [("", "multi-all"), (" ebgp", "multi-e"), (" ibgp", "multi-i")] {
        w.see("B", &format!("{x}{k} <1-64>"), &format!("bg-{id}"));
        w.see("B", &format!("undo {x}{k}"), &format!("bg-no-{id}"));
    }
    if hp {
        w.one("8", "address-family ipv4", "af");
        w.one("8", "address-family ipv4 unicast", "af");
        w.one("8", "undo address-family ipv4", "no-af");
        w.one("8", "undo address-family ipv4 unicast", "no-af");
    }
    w.one("I", "isis enable", "on-isis");
    w.one("I", "isis enable <1-65535>", "on-isis");
    w.one("I", "undo isis enable", "off-isis");
    w.one("I", "undo isis enable <1-65535>", "off-isis");
    w.one("I", "isis cost <1-16777214>", "cost-isis");
    w.one("I", "undo isis cost", "no-cost-isis");
    w.one("I", "isis silent", "hush-isis");
    w.one("I", "undo isis silent", "no-hush-isis");
    crate::extra::words(&mut w, v);
    w.0
}

/// Added to the table of a vendor for one mode.
pub(crate) fn more(mut t: Vec<&'static crate::grammar::Cmd>, kind: Kind, mode: char, v: Vendor) -> Vec<&'static crate::grammar::Cmd> {
    if kind != Kind::Switch && !v.written() {
        t.extend(commands(v).iter().filter(|c| c.modes.contains(mode) && !t.iter().any(|x| x.pat == c.pat)).collect::<Vec<_>>());
    }
    t
}

/// The letter of its section in the tables of commands.
pub(crate) fn letter(p: P) -> char {
    match p {
        P::Rip => '6',
        P::Eigrp => '7',
        P::Isis => '8',
    }
}

// ---- vendors whose configuration is one text ----

fn junos_word(s: Src) -> &'static str {
    if s == Src::Connected { "direct" } else { s.name() }
}
fn srl_word(s: Src) -> &'static str {
    match s {
        Src::Connected => "local",
        Src::Ospf => "ospfv2",
        s => s.name(),
    }
}

/// The policies that let routes of other protocols out, and their names.
fn junos_share(p: &str, l: impl Iterator<Item = Src>, default: bool, t: &mut Vec<String>) -> Vec<String> {
    let mut names = vec![];
    let head = "set policy-options policy-statement";
    for s in l {
        let n = format!("{p}-{}", s.name());
        t.push(format!("{head} {n} term 1 from protocol {}", junos_word(s)));
        t.push(format!("{head} {n} term 1 then accept"));
        names.push(n);
    }
    if default {
        t.push(format!("{head} {p}-default term 1 from route-filter 0.0.0.0/0 exact"));
        t.push(format!("{head} {p}-default term 1 then accept"));
        names.push(format!("{p}-default"));
    }
    names
}

pub(crate) fn junos_write(d: &Device, unit: &dyn Fn(&Iface) -> String, t: &mut Vec<String>) {
    let ports = |p: P| -> Vec<usize> { d.ordered().into_iter().filter(|&i| d.igp_on(p, i)).collect() };
    if let Some(o) = &d.ospf {
        for n in junos_share("ospf", o.share.iter().copied(), false, t) {
            t.push(format!("set protocols ospf export {n}"));
        }
    }
    if let Some(o) = d.igp.get(&P::Rip) {
        let on = ports(P::Rip);
        let g = "set protocols rip group netzy";
        // Junos tells nothing by itself: a policy lets out what RIP learned and the networks it runs on.
        let head = "set policy-options policy-statement rip-own";
        if !on.is_empty() {
            t.push(format!("{head} term learned from protocol rip"));
            t.push(format!("{head} term learned then accept"));
            t.push(format!("{head} term own from protocol direct"));
            t.extend(on.iter().map(|&i| format!("{head} term own from interface {}", unit(&d.ifaces[i]))));
            t.push(format!("{head} term own then accept"));
            t.push(format!("{g} export rip-own"));
        } else {
            t.push(g.into());
        }
        let l = junos_share("rip", o.share.keys().copied(), o.default, t);
        t.extend(l.into_iter().map(|n| format!("{g} export {n}")));
        for i in on {
            let f = &d.ifaces[i];
            t.push(format!("{g} neighbor {}", unit(f)));
            if d.igp_quiet(P::Rip, i) && f.kind != PortKind::Loopback {
                t.push(format!("{g} neighbor {} send none", unit(f)));
            }
        }
    }
    if let Some(o) = d.igp.get(&P::Isis) {
        let on = ports(P::Isis);
        let head = |i: usize| {
            let u = unit(&d.ifaces[i]);
            let (a, b) = u.rsplit_once('.').unwrap_or((&u, "0"));
            format!("set interfaces {a} unit {b} family iso")
        };
        t.extend(on.iter().map(|&i| head(i)));
        // The address of the router stands at an interface, best at the loopback.
        let place = on.iter().copied().find(|&i| d.ifaces[i].kind == PortKind::Loopback).or(d.ordered().into_iter().find(|&i| d.ifaces[i].kind == PortKind::Loopback && !d.ifaces[i].ips.is_empty())).or(on.first().copied()).or(Some(0));
        if let Some(i) = place.filter(|_| !o.net.is_empty()) {
            t.push(format!("{} address {}", head(i), o.net));
        }
        match o.level {
            1 => t.push("set protocols isis level 2 disable".into()),
            2 => t.push("set protocols isis level 1 disable".into()),
            _ => {}
        }
        if o.wide {
            t.extend(o.levels().iter().map(|l| format!("set protocols isis level {l} wide-metrics-only")));
        }
        let l = junos_share("isis", o.share.keys().copied(), o.default, t);
        t.extend(l.into_iter().map(|n| format!("set protocols isis export {n}")));
        for i in on {
            let f = &d.ifaces[i];
            let h = format!("set protocols isis interface {}", unit(f));
            t.push(h.clone());
            if d.igp_quiet(P::Isis, i) && f.kind != PortKind::Loopback {
                t.push(format!("{h} passive"));
            }
            if let Some(c) = f.igp.get(&P::Isis).and_then(|x| x.cost) {
                t.extend(o.levels().iter().map(|l| format!("{h} level {l} metric {c}")));
            }
        }
    }
}

/// SR Linux has only IS-IS of these.
pub(crate) fn srl_write(d: &Device, unit: &dyn Fn(&Iface) -> String, t: &mut Vec<String>) {
    let Some(o) = d.igp.get(&P::Isis) else { return };
    let head = format!("set / network-instance default protocols isis instance {}", if o.tag.is_empty() { "main" } else { &o.tag });
    t.push(format!("{head} admin-state enable"));
    t.push(format!("{head} level-capability {}", match o.level { 1 => "L1", 2 => "L2", _ => "L1L2" }));
    if !o.net.is_empty() {
        t.push(format!("{head} net {}", o.net));
    }
    if o.wide {
        t.extend(o.levels().iter().map(|l| format!("{head} level {l} metric-style wide")));
    }
    if !o.share.is_empty() || o.default {
        let y = "set / routing-policy policy isis-out";
        t.push(format!("{y} default-action policy-result reject"));
        if o.default {
            t.push("set / routing-policy prefix-set default-route prefix 0.0.0.0/0 mask-length-range exact".into());
            t.push(format!("{y} statement 10 match prefix-set default-route"));
            t.push(format!("{y} statement 10 action policy-result accept"));
        }
        for (k, s) in o.share.keys().enumerate() {
            t.push(format!("{y} statement {} match protocol {}", 20 + 10 * k, srl_word(*s)));
            t.push(format!("{y} statement {} action policy-result accept", 20 + 10 * k));
        }
        t.push(format!("{head} export-policy isis-out"));
    }
    for i in d.ordered().into_iter().filter(|&i| d.igp_on(P::Isis, i)) {
        let f = &d.ifaces[i];
        let h = format!("{head} interface {}", unit(f));
        t.push(h.clone());
        t.push(format!("{h} ipv4-unicast admin-state enable"));
        if d.igp_quiet(P::Isis, i) && f.kind != PortKind::Loopback {
            t.push(format!("{h} passive true"));
        }
        if let Some(c) = f.igp.get(&P::Isis).and_then(|x| x.cost) {
            t.extend(o.levels().iter().map(|l| format!("{h} level {l} metric {c}")));
        }
    }
}

pub(crate) fn ros_write(d: &Device, iface: &dyn Fn(&Iface) -> String, t: &mut Vec<String>) {
    let share = |o: &Igp| o.share.keys().map(|s| s.name()).collect::<Vec<_>>().join(",");
    if let Some(o) = d.igp.get(&P::Rip) {
        let mut l = "/routing rip instance add name=rip1 afi=ipv4".to_string();
        if o.default {
            l += " originate-default=always";
        }
        if !o.share.is_empty() {
            l += &format!(" redistribute={}", share(o));
        }
        t.push(l);
        for i in d.ordered().into_iter().filter(|&i| d.igp_on(P::Rip, i)) {
            let quiet = d.igp_quiet(P::Rip, i) && d.ifaces[i].kind != PortKind::Loopback;
            t.push(format!("/routing rip interface-template add instance=rip1 interfaces={}{}", iface(&d.ifaces[i]), if quiet { " mode=passive" } else { "" }));
        }
    }
    if let Some(o) = d.igp.get(&P::Isis) {
        let name = if o.tag.is_empty() { "isis1" } else { &o.tag };
        let mut l = format!("/routing isis instance add name={name} afi=ip");
        if let Some((a, s)) = o.split_net() {
            l += &format!(" areas={a} system-id={s}");
        }
        if o.wide {
            l += " metric-type=wide";
        }
        let k = if o.level == 1 { 1 } else { 2 };
        if o.default {
            l += &format!(" l{k}.originate-default=always");
        }
        if !o.share.is_empty() {
            l += &format!(" l{k}.redistribute={}", share(o));
        }
        t.push(l);
        for i in d.ordered().into_iter().filter(|&i| d.igp_on(P::Isis, i)) {
            let f = &d.ifaces[i];
            let mut l = format!("/routing isis interface-template add instance={name} interfaces={} levels={}", iface(f), o.levels().iter().map(|l| format!("l{l}")).collect::<Vec<_>>().join(","));
            if let Some(c) = f.igp.get(&P::Isis).and_then(|x| x.cost) {
                o.levels().iter().for_each(|k| l += &format!(" bcast.l{k}.metric={c}"));
            }
            if d.igp_quiet(P::Isis, i) && f.kind != PortKind::Loopback {
                l += " passive";
            }
            t.push(l);
        }
    }
}

type Row = (usize, &'static str, Vec<String>);

/// What a policy takes: protocols, the default route, and whether the own networks of RIP go out.
fn taken(rows: &[Row], name: &str, bad: &mut Vec<(usize, String)>, line: usize) -> (Vec<Src>, bool, bool) {
    #[derive(Default)]
    struct Term {
        name: String,
        from: Vec<Src>,
        ports: bool,
        default: bool,
        act: Option<bool>,
    }
    let mut l: Vec<Term> = vec![];
    for (_, id, a) in rows.iter().filter(|r| r.2.first().is_some_and(|n| n == name)) {
        let (what, term) = if let Some(w) = id.strip_prefix("pt-") { (w, a[1].as_str()) } else if let Some(w) = id.strip_prefix("p-") { (w, "") } else if let Some(w) = id.strip_prefix("y-").filter(|_| a.len() > 1 && *id != "y-set") { (w, a[1].as_str()) } else { continue };
        if !l.iter().any(|t| t.name == term) {
            l.push(Term { name: term.into(), ..Default::default() });
        }
        let t = l.iter_mut().find(|t| t.name == term).unwrap();
        match what {
            "local" => t.from.push(Src::Connected),
            "port" => t.ports = true,
            "filter" => t.default |= Net::parse(a.last().unwrap()).is_some_and(|n| n.len == 0),
            "use" => t.default |= rows.iter().any(|r| r.1 == "y-set" && r.2[0] == a[2] && Net::parse(&r.2[1]).is_some_and(|n| n.len == 0)),
            "accept" => t.act = Some(true),
            "reject" => t.act = Some(false),
            w => t.from.extend(Src::read(w)),
        }
    }
    if l.is_empty() && !rows.iter().any(|r| r.2.first().is_some_and(|n| n == name) && (r.1.starts_with('p') || r.1.starts_with("y-"))) {
        bad.push((line, format!("policy {name} is not defined")));
    }
    let (mut from, mut default, mut own) = (vec![], false, false);
    for t in l.into_iter().filter(|t| t.act == Some(true)) {
        default |= t.default;
        own |= t.from.iter().any(|s| matches!(s, Src::Connected | Src::Rip));
        if !t.ports {
            from.extend(t.from);
        }
    }
    (from, default, own)
}

/// How many ways BGP uses at once, from the text of Junos or SR Linux.
pub(crate) fn settle_multi(n: &mut Device, rows: &[Row]) {
    if let Some(b) = &mut n.bgp {
        for (_, id, a) in rows.iter().filter(|r| r.1.starts_with("bgm-")) {
            match *id {
                "bgm-group" if rows.iter().any(|r| r.1 == "bg-inner" && r.2[0] == a[0]) => b.multi.1 = 16,
                "bgm-group" => b.multi.0 = 16,
                "bgm-e" => b.multi.0 = a[1].parse().unwrap_or(1),
                _ => b.multi.1 = a[1].parse().unwrap_or(1),
            }
        }
    }
}

/// The device from the text of Junos or SR Linux.
pub(crate) fn settle_tree(n: &mut Device, rows: &[Row], bad: &mut Vec<(usize, String)>) {
    let v = n.vendor;
    // Only the network instance every device starts with.
    let rows: Vec<Row> = rows.iter().filter(|r| !(v == Vendor::Nokia && r.1.starts_with("gp-") && r.2[0] != "default")).map(|r| if v == Vendor::Nokia && r.1.starts_with("gp-") { (r.0, r.1, r.2[1..].to_vec()) } else { r.clone() }).collect();
    let of = |id: &'static str| rows.iter().filter(move |r| r.1 == id);
    if let Some(mut o) = n.ospf.take() {
        for r in of("o-export") {
            o.share.extend(taken(&rows, r.2.last().unwrap(), &mut vec![], r.0).0.into_iter().filter(|s| s.protocol().is_some()));
        }
        n.ospf = Some(o);
    }
    if rows.iter().any(|r| r.1.starts_with("gp-rip")) {
        let mut o = Igp::new(v, P::Rip, "");
        o.mute = true;
        for r in of("gp-rip-out") {
            let (from, default, own) = taken(&rows, &r.2[1], bad, r.0);
            o.share.extend(from.into_iter().filter(|s| *s != Src::Rip).map(|s| (s, None)));
            o.default |= default;
            o.mute &= !own;
        }
        n.igp.insert(P::Rip, o);
        for r in rows.iter().filter(|r| matches!(r.1, "gp-rip-if" | "gp-rip-quiet")) {
            match crate::tree::behind(n, &r.2[1]) {
                Some(i) => {
                    let x = n.ifaces[i].igp.entry(P::Rip).or_default();
                    x.on = true;
                    if r.1 == "gp-rip-quiet" {
                        x.quiet = Some(true);
                    }
                }
                None => bad.push((r.0, format!("RIP: {} is not an interface of this device", r.2[1]))),
            }
        }
    }
    let isis = if v == Vendor::Nokia { of("gp-isis-on").next().is_some() } else { rows.iter().any(|r| r.1.starts_with("gp-isis")) || of("gp-net").next().is_some() };
    if isis {
        let mut o = Igp::new(v, P::Isis, if v == Vendor::Nokia { of("gp-isis-on").next().map(|r| r.2[0].as_str()).unwrap_or("") } else { "" });
        for r in &rows {
            let last = || r.2.last().unwrap();
            match r.1 {
                "gp-net" => {
                    o.net = last().to_lowercase();
                    if o.split_net().is_none() {
                        bad.push((r.0, format!("{} is not the address of a router, like 49.0001.0000.0000.0001.00", o.net)));
                        o.net.clear();
                    }
                }
                // Junos says what is off, SR Linux what is on.
                "gp-isis-lv" => o.level = if last() == "1" { 2 } else { 1 },
                "gp-isis-cap1" => o.level = 1,
                "gp-isis-cap2" => o.level = 2,
                "gp-isis-cap12" => o.level = 0,
                "gp-isis-wide" => o.wide = true,
                "gp-isis-out" => {
                    let (from, default, _) = taken(&rows, last(), bad, r.0);
                    o.share.extend(from.into_iter().filter(|s| *s != Src::Isis).map(|s| (s, None)));
                    o.default |= default;
                }
                _ => {}
            }
        }
        n.igp.insert(P::Isis, o);
        for r in rows.iter().filter(|r| matches!(r.1, "gp-isis-if" | "gp-isis-quiet" | "gp-isis-cost")) {
            let name = &r.2[usize::from(v == Vendor::Nokia)];
            let Some(i) = crate::tree::behind(n, name) else {
                bad.push((r.0, format!("IS-IS: {name} is not an interface of this device")));
                continue;
            };
            let x = n.ifaces[i].igp.entry(P::Isis).or_default();
            x.on = true;
            match r.1 {
                "gp-isis-quiet" => x.quiet = Some(true),
                "gp-isis-cost" => x.cost = r.2.last().unwrap().parse().ok(),
                _ => {}
            }
        }
        // A loopback is always silent, nobody has to say it.
        n.ifaces.iter_mut().filter(|f| f.kind == PortKind::Loopback).for_each(|f| if let Some(x) = f.igp.get_mut(&P::Isis) { x.quiet = None });
    }
}

impl Lab {
    /// For a user interface: every process, what it is told to do, whom it hears and what is wrong.
    pub(crate) fn igp_state(&self, d: usize) -> serde_json::Value {
        use serde_json::json;
        let dev = &self.devices[d];
        if dev.igp.is_empty() {
            return serde_json::Value::Null;
        }
        let st = self.igp();
        let all: serde_json::Map<String, serde_json::Value> = dev
            .igp
            .iter()
            .map(|(p, o)| {
                let k = (*p, d);
                let name = |i: usize| dev.ifaces[i].name.clone();
                (p.name().to_string(), json!({
                    "tag": o.tag, "id": o.id.map(|i| i.to_string()), "networks": o.nets.iter().map(|n| json!({"address": n.0.to_string(), "wildcard": n.1.to_string()})).collect::<Vec<_>>(),
                    "passive": o.quiet, "default": o.default, "takes": o.share.keys().map(|s| s.name()).collect::<Vec<_>>(), "version": o.version, "summary": o.summary, "variance": o.variance,
                    "net": o.net, "level": o.level, "wide": o.wide,
                    "interfaces": (0..dev.ifaces.len()).filter(|&i| dev.igp_on(*p, i)).map(|i| json!({"name": name(i), "passive": dev.igp_quiet(*p, i), "cost": (*p == P::Isis).then(|| dev.isis_cost(i)), "own_cost": dev.ifaces[i].igp.get(p).and_then(|x| x.cost)})).collect::<Vec<_>>(),
                    "neighbors": st.near.get(&k).into_iter().flatten().map(|n| json!({"interface": name(n.iface), "device": self.devices[n.dev].name, "address": n.ip.to_string(), "levels": n.levels})).collect::<Vec<_>>(),
                    "problems": st.problems.get(&k).into_iter().flatten().map(|(i, w)| json!({"interface": name(*i), "text": w})).collect::<Vec<_>>(),
                }))
            })
            .collect();
        all.into()
    }

    /// Their part of `show ip protocols`.
    pub(crate) fn igp_protocols(&self, d: usize) -> Vec<String> {
        let dev = &self.devices[d];
        let st = self.igp();
        let mut t = vec![];
        for (p, o) in &dev.igp {
            if !t.is_empty() {
                t.push(String::new());
            }
            let near = st.near.get(&(*p, d)).cloned().unwrap_or_default();
            t.push(format!("Routing Protocol is \"{}{}\"", p.name(), if o.tag.is_empty() { String::new() } else { format!(" {}", o.tag) }));
            let own: Vec<String> = [p.name().to_string()].into_iter().chain(o.share.keys().map(|s| s.name().to_string())).collect();
            t.push(format!("  Redistributing: {}", own.join(", ")));
            match p {
                P::Rip => t.push(format!("  Default version control: send version {}, receive {}", o.version.max(1), if o.version == 0 { "any version".into() } else { format!("version {}", o.version) })),
                P::Eigrp => t.push(format!("  EIGRP-IPv4 Protocol for AS({})\n    Metric weight K1=1, K2=0, K3=1, K4=0, K5=0\n    Maximum path: 4\n    Maximum metric variance {}", o.tag, o.variance)),
                P::Isis => {}
            }
            if *p != P::Isis {
                t.push(format!("  Automatic network summarization is {}in effect", if o.summary { "" } else { "not " }));
                t.push("  Routing for Networks:".into());
                t.extend(o.nets.iter().map(|n| match net_of(n) {
                    Some(m) if m == class(m.ip) => format!("    {}", m.ip),
                    Some(m) => format!("    {m}"),
                    None => format!("    {} {}", n.0, n.1),
                }));
            } else {
                t.push("  Routing for Networks:".into());
                t.extend((0..dev.ifaces.len()).filter(|&i| dev.igp_on(*p, i)).map(|i| format!("    {}", dev.ifaces[i].name)));
            }
            let quiet: Vec<usize> = (0..dev.ifaces.len()).filter(|&i| dev.igp_on(*p, i) && dev.ifaces[i].kind != PortKind::Loopback && dev.igp_quiet(*p, i)).collect();
            if !quiet.is_empty() {
                t.push("  Passive Interface(s):".into());
                t.extend(quiet.iter().map(|&i| format!("    {}", dev.ifaces[i].name)));
            }
            t.push("  Routing Information Sources:\n    Gateway         Distance      Last Update".into());
            t.extend(near.iter().map(|n| format!("    {:<16}{:<14}00:00:12", n.ip.to_string(), dev.vendor.distance_of(*p, if n.levels == [2] { "L2" } else { "" }))));
            t.push(match p {
                P::Eigrp => "  Distance: internal 90 external 170".into(),
                p => format!("  Distance: (default is {})", dev.vendor.distance_of(*p, "")),
            });
        }
        t
    }
}
