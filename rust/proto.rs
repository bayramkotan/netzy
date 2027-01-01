//! Spanning tree and OSPF, always in the state they settle in: every question is answered from the network as it is now.
//! The messages of both protocols are not sent as packets, so convergence takes no time.
use crate::model::*;
use crate::net::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

#[derive(Clone, PartialEq)]
pub struct Stp {
    /// pvst, rapid-pvst, stp, rstp or mstp.
    pub mode: &'static str,
    /// VLANs without spanning tree.
    pub off: Vlans,
    /// By VLAN. 0 stands for all, which is how Huawei does it.
    pub prio: BTreeMap<u16, u16>,
}

impl Stp {
    pub fn new(v: Vendor) -> Stp {
        Stp {
            mode: match v {
                Vendor::Cisco => "pvst",
                Vendor::Dell => "rapid-pvst",
                Vendor::Juniper | Vendor::Mikrotik => "rstp",
                _ => "mstp",
            },
            // A new Aruba CX switch has it switched off, SR Linux has none.
            off: if matches!(v, Vendor::Aruba | Vendor::Nokia | Vendor::Ruijie | Vendor::Zte) { Vlans::all() } else { Vlans::none() }, prio: BTreeMap::new() }
    }
    pub fn prio(&self, vlan: u16) -> u16 {
        self.prio.get(&vlan).or(self.prio.get(&0)).copied().unwrap_or(32768)
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Ospf {
    pub process: u16,
    pub id: Option<Ip>,
    /// Address, wildcard bits, area.
    pub nets: Vec<(Ip, Ip, u32)>,
    pub passive: bool,
    /// Tell the others about the default route; true: even without having one.
    pub default: Option<bool>,
    pub statics: bool,
    pub connected: bool,
    /// What it takes from RIP, EIGRP and IS-IS.
    pub share: BTreeSet<crate::igp::Src>,
}

impl Ospf {
    pub fn new(process: u16) -> Ospf {
        Ospf { process, id: None, nets: vec![], passive: false, default: None, statics: false, connected: false, share: BTreeSet::new() }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Role {
    Root,
    Designated,
    Alternate,
}

/// The spanning tree of one VLAN.
#[derive(Default)]
pub struct Tree {
    pub role: HashMap<(usize, usize), Role>,
    /// Root bridge, cost to it and the port towards it, for every switch that takes part.
    pub root: BTreeMap<usize, (usize, u32, Option<usize>)>,
}

#[derive(Clone, Debug)]
pub struct Neighbor {
    pub iface: usize,
    pub dev: usize,
    pub ip: Ip,
    pub id: Ip,
    pub area: u32,
    pub state: &'static str,
}

#[derive(Default)]
pub struct OspfState {
    pub ids: BTreeMap<usize, Ip>,
    /// Interfaces that take part: device, interface, area.
    pub active: BTreeMap<(usize, usize), u32>,
    pub neighbors: BTreeMap<usize, Vec<Neighbor>>,
    /// DR, BDR or DROTHER, for every interface with hellos.
    pub roles: BTreeMap<(usize, usize), &'static str>,
    /// Why two routers side by side are no neighbours.
    pub problems: BTreeMap<usize, Vec<(usize, String)>>,
    pub routes: BTreeMap<usize, Vec<Route>>,
}

/// Results kept while nothing can change.
#[derive(Default)]
pub struct Memo {
    pub(crate) keep: usize,
    trees: BTreeMap<u16, Arc<Tree>>,
    ospf: Option<Arc<OspfState>>,
    pub(crate) igp: Option<Arc<crate::igp::State>>,
    pub(crate) lags: Option<Arc<crate::lag::Members>>,
    pub(crate) gates: Option<Arc<crate::gate::Stands>>,
    pub(crate) bgp: Option<Arc<crate::bgp::State>>,
    pub(crate) six: Option<Arc<crate::six::State6>>,
    pub(crate) tunnels: Option<Arc<BTreeMap<(usize, usize), crate::tunnel::Stand>>>,
}

pub fn stp_cost(d: &Device, i: usize) -> u32 {
    let f = &d.ifaces[i];
    f.stp_cost.unwrap_or(match (d.vendor, f.speed.as_str()) {
        // Several cables count less than one.
        (Vendor::Cisco, _) if f.bundle.is_some() => 3,
        (Vendor::Comware, _) if f.bundle.is_some() => 10,
        (_, _) if f.bundle.is_some() => 10_000,
        (Vendor::Cisco, "10") => 100,
        (Vendor::Cisco, "100") => 19,
        (Vendor::Cisco, _) => 4,
        (Vendor::Comware, "10") => 2000,
        (Vendor::Comware, "100") => 200,
        (Vendor::Comware, _) => 20,
        (_, "10") => 2_000_000,
        (_, "100") => 200_000,
        _ => 20_000,
    })
}

pub fn ospf_cost(d: &Device, i: usize) -> u32 {
    let f = &d.ifaces[i];
    if let Some(c) = f.ospf_cost {
        return c as u32;
    }
    if let (Vendor::Cisco, Some(b)) = (d.vendor, f.bandwidth) {
        return (100_000 / b.max(1)).max(1);
    }
    match (f.kind, d.vendor, f.speed.as_str()) {
        (PortKind::Loopback, Vendor::Huawei | Vendor::Comware | Vendor::Juniper, _) => 0,
        // As slow as nobody builds them any more, and still counted so.
        (PortKind::Tunnel(_), Vendor::Cisco, _) => 1000,
        (PortKind::Tunnel(_), Vendor::Huawei | Vendor::Comware, _) => 1562,
        (PortKind::Physical, _, "10") => 10,
        _ => 1,
    }
}

pub fn passive(d: &Device, i: usize) -> bool {
    d.ifaces[i].ospf_passive.unwrap_or(d.ospf.as_ref().is_some_and(|o| o.passive)) || d.ifaces[i].kind == PortKind::Loopback
}

/// The OSPF area of an interface, by its own word or by the networks of the process.
pub fn area_of(dev: &Device, i: usize) -> Option<u32> {
    let o = dev.ospf.as_ref()?;
    let f = &dev.ifaces[i];
    let ip = f.ips.first()?.ip;
    let hit = |n: &&(Ip, Ip, u32)| (u32::from(n.0) ^ u32::from(ip)) & !u32::from(n.1) == 0;
    // The most precise statement decides.
    f.ospf_area.or_else(|| o.nets.iter().filter(hit).min_by_key(|n| u32::from(n.1).count_ones()).map(|n| n.2))
}

pub fn area_text(a: u32) -> String {
    Ip::from(a).to_string()
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Key {
    Net(Net),
    /// A router that brings in routes from outside.
    Router(usize),
}

type Hop = (usize, Ip);
#[derive(Clone, Debug)]
struct Way {
    cost: u32,
    hops: BTreeSet<Hop>,
}

/// Keeps the cheaper way; equal ones share.
fn better<K: Ord>(m: &mut BTreeMap<K, Way>, k: K, cost: u32, hops: &BTreeSet<Hop>) -> bool {
    match m.get_mut(&k) {
        Some(w) if w.cost < cost => false,
        Some(w) if w.cost == cost => {
            let n = w.hops.len();
            w.hops.extend(hops.iter().copied());
            w.hops.len() > n
        }
        _ => {
            m.insert(k, Way { cost, hops: hops.clone() });
            true
        }
    }
}

impl Lab {
    /// Answers inside `f` are computed once.
    pub fn at_rest<T>(&self, f: impl FnOnce(&Lab) -> T) -> T {
        self.hold();
        let r = f(self);
        self.release();
        r
    }

    pub(crate) fn hold(&self) {
        self.memo.lock().unwrap().keep += 1;
    }

    pub(crate) fn release(&self) {
        let mut m = self.memo.lock().unwrap();
        m.keep -= 1;
        if m.keep == 0 {
            *m = Memo::default();
        }
    }

    // ---- spanning tree ----

    pub fn tree(&self, vlan: u16) -> Arc<Tree> {
        if let Some(t) = self.memo.lock().unwrap().trees.get(&vlan) {
            return t.clone();
        }
        let t = Arc::new(self.grow(vlan));
        let mut m = self.memo.lock().unwrap();
        if m.keep > 0 {
            m.trees.insert(vlan, t.clone());
        }
        t
    }

    pub fn blocked(&self, d: usize, i: usize, vlan: u16) -> bool {
        self.devices[d].kind.switches() && self.tree(vlan).role.get(&(d, self.face(d, i))) == Some(&Role::Alternate)
    }

    /// What a bridge is known by: the lowest one becomes the root.
    pub fn bridge_id(&self, d: usize, vlan: u16) -> (u32, Mac) {
        let v = &self.devices[d];
        let own = if v.vendor.many_trees() { vlan as u32 } else { 0 };
        (v.stp.prio(vlan) as u32 + own, v.base_mac())
    }

    pub fn port_id(&self, d: usize, i: usize) -> (u16, usize) {
        (self.devices[d].ifaces[i].stp_prio.unwrap_or(128), i + 1)
    }

    fn grow(&self, vlan: u16) -> Tree {
        let n = self.devices.len();
        // Switches joined by cables, whatever the VLAN. Without a Cisco switch one tree serves every VLAN.
        let joined = |d: usize, i: usize| -> Option<(usize, usize)> {
            let (e, j, _) = self.devices[d].ifaces[i].peer.filter(|_| self.face(d, i) == i)?;
            (self.devices[d].is_switchport(i) && self.devices[e].is_switchport(j) && self.up(d, i)).then_some((e, j))
        };
        let mut group: Vec<Option<usize>> = vec![None; n];
        let mut single: Vec<bool> = vec![];
        for s in (0..n).filter(|&s| self.devices[s].kind.switches() && self.devices[s].on) {
            if group[s].is_some() {
                continue;
            }
            let g = single.len();
            single.push(true);
            group[s] = Some(g);
            let mut todo = vec![s];
            while let Some(d) = todo.pop() {
                single[g] &= !self.devices[d].vendor.many_trees();
                for (e, _) in (0..self.devices[d].ports).filter_map(|i| joined(d, i)) {
                    if group[e].is_none() {
                        group[e] = Some(g);
                        todo.push(e);
                    }
                }
            }
        }
        let one = |d: usize| group[d].is_some_and(|g| single[g]);
        let part = |d: usize| group[d].is_some() && !self.devices[d].stp.off.has(vlan) && (one(d) || self.devices[d].vlans.contains_key(&vlan));
        let mut t = Tree::default();
        let mut links: Vec<((usize, usize), (usize, usize))> = vec![];
        for d in (0..n).filter(|&d| part(d)) {
            t.root.insert(d, (d, 0, None));
            for i in (0..self.devices[d].ports).filter(|&i| self.devices[d].is_switchport(i) && self.up(d, i) && self.face(d, i) == i) {
                if one(d) || self.carries(d, i, vlan) {
                    t.role.insert((d, i), Role::Designated);
                    if let Some((e, j)) = joined(d, i).filter(|x| part(x.0) && (one(d) || self.carries(x.0, x.1, vlan))) {
                        links.push(((d, i), (e, j)));
                    }
                }
            }
        }
        // Every switch believes in the best root it hears of, until nobody learns anything new.
        let id = |d: usize| self.bridge_id(d, vlan);
        loop {
            let mut change = false;
            for &((d, i), (e, j)) in &links {
                // d hears e.
                let (root, cost, _) = t.root[&e];
                let offer = (id(root), cost + stp_cost(&self.devices[d], i), id(e), self.port_id(e, j), self.port_id(d, i));
                let (mine, have, port) = t.root[&d];
                if root == d {
                    continue;
                }
                let now = match port {
                    None => (id(mine), have, (0, Mac::BROADCAST), (0, 0), (0, 0)),
                    Some(p) => {
                        let (x, y, _) = self.devices[d].ifaces[p].peer.unwrap();
                        (id(mine), have, id(x), self.port_id(x, y), self.port_id(d, p))
                    }
                };
                if (offer.0, offer.1) < (now.0, now.1) || port.is_some() && offer < now {
                    t.root.insert(d, (root, offer.1, Some(i)));
                    change = true;
                }
            }
            if !change {
                break;
            }
        }
        for &((d, i), (e, j)) in &links {
            let (root, cost, port) = t.root[&d];
            let role = if port == Some(i) {
                Role::Root
            } else if (id(root), cost, id(d), self.port_id(d, i)) < (id(t.root[&e].0), t.root[&e].1, id(e), self.port_id(e, j)) {
                Role::Designated
            } else {
                Role::Alternate
            };
            t.role.insert((d, i), role);
        }
        t
    }

    // ---- who shares a network ----

    /// Layer 3 interfaces a broadcast from this one reaches.
    pub fn segment(&self, d: usize, i: usize) -> Vec<(usize, usize)> {
        let mut out = vec![];
        let mut seen: BTreeSet<(usize, u16)> = BTreeSet::new();
        // Arriving frames: device, port, tag. Visits: device, VLAN, port it came in by.
        let mut wire: Vec<(usize, usize, Option<u16>)> = vec![];
        let mut inside: Vec<(usize, u16, Option<usize>)> = vec![];
        let send = |wire: &mut Vec<_>, d: usize, p: usize, tag: Option<u16>| {
            if let Some((e, j, _)) = self.devices[d].ifaces[p].peer.filter(|_| self.up(d, p)) {
                wire.push((e, j, tag));
            }
        };
        let f = &self.devices[d].ifaces[i];
        match f.kind {
            PortKind::Physical => send(&mut wire, d, i, None),
            PortKind::Sub { parent } => {
                if let Some((v, native)) = f.tag {
                    send(&mut wire, d, parent, (!native).then_some(v));
                }
            }
            PortKind::Svi(v) => inside.push((d, v, None)),
            PortKind::Lag(_) => {
                let k = self.face(d, i);
                if k != i {
                    send(&mut wire, d, k, None);
                }
            }
            PortKind::Loopback => {}
            PortKind::Tunnel(_) if self.fixed.is_some() => out.extend(self.fixed.as_ref().and_then(|f| f.get(&(d, i)).copied().flatten())),
            PortKind::Tunnel(_) => out.extend(self.tunnels().get(&(d, i)).filter(|s| s.works && s.up).and_then(|s| s.peer).filter(|p| self.up(p.0, p.1))),
        }
        loop {
            if let Some((d, vlan, from)) = inside.pop() {
                if !seen.insert((d, vlan)) {
                    continue;
                }
                let dev = &self.devices[d];
                if let Some(s) = dev.svi(vlan).filter(|&s| self.up(d, s)) {
                    out.push((d, s));
                }
                for p in (0..dev.ports).filter(|&p| Some(p) != from && dev.is_switchport(p) && self.face(d, p) == p && self.carries(d, p, vlan) && !self.blocked(d, p, vlan)) {
                    send(&mut wire, d, p, self.sends_tagged(d, p, vlan).then_some(vlan));
                }
            } else if let Some((d, p, tag)) = wire.pop() {
                let dev = &self.devices[d];
                if dev.is_switchport(p) {
                    let own = self.untagged_vlan(d, p);
                    let vlan = tag.unwrap_or(own);
                    if self.carries(d, p, vlan) && dev.vlans.contains_key(&vlan) && !self.blocked(d, p, vlan) {
                        inside.push((d, vlan, Some(p)));
                    }
                    continue;
                }
                let p = self.lag_of(d, p).unwrap_or(p);
                let sub = (0..dev.ifaces.len()).find(|&s| {
                    let f = &dev.ifaces[s];
                    f.kind == PortKind::Sub { parent: p } && f.tag.is_some_and(|(v, native)| tag == Some(v) || (native && tag.is_none()))
                });
                if let Some(l3) = sub.or(tag.is_none().then_some(p)).filter(|&l3| self.up(d, l3)) {
                    out.push((d, l3));
                }
            } else {
                break;
            }
        }
        out.retain(|x| *x != (d, i));
        out
    }

    // ---- OSPF ----

    pub fn ospf(&self) -> Arc<OspfState> {
        if let Some(o) = &self.memo.lock().unwrap().ospf {
            return o.clone();
        }
        let o = Arc::new(self.at_rest(|l| if l.devices.iter().any(|d| d.ospf.as_ref().is_some_and(|o| !o.share.is_empty())) { l.converge(Some(&l.igp())) } else { l.converge(None) }));
        let mut m = self.memo.lock().unwrap();
        if m.keep > 0 {
            m.ospf = Some(o.clone());
        }
        o
    }

    /// The area of an interface, also when it is down.
    pub fn ospf_area(&self, d: usize, i: usize) -> Option<u32> {
        area_of(&self.devices[d], i)
    }

    pub fn ospf_id(&self, d: usize) -> Option<Ip> {
        let dev = &self.devices[d];
        let best = |loops: bool| {
            (0..dev.ifaces.len())
                .filter(|&i| (dev.ifaces[i].kind == PortKind::Loopback) == loops && self.up(d, i))
                .flat_map(|i| dev.ifaces[i].ips.iter().map(|n| n.ip))
                .max()
        };
        dev.ospf.as_ref()?.id.or_else(|| best(true)).or_else(|| best(false))
    }

    pub(crate) fn converge(&self, all: Option<&crate::igp::State>) -> OspfState {
        let mut s = OspfState::default();
        for (d, dev) in self.devices.iter().enumerate() {
            if dev.on && dev.ospf.is_some() && dev.routes_packets() {
                let Some(id) = self.ospf_id(d) else { continue };
                s.ids.insert(d, id);
                for i in (0..dev.ifaces.len()).filter(|&i| self.up(d, i)) {
                    if let Some(a) = self.ospf_area(d, i) {
                        s.active.insert((d, i), a);
                    }
                }
            }
        }
        self.meet(&mut s);
        self.find_ways(&mut s, all);
        s
    }

    fn meet(&self, s: &mut OspfState) {
        let first = |d: usize, i: usize| self.devices[d].ifaces[i].ips[0];
        for (&(d, i), &area) in &s.active {
            let me = first(d, i);
            if self.devices[d].ifaces[i].kind == PortKind::Loopback {
                continue;
            }
            let mut near = vec![];
            for (e, j) in self.segment(d, i) {
                let Some(&other) = s.active.get(&(e, j)) else { continue };
                let you = first(e, j);
                let name = &self.devices[e].name;
                let why = if passive(&self.devices[d], i) || passive(&self.devices[e], j) {
                    let quiet = if passive(&self.devices[d], i) { &self.devices[d].name } else { name };
                    format!("no neighbour {name}: {quiet} is silent here (passive interface)")
                } else if other != area {
                    format!("no neighbour {name}: area {area} here, area {other} there")
                } else if (me.network(), me.len) != (you.network(), you.len) {
                    format!("no neighbour {name}: {me} here and {you} there are not the same network")
                } else if s.ids[&d] == s.ids[&e] {
                    format!("no neighbour {name}: both have the router ID {}", s.ids[&d])
                } else {
                    near.push(Neighbor { iface: i, dev: e, ip: you.ip, id: s.ids[&e], area, state: "" });
                    continue;
                };
                s.problems.entry(d).or_default().push((i, why));
            }
            // Designated router: the highest priority, then the highest router ID; all are taken to start together.
            let rank = |d: usize, i: usize, id: Ip| (self.devices[d].ifaces[i].ospf_prio.unwrap_or(1), id);
            let of = |n: &Neighbor| {
                let j = s.active.keys().find(|k| k.0 == n.dev && self.devices[k.0].ifaces[k.1].ips[0].ip == n.ip).unwrap().1;
                rank(n.dev, j, n.id)
            };
            let mut ranks: Vec<(u8, Ip)> = near.iter().map(of).chain([rank(d, i, s.ids[&d])]).filter(|r| r.0 > 0).collect();
            ranks.sort();
            let word = |r: (u8, Ip)| match Some(&r) {
                r if r == ranks.last() => "DR",
                r if ranks.len() > 1 && r == ranks.get(ranks.len() - 2) => "BDR",
                _ => "DROTHER",
            };
            s.roles.insert((d, i), word(rank(d, i, s.ids[&d])));
            if ranks.is_empty() && !near.is_empty() {
                s.problems.entry(d).or_default().push((i, "no neighbours: every router has priority 0 here, so there is no designated router".into()));
                continue;
            }
            let states: Vec<&'static str> = near.iter().map(|n| word(of(n))).collect();
            for (n, st) in near.iter_mut().zip(states) {
                n.state = st;
            }
            s.neighbors.entry(d).or_default().extend(near);
        }
    }

    fn find_ways(&self, s: &mut OspfState, all: Option<&crate::igp::State>) {
        let none = BTreeSet::new();
        let areas = |d: usize| -> BTreeSet<u32> { s.active.iter().filter(|(k, _)| k.0 == d).map(|(_, a)| *a).collect() };
        let abr = |d: usize| areas(d).len() > 1 && areas(d).contains(&0);
        // Distances and next hops from every router to every other one of an area.
        let mut dist: BTreeMap<(u32, usize), BTreeMap<usize, Way>> = BTreeMap::new();
        for &d in s.ids.keys() {
            for a in areas(d) {
                let mut w: BTreeMap<usize, Way> = BTreeMap::from([(d, Way { cost: 0, hops: none.clone() })]);
                let mut todo = vec![d];
                while let Some(x) = todo.pop() {
                    let from = w[&x].clone();
                    for n in s.neighbors.get(&x).into_iter().flatten().filter(|n| n.area == a && n.dev != d) {
                        let hops = if x == d { BTreeSet::from([(n.iface, n.ip)]) } else { from.hops.clone() };
                        if better(&mut w, n.dev, from.cost + ospf_cost(&self.devices[x], n.iface), &hops) {
                            todo.push(n.dev);
                        }
                    }
                }
                dist.insert((a, d), w);
            }
        }
        // Who brings in routes from outside, and what: network, cost, and whether it is the default.
        let mut outside: Vec<(usize, Net, u32)> = vec![];
        let given = self.given_default();
        for &d in s.ids.keys() {
            let dev = &self.devices[d];
            let o = dev.ospf.as_ref().unwrap();
            let cost = match dev.vendor {
                Vendor::Cisco | Vendor::Arista | Vendor::Aruba | Vendor::Ruijie | Vendor::Dell | Vendor::Zte => 20,
                Vendor::Juniper => 0,
                _ => 1,
            };
            let works = |r: &Static| {
                r.distance < 255
                    && match &r.out {
                        Some(n) if n.eq_ignore_ascii_case("null0") || n.eq_ignore_ascii_case(dev.vendor.null()) => true,
                        Some(n) => dev.iface(n).is_some_and(|i| self.up(d, i)),
                        None => r.via.is_some_and(|v| (0..dev.ifaces.len()).any(|i| self.up(d, i) && dev.ifaces[i].ips.iter().any(|n| n.contains(v)))),
                    }
            };
            let any = Net::new(Ip::UNSPECIFIED, 0);
            // Where OSPF is believed more than BGP, the one who hears of another's way out takes that and keeps quiet himself.
            let shy = given.contains(&d) && !matches!(dev.vendor, Vendor::Cisco | Vendor::Aruba | Vendor::Ruijie | Vendor::Dell | Vendor::Zte | Vendor::Mikrotik | Vendor::Fortinet);
            let told = || outside.iter().any(|x| x.1 == any && dist.iter().any(|(k, w)| k.1 == d && w.contains_key(&x.0)));
            if o.default == Some(true) || o.default == Some(false) && (given.contains(&d) && !(shy && told()) || dev.routes.iter().any(|r| r.net == any && works(r))) {
                outside.push((d, any, 1));
            }
            if o.statics {
                outside.extend(dev.routes.iter().filter(|r| r.net != any && works(r)).map(|r| (d, r.net, cost)));
            }
            if let Some(igp) = all.filter(|_| !o.share.is_empty()) {
                for x in &o.share {
                    let l = self.known_to(d, *x, Some(&igp.routes), &Default::default());
                    outside.extend(l.into_iter().filter(|n| !s.active.keys().any(|k| k.0 == d && dev.ifaces[k.1].ips.iter().any(|y| (y.network(), y.len) == (n.ip, n.len)))).map(|n| (d, n, cost)));
                }
            }
            if o.connected {
                for i in (0..dev.ifaces.len()).filter(|&i| self.up(d, i) && !s.active.contains_key(&(d, i))) {
                    outside.extend(dev.ifaces[i].ips.iter().map(|n| (d, Net::new(n.network(), n.len), cost)));
                }
            }
        }
        // What lies inside an area, seen from each of its routers.
        let mut within: BTreeMap<(u32, usize), BTreeMap<Key, Way>> = BTreeMap::new();
        for ((a, d), w) in &dist {
            let mut m = BTreeMap::new();
            for (e, way) in w {
                for (&(_, i), _) in s.active.iter().filter(|(k, x)| k.0 == *e && *x == a) {
                    let dev = &self.devices[*e];
                    for n in &dev.ifaces[i].ips {
                        // A loopback is announced as a single address.
                        let net = if dev.ifaces[i].kind == PortKind::Loopback { Net::new(n.ip, 32) } else { Net::new(n.network(), n.len) };
                        better(&mut m, Key::Net(net), way.cost + ospf_cost(dev, i), &way.hops);
                    }
                }
                if outside.iter().any(|x| x.0 == *e) {
                    better(&mut m, Key::Router(*e), way.cost, &way.hops);
                }
            }
            within.insert((*a, *d), m);
        }
        // Between areas everything passes through area 0 and the routers at its edge.
        let mut across: BTreeMap<usize, BTreeMap<Key, Way>> = BTreeMap::new();
        for &r in s.ids.keys().filter(|&&r| areas(r).contains(&0)) {
            let mut m = BTreeMap::new();
            for (b, way) in dist[&(0, r)].iter().filter(|(b, _)| abr(**b) && **b != r) {
                for a in areas(*b).into_iter().filter(|a| *a != 0) {
                    for (k, x) in &within[&(a, *b)] {
                        better(&mut m, *k, way.cost + x.cost, &way.hops);
                    }
                }
            }
            across.insert(r, m);
        }
        for &r in s.ids.keys().filter(|&&r| !areas(r).contains(&0)) {
            let mut m = BTreeMap::new();
            for a in areas(r) {
                for (b, way) in dist[&(a, r)].iter().filter(|(b, _)| abr(**b)) {
                    let mut told: BTreeMap<Key, u32> = BTreeMap::new();
                    let known = areas(*b).into_iter().filter(|x| *x != a).flat_map(|x| within[&(x, *b)].iter()).chain(across[b].iter());
                    for (k, x) in known {
                        let c = told.entry(*k).or_insert(x.cost);
                        *c = (*c).min(x.cost);
                    }
                    for (k, c) in told {
                        better(&mut m, k, way.cost + c, &way.hops);
                    }
                }
            }
            across.insert(r, m);
        }
        for &d in s.ids.keys() {
            let dev = &self.devices[d];
            let mut inner: BTreeMap<Key, Way> = BTreeMap::new();
            for a in areas(d) {
                for (k, w) in &within[&(a, d)] {
                    better(&mut inner, *k, w.cost, &w.hops);
                }
            }
            let mut out = vec![];
            let mut add = |net: Net, w: &Way, cost: u32, sub: &'static str, distance: u8| {
                for (i, via) in &w.hops {
                    out.push(Route {
                        code: 'O',
                        sub,
                        net,
                        distance,
                        metric: cost,
                        via: Some(*via),
                        out: Some(dev.ifaces[*i].name.clone()),
                        hop: Some((*i, Some(*via))),
                    });
                }
            };
            let (near, far) = match dev.vendor {
                Vendor::Cisco | Vendor::Arista | Vendor::Aruba | Vendor::Ruijie | Vendor::Dell | Vendor::Zte | Vendor::Mikrotik | Vendor::Fortinet => (110, 110),
                _ => (10, 150),
            };
            for (k, w) in &inner {
                if let Key::Net(n) = k {
                    add(*n, w, w.cost, "", near);
                }
            }
            for (k, w) in across.get(&d).into_iter().flatten().filter(|(k, _)| !inner.contains_key(k)) {
                if let Key::Net(n) = k {
                    add(*n, w, w.cost, "IA", near);
                }
            }
            let mut ext: BTreeMap<Net, (u32, Way)> = BTreeMap::new();
            for (asbr, net, cost) in outside.iter().filter(|x| x.0 != d) {
                let key = Key::Router(*asbr);
                let Some(w) = inner.get(&key).or_else(|| across.get(&d).and_then(|m| m.get(&key))) else { continue };
                let known = |k: &Key| *k == Key::Net(*net);
                if inner.keys().any(known) || across.get(&d).is_some_and(|m| m.keys().any(known)) {
                    continue;
                }
                match ext.get_mut(net) {
                    Some((c, old)) if (*c, old.cost) < (*cost, w.cost) => {}
                    Some((c, old)) if (*c, old.cost) == (*cost, w.cost) => old.hops.extend(w.hops.iter().copied()),
                    _ => {
                        ext.insert(*net, (*cost, w.clone()));
                    }
                }
            }
            for (net, (cost, w)) in &ext {
                add(*net, w, *cost, "E2", far);
            }
            s.routes.insert(d, out);
        }
    }
}
