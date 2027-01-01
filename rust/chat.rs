//! What devices say to each other: OSPF from the first hello to the full neighbour, the BPDUs of the spanning
//! tree, and DHCP. Every message is a real packet on the wire. The settled state decides how the talk ends.
use crate::model::*;
use crate::net::*;
use crate::proto::*;
use std::collections::{BTreeMap, BTreeSet};

/// A message of a protocol, as it stands in the packet.
#[derive(Clone, Debug, PartialEq)]
pub struct Said {
    pub proto: &'static str,
    pub src: Ip,
    pub dst: Ip,
    pub text: String,
    pub body: Vec<u8>,
}

const ALL_ROUTERS: Ip = Ip::new(224, 0, 0, 5);
const DESIGNATED: Ip = Ip::new(224, 0, 0, 6);
/// So many messages are enough for one look.
const ENOUGH: usize = 1500;

fn group_mac(ip: Ip) -> Mac {
    Mac(0x0100_5e00_0000 | u32::from(ip) as u64 & 0x7f_ffff)
}
fn mask(len: u8) -> Ip {
    Net::new(Ip::UNSPECIFIED, len).mask()
}

// ---- OSPF ----

/// A piece of the map of an area.
#[derive(Clone, PartialEq, Debug)]
struct Lsa {
    kind: u8,
    id: Ip,
    by: Ip,
    body: Vec<u8>,
}
type Key = (u8, Ip, Ip);

impl Lsa {
    fn key(&self) -> Key {
        (self.kind, self.id, self.by)
    }
    fn header(&self) -> Vec<u8> {
        self.bytes()[..20].to_vec()
    }
    fn bytes(&self) -> Vec<u8> {
        let mut b = vec![0, 1, 2, self.kind];
        b.extend(self.id.octets());
        b.extend(self.by.octets());
        b.extend(0x8000_0001u32.to_be_bytes());
        b.extend([0, 0]);
        b.extend((20 + self.body.len() as u16).to_be_bytes());
        b.extend(&self.body);
        // Fletcher's checksum over everything but the age.
        let (mut c0, mut c1) = (0i64, 0i64);
        for x in &b[2..] {
            c0 = (c0 + *x as i64) % 255;
            c1 = (c1 + c0) % 255;
        }
        let left = (b.len() - 2 - 15) as i64;
        let x = (left * c0 - c1).rem_euclid(255);
        let y = (510 - c0 - x).rem_euclid(255);
        b[16] = if x == 0 { 255 } else { x as u8 };
        b[17] = if y == 0 { 255 } else { y as u8 };
        b
    }
    fn name(&self) -> String {
        match self.kind {
            1 => format!("Router {}", self.by),
            2 => format!("Network {}", self.id),
            3 => format!("Summary {}", self.id),
            4 => format!("ASBR {}", self.id),
            _ => format!("External {}", self.id),
        }
    }
}

fn ospf_packet(kind: u8, id: Ip, area: u32, body: &[u8]) -> Vec<u8> {
    let mut b = vec![2, kind];
    b.extend((24 + body.len() as u16).to_be_bytes());
    b.extend(id.octets());
    b.extend(area.to_be_bytes());
    b.extend([0; 12]);
    b.extend(body);
    let sum = checksum(&[&b[..16], &b[24..]].concat());
    b[12..14].copy_from_slice(&sum.to_be_bytes());
    b
}

fn names(l: &[Lsa]) -> String {
    let mut t = l.iter().take(4).map(Lsa::name).collect::<Vec<_>>().join(", ");
    if l.len() > 4 {
        t += &format!(" +{}", l.len() - 4);
    }
    t
}

struct Map<'a> {
    st: &'a OspfState,
    /// What a router knows of an area.
    known: BTreeMap<(usize, u32), BTreeMap<Key, Lsa>>,
    /// Neighbours that are full by now: router and interface.
    full: BTreeSet<((usize, usize), (usize, usize))>,
    from: usize,
}

impl Lab {
    fn count_sent(&self, from: usize) -> usize {
        (self.next_seq as usize).saturating_sub(from)
    }

    fn say(&mut self, d: usize, i: usize, mac: Mac, s: Said) {
        self.l2_out(d, i, mac, Payload::Say(Box::new(s)));
    }

    fn ospf_say(&mut self, d: usize, i: usize, to: Result<(usize, usize), Ip>, st: &OspfState, kind: u8, body: Vec<u8>, text: String) {
        let ip = |l: &Lab, k: (usize, usize)| l.devices[k.0].ifaces[k.1].ips[0].ip;
        let (dst, mac) = match to {
            Ok(k) => (ip(self, k), self.devices[k.0].ifaces[k.1].mac),
            Err(g) => (g, group_mac(g)),
        };
        let area = st.active.get(&(d, i)).copied().unwrap_or(0);
        let body = ospf_packet(kind, st.ids[&d], area, &body);
        let src = ip(self, (d, i));
        self.say(d, i, mac, Said { proto: "ospf", src, dst, text, body });
    }

    fn hello(&mut self, st: &OspfState, d: usize, i: usize, seen: bool) {
        let near: Vec<&Neighbor> = st.neighbors.get(&d).into_iter().flatten().filter(|n| seen && n.iface == i).collect();
        let me = self.devices[d].ifaces[i].ips[0];
        let who = |w: &str| if st.roles.get(&(d, i)) == Some(&w) { Some(me.ip) } else { near.iter().find(|n| n.state == w).map(|n| n.ip) };
        let mut b = me.mask().octets().to_vec();
        b.extend([0, 10, 2, self.devices[d].ifaces[i].ospf_prio.unwrap_or(1)]);
        b.extend(40u32.to_be_bytes());
        for w in ["DR", "BDR"] {
            b.extend(who(w).filter(|_| seen).unwrap_or(Ip::UNSPECIFIED).octets());
        }
        near.iter().for_each(|n| b.extend(n.id.octets()));
        let text = if near.is_empty() { "OSPF hello: is anybody there?".into() } else { format!("OSPF hello: I hear {}", near.iter().map(|n| n.id.to_string()).collect::<Vec<_>>().join(", ")) };
        self.ospf_say(d, i, Err(ALL_ROUTERS), st, 1, b, text);
    }

    /// The interface at the other end of a neighbourship.
    fn seat(&self, st: &OspfState, n: &Neighbor) -> (usize, usize) {
        *st.active.keys().find(|k| k.0 == n.dev && self.devices[k.0].ifaces[k.1].ips[0].ip == n.ip).unwrap()
    }

    /// Hellos of all routers, or of the one that was asked for.
    pub fn say_hello(&mut self, only: Option<usize>, seen: bool) {
        let st = self.ospf();
        let who: Vec<(usize, usize)> = st.active.keys().copied().filter(|&(d, i)| !passive(&self.devices[d], i) && self.up(d, i) && only.is_none_or(|o| o == d || st.neighbors.get(&d).into_iter().flatten().any(|n| n.dev == o))).collect();
        for (d, i) in who {
            self.hello(&st, d, i, seen);
        }
        self.settle();
    }

    /// OSPF from nothing to the finished map. `only`: a router and its neighbours.
    pub fn talk_ospf(&mut self, only: Option<usize>) {
        self.hold();
        let st = self.ospf();
        let from = self.next_seq as usize;
        self.say_hello(only, false);
        for (d, list) in &st.problems {
            for (i, why) in list.iter().filter(|_| only.is_none_or(|o| o == *d)) {
                self.log(*d, Some(*i), "drop", why.clone(), None);
            }
        }
        self.advance(10_000_000);
        self.say_hello(only, true);
        for (k, r) in &st.roles {
            let near = st.neighbors.get(&k.0).into_iter().flatten().filter(|n| n.iface == k.1).count();
            if near > 0 && *r != "DROTHER" && only.is_none_or(|o| o == k.0 || st.neighbors[&k.0].iter().any(|n| n.dev == o)) {
                let what = if *r == "DR" { "is the designated router (DR) here: it speaks for this network" } else { "is the backup (BDR): it takes over when the DR fails" };
                self.log(k.0, Some(k.1), "ospf", what.into(), None);
            }
        }
        let mut m = Map { st: &st, known: BTreeMap::new(), full: BTreeSet::new(), from };
        self.start_map(&mut m);
        // Pairs that become full: with the DR or the BDR. The higher router ID leads.
        let mut pairs: Vec<((usize, usize), (usize, usize))> = vec![];
        for (&d, list) in &st.neighbors {
            for n in list {
                let (a, b) = ((d, n.iface), self.seat(&st, n));
                let near = |k: &(usize, usize)| matches!(st.roles.get(k), Some(&"DR" | &"BDR"));
                if st.ids[&a.0] > st.ids[&b.0] && (near(&a) || near(&b)) && only.is_none_or(|o| o == a.0 || o == b.0) {
                    pairs.push((a, b));
                }
            }
        }
        // First where a DR is one of the two.
        pairs.sort_by_key(|(a, b)| (st.roles.get(a) != Some(&"DR") && st.roles.get(b) != Some(&"DR"), *a, *b));
        self.advance(1_000_000);
        for (a, b) in pairs {
            if self.count_sent(from) > ENOUGH {
                self.log(a.0, Some(a.1), "ospf", "and so on with the other neighbours".into(), None);
                break;
            }
            self.exchange(&mut m, a, b);
        }
        if only.is_none() {
            self.border(&mut m);
        }
        let done: BTreeSet<usize> = m.full.iter().map(|x| x.0 .0).collect();
        for d in done.into_iter().filter(|d| only.is_none_or(|o| o == *d)) {
            let n = st.routes.get(&d).map(|r| r.len()).unwrap_or(0);
            self.log(d, None, "ospf", format!("has the whole map, works out the shortest ways; networks found: {n}"), None);
        }
        self.release();
    }

    /// Every router describes itself, and what it brings from outside.
    fn start_map(&self, m: &mut Map) {
        let st = m.st;
        for (&d, &id) in &st.ids {
            let mut areas: Vec<u32> = st.active.iter().filter(|a| a.0 .0 == d).map(|a| *a.1).collect();
            areas.sort();
            areas.dedup();
            let o = self.devices[d].ospf.as_ref();
            let outside: Vec<Net> = {
                let mut v = vec![];
                if o.is_some_and(|o| o.statics) {
                    v.extend(self.devices[d].routes.iter().map(|r| r.net).filter(|n| n.len > 0));
                }
                if o.is_some_and(|o| o.connected) {
                    let own = |i: usize| st.active.contains_key(&(d, i));
                    v.extend((0..self.devices[d].ifaces.len()).filter(|i| !own(*i) && self.up(d, *i)).flat_map(|i| self.devices[d].ifaces[i].ips.clone()).map(|n| Net::new(n.network(), n.len)));
                }
                if o.is_some_and(|o| o.default == Some(true) || o.default == Some(false) && self.devices[d].routes.iter().any(|r| r.net.len == 0)) {
                    v.push(Net::new(Ip::UNSPECIFIED, 0));
                }
                v.sort();
                v.dedup();
                v
            };
            for &a in &areas {
                let mut links = vec![];
                for (&(_, i), _) in st.active.iter().filter(|x| x.0 .0 == d && *x.1 == a) {
                    let me = self.devices[d].ifaces[i].ips[0];
                    let near: Vec<&Neighbor> = st.neighbors.get(&d).into_iter().flatten().filter(|n| n.iface == i).collect();
                    let dr = if st.roles.get(&(d, i)) == Some(&"DR") { Some(me.ip) } else { near.iter().find(|n| n.state == "DR").map(|n| n.ip) };
                    let loopback = self.devices[d].ifaces[i].kind == PortKind::Loopback;
                    let (x, y, kind) = match dr.filter(|_| !near.is_empty()) {
                        Some(dr) => (dr, me.ip, 2),
                        None if loopback => (me.ip, mask(32), 3),
                        None => (me.network(), me.mask(), 3),
                    };
                    links.push((x, y, kind, ospf_cost(&self.devices[d], i) as u16));
                }
                let mut b = vec![(areas.len() > 1) as u8 | if outside.is_empty() { 0 } else { 2 }, 0];
                b.extend((links.len() as u16).to_be_bytes());
                for (x, y, k, c) in links {
                    b.extend(x.octets());
                    b.extend(y.octets());
                    b.extend([k, 0]);
                    b.extend(c.to_be_bytes());
                }
                let mine = m.known.entry((d, a)).or_default();
                let l = Lsa { kind: 1, id, by: id, body: b };
                mine.insert(l.key(), l);
                for n in &outside {
                    let mut b = n.mask().octets().to_vec();
                    b.extend([0x80, 0, 0, 20]);
                    b.extend([0; 8]);
                    let l = Lsa { kind: 5, id: n.ip, by: id, body: b };
                    mine.insert(l.key(), l);
                }
            }
        }
    }

    fn update(&mut self, m: &Map, d: usize, i: usize, to: Result<(usize, usize), Ip>, l: &[Lsa]) {
        let mut b = (l.len() as u32).to_be_bytes().to_vec();
        l.iter().for_each(|x| b.extend(x.bytes()));
        self.ospf_say(d, i, to, m.st, 4, b, format!("OSPF update: {}", names(l)));
        self.settle();
    }

    fn confirm(&mut self, m: &Map, d: usize, i: usize, to: Result<(usize, usize), Ip>, l: &[Lsa]) {
        let b = l.iter().flat_map(|x| x.header()).collect();
        self.ospf_say(d, i, to, m.st, 5, b, format!("OSPF acknowledge: {} received", l.len()));
        self.settle();
    }

    /// Two neighbours compare their maps; each asks for what it lacks.
    fn exchange(&mut self, m: &mut Map, a: (usize, usize), b: (usize, usize)) {
        let area = m.st.active[&a];
        let dbd = |flags: u8, seq: u32, l: &[Lsa]| -> Vec<u8> {
            let mut x = 1500u16.to_be_bytes().to_vec();
            x.extend([2, flags]);
            x.extend(seq.to_be_bytes());
            l.iter().for_each(|l| x.extend(l.header()));
            x
        };
        let have = |m: &Map, d: usize| -> Vec<Lsa> { m.known.get(&(d, area)).map(|k| k.values().cloned().collect()).unwrap_or_default() };
        let st = m.st;
        let seq = 4096 + a.0 as u32 * 16;
        // ExStart: who leads?
        self.ospf_say(b.0, b.1, Ok(a), st, 2, dbd(7, 4096 + b.0 as u32, &[]), "OSPF database: shall I lead?".into());
        self.settle();
        self.ospf_say(a.0, a.1, Ok(b), st, 2, dbd(7, seq, &[]), "OSPF database: I lead, my router ID is higher".into());
        self.settle();
        // Exchange: the tables of contents.
        let (la, lb) = (have(m, a.0), have(m, b.0));
        self.ospf_say(b.0, b.1, Ok(a), st, 2, dbd(0, seq, &lb), format!("OSPF database: I know {}", names(&lb)));
        self.settle();
        self.ospf_say(a.0, a.1, Ok(b), st, 2, dbd(1, seq + 1, &la), format!("OSPF database: I know {}", names(&la)));
        self.settle();
        self.ospf_say(b.0, b.1, Ok(a), st, 2, dbd(0, seq + 1, &[]), "OSPF database: seen".into());
        self.settle();
        // Loading: what is missing is asked for.
        let missing = |x: &[Lsa], y: &[Lsa]| -> Vec<Lsa> { x.iter().filter(|l| !y.iter().any(|o| o.key() == l.key())).cloned().collect() };
        let mut news = vec![];
        for (who, other, lacks) in [(a, b, missing(&lb, &la)), (b, a, missing(&la, &lb))] {
            if lacks.is_empty() {
                continue;
            }
            let body = lacks.iter().flat_map(|l| [&(l.kind as u32).to_be_bytes()[..], &l.id.octets(), &l.by.octets()].concat()).collect();
            self.ospf_say(who.0, who.1, Ok(other), st, 3, body, format!("OSPF request: tell me about {}", names(&lacks)));
            self.settle();
            self.update(m, other.0, other.1, Ok(who), &lacks);
            self.confirm(m, who.0, who.1, Ok(other), &lacks);
            news.push((who, lacks));
        }
        m.full.insert((a, b));
        m.full.insert((b, a));
        self.log(a.0, Some(a.1), "ospf", format!("and {} are full neighbours: both have the same map", self.devices[b.0].name), None);
        for (who, l) in news {
            l.iter().for_each(|x| drop(m.known.entry((who.0, area)).or_default().insert(x.key(), x.clone())));
            self.flood(m, who.0, Some(who.1), area, l);
        }
        // With its first full neighbour the DR describes the network.
        for k in [a, b] {
            if m.st.roles.get(&k) == Some(&"DR") {
                let me = self.devices[k.0].ifaces[k.1].ips[0];
                let mut body = me.mask().octets().to_vec();
                body.extend(m.st.ids[&k.0].octets());
                let there: BTreeSet<usize> = m.full.iter().filter(|x| x.0 == k).map(|x| x.1 .0).collect();
                there.iter().for_each(|d| body.extend(m.st.ids[d].octets()));
                let l = Lsa { kind: 2, id: me.ip, by: m.st.ids[&k.0], body };
                m.known.entry((k.0, area)).or_default().insert(l.key(), l.clone());
                self.flood(m, k.0, None, area, vec![l]);
            }
        }
    }

    /// News go to every full neighbour, but not back where they came from.
    fn flood(&mut self, m: &mut Map, d: usize, came: Option<usize>, area: u32, l: Vec<Lsa>) {
        let mut todo = std::collections::VecDeque::from([(d, came, l)]);
        while let Some((d, came, l)) = todo.pop_front() {
            if self.count_sent(m.from) > ENOUGH {
                return;
            }
            let outs: BTreeSet<usize> = m.full.iter().filter(|x| x.0 .0 == d && Some(x.0 .1) != came && m.st.active.get(&x.0) == Some(&area)).map(|x| x.0 .1).collect();
            // The DR passes news of one neighbour on to the others of the same network.
            let again = came.filter(|i| m.st.roles.get(&(d, *i)) == Some(&"DR"));
            for i in outs.into_iter().chain(again) {
                let near: Vec<(usize, usize)> = m.full.iter().filter(|x| x.0 == (d, i)).map(|x| x.1).collect();
                let new: Vec<Lsa> = l.iter().filter(|x| near.iter().any(|n| m.known.get(&(n.0, area)).and_then(|k| k.get(&x.key())) != Some(x))).cloned().collect();
                if new.is_empty() {
                    continue;
                }
                let dr = matches!(m.st.roles.get(&(d, i)), Some(&"DR" | &"BDR"));
                self.update(m, d, i, Err(if dr { ALL_ROUTERS } else { DESIGNATED }), &new);
                for n in near {
                    let lacks: Vec<Lsa> = new.iter().filter(|x| m.known.get(&(n.0, area)).and_then(|k| k.get(&x.key())) != Some(x)).cloned().collect();
                    let hears = dr || matches!(m.st.roles.get(&n), Some(&"DR" | &"BDR"));
                    if lacks.is_empty() || !hears {
                        continue;
                    }
                    let dr = matches!(m.st.roles.get(&n), Some(&"DR" | &"BDR"));
                    self.confirm(m, n.0, n.1, Err(if dr { ALL_ROUTERS } else { DESIGNATED }), &lacks);
                    let k = m.known.entry((n.0, area)).or_default();
                    lacks.iter().for_each(|x| drop(k.insert(x.key(), x.clone())));
                    todo.push_back((n.0, Some(n.1), lacks));
                }
            }
        }
    }

    /// Routers in several areas tell each area about the others.
    fn border(&mut self, m: &mut Map) {
        let st = m.st;
        let mut areas: BTreeMap<usize, BTreeSet<u32>> = BTreeMap::new();
        st.active.iter().for_each(|(k, a)| {
            areas.entry(k.0).or_default().insert(*a);
        });
        let inside = |a: u32| -> BTreeSet<Net> { st.active.iter().filter(|x| *x.1 == a).map(|x| self.devices[x.0 .0].ifaces[x.0 .1].ips[0]).map(|n| Net::new(n.network(), n.len)).collect() };
        let own: BTreeMap<u32, BTreeSet<Net>> = areas.values().flatten().map(|a| (*a, inside(*a))).collect();
        let cost = |l: &Lab, d: usize, n: Net| -> u32 {
            st.routes.get(&d).into_iter().flatten().find(|r| r.net == n).map(|r| r.metric).unwrap_or_else(|| st.active.keys().find(|k| k.0 == d && l.devices[d].ifaces[k.1].ips[0].network() == n.ip).map(|k| ospf_cost(&l.devices[d], k.1)).unwrap_or(1))
        };
        for (&d, list) in areas.iter().filter(|a| a.1.len() > 1) {
            for &to in list {
                let mut nets: BTreeSet<Net> = list.iter().filter(|a| **a != to).flat_map(|a| own[a].clone()).collect();
                if to != 0 {
                    // The backbone also carries what lies behind other border routers.
                    nets.extend(st.routes.get(&d).into_iter().flatten().filter(|r| r.sub == "IA").map(|r| r.net));
                }
                let l: Vec<Lsa> = nets
                    .into_iter()
                    .filter(|n| !own[&to].contains(n))
                    .map(|n| {
                        let mut b = n.mask().octets().to_vec();
                        b.extend(cost(self, d, n).to_be_bytes());
                        Lsa { kind: 3, id: n.ip, by: st.ids[&d], body: b }
                    })
                    .collect();
                if l.is_empty() {
                    continue;
                }
                l.iter().for_each(|x| drop(m.known.entry((d, to)).or_default().insert(x.key(), x.clone())));
                self.log(d, None, "ospf", format!("stands between areas and tells area {to} about networks elsewhere: {}", l.len()), None);
                self.flood(m, d, None, to, l);
            }
        }
    }

    // ---- spanning tree ----

    fn bpdu(&mut self, d: usize, i: usize, vlan: u16, best: (usize, u32)) {
        let id = |l: &Lab, d: usize| {
            let (p, m) = l.bridge_id(d, vlan);
            [&(p as u16).to_be_bytes()[..], &m.0.to_be_bytes()[2..]].concat()
        };
        let old = self.devices[d].stp.mode == "stp" || self.devices[d].stp.mode == "pvst";
        let mut b = vec![0, 0, if old { 0 } else { 2 }, if old { 0 } else { 2 }, if old { 0 } else { 0x3c }];
        b.extend(id(self, best.0));
        b.extend(best.1.to_be_bytes());
        b.extend(id(self, d));
        let (p, n) = self.port_id(d, i);
        b.extend(((p & 0xf0) << 8 | n as u16 & 0xfff).to_be_bytes());
        b.extend([if best.0 == d { 0 } else { 1 }, 0, 20, 0, 2, 0, 15, 0]);
        if !old {
            b.push(0);
        }
        let cisco = self.devices[d].vendor == Vendor::Cisco && vlan != 1;
        if cisco {
            // The VLAN stands at the end.
            b.extend([0, 0, 0, 0, 2]);
            b.extend(vlan.to_be_bytes());
        }
        let me = self.devices[d].name.clone();
        let text = if best.0 == d { format!("BPDU: {me}: I am the root") } else { format!("BPDU: {} is the root, {} away from me", self.devices[best.0].name, best.1) };
        let mac = if cisco { Mac(0x0100_0ccc_cccd) } else { Mac(0x0180_c200_0000) };
        let tag = (cisco && self.sends_tagged(d, i, vlan)).then_some(vlan);
        let frame = Frame { src: self.devices[d].ifaces[i].mac, dst: mac, vlan: tag, hops: 0, payload: Payload::Say(Box::new(Said { proto: "stp", src: Ip::UNSPECIFIED, dst: Ip::UNSPECIFIED, text, body: b })) };
        self.emit(d, i, frame);
    }

    /// What the tree says all the time: only from the ports that lead away from the root.
    pub fn say_bpdu(&mut self, vlan: u16) {
        let t = self.tree(vlan);
        let ports: Vec<(usize, usize)> = t.role.iter().filter(|r| *r.1 == Role::Designated).map(|r| *r.0).collect::<BTreeSet<_>>().into_iter().collect();
        for (d, i) in ports {
            let (root, cost, _) = t.root[&d];
            self.bpdu(d, i, vlan, (root, cost));
        }
        self.settle();
    }

    /// The election of the root, round by round.
    pub fn talk_stp(&mut self, vlan: u16) {
        self.hold();
        let t = self.tree(vlan);
        let ports: BTreeSet<(usize, usize)> = t.role.keys().copied().collect();
        let mut best: BTreeMap<usize, (usize, u32)> = t.root.keys().map(|d| (*d, (*d, 0))).collect();
        let mut talk: BTreeSet<usize> = best.keys().copied().collect();
        let from = self.next_seq as usize;
        while !talk.is_empty() && self.count_sent(from) < ENOUGH * 4 {
            for &(d, i) in ports.iter().filter(|p| talk.contains(&p.0)) {
                self.bpdu(d, i, vlan, best[&d]);
            }
            self.settle();
            let before = best.clone();
            let mut next = BTreeSet::new();
            for &(d, i) in &ports {
                let Some((e, j, _)) = self.devices[d].ifaces[i].peer else { continue };
                if !ports.contains(&(e, j)) || !talk.contains(&e) {
                    continue;
                }
                let (root, cost) = before[&e];
                let offer = (root, cost + stp_cost(&self.devices[d], i));
                let key = |x: (usize, u32)| (self.bridge_id(x.0, vlan), x.1);
                if root != d && key(offer) < key(best[&d]) {
                    if best[&d].0 != root {
                        self.log(d, Some(i), "stp", format!("{} has the better bridge ID, it is the root for me now", self.devices[root].name), None);
                    }
                    best.insert(d, offer);
                    next.insert(d);
                }
            }
            talk = next;
            self.advance(20_000);
        }
        for (&d, &(root, cost, port)) in &t.root {
            if root == d {
                self.log(d, None, "stp", "is the root of the tree: all its ports stay open".into(), None);
            } else if let Some(p) = port {
                self.log(d, Some(p), "stp", format!("is the way to the root {} (cost {cost})", self.devices[root].name), None);
            }
        }
        let shut: BTreeSet<(usize, usize)> = t.role.iter().filter(|r| *r.1 == Role::Alternate).map(|r| *r.0).collect();
        for (d, i) in shut {
            self.log(d, Some(i), "stp", "stays closed, or there would be a loop; it opens when the other way fails".into(), None);
        }
        self.release();
    }
}

// ---- for Wireshark ----

pub(crate) fn checksum(b: &[u8]) -> u16 {
    let mut s: u32 = b.chunks(2).map(|c| (c[0] as u32) << 8 | *c.get(1).unwrap_or(&0) as u32).sum();
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn ip_header(src: Ip, dst: Ip, ttl: u8, proto: u8, len: usize) -> Vec<u8> {
    let mut h = vec![0x45, if proto == 89 { 0xc0 } else { 0 }];
    h.extend(((20 + len) as u16).to_be_bytes());
    h.extend([0, 0, 0, 0, ttl, proto, 0, 0]);
    h.extend(src.octets());
    h.extend(dst.octets());
    let sum = checksum(&h);
    h[10..12].copy_from_slice(&sum.to_be_bytes());
    h
}

fn udp(src: Ip, dst: Ip, from: u16, to: u16, body: &[u8]) -> Vec<u8> {
    let len = (8 + body.len()) as u16;
    let mut u = [from.to_be_bytes(), to.to_be_bytes(), len.to_be_bytes(), [0, 0]].concat();
    u.extend(body);
    let sum = checksum(&[&src.octets()[..], &dst.octets(), &[0, 17], &len.to_be_bytes(), &u].concat());
    u[6..8].copy_from_slice(&(if sum == 0 { 0xffff } else { sum }).to_be_bytes());
    u
}

fn dhcp_body(m: &crate::services::Dhcp, ip: &Packet) -> Vec<u8> {
    use crate::services::Say;
    let answer = matches!(m.say, Say::Offer | Say::Ack);
    let mut b = vec![if answer { 2 } else { 1 }, 1, 6, (m.relay != Ip::UNSPECIFIED) as u8];
    b.extend(m.id.to_be_bytes());
    b.extend([0, 0, 0x80, 0]);
    b.extend([0; 4]);
    b.extend(if answer { m.yours.ip } else { Ip::UNSPECIFIED }.octets());
    b.extend([0; 4]);
    b.extend(m.relay.octets());
    b.extend(&m.client.0.to_be_bytes()[2..]);
    b.extend([0; 10 + 64 + 128]);
    b.extend([99, 130, 83, 99, 53, 1, match m.say { Say::Discover => 1, Say::Offer => 2, Say::Request => 3, Say::Ack => 5 }]);
    if m.say != Say::Discover {
        b.extend([&[54, 4][..], &m.server.octets()].concat());
    }
    if m.say == Say::Request {
        b.extend([&[50, 4][..], &m.yours.ip.octets()].concat());
    }
    if answer {
        b.extend([&[51, 4][..], &86400u32.to_be_bytes(), &[1, 4], &m.yours.mask().octets()].concat());
        if let Some(g) = m.gateway {
            b.extend([&[3, 4][..], &g.octets()].concat());
        }
        if !m.dns.is_empty() {
            b.extend([6, 4 * m.dns.len() as u8]);
            m.dns.iter().for_each(|d| b.extend(d.octets()));
        }
    } else {
        b.extend([55, 3, 1, 3, 6]);
    }
    b.push(255);
    b.resize(b.len().max(ip.size as usize - 28), 0);
    b
}

fn icmp(kind: u8, code: u8, rest: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut b = vec![kind, code, 0, 0];
    b.extend(rest);
    b.extend(body);
    let sum = checksum(&b);
    b[2..4].copy_from_slice(&sum.to_be_bytes());
    b
}

fn packet(p: &Packet) -> Vec<u8> {
    let two = |a: u16, b: u16| [a.to_be_bytes(), b.to_be_bytes()].concat().try_into().unwrap();
    let fill = |n: usize| (0..(p.size as usize).saturating_sub(n)).map(|x| b'a' + (x % 23) as u8).collect::<Vec<u8>>();
    // An error carries the beginning of the packet it is about.
    let about = |id: u16, seq: u16, to: Ip, probe: bool| {
        let inner = if probe { udp(p.dst, to, id | 0x8000, 33434 + seq, &[0; 12])[..8].to_vec() } else { icmp(8, 0, two(id, seq), &[]) };
        [ip_header(p.dst, to, 1, if probe { 17 } else { 1 }, inner.len()), inner].concat()
    };
    let (proto, body) = match &p.l4 {
        L4::Echo { id, seq } => (1, icmp(8, 0, two(*id, *seq), &fill(28))),
        L4::Reply { id, seq } => (1, icmp(0, 0, two(*id, *seq), &fill(28))),
        L4::Udp { id, seq } => (17, udp(p.src, p.dst, *id | 0x8000, 33434 + *seq, &fill(28))),
        L4::Exceeded { id, seq, to, probe } => (1, icmp(11, 0, [0; 4], &about(*id, *seq, *to, *probe))),
        L4::Unreachable { code, id, seq, to, probe } => (1, icmp(3, *code, [0; 4], &about(*id, *seq, *to, *probe))),
        L4::App(a) => match a.tcp {
            None if a.raw > 0 => (a.raw, a.data.clone()),
            None => (17, udp(p.src, p.dst, a.sport, a.dport, &a.data)),
            Some((seq, ack, flags)) => {
                let mut t = [a.sport.to_be_bytes(), a.dport.to_be_bytes()].concat();
                t.extend(seq.to_be_bytes());
                t.extend(ack.to_be_bytes());
                t.extend([0x50, flags, 0xfa, 0xf0, 0, 0, 0, 0]);
                t.extend(&a.data);
                let sum = checksum(&[&p.src.octets()[..], &p.dst.octets(), &[0, 6], &(t.len() as u16).to_be_bytes(), &t].concat());
                t[16..18].copy_from_slice(&sum.to_be_bytes());
                (6, t)
            }
        },
        L4::Wrap(w) => {
            match w.esp {
                None if w.six.is_some() => (47, [vec![0, 0, 0x86, 0xdd], w.six.as_ref().unwrap().bytes()].concat()),
                None => (47, [vec![0, 0, 8, 0], packet(&w.inner)].concat()),
                // Nobody can read it: noise of the right length.
                Some((id, n)) => (50, [id.to_be_bytes().to_vec(), n.to_be_bytes().to_vec(), crate::apps::noise(n, p.size as usize - 28)].concat()),
            }
        }
        L4::Dhcp(m) => {
            let up = matches!(m.say, crate::services::Say::Discover | crate::services::Say::Request);
            let (a, b) = if p.dst != Ip::BROADCAST { (67, 67) } else if up { (68, 67) } else { (67, 68) };
            (17, udp(p.src, p.dst, a, b, &dhcp_body(m, p)))
        }
    };
    [ip_header(p.src, p.dst, p.ttl, proto, body.len()), body].concat()
}

/// A frame as it is on the cable.
pub fn frame(f: &Frame) -> Vec<u8> {
    let mac = |m: Mac| m.0.to_be_bytes()[2..].to_vec();
    let mut b = [mac(f.dst), mac(f.src)].concat();
    if let Some(v) = f.vlan {
        b.extend([0x81, 0]);
        b.extend(v.to_be_bytes());
    }
    match &f.payload {
        Payload::Arp(a) => {
            b.extend([8, 6, 0, 1, 8, 0, 6, 4, 0, if a.request { 1 } else { 2 }]);
            b.extend(mac(a.smac));
            b.extend(a.sip.octets());
            b.extend(if a.request { vec![0; 6] } else { mac(f.dst) });
            b.extend(a.tip.octets());
        }
        Payload::Ip(p) => {
            b.extend([8, 0]);
            b.extend(packet(p));
        }
        Payload::Say(s) if s.proto == "ospf" => {
            b.extend([8, 0]);
            b.extend(ip_header(s.src, s.dst, 1, 89, s.body.len()));
            b.extend(&s.body);
        }
        Payload::Say(s) if s.proto == "vrrp" => {
            b.extend([8, 0]);
            b.extend(ip_header(s.src, s.dst, 255, 112, s.body.len()));
            b.extend(&s.body);
        }
        Payload::Say(s) if matches!(s.proto, "rip" | "eigrp") => {
            let body = if s.proto == "rip" { udp(s.src, s.dst, 520, 520, &s.body) } else { s.body.clone() };
            b.extend([8, 0]);
            b.extend(ip_header(s.src, s.dst, if s.proto == "rip" { 1 } else { 2 }, if s.proto == "rip" { 17 } else { 88 }, body.len()));
            b.extend(&body);
        }
        Payload::Say(s) if matches!(s.proto, "isis" | "cdp") => {
            let head: &[u8] = if s.proto == "cdp" { &[0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0] } else { &[0xfe, 0xfe, 3] };
            b.extend(((head.len() + s.body.len()) as u16).to_be_bytes());
            b.extend(head);
            b.extend(&s.body);
        }
        Payload::Say(s) if matches!(s.proto, "ipv6" | "lacp" | "wifi" | "lldp") => {
            b.extend(match s.proto {
                "lldp" => [0x88, 0xcc],
                "ipv6" => [0x86, 0xdd],
                "lacp" => [0x88, 0x09],
                _ => [0x88, 0x8e],
            });
            b.extend(&s.body);
        }
        Payload::Say(s) => {
            // No type but a length, as in the old days.
            let head: &[u8] = if f.dst.0 == 0x0100_0ccc_cccd { &[0xaa, 0xaa, 3, 0, 0, 0x0c, 1, 0x0b] } else { &[0x42, 0x42, 3] };
            b.extend(((head.len() + s.body.len()) as u16).to_be_bytes());
            b.extend(head);
            b.extend(&s.body);
        }
    }
    b.resize(b.len().max(60), 0);
    b
}

/// A recording that Wireshark opens. Each frame once, or all that one port sees.
pub fn pcap<'a>(events: impl Iterator<Item = &'a Event>, at: Option<(&str, &str)>) -> (Vec<u8>, usize) {
    let mut out = vec![];
    out.extend(0xa1b2_c3d4u32.to_le_bytes());
    out.extend([2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend(65535u32.to_le_bytes());
    out.extend(1u32.to_le_bytes());
    // The simulated time counts from the first of January 2026.
    let base = 1_767_225_600u64;
    let mut n = 0;
    for e in events {
        let Some(f) = &e.frame else { continue };
        let take = match at {
            None => e.kind == "send",
            Some((d, i)) => matches!(e.kind, "send" | "receive") && e.device == d && (i.is_empty() || e.iface == i),
        };
        if !take {
            continue;
        }
        let b = frame(f);
        out.extend(((base + e.at / 1_000_000) as u32).to_le_bytes());
        out.extend(((e.at % 1_000_000) as u32).to_le_bytes());
        out.extend((b.len() as u32).to_le_bytes());
        out.extend((b.len() as u32).to_le_bytes());
        out.extend(b);
        n += 1;
    }
    (out, n)
}

pub fn base64(b: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut t = String::with_capacity(b.len() * 4 / 3 + 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for k in 0..4 {
            t.push(if k > c.len() { '=' } else { ABC[(n >> (18 - 6 * k) & 63) as usize] as char });
        }
    }
    t
}
