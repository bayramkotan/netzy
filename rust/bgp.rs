//! BGP: how networks under different administrations tell each other what they reach. Sessions, the choice of the best
//! path and the routes that come of it, always in the state everything settles in.
use crate::ios::{At, Reply, Session};
use crate::model::*;
use crate::net::*;
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Clone, Default, PartialEq, Debug)]
pub struct Peer {
    pub asn: u32,
    /// Interface whose address the session comes from.
    pub source: Option<String>,
    /// How many routers may lie between both; one when nobody says anything.
    pub hops: Option<u8>,
    pub next_self: bool,
    pub off: bool,
    pub desc: String,
    pub weight: Option<u16>,
    /// Gets a default route from here.
    pub default: bool,
    /// The secret both sides sign with (TCP MD5).
    pub key: Option<String>,
    /// Seconds between two signs of life, and after how many without one the session is over.
    pub timers: Option<(u16, u16)>,
    /// Keep what the rules refuse, to look at it.
    pub soft: bool,
    pub community: bool,
    /// Inside the AS: what others say is passed on to it (route reflector).
    pub client: bool,
    /// Whether routes are told at all, where somebody has said something about it.
    pub active: Option<bool>,
    /// Route policies and prefix lists, coming in and going out. Empty: none.
    pub map_in: String,
    pub map_out: String,
    pub prefix_in: String,
    pub prefix_out: String,
    pub group: Option<String>,
}

#[derive(Clone, Default, PartialEq, Debug)]
pub struct Bgp {
    pub asn: u32,
    pub id: Option<Ip>,
    pub peers: BTreeMap<Ip, Peer>,
    pub nets: Vec<Net>,
    pub connected: bool,
    pub statics: bool,
    pub ospf: bool,
    /// What it takes from RIP, EIGRP and IS-IS.
    pub share: std::collections::BTreeSet<crate::igp::Src>,
    /// Settings that several neighbours share. The neighbours have them as well; this is what the configuration says.
    pub groups: BTreeMap<String, Peer>,
    /// Many networks told as one, and whether that is all that is told.
    pub sums: Vec<(Net, bool)>,
    pub timers: Option<(u16, u16)>,
    /// Neighbours get no routes before they are activated.
    pub quiet: bool,
    /// How many equally good ways carry packets at once: from other networks, from the own one. 0: nobody said it.
    pub multi: (u8, u8),
}

impl Bgp {
    /// Does it use what labs before netzy 0.1.7 cannot read?
    pub fn newer(&self) -> bool {
        let plain = |p: &Peer| Peer { asn: p.asn, source: p.source.clone(), hops: p.hops, next_self: p.next_self, off: p.off, desc: p.desc.clone(), weight: p.weight, default: p.default, ..Default::default() } == *p;
        !self.groups.is_empty() || !self.sums.is_empty() || self.timers.is_some() || self.quiet || self.multi != (0, 0) || !self.peers.values().all(plain)
    }

    fn active(&self, p: &Peer) -> bool {
        p.active.unwrap_or(!self.quiet)
    }

    /// Is this network told only as a part of a larger one?
    fn hidden(&self, n: Net, best: &[Path]) -> bool {
        self.sums.iter().any(|(s, only)| *only && n.len > s.len && s.contains(n.ip) && best.iter().any(|p| p.best && p.from.is_none() && p.net == *s))
    }
}

#[derive(Clone, Debug)]
pub struct Talk {
    pub peer: Ip,
    pub asn: u32,
    /// The device behind the address, and the address this side speaks from.
    pub dev: Option<usize>,
    pub mine: Option<Ip>,
    pub external: bool,
    /// Why there is no session.
    pub why: Option<String>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Path {
    pub net: Net,
    /// 0.0.0.0: from this router itself.
    pub next: Ip,
    pub path: Vec<u32>,
    pub weight: u16,
    pub pref: u32,
    pub med: u32,
    /// i: said by a network line, ?: brought in from another protocol.
    pub origin: char,
    pub external: bool,
    pub from: Option<(Ip, Ip)>,
    pub metric: u32,
    pub reach: bool,
    pub best: bool,
    /// As good as the best one and used beside it.
    pub beside: bool,
    /// Its communities.
    pub marks: Vec<u32>,
}

#[derive(Default)]
pub struct State {
    pub ids: BTreeMap<usize, Ip>,
    pub talks: BTreeMap<usize, Vec<Talk>>,
    pub paths: BTreeMap<usize, Vec<Path>>,
    pub routes: BTreeMap<usize, Vec<Route>>,
}

/// The way of the longest matching route that is no default route.
fn way(t: &[Route], to: Ip) -> Option<&Route> {
    t.iter().filter(|r| r.net.len > 0 && r.net.contains(to) && r.hop.is_some()).max_by_key(|r| r.net.len)
}

impl Lab {
    pub fn bgp(&self) -> Arc<State> {
        if self.devices.iter().all(|d| d.bgp.is_none()) {
            return Default::default();
        }
        if let Some(b) = &self.memo.lock().unwrap().bgp {
            return b.clone();
        }
        let b = Arc::new(self.at_rest(|l| l.trade(false)));
        let mut m = self.memo.lock().unwrap();
        if m.keep > 0 {
            m.bgp = Some(b.clone());
        }
        b
    }

    /// Who has a default route from a provider, before OSPF and the others have said a word: they wait for this answer.
    pub(crate) fn given_default(&self) -> std::collections::BTreeSet<usize> {
        if !self.devices.iter().any(|d| d.bgp.is_some() && d.ospf.as_ref().is_some_and(|o| o.default == Some(false))) {
            return Default::default();
        }
        self.trade(true).routes.into_iter().filter(|(_, l)| l.iter().any(|r| r.net.len == 0)).map(|x| x.0).collect()
    }

    fn trade(&self, early: bool) -> State {
        let mut s = State::default();
        let on: Vec<usize> = (0..self.devices.len()).filter(|&d| self.devices[d].on && self.devices[d].bgp.is_some() && self.devices[d].routes_packets()).collect();
        let tables: BTreeMap<usize, Vec<Route>> = on.iter().map(|&d| (d, if early { self.table_alone(d) } else { self.table_without(d) })).collect();
        for &d in &on {
            let dev = &self.devices[d];
            let best = |loops: bool| (0..dev.ifaces.len()).filter(|&i| (dev.ifaces[i].kind == PortKind::Loopback) == loops && self.up(d, i)).flat_map(|i| dev.ifaces[i].ips.iter().map(|n| n.ip)).max();
            if let Some(id) = dev.bgp.as_ref().unwrap().id.or_else(|| best(true)).or_else(|| best(false)) {
                s.ids.insert(d, id);
            }
        }
        for &d in &on {
            let b = self.devices[d].bgp.as_ref().unwrap();
            let l = b.peers.iter().map(|(ip, p)| self.meet_peer(d, *ip, p, &tables, &s.ids)).collect();
            s.talks.insert(d, l);
        }
        // What every router says of its own.
        let own: BTreeMap<usize, Vec<Path>> = on.iter().map(|&d| (d, self.originate(d, &tables[&d], early))).collect();
        let mut rib: BTreeMap<usize, Vec<Path>> = own.clone();
        rib.iter_mut().for_each(|(d, l)| self.choose(*d, l, &tables[d]));
        // Everybody tells everybody until nothing new is heard. With strange weights that could go on for ever.
        for _ in 0..4 * on.len() + 8 {
            let mut new = own.clone();
            for &d in &on {
                for t in s.talks[&d].iter().filter(|t| t.why.is_none()) {
                    let e = t.dev.unwrap();
                    new.get_mut(&d).unwrap().extend(self.heard(d, e, t, &rib[&e], s.ids.get(&e).copied().unwrap_or(t.peer), true));
                }
            }
            for (d, l) in new.iter_mut() {
                self.choose(*d, l, &tables[d]);
                let sums: Vec<Net> = self.devices[*d].bgp.as_ref().unwrap().sums.iter().map(|x| x.0).filter(|n| l.iter().any(|p| p.best && p.net.len > n.len && n.contains(p.net.ip))).collect();
                if !sums.is_empty() {
                    l.extend(sums.into_iter().map(|net| Path { net, next: Ip::UNSPECIFIED, path: vec![], weight: 32768, pref: 100, med: 0, origin: 'i', external: false, from: None, metric: 0, reach: true, best: false, beside: false, marks: vec![] }));
                    self.choose(*d, l, &tables[d]);
                }
            }
            if new == rib {
                break;
            }
            rib = new;
        }
        for (d, l) in &rib {
            let own = self.devices[*d].vendor;
            let list = l
                .iter()
                .filter(|p| (p.best || p.beside) && p.from.is_some())
                .filter_map(|p| {
                    let (i, via) = way(&tables[d], p.next)?.hop?;
                    let distance = match (own.family(), own, p.external) {
                        (Vendor::Huawei, ..) => 255,
                        (_, Vendor::Arista, _) => 200,
                        (_, Vendor::Juniper | Vendor::Nokia, _) => 170,
                        (_, _, true) => 20,
                        _ => 200,
                    };
                    Some(Route { code: 'B', sub: "", metric: p.med, net: p.net, distance, via: Some(p.next), out: None, hop: Some((i, Some(via.unwrap_or(p.next)))) })
                })
                .chain(self.devices[*d].bgp.as_ref().unwrap().sums.iter().filter(|x| l.iter().any(|p| p.best && p.from.is_none() && p.net == x.0)).map(|x| Route {
                    // What nobody inside has does not go round in circles.
                    code: 'B', sub: "", metric: 0, net: x.0, distance: if own.family() == Vendor::Huawei { 255 } else { 200 }, via: None, out: Some(own.null().into()), hop: None,
                }))
                .collect();
            s.routes.insert(*d, list);
        }
        s.paths = rib;
        s
    }

    fn meet_peer(&self, d: usize, ip: Ip, p: &Peer, tables: &BTreeMap<usize, Vec<Route>>, ids: &BTreeMap<usize, Ip>) -> Talk {
        let b = self.devices[d].bgp.as_ref().unwrap();
        let mut t = Talk { peer: ip, asn: p.asn, dev: None, mine: None, external: p.asn != b.asn, why: None };
        let no = |t: Talk, why: String| Talk { why: Some(why), ..t };
        if p.off {
            return no(t, "switched off here".into());
        }
        let Some((e, j)) = (0..self.devices.len()).find_map(|e| Some((e, self.devices[e].ifaces.iter().position(|f| f.ips.iter().any(|n| n.ip == ip))?))).filter(|x| x.0 != d) else {
            return no(t, format!("nobody has the address {ip}"));
        };
        t.dev = Some(e);
        let name = &self.devices[e].name;
        let r = way(&tables[&d], ip);
        t.mine = match &p.source {
            Some(n) => self.devices[d].iface(n).filter(|&i| self.up(d, i)).and_then(|i| self.devices[d].ifaces[i].ips.first()).map(|n| n.ip),
            None => r.and_then(|r| self.devices[d].ifaces[r.hop?.0].ips.iter().find(|n| r.net.contains(n.ip)).or(self.devices[d].ifaces[r.hop?.0].ips.first())).map(|n| n.ip),
        };
        let Some(o) = self.devices[e].bgp.as_ref().filter(|_| self.devices[e].on && self.devices[e].routes_packets()) else {
            return no(t, format!("{name} does not speak BGP"));
        };
        let Some(r) = r else { return no(t, format!("no route to {ip}")) };
        let i = r.hop.unwrap().0;
        let near = r.code == 'C';
        if near && !self.segment(d, i).contains(&(e, j)) {
            return no(t, format!("{name} does not answer: no way for frames between both"));
        }
        if !self.up(e, j) {
            return no(t, format!("{name} does not answer: its interface is down"));
        }
        let Some(mine) = t.mine else { return no(t, "the interface the session shall come from has no address".into()) };
        if t.external && !near && p.hops.unwrap_or(1) < 2 {
            return no(t, format!("{ip} is not next to this router; a session with another AS over several hops needs ebgp-multihop"));
        }
        if p.asn != o.asn {
            return no(t, format!("{name} is AS {}, not {}", o.asn, p.asn));
        }
        let Some(back) = o.peers.get(&mine) else {
            return no(t, format!("{name} has no neighbour {mine}"));
        };
        if back.off {
            return no(t, format!("switched off at {name}"));
        }
        if back.asn != b.asn {
            return no(t, format!("{name} expects AS {} here, this is {}", back.asn, b.asn));
        }
        if p.key != back.key {
            return no(t, match (&p.key, &back.key) {
                (Some(_), None) => format!("{name} has no password for this session"),
                (None, _) => format!("{name} asks for a password"),
                _ => format!("{name} has another password"),
            });
        }
        // The answer has to come from the address that is asked.
        let there = match &back.source {
            Some(n) => self.devices[e].iface(n).and_then(|i| self.devices[e].ifaces[i].ips.first()).map(|n| n.ip),
            None => way(&tables[&e], mine).and_then(|r| r.hop).map(|h| if self.devices[e].ifaces[h.0].ips.iter().any(|n| n.ip == ip) { ip } else { self.devices[e].ifaces[h.0].ips.first().map(|n| n.ip).unwrap_or(ip) }),
        };
        match there {
            None => return no(t, format!("{name} has no route back to {mine}")),
            Some(x) if x != ip => return no(t, format!("{name} speaks from {x}, not from {ip}; update-source is missing there")),
            _ => {}
        }
        if t.external && !near && back.hops.unwrap_or(1) < 2 {
            return no(t, format!("{name} does not allow several hops (ebgp-multihop)"));
        }
        if ids.get(&d).is_some() && ids.get(&d) == ids.get(&e) {
            return no(t, format!("both have the router ID {}", ids[&d]));
        }
        t
    }

    fn originate(&self, d: usize, table: &[Route], early: bool) -> Vec<Path> {
        let b = self.devices[d].bgp.as_ref().unwrap();
        let mut out: Vec<Path> = vec![];
        let mut add = |r: &Route, origin: char| {
            if !out.iter().any(|p| p.net == r.net) {
                out.push(Path { net: r.net, next: Ip::UNSPECIFIED, path: vec![], weight: 32768, pref: 100, med: r.metric, origin, external: false, from: None, metric: 0, reach: true, best: false, beside: false, marks: vec![] });
            }
        };
        for n in &b.nets {
            // Exactly this network has to be in the table.
            table.iter().filter(|r| r.net == *n && r.code != 'L').take(1).for_each(|r| add(r, 'i'));
        }
        let taken: Vec<Net> = if early || b.share.is_empty() { vec![] } else { let st = self.igp(); b.share.iter().flat_map(|s| self.known_to(d, *s, Some(&st.routes), &self.ospf())).collect() };
        for r in table.iter().filter(|r| r.net.len > 0 && r.code != 'L') {
            if r.code == 'C' && b.connected || r.code == 'S' && b.statics || r.code == 'O' && b.ospf || taken.contains(&r.net) {
                add(r, '?');
            }
        }
        out
    }

    /// What `d` hears from `e`.
    fn heard(&self, d: usize, e: usize, t: &Talk, best: &[Path], id: Ip, choosy: bool) -> Vec<Path> {
        let (me, you) = (self.devices[d].bgp.as_ref().unwrap(), self.devices[e].bgp.as_ref().unwrap());
        let mine = t.mine.unwrap();
        let theirs = &you.peers[&mine];
        let ours = &me.peers[&t.peer];
        if !me.active(ours) || !you.active(theirs) {
            return vec![];
        }
        let base = |net: Net, next: Ip, path: Vec<u32>, origin: char, med: u32, pref: u32| Path {
            net, next, path, weight: me.peers[&t.peer].weight.unwrap_or(0), pref, med, origin, external: t.external, from: Some((t.peer, id)), metric: 0, reach: false, best: false, beside: false, marks: vec![],
        };
        let mut out: Vec<Path> = best
            .iter()
            .filter(|p| p.best && !(theirs.default && p.net.len == 0))
            // From inside to inside nobody passes on: everybody has to know everybody.
            // A route reflector does, for its clients.
            .filter(|p| t.external || p.from.is_none_or(|f| p.external || theirs.client || you.peers.get(&f.0).is_some_and(|x| x.client)))
            .filter(|p| p.from.is_none_or(|f| f.0 != mine))
            .filter(|p| !(p.marks.contains(&crate::extra::NO_ADVERTISE) || t.external && p.marks.iter().any(|c| matches!(*c, crate::extra::NO_EXPORT | crate::extra::LOCAL_AS))))
            .filter(|p| !you.hidden(p.net, best))
            .filter(|p| theirs.prefix_out.is_empty() || self.devices[e].prefix_lets(&theirs.prefix_out, p.net))
            .filter_map(|p| {
                let mut p = p.clone();
                let mut hop = None;
                if !theirs.map_out.is_empty() {
                    let s = self.devices[e].policy(&theirs.map_out, p.net, &p.marks)?;
                    mark(&mut p.marks, &s);
                    p.path.splice(0..0, s.prepend.iter().copied());
                    p.pref = s.pref.unwrap_or(p.pref);
                    hop = s.hop;
                    if let Some(m) = s.med {
                        (p.med, p.from) = (m, None);
                    }
                }
                let p = &p;
                // Cisco and its like only send them when they are told to.
                let marks = if theirs.community || self.devices[e].vendor.written() { p.marks.clone() } else { vec![] };
                let with = |x: Path| Path { marks, ..x };
                if t.external {
                    let path: Vec<u32> = [&[you.asn][..], &p.path].concat();
                    // The own number in it: this way leads in a circle.
                    (!path.contains(&me.asn)).then(|| base(p.net, hop.unwrap_or(t.peer), path, p.origin, if p.from.is_none() { p.med } else { 0 }, 100)).map(with)
                } else {
                    let next = hop.unwrap_or(if p.next == Ip::UNSPECIFIED || theirs.next_self { t.peer } else { p.next });
                    Some(with(base(p.net, next, p.path.clone(), p.origin, p.med, p.pref)))
                }
            })
            .collect();
        if theirs.default {
            out.push(base(Net::new(Ip::UNSPECIFIED, 0), t.peer, if t.external { vec![you.asn] } else { vec![] }, 'i', 0, 100));
        }
        if choosy {
            out.retain_mut(|p| {
                if !ours.prefix_in.is_empty() && !self.devices[d].prefix_lets(&ours.prefix_in, p.net) {
                    return false;
                }
                if ours.map_in.is_empty() {
                    return true;
                }
                let Some(s) = self.devices[d].policy(&ours.map_in, p.net, &p.marks) else { return false };
                mark(&mut p.marks, &s);
                p.path.splice(0..0, s.prepend.iter().copied());
                p.pref = s.pref.unwrap_or(p.pref);
                p.med = s.med.unwrap_or(p.med);
                p.weight = s.weight.unwrap_or(p.weight);
                p.next = s.hop.unwrap_or(p.next);
                true
            });
        }
        out
    }

    fn choose(&self, d: usize, l: &mut Vec<Path>, table: &[Route]) {
        let b = self.devices[d].bgp.as_ref().unwrap();
        for p in l.iter_mut().filter(|p| p.from.is_some()) {
            let w = way(table, p.next).filter(|r| r.code != 'L');
            p.reach = w.is_some();
            p.metric = w.map(|r| r.metric).unwrap_or(0);
        }
        let rank = |p: &Path| (p.weight, p.pref, p.from.is_none(), Reverse(p.path.len()), p.origin == 'i', p.external, Reverse(p.metric), Reverse(p.from.map(|f| f.1)), Reverse(p.from.map(|f| f.0)));
        l.sort_by(|a, b| (a.net, Reverse(rank(a))).cmp(&(b.net, Reverse(rank(b)))));
        let mut done: Option<Path> = None;
        let mut used = 1;
        // Cisco and its kin look at the numbers on the way too, Arista only counts them.
        let strict = self.devices[d].vendor != Vendor::Arista;
        for p in l.iter_mut() {
            let first = done.as_ref().filter(|x| x.net == p.net);
            p.best = p.reach && first.is_none();
            let same = |x: &Path| (p.weight, p.pref, p.path.len(), p.origin, p.med, p.external, p.metric) == (x.weight, x.pref, x.path.len(), x.origin, x.med, x.external, x.metric) && p.next != x.next && (!strict || p.path == x.path);
            p.beside = p.reach && p.from.is_some() && first.is_some_and(|x| x.from.is_some() && same(x)) && used < if p.external { b.multi.0 } else { b.multi.1 };
            if p.best {
                done = Some(p.clone());
                used = 1;
            }
            used += p.beside as u8;
        }
    }

    // ---- commands ----

    pub(crate) fn bgp_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Reply {
        let vrp = self.devices[d].vendor.family() == Vendor::Huawei;
        let no = |t: String| Reply { out: if vrp { format!("Error: {t}") } else { format!("% {t}") }, error: Some("rejected"), closed: false };
        let ok = Reply::default;
        let num = |i: usize| a[i].parse::<u32>().unwrap_or(0);
        let ip = |i: usize| a.get(i).and_then(|x| x.parse::<Ip>().ok()).unwrap_or(Ip::UNSPECIFIED);
        match id {
            "bg-on" => {
                if let Some(b) = self.devices[d].bgp.as_ref().filter(|b| b.asn != num(0)) {
                    return no(format!("BGP is already running; AS is {}", b.asn));
                }
                if !self.devices[d].routes_packets() {
                    return no("IP routing not enabled: ip routing".into());
                }
                self.devices[d].bgp.get_or_insert(Bgp { asn: num(0), ..Default::default() });
                s.at = At::Bgp(num(0));
                s.path.clear();
                return ok();
            }
            "bg-off" | "bg-off-all" => {
                if self.devices[d].bgp.as_ref().is_none_or(|b| id == "bg-off" && b.asn != num(0)) {
                    return no("BGP is not running with this number.".into());
                }
                self.devices[d].bgp = None;
                s.at = At::Config;
                return ok();
            }
            _ => {}
        }
        let own: Vec<Ip> = self.devices[d].ifaces.iter().flat_map(|f| f.ips.iter().map(|n| n.ip)).collect();
        let Some(b) = self.devices[d].bgp.as_mut() else { return ok() };
        let off = id.starts_with("bg-no-");
        let word = |i: usize| a.get(i).cloned().unwrap_or_default();
        let pair = || Some((num(a.len() - 2) as u16, num(a.len() - 1) as u16));
        match id {
            // The section for IPv4 inside; its lines work outside of it as well.
            "bg-af" => {
                s.path = vec!["af".into()];
                return ok();
            }
            "bg-af-end" => {
                s.path.clear();
                return ok();
            }
            _ => {}
        }
        match id.strip_prefix("bg-no-").or(id.strip_prefix("bg-")).unwrap_or("") {
            "id" => b.id = (!off).then(|| ip(0)),
            "net" | "net-p" | "net-len" | "net-class" => {
                let n = match (a.len(), id.ends_with("-p"), id.ends_with("-len")) {
                    (_, true, _) => Net::parse(&a[0]),
                    (2.., _, true) => Some(Net::new(ip(0), num(1) as u8)),
                    (2.., ..) => len_of(ip(1)).map(|l| Net::new(ip(0), l)),
                    _ => Some(Net::new(ip(0), match ip(0).octets()[0] { 0..=127 => 8, 128..=191 => 16, _ => 24 })),
                };
                let Some(n) = n else { return no("The mask is wrong.".into()) };
                let n = Net::new(n.network(), n.len);
                let had = b.nets.contains(&n);
                b.nets.retain(|x| *x != n);
                if !off {
                    b.nets.push(n);
                    b.nets.sort();
                } else if !had {
                    return no("There is no such network line.".into());
                }
            }
            "connected" => b.connected = !off,
            "static" => b.statics = !off,
            "ospf" => b.ospf = !off,
            "quiet" => b.quiet = !off,
            "multi" | "multi-e" | "multi-i" | "multi-all" => {
                let n = if off { 0 } else { a.last().and_then(|x| x.parse().ok()).unwrap_or(1) };
                if !id.ends_with("-i") {
                    b.multi.0 = n;
                }
                if id.ends_with("-i") || id.ends_with("-all") {
                    b.multi.1 = n;
                }
            }
            "timers" => {
                b.timers = if off { None } else { pair() };
                if b.timers.is_some_and(|t| t.1 != 0 && t.1 < 3) {
                    b.timers = None;
                    return no("The hold time is 0 or at least 3 seconds.".into());
                }
            }
            "sum" | "sum-only" | "sum-len" | "sum-len-only" | "sum-p" | "sum-p-only" => {
                let n = if id.contains("sum-p") { Net::parse(&a[0]) } else if id.contains("-len") { Some(Net::new(ip(0), num(1) as u8)) } else { len_of(ip(1)).map(|l| Net::new(ip(0), l)) };
                let Some(n) = n else { return no("The mask is wrong.".into()) };
                let n = Net::new(n.network(), n.len);
                b.sums.retain(|x| x.0 != n);
                if !off {
                    b.sums.push((n, id.ends_with("-only")));
                    b.sums.sort();
                }
            }
            "group" | "group-ex" => {
                if off {
                    let Some(_) = b.groups.remove(&a[0]) else { return no("There is no such group.".into()) };
                    b.peers.retain(|_, p| p.group.as_deref() != Some(&a[0]));
                } else {
                    b.groups.entry(a[0].clone()).or_insert(Peer { asn: if vrp && id == "bg-group" { b.asn } else { 0 }, ..Default::default() });
                }
            }
            "join" => {
                if off {
                    if let Some(p) = b.peers.get_mut(&ip(0)) {
                        p.group = None;
                    }
                    return ok();
                }
                let Some(g) = b.groups.get(&a[1]).cloned() else { return no(format!("There is no group {}.", a[1])) };
                if own.contains(&ip(0)) || !usable(ip(0)) {
                    return no("Cannot configure the local system as neighbor".into());
                }
                let old = b.peers.get(&ip(0)).cloned();
                let asn = if g.asn > 0 { g.asn } else { old.as_ref().map(|p| p.asn).unwrap_or(0) };
                if asn == 0 {
                    return no(if vrp { "The AS number comes first (peer as-number).".into() } else { "Specify remote-as or peer-group remote AS first".into() });
                }
                // What the neighbour has of its own stays.
                let o = old.unwrap_or_default();
                b.peers.insert(ip(0), Peer {
                    asn, group: Some(a[1].clone()), desc: if o.desc.is_empty() { g.desc } else { o.desc }, source: o.source.or(g.source), hops: o.hops.or(g.hops), weight: o.weight.or(g.weight), key: o.key.or(g.key), timers: o.timers.or(g.timers), active: o.active.or(g.active),
                    next_self: o.next_self || g.next_self, off: o.off || g.off, default: o.default || g.default, soft: o.soft || g.soft, community: o.community || g.community, client: o.client || g.client,
                    map_in: if o.map_in.is_empty() { g.map_in } else { o.map_in }, map_out: if o.map_out.is_empty() { g.map_out } else { o.map_out }, prefix_in: if o.prefix_in.is_empty() { g.prefix_in } else { o.prefix_in }, prefix_out: if o.prefix_out.is_empty() { g.prefix_out } else { o.prefix_out },
                });
            }
            "peer" if a[0].parse::<Ip>().is_err() => {
                let Some(g) = b.groups.get_mut(&a[0]) else { return no(format!("There is no group {}.", a[0])) };
                g.asn = if off { 0 } else { num(1) };
                b.peers.values_mut().filter(|p| !off && p.group.as_deref() == Some(&a[0])).for_each(|p| p.asn = num(1));
            }
            "peer" => {
                if off {
                    if b.peers.remove(&ip(0)).is_none() {
                        return no("Specify remote-as first: there is no such neighbour.".into());
                    }
                } else {
                    if !usable(ip(0)) || own.contains(&ip(0)) {
                        return no("Cannot configure the local system as neighbor".into());
                    }
                    b.peers.entry(ip(0)).or_default().asn = num(1);
                }
            }
            w => {
                let mut desc = String::new();
                if w == "desc" && !off {
                    desc = a[1..].join(" ");
                }
                let source = if w == "source" && !off { Some(a[1].clone()) } else { None };
                // A group and everybody in it, or one neighbour.
                let mut who: Vec<&mut Peer> = match a[0].parse::<Ip>() {
                    Ok(i) => b.peers.get_mut(&i).into_iter().collect(),
                    Err(_) => {
                        let g: Vec<&mut Peer> = b.groups.get_mut(&a[0]).into_iter().collect();
                        if g.is_empty() { g } else { g.into_iter().chain(b.peers.values_mut().filter(|p| p.group.as_deref() == Some(&a[0]))).collect() }
                    }
                };
                if who.is_empty() {
                    return no(if vrp { "The peer does not exist; its AS number comes first (peer as-number).".into() } else { "Specify remote-as or peer-group commands first".into() });
                }
                for p in who.iter_mut() { let (desc, source) = (desc.clone(), source.clone()); match w {
                    "source" => p.source = source,
                    "hops" => p.hops = (!off).then(|| a.get(1).and_then(|x| x.parse().ok()).unwrap_or(255)),
                    "self" => p.next_self = !off,
                    "shut" => p.off = !off,
                    "desc" => p.desc = desc,
                    "weight" => p.weight = (!off).then(|| num(1) as u16),
                    "default" => p.default = !off,
                    // Cisco puts a number in front that says how the word is hidden.
                    "key" => p.key = (!off).then(|| a[1].strip_prefix("0 ").or(a[1].strip_prefix("7 ")).unwrap_or(&a[1]).to_string()),
                    "timer" => p.timers = if off { None } else { pair() },
                    "soft" => p.soft = !off,
                    "comm" => p.community = !off,
                    "client" => p.client = !off,
                    "on" | "on-peer" => p.active = (off != b.quiet).then_some(!off),
                    "min" => p.map_in = if off { String::new() } else { word(1) },
                    "mout" => p.map_out = if off { String::new() } else { word(1) },
                    "pin" => p.prefix_in = if off { String::new() } else { word(1) },
                    "pout" => p.prefix_out = if off { String::new() } else { word(1) },
                    _ => {}
                } }
            }
        }
        ok()
    }

    /// Why sessions do not come up, below what a device says.
    pub(crate) fn bgp_hints(&self, st: &State, d: usize) -> Vec<String> {
        st.talks.get(&d).into_iter().flatten().filter_map(|t| Some(format!("% netzy: {}: {}", t.peer, t.why.as_ref()?))).collect()
    }

    pub(crate) fn bgp_show(&self, d: usize, id: &str, a: &[String]) -> Reply {
        let dev = &self.devices[d];
        let vrp = dev.vendor.family() == Vendor::Huawei;
        let Some(b) = &dev.bgp else {
            return Reply { out: if vrp { "Info: BGP is not running.".into() } else { "% BGP not active".into() }, ..Default::default() };
        };
        let st = self.bgp();
        let me = st.ids.get(&d).copied().unwrap_or(Ip::UNSPECIFIED);
        let none = vec![];
        let paths = st.paths.get(&d).unwrap_or(&none);
        let mut t: Vec<String> = vec![];
        let nets = paths.iter().filter(|p| p.best).count();
        let count = |x: &Talk| paths.iter().filter(|p| p.from.is_some_and(|f| f.0 == x.peer)).count();
        let seen = self.now.saturating_sub(dev.booted) / 1_000_000;
        let clock = format!("{:02}:{:02}:{:02}", seen / 3600 % 100, seen / 60 % 60, seen % 60);
        let talks = st.talks.get(&d).map(Vec::as_slice).unwrap_or(&[]);
        let idle = |x: &Talk| if x.why.as_deref() == Some("switched off here") { "Idle (Admin)" } else if x.dev.is_none() || x.why.as_ref().is_some_and(|w| w.starts_with("no route") || w.contains("multihop")) { "Idle" } else { "Active" };
        let line = |p: &Path| p.path.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" ");
        let kind = id.split_once('-').map(|x| x.1).unwrap_or("");
        if !matches!(kind, "sum" | "table") {
            return self.bgp_more(d, kind, a, &st, &clock);
        }
        match (kind == "sum", vrp) {
            (true, false) => {
                t.push(format!("BGP router identifier {me}, local AS number {}\nBGP table version is {}, main routing table version {}\n{nets} network entries using {} bytes of memory\n", b.asn, nets + 1, nets + 1, nets * 144));
                t.push(format!("{:<16}{:<2}{:>12} {:>7} {:>7} {:>8} {:>4} {:>4} {:<9}{}", "Neighbor", "V", "AS", "MsgRcvd", "MsgSent", "TblVer", "InQ", "OutQ", "Up/Down", "State/PfxRcd"));
                for x in talks {
                    let up = x.why.is_none();
                    let m = if up { seen / 60 + 4 } else { 0 };
                    t.push(format!("{:<16}{:<2}{:>12} {m:>7} {m:>7} {:>8} {:>4} {:>4} {:<9}{}", x.peer.to_string(), 4, x.asn, if up { nets + 1 } else { 1 }, 0, 0, if up { &clock } else { "never" }, if up { count(x).to_string() } else { idle(x).into() }));
                }
            }
            (true, true) => {
                let up = talks.iter().filter(|x| x.why.is_none()).count();
                t.push(format!(" BGP local router ID : {me}\n Local AS number : {}\n Total number of peers : {}                 Peers in established state : {up}\n", b.asn, talks.len()));
                t.push(format!("  {:<16}{:<4}{:>12}{:>9}{:>9}{:>6}  {:<10}{:<12}{}", "Peer", "V", "AS", "MsgRcvd", "MsgSent", "OutQ", "Up/Down", "State", "PrefRcv"));
                for x in talks {
                    let up = x.why.is_none();
                    let m = if up { seen / 60 + 4 } else { 0 };
                    t.push(format!("  {:<16}{:<4}{:>12}{m:>9}{m:>9}{:>6}  {:<10}{:<12}{}", x.peer.to_string(), 4, x.asn, 0, if up { &clock } else { "never" }, if up { "Established" } else { idle(x) }, count(x)));
                }
            }
            (_, false) => {
                t.push(format!("BGP table version is {}, local router ID is {me}\nStatus codes: s suppressed, d damped, h history, * valid, > best, i - internal,\n              r RIB-failure, S Stale\nOrigin codes: i - IGP, e - EGP, ? - incomplete\n", nets + 1));
                t.push(format!("     {:<18}{:<16}{:>7}{:>7}{:>7} {}", "Network", "Next Hop", "Metric", "LocPrf", "Weight", "Path"));
                let mut last = None;
                for p in paths {
                    let name = if last == Some(p.net) { String::new() } else { p.net.to_string() };
                    last = Some(p.net);
                    let inner = p.from.is_some() && !p.external;
                    t.push(format!(" {}{}{} {name:<18}{:<16}{:>7}{:>7}{:>7} {}", if b.hidden(p.net, paths) { "s" } else if p.reach { "*" } else { " " }, if p.best { ">" } else if p.beside { "m" } else { " " }, if inner { "i" } else { " " }, p.next.to_string(), if p.from.is_none() || inner { p.med.to_string() } else if p.med > 0 { p.med.to_string() } else { String::new() }, if inner { p.pref.to_string() } else { String::new() }, p.weight, [line(p), p.origin.to_string()].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" ")));
                }
            }
            (_, true) => {
                t.push(format!(" BGP Local router ID is {me}\n Status codes: * - valid, > - best, d - damped,\n               h - history,  i - internal, s - suppressed, S - Stale\n               Origin : i - IGP, e - EGP, ? - incomplete\n\n Total Number of Routes: {}", paths.len()));
                t.push(format!("      {:<20}{:<16}{:<11}{:<11}{:<8}{}\n", "Network", "NextHop", "MED", "LocPrf", "PrefVal", "Path/Ogn"));
                let mut last = None;
                for p in paths {
                    let name = if last == Some(p.net) { String::new() } else { p.net.to_string() };
                    last = Some(p.net);
                    let inner = p.from.is_some() && !p.external;
                    t.push(format!(" {}{}{}  {name:<20}{:<16}{:<11}{:<11}{:<8}{}{}", if b.hidden(p.net, paths) { "s" } else if p.reach { "*" } else { " " }, if p.best || p.beside { ">" } else { " " }, if inner { "i" } else { " " }, p.next.to_string(), p.med, if inner { p.pref.to_string() } else { String::new() }, if p.from.is_none() { 0 } else { p.weight }, line(p), p.origin));
                }
            }
        }
        // A network line without its route is a common mistake.
        let gone: Vec<String> = b.nets.iter().filter(|n| !paths.iter().any(|p| p.from.is_none() && p.net == **n)).map(|n| format!("% netzy: {n} is not announced: exactly this network is not in the routing table")).collect();
        t.extend(self.bgp_hints(&st, d));
        t.extend(gone);
        Reply { out: t.join("\n"), ..Default::default() }
    }

    /// One neighbour, one network, or what is said to and heard from a neighbour.
    fn bgp_more(&self, d: usize, kind: &str, a: &[String], st: &State, clock: &str) -> Reply {
        let dev = &self.devices[d];
        let vrp = dev.vendor.family() == Vendor::Huawei;
        let b = dev.bgp.as_ref().unwrap();
        let no = |t: String| Reply { out: if vrp { format!("Error: {t}") } else { format!("% {t}") }, error: Some("rejected"), closed: false };
        let me = st.ids.get(&d).copied().unwrap_or(Ip::UNSPECIFIED);
        let none = vec![];
        let paths = st.paths.get(&d).unwrap_or(&none);
        let talks = st.talks.get(&d).map(Vec::as_slice).unwrap_or(&[]);
        let line = |p: &Path| if p.path.is_empty() { if vrp { "Nil".into() } else { "Local".into() } } else { p.path.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" ") };
        let want: Option<Ip> = a.first().and_then(|x| x.split('/').next()).and_then(|x| x.parse().ok());
        let mut t: Vec<String> = vec![];
        match kind {
            "nei" => {
                for x in talks.iter().filter(|x| want.is_none_or(|w| w == x.peer)) {
                    let p = &b.peers[&x.peer];
                    let up = x.why.is_none();
                    let (keep, hold) = p.timers.or(b.timers).unwrap_or((60, 180));
                    let got = paths.iter().filter(|q| q.from.is_some_and(|f| f.0 == x.peer)).count();
                    let sent = self.bgp_told(d, x, st).len();
                    let theirs = x.dev.and_then(|e| st.ids.get(&e)).copied().filter(|_| up).unwrap_or(Ip::UNSPECIFIED);
                    let rules: Vec<(&str, &str, &String)> = vec![("Inbound", if vrp { "ip-prefix" } else { "prefix-list" }, &p.prefix_in), ("Outbound", if vrp { "ip-prefix" } else { "prefix-list" }, &p.prefix_out), ("Inbound", if vrp { "route-policy" } else { "route-map" }, &p.map_in), ("Outbound", if vrp { "route-policy" } else { "route-map" }, &p.map_out)];
                    if vrp {
                        t.push(format!("\n\t BGP Peer is {},  remote AS {}\n\t Type: {} link\n\t BGP version 4, Remote router ID {theirs}", x.peer, x.asn, if x.external { "EBGP" } else { "IBGP" }));
                        if let Some(g) = &p.group {
                            t.push(format!("\t Group ID : {g}"));
                        }
                        t.push(format!("\t BGP current state: {}{}", if up { "Established, Up for " } else { "Idle" }, if up { clock } else { "" }));
                        t.push(format!("\t Received total routes: {got}\n\t Advertised total routes: {sent}\n\t Configured: Active Hold Time: {hold} sec\tKeepalive Time:{keep} sec"));
                        if p.key.is_some() {
                            t.push("\t Authentication type configured: MD5".into());
                        }
                        if p.client {
                            t.push("\t It's route-reflector-client".into());
                        }
                        t.extend(rules.iter().filter(|r| !r.2.is_empty()).map(|(way, w, n)| format!("\t {} {w} is: {n}", if *way == "Inbound" { "Import" } else { "Export" })));
                    } else {
                        t.push(format!("BGP neighbor is {},  remote AS {}, {} link", x.peer, x.asn, if x.external { "external" } else { "internal" }));
                        if !p.desc.is_empty() {
                            t.push(format!(" Description: {}", p.desc));
                        }
                        if let Some(g) = &p.group {
                            t.push(format!(" Member of peer-group {g} for session parameters"));
                        }
                        t.push(format!("  BGP version 4, remote router ID {theirs}\n  BGP state = {}{}", if up { "Established, up for " } else if p.off { "Idle (Admin)" } else { "Idle" }, if up { clock } else { "" }));
                        t.push(format!("  Last read 00:00:05, last write 00:00:05, hold time is {hold}, keepalive interval is {keep} seconds"));
                        if up {
                            t.push("  Neighbor capabilities:\n    Route refresh: advertised and received(new)\n    Four-octets ASN Capability: advertised and received\n    Address family IPv4 Unicast: advertised and received".into());
                        }
                        t.push(format!("\n For address family: IPv4 Unicast\n  Prefixes Current: {sent} sent, {got} received"));
                        for (on, w) in [(p.client, "Route-Reflector Client"), (p.next_self, "NEXT_HOP is always this router for eBGP paths"), (p.community, "Community attribute sent to this neighbor"), (p.soft, "Inbound soft reconfiguration allowed"), (p.default, "Default information originate, default sent")] {
                            if on {
                                t.push(format!("  {w}"));
                            }
                        }
                        t.extend(rules.iter().filter(|r| !r.2.is_empty()).map(|(way, w, n)| if *w == "route-map" { format!("  Route map for {} advertisements is {n}", if *way == "Inbound" { "incoming" } else { "outgoing" }) } else { format!("  {way} update prefix filter list is {n}") }));
                        if let Some(h) = p.hops.filter(|_| x.external) {
                            t.push(format!("  External BGP neighbor may be up to {h} hops away."));
                        }
                        if p.key.is_some() {
                            t.push("  TCP session uses MD5 authentication".into());
                        }
                        if let (true, Some(m)) = (up, x.mine) {
                            t.push(format!("Local host: {m}, Foreign host: {}, Foreign port: 179", x.peer));
                        }
                        t.push(String::new());
                    }
                    t.extend(x.why.as_ref().map(|w| format!("% netzy: {}: {w}", x.peer)));
                }
                if t.is_empty() && want.is_some() {
                    return no("No such neighbor or address family".into());
                }
            }
            "net" => {
                let (w, len) = (want.unwrap(), a.get(1).and_then(|x| x.parse::<u8>().ok()).or(a[0].split_once('/').and_then(|x| x.1.parse().ok())));
                let Some(net) = paths.iter().map(|p| p.net).filter(|n| n.contains(w) && len.is_none_or(|l| l == n.len && n.ip == w)).max_by_key(|n| n.len) else { return no(if vrp { "The network does not exist.".into() } else { "Network not in table".into() }) };
                let l: Vec<&Path> = paths.iter().filter(|p| p.net == net).collect();
                let best = l.iter().position(|p| p.best).map(|x| x + 1);
                t.push(if vrp { format!("\n BGP local router ID : {me}\n Local AS number : {}\n Paths:   {} available, {} best\n BGP routing table entry information of {net}:", b.asn, l.len(), best.map(|_| 1).unwrap_or(0)) } else { format!("BGP routing table entry for {net}, version 2\nPaths: ({} available, {})", l.len(), best.map(|n| format!("best #{n}, table default")).unwrap_or("no best path".into())) });
                for p in l {
                    let origin = match p.origin { 'i' => if vrp { "igp" } else { "IGP" }, _ => "incomplete" };
                    let how = if p.from.is_none() { if vrp { "local" } else { "sourced, local" } } else if p.external { "external" } else { "internal" };
                    let (from, id) = p.from.unwrap_or((Ip::UNSPECIFIED, me));
                    let marks = crate::extra::texts(dev.vendor, &p.marks);
                    if vrp {
                        t.push(format!(" From: {from} ({id})\n Original nexthop: {}\n AS-path {}, origin {origin}, MED {}, localpref {}, pref-val {}, {}{how}{}\n", p.next, line(p), p.med, p.pref, if p.from.is_none() { 0 } else { p.weight }, if p.reach { "valid, " } else { "" }, if p.best { ", best" } else { "" }));
                        if !marks.is_empty() {
                            t.push(format!(" Community:<{}>", marks.replace(' ', ">, <")));
                        }
                    } else {
                        t.push(format!("  {}\n    {}{} from {from} ({id})\n      Origin {origin}, metric {}, localpref {}, weight {}, {}{how}{}{}", line(p), p.next, if p.reach { "" } else { " (inaccessible)" }, p.med, p.pref, p.weight, if p.reach { "valid, " } else { "" }, if p.best { ", best" } else { "" }, if marks.is_empty() { String::new() } else { format!("\n      Community: {marks}") }));
                    }
                }
            }
            _ => {
                let Some(x) = talks.iter().find(|x| Some(x.peer) == want) else { return no("No such neighbor or address family".into()) };
                if kind == "rec" && !b.peers[&x.peer].soft && !vrp {
                    return no(format!("Inbound soft reconfiguration not enabled on {}", x.peer));
                }
                let own: Vec<Path> = match kind {
                    "adv" => self.bgp_told(d, x, st),
                    // Before the rules, and after them.
                    "rec" if b.peers[&x.peer].soft || !vrp => match x.dev.filter(|_| x.why.is_none()) {
                        Some(e) => self.heard(d, e, x, st.paths.get(&e).unwrap_or(&none), st.ids.get(&e).copied().unwrap_or(x.peer), false),
                        None => vec![],
                    },
                    _ => paths.iter().filter(|p| p.from.is_some_and(|f| f.0 == x.peer)).cloned().collect(),
                };
                let head = if vrp { format!(" BGP Local router ID is {me}\n Total Number of Routes: {}\n      {:<20}{:<16}{:<8}{:<8}{:<8}{}", own.len(), "Network", "NextHop", "MED", "LocPrf", "PrefVal", "Path/Ogn") } else { format!("BGP local router ID is {me}\n     {:<18}{:<16}{:>7}{:>7}{:>7} {}", "Network", "Next Hop", "Metric", "LocPrf", "Weight", "Path") };
                t.push(head);
                for p in &own {
                    let path = p.path.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" ");
                    t.push(if vrp { format!(" {}   {:<20}{:<16}{:<8}{:<8}{:<8}{path}{}", if p.best || kind != "routes" { "*>" } else { "* " }, p.net.to_string(), p.next.to_string(), p.med, p.pref, p.weight, p.origin) } else { format!(" {}  {:<18}{:<16}{:>7}{:>7}{:>7} {path}{}{}", if p.best || kind != "routes" { "*>" } else { "* " }, p.net.to_string(), p.next.to_string(), p.med, p.pref, p.weight, if path.is_empty() { "" } else { " " }, p.origin) });
                }
                if !vrp {
                    t.push(format!("\nTotal number of prefixes {}", own.len()));
                }
                t.extend(x.why.as_ref().map(|w| format!("% netzy: {}: {w}", x.peer)));
            }
        }
        Reply { out: t.join("\n"), ..Default::default() }
    }

    /// What this router tells a neighbour, as the neighbour hears it before its own rules.
    fn bgp_told(&self, d: usize, x: &Talk, st: &State) -> Vec<Path> {
        let (Some(e), None) = (x.dev, &x.why) else { return vec![] };
        let Some(back) = st.talks.get(&e).and_then(|l| l.iter().find(|y| y.dev == Some(d) && y.why.is_none() && Some(y.peer) == x.mine)) else { return vec![] };
        let mut l = self.heard(e, d, back, st.paths.get(&d).map(Vec::as_slice).unwrap_or(&[]), st.ids.get(&d).copied().unwrap_or(x.peer), false);
        l.iter_mut().for_each(|p| (p.weight, p.best, p.beside) = (0, true, false));
        l
    }
}

/// What a policy does to the communities of a route.
fn mark(has: &mut Vec<u32>, s: &crate::rules::Step) {
    if !s.marks.is_empty() {
        if !s.add {
            has.clear();
        }
        has.extend(s.marks.iter().copied());
        has.sort();
        has.dedup();
    }
}

fn named(what: &str, name: &str, way: &str) -> Option<String> {
    (!name.is_empty()).then(|| format!("{what} {name} {way}"))
}

/// Groups and neighbours as they are written: the name, what is still to say about it, and its first lines.
/// What a neighbour has from its group is not repeated.
fn everybody(b: &Bgp, asn: &str, group: &str, vrp: bool) -> Vec<(String, Peer, Vec<String>)> {
    let mut out: Vec<(String, Peer, Vec<String>)> = vec![];
    for (n, g) in &b.groups {
        let mut first = vec![if vrp { format!("group {n}{}", if g.asn == b.asn { " internal" } else { " external" }) } else { group.to_string() }];
        if g.asn > 0 && !(vrp && g.asn == b.asn) {
            first.push(format!("{asn} {}", g.asn));
        }
        out.push((n.clone(), g.clone(), first));
    }
    for (ip, p) in &b.peers {
        let g = p.group.as_ref().and_then(|n| b.groups.get(n).map(|g| (n, g)));
        let mut first = vec![];
        if g.is_none_or(|g| g.1.asn == 0) {
            first.push(format!("{asn} {}", p.asn));
        }
        let mut x = p.clone();
        if let Some((n, g)) = g {
            first.push(format!("{group} {n}"));
            let text = |a: &mut String, b: &String| if a == b { a.clear() };
            text(&mut x.desc, &g.desc);
            text(&mut x.map_in, &g.map_in);
            text(&mut x.map_out, &g.map_out);
            text(&mut x.prefix_in, &g.prefix_in);
            text(&mut x.prefix_out, &g.prefix_out);
            x.source = x.source.filter(|v| g.source.as_ref() != Some(v));
            x.hops = x.hops.filter(|v| g.hops != Some(*v));
            x.weight = x.weight.filter(|v| g.weight != Some(*v));
            x.key = x.key.filter(|v| g.key.as_ref() != Some(v));
            x.timers = x.timers.filter(|v| g.timers != Some(*v));
            x.active = x.active.filter(|v| g.active != Some(*v));
            x.next_self &= !g.next_self;
            x.off &= !g.off;
            x.default &= !g.default;
            x.soft &= !g.soft;
            x.community &= !g.community;
            x.client &= !g.client;
        }
        out.push((ip.to_string(), x, first));
    }
    out
}

/// How many ways at once, in the words of each vendor.
fn multi(v: Vendor, b: &Bgp) -> Vec<String> {
    let (e, i) = b.multi;
    let (one, two, both) = match v {
        Vendor::Cisco | Vendor::Zte => ("maximum-paths", "maximum-paths ibgp", ""),
        Vendor::Arista | Vendor::Aruba => ("maximum-paths", "maximum-paths", "maximum-paths"),
        Vendor::Huawei => ("maximum load-balancing ebgp", "maximum load-balancing ibgp", "maximum load-balancing"),
        Vendor::Comware => ("balance ebgp", "balance ibgp", "balance"),
        _ => ("maximum-paths ebgp", "maximum-paths ibgp", ""),
    };
    if e == i && e > 0 && !both.is_empty() || matches!(v, Vendor::Arista | Vendor::Aruba) && e.max(i) > 0 {
        return vec![format!("{both} {}", e.max(i))];
    }
    [(e, one), (i, two)].into_iter().filter(|x| x.0 > 0).map(|(n, w)| format!("{w} {n}")).collect()
}

pub fn config(d: &Device) -> Vec<String> {
    let Some(b) = &d.bgp else { return vec![] };
    let mut t = vec![];
    let pid = d.ospf.as_ref().map(|o| o.process).unwrap_or(1);
    match d.vendor.kin() {
        Vendor::Cisco | Vendor::Arista => {
            let arista = d.vendor == Vendor::Arista;
            let pad = if arista { "   " } else { " " };
            let mut p = |s: String| t.push(format!("{pad}{s}"));
            if let Some(i) = b.id {
                p(format!("{}router-id {i}", if arista { "" } else { "bgp " }));
            }
            if b.quiet {
                p("no bgp default ipv4-unicast".into());
            }
            if let Some((k, h)) = b.timers {
                p(format!("timers bgp {k} {h}"));
            }
            multi(d.vendor, b).into_iter().for_each(&mut p);
            for (ip, x, first) in everybody(b, "remote-as", if arista { "peer group" } else { "peer-group" }, false) {
                first.into_iter().for_each(|l| p(format!("neighbor {ip} {l}")));
                for l in [
                    (!x.desc.is_empty()).then(|| format!("description {}", x.desc)),
                    x.off.then(|| "shutdown".into()),
                    x.hops.map(|h| format!("ebgp-multihop {h}")),
                    x.source.as_ref().map(|s| format!("update-source {s}")),
                    x.next_self.then(|| "next-hop-self".into()),
                    x.weight.map(|w| format!("weight {w}")),
                    x.default.then(|| "default-originate".into()),
                    x.key.as_ref().map(|k| format!("password {k}")),
                    x.timers.map(|(k, h)| format!("timers {k} {h}")),
                    x.client.then(|| "route-reflector-client".into()),
                    x.community.then(|| "send-community".into()),
                    x.soft.then(|| "soft-reconfiguration inbound".into()),
                    named("prefix-list", &x.prefix_in, "in"),
                    named("prefix-list", &x.prefix_out, "out"),
                    named("route-map", &x.map_in, "in"),
                    named("route-map", &x.map_out, "out"),
                    x.active.map(|a| a.to_string()),
                ]
                .into_iter()
                .flatten()
                {
                    p(match l.as_str() {
                        "true" => format!("neighbor {ip} activate"),
                        "false" => format!("no neighbor {ip} activate"),
                        _ => format!("neighbor {ip} {l}"),
                    });
                }
            }
            for (n, only) in &b.sums {
                p(format!("aggregate-address {}{}", if arista { n.to_string() } else { format!("{} {}", n.ip, n.mask()) }, if *only { " summary-only" } else { "" }));
            }
            for n in &b.nets {
                p(if arista { format!("network {n}") } else { format!("network {} mask {}", n.ip, n.mask()) });
            }
            for (on, w) in [(b.connected, "connected".to_string()), (b.statics, "static".into()), (b.ospf, if arista { "ospf".into() } else { format!("ospf {pid}") })] {
                if on {
                    p(format!("redistribute {w}"));
                }
            }
            crate::igp::shares(d, &b.share).into_iter().for_each(&mut p);
            t.insert(0, format!("router bgp {}", b.asn));
            t.push("!".into());
        }
        Vendor::Huawei | Vendor::Comware => {
            let hp = d.vendor == Vendor::Comware;
            // HPE takes what concerns routes only in the section for IPv4; Huawei everywhere.
            let mut inner: Vec<String> = vec![];
            let mut p = |s: String| t.push(format!(" {s}"));
            if let Some(i) = b.id {
                p(format!("router-id {i}"));
            }
            if b.quiet && !hp {
                p("undo default ipv4-unicast".into());
            }
            if let Some((k, h)) = b.timers {
                p(format!("timer keepalive {k} hold {h}"));
            }
            for (ip, x, first) in everybody(b, "as-number", "group", true) {
                first.into_iter().for_each(|l| p(if l.starts_with("group ") && ip.parse::<Ip>().is_err() { l } else { format!("peer {ip} {l}") }));
                for (route, l) in [
                    (false, (!x.desc.is_empty()).then(|| format!("description {}", x.desc))),
                    (false, x.off.then(|| "ignore".into())),
                    (false, x.hops.map(|h| format!("ebgp-max-hop {h}"))),
                    (false, x.source.as_ref().map(|s| format!("connect-interface {s}"))),
                    (false, x.key.as_ref().map(|k| format!("password {} {k}", if hp { "simple" } else { "cipher" }))),
                    (false, x.timers.map(|(k, h)| format!("timer keepalive {k} hold {h}"))),
                    (true, x.next_self.then(|| "next-hop-local".into())),
                    (true, x.weight.map(|w| format!("preferred-value {w}"))),
                    (true, x.default.then(|| "default-route-advertise".into())),
                    (true, x.client.then(|| "reflect-client".into())),
                    (true, x.community.then(|| "advertise-community".into())),
                    (true, x.soft.then(|| "keep-all-routes".into())),
                    (true, named(if hp { "prefix-list" } else { "ip-prefix" }, &x.prefix_in, "import")),
                    (true, named(if hp { "prefix-list" } else { "ip-prefix" }, &x.prefix_out, "export")),
                    (true, named("route-policy", &x.map_in, "import")),
                    (true, named("route-policy", &x.map_out, "export")),
                    (true, x.active.map(|a| if a { "enable".to_string() } else { "undo".to_string() }).or((hp && ip.parse::<Ip>().is_ok() && b.peers[&ip.parse().unwrap()].active.is_none()).then(|| "enable".into()))),
                ] {
                    let Some(l) = l else { continue };
                    let l = if l == "undo" { format!("undo peer {ip} enable") } else { format!("peer {ip} {l}") };
                    if hp && route { inner.push(l) } else { p(l) }
                }
            }
            inner.extend(multi(d.vendor, b));
            for (n, only) in &b.sums {
                inner.push(format!("aggregate {} {}{}", n.ip, n.mask(), if *only { " detail-suppressed" } else { "" }));
            }
            for n in &b.nets {
                inner.push(format!("network {} {}", n.ip, n.mask()));
            }
            for (on, w) in [(b.connected, "direct".to_string()), (b.statics, "static".into()), (b.ospf, format!("ospf {pid}"))] {
                if on {
                    inner.push(format!("import-route {w}"));
                }
            }
            inner.extend(crate::igp::shares(d, &b.share));
            if hp {
                p("address-family ipv4 unicast".into());
            }
            inner.into_iter().for_each(|l| p(if hp { format!(" {l}") } else { l }));
            t.insert(0, format!("bgp {}", b.asn));
            t.push("#".into());
        }
        Vendor::Aruba => {
            t.push(format!("router bgp {}", b.asn));
            t.extend(b.id.map(|i| format!("    bgp router-id {i}")));
            let mut inner = vec![];
            for (ip, x) in &b.peers {
                t.push(format!("    neighbor {ip} remote-as {}", x.asn));
                let mut p = |l: String| t.push(format!("    neighbor {ip} {l}"));
                if !x.desc.is_empty() {
                    p(format!("description {}", x.desc));
                }
                if x.off {
                    p("shutdown".into());
                }
                x.hops.into_iter().for_each(|h| p(format!("ebgp-multihop {h}")));
                x.source.iter().for_each(|s| p(format!("update-source {s}")));
                x.key.iter().for_each(|k| p(format!("password plaintext {k}")));
                x.timers.iter().for_each(|(k, h)| p(format!("timers {k} {h}")));
                inner.push(format!("{}neighbor {ip} activate", if x.active == Some(false) { "no " } else { "" }));
                for (on, w) in [(x.next_self, "next-hop-self".to_string()), (x.weight.is_some(), format!("weight {}", x.weight.unwrap_or(0))), (x.default, "default-originate".into()), (x.client, "route-reflector-client".into()), (x.soft, "soft-reconfiguration inbound".into()), (x.community, "send-community standard".into())] {
                    if on {
                        inner.push(format!("neighbor {ip} {w}"));
                    }
                }
                for l in [named("prefix-list", &x.prefix_in, "in"), named("prefix-list", &x.prefix_out, "out"), named("route-map", &x.map_in, "in"), named("route-map", &x.map_out, "out")].into_iter().flatten() {
                    inner.push(format!("neighbor {ip} {l}"));
                }
            }
            t.extend(b.timers.map(|(k, h)| format!("    timers bgp {k} {h}")));
            t.extend(multi(d.vendor, b).into_iter().map(|l| format!("    {l}")));
            inner.extend(b.sums.iter().map(|(n, only)| format!("aggregate-address {n}{}", if *only { " summary-only" } else { "" })));
            inner.extend(b.nets.iter().map(|n| format!("network {n}")));
            for (on, w) in [(b.connected, "connected"), (b.statics, "static"), (b.ospf, "ospf")] {
                if on {
                    inner.push(format!("redistribute {w}"));
                }
            }
            inner.extend(crate::igp::shares(d, &b.share));
            t.push("    address-family ipv4 unicast".into());
            t.extend(inner.into_iter().map(|l| format!("        {l}")));
            t.push("    exit-address-family".into());
        }
        _ => {}
    }
    t
}

/// `names`: old and new names of the interfaces.
pub fn convert(n: &mut Device, from: Vendor, names: &[(String, String)], notes: &mut Vec<String>) {
    let to = n.vendor;
    if to == Vendor::Zte && n.communities.keys().any(|k| !k.parse::<u8>().is_ok_and(|n| (1..100).contains(&n))) {
        // Lists have numbers there, no names.
        for name in n.communities.keys().filter(|k| !k.parse::<u8>().is_ok_and(|n| (1..100).contains(&n))).cloned().collect::<Vec<_>>() {
            let l = n.communities.remove(&name).unwrap();
            // The same name always gets the same number, so that what is asked for again is not made twice.
            let first = name.bytes().fold(0u32, |a, b| (a * 31 + b as u32) % 99);
            let free = (0..99).map(|k| ((first + k) % 99 + 1).to_string()).find(|x| n.communities.get(x).is_none_or(|o| o.iter().any(|m| l.contains(m)))).unwrap_or("99".into());
            n.policies.values_mut().flatten().filter(|s| s.comm == name).for_each(|s| s.comm = free.clone());
            notes.push(format!("Rules for routes: the community list {name} is called {free} there"));
            n.communities.insert(free, l);
        }
    }
    if to == Vendor::Nokia {
        let odd: Vec<String> = n.communities.iter().filter(|x| crate::extra::srl_set(x.1).is_none()).map(|x| x.0.clone()).collect();
        for name in odd {
            // One step for each line that looks for something of its own.
            let l: Vec<crate::extra::Marked> = n.communities.remove(&name).unwrap().into_iter().filter(|m| m.permit).collect();
            let part = |k: usize| format!("{name}-{}", k + 1);
            for steps in n.policies.values_mut() {
                while let Some(k) = steps.iter().position(|s| s.comm == name) {
                    let s = steps.remove(k);
                    steps.splice(k..k, (0..l.len()).map(|i| crate::rules::Step { comm: part(i), ..s.clone() }).collect::<Vec<_>>());
                    steps.iter_mut().enumerate().for_each(|(k, s)| s.seq = (k as u32 + 1) * 10);
                }
            }
            for (i, m) in l.into_iter().enumerate() {
                n.communities.insert(part(i), vec![m]);
            }
            notes.push(format!("Rules for routes: the community list {name} became one set for each line; what it refuses was left out"));
        }
    }
    if matches!(to, Vendor::Juniper | Vendor::Mikrotik) && n.communities.values().flatten().any(|m| !m.permit) {
        notes.push(format!("Rules for routes: lines of community lists that refuse were left out: {} only says what is looked for", to.language()));
        n.communities.values_mut().for_each(|l| l.retain(|m| m.permit));
        n.communities.retain(|_, l| !l.is_empty());
    }
    let marks = n.uses_marks();
    if let Some(b) = n.bgp.as_mut().filter(|_| from.written() && !to.written() && marks) {
        // There they are always sent along.
        b.peers.values_mut().for_each(|p| p.community = true);
    }
    let Some(b) = &mut n.bgp else {
        if matches!(to, Vendor::Aruba | Vendor::Zte) || to.written() {
            crate::policy::convert(n, notes);
        }
        return;
    };
    if to == Vendor::Comware && b.quiet {
        // There this is always so.
        b.quiet = false;
        b.peers.values_mut().for_each(|p| p.active = p.active.is_none_or(|a| !a).then_some(false));
    }
    if to.written() {
        if b.peers.values().any(|p| p.weight.is_some()) {
            notes.push(format!("BGP: the weight of a neighbour was left out: {} has none", to.language()));
            b.peers.values_mut().for_each(|p| p.weight = None);
        }
        if to != Vendor::Mikrotik && b.peers.values().any(|p| p.default) && !n.routes.iter().any(|r| r.net.len == 0) {
            notes.push(format!("BGP: {} announces the default route only while the device has one itself", to.language()));
        }
    }
    if matches!(from, Vendor::Arista | Vendor::Aruba) && from != to && b.multi.0 > 0 {
        // One word there for both kinds of neighbours: it is about those this router has.
        b.multi = if b.peers.values().any(|p| p.asn != b.asn) { (b.multi.0, 0) } else { (0, b.multi.0) };
    }
    match to {
        _ if b.multi == (0, 0) => {}
        Vendor::Mikrotik => {
            b.multi = (0, 0);
            notes.push("BGP: several equally good ways at once were left out: netzy does not write it for RouterOS".into());
        }
        // One word for both, or only whether at all.
        Vendor::Arista | Vendor::Aruba => b.multi = (b.multi.0.max(b.multi.1), b.multi.0.max(b.multi.1)),
        Vendor::Juniper => b.multi = (if b.multi.0 > 1 { 16 } else { 0 }, if b.multi.1 > 1 { 16 } else { 0 }),
        _ => {}
    }
    if matches!(to, Vendor::Aruba | Vendor::Zte) {
        if to == Vendor::Zte && b.quiet {
            // ZTE sends IPv4 to everybody.
            b.quiet = false;
            b.peers.values_mut().for_each(|p| p.off |= !p.active.unwrap_or(false));
        }
        if to == Vendor::Zte {
            b.peers.values_mut().for_each(|p| (p.off, p.active) = (p.off || p.active == Some(false), None));
        }
        b.groups.clear();
        b.peers.values_mut().for_each(|p| p.group = None);
    }
    if to.written() {
        crate::policy::alone(b, to, notes);
        if to == Vendor::Mikrotik && !b.sums.is_empty() {
            let sums = std::mem::take(&mut b.sums);
            for (s, only) in sums {
                if !b.nets.contains(&s) {
                    b.nets.push(s);
                }
                if !n.routes.iter().any(|r| r.net == s) {
                    n.routes.push(Static { net: s, via: None, out: Some(to.null().into()), distance: 254, name: String::new() });
                }
                if only {
                    notes.push(format!("BGP: RouterOS tells the summary {s} together with its parts; a filter at output.filter-chain keeps them back"));
                }
            }
            b.nets.sort();
        }
    }
    for s in b.peers.values_mut().chain(b.groups.values_mut()).filter_map(|p| p.source.as_mut()) {
        if let Some(x) = names.iter().find(|x| x.0 == *s) {
            *s = x.1.clone();
        }
    }
    if matches!(to, Vendor::Aruba | Vendor::Zte) || to.written() {
        crate::policy::convert(n, notes);
    }
}
