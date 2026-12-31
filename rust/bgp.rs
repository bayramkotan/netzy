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
        let b = Arc::new(self.at_rest(|l| l.trade()));
        let mut m = self.memo.lock().unwrap();
        if m.keep > 0 {
            m.bgp = Some(b.clone());
        }
        b
    }

    fn trade(&self) -> State {
        let mut s = State::default();
        let on: Vec<usize> = (0..self.devices.len()).filter(|&d| self.devices[d].on && self.devices[d].bgp.is_some() && self.devices[d].routes_packets()).collect();
        let tables: BTreeMap<usize, Vec<Route>> = on.iter().map(|&d| (d, self.table_without(d))).collect();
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
        let own: BTreeMap<usize, Vec<Path>> = on.iter().map(|&d| (d, self.originate(d, &tables[&d]))).collect();
        let mut rib: BTreeMap<usize, Vec<Path>> = own.clone();
        rib.iter_mut().for_each(|(d, l)| self.choose(*d, l, &tables[d]));
        // Everybody tells everybody until nothing new is heard. With strange weights that could go on for ever.
        for _ in 0..4 * on.len() + 8 {
            let mut new = own.clone();
            for &d in &on {
                for t in s.talks[&d].iter().filter(|t| t.why.is_none()) {
                    let e = t.dev.unwrap();
                    new.get_mut(&d).unwrap().extend(self.heard(d, e, t, &rib[&e], s.ids.get(&e).copied().unwrap_or(t.peer)));
                }
            }
            new.iter_mut().for_each(|(d, l)| self.choose(*d, l, &tables[d]));
            if new == rib {
                break;
            }
            rib = new;
        }
        for (d, l) in &rib {
            let own = self.devices[*d].vendor;
            let list = l
                .iter()
                .filter(|p| p.best && p.from.is_some())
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

    fn originate(&self, d: usize, table: &[Route]) -> Vec<Path> {
        let b = self.devices[d].bgp.as_ref().unwrap();
        let mut out: Vec<Path> = vec![];
        let mut add = |r: &Route, origin: char| {
            if !out.iter().any(|p| p.net == r.net) {
                out.push(Path { net: r.net, next: Ip::UNSPECIFIED, path: vec![], weight: 32768, pref: 100, med: r.metric, origin, external: false, from: None, metric: 0, reach: true, best: false });
            }
        };
        for n in &b.nets {
            // Exactly this network has to be in the table.
            table.iter().filter(|r| r.net == *n && r.code != 'L').take(1).for_each(|r| add(r, 'i'));
        }
        for r in table.iter().filter(|r| r.net.len > 0) {
            if r.code == 'C' && b.connected || r.code == 'S' && b.statics || r.code == 'O' && b.ospf {
                add(r, '?');
            }
        }
        out
    }

    /// What `d` hears from `e`.
    fn heard(&self, d: usize, e: usize, t: &Talk, best: &[Path], id: Ip) -> Vec<Path> {
        let (me, you) = (self.devices[d].bgp.as_ref().unwrap(), self.devices[e].bgp.as_ref().unwrap());
        let mine = t.mine.unwrap();
        let theirs = &you.peers[&mine];
        let base = |net: Net, next: Ip, path: Vec<u32>, origin: char, med: u32, pref: u32| Path {
            net, next, path, weight: me.peers[&t.peer].weight.unwrap_or(0), pref, med, origin, external: t.external, from: Some((t.peer, id)), metric: 0, reach: false, best: false,
        };
        let mut out: Vec<Path> = best
            .iter()
            .filter(|p| p.best && !(theirs.default && p.net.len == 0))
            // From inside to inside nobody passes on: everybody has to know everybody.
            .filter(|p| t.external || p.from.is_none() || p.external)
            .filter(|p| p.from.is_none_or(|f| f.0 != mine))
            .filter_map(|p| {
                if t.external {
                    let path: Vec<u32> = [&[you.asn][..], &p.path].concat();
                    // The own number in it: this way leads in a circle.
                    (!path.contains(&me.asn)).then(|| base(p.net, t.peer, path, p.origin, if p.from.is_none() { p.med } else { 0 }, 100))
                } else {
                    let next = if p.from.is_none() || theirs.next_self { t.peer } else { p.next };
                    Some(base(p.net, next, p.path.clone(), p.origin, p.med, p.pref))
                }
            })
            .collect();
        if theirs.default {
            out.push(base(Net::new(Ip::UNSPECIFIED, 0), t.peer, if t.external { vec![you.asn] } else { vec![] }, 'i', 0, 100));
        }
        out
    }

    fn choose(&self, d: usize, l: &mut Vec<Path>, table: &[Route]) {
        let _ = d;
        for p in l.iter_mut().filter(|p| p.from.is_some()) {
            let w = way(table, p.next).filter(|r| r.code != 'L');
            p.reach = w.is_some();
            p.metric = w.map(|r| r.metric).unwrap_or(0);
        }
        let rank = |p: &Path| (p.weight, p.pref, p.from.is_none(), Reverse(p.path.len()), p.origin == 'i', p.external, Reverse(p.metric), Reverse(p.from.map(|f| f.1)), Reverse(p.from.map(|f| f.0)));
        l.sort_by(|a, b| (a.net, Reverse(rank(a))).cmp(&(b.net, Reverse(rank(b)))));
        let mut done = None;
        for p in l.iter_mut() {
            p.best = p.reach && done != Some(p.net);
            if p.best {
                done = Some(p.net);
            }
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
                let Some(p) = b.peers.get_mut(&ip(0)) else {
                    return no(if vrp { "The peer does not exist; its AS number comes first (peer as-number).".into() } else { "Specify remote-as or peer-group commands first".into() });
                };
                match w {
                    "source" => p.source = source,
                    "hops" => p.hops = (!off).then(|| a.get(1).and_then(|x| x.parse().ok()).unwrap_or(255)),
                    "self" => p.next_self = !off,
                    "shut" => p.off = !off,
                    "desc" => p.desc = desc,
                    "weight" => p.weight = (!off).then(|| num(1) as u16),
                    "default" => p.default = !off,
                    _ => {}
                }
            }
        }
        ok()
    }

    /// Why sessions do not come up, below what a device says.
    pub(crate) fn bgp_hints(&self, st: &State, d: usize) -> Vec<String> {
        st.talks.get(&d).into_iter().flatten().filter_map(|t| Some(format!("% netzy: {}: {}", t.peer, t.why.as_ref()?))).collect()
    }

    pub(crate) fn bgp_show(&self, d: usize, id: &str) -> Reply {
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
        match (id.ends_with("sum"), vrp) {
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
                    t.push(format!(" {}{}{} {name:<18}{:<16}{:>7}{:>7}{:>7} {}", if p.reach { "*" } else { " " }, if p.best { ">" } else { " " }, if inner { "i" } else { " " }, p.next.to_string(), if p.from.is_none() || inner { p.med.to_string() } else if p.med > 0 { p.med.to_string() } else { String::new() }, if inner { p.pref.to_string() } else { String::new() }, p.weight, [line(p), p.origin.to_string()].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" ")));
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
                    t.push(format!(" {}{}{}  {name:<20}{:<16}{:<11}{:<11}{:<8}{}{}", if p.reach { "*" } else { " " }, if p.best { ">" } else { " " }, if inner { "i" } else { " " }, p.next.to_string(), p.med, if inner { p.pref.to_string() } else { String::new() }, if p.from.is_none() { 0 } else { p.weight }, line(p), p.origin));
                }
            }
        }
        // A network line without its route is a common mistake.
        let gone: Vec<String> = b.nets.iter().filter(|n| !paths.iter().any(|p| p.from.is_none() && p.net == **n)).map(|n| format!("% netzy: {n} is not announced: exactly this network is not in the routing table")).collect();
        t.extend(self.bgp_hints(&st, d));
        t.extend(gone);
        Reply { out: t.join("\n"), ..Default::default() }
    }
}

pub fn config(d: &Device) -> Vec<String> {
    let Some(b) = &d.bgp else { return vec![] };
    let mut t = vec![];
    let pid = d.ospf.as_ref().map(|o| o.process).unwrap_or(1);
    match d.vendor {
        Vendor::Cisco | Vendor::Arista => {
            let arista = d.vendor == Vendor::Arista;
            let pad = if arista { "   " } else { " " };
            let mut p = |s: String| t.push(format!("{pad}{s}"));
            if let Some(i) = b.id {
                p(format!("{}router-id {i}", if arista { "" } else { "bgp " }));
            }
            for (ip, x) in &b.peers {
                p(format!("neighbor {ip} remote-as {}", x.asn));
                for l in [
                    (!x.desc.is_empty()).then(|| format!("description {}", x.desc)),
                    x.off.then(|| "shutdown".into()),
                    x.hops.map(|h| format!("ebgp-multihop {h}")),
                    x.source.as_ref().map(|s| format!("update-source {s}")),
                    x.next_self.then(|| "next-hop-self".into()),
                    x.weight.map(|w| format!("weight {w}")),
                    x.default.then(|| "default-originate".into()),
                ]
                .into_iter()
                .flatten()
                {
                    p(format!("neighbor {ip} {l}"));
                }
            }
            for n in &b.nets {
                p(if arista { format!("network {n}") } else { format!("network {} mask {}", n.ip, n.mask()) });
            }
            for (on, w) in [(b.connected, "connected".to_string()), (b.statics, "static".into()), (b.ospf, if arista { "ospf".into() } else { format!("ospf {pid}") })] {
                if on {
                    p(format!("redistribute {w}"));
                }
            }
            t.insert(0, format!("router bgp {}", b.asn));
            t.push("!".into());
        }
        Vendor::Huawei | Vendor::Comware => {
            let hp = d.vendor == Vendor::Comware;
            let mut p = |s: String| t.push(format!(" {s}"));
            if let Some(i) = b.id {
                p(format!("router-id {i}"));
            }
            for (ip, x) in &b.peers {
                p(format!("peer {ip} as-number {}", x.asn));
                for l in [
                    (!x.desc.is_empty()).then(|| format!("description {}", x.desc)),
                    x.off.then(|| "ignore".into()),
                    x.hops.map(|h| format!("ebgp-max-hop {h}")),
                    x.source.as_ref().map(|s| format!("connect-interface {s}")),
                    x.next_self.then(|| "next-hop-local".into()),
                    x.weight.map(|w| format!("preferred-value {w}")),
                    x.default.then(|| "default-route-advertise".into()),
                ]
                .into_iter()
                .flatten()
                {
                    p(format!("peer {ip} {l}"));
                }
            }
            for n in &b.nets {
                p(format!("network {} {}", n.ip, n.mask()));
            }
            for (on, w) in [(b.connected, "direct".to_string()), (b.statics, "static".into()), (b.ospf, format!("ospf {pid}"))] {
                if on {
                    p(format!("import-route {w}"));
                }
            }
            let _ = hp;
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
                inner.push(format!("neighbor {ip} activate"));
                for (on, w) in [(x.next_self, "next-hop-self".to_string()), (x.weight.is_some(), format!("weight {}", x.weight.unwrap_or(0))), (x.default, "default-originate".into())] {
                    if on {
                        inner.push(format!("neighbor {ip} {w}"));
                    }
                }
            }
            inner.extend(b.nets.iter().map(|n| format!("network {n}")));
            for (on, w) in [(b.connected, "connected"), (b.statics, "static"), (b.ospf, "ospf")] {
                if on {
                    inner.push(format!("redistribute {w}"));
                }
            }
            t.push("    address-family ipv4 unicast".into());
            t.extend(inner.into_iter().map(|l| format!("        {l}")));
            t.push("    exit-address-family".into());
        }
        _ => {}
    }
    t
}

/// `names`: old and new names of the interfaces.
pub fn convert(n: &mut Device, names: &[(String, String)], notes: &mut Vec<String>) {
    let to = n.vendor;
    let Some(b) = &mut n.bgp else { return };
    if to.written() {
        if b.peers.values().any(|p| p.weight.is_some()) {
            notes.push(format!("BGP: the weight of a neighbour was left out: {} has none", to.language()));
            b.peers.values_mut().for_each(|p| p.weight = None);
        }
        if to != Vendor::Mikrotik && b.peers.values().any(|p| p.default) && !n.routes.iter().any(|r| r.net.len == 0) {
            notes.push(format!("BGP: {} announces the default route only while the device has one itself", to.language()));
        }
    }
    for s in b.peers.values_mut().filter_map(|p| p.source.as_mut()) {
        if let Some(x) = names.iter().find(|x| x.0 == *s) {
            *s = x.1.clone();
        }
    }
}
