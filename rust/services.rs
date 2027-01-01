//! Addresses from a server (DHCP) and one address for many (NAT). One model for all vendors, every language has its own words.
use crate::ios::{At, Reply, Session};
use crate::model::*;
use crate::net::*;

/// Addresses to give away.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Pool {
    pub net: Option<Net>,
    pub gateway: Option<Ip>,
    pub dns: Vec<Ip>,
    /// Only these, when there are any.
    pub ranges: Vec<(Ip, Ip)>,
    /// Never these.
    pub skip: Vec<(Ip, Ip)>,
}

/// What `list` permits leaves `out` with the address of that interface.
#[derive(Clone, PartialEq, Debug)]
pub struct Nat {
    pub list: String,
    pub out: String,
    /// Cisco: the route-map that ties the list to the interface. Without one the first list that fits decides,
    /// whichever way the packet leaves.
    pub map: String,
}

/// A conversation that crossed the translation.
#[derive(Clone, Debug)]
pub struct Talk {
    pub inside: Ip,
    pub outside: Ip,
    pub to: Ip,
    pub id: u16,
    pub l4: &'static str,
}

pub type Span = (Ip, Ip);

/// The spans without what lies in `less`.
pub(crate) fn without(spans: &[Span], less: &[Span]) -> Vec<Span> {
    let mut now: Vec<(u32, u32)> = spans.iter().map(|s| (s.0.into(), s.1.into())).collect();
    for l in less {
        let (a, b): (u32, u32) = (l.0.into(), l.1.into());
        now = now
            .into_iter()
            .flat_map(|(x, y)| {
                if b < x || a > y {
                    return vec![(x, y)];
                }
                let mut r = vec![];
                if a > x {
                    r.push((x, a - 1));
                }
                if b < y {
                    r.push((b + 1, y));
                }
                r
            })
            .collect();
    }
    now.sort();
    now.into_iter().map(|(a, b)| (Ip::from(a), Ip::from(b))).collect()
}

fn hosts(n: Net) -> Span {
    let (a, b) = (u32::from(n.network()), u32::from(n.broadcast()));
    if n.len >= 31 { (Ip::from(a), Ip::from(b)) } else { (Ip::from(a + 1), Ip::from(b - 1)) }
}

impl Vendor {
    /// Can hand out addresses. SR Linux only passes the question on.
    pub fn leases(self) -> bool {
        self != Vendor::Nokia
    }
    /// Translates addresses. AOS-CX and SR Linux do not.
    pub fn translates(self) -> bool {
        !matches!(self, Vendor::Nokia | Vendor::Aruba | Vendor::Dell)
    }
    /// Does it say of every interface whether it is inside or outside?
    pub fn sides(self) -> bool {
        self.twin() == Vendor::Cisco || self == Vendor::Zte
    }
    /// Answers at every interface once it is a server, without a word there.
    fn everywhere(self) -> bool {
        matches!(self, Vendor::Cisco | Vendor::Aruba | Vendor::Comware | Vendor::Ruijie | Vendor::Dell)
    }
}

impl Device {
    /// What a pool can really give, in order.
    pub fn free(&self, p: &Pool) -> Vec<Span> {
        let Some(n) = p.net else { return vec![] };
        let all = if p.ranges.is_empty() { vec![hosts(n)] } else { p.ranges.clone() };
        let mut less = p.skip.clone();
        less.extend(self.excluded.iter().copied());
        less.extend(p.gateway.map(|g| (g, g)));
        without(&all, &less)
    }

    pub fn serves(&self, i: usize) -> bool {
        !self.pools.is_empty() && (self.dhcp_on || matches!(self.vendor.twin(), Vendor::Cisco | Vendor::Arista)) && (self.vendor.everywhere() || self.ifaces[i].serve)
    }

    /// The rules for packets that go from one interface to the other, the first that fits decides.
    fn rules(&self, from: usize, out: usize) -> Vec<Nat> {
        let cisco = self.vendor.twin() == Vendor::Cisco;
        if self.vendor.sides() && (self.ifaces[from].nat_side, self.ifaces[out].nat_side) != (Some(true), Some(false)) {
            return vec![];
        }
        let name = &self.ifaces[out].name;
        self.nat
            .iter()
            .filter(|r| if r.map.is_empty() { cisco || r.out == *name } else { self.policies.get(&r.map).and_then(|l| l.first()).is_some_and(|m| m.out.is_empty() || m.out == *name) })
            .map(|r| Nat { list: self.policies.get(&r.map).and_then(|l| l.first()).map(|m| m.list.clone()).unwrap_or(r.list.clone()), ..r.clone() })
            .collect()
    }
}

// ---- on the wire ----

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Say {
    Discover,
    Offer,
    Request,
    Ack,
}
impl Say {
    pub fn name(self) -> &'static str {
        match self {
            Say::Discover => "discover",
            Say::Offer => "offer",
            Say::Request => "request",
            Say::Ack => "ack",
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Dhcp {
    pub say: Say,
    pub id: u32,
    pub client: Mac,
    /// The address on offer, with its network.
    pub yours: Net,
    pub relay: Ip,
    pub server: Ip,
    pub gateway: Option<Ip>,
    pub dns: Vec<Ip>,
}

impl Lab {
    /// A computer asks for an address, with everything on the wire.
    pub fn ask_address(&mut self, d: usize) -> Result<Net, String> {
        let dev = &mut self.devices[d];
        if dev.kind != Kind::Host || !dev.ifaces[0].client {
            return Err(format!("{} does not ask for an address (ip dhcp)", dev.name));
        }
        if !dev.on {
            return Err(format!("{} is switched off", dev.name));
        }
        dev.ifaces[0].ips.clear();
        dev.gateway = None;
        dev.arp.clear();
        let mac = dev.ifaces[0].mac;
        self.dhcp_id = self.dhcp_id.wrapping_add(1);
        let m = Dhcp { say: Say::Discover, id: self.dhcp_id, client: mac, yours: Net::new(Ip::UNSPECIFIED, 0), relay: Ip::UNSPECIFIED, server: Ip::UNSPECIFIED, gateway: None, dns: vec![] };
        self.hold();
        // It asks again when nothing comes: routers lose a packet while they look for the next one.
        for _ in 0..6 {
            self.shout(d, 0, Ip::UNSPECIFIED, m.clone());
            self.settle();
            if !self.devices[d].ifaces[0].ips.is_empty() {
                break;
            }
            self.now += 1_000_000;
        }
        self.release();
        self.devices[d].ifaces[0].ips.first().copied().ok_or_else(|| "nobody offered an address".into())
    }

    fn shout(&mut self, d: usize, i: usize, src: Ip, m: Dhcp) {
        let ttl = if self.devices[d].kind == Kind::Host { 64 } else { 255 };
        self.l2_out(d, i, Mac::BROADCAST, Payload::Ip(Packet { src, dst: Ip::BROADCAST, ttl, size: 328, l4: L4::Dhcp(Box::new(m)) }));
    }

    /// Computers that ask for an address and have none get one, without a trace.
    pub fn give_addresses(&mut self) {
        let ask: Vec<usize> = (0..self.devices.len())
            .filter(|&d| {
                let v = &self.devices[d];
                v.kind == Kind::Host && v.on && v.ifaces[0].client && self.up(d, 0) && !self.lent(d)
            })
            .collect();
        if ask.is_empty() {
            return;
        }
        if !self.devices.iter().any(|d| d.on && !d.pools.is_empty()) {
            for d in ask {
                self.devices[d].ifaces[0].ips.clear();
                self.devices[d].gateway = None;
            }
            return;
        }
        let (events, seq) = (std::mem::take(&mut self.events), self.next_seq);
        for d in ask {
            let _ = self.ask_address(d);
        }
        (self.events, self.next_seq) = (events, seq);
    }

    /// Is what a computer was given still what its server would say?
    fn lent(&self, d: usize) -> bool {
        let v = &self.devices[d];
        let (Some(n), mac) = (v.ifaces[0].ips.first(), v.ifaces[0].mac) else { return false };
        self.devices.iter().any(|s| {
            s.leases.get(&n.ip).filter(|l| l.0 == mac).and_then(|l| s.pools.get(&l.1)).is_some_and(|p| {
                p.gateway == v.gateway && p.net.is_some_and(|x| x.len == n.len && x.contains(n.ip)) && s.free(p).iter().any(|x| x.0 <= n.ip && n.ip <= x.1)
            })
        })
    }

    pub(crate) fn dhcp_in(&mut self, d: usize, i: usize, p: Packet, mut m: Dhcp) {
        let none = Ip::UNSPECIFIED;
        let asks = matches!(m.say, Say::Discover | Say::Request);
        let dev = &self.devices[d];
        if dev.kind == Kind::Host {
            if m.client != dev.ifaces[0].mac || asks || m.id != self.dhcp_id {
                return self.log(d, Some(i), "drop", "DHCP for another computer".into(), None);
            }
            if m.say == Say::Offer {
                self.log(d, Some(i), "dhcp", format!("takes the offer of {}: {}", m.server, m.yours.ip), None);
                m.say = Say::Request;
                m.relay = none;
                return self.shout(d, i, none, m);
            }
            let v = &mut self.devices[d];
            v.ifaces[0].ips = vec![m.yours];
            v.gateway = m.gateway;
            v.arp.clear();
            return self.log(d, Some(i), "dhcp", format!("has the address {} now", m.yours), None);
        }
        let mine = dev.ifaces[i].ips.first().map(|n| n.ip);
        if !asks {
            // An answer on its way through the relay.
            return match self.owns(d, m.relay).filter(|_| m.relay != none) {
                Some(o) => {
                    self.log(d, Some(o), "dhcp", format!("passes the answer of {} on", m.server), None);
                    self.shout(d, o, m.relay, m)
                }
                None => self.log(d, Some(i), "drop", "DHCP answer that nobody here asked for".into(), None),
            };
        }
        if m.relay == none && !dev.ifaces[i].relay.is_empty() {
            let Some(me) = mine else { return };
            for s in dev.ifaces[i].relay.clone() {
                self.log(d, Some(i), "dhcp", format!("passes the question on to {s}"), None);
                let m = Dhcp { relay: me, ..m.clone() };
                self.send_ip(d, Packet { src: me, dst: s, ttl: 255, size: 328, l4: L4::Dhcp(Box::new(m)) });
            }
            return;
        }
        if !dev.serves(i) {
            return self.log(d, Some(i), "drop", "no DHCP server here".into(), None);
        }
        let near = if m.relay == none { mine } else { Some(m.relay) };
        let Some((name, pool)) = near.and_then(|x| dev.pools.iter().find(|q| q.1.net.is_some_and(|n| n.contains(x)))).map(|(n, p)| (n.clone(), p.clone())) else {
            let at = near.map(|n| n.to_string()).unwrap_or("an interface without address".into());
            return self.log(d, Some(i), "drop", format!("no address pool for the network of {at}"), None);
        };
        if m.say == Say::Request && Some(m.server) != mine && self.owns(d, m.server).is_none() {
            return self.log(d, Some(i), "drop", format!("the computer chose {}", m.server), None);
        }
        let used = |ip: Ip| dev.leases.get(&ip).is_some_and(|l| l.0 != m.client) || self.devices.iter().any(|x| x.ifaces.iter().any(|f| f.gates.values().any(|g| g.ip == Some(ip)) || f.ips.iter().any(|n| n.ip == ip)));
        let spans = dev.free(&pool);
        let fits = |ip: Ip| spans.iter().any(|s| s.0 <= ip && ip <= s.1);
        let had = dev.leases.iter().filter(|l| l.1 .0 == m.client && l.1 .1 == name).map(|l| *l.0).find(|ip| fits(*ip));
        let Some(ip) = had.or_else(|| spans.iter().flat_map(|s| u32::from(s.0)..=u32::from(s.1)).map(Ip::from).take(70_000).find(|ip| !used(*ip))) else {
            return self.log(d, Some(i), "drop", format!("the address pool {name} is empty"), None);
        };
        let offer = m.say == Say::Discover;
        let l = &mut self.devices[d].leases;
        l.retain(|_, x| x.0 != m.client || x.1 != name);
        l.insert(ip, (m.client, name.clone()));
        m.say = if offer { Say::Offer } else { Say::Ack };
        m.yours = Net::new(ip, pool.net.map(|n| n.len).unwrap_or(24));
        m.gateway = pool.gateway;
        m.dns = pool.dns.clone();
        if offer {
            m.server = if m.relay == none { mine.unwrap_or(none) } else { p.dst };
        }
        let text = if offer { format!("offers {ip} from the pool {name}") } else { format!("confirms {ip}") };
        self.log(d, Some(i), "dhcp", text, None);
        if m.relay == none {
            return self.shout(d, i, m.server, m);
        }
        let to = m.relay;
        self.send_ip(d, Packet { src: m.server, dst: to, ttl: 255, size: 328, l4: L4::Dhcp(Box::new(m)) })
    }

    // ---- address translation ----

    /// On the way out: a packet that a rule names takes the address of the interface.
    pub(crate) fn hide(&mut self, d: usize, i: usize, o: usize, p: &mut Packet) {
        let dev = &self.devices[d];
        // The answer of a server is not the beginning of something new.
        if matches!(&p.l4, L4::App(a) if !a.up) {
            return;
        }
        let proto = p.l4();
        let Some(r) = dev.rules(i, o).into_iter().find(|r| dev.verdict(&r.list, proto, p.src, p.dst, p.ports()).is_some_and(|r| r.permit)) else { return };
        let Some(out) = dev.iface(&r.out).and_then(|o| dev.ifaces[o].ips.first()).map(|n| n.ip) else { return };
        if out == p.src {
            return;
        }
        let s = Talk { inside: p.src, outside: out, to: p.dst, id: p.probe().0, l4: proto.name() };
        let t = &mut self.devices[d].nat_table;
        t.retain(|x| !(x.inside == s.inside && x.id == s.id && x.to == s.to));
        t.push(s);
        if t.len() > 500 {
            t.remove(0);
        }
        self.log(d, Some(o), "nat", format!("{} goes out as {out}", p.src), None);
        p.src = out;
    }

    /// On the way back: whose answer is this?
    pub(crate) fn unhide(&mut self, d: usize, i: usize, p: &mut Packet) {
        if self.devices[d].nat_table.is_empty() || !matches!(&p.l4, L4::Reply { .. } | L4::Exceeded { .. } | L4::Unreachable { .. }) && !matches!(&p.l4, L4::App(a) if !a.up) {
            return;
        }
        let id = p.probe().0;
        if let Some(s) = self.devices[d].nat_table.iter().rev().find(|s| s.outside == p.dst && s.id == id).cloned() {
            self.log(d, Some(i), "nat", format!("the answer for {} belongs to {}", p.dst, s.inside), None);
            p.dst = s.inside;
        }
    }
}

// ---- as text ----

fn list(l: &[Ip]) -> String {
    l.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" ")
}

/// Pools in the language of Cisco, Arista, Aruba, Huawei and HPE.
pub fn pools_config(d: &Device) -> Vec<String> {
    let mut t = vec![];
    let on = d.dhcp_on || !d.pools.is_empty();
    match d.vendor.twin() {
        Vendor::Cisco => {
            t.extend(d.excluded.iter().map(|(a, b)| if a == b { format!("ip dhcp excluded-address {a}") } else { format!("ip dhcp excluded-address {a} {b}") }));
            for (n, p) in &d.pools {
                t.push(format!("ip dhcp pool {n}"));
                t.extend(p.net.map(|x| format!(" network {} {}", x.ip, x.mask())));
                t.extend(p.gateway.map(|g| format!(" default-router {g}")));
                if !p.dns.is_empty() {
                    t.push(format!(" dns-server {}", list(&p.dns)));
                }
                t.push("!".into());
            }
        }
        Vendor::Zte => {
            // Addresses, what goes with them, and who gets them: three things that belong together by name.
            for (n, p) in &d.pools {
                t.push(format!("ip pool {n}"));
                let mask = p.net.map(|n| n.mask()).unwrap_or(Ip::new(255, 255, 255, 0));
                t.extend(p.ranges.iter().map(|(a, b)| format!(" range {a} {b} {mask}")));
                t.extend(p.skip.iter().map(|(a, b)| format!(" exclude {a} {b}")));
                t.push("!".into());
            }
            for (n, p) in &d.pools {
                t.push(format!("ip dhcp pool {n}"));
                t.push(format!(" ip-pool {n}"));
                t.extend(p.gateway.map(|g| format!(" default-router {g}")));
                if !p.dns.is_empty() {
                    t.push(format!(" dns-server {}", list(&p.dns)));
                }
                t.push("!".into());
            }
            for (k, n) in d.pools.keys().enumerate() {
                t.extend([format!("ip dhcp policy 1 {}", k + 1), format!(" dhcp-pool {n}"), "!".into()]);
            }
            for (n, l) in &d.relays {
                t.push(format!("ip dhcp relay server group {n}"));
                t.extend(l.iter().map(|(k, ip)| format!(" server {k} {ip}")));
                t.push("!".into());
            }
        }
        Vendor::Arista if on => {
            t.push("dhcp server".into());
            for p in d.pools.values() {
                let Some(n) = p.net else { continue };
                t.push(format!("   subnet {n}"));
                t.extend(p.ranges.iter().map(|(a, b)| format!("      range {a} {b}")));
                if !p.dns.is_empty() {
                    t.push(format!("      dns server {}", list(&p.dns)));
                }
                t.extend(p.gateway.map(|g| format!("      default-gateway {g}")));
            }
            t.push("!".into());
        }
        Vendor::Dell if on => {
            t.push("ip dhcp server".into());
            for (n, p) in &d.pools {
                t.push(format!(" pool {n}"));
                t.extend(p.net.map(|x| format!("  network {x}")));
                t.extend(p.ranges.iter().map(|(a, b)| format!("  range {a} {b}")));
                t.extend(p.gateway.map(|g| format!("  default-router {g}")));
                if !p.dns.is_empty() {
                    t.push(format!("  dns-server {}", list(&p.dns)));
                }
            }
            if d.dhcp_on {
                t.push(" no disable".into());
            }
            t.push("!".into());
        }
        Vendor::Aruba if on => {
            t.push("dhcp-server vrf default".into());
            for (n, p) in &d.pools {
                t.push(format!("    pool {n}"));
                let len = p.net.map(|n| n.len).unwrap_or(24);
                t.extend(p.ranges.iter().map(|(a, b)| format!("        range {a} {b} prefix-len {len}")));
                t.extend(p.gateway.map(|g| format!("        default-router {g}")));
                if !p.dns.is_empty() {
                    t.push(format!("        dns-server {}", list(&p.dns)));
                }
                t.push("        exit".into());
            }
            if d.dhcp_on {
                t.push("    enable".into());
            }
        }
        Vendor::Huawei | Vendor::Comware => {
            let hp = d.vendor == Vendor::Comware;
            if d.dhcp_on {
                t.extend(["dhcp enable".into(), "#".into()]);
            }
            if hp {
                t.extend(d.excluded.iter().map(|(a, b)| if a == b { format!("dhcp server forbidden-ip {a}") } else { format!("dhcp server forbidden-ip {a} {b}") }));
                if !d.excluded.is_empty() {
                    t.push("#".into());
                }
            }
            for (n, p) in &d.pools {
                t.push(if hp { format!("dhcp server ip-pool {n}") } else { format!("ip pool {n}") });
                t.extend(p.gateway.map(|g| format!(" gateway-list {g}")));
                t.extend(p.net.map(|x| format!(" network {} mask {}", x.ip, x.mask())));
                t.extend(p.skip.iter().map(|(a, b)| if a == b { format!(" excluded-ip-address {a}") } else { format!(" excluded-ip-address {a} {b}") }));
                if !p.dns.is_empty() {
                    t.push(format!(" dns-list {}", list(&p.dns)));
                }
                t.push("#".into());
            }
        }
        _ => {}
    }
    t
}

/// The lines under an interface, in the same five languages.
pub fn iface_config(d: &Device, i: usize) -> Vec<String> {
    let f = &d.ifaces[i];
    let mut t = vec![];
    let rules = || d.nat.iter().filter(|r| r.out == f.name);
    let doors = crate::door::iface_config(d, i);
    match d.vendor {
        Vendor::Huawei | Vendor::Comware => {
            let hp = d.vendor == Vendor::Comware;
            if f.serve && !hp {
                t.push("dhcp select global".into());
            }
            if !f.relay.is_empty() {
                t.push("dhcp select relay".into());
                t.extend(f.relay.iter().map(|s| if hp { format!("dhcp relay server-address {s}") } else { format!("dhcp relay server-ip {s}") }));
            }
            t.extend(rules().map(|r| if r.list.parse::<u32>().is_ok() { format!("nat outbound {}", r.list) } else { format!("nat outbound name {}", r.list) }));
        }
        v => {
            if f.serve && v == Vendor::Arista {
                t.push("dhcp server ipv4".into());
            }
            if v != Vendor::Zte {
                t.extend(f.relay.iter().map(|s| format!("ip helper-address {s}")));
            }
            match f.nat_side.filter(|_| v.sides()) {
                Some(true) => t.push("ip nat inside".into()),
                Some(false) => t.push("ip nat outside".into()),
                None => {}
            }
            if v == Vendor::Arista {
                t.extend(rules().map(|r| format!("ip nat source dynamic access-list {} overload", r.list)));
            }
        }
    }
    t.extend(doors);
    t
}

/// Cisco writes the translation as one global line.
pub fn nat_config(d: &Device) -> Vec<String> {
    if !d.vendor.sides() || d.nat.is_empty() && d.doors.is_empty() {
        return vec![];
    }
    let mut t = vec![];
    if d.vendor == Vendor::Zte {
        t.push("ip nat start".to_string());
    }
    t.extend(d.nat.iter().map(|r| if r.map.is_empty() { format!("ip nat inside source list {} interface {} overload", r.list, r.out) } else { format!("ip nat inside source route-map {} interface {} overload", r.map, r.out) }));
    t.extend(crate::door::config(d));
    t.push("!".into());
    t
}

/// Another vendor: the same addresses, said its way.
pub fn convert(n: &mut Device, old: &Device, notes: &mut Vec<String>) {
    let (from, to) = (old.vendor, n.vendor);
    let had = !old.pools.is_empty();
    n.nat_table.clear();
    n.excluded.clear();
    for (name, p) in n.pools.iter_mut() {
        let Some(net) = p.net else { continue };
        let free = old.free(&old.pools[name]);
        let taken = without(&[hosts(net)], &free);
        (p.ranges, p.skip) = (vec![], vec![]);
        match to {
            // The gateway is left out by itself.
            Vendor::Cisco | Vendor::Comware | Vendor::Ruijie => n.excluded.extend(taken.iter().filter(|t| Some(t.0) != p.gateway || t.0 != t.1)),
            Vendor::Huawei => p.skip = without(&taken, &p.gateway.map(|g| vec![(g, g)]).unwrap_or_default()),
            _ => p.ranges = free,
        }
    }
    n.excluded.sort();
    n.excluded.dedup();
    // Names: Arista knows a pool by its network only.
    if to == Vendor::Arista {
        n.pools = std::mem::take(&mut n.pools).into_values().filter_map(|p| Some((p.net?.to_string(), p))).collect();
    } else if from == Vendor::Arista {
        n.pools = std::mem::take(&mut n.pools).into_iter().enumerate().map(|(k, (_, p))| (format!("LAN{}", k + 1), p)).collect();
    }
    let works = from.leases() && (old.dhcp_on || matches!(from.twin(), Vendor::Cisco | Vendor::Arista));
    n.dhcp_on = had && works || n.ifaces.iter().any(|f| !f.relay.is_empty()) || !had && old.dhcp_on;
    if to.everywhere() || !to.leases() {
        n.ifaces.iter_mut().for_each(|f| f.serve = false);
    } else if from.everywhere() && had && works {
        let nets: Vec<Net> = n.pools.values().filter_map(|p| p.net).collect();
        // Networks that are not here ask through a relay, at whichever interface.
        let far = nets.iter().any(|x| !n.ifaces.iter().any(|f| f.ips.iter().any(|y| x.contains(y.ip))));
        n.ifaces.iter_mut().for_each(|f| f.serve = f.relay.is_empty() && f.kind != PortKind::Loopback && f.ips.first().is_some_and(|y| far || nets.iter().any(|x| x.contains(y.ip))));
    }
    if had && !to.leases() {
        notes.push(format!("DHCP: {} has no address pools, only a relay; the pools were left out", to.language()));
        n.pools.clear();
        n.dhcp_on = false;
    }
    n.leases.retain(|_, l| n.pools.contains_key(&l.1));
    // ---- translation ----
    if !n.nat.is_empty() && !to.translates() {
        notes.push(format!("NAT: {} does not translate addresses, it was left out", to.language()));
        n.nat.clear();
    }
    for r in &mut n.nat {
        if let Some(i) = old.iface(&r.out) {
            r.out = n.ifaces[i].name.clone();
        }
    }
    if from.twin() == Vendor::Cisco && to.twin() != Vendor::Cisco {
        for r in n.nat.iter_mut().filter(|r| !r.map.is_empty()) {
            let used = n.bgp.as_ref().is_some_and(|b| b.peers.values().any(|p| p.map_in == r.map || p.map_out == r.map));
            if !used {
                n.policies.remove(&r.map);
            }
            r.map.clear();
        }
    } else if to.twin() == Vendor::Cisco && from.twin() != to.twin() && n.nat.len() > 1 {
        // Two ways out: only a route-map says which address belongs to which.
        for (k, r) in n.nat.iter_mut().enumerate() {
            r.map = format!("OUT{}", k + 1);
            n.policies.insert(r.map.clone(), vec![crate::rules::Step { seq: 10, permit: true, list: r.list.clone(), out: r.out.clone(), ..Default::default() }]);
        }
    }
    let outs: Vec<String> = n.nat.iter().map(|r| r.out.clone()).chain(old.doors.iter().filter_map(|x| old.door_iface(x)).map(|i| n.ifaces[i].name.clone())).collect();
    for f in &mut n.ifaces {
        f.nat_side = match to.sides() || to == Vendor::Fortinet {
            true if from.sides() => f.nat_side,
            true if !outs.is_empty() && !f.ips.is_empty() && f.kind != PortKind::Loopback => Some(!outs.contains(&f.name)),
            _ => None,
        };
    }
    if to == Vendor::Huawei {
        // Its translation knows lists by number only.
        for k in 0..n.nat.len() {
            let name = n.nat[k].list.clone();
            if name.parse::<u32>().is_ok() {
                continue;
            }
            let basic = n.acls.get(&name).is_some_and(|a| a.basic);
            let new = (if basic { 2001..2999 } else { 3001..3999 }).map(|x: u32| x.to_string()).find(|x| !n.acls.contains_key(x)).unwrap();
            if let Some(a) = n.acls.remove(&name) {
                n.acls.insert(new.clone(), a);
            }
            n.nat.iter_mut().filter(|r| r.list == name).for_each(|r| r.list = new.clone());
            for f in &mut n.ifaces {
                for x in [&mut f.acl_in, &mut f.acl_out].into_iter().filter(|x| x.as_deref() == Some(&name)) {
                    *x = Some(new.clone());
                }
            }
        }
    }
}

// ---- wishes, in Cisco's words ----

fn as_cisco(d: &Device) -> Device {
    if d.vendor.twin() == Vendor::Cisco { d.clone() } else { crate::convert::convert(d, Vendor::Cisco).0 }
}

/// Addresses `range` for the network behind an interface; without a range it ends.
pub fn offer(d: &Device, i: usize, range: Option<Span>, gateway: Option<Ip>, dns: &[Ip]) -> Result<Vec<String>, String> {
    let me = *d.ifaces[i].ips.first().ok_or("this interface has no address")?;
    let net = Net::new(me.network(), me.len);
    let c = as_cisco(d);
    let (first, last) = hosts(net);
    let mut t = vec![];
    let word = |(a, b): Span| if a == b { a.to_string() } else { format!("{a} {b}") };
    for x in c.excluded.iter().filter(|x| x.0 <= last && x.1 >= first) {
        t.push(format!("no ip dhcp excluded-address {}", word(*x)));
    }
    let name = c.pools.iter().find(|p| p.1.net == Some(net)).map(|p| p.0.clone());
    t.extend(name.iter().map(|n| format!("no ip dhcp pool {n}")));
    let Some((a, b)) = range else { return Ok(t) };
    if a > b || a < first || b > last {
        return Err(format!("the range has to lie between {first} and {last}"));
    }
    for x in without(&[(first, last)], &[(a, b)]) {
        // The gateway is never given away anyway.
        if Some(x.0) != gateway || x.0 != x.1 {
            t.push(format!("ip dhcp excluded-address {}", word(x)));
        }
    }
    let name = name.unwrap_or_else(|| (1..).map(|k| if k == 1 { format!("LAN{}", net.ip.octets()[2]) } else { format!("LAN{}-{k}", net.ip.octets()[2]) }).find(|n| !c.pools.contains_key(n)).unwrap());
    t.push(format!("ip dhcp pool {name}"));
    t.push(format!("network {} {}", net.ip, net.mask()));
    t.extend(gateway.map(|g| format!("default-router {g}")));
    if !dns.is_empty() {
        t.push(format!("dns-server {}", list(dns)));
    }
    Ok(t)
}

/// All private networks go out of these interfaces with the address there; without interfaces it ends.
pub fn share(d: &Device, outs: &[usize]) -> Vec<String> {
    let c = as_cisco(d);
    let mut t = vec![];
    for r in &c.nat {
        t.push(if r.map.is_empty() { format!("no ip nat inside source list {}", r.list) } else { format!("no ip nat inside source route-map {}", r.map) });
    }
    t.extend(c.policies.keys().filter(|m| c.nat.iter().any(|r| r.map == **m)).map(|m| format!("no route-map {m}")));
    let filter = |n: &str| c.ifaces.iter().any(|f| [&f.acl_in, &f.acl_out].into_iter().any(|a| a.as_deref() == Some(n)));
    let mut old: Vec<&String> = c.nat.iter().map(|r| &r.list).filter(|l| !filter(l)).collect();
    old.sort();
    old.dedup();
    t.extend(old.iter().filter_map(|l| Some(format!("no ip access-list {} {l}", if c.acls.get(*l)?.basic { "standard" } else { "extended" }))));
    let mut taken: Vec<&String> = c.acls.keys().filter(|k| !old.contains(k)).collect();
    taken.sort();
    for (k, o) in outs.iter().enumerate() {
        let mut name = if k == 0 { "INSIDE".to_string() } else { format!("INSIDE{}", k + 1) };
        while taken.contains(&&name) {
            name += "-N";
        }
        t.extend([format!("ip access-list standard {name}"), "permit 10.0.0.0 0.255.255.255".into(), "permit 172.16.0.0 0.15.255.255".into(), "permit 192.168.0.0 0.0.255.255".into(), "exit".into()]);
        let out = &c.ifaces[*o].name;
        if outs.len() > 1 {
            t.extend([format!("route-map OUT{} permit 10", k + 1), format!("match ip address {name}"), format!("match interface {out}"), "exit".into()]);
            t.push(format!("ip nat inside source route-map OUT{} interface {out} overload", k + 1));
        } else {
            t.push(format!("ip nat inside source list {name} interface {out} overload"));
        }
    }
    for (i, f) in c.ifaces.iter().enumerate().filter(|(i, f)| !c.is_switchport(*i) && f.kind != PortKind::Loopback) {
        let want = if outs.is_empty() || f.ips.is_empty() { None } else { Some(!outs.contains(&i)) };
        if want != f.nat_side {
            t.push(format!("interface {}", f.name));
            t.push(match want {
                Some(true) => "ip nat inside".into(),
                Some(false) => "ip nat outside".into(),
                None => format!("no ip nat {}", if f.nat_side == Some(true) { "inside" } else { "outside" }),
            });
            t.push("exit".into());
        }
    }
    t
}

// ---- commands ----

fn ok() -> Reply {
    Reply::default()
}
fn err(kind: &'static str, out: impl Into<String>) -> Reply {
    Reply { out: out.into(), error: Some(kind), closed: false }
}

/// Fields of the tables every device prints.
fn table(head: &str, rows: Vec<String>) -> Reply {
    Reply { out: std::iter::once(head.to_string()).chain(rows).collect::<Vec<_>>().join("\n"), ..Default::default() }
}

impl Lab {
    /// Commands of the Cisco and the Huawei family: `sv-…` in the tables.
    pub(crate) fn service_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Reply {
        let v = self.devices[d].vendor;
        let huawei = v.family() == Vendor::Huawei;
        let ip = |k: usize| a.get(k).and_then(|x| x.parse::<Ip>().ok()).unwrap_or(Ip::UNSPECIFIED);
        let wrong = |t: &str| err("rejected", if huawei { format!("Error: {t}") } else { format!("% {t}") });
        let span = |k: usize| -> Span { (ip(k), if a.len() > k + 1 { ip(k + 1) } else { ip(k) }) };
        let dev = &mut self.devices[d];
        // Inside a pool.
        if let At::Pool(name) = &s.at {
            let name = name.clone();
            let whose = dev.ifaces.iter().flat_map(|f| f.ips.iter()).copied().collect::<Vec<_>>();
            match (id, dev.pools.get_mut(&name)) {
                ("sv-net", Some(p)) => {
                    let mask = a[1].trim_start_matches('/');
                    let len = mask.parse::<u8>().ok().filter(|l| (8..=30).contains(l)).or(mask.parse().ok().and_then(len_of));
                    let Some(len) = len.filter(|l| (1..=30).contains(l)) else { return wrong("this is not a subnet mask for a pool") };
                    p.net = Some(Net::new(Net::new(ip(0), len).network(), len));
                    return ok();
                }
                ("sv-gw", Some(p)) => {
                    p.gateway = Some(ip(0));
                    return ok();
                }
                ("sv-no-gw", Some(p)) => {
                    p.gateway = None;
                    return ok();
                }
                ("sv-dns", Some(p)) => {
                    p.dns = a.iter().filter_map(|x| x.parse().ok()).collect();
                    return ok();
                }
                ("sv-no-dns", Some(p)) => {
                    p.dns.clear();
                    return ok();
                }
                ("sv-no-net", Some(p)) => {
                    p.net = None;
                    return ok();
                }
                // ZTE: the addresses stand in a pool of their own, which has the same name here.
                ("sv-from", Some(_)) => {
                    if a[0] != name {
                        let Some(x) = dev.pools.remove(&a[0]) else { return wrong("There is no such ip pool.") };
                        let p = dev.pools.get_mut(&name).unwrap();
                        (p.net, p.ranges, p.skip) = (x.net, x.ranges, x.skip);
                    }
                    return ok();
                }
                ("sv-range-mask", Some(p)) => {
                    let Some(len) = a[2].parse().ok().and_then(len_of).filter(|l| (1..=30).contains(l)) else { return wrong("this is not a subnet mask for a pool") };
                    let n = Net::new(Net::new(ip(0), len).network(), len);
                    if ip(0) > ip(1) || !n.contains(ip(1)) || p.net.is_some_and(|x| x != n && !p.ranges.is_empty()) {
                        return wrong("the range does not lie in the network of the pool");
                    }
                    p.net = Some(n);
                    if !p.ranges.contains(&(ip(0), ip(1))) {
                        p.ranges.push((ip(0), ip(1)));
                        p.ranges.sort();
                    }
                    return ok();
                }
                ("sv-skip", Some(p)) => {
                    let x = span(0);
                    if !p.skip.contains(&x) {
                        p.skip.push(x);
                        p.skip.sort();
                    }
                    return ok();
                }
                ("sv-no-skip", Some(p)) => {
                    p.skip.retain(|x| *x != span(0));
                    return ok();
                }
                ("sv-range" | "sv-range-len", Some(p)) => {
                    let (lo, hi) = (ip(0), ip(1));
                    if v == Vendor::Aruba {
                        let len = a.get(2).and_then(|l| l.parse().ok()).or(whose.iter().find(|n| n.contains(lo)).map(|n| n.len)).unwrap_or(24);
                        p.net = Some(Net::new(Net::new(lo, len).network(), len));
                    }
                    if lo > hi || !p.net.is_some_and(|n| n.contains(lo) && n.contains(hi)) {
                        return wrong("the range does not lie in the network of the pool");
                    }
                    if !p.ranges.contains(&(lo, hi)) {
                        p.ranges.push((lo, hi));
                        p.ranges.sort();
                    }
                    return ok();
                }
                ("sv-no-range", Some(p)) => {
                    p.ranges.retain(|x| *x != (ip(0), ip(1)));
                    return ok();
                }
                _ => {}
            }
        }
        match id {
            "sv-pool" => {
                dev.pools.entry(a[0].clone()).or_default();
                s.at = At::Pool(a[0].clone());
            }
            "sv-no-pool" if v == Vendor::Zte => {
                dev.pools.remove(&a[0]);
                dev.leases.retain(|_, l| l.1 != a[0]);
            }
            "sv-no-pool" => {
                if dev.pools.remove(&a[0]).is_none() {
                    return wrong("There is no such pool.");
                }
                dev.leases.retain(|_, l| l.1 != a[0]);
            }
            // Arista: dhcp server / subnet 10.0.0.0/24
            "sv-server" => {
                dev.dhcp_on = true;
                s.at = At::Pool(String::new());
            }
            "sv-server-vrf" => s.at = At::Pool(String::new()),
            "sv-no-server" => {
                dev.dhcp_on = false;
                dev.pools.clear();
                dev.leases.clear();
                s.at = At::Config;
            }
            "sv-subnet" => {
                let Some(n) = Net::parse(&a[0]).map(|n| Net::new(n.network(), n.len)) else { return wrong("invalid subnet") };
                dev.pools.entry(n.to_string()).or_default().net = Some(n);
                s.at = At::Pool(n.to_string());
            }
            "sv-no-subnet" => {
                dev.pools.remove(&a[0]);
                dev.leases.retain(|_, l| l.1 != a[0]);
            }
            "sv-on" => dev.dhcp_on = true,
            "sv-off" => {
                dev.dhcp_on = false;
                if huawei {
                    dev.ifaces.iter_mut().for_each(|f| {
                        f.serve = false;
                        f.relay.clear();
                    });
                }
            }
            "sv-excl" => {
                let x = span(0);
                if x.0 > x.1 {
                    return wrong("the first address is higher than the last");
                }
                if !dev.excluded.contains(&x) {
                    dev.excluded.push(x);
                    dev.excluded.sort();
                }
            }
            "sv-no-excl" => dev.excluded.retain(|x| *x != span(0)),
            "sv-relay" | "sv-no-relay" | "sv-no-relays" | "sv-serve" | "sv-no-serve" | "sv-inside" | "sv-outside" | "sv-no-side" | "sv-select-relay" | "sv-out" | "sv-no-out" => {
                let At::If(names) = s.at.clone() else { return ok() };
                if huawei && !id.contains("out") && !dev.dhcp_on {
                    return wrong("Please enable DHCP in the global view first.");
                }
                for n in names {
                    let Some(i) = dev.iface(&n) else { continue };
                    if dev.is_switchport(i) && !id.starts_with("sv-no") {
                        return wrong("this needs an interface with an address, not a switch port");
                    }
                    let f = &mut dev.ifaces[i];
                    match id {
                        "sv-relay" if !f.relay.contains(&ip(0)) => {
                            f.relay.push(ip(0));
                            f.serve = false;
                        }
                        "sv-no-relay" => f.relay.retain(|x| *x != ip(0)),
                        "sv-no-relays" => f.relay.clear(),
                        "sv-serve" => {
                            f.serve = true;
                            f.relay.clear();
                        }
                        "sv-no-serve" | "sv-select-relay" => f.serve = false,
                        "sv-inside" => f.nat_side = Some(true),
                        "sv-outside" => f.nat_side = Some(false),
                        "sv-no-side" => f.nat_side = None,
                        "sv-out" => {
                            let r = Nat { list: a[0].clone(), out: f.name.clone(), map: String::new() };
                            if !dev.nat.contains(&r) {
                                dev.nat.push(r);
                            }
                        }
                        "sv-no-out" => dev.nat.retain(|r| r.out != n || r.list != a[0]),
                        _ => {}
                    }
                }
            }
            "sv-nat-map" => {
                let list = dev.policies.get(&a[0]).and_then(|l| l.first()).map(|m| m.list.clone()).unwrap_or_default();
                dev.nat.retain(|x| x.map != a[0]);
                dev.nat.push(Nat { list, out: a[1].clone(), map: a[0].clone() });
            }
            "sv-no-nat-map" => {
                dev.nat.retain(|x| x.map != a[0]);
                dev.nat_table.clear();
            }
            "sv-nat" => {
                let r = Nat { list: a[0].clone(), out: a[1].clone(), map: String::new() };
                dev.nat.retain(|x| x.list != r.list || !x.map.is_empty());
                dev.nat.push(r);
            }
            "sv-no-nat" => {
                let had = dev.nat.len();
                dev.nat.retain(|x| x.list != a[0] || !x.map.is_empty());
                if had == dev.nat.len() {
                    return wrong("There is no such translation.");
                }
                dev.nat_table.clear();
            }
            "sv-clear-nat" => dev.nat_table.clear(),
            "sv-clear-lease" => dev.leases.clear(),
            "sv-show-lease" | "sv-show-pool" | "sv-show-nat" => return self.service_show(d, id),
            _ => return err("unsupported", crate::ios::NOT_YET),
        }
        ok()
    }

    /// Leases, pools and translations as a table.
    pub(crate) fn service_show(&self, d: usize, id: &str) -> Reply {
        let dev = &self.devices[d];
        match (id, dev.vendor.kin()) {
            ("sv-show-lease", Vendor::Cisco) => table(
                "Bindings from all pools not associated with VRF:\nIP address          Client-ID/              Lease expiration        Type\n                    Hardware address",
                dev.leases.iter().map(|(ip, l)| format!("{:<20}{:<24}{:<24}Automatic", ip.to_string(), l.0.dotted(), "Infinite")).collect(),
            ),
            ("sv-show-lease", _) => table(
                &format!("{:<18}{:<20}{}", "IP address", "MAC address", "Pool"),
                dev.leases.iter().map(|(ip, l)| format!("{:<18}{:<20}{}", ip.to_string(), l.0.to_string(), l.1)).collect(),
            ),
            ("sv-show-pool", _) => table(
                &format!("{:<20}{:<20}{:<18}{:>8}{:>8}", "Pool", "Network", "Gateway", "Free", "Used"),
                dev.pools
                    .iter()
                    .map(|(n, p)| {
                        let used = dev.leases.values().filter(|l| l.1 == *n).count() as u32;
                        let all: u32 = dev.free(p).iter().map(|s| u32::from(s.1) - u32::from(s.0) + 1).sum();
                        format!("{n:<20}{:<20}{:<18}{:>8}{used:>8}", p.net.map(|x| x.to_string()).unwrap_or("-".into()), p.gateway.map(|x| x.to_string()).unwrap_or("-".into()), all.saturating_sub(used))
                    })
                    .collect(),
            ),
            (_, Vendor::Cisco) => table(
                "Pro  Inside global         Inside local          Outside local         Outside global",
                crate::door::fixed(dev).into_iter().chain(dev.nat_table
                    .iter()
                    .map(|x| {
                        let p = |i: Ip| format!("{i}:{}", x.id);
                        format!("{:<5}{:<22}{:<22}{:<22}{}", x.l4, p(x.outside), p(x.inside), p(x.to), p(x.to))
                    }))
                    .collect(),
            ),
            _ => table(
                &format!("{:<8}{:<24}{:<24}{}", "Proto", "Source", "Translated to", "Destination"),
                dev.nat_table.iter().map(|x| format!("{:<8}{:<24}{:<24}{}", x.l4, format!("{}:{}", x.inside, x.id), format!("{}:{}", x.outside, x.id), x.to)).collect(),
            ),
        }
    }
}
