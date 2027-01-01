//! Neighbours talking on one cable or in one network: IPv6 finding its way, two gateways sharing an address,
//! cables that become one, and a phone joining the Wi-Fi.
use crate::chat::{checksum, Said};
use crate::model::*;
use crate::net::*;
use crate::six::{asked6, group6 as mac6, local6, made6, Ip6, Net6};

fn global6(site: u16, m: Mac) -> Ip6 {
    made6(Net6::new(Ip6::new(0x2001, 0xdb8, 0, site, 0, 0, 0, 0), 64), m)
}

fn icmp6(src: Ip6, dst: Ip6, kind: u8, rest: &[u8]) -> Vec<u8> {
    let mut m = [&[kind, 0, 0, 0][..], rest].concat();
    let sum = checksum(&[&src.octets()[..], &dst.octets(), &(m.len() as u32).to_be_bytes(), &[0, 0, 0, 58], &m].concat());
    m[2..4].copy_from_slice(&sum.to_be_bytes());
    [&[0x60, 0, 0, 0][..], &(m.len() as u16).to_be_bytes(), &[58, 255], &src.octets(), &dst.octets(), &m].concat()
}

fn six(m: Mac) -> Vec<u8> {
    m.0.to_be_bytes()[2..].to_vec()
}

impl Lab {
    fn tell(&mut self, d: usize, i: usize, to: Mac, proto: &'static str, text: String, body: Vec<u8>) {
        let ip = |f: &Iface| f.ips.first().map(|n| n.ip).unwrap_or(Ip::UNSPECIFIED);
        let src = if proto == "vrrp" { ip(&self.devices[d].ifaces[i]) } else { Ip::UNSPECIFIED };
        let dst = if proto == "vrrp" { Ip::new(224, 0, 0, 18) } else { Ip::UNSPECIFIED };
        self.l2_out(d, i, to, Payload::Say(Box::new(Said { proto, src, dst, text, body })));
        self.settle();
        self.advance(20_000);
    }

    fn part(&mut self, d: usize, what: &str) {
        self.advance(20_000);
        self.log(d, None, "phase", what.into(), None);
    }

    /// A computer, its card, and the router that is its gateway.
    fn at_home(&self, only: Option<usize>) -> Option<(usize, usize, usize)> {
        (0..self.devices.len()).filter(|&d| only.is_none_or(|o| o == d) && self.devices[d].kind == Kind::Host && self.up(d, 0)).find_map(|d| {
            let g = self.devices[d].gateway?;
            let (r, i) = (0..self.devices.len()).find_map(|r| Some((r, self.owns(r, g)?)))?;
            (self.devices[r].kind != Kind::Host).then_some((d, r, i))
        })
    }

    pub fn talk_ipv6(&mut self, only: Option<usize>) {
        // Somebody who has really heard of a network comes first.
        let real = self.six().autos.iter().filter(|x| only.is_none_or(|o| o == x.0 .0)).find_map(|((d, i), l)| {
            let (own, way, r) = *l.first()?;
            (*i == 0).then_some((*d, own, way, r))
        });
        if let Some((d, own, way, r)) = real {
            return self.talk_real6(d, own, way, r);
        }
        let Some((d, r, i)) = self.at_home(only) else { return };
        self.hold();
        let (m, g) = (self.devices[d].ifaces[0].mac, self.devices[r].ifaces[i].mac);
        let site = self.devices[r].id;
        let (me, router) = (local6(m), local6(g));
        let all = Ip6::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
        let routers = Ip6::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
        let mine = |a: Ip6, opt: u8, m: Mac| [&[0; 4][..], &a.octets(), &[opt, 1], &six(m)].concat();
        self.part(d, "Making its own address and checking that nobody has it");
        let alone = [&[0; 4][..], &me.octets()].concat();
        self.tell(d, 0, mac6(asked6(me)), "ipv6", format!("neighbor solicitation: does anybody have {me}?"), icmp6(Ip6::UNSPECIFIED, asked6(me), 135, &alone));
        self.advance(1_000_000);
        self.part(d, "Asking for the router");
        self.tell(d, 0, mac6(routers), "ipv6", "router solicitation: is there a router?".into(), icmp6(me, routers, 133, &[&[0, 0, 0, 0, 1, 1][..], &six(m)].concat()));
        let prefix = Ip6::new(0x2001, 0xdb8, 0, site, 0, 0, 0, 0);
        let ra = [&[64, 0, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1][..], &six(g), &[3, 4, 64, 0xc0, 0, 0x27, 0x8d, 0, 0, 9, 0x3a, 0x80, 0, 0, 0, 0], &prefix.octets()].concat();
        self.tell(r, i, mac6(all), "ipv6", format!("router advertisement: this is network {prefix}/64"), icmp6(router, all, 134, &ra));
        let own = global6(site, m);
        self.log(d, None, "address", format!("makes itself {own}"), None);
        self.part(d, "Finding the neighbour and saying hello");
        let gate = global6(site, g);
        self.tell(d, 0, mac6(asked6(gate)), "ipv6", format!("neighbor solicitation: who has {gate}?"), icmp6(own, asked6(gate), 135, &mine(gate, 1, m)));
        let mut na = mine(gate, 2, g);
        na[0] = 0xe0;
        self.tell(r, i, m, "ipv6", format!("neighbor advertisement: {gate} is at {g}"), icmp6(gate, own, 136, &na));
        let ping = [&[0, 1, 0, 1][..], b"abcdefghijklmnopqrstuvwabcdefghi"].concat();
        self.tell(d, 0, g, "ipv6", "echo request over IPv6".into(), icmp6(own, gate, 128, &ping));
        self.tell(r, i, m, "ipv6", "echo reply over IPv6".into(), icmp6(gate, own, 129, &ping));
        self.release();
    }

    /// The same with the addresses that are configured; the last part is a real ping.
    fn talk_real6(&mut self, d: usize, own: Net6, way: Ip6, r: usize) {
        let Some(i) = self.owns6(r, way, None) else { return };
        self.hold();
        let (m, g) = (self.devices[d].ifaces[0].mac, self.devices[r].ifaces[i].mac);
        let me = self.devices[d].local(0);
        let all = Ip6::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
        let routers = Ip6::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
        self.part(d, "Making its own address and checking that nobody has it");
        let alone = [&[0; 4][..], &me.octets()].concat();
        self.tell(d, 0, mac6(asked6(me)), "ipv6", format!("neighbor solicitation: does anybody have {me}?"), icmp6(Ip6::UNSPECIFIED, asked6(me), 135, &alone));
        self.advance(1_000_000);
        self.part(d, "Asking for the router");
        self.tell(d, 0, mac6(routers), "ipv6", "router solicitation: is there a router?".into(), icmp6(me, routers, 133, &[&[0, 0, 0, 0, 1, 1][..], &six(m)].concat()));
        let nets: Vec<Net6> = self.devices[r].ifaces[i].six.nets.iter().map(|n| n.network()).collect();
        let mut ra = [&[64, 0, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1][..], &six(g)].concat();
        for n in &nets {
            ra.extend([&[3, 4, n.len, 0xc0, 0, 0x27, 0x8d, 0, 0, 9, 0x3a, 0x80, 0, 0, 0, 0][..], &n.ip.octets()].concat());
        }
        self.tell(r, i, mac6(all), "ipv6", format!("router advertisement: this is network {}", own.network()), icmp6(way, all, 134, &ra));
        self.log(d, None, "address", format!("makes itself {}", own.ip), None);
        self.part(d, "Finding the neighbour and saying hello");
        self.devices.iter_mut().for_each(|x| x.near6.clear());
        let far = (0..self.devices.len()).filter(|&e| e != d && self.devices[e].kind == Kind::Host).filter_map(|e| self.first6(e)).find(|ip| !own.contains(*ip)).or_else(|| self.first6(r));
        if let Some(to) = far {
            self.ping6(d, to, None, 1, None, 80);
        }
        self.release();
    }

    /// Two routers with an address in the same network.
    fn twins(&self, only: Option<usize>) -> Option<((usize, usize), (usize, usize), Net)> {
        let all: Vec<(usize, usize, Net)> = (0..self.devices.len())
            .filter(|&d| self.devices[d].kind != Kind::Host && self.devices[d].routes_packets())
            .flat_map(|d| (0..self.devices[d].ifaces.len()).filter(move |&i| self.up(d, i)).filter_map(move |i| Some((d, i, *self.devices[d].ifaces[i].ips.first()?))))
            .filter(|x| x.2.len < 30)
            .collect();
        for (n, a) in all.iter().enumerate() {
            for b in &all[n + 1..] {
                if a.0 != b.0 && a.2.network() == b.2.network() && a.2.len == b.2.len && only.is_none_or(|o| o == a.0 || o == b.0) {
                    return Some(((a.0, a.1), (b.0, b.1), a.2));
                }
            }
        }
        None
    }

    pub fn talk_vrrp(&mut self, only: Option<usize>) {
        // A real group first, or two routers that could be one.
        let real = self.gates().iter().find_map(|(k, s)| {
            let (first, next) = (s.first?, s.next?);
            let port = |x: (usize, Ip)| self.devices[x.0].ifaces.iter().position(|f| f.ips.iter().any(|n| n.ip == x.1)).map(|i| (x.0, i));
            let prio = |e: (usize, usize)| self.gates().get(&(e.0, e.1, k.2)).map(|s| s.prio).unwrap_or(100);
            let (a, b) = (port(first)?, port(next)?);
            (!s.hsrp && only.is_none_or(|o| o == a.0 || o == b.0)).then(|| (a, b, s.ip, prio(a), prio(b), k.2))
        });
        let Some((a, b, shared, high, low, group_id)) = real.or_else(|| self.twins(only).map(|(a, b, net)| (a, b, Ip::from(u32::from(net.broadcast()) - 1), 120, 100, 1))) else { return };
        self.hold();
        let group = Mac(0x0100_5e00_0012);
        let say = |l: &mut Lab, (d, i): (usize, usize), prio: u8, text: String| {
            let mut m = [&[0x21, group_id, prio, 1, 0, 1, 0, 0][..], &shared.octets(), &[0; 8]].concat();
            let sum = checksum(&m);
            m[6..8].copy_from_slice(&sum.to_be_bytes());
            l.tell(d, i, group, "vrrp", text, m);
        };
        self.part(a.0, "Choosing who is the gateway");
        say(self, b, low, format!("I am the gateway {shared}, priority {low}"));
        say(self, a, high, format!("I am the gateway {shared}, priority {high}"));
        self.log(b.0, Some(b.1), "vrrp", "hears a higher priority and steps back".into(), None);
        for _ in 0..2 {
            self.advance(1_000_000);
            say(self, a, high, format!("I am the gateway {shared}, priority {high}"));
        }
        self.part(b.0, "The first falls silent, the other takes over");
        self.advance(3_600_000);
        self.log(b.0, Some(b.1), "vrrp", "has heard nothing for three seconds".into(), None);
        say(self, b, low, format!("I am the gateway {shared}, priority {low}"));
        // Everybody shall send to the new one from now on.
        self.l2_out(b.0, b.1, Mac::BROADCAST, Payload::Arp(Arp { request: true, smac: crate::gate::shared_mac(false, group_id), sip: shared, tip: shared }));
        self.settle();
        self.part(a.0, "The first is back and takes its place again");
        say(self, a, high, format!("I am the gateway {shared}, priority {high}"));
        self.release();
    }

    pub fn talk_lacp(&mut self, only: Option<usize>) {
        // Two devices with a cable between them, better with two.
        let near = |k: Kind| k != Kind::Host;
        let mut pairs: Vec<Vec<((usize, usize), (usize, usize))>> = vec![];
        for l in &self.links {
            let (a, b) = if l.a.0 < l.b.0 { (l.a, l.b) } else { (l.b, l.a) };
            if !near(self.devices[a.0].kind) || !self.devices[a.0].kind.switches() || !self.devices[b.0].kind.switches() || !self.up(a.0, a.1) || only.is_some_and(|o| o != a.0 && o != b.0) {
                continue;
            }
            match pairs.iter_mut().find(|p| p[0].0 .0 == a.0 && p[0].1 .0 == b.0) {
                Some(p) => p.push((a, b)),
                None => pairs.push(vec![(a, b)]),
            }
        }
        pairs.sort_by_key(|p| std::cmp::Reverse(p.len()));
        // What is really bundled comes first, with its number.
        let real = |x: (usize, usize)| self.devices[x.0].ifaces[x.1].bundle.filter(|b| b.1 != crate::lag::Bond::On && self.bonded(x.0, x.1)).map(|b| b.0);
        let found = self.links.iter().find_map(|l| Some((l.a.0, real(l.a)?, l.b.0, real(l.b)?)).filter(|f| only.is_none_or(|o| o == f.0 || o == f.2)));
        let bundled = found.map(|f| self.links.iter().filter(|l| [(l.a, l.b), (l.b, l.a)].iter().any(|(a, b)| (a.0, real(*a), b.0, real(*b)) == (f.0, Some(f.1), f.2, Some(f.3)))).map(|l| if l.a.0 == f.0 { (l.a, l.b) } else { (l.b, l.a) }).collect::<Vec<_>>());
        let Some(cables) = bundled.or(pairs.into_iter().next()) else { return };
        self.hold();
        let side = |l: &Lab, (d, i): (usize, usize), state: u8| -> Vec<u8> { [&[0x80, 0][..], &six(l.devices[d].base_mac()), &l.devices[d].ifaces[i].bundle.map(|b| b.0).unwrap_or(1).to_be_bytes(), &[0x80, 0], &(i as u16 + 1).to_be_bytes(), &[state, 0, 0, 0]].concat() };
        self.part(cables[0].0 .0, "Finding out which cables belong together");
        for (n, state) in [0x45u8, 0x0d, 0x3d].into_iter().enumerate() {
            for &(a, b) in &cables {
                for (me, you) in [(a, b), (b, a)] {
                    let partner = if n == 0 { vec![0; 18] } else { side(self, you, state) };
                    let body = [&[1, 1, 1, 20][..], &side(self, me, state), &[2, 20], &partner, &[3, 16, 0, 0], &[0; 12], &[0, 0], &[0; 50]].concat();
                    let name = self.devices[me.0].name.clone();
                    let group = self.devices[me.0].ifaces[me.1].bundle.map(|b| b.0).unwrap_or(1);
                    let text = match n {
                        0 => format!("{name}, group {group}: is anybody there?"),
                        1 => format!("{name}, group {group}: I see you too, we fit"),
                        _ => format!("{name}, group {group}: I send and receive on this cable"),
                    };
                    let src = self.devices[me.0].ifaces[me.1].mac;
                    self.emit(me.0, me.1, Frame { src, dst: Mac(0x0180_c200_0002), vlan: None, hops: 0, payload: Payload::Say(Box::new(Said { proto: "lacp", src: Ip::UNSPECIFIED, dst: Ip::UNSPECIFIED, text, body })) });
                    self.settle();
                }
            }
            self.advance(1_000_000);
        }
        self.release();
    }

    pub fn talk_wifi(&mut self, only: Option<usize>) {
        let found = self.links.iter().find_map(|l| {
            [(l.a, l.b), (l.b, l.a)].into_iter().find(|(ap, sta)| self.devices[ap.0].ifaces[ap.1].name.starts_with("Dot11") && self.up(ap.0, ap.1) && only.is_none_or(|o| o == ap.0 || o == sta.0))
        });
        let Some((ap, sta)) = found else { return };
        self.hold();
        let (am, sm) = (self.devices[ap.0].ifaces[ap.1].mac, self.devices[sta.0].ifaces[sta.1].mac);
        self.part(sta.0, "Finding the network and joining it");
        let name = self.devices[ap.0].name.clone();
        self.log(sta.0, None, "wifi", format!("hears the Wi-Fi of {name} and joins"), None);
        self.part(ap.0, "Proving the password without saying it");
        let key = |info: u16, replay: u8, nonce: u32, mic: bool, data: &[u8]| {
            let rest = [&[2][..], &info.to_be_bytes(), &[0, 16], &[0, 0, 0, 0, 0, 0, 0, replay], &if nonce > 0 { crate::apps::noise(nonce, 32) } else { vec![0; 32] }, &[0; 32], &if mic { crate::apps::noise(nonce + 7, 16) } else { vec![0; 16] }, &(data.len() as u16).to_be_bytes(), data].concat();
            [&[2, 3][..], &(rest.len() as u16).to_be_bytes(), &rest].concat()
        };
        let rsn = [0x30, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0];
        let steps = [
            (true, "message 1 of 4: here is my random number", key(0x008a, 1, 40, false, &[])),
            (false, "message 2 of 4: here is mine, and proof that I know the password", key(0x010a, 1, 41, true, &rsn)),
            (true, "message 3 of 4: I know it too, here is the key for everybody", key(0x13ca, 2, 40, true, &crate::apps::noise(44, 56))),
            (false, "message 4 of 4: understood, from now on encrypted", key(0x030a, 2, 0, true, &[])),
        ];
        for (down, text, body) in steps {
            let ((d, i), src, dst) = if down { (ap, am, sm) } else { (sta, sm, am) };
            self.emit(d, i, Frame { src, dst, vlan: None, hops: 0, payload: Payload::Say(Box::new(Said { proto: "wifi", src: Ip::UNSPECIFIED, dst: Ip::UNSPECIFIED, text: text.into(), body })) });
            self.settle();
            self.advance(5_000);
        }
        self.release();
    }

    /// Who should ask and who should answer when nobody has said it.
    /// What goes on in this network by itself: questions between computers, and programs that use what servers offer.
    pub fn traffic(&self) -> Vec<(String, String, String)> {
        let alive = |n: &str| self.find(n).is_ok_and(|d| self.devices[d].on);
let planned: Vec<(String, String)> = if self.plan.is_null() { vec![] } else { self.goals().into_iter().filter(|g| g.reach && alive(&g.from) && alive(&g.to)).map(|g| (g.from, g.to)).take(60).collect() };
        // Everybody with an address, each with the next two.
        let hosts: Vec<String> = self.devices.iter().filter(|d| d.kind == Kind::Host && d.on && !d.ifaces[0].ips.is_empty()).map(|d| d.name.clone()).take(40).collect();
        let k = hosts.len();
        let mut goals = planned;
        if goals.is_empty() && k > 1 {
            goals = (0..k).map(|i| (hosts[i].clone(), hosts[(i + 1) % k].clone())).collect();
            if k > 2 {
                goals.extend((0..k).map(|i| (hosts[i].clone(), hosts[(i + 2) % k].clone())));
            }
            for s in hosts.iter().filter(|h| role_of(self, h, "server")) {
                goals.extend(hosts.iter().filter(|h| !role_of(self, h, "server") && !role_of(self, h, "printer")).map(|h| (h.clone(), s.clone())));
            }
            if let Some(net) = self.devices.iter().find(|d| d.on && d.role == "internet") {
                goals.extend(hosts.iter().step_by(3).map(|h| (h.clone(), net.name.clone())));
            }
            goals.sort();
            goals.dedup();
            // Not one computer after the other.
            let n = goals.len();
            let step = [7, 5, 3, 1].into_iter().find(|s| n % s != 0).unwrap_or(1);
            goals = (0..n).map(|i| goals[i * step % n].clone()).collect();
        }
        let role = |n: &str, r: &str| role_of(self, n, r);
        let mut use_of: Vec<(String, String, String)> = vec![];
        let servers: Vec<usize> = (0..self.devices.len()).filter(|&d| self.devices[d].on && self.devices[d].role == "server").collect();
        const BY_PEOPLE: [&str; 6] = ["http", "dns", "https", "imap", "smtp", "ftp"];
        let mut n = 0;
        for (a, b) in &goals {
            if role(a, "server") || role(a, "printer") || role(b, "printer") || role(a, "internet") {
                continue;
            }
            let there: Vec<&str> = if servers.is_empty() {
                BY_PEOPLE.to_vec()
            } else {
                let d = self.find(b).unwrap();
                BY_PEOPLE.into_iter().filter(|p| self.devices[d].role == "server" && self.offers(d, p)).collect()
            };
            // One phone call among people.
            if role(a, "phone") && servers.iter().any(|&s| self.offers(s, "sip")) && !role(b, "server") {
                use_of.push(("sip".into(), a.clone(), b.clone()));
            } else if !there.is_empty() {
                use_of.push((there[n % there.len()].into(), a.clone(), b.clone()));
                n += 1;
            }
        }
        let mut out = vec![];
        let mut uses = use_of.iter().cycle().take(use_of.len().max(if use_of.is_empty() { 0 } else { goals.len() }));
        let six = |n: &str| self.find(n).is_ok_and(|d| self.first6(d).is_some());
        for (n, (a, b)) in goals.into_iter().enumerate() {
            // Where both speak IPv6, every second question goes that way.
            let new = n % 2 == 1 && six(&a) && six(&b);
            out.push((if new { "ipv6" } else { "icmp" }.into(), a, b));
            out.extend(uses.next().cloned());
        }
        out.extend(uses.cloned());
        out
    }

    pub fn pair(&self, proto: &str) -> Option<(String, String)> {
        let has = |d: usize| self.devices[d].on && self.devices[d].ifaces.iter().any(|f| !f.ips.is_empty());
        let name = |d: usize| self.devices[d].name.clone();
        let all: Vec<usize> = (0..self.devices.len()).filter(|&d| has(d)).collect();
        if matches!(proto, "bgp" | "ipsec" | "wireguard" | "radius" | "snmp" | "syslog" | "tftp" | "ntp" | "ssh") {
            let server = all.iter().copied().find(|&d| self.devices[d].role == "server");
            let routers: Vec<usize> = all.iter().copied().filter(|&d| self.devices[d].routes_packets() && self.devices[d].kind != Kind::Host).collect();
            match (proto, server) {
                ("bgp", _) if self.bgp().talks.values().flatten().any(|t| t.why.is_none()) => {
                    let st = self.bgp();
                    let found = st.talks.iter().find_map(|(d, l)| l.iter().find(|t| t.why.is_none() && t.external).or(l.iter().find(|t| t.why.is_none())).map(|t| (*d, t.peer)));
                    return found.map(|(d, ip)| (name(d), ip.to_string()));
                }
                ("bgp" | "ipsec" | "wireguard", _) => {
                    // The two ends of a line between routers.
                    for l in &self.links {
                        let (a, b) = (l.a, l.b);
                        let ip = |e: (usize, usize)| self.devices[e.0].ifaces[e.1].ips.first().copied();
                        if let (Some(x), Some(y)) = (ip(a), ip(b)) {
                            if routers.contains(&a.0) && routers.contains(&b.0) && x.network() == y.network() && self.up(a.0, a.1) {
                                // Whoever has a firewall begins.
                                let guarded = self.devices[b.0].ifaces[b.1].acl_in.is_some();
                                return Some(if guarded { (name(b.0), x.ip.to_string()) } else { (name(a.0), y.ip.to_string()) });
                            }
                        }
                    }
                }
                (_, Some(s)) if proto != "ssh" && proto != "snmp" => {
                    if let Some(r) = routers.iter().find(|&&r| self.source_for(r, self.devices[s].ifaces[0].ips[0].ip).is_some()) {
                        return Some((name(*r), name(s)));
                    }
                }
                _ => {}
            }
        }
        if proto == "ipv6" {
            let hosts: Vec<usize> = (0..self.devices.len()).filter(|&d| self.devices[d].on && self.devices[d].kind == Kind::Host && self.first6(d).is_some()).collect();
            let a = *hosts.first()?;
            let far = hosts[1..].iter().copied().filter(|&b| self.first6(b).is_some_and(|ip| self.source6(a, ip).is_some())).last()?;
            return Some((name(a), name(far)));
        }
        let ways = |a: &str, b: &str| {
            let (Ok(a), Some(ip)) = (self.find(a), self.named(b)) else { return false };
            let Some(src) = self.source_for(a, ip) else { return false };
            // And the way back.
            self.find(b).is_ok_and(|b| self.source_for(b, src).is_some())
        };
        let goals: Vec<_> = self.goals().into_iter().filter(|g| g.reach && ways(&g.from, &g.to) && !role_of(self, &g.from, "printer")).collect();
        let role = |n: &str, r: &str| role_of(self, n, r);
        let host = |n: &str| self.find(n).is_ok_and(|d| self.devices[d].kind == Kind::Host);
        let best = goals.iter().find(|g| host(&g.from) && !role(&g.from, "server") && role(&g.to, "server")).or(goals.iter().find(|g| host(&g.from) && host(&g.to) && !role(&g.from, "server") && !role(&g.to, "printer"))).or(goals.first());
        if let Some(g) = best {
            return Some((g.from.clone(), g.to.clone()));
        }
        let hosts = all.iter().filter(|&&d| self.devices[d].kind == Kind::Host).chain(all.iter().filter(|&&d| self.devices[d].kind != Kind::Host)).copied().collect::<Vec<_>>();
        hosts.iter().flat_map(|&a| hosts.iter().rev().map(move |&b| (a, b))).filter(|(a, b)| a != b).map(|(a, b)| (name(a), name(b))).find(|(a, b)| ways(a, b))
    }
}

fn role_of(l: &Lab, n: &str, r: &str) -> bool {
    l.find(n).is_ok_and(|d| l.devices[d].role == r)
}

/// The hands-on network in which a protocol can be watched when the one on the bench does not speak it.
pub fn sample(proto: &str) -> &'static str {
    match proto {
        "stp" => "loop",
        "lacp" => "bundle",
        "ospf" => "ospf",
        "vrrp" => "two-gateways",
        "bgp" => "bgp",
        "rip" | "eigrp" | "isis" | "cdp" => "three-languages",
        "lldp" => "eight-vendors",
        "ipv6" => "ipv6",
        "dhcp" | "wifi" | "radius" | "sip" | "imap" | "smtp" | "ftp" | "http" | "https" | "dns" | "quic" | "ldap" | "mqtt" => "company",
        _ => "two-routers",
    }
}
