//! Networks from plain answers: how many people, which branches, guests, a second internet line. The network is designed, addressed,
//! configured and explained, in the languages of all vendors; and it can be tested: who reaches whom, and what still works when something breaks.
use crate::model::*;
use crate::net::*;
use crate::sim::{Answer, ProbeSpec};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// What was asked and answered.
#[derive(Clone, Debug)]
pub struct Answers {
    pub name: String,
    /// Departments of the head office and how many people work there.
    pub groups: Vec<(String, u32)>,
    pub branches: Vec<(String, u32)>,
    pub guests: bool,
    /// Lines to the internet: 1 or 2.
    pub lines: u32,
    /// One broken cable or device in the middle must not stop the work.
    pub sturdy: bool,
    /// IPv6 beside IPv4.
    pub six: bool,
    /// Branches come over the internet, encrypted, and not over lines of their own.
    pub vpn: bool,
    /// Two cables that work as one between the switches (LACP).
    pub bundle: bool,
    /// With `sturdy`: two switches in the middle share the address of every gateway (VRRP).
    pub gates: bool,
    /// The providers are neighbours of BGP.
    pub bgp: bool,
    /// Keys for the tunnels, where the program around makes them. They are not part of the answers that are kept.
    pub keys: Vec<String>,
    pub vendors: [Vendor; 4],
}

/// Which part a vendor plays, in the order of `Answers::vendors`.
pub const PARTS: [&str; 4] = ["edge", "core", "access", "branch"];
const MIX: [Vendor; 4] = [Vendor::Juniper, Vendor::Arista, Vendor::Aruba, Vendor::Mikrotik];
pub const MOST_PEOPLE: u32 = 360;
pub const MOST_IN_BRANCH: u32 = 36;

impl Answers {
    pub fn read(v: &Value) -> Result<Answers, String> {
        let list = |k: &str, most: usize, each: u32| -> Result<Vec<(String, u32)>, String> {
            let l = v[k].as_array().cloned().unwrap_or_default();
            if l.len() > most {
                return Err(format!("{k}: at most {most}"));
            }
            l.iter()
                .map(|x| {
                    let n = x["people"].as_u64().unwrap_or(5);
                    if !(1..=each as u64).contains(&n) {
                        return Err(format!("{k}: between 1 and {each} people each"));
                    }
                    Ok((x["name"].as_str().unwrap_or("").trim().chars().take(40).collect(), n as u32))
                })
                .collect()
        };
        let mut groups = list("groups", 8, MOST_PEOPLE)?;
        if groups.is_empty() {
            groups.push(("Office".into(), 10));
        }
        if groups.iter().map(|g| g.1).sum::<u32>() > MOST_PEOPLE {
            return Err(format!("groups: together at most {MOST_PEOPLE} people in one building"));
        }
        let one = |k: Option<&str>| k.map(Vendor::read).unwrap_or(Ok(Vendor::Cisco));
        let vendors = match &v["vendor"] {
            Value::String(s) if s == "mixed" => MIX,
            Value::Object(m) => {
                let mut r = [Vendor::Cisco; 4];
                for (k, p) in PARTS.iter().enumerate() {
                    r[k] = one(m.get(*p).and_then(Value::as_str))?;
                }
                r
            }
            x => [one(x.as_str())?; 4],
        };
        Ok(Answers {
            name: v["name"].as_str().unwrap_or("").into(),
            groups,
            branches: list("branches", 8, MOST_IN_BRANCH)?,
            guests: v["guests"].as_bool().unwrap_or(false),
            lines: v["lines"].as_u64().unwrap_or(1).clamp(1, 2) as u32,
            sturdy: v["sturdy"].as_bool().unwrap_or(false),
            six: v["six"].as_bool().unwrap_or(false),
            vpn: v["vpn"].as_bool().unwrap_or(false),
            bundle: v["bundle"].as_bool().unwrap_or(false),
            gates: v["gates"].as_bool().unwrap_or(false),
            bgp: v["bgp"].as_bool().unwrap_or(false),
            keys: v["keys"].as_array().into_iter().flatten().filter_map(Value::as_str).filter(|k| (8..=63).contains(&k.len()) && k.chars().all(|c| c.is_ascii_alphanumeric())).map(String::from).collect(),
            vendors,
        })
    }

    pub fn json(&self) -> Value {
        let list = |l: &[(String, u32)]| l.iter().map(|(n, p)| json!({"name": n, "people": p})).collect::<Vec<_>>();
        let vendor = if self.vendors == MIX {
            json!("mixed")
        } else if self.vendors.iter().all(|v| *v == self.vendors[0]) {
            json!(self.vendors[0].name())
        } else {
            json!(PARTS.iter().zip(&self.vendors).map(|(p, v)| (p.to_string(), json!(v.name()))).collect::<serde_json::Map<_, _>>())
        };
        json!({"name": self.name, "groups": list(&self.groups), "branches": list(&self.branches), "guests": self.guests, "lines": self.lines, "sturdy": self.sturdy, "six": self.six, "vpn": self.vpn, "bundle": self.bundle, "gates": self.gates, "bgp": self.bgp, "vendor": vendor})
    }
}

/// A name every device takes: "Satış" becomes SATIS.
fn plain(name: &str, or: &str, k: usize, used: &mut Vec<String>) -> String {
    let mut s = String::new();
    for c in name.chars().flat_map(char::to_uppercase) {
        let x = match c {
            'A'..='Z' | '0'..='9' => {
                s.push(c);
                continue;
            }
            'Ç' | 'Ć' | 'Č' => "C",
            'Ğ' => "G",
            'İ' | 'Í' | 'Ì' | 'Î' | 'Ï' => "I",
            'Ö' | 'Ó' | 'Ò' | 'Ô' | 'Õ' | 'Ø' => "O",
            'Ş' | 'Ś' | 'Š' => "S",
            'Ü' | 'Ú' | 'Ù' | 'Û' => "U",
            'Ä' | 'Á' | 'À' | 'Â' | 'Ã' | 'Å' => "A",
            'É' | 'È' | 'Ê' | 'Ë' => "E",
            'Ñ' => "N",
            'Ż' | 'Ź' | 'Ž' => "Z",
            'Ł' => "L",
            ' ' | '-' | '_' if !s.is_empty() && !s.ends_with('-') => "-",
            _ => "",
        };
        s.push_str(x);
    }
    s.truncate(10);
    let s = s.trim_matches('-').to_string();
    // Letters this alphabet does not have, or a name the network itself uses.
    let taken = |s: &String, used: &Vec<String>| {
        let own = |p: &str| s.strip_prefix(p).is_some_and(|r| r.is_empty() || r.bytes().all(|b| b.is_ascii_digit()));
        used.contains(s) || ["SW", "CORE", "EDGE", "ISP", "NET", "GUEST", "INTERNET", "VLAN", "UPLINK"].iter().any(|p| own(p))
    };
    let lost = name.chars().filter(|c| c.is_alphanumeric()).count();
    let mut r = if s.is_empty() || s.len() * 2 < lost.min(10) || !s.starts_with(|c: char| c.is_ascii_uppercase()) { format!("{or}{}", k + 1) } else { s };
    if taken(&r, used) {
        r = format!("{r}-{}", k + 1);
    }
    let mut n = 2;
    while taken(&r, used) {
        r = format!("{r}{n}");
        n += 1;
    }
    used.push(r.clone());
    r
}

/// The network under construction: configurations are written in Cisco's words and translated at the end.
struct Site {
    lab: Lab,
    text: Vec<Vec<String>>,
    next: Vec<usize>,
    pairs: u32,
    loops: u32,
    /// Gateways: device, interface, network.
    nets: Vec<(usize, String, Net)>,
    /// Two that share a gateway: each hands out its own half of the addresses.
    pair: Vec<usize>,
}

/// How wide devices are drawn in Netzy Lab, with air around them.
const PC: f64 = 126.0;
fn broad(kind: Kind, ports: usize) -> f64 {
    match kind {
        Kind::Host => PC,
        Kind::Router => 76.0 + ports as f64 * 19.0,
        _ => {
            let c = ports.div_ceil(2);
            72.0 + c as f64 * 14.0 + (c - 1) as f64 / 6.0 * 7.0
        }
    }
}

impl Site {
    fn device(&mut self, name: &str, kind: Kind, ports: usize, x: f64, y: f64) -> usize {
        let d = self.lab.add_device(name, kind, Vendor::Cisco, Some(ports)).expect("names are unique");
        self.lab.devices[d].pos = Some((x.round(), y.round()));
        self.text.push(vec![]);
        self.next.push(0);
        d
    }
    fn say(&mut self, d: usize, lines: &[&str]) {
        self.text[d].extend(lines.iter().map(|l| l.to_string()));
    }
    fn port(&self, d: usize, i: usize) -> String {
        self.lab.devices[d].kind.port_name(Vendor::Cisco, i)
    }
    fn take(&mut self, d: usize) -> usize {
        self.next[d] += 1;
        self.next[d] - 1
    }
    fn wire(&mut self, a: (usize, usize), b: (usize, usize)) {
        self.lab.link(a, b, 500).expect("the port is free");
    }
    /// A router's own address, and OSPF.
    fn routes(&mut self, d: usize, area: u32) {
        self.loops += 1;
        let id = format!("10.254.0.{}", self.loops);
        if self.lab.devices[d].kind == Kind::L3Switch {
            self.say(d, &["ip routing"]);
        }
        self.say(d, &["router ospf 1", &format!(" router-id {id}"), "interface Loopback0", &format!(" ip address {id} 255.255.255.255"), &format!(" ip ospf 1 area {area}")]);
    }
    /// A cable with an address at both ends. The dearer one is used when the other is gone.
    fn line(&mut self, a: (usize, usize), b: (usize, usize), area: u32, dear: bool) {
        let n = self.pairs;
        self.pairs += 1;
        let base = u32::from(Ip::new(10, 255, 0, 0)) + n * 4;
        for (k, (me, peer)) in [(a, b), (b, a)].into_iter().enumerate() {
            let (port, to) = (self.port(me.0, me.1), self.lab.devices[peer.0].name.clone());
            self.say(me.0, &[&format!("interface {port}"), &format!(" description {to}")]);
            if self.lab.devices[me.0].kind == Kind::L3Switch {
                self.say(me.0, &[" no switchport"]);
            }
            self.say(me.0, &[&format!(" ip address {} 255.255.255.252", Ip::from(base + 1 + k as u32)), &format!(" ip ospf 1 area {area}")]);
            if dear {
                self.say(me.0, &[" ip ospf cost 50"]);
            }
            self.say(me.0, &[" no shutdown"]);
        }
        self.wire(a, b);
    }
    fn pc(&mut self, name: &str, net: Net, k: u32, at: (usize, usize), x: f64, y: f64) {
        let d = self.device(name, Kind::Host, 1, x, y);
        let base = u32::from(net.network());
        self.lab.devices[d].ifaces[0].ips = vec![Net::new(Ip::from(base + 10 + k), net.len)];
        self.lab.devices[d].gateway = Some(Ip::from(base + 1));
        self.wire(at, (d, 0));
    }
    /// A gateway: the interface of a network, and the rule for guests.
    fn gateway(&mut self, d: usize, iface: &str, net: Net, guest: bool, area: Option<u32>) {
        self.nets.push((d, iface.into(), net));
        let (base, half) = (u32::from(net.network()), self.pair.iter().position(|x| *x == d));
        self.say(d, &[&format!("interface {iface}"), &format!(" ip address {} {}", Ip::from(base + 1 + half.map_or(0, |k| k as u32 + 1)), net.mask())]);
        if let Some(k) = half {
            let group = iface.trim_start_matches("Vlan");
            self.say(d, &[&format!(" vrrp {group} ip {}", Ip::from(base + 1))]);
            if k == 0 {
                self.say(d, &[&format!(" vrrp {group} priority 120")]);
            }
        }
        if guest {
            self.say(d, &[" ip access-group GUEST in"]);
        }
        if let Some(a) = area {
            self.say(d, &[&format!(" ip ospf 1 area {a}")]);
        }
        self.say(d, &[" no shutdown"]);
        if area.is_some() {
            self.say(d, &["router ospf 1", &format!(" passive-interface {iface}")]);
        }
    }
    /// The gateway hands out addresses too, where its vendor can.
    fn pools(&mut self, parts: &[(usize, Vendor)]) {
        for (d, iface, n) in std::mem::take(&mut self.nets) {
            if !parts.iter().any(|p| p.0 == d && p.1.leases()) {
                continue;
            }
            let base = u32::from(n.network());
            let vlan = iface.trim_start_matches("Vlan").rsplit('.').next().unwrap_or("1").to_string();
            self.say(d, &[
                &format!("ip dhcp excluded-address {} {}", Ip::from(base + 1), Ip::from(base + 9)),
                &match self.pair.iter().position(|x| *x == d) {
                    Some(0) => format!("ip dhcp excluded-address {} {}", Ip::from(base + 128), Ip::from(base + 254)),
                    Some(_) => format!("ip dhcp excluded-address {} {}", Ip::from(base + 10), Ip::from(base + 127)),
                    None => String::new(),
                },
                &format!("ip dhcp pool LAN{vlan}"),
                &format!(" network {} {}", n.network(), n.mask()),
                &format!(" default-router {}", Ip::from(base + 1)),
                " dns-server 1.1.1.1",
            ]);
            for x in &mut self.lab.devices {
                if x.kind == Kind::Host && x.ifaces[0].ips.first().is_some_and(|i| n.contains(i.ip)) {
                    x.ifaces[0].client = true;
                    x.ifaces[0].ips.clear();
                    x.gateway = None;
                }
            }
        }
    }
    fn guest_rule(&mut self, d: usize) {
        self.say(d, &["ip access-list extended GUEST", " deny ip any 10.0.0.0 0.255.255.255", " permit ip any any"]);
    }
    /// Ports `from..to` of a switch belong to a VLAN.
    fn seats(&mut self, d: usize, from: usize, to: usize, vlan: u16) {
        for i in from..to {
            self.say(d, &[&format!("interface {}", self.port(d, i)), " switchport mode access", &format!(" switchport access vlan {vlan}"), " spanning-tree portfast"]);
        }
    }
    fn trunk(&mut self, d: usize, i: usize, to: &str) {
        let l3 = self.lab.devices[d].kind == Kind::L3Switch;
        self.say(d, &[&format!("interface {}", self.port(d, i)), &format!(" description {to}")]);
        if l3 {
            self.say(d, &[" switchport"]);
        }
        self.say(d, &[" switchport mode trunk"]);
    }
}

fn net(a: u8, b: u8, c: u8) -> Net {
    Net::new(Ip::new(a, b, c, 0), 24)
}

const GUESTS: u16 = 99;

pub struct Plan {
    pub lab: Lab,
    /// Answers, explanations, goals and trials, for whoever shows them.
    pub about: Value,
    pub notes: Vec<String>,
}

/// `words`: what the coloured areas are called: office, internet.
pub fn plan(q: &Answers, words: &Value) -> Result<Plan, String> {
    let name = if q.name.is_empty() { "network" } else { &q.name };
    let mut s = Site { lab: Lab::new(name), text: vec![], next: vec![], pairs: 0, loops: 0, nets: vec![], pair: vec![] };
    let mut used = vec![];
    let groups: Vec<(String, u32, u16)> = q.groups.iter().enumerate().map(|(k, g)| (plain(&g.0, "DEPT", k, &mut used), g.1, (k as u16 + 1) * 10)).collect();
    let branches: Vec<(String, u32)> = q.branches.iter().enumerate().map(|(k, b)| (plain(&b.0, "BRANCH", k, &mut used), b.1)).collect();
    let people: u32 = q.groups.iter().map(|g| g.1).sum();
    let spare = |n: u32| (n * 6).div_ceil(5) as usize;
    let need: usize = groups.iter().map(|g| spare(g.1)).sum::<usize>() + if q.guests { 2 } else { 0 };
    let small = !q.sturdy && !q.bundle && q.lines == 1 && branches.is_empty() && need <= 22;
    let double = q.sturdy;
    // Two gateways for the same networks, and switches below them that do not route.
    let pair = double && q.gates;
    let routed = double && !pair;
    // One bundle from every switch; where there are two ways already, they are the spare.
    let bundle = q.bundle && !double;
    let (size, room) = if need <= 22 { (24, 22) } else { (48, 46) };

    // Who sits at which switch: (switch, group, first port, number of ports).
    let mut seats: Vec<(usize, usize, usize, usize)> = vec![];
    let (mut sw, mut at) = (0, if q.guests { 2 } else { 0 });
    for (g, x) in groups.iter().enumerate() {
        let mut left = spare(x.1);
        while left > 0 {
            if at == room {
                (sw, at) = (sw + 1, 0);
            }
            let n = left.min(room - at);
            seats.push((sw, g, at, n));
            at += n;
            left -= n;
        }
    }
    let switches = sw + 1;
    let drawn = |sw: usize| seats.iter().filter(|x| x.0 == sw).count() + usize::from(q.guests && sw == 0);
    let widths: Vec<f64> = (0..switches).map(|k| (drawn(k) as f64 * PC).max(broad(Kind::Switch, size)) + 60.0).collect();
    let floors: f64 = widths.iter().sum();
    let edge_ports = 4 + branches.len() + if small { 0 } else { 2 };
    let (gap, core_gap) = (broad(Kind::Router, edge_ports).max(200.0) + 90.0, broad(Kind::L3Switch, 24) + 90.0);
    let office = floors.max(if double { gap.max(core_gap) * 2.0 } else { gap.max(core_gap) });
    let mid = office / 2.0;
    let (y_net, y_isp, y_edge, y_core, y_sw, y_pc) = (0.0, 150.0, 350.0, 530.0, if small { 540.0 } else { 730.0 }, if small { 740.0 } else { 930.0 });

    let role = |v: usize| q.vendors[v];
    if pair && [role(1), role(2)].contains(&Vendor::Nokia) {
        return Err("SR Linux has no spanning tree, and two gateways over the same switches are a ring: choose another vendor, or switches that route".into());
    }
    let vpn = q.vpn && !branches.is_empty();
    if vpn {
        // Both ends need a language they share, and the way out needs translation.
        if let Some(v) = [role(0), role(3)].into_iter().find(|v| !v.encrypts() || !v.translates()) {
            return Err(format!("netzy does not know encrypted tunnels of {} yet: choose another vendor, or branches with lines of their own", v.language()));
        }
        if matches!((role(0), role(3)), (Vendor::Juniper, Vendor::Mikrotik) | (Vendor::Mikrotik, Vendor::Juniper)) {
            return Err("Junos and RouterOS encrypt tunnels in ways that do not fit together here: choose other vendors, or branches with lines of their own".into());
        }
    }
    let mut parts: Vec<(usize, Vendor)> = vec![];
    let mut steps: Vec<Value> = vec![];
    let mut subnets: Vec<Value> = vec![];
    let mut goals: Vec<Value> = vec![];
    let mut trials: Vec<Value> = vec![];
    let names = |s: &Site, l: &[usize]| l.iter().map(|d| s.lab.devices[*d].name.clone()).collect::<Vec<_>>();

    // ---- the way out ----
    let edges: Vec<usize> = (0..if double { 2 } else { 1 })
        .map(|k| {
            let x = if double { mid + gap * (k as f64 - 0.5) } else { mid };
            let d = s.device(&format!("EDGE{}", k + 1), Kind::Router, edge_ports, x, y_edge);
            parts.push((d, role(0)));
            d
        })
        .collect();
    let isps: Vec<usize> = (0..q.lines).map(|k| s.device(&if q.lines == 1 { "ISP".into() } else { format!("ISP{}", k + 1) }, Kind::Router, 4 + if vpn && k == 0 { branches.len() } else { 0 }, if q.lines == 1 { mid } else { mid + gap.min(330.0) * (k as f64 - 0.5) }, y_isp)).collect();
    let mut outside: Vec<(usize, String)> = vec![];
    for (k, isp) in isps.iter().enumerate() {
        let edge = edges[if double { k } else { 0 }];
        let (a, b) = (s.take(edge), s.take(*isp));
        let (me, peer) = (Ip::new(198, 51, 100, 4 * k as u8 + 2), Ip::new(198, 51, 100, 4 * k as u8 + 1));
        let (p, o) = (s.port(edge, a), s.port(*isp, b));
        let isp_name = s.lab.devices[*isp].name.clone();
        s.say(edge, &[&format!("interface {p}"), &format!(" description {isp_name}"), &format!(" ip address {me} 255.255.255.252"), " no shutdown"]);
        // SR Linux knows one entry for a network: both lines share the work there.
        if q.bgp {
            let asn = 65010 + k;
            s.say(edge, &["router bgp 65001", &format!(" neighbor {peer} remote-as {asn}")]);
            if k == 1 && !double {
                s.say(edge, &["route-map SPARE permit 10", " set local-preference 50", "router bgp 65001", &format!(" neighbor {peer} route-map SPARE in")]);
            }
            s.say(*isp, &[&format!("router bgp {asn}"), &format!(" neighbor {me} remote-as 65001"), &format!(" neighbor {me} default-originate")]);
        }
        if !q.bgp {
            s.say(edge, &[&format!("ip route 0.0.0.0 0.0.0.0 {peer}{}", if k == 1 && !double && role(0) != Vendor::Nokia { " 200" } else { "" })]);
        }
        s.say(*isp, &[&format!("interface {o}"), &format!(" ip address {peer} 255.255.255.252"), " no shutdown"]);
        if role(0).translates() {
            // Private addresses stay inside: outside there is only the address of the line.
            let list = if k == 1 && !double { "INSIDE2" } else { "INSIDE" };
            s.say(edge, &[&format!("ip access-list standard {list}"), " permit 10.0.0.0 0.255.255.255", " permit 172.16.0.0 0.15.255.255"]);
            if q.lines == 2 && !double {
                s.say(edge, &[&format!("route-map OUT{} permit 10", k + 1), &format!(" match ip address {list}"), &format!(" match interface {p}"), &format!("ip nat inside source route-map OUT{} interface {p} overload", k + 1)]);
            } else {
                s.say(edge, &[&format!("ip nat inside source list {list} interface {p} overload")]);
            }
            outside.push((edge, p.clone()));
        } else {
            s.say(*isp, &[&format!("ip route 10.0.0.0 255.0.0.0 {me}"), &format!("ip route 172.16.0.0 255.240.0.0 {me}")]);
        }
        s.wire((edge, a), (*isp, b));
    }
    // The world: one address that stands for all of it.
    let last = if isps.len() == 2 {
        let hub = s.device("NET", Kind::Router, 4, mid, y_net);
        for (k, isp) in isps.iter().enumerate() {
            let (a, b) = (s.take(hub), s.take(*isp));
            for (n, (d, i)) in [(hub, a), (*isp, b)].into_iter().enumerate() {
                let p = s.port(d, i);
                s.say(d, &[&format!("interface {p}"), &format!(" ip address 192.0.2.{} 255.255.255.252", 4 * k + n + 1), " ip ospf 1 area 0", &format!(" ip ospf cost {}", if k == 0 { 1 } else { 50 }), " no shutdown"]);
            }
            s.say(*isp, &["router ospf 1", &format!(" router-id 192.0.2.10{}", k + 1), " redistribute static subnets", " redistribute connected subnets"]);
            s.wire((hub, a), (*isp, b));
        }
        s.say(hub, &["router ospf 1", " router-id 192.0.2.100"]);
        hub
    } else {
        isps[0]
    };
    let port = s.take(last);
    let p = s.port(last, port);
    s.say(last, &[&format!("interface {p}"), " ip address 203.0.113.1 255.255.255.0"]);
    if isps.len() == 2 {
        s.say(last, &[" ip ospf 1 area 0"]);
    }
    s.say(last, &[" no shutdown"]);
    s.pc("INTERNET", net(203, 0, 113), 0, (last, port), mid + 210.0, if isps.len() == 2 { y_net } else { y_isp });

    // ---- the middle ----
    let mut cores = vec![];
    if small {
    } else {
        for k in 0..if double { 2 } else { 1 } {
            let x = if double { mid + core_gap * (k as f64 - 0.5) } else { mid };
            let d = s.device(&format!("CORE{}", k + 1), Kind::L3Switch, 24, x, y_core);
            parts.push((d, role(1)));
            cores.push(d);
        }
        for d in edges.iter().chain(&cores) {
            s.routes(*d, 0);
        }
        // Cables down first: port 1 goes to switch 1.
        for c in &cores {
            s.next[*c] = if bundle { switches * 2 } else { switches };
        }
        for (e, edge) in edges.iter().enumerate() {
            for core in &cores {
                let (a, b) = (s.take(*edge), s.take(*core));
                s.line((*edge, a), (*core, b), 0, e == 1);
            }
        }
        if double {
            let (a, b) = (s.take(cores[0]), s.take(cores[1]));
            if pair {
                s.trunk(cores[0], a, "CORE2");
                s.trunk(cores[1], b, "CORE1");
                s.wire((cores[0], a), (cores[1], b));
                s.pair = cores.clone();
            } else {
                s.line((cores[0], a), (cores[1], b), 0, false);
            }
        }
        for (k, e) in edges.iter().enumerate() {
            if !double || k < isps.len() {
                s.say(*e, &["router ospf 1", " default-information originate"]);
            }
        }
    }

    // ---- floors ----
    let vlans_of = |sw: usize| -> Vec<(String, u16)> {
        let mut v: Vec<(String, u16)> = groups.iter().enumerate().filter(|(g, _)| !routed || seats.iter().any(|x| x.0 == sw && x.1 == *g)).map(|(_, g)| (g.0.clone(), g.2)).collect();
        if q.guests && (!routed || sw == 0) {
            v.push(("GUEST".into(), GUESTS));
        }
        v
    };
    let mut floor = vec![];
    let mut pcs: Vec<(usize, usize, String)> = vec![];
    let mut count: BTreeMap<usize, u32> = BTreeMap::new();
    let mut guest = vec![];
    let mut left = (office - floors) / 2.0;
    for k in 0..switches {
        let x = left + widths[k] / 2.0;
        let d = s.device(&format!("SW{}", k + 1), if routed { Kind::L3Switch } else { Kind::Switch }, size, x, y_sw);
        parts.push((d, role(2)));
        floor.push(d);
        for (n, id) in vlans_of(k) {
            s.say(d, &[&format!("vlan {id}"), &format!(" name {n}")]);
        }
        let own = |g: usize| net(10, 1, if routed { (k as u8 + 1) * 10 + g as u8 + 1 } else { groups[g].2 as u8 });
        let mut px = x - (drawn(k) as f64 - 1.0) * PC / 2.0;
        if q.guests && k == 0 {
            s.seats(d, 0, 2, GUESTS);
            s.pc("GUEST-1", net(172, 16, 1), 0, (d, 0), px, y_pc);
            guest.push(("GUEST-1".to_string(), String::new()));
            px += PC;
        }
        for (_, g, from, n) in seats.iter().filter(|x| x.0 == k) {
            s.seats(d, *from, from + n, groups[*g].2);
            let c = count.entry(*g).or_default();
            *c += 1;
            let name = format!("{}-{c}", groups[*g].0);
            s.pc(&name, own(*g), if routed { 0 } else { *c - 1 }, (d, *from), px, y_pc);
            pcs.push((k, *g, name));
            px += PC;
        }
        if routed {
            s.routes(d, 0);
            if q.guests && k == 0 {
                s.guest_rule(d);
                s.gateway(d, "Vlan99", net(172, 16, 1), true, Some(0));
            }
            for (_, g, _, _) in seats.iter().filter(|x| x.0 == k) {
                s.gateway(d, &format!("Vlan{}", groups[*g].2), own(*g), false, Some(0));
                subnets.push(json!({"site": 0, "name": q.groups[*g].0, "network": own(*g).to_string(), "vlan": groups[*g].2, "device": format!("SW{}", k + 1)}));
            }
            for (u, c) in cores.clone().into_iter().enumerate() {
                s.line((d, size - 2 + u), (c, k), 0, false);
            }
        } else if pair {
            for (u, c) in cores.clone().into_iter().enumerate() {
                s.trunk(d, size - 2 + u, &format!("CORE{}", u + 1));
                s.trunk(c, k, &format!("SW{}", k + 1));
                s.wire((d, size - 2 + u), (c, k));
            }
        } else if bundle {
            let c = cores[0];
            for (x, first, n, to) in [(d, size - 2, 1, "CORE1".to_string()), (c, k * 2, k + 1, format!("SW{}", k + 1))] {
                for i in [first, first + 1] {
                    s.say(x, &[&format!("interface {}", s.port(x, i)), &format!(" description {to}"), &format!(" channel-group {n} mode active")]);
                }
                s.say(x, &[&format!("interface Port-channel{n}"), " switchport mode trunk"]);
            }
            s.wire((d, size - 2), (c, k * 2));
            s.wire((d, size - 1), (c, k * 2 + 1));
        } else {
            let up = if small { edges[0] } else { cores[0] };
            let to = s.lab.devices[up].name.clone();
            s.trunk(d, size - 1, &to);
            let i = if small { s.take(up) } else { k };
            if small {
                let p = s.port(up, i);
                s.say(up, &[&format!("interface {p}"), " description SW1", " no shutdown"]);
            } else {
                s.trunk(up, i, &format!("SW{}", k + 1));
            }
            s.wire((d, size - 1), (up, i));
        }
        left += widths[k];
    }
    for (turn, up) in if routed { vec![] } else if small { vec![edges[0]] } else { cores.clone() }.into_iter().enumerate() {
        if q.guests {
            s.guest_rule(up);
        }
        let stick = small.then(|| s.port(up, s.next[up] - 1));
        for (n, id) in vlans_of(0) {
            let (what, guest) = if id == GUESTS { (net(172, 16, 1), true) } else { (net(10, 1, id as u8), false) };
            let iface = match &stick {
                Some(p) => format!("{p}.{id}"),
                None => format!("Vlan{id}"),
            };
            if stick.is_some() {
                s.say(up, &[&format!("interface {iface}"), &format!(" encapsulation dot1Q {id}")]);
            } else {
                s.say(up, &[&format!("vlan {id}"), &format!(" name {n}")]);
            }
            s.gateway(up, &iface, what, guest, (!small).then_some(0));
            if !guest && turn == 0 {
                let g = id as usize / 10 - 1;
                subnets.push(json!({"site": 0, "name": q.groups[g].0, "network": what.to_string(), "vlan": id, "device": s.lab.devices[up].name}));
            }
        }
        if !small {
            s.say(up, &[&format!("spanning-tree vlan 1-4094 priority {}", 4096 * (turn + 1))]);
        }
    }
    if q.guests {
        subnets.push(json!({"site": 0, "name": "", "guest": true, "network": net(172, 16, 1).to_string(), "vlan": GUESTS, "device": if routed { "SW1".into() } else { s.lab.devices[if small { edges[0] } else { cores[0] }].name.clone() }}));
    }

    // ---- branches ----
    left = left.max(office);
    let areas = branches.len() > 3;
    let mut far = vec![];
    let mut boxes = vec![];
    for (k, (b, n)) in branches.iter().enumerate() {
        let need = spare(*n) + if q.guests { 2 } else { 0 };
        let ports = if need < 24 { 24 } else { 48 };
        let area = if areas { k as u32 + 1 } else { 0 };
        let site = k as u8 + 2;
        let wide = broad(Kind::Switch, ports).max(PC * 2.0) + 50.0;
        let x = left + 80.0 + wide / 2.0;
        left += wide + 36.0;
        let (r, w) = (s.device(&format!("{b}-R"), Kind::Router, 4, x, y_core), s.device(&format!("{b}-SW"), Kind::Switch, ports, x, y_sw));
        parts.extend([(r, role(3)), (w, role(3))]);
        s.routes(r, area);
        if vpn {
            // A line of its own to the internet, and its own translation.
            let (a, c) = (s.take(isps[0]), s.take(r));
            let (o, me) = (s.port(isps[0], a), s.port(r, c));
            let low = 64 + 4 * k as u8;
            let isp_name = s.lab.devices[isps[0]].name.clone();
            s.say(isps[0], &[&format!("interface {o}"), &format!(" ip address {} 255.255.255.252", Ip::new(198, 51, 100, low + 1)), " no shutdown"]);
            s.say(r, &[&format!("interface {me}"), &format!(" description {isp_name}"), &format!(" ip address {} 255.255.255.252", Ip::new(198, 51, 100, low + 2)), " no shutdown", &format!("ip route 0.0.0.0 0.0.0.0 {}", Ip::new(198, 51, 100, low + 1))]);
            s.say(r, &["ip access-list standard INSIDE", " permit 10.0.0.0 0.255.255.255", " permit 172.16.0.0 0.15.255.255", &format!("ip nat inside source list INSIDE interface {me} overload")]);
            outside.push((r, me));
            s.wire((isps[0], a), (r, c));
        } else {
            for (e, edge) in edges.iter().enumerate() {
                let (a, c) = (s.take(*edge), s.take(r));
                s.line((*edge, a), (r, c), area, e == 1);
            }
        }
        let i = s.take(r);
        let p = s.port(r, i);
        s.say(r, &[&format!("interface {p}"), &format!(" description {b}-SW"), " no shutdown"]);
        s.trunk(w, ports - 1, &format!("{b}-R"));
        s.wire((w, ports - 1), (r, i));
        s.say(w, &["vlan 10", " name STAFF"]);
        s.say(r, &[&format!("interface {p}.10"), " encapsulation dot1Q 10"]);
        s.gateway(r, &format!("{p}.10"), net(10, site, 10), false, Some(area));
        subnets.push(json!({"site": k + 1, "name": q.branches[k].0, "network": net(10, site, 10).to_string(), "vlan": 10, "device": format!("{b}-R")}));
        let first = if q.guests { 2 } else { 0 };
        s.seats(w, first, first + spare(*n), 10);
        s.pc(&format!("{b}-1"), net(10, site, 10), 0, (w, first), if q.guests { x + PC / 2.0 } else { x }, y_pc);
        if q.guests {
            s.say(w, &[&format!("vlan {GUESTS}"), " name GUEST"]);
            s.seats(w, 0, 2, GUESTS);
            s.guest_rule(r);
            s.say(r, &[&format!("interface {p}.{GUESTS}"), &format!(" encapsulation dot1Q {GUESTS}")]);
            s.gateway(r, &format!("{p}.{GUESTS}"), net(172, 16, site), true, Some(area));
            s.pc(&format!("{b}-GUEST"), net(172, 16, site), 0, (w, 0), x - PC / 2.0, y_pc);
            guest.push((format!("{b}-GUEST"), q.branches[k].0.clone()));
            subnets.push(json!({"site": k + 1, "name": q.branches[k].0, "guest": true, "network": net(172, 16, site).to_string(), "vlan": GUESTS, "device": format!("{b}-R")}));
        }
        far.push((r, w));
        boxes.push((x - wide / 2.0, wide));
    }

    // ---- why ----
    let mut why = |key: &str, args: Value, devices: Vec<String>, app: &str| steps.push(json!({"key": key, "args": args, "devices": devices, "app": app}));
    let gate = if routed { floor.clone() } else if small { edges.clone() } else { cores.clone() };
    let shape = if small { "small" } else if double { "double" } else { "core" };
    why(shape, json!({"people": people, "switches": switches, "ports": size}), names(&s, &floor.iter().chain(&cores).copied().collect::<Vec<_>>()), "ports");
    why("groups", json!({"count": groups.len()}), names(&s, &floor), "vlans");
    if bundle {
        why("bundle", json!({}), names(&s, &floor.iter().chain(&cores).copied().collect::<Vec<_>>()), "bundle");
    }
    if pair {
        why("gates", json!({"gateway": subnets[0]["network"].as_str().unwrap().replace(".0/24", ".1")}), names(&s, &cores), "gate");
    }
    why("addresses", json!({"example": subnets[0]["network"], "gateway": subnets[0]["network"].as_str().unwrap().replace(".0/24", ".1")}), names(&s, &gate), "addresses");
    let give: Vec<usize> = gate.iter().copied().chain(far.iter().map(|f| f.0)).filter(|d| parts.iter().any(|p| p.0 == *d && p.1.leases())).collect();
    if !give.is_empty() {
        why("dhcp", json!({"first": subnets[0]["network"].as_str().unwrap().replace(".0/24", ".10"), "last": subnets[0]["network"].as_str().unwrap().replace(".0/24", ".254")}), names(&s, &give), "dhcp");
    }
    if q.guests {
        let mut l = if routed { vec![floor[0]] } else { gate.clone() };
        l.extend(far.iter().map(|f| f.0));
        why("guests", json!({}), names(&s, &l), "rules");
    }
    if !branches.is_empty() {
        why(if vpn { "vpn" } else if double { "branches_two" } else { "branches" }, json!({"count": branches.len()}), names(&s, &far.iter().map(|f| f.0).collect::<Vec<_>>()), if vpn { "vpn" } else { "addresses" });
    }
    if !small {
        let l: Vec<usize> = edges.iter().chain(&cores).copied().chain(if routed { floor.clone() } else { vec![] }).chain(far.iter().map(|f| f.0)).collect();
        why("ospf", json!({"count": l.len()}), names(&s, &l), "ospf");
        if areas {
            why("areas", json!({"count": branches.len()}), names(&s, &edges), "ospf");
        }
    }
    if q.bgp {
        why("bgp", json!({}), names(&s, &edges[..if double { isps.len() } else { 1 }]), "bgp");
    }
    let out = if q.lines == 1 { "line" } else if double { "lines_edges" } else { "lines" };
    why(out, json!({}), names(&s, &edges[..if double { isps.len() } else { 1 }]), "routes");
    if role(0).translates() {
        why("nat", json!({}), names(&s, &edges[..if double { isps.len() } else { 1 }]), "internet");
    } else {
        why("nat_none", json!({"vendor": role(0).name()}), names(&s, &edges[..if double { isps.len() } else { 1 }]), "");
    }
    if parts.iter().any(|p| p.1 != parts[0].1) {
        why("mixed", json!({}), vec![], "");
    }
    why("world", json!({}), names(&s, &isps), "");

    // ---- what must work ----
    let mut goal = |key: &str, a: &str, b: &str, args: Value, reach: bool| goals.push(json!({"key": key, "from": a, "to": b, "args": args, "reach": reach}));
    let first = |g: usize| pcs.iter().find(|p| p.1 == g).map(|p| p.2.clone()).unwrap();
    let one = first(0);
    if groups.len() > 1 {
        let g = groups.len() - 1;
        goal("groups", &one, &first(g), json!({"a": q.groups[0].0, "b": q.groups[g].0}), true);
    }
    if let Some(p) = pcs.iter().rev().find(|p| p.0 > 0 && p.1 == 0) {
        goal("floors", &one, &p.2, json!({"a": q.groups[0].0}), true);
    }
    goal("internet", &one, "INTERNET", json!({}), true);
    for (k, b) in branches.iter().enumerate() {
        goal("branch", &format!("{}-1", b.0), &one, json!({"a": q.branches[k].0}), true);
    }
    if let Some(b) = branches.first() {
        goal("branch_internet", &format!("{}-1", b.0), "INTERNET", json!({"a": q.branches[0].0}), true);
    }
    if branches.len() > 1 {
        let z = branches.len() - 1;
        goal("branches", &format!("{}-1", branches[0].0), &format!("{}-1", branches[z].0), json!({"a": q.branches[0].0, "b": q.branches[z].0}), true);
    }
    if q.guests {
        goal("guest_out", "GUEST-1", "INTERNET", json!({}), true);
        goal("guest_in", "GUEST-1", &one, json!({}), false);
        if let Some((g, b)) = guest.get(1) {
            goal("guest_in", g, &one, json!({"a": b}), false);
        }
    }

    // ---- try it: what survives ----
    let (e1, sw1) = ("EDGE1", "SW1");
    let isp = names(&s, &isps[..1])[0].clone();
    let mut trial = |cut: Option<(&str, &str)>, off: Option<&str>, holds: bool| {
        trials.push(match (cut, off) {
            (Some((a, b)), _) => json!({"cut": [a, b], "holds": holds}),
            (_, Some(d)) => json!({"off": d, "holds": holds}),
            _ => unreachable!(),
        })
    };
    if double {
        trial(Some((sw1, "CORE1")), None, true);
        trial(None, Some("CORE1"), true);
        if q.lines == 2 {
            trial(Some((e1, &isp)), None, true);
            trial(None, Some(e1), true);
        } else {
            trial(Some((e1, &isp)), None, false);
        }
        if let Some(b) = branches.first() {
            if vpn { trial(Some((&format!("{}-R", b.0), &isp)), None, false) } else { trial(Some((&format!("{}-R", b.0), e1)), None, true) }
        }
    } else {
        // For Ruijie no document says how a translation is tied to the line a packet leaves by, so the second line is not promised there.
        trial(Some((e1, &isp)), None, q.lines == 2 && !vpn && role(0) != Vendor::Ruijie);
        if small {
            trial(Some((sw1, e1)), None, false);
        } else {
            trial(None, Some("CORE1"), false);
        }
    }

    // ---- in the vendors' words ----
    s.pools(&parts);
    let mut notes = vec![];
    let text = std::mem::take(&mut s.text);
    let mut lab = s.lab;
    for (d, t) in text.iter().enumerate() {
        if lab.devices[d].kind == Kind::Host {
            continue;
        }
        let host = lab.devices[d].name.clone();
        let mut all = vec![format!("hostname {host}")];
        all.extend(t.iter().cloned());
        for (_, line, _, why) in lab.load_config(d, &all.join("\n"), true) {
            notes.push(format!("{host}: {line}: {why}"));
        }
        let outs: Vec<&String> = outside.iter().filter(|o| o.0 == d).map(|o| &o.1).collect();
        if !outs.is_empty() {
            for f in lab.devices[d].ifaces.iter_mut().filter(|f| !f.ips.is_empty() && f.kind != PortKind::Loopback) {
                f.nat_side = Some(!outs.contains(&&f.name));
            }
        }
        if let Some((_, v)) = parts.iter().find(|p| p.0 == d) {
            // Its remarks are about small differences between vendors; this design does not depend on them.
            lab.change_vendor(d, *v);
        }
    }
    if vpn {
        // The tunnels: every branch to every way out of the head office. OSPF finds the ways through them.
        let mut count = 0;
        for (k, (x, _)) in far.iter().enumerate() {
            let area = if areas { k as u32 + 1 } else { 0 };
            for (e, edge) in edges.iter().take(if double { isps.len() } else { 1 }).enumerate() {
                let key = if q.keys.is_empty() { crate::tunnel::new_key()? } else { q.keys[count % q.keys.len()].clone() };
                count += 1;
                let mut p = lab.vpn(*edge, *x, Some(&key), None, true)?;
                for (_, lines) in &mut p.steps {
                    lines.retain(|l| !l.starts_with("ip route ") && !l.starts_with("redistribute "));
                    let tunnel = lines.iter().find(|l| l.starts_with("interface Tunnel")).cloned().unwrap_or_default();
                    lines.extend([tunnel, format!("ip ospf 1 area {area}"), format!("ip ospf cost {}", if e == 0 { 20 } else { 200 }), "exit".into()]);
                }
                lab.vpn_make(p, false)?;
            }
        }
    }
    if q.six {
        lab.both_run(false)?;
        steps.push(json!({"key": "six", "args": {}, "devices": lab.devices.iter().filter(|d| d.kind != Kind::Host && d.ifaces.iter().any(|f| !f.six.nets.is_empty())).map(|d| d.name.clone()).collect::<Vec<_>>(), "app": "ipv6"}));
    }
    for d in &mut lab.devices {
        if d.kind != Kind::Host {
            d.startup = Some(crate::dialect::config(d, true));
        }
    }
    lab.give_addresses();
    lab.events.clear();
    let word = |k: &str, or: &str| words[k].as_str().unwrap_or(or).to_string();
    let mut area = |x: f64, y: f64, w: f64, h: f64, text: String, color: usize| {
        let id = lab.drawings.len() + 1;
        lab.drawings.push(json!({"id": id, "kind": "area", "x": x.round(), "y": y.round(), "w": w.round(), "h": h.round(), "text": text, "color": color}));
    };
    let two = isps.len() == 2;
    let half = if two { gap.min(330.0) / 2.0 + 100.0 } else { 110.0 };
    let top = if two { y_net } else { y_isp } - 80.0;
    area(mid - half, top, half + 290.0f64.max(half), y_isp - top + 90.0, word("internet", "Internet"), 4);
    area(-30.0, y_edge - 80.0, office + 60.0, y_pc - y_edge + 165.0, word("office", "Head office"), 0);
    for (k, (x, w)) in boxes.iter().enumerate() {
        let b = &q.branches[k].0;
        area(*x, y_core - 80.0, *w, y_pc - y_core + 165.0, if b.is_empty() { branches[k].0.clone() } else { b.clone() }, 1 + k % 3);
    }
    let count = json!({"devices": lab.devices.iter().filter(|d| d.kind != Kind::Host && !isps.iter().any(|i| lab.devices[*i].name == d.name) && d.name != "NET").count(), "cables": lab.links.len(), "people": people + q.branches.iter().map(|b| b.1).sum::<u32>(), "networks": subnets.len()});
    let mut about = json!({"answers": q.json(), "steps": steps, "goals": goals, "trials": trials, "networks": subnets, "count": count});
    about["stamp"] = json!(stamp(&lab));
    lab.plan = about.clone();
    Ok(Plan { lab, about, notes })
}

/// Tells whether somebody changed the network by hand since it was planned. Places do not count.
pub fn stamp(l: &Lab) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |s: &str| {
        for b in s.bytes().chain([10]) {
            h = (h ^ b as u64).wrapping_mul(0x0100_0000_01b3);
        }
    };
    for d in &l.devices {
        eat(&d.name);
        eat(d.vendor.name());
        crate::dialect::config(d, true).iter().for_each(|x| eat(x));
    }
    for k in &l.links {
        eat(&l.label(k.a));
        eat(&l.label(k.b));
    }
    format!("{h:016x}")
}

/// Who should reach whom.
#[derive(Clone, Debug)]
pub struct Goal {
    pub from: String,
    pub to: String,
    pub reach: bool,
}

impl Lab {
    /// The goals of the plan, or, without a plan, one computer of each network with the next one, as it works now.
    pub fn goals(&self) -> Vec<Goal> {
        let real = |g: &Goal| self.find(&g.from).is_ok() && self.find(&g.to).is_ok();
        let from_plan: Vec<Goal> = self.plan["goals"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|g| Some(Goal { from: g["from"].as_str()?.into(), to: g["to"].as_str()?.into(), reach: g["reach"].as_bool()? }))
            .filter(real)
            .collect();
        if !from_plan.is_empty() {
            return from_plan;
        }
        let mut one: BTreeMap<String, &Device> = BTreeMap::new();
        for d in self.devices.iter().filter(|d| d.kind == Kind::Host && d.on) {
            if let Some(n) = d.ifaces[0].ips.first() {
                one.entry(Net::new(n.network(), n.len).to_string()).or_insert(d);
            }
        }
        let l: Vec<&&Device> = one.values().take(12).collect();
        let mut pairs: Vec<(usize, usize)> = (1..l.len()).map(|k| (k - 1, k)).collect();
        if l.len() > 2 {
            pairs.push((l.len() - 1, 0));
        }
        let mut x = self.copy();
        pairs
            .into_iter()
            .map(|(a, b)| {
                let (from, to) = (l[a].name.clone(), l[b].name.clone());
                let reach = x.reaches(&from, &to);
                Goal { from, to, reach }
            })
            .collect()
    }

    /// Does a packet get there and back?
    pub fn reaches(&mut self, from: &str, to: &str) -> bool {
        let (Ok(a), Ok(b)) = (self.find(from), self.find(to)) else { return false };
        if !self.devices[a].on || !self.devices[b].on {
            return false;
        }
        let Some(dst) = self.devices[b].ordered().iter().find_map(|i| self.devices[b].ifaces[*i].ips.first()).map(|n| n.ip) else { return false };
        // Packets get lost while the devices ask for hardware addresses: one at every router, there and back.
        (0..16).any(|_| self.ping(a, ProbeSpec { timeout: 200_000, ..ProbeSpec::to(dst) }, 1)[0].answer == Answer::Reply)
    }

    /// Which goals fail, as positions in the list.
    pub fn missed(&mut self, goals: &[Goal]) -> Vec<usize> {
        for d in &mut self.devices {
            d.arp.clear();
            d.macs.clear();
        }
        (0..goals.len()).filter(|k| self.reaches(&goals[*k].from, &goals[*k].to) != goals[*k].reach).collect()
    }

    /// Everything that can break: cables between network devices, and the devices themselves. The provider's side is not ours.
    pub fn risks(&self) -> Vec<Value> {
        let ours = |d: usize| self.devices[d].kind != Kind::Host && self.devices[d].on && !self.foreign(d);
        let mut l: Vec<Value> = (0..self.devices.len()).filter(|d| ours(*d) && self.devices[*d].ifaces.iter().any(|f| f.peer.is_some())).map(|d| json!({"off": self.devices[d].name})).collect();
        l.extend(self.links.iter().filter(|k| (ours(k.a.0) && self.devices[k.b.0].kind != Kind::Host) || (ours(k.b.0) && self.devices[k.a.0].kind != Kind::Host)).filter(|k| self.up(k.a.0, k.a.1)).map(|k| json!({"cut": [self.label(k.a), self.label(k.b)]})));
        l
    }

    /// Provider and internet of a planned network.
    pub(crate) fn foreign(&self, d: usize) -> bool {
        !self.plan.is_null() && (matches!(self.devices[d].name.as_str(), "NET" | "INTERNET" | "ISP") || self.devices[d].name.strip_prefix("ISP").is_some_and(|r| r.parse::<u8>().is_ok()))
    }

    /// Breaks something on a copy: `{"off": "CORE1"}` or `{"cut": ["SW1", "CORE1"]}` (ports may be named). The goals that fail then.
    pub fn what_if(&self, risk: &Value, goals: &[Goal]) -> Result<Vec<usize>, String> {
        let mut x = self.copy();
        if let Some(n) = risk["off"].as_str() {
            let d = x.find(n)?;
            x.devices[d].on = false;
        } else if let Some([a, b]) = risk["cut"].as_array().map(|v| &v[..]) {
            let e = self.cable(a.as_str().unwrap_or(""), b.as_str().unwrap_or(""))?;
            x.unlink(e)?;
        } else {
            return Err("say {\"off\": device} or {\"cut\": [end, end]}".into());
        }
        Ok(x.missed(goals))
    }

    /// The cable between two devices, or two ports.
    pub fn cable(&self, a: &str, b: &str) -> Result<(usize, usize), String> {
        let side = |e: (usize, usize), s: &str| self.label(e).eq_ignore_ascii_case(s) || self.devices[e.0].name.eq_ignore_ascii_case(s);
        self.links.iter().find(|k| side(k.a, a) && side(k.b, b) || side(k.a, b) && side(k.b, a)).map(|k| k.a).ok_or(format!("there is no cable between {a} and {b}"))
    }

    /// What a careful colleague would say about this network. `fix`: lines in Cisco's words that repair it, or `save`.
    pub fn review(&self) -> Vec<Value> {
        let mut t: Vec<Value> = vec![];
        let mut say = |level: &str, key: &str, device: &str, args: Value, fix: Value| t.push(json!({"level": level, "key": key, "device": device, "args": args, "fix": fix}));
        let none = Value::Null;
        // The same address twice.
        let mut seen: BTreeMap<Ip, (usize, usize)> = BTreeMap::new();
        for (d, dev) in self.devices.iter().enumerate() {
            for (i, f) in dev.ifaces.iter().enumerate() {
                for n in &f.ips {
                    if let Some((o, _)) = seen.insert(n.ip, (d, i)).filter(|o| o.0 != d) {
                        say("bad", "twice", &dev.name, json!({"address": n.ip.to_string(), "other": self.devices[o].name}), none.clone());
                    }
                }
            }
        }
        for (d, dev) in self.devices.iter().enumerate().filter(|x| x.1.on) {
            let name = &dev.name;
            if dev.kind == Kind::Host {
                if dev.ifaces[0].peer.is_none() {
                    say("warn", "loose", name, json!({}), none.clone());
                    continue;
                }
                if dev.ifaces[0].client && dev.ifaces[0].ips.is_empty() {
                    say("bad", "host_dhcp", name, json!({}), none.clone());
                    continue;
                }
                let Some(ip) = dev.ifaces[0].ips.first() else {
                    if !self.addrs6(d, 0).is_empty() {
                        continue; // IPv6 alone is enough
                    }
                    say("bad", "host_address", name, json!({}), none.clone());
                    continue;
                };
                match dev.gateway {
                    None => say("warn", "host_gateway", name, json!({}), none.clone()),
                    Some(g) if !ip.contains(g) => say("bad", "gateway_outside", name, json!({"gateway": g.to_string(), "network": Net::new(ip.network(), ip.len).to_string()}), none.clone()),
                    // The router itself instead of the address that survives it.
                    Some(g) if self.gates().iter().any(|(k, s)| ip.contains(s.ip) && self.devices[k.0].ifaces[k.1].ips.iter().any(|n| n.ip == g)) => {
                        let shared = self.gates().iter().find(|(k, s)| ip.contains(s.ip) && self.devices[k.0].ifaces[k.1].ips.iter().any(|n| n.ip == g)).map(|x| x.1.ip.to_string());
                        say("warn", "gateway_alone", name, json!({"gateway": g.to_string(), "shared": shared}), none.clone())
                    }
                    Some(g) if !seen.contains_key(&g) && !self.gates().values().any(|s| s.ip == g) => say("bad", "gateway_nobody", name, json!({"gateway": g.to_string()}), none.clone()),
                    _ => {}
                }
                continue;
            }
            for ((_, i), m) in self.members().iter().filter(|m| m.0 .0 == d) {
                if let Some(w) = &m.why {
                    say("warn", "bundle_problem", name, json!({"port": dev.ifaces[*i].name, "why": w}), none.clone());
                }
            }
            for i in dev.ordered() {
                let f = &dev.ifaces[i];
                let Some((pd, pi, _)) = f.peer else { continue };
                let (peer, there) = (&self.devices[pd], &self.devices[pd].ifaces[pi]);
                if f.shutdown {
                    say("warn", "closed", name, json!({"port": f.name, "other": peer.name}), json!({"device": name, "text": format!("interface {}\nno shutdown", f.name)}));
                    continue;
                }
                if !dev.is_switchport(i) || !self.up(d, i) {
                    continue;
                }
                let vlan = self.untagged_vlan(d, i);
                if !self.trunking(d, i) && !dev.vlans.contains_key(&vlan) {
                    say("bad", "no_vlan", name, json!({"port": f.name, "vlan": vlan}), json!({"device": name, "text": format!("vlan {vlan}\nexit")}));
                }
                // Both ends of a cable between switches, once.
                if peer.is_switchport(pi) && (d, i) < (pd, pi) {
                    let (a, b) = (self.trunking(d, i), self.trunking(pd, pi));
                    if a != b {
                        say("bad", "half_trunk", name, json!({"port": f.name, "other": peer.name}), none.clone());
                    } else if self.untagged_vlan(d, i) != self.untagged_vlan(pd, pi) {
                        say("warn", "vlan_differs", name, json!({"port": f.name, "vlan": vlan, "other": peer.name, "there": self.untagged_vlan(pd, pi)}), none.clone());
                    } else if a {
                        let missing: Vec<String> = dev.vlans.keys().filter(|v| **v < 1002 && peer.vlans.contains_key(v) && self.carries(d, i, **v) != self.carries(pd, pi, **v)).map(|v| v.to_string()).collect();
                        if !missing.is_empty() {
                            say("warn", "trunk_misses", name, json!({"port": f.name, "other": peer.name, "vlans": missing.join(", ")}), none.clone());
                        }
                    }
                }
                let _ = there;
            }
            if dev.kind == Kind::L3Switch && !dev.ip_routing && dev.ifaces.iter().filter(|f| matches!(f.kind, PortKind::Svi(_)) && !f.ips.is_empty()).count() > 1 {
                say("bad", "not_routing", name, json!({}), json!({"device": name, "text": "ip routing"}));
            }
            for t in self.bgp().talks.get(&d).into_iter().flatten().filter(|t| t.why.as_deref().is_some_and(|w| !w.starts_with("switched off"))) {
                say("warn", "bgp_problem", name, json!({"peer": t.peer.to_string(), "why": t.why}), none.clone());
            }
            for p in crate::igp::P::ALL {
                for (i, w) in self.igp().problems.get(&(p, d)).into_iter().flatten() {
                    say("warn", "igp_problem", name, json!({"protocol": p.plain(), "port": dev.ifaces[*i].name, "why": w}), none.clone());
                }
            }
            for ((_, i), s) in self.tunnels().iter().filter(|x| x.0 .0 == d) {
                if let Some(w) = &s.problem {
                    say(if s.works { "warn" } else { "bad" }, "tunnel_problem", name, json!({"port": dev.ifaces[*i].name, "why": w}), none.clone());
                }
            }
            for ((_, i, _), s) in self.gates().iter().filter(|x| x.0 .0 == d) {
                if let Some(w) = &s.problem {
                    say("warn", "gate_problem", name, json!({"port": dev.ifaces[*i].name, "why": w}), none.clone());
                }
            }
            if dev.kind != Kind::Switch {
                let st = self.six();
                for (i, why) in st.problems.get(&d).into_iter().flatten() {
                    say("warn", "ospf6_problem", name, json!({"port": dev.ifaces[*i].name, "why": why}), none.clone());
                }
                if dev.ospf6.is_some() && dev.routes6() && !st.ids.contains_key(&d) {
                    say("bad", "ospf6_id", name, json!({}), none.clone());
                }
                let with: Vec<usize> = (0..dev.ifaces.len()).filter(|&i| !dev.ifaces[i].six.nets.is_empty()).collect();
                if !with.is_empty() && !dev.six_routing {
                    say("bad", "six_off", name, json!({}), json!({"device": name, "text": "ipv6 unicast-routing"}));
                }
                for i in with.into_iter().filter(|&i| dev.six_routing && self.up(d, i)) {
                    let f = &dev.ifaces[i];
                    // A computer here that would like an address and hears nothing.
                    let waits = self.segment(d, i).into_iter().any(|(e, j)| self.devices[e].kind == Kind::Host && self.devices[e].ifaces[j].six.auto && !st.autos.contains_key(&(e, j)));
                    if waits && !dev.tells6(i) {
                        say("warn", "six_silent", name, json!({"port": f.name}), json!({"device": name, "text": format!("interface {}\nno ipv6 nd ra suppress", f.name)}));
                    } else if waits {
                        say("warn", "six_length", name, json!({"port": f.name, "length": f.six.nets[0].len}), none.clone());
                    }
                    if f.acl_in.is_some() && f.acl6_in.is_none() || f.acl_out.is_some() && f.acl6_out.is_none() {
                        say("warn", "six_open", name, json!({"port": f.name}), none.clone());
                    }
                }
            }
            for (i, why) in self.ospf().problems.get(&d).into_iter().flatten() {
                // Two gateways of one network that both stay quiet there mean it that way.
                if !dev.ifaces[*i].gates.is_empty() && crate::proto::passive(dev, *i) && why.ends_with("(passive interface)") {
                    continue;
                }
                say("warn", "ospf_problem", name, json!({"port": dev.ifaces[*i].name, "why": why}), none.clone());
            }
            if !dev.nat.is_empty() && dev.vendor == Vendor::Cisco && !dev.nat.iter().all(|r| dev.iface(&r.out).is_some_and(|i| dev.ifaces[i].nat_side == Some(false)) && dev.ifaces.iter().any(|f| f.nat_side == Some(true))) {
                say("bad", "nat_sides", name, json!({"port": dev.nat[0].out}), none.clone());
            }
            for r in dev.nat.iter().filter(|r| dev.acls.get(&r.list).is_none_or(|x| x.rules.is_empty())) {
                say("warn", "empty_rules", name, json!({"port": r.out, "list": r.list}), none.clone());
            }
            for (f, a) in dev.ifaces.iter().flat_map(|f| [&f.acl_in, &f.acl_out].into_iter().flatten().map(move |a| (f, a))) {
                if dev.acls.get(a).is_none_or(|x| x.rules.is_empty()) {
                    say("warn", "empty_rules", name, json!({"port": f.name, "list": a}), none.clone());
                }
            }
            if !self.foreign(d) && dev.vendor != Vendor::Mikrotik && dev.startup.as_ref() != Some(&crate::dialect::config(dev, true)) {
                say("hint", "unsaved", name, json!({}), json!({"device": name, "save": true}));
            }
        }
        t
    }
}
