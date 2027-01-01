//! What a device is used for: a server, a phone, a firewall, an access point, the internet. The simulation knows
//! computers, routers and switches; a role gives them their look, their ports and what they come with.
use crate::acl::Proto;
use crate::apps;
use crate::ios::{At, Reply};
use crate::model::*;
use crate::net::*;

/// Word, what it is for the simulation, and how many ports it has.
pub const ROLES: &[(&str, Kind, usize)] = &[
    ("server", Kind::Host, 1),
    ("laptop", Kind::Host, 1),
    ("phone", Kind::Host, 1),
    ("printer", Kind::Host, 1),
    ("firewall", Kind::Router, 4),
    ("ap", Kind::Switch, 9),
    ("internet", Kind::Router, 4),
];

/// "router" or "server": the kind, and the role if it has one.
pub fn read(word: &str) -> Option<(Kind, &'static str)> {
    if let Some(k) = Kind::parse(word) {
        return Some((k, ""));
    }
    let w = word.to_lowercase();
    let w = match w.as_str() {
        "access-point" | "accesspoint" | "wifi" => "ap",
        "cloud" | "isp" => "internet",
        "fw" | "fortigate" => "firewall",
        "notebook" => "laptop",
        w => w,
    };
    ROLES.iter().find(|r| r.0 == w).map(|r| (r.1, r.0))
}

pub const KINDS: &str = "router, switch, l3switch, host, server, laptop, phone, printer, firewall, fortigate, ap or internet";

/// What a server offers. Everything is on until somebody switches it off.
pub const SERVICES: &[&str] = &["dns", "http", "https", "smtp", "imap", "ftp", "tftp", "ntp", "ssh", "snmp", "syslog", "radius", "sip"];

fn firewall() -> String {
    "ip inspect name GUARD tcp\nip inspect name GUARD udp\nip inspect name GUARD icmp\nip access-list extended OUTSIDE\n deny ip any any\ninterface GigabitEthernet0/0\n description outside\n ip access-group OUTSIDE in\n ip inspect GUARD out\n no shutdown\ninterface GigabitEthernet0/1\n description inside\n no shutdown\n".into()
}

/// Two zones and one policy: from inside to outside, and nothing the other way.
const FORTIGATE: &str = "config system interface\n edit port1\n set alias outside\n next\n edit port2\n set alias inside\n set allowaccess ping\n next\nend\nconfig system zone\n edit OUTSIDE\n set interface port1\n next\n edit INSIDE\n set interface port2\n next\nend\nconfig firewall policy\n edit 1\n set name out\n set srcintf INSIDE\n set dstintf OUTSIDE\n set action accept\n set srcaddr all\n set dstaddr all\n set schedule always\n set service ALL\n set nat enable\n next\nend\n";

fn internet(ports: usize) -> String {
    let mut t = "interface Loopback0\n ip address 8.8.8.8 255.255.255.255\ninterface Loopback1\n ip address 1.1.1.1 255.255.255.255\n".to_string();
    for i in 0..ports.min(60) {
        let n = i * 4;
        t += &format!(
            "interface GigabitEthernet0/{i}\n ip address 203.0.113.{} 255.255.255.252\n no shutdown\nip dhcp pool LINE{i}\n network 203.0.113.{n} 255.255.255.252\n default-router 203.0.113.{}\n dns-server 8.8.8.8\n",
            n + 1,
            n + 1
        );
    }
    t
}

impl Lab {
    /// Adds a device by the word for it, with what it comes with.
    pub fn add_gear(&mut self, name: &str, word: &str, vendor: Vendor, ports: Option<usize>) -> Result<usize, String> {
        let (kind, role) = read(word).ok_or(format!("the kind is {KINDS}"))?;
        let vendor = if word.eq_ignore_ascii_case("fortigate") { Vendor::Fortinet } else { vendor };
        let own = ROLES.iter().find(|r| r.0 == role).map(|r| r.2);
        // These come configured, and only one language has the words for it.
        let vendor = if role.is_empty() || kind == Kind::Host || role == "firewall" && vendor == Vendor::Fortinet { vendor } else { Vendor::Cisco };
        let i = self.add_device(name, kind, vendor, ports.or(own))?;
        self.take_role(i, role);
        let config = match role {
            "firewall" if vendor == Vendor::Fortinet => FORTIGATE.into(),
            "firewall" => firewall(),
            "internet" => internet(self.devices[i].ports),
            _ => return Ok(i),
        };
        self.load_config(i, &config, false);
        Ok(i)
    }

    pub fn take_role(&mut self, d: usize, role: &'static str) {
        let dev = &mut self.devices[d];
        dev.role = role;
        if role == "ap" {
            dev.names = (0..dev.ports).map(|p| if p == 0 { "GigabitEthernet0".into() } else { format!("Dot11Radio0/{p}") }).collect();
            dev.factory();
        }
    }

    /// Where a cable from `other` goes in. Without a port, what has Wi-Fi takes the radio of an access point.
    pub fn socket(&self, s: &str, other: &str) -> Result<(usize, usize), String> {
        if !s.contains(':') {
            let d = &self.devices[self.find(s)?];
            let o = self.find(other.split(':').next().unwrap_or(""))?;
            if d.role == "ap" && matches!(self.devices[o].role, "phone" | "laptop") {
                let i = (1..d.ports).find(|&i| d.ifaces[i].peer.is_none()).ok_or(format!("{} has no free place on its Wi-Fi", d.name))?;
                return Ok((self.find(s)?, i));
            }
        }
        self.endpoint(s)
    }

    /// A phone has no socket, and nothing with a plug fits into the air.
    pub(crate) fn fits(&self, a: (usize, usize), b: (usize, usize)) -> Result<(), String> {
        let radio = |e: (usize, usize)| self.devices[e.0].ifaces[e.1].name.starts_with("Dot11");
        for (x, y) in [(a, b), (b, a)] {
            let dev = &self.devices[x.0];
            if dev.role == "phone" && !radio(y) {
                return Err(format!("{} has no socket for a cable; connect it to an access point", dev.name));
            }
            if radio(y) && !matches!(dev.role, "phone" | "laptop" | "printer") {
                return Err(format!("{} has no Wi-Fi; use the socket of {}", dev.name, self.devices[y.0].name));
            }
        }
        Ok(())
    }

    /// Does this device answer to that protocol? Only servers can say no.
    pub fn offers(&self, d: usize, proto: &str) -> bool {
        !self.devices[d].off.contains(proto)
    }

    /// An address, or the name of a device in this lab.
    pub fn named(&self, t: &str) -> Option<Ip> {
        t.parse().ok().or_else(|| {
            let n = t.strip_suffix(".netzy.test").unwrap_or(t);
            let d = self.find(n).ok()?;
            self.devices[d].ifaces.iter().find_map(|f| f.ips.first()).map(|n| n.ip)
        })
    }

    // ---- the firewall: what went out may come back ----

    /// The one who began, the other one, and the number both ends keep.
    fn flow(p: &Packet) -> (Ip, Ip, u16) {
        match &p.l4 {
            L4::App(a) if !a.up => (p.dst, p.src, a.client),
            L4::Reply { id, .. } => (p.dst, p.src, *id),
            _ => (p.src, p.dst, p.probe().0),
        }
    }

    pub(crate) fn remember_flow(&mut self, d: usize, i: usize, inbound: bool, p: &Packet) {
        let dev = &self.devices[d];
        let f = &dev.ifaces[i];
        let Some(rule) = (if inbound { &f.inspect_in } else { &f.inspect_out }) else { return };
        let begins = matches!(&p.l4, L4::Echo { .. } | L4::Udp { .. }) || matches!(&p.l4, L4::App(a) if a.up);
        if !begins || !dev.inspect.get(rule).is_some_and(|l| l.contains(p.l4().name())) {
            return;
        }
        self.keep_flow(d, i, p);
    }

    pub(crate) fn keep_flow(&mut self, d: usize, i: usize, p: &Packet) {
        let dev = &mut self.devices[d];
        let k = (p.l4().name(), Self::flow(p));
        if !dev.flows.contains(&k) {
            dev.flows.push(k);
            if dev.flows.len() > 500 {
                dev.flows.remove(0);
            }
            let (src, dst) = (p.src, p.dst);
            self.log(d, Some(i), "guard", format!("remembers {src} to {dst}: the answer may come back"), None);
        }
    }

    pub(crate) fn known_flow(&self, d: usize, p: &Packet) -> bool {
        let fl = &self.devices[d].flows;
        match &p.l4 {
            // An error about something that went out.
            L4::Exceeded { id, .. } | L4::Unreachable { id, .. } => fl.iter().any(|(_, k)| k.0 == p.dst && k.2 == *id),
            L4::Reply { .. } => fl.contains(&(Proto::Icmp.name(), Self::flow(p))),
            L4::App(a) if !a.up => fl.contains(&(p.l4().name(), Self::flow(p))),
            _ => false,
        }
    }

    pub(crate) fn guard_run(&mut self, d: usize, s: &crate::ios::Session, id: &str, a: &[String]) -> Reply {
        let fail = |t: &str| Reply { out: t.into(), error: Some("rejected"), closed: false };
        let dev = &mut self.devices[d];
        match id {
            "fw-name" => {
                let p = a[1].to_lowercase();
                let Some(p) = ["tcp", "udp", "icmp"].into_iter().find(|x| *x == p) else {
                    return Reply { out: crate::ios::NOT_YET.into(), error: Some("unsupported"), closed: false };
                };
                dev.inspect.entry(a[0].clone()).or_default().insert(p);
            }
            "fw-no" => {
                dev.inspect.remove(&a[0]);
            }
            "fw-show" => {
                let rows: Vec<String> = dev.flows.iter().map(|(p, (x, y, n))| format!(" Session ({x}:{n})=>({y}) {p} SIS_OPEN")).collect();
                return Reply { out: if rows.is_empty() { String::new() } else { format!("Established Sessions\n{}", rows.join("\n")) }, ..Default::default() };
            }
            _ => {
                let At::If(names) = &s.at else { return Reply::default() };
                for n in names.clone() {
                    let Some(i) = dev.iface(&n) else { continue };
                    if dev.is_switchport(i) {
                        return fail("% netzy inspects only at interfaces with an address");
                    }
                    let f = &mut dev.ifaces[i];
                    let x = if id.ends_with("in") { &mut f.inspect_in } else { &mut f.inspect_out };
                    *x = (!id.contains("no")).then(|| a[0].clone());
                }
            }
        }
        Reply::default()
    }

    /// `open SRV1` on a computer: the page, or why there is none.
    pub(crate) fn browse(&mut self, d: usize, to: &str) -> Result<String, String> {
        let to = to.trim_start_matches("http://").trim_start_matches("https://").trim_end_matches('/');
        // 203.0.113.1:8080 asks at another door.
        let (host, asked) = match to.rsplit_once(':').and_then(|(h, n)| Some((h, n.parse::<u16>().ok()?))) {
            Some((h, n)) => (h, Some(n)),
            None => (to, None),
        };
        let dst = self.named(host).ok_or(format!("nobody knows the name {host}"))?;
        let b = self.behind_door(dst, asked.unwrap_or(80)).or_else(|| self.owner(dst)).ok_or(format!("nobody has the address {dst}"))?;
        self.sim.door = asked;
        let good = self.converse("http", d, b, dst);
        self.sim.door = None;
        if good? {
            return Ok(format!("HTTP/1.1 200 OK\n\n{}", apps::PAGE.trim()));
        }
        Err(if self.offers(b, "http") { format!("{to} does not answer") } else { format!("{to} refused the connection: no web server there") })
    }
}
