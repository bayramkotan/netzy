//! Several routers behind one gateway address: VRRP, and Cisco's HSRP. Computers know only the shared address and the
//! shared network card; whoever has the highest priority of those alive answers for it.
use crate::ios::{At, Reply, Session};
use crate::model::*;
use crate::net::*;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Clone, PartialEq, Debug)]
pub struct Group {
    pub ip: Option<Ip>,
    pub prio: Option<u8>,
    /// Takes its place again when it comes back. None: what the protocol does by itself.
    pub preempt: Option<bool>,
    pub hsrp: bool,
}

impl Group {
    pub fn prio(&self) -> u8 {
        self.prio.unwrap_or(100)
    }
    pub fn preempts(&self) -> bool {
        self.preempt.unwrap_or(!self.hsrp)
    }
    pub fn name(&self) -> &'static str {
        if self.hsrp { "HSRP" } else { "VRRP" }
    }
}

pub fn shared_mac(hsrp: bool, group: u8) -> Mac {
    Mac(if hsrp { 0x0000_0c07_ac00 } else { 0x0000_5e00_0100 } | group as u64)
}

/// How a group stands at one interface.
#[derive(Clone, Debug)]
pub struct Stand {
    pub ip: Ip,
    pub hsrp: bool,
    pub prio: u8,
    pub active: bool,
    /// The one that answers now, and the one that would come next.
    pub first: Option<(usize, Ip)>,
    pub next: Option<(usize, Ip)>,
    pub problem: Option<String>,
}

pub type Stands = BTreeMap<(usize, usize, u8), Stand>;

fn ok() -> Reply {
    Reply::default()
}

impl Lab {
    pub fn gates(&self) -> Arc<Stands> {
        if !self.devices.iter().any(|d| d.ifaces.iter().any(|f| !f.gates.is_empty())) {
            return Default::default();
        }
        if let Some(g) = &self.memo.lock().unwrap().gates {
            return g.clone();
        }
        let g = Arc::new(self.at_rest(|l| l.elect()));
        let mut m = self.memo.lock().unwrap();
        if m.keep > 0 {
            m.gates = Some(g.clone());
        }
        g
    }

    fn elect(&self) -> Stands {
        let mut out = Stands::new();
        for (d, dev) in self.devices.iter().enumerate() {
            for (i, f) in dev.ifaces.iter().enumerate() {
                for (n, g) in &f.gates {
                    let Some(ip) = g.ip else { continue };
                    let up = self.up(d, i) && dev.routes_packets();
                    let mut problem = None;
                    let mut all = vec![];
                    // Who owns the shared address itself always comes first.
                    let rank = |d: usize, i: usize, g: &Group| {
                        let me = self.devices[d].ifaces[i].ips.first().map(|x| x.ip);
                        let own = !g.hsrp && self.devices[d].ifaces[i].ips.iter().any(|x| Some(x.ip) == g.ip);
                        (if own { 255 } else { g.prio() }, me.unwrap_or(Ip::UNSPECIFIED), d)
                    };
                    if !f.ips.iter().any(|x| x.contains(ip)) {
                        problem = Some(format!("group {n}: {ip} is not in the network of this interface"));
                    } else if up {
                        all.push(rank(d, i, g));
                    }
                    for (e, j) in self.segment(d, i) {
                        let Some(o) = self.devices[e].ifaces[j].gates.get(n) else { continue };
                        let name = &self.devices[e].name;
                        if !up || !self.devices[e].routes_packets() {
                            continue;
                        }
                        if o.hsrp != g.hsrp {
                            problem.get_or_insert(format!("group {n}: {name} speaks {} here, this device {}", o.name(), g.name()));
                        } else if o.ip.is_some() && o.ip != g.ip {
                            problem.get_or_insert(format!("group {n}: {name} has the address {} for it, this device {ip}", o.ip.unwrap()));
                        } else if o.ip.is_some() {
                            all.push(rank(e, j, o));
                        }
                    }
                    all.sort();
                    let (first, next) = (all.pop(), all.pop());
                    let who = |x: Option<(u8, Ip, usize)>| x.map(|x| (x.2, x.1));
                    out.insert((d, i, *n), Stand { ip, hsrp: g.hsrp, prio: rank(d, i, g).0, active: first.is_some_and(|x| x.2 == d), first: who(first), next: who(next), problem });
                }
            }
        }
        out
    }

    /// The interface that answers for a shared address, when this device is the one.
    pub(crate) fn stands_for(&self, d: usize, ip: Ip) -> Option<(usize, u8, bool)> {
        if self.devices[d].ifaces.iter().all(|f| f.gates.is_empty()) {
            return None;
        }
        self.gates().iter().find(|(k, s)| k.0 == d && s.active && s.ip == ip).map(|(k, s)| (k.1, k.2, s.hsrp))
    }

    /// Is this the shared network card of a group that this device answers for?
    pub(crate) fn wears(&self, d: usize, i: usize, mac: Mac) -> bool {
        !self.devices[d].ifaces[i].gates.is_empty() && self.gates().iter().any(|(k, s)| (k.0, k.1) == (d, i) && s.active && shared_mac(s.hsrp, k.2) == mac)
    }

    /// Whoever has taken over says so to everybody, so that the switches learn the new way.
    pub(crate) fn watch_gates(&mut self) {
        let now: BTreeMap<(usize, usize, u8), Ip> = self.gates().iter().filter(|x| x.1.active).map(|(k, s)| (*k, s.ip)).collect();
        if now == self.sim.gates {
            return;
        }
        let gates = self.gates();
        let old = std::mem::replace(&mut self.sim.gates, now.clone());
        for (k, ip) in now.iter().filter(|x| !old.contains_key(x.0)) {
            let (d, i, n) = *k;
            let mac = shared_mac(gates[k].hsrp, n);
            let again = old.iter().any(|o| o.0 .2 == n && o.1 == ip);
            let word = if gates[k].hsrp { "HSRP" } else { "VRRP" };
            self.log(d, Some(i), "vrrp", if again { format!("takes over the gateway {ip} ({word} group {n})") } else { format!("is the gateway {ip} ({word} group {n})") }, None);
            self.l2_as(d, i, mac, Mac::BROADCAST, Payload::Arp(Arp { request: true, smac: mac, sip: *ip, tip: *ip }));
            self.settle();
        }
    }

    pub(crate) fn gate_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Reply {
        // Aruba opens a section for each group.
        if id == "vr-enter" {
            if let At::If(l) = &s.at {
                s.at = At::Gate(l.clone(), a[0].parse().unwrap_or(1));
            }
            return ok();
        }
        if let (At::Gate(l, n), Some(what)) = (&s.at, id.strip_prefix("vrg-")) {
            let (l, n) = (l.clone(), *n);
            let args: Vec<String> = [n.to_string()].into_iter().chain(a.iter().cloned()).collect();
            let mut inner = Session { at: At::If(l), ..Default::default() };
            return self.gate_run(d, &mut inner, &format!("vr-{what}"), &args);
        }
        let At::If(names) = &s.at else { return ok() };
        let vrp = self.devices[d].vendor.family() == Vendor::Huawei;
        let no = |t: &str| Reply { out: if vrp { format!("Error: {t}") } else { format!("% {t}") }, error: Some("rejected"), closed: false };
        let hsrp = id.starts_with("vr-s-");
        let what = id.rsplit('-').next().unwrap_or("");
        let off = id.contains("-no-");
        let (n, rest) = if id.starts_with("vr-s-0-") { (0u8, a) } else { (a[0].parse().unwrap_or(0), &a[1..]) };
        for name in names.clone() {
            let Some(i) = self.devices[d].iface(&name) else { continue };
            if self.devices[d].is_switchport(i) || self.devices[d].ifaces[i].kind == PortKind::Loopback {
                return no("This belongs to an interface with an address, not here.");
            }
            let near = self.devices[d].ifaces[i].ips.clone();
            let gates = &mut self.devices[d].ifaces[i].gates;
            if off && what == "group" {
                if gates.remove(&n).is_none() {
                    return no("There is no such group here.");
                }
                continue;
            }
            if gates.get(&n).is_some_and(|g| g.hsrp != hsrp) {
                return no(&format!("Group {n} speaks {} here already.", if hsrp { "VRRP" } else { "HSRP" }));
            }
            let g = gates.entry(n).or_insert(Group { ip: None, prio: None, preempt: None, hsrp });
            match what {
                "ip" if off => g.ip = None,
                "ip" => {
                    let ip: Ip = rest.first().and_then(|x| x.parse().ok()).unwrap_or(Ip::UNSPECIFIED);
                    if !usable(ip) || !near.is_empty() && !near.iter().any(|x| x.contains(ip)) {
                        let new = *g == Group { ip: None, prio: None, preempt: None, hsrp };
                        if new {
                            gates.remove(&n);
                        }
                        return no("The shared address has to be in the network of the interface.");
                    }
                    g.ip = Some(ip);
                }
                "prio" => g.prio = if off { None } else { rest.first().and_then(|x| x.parse().ok()).filter(|p| *p != 100) },
                "preempt" => g.preempt = Some(!off).filter(|p| *p == hsrp),
                _ => {}
            }
            if *g == (Group { ip: None, prio: None, preempt: None, hsrp }) {
                gates.remove(&n);
            }
        }
        ok()
    }

    pub(crate) fn gate_show(&self, d: usize, id: &str) -> Reply {
        let dev = &self.devices[d];
        let all = self.gates();
        let mine: Vec<_> = all.iter().filter(|x| x.0 .0 == d).map(|((_, i, n), s)| (&dev.ifaces[*i], *i, *n, s)).collect();
        let hsrp = id.contains("standby");
        let mine: Vec<_> = mine.into_iter().filter(|x| x.3.hsrp == hsrp).collect();
        let vrp = dev.vendor.family() == Vendor::Huawei;
        let state = |i: usize, s: &Stand| match (self.up(d, i) && s.first.is_some(), s.active, hsrp, vrp || dev.vendor == Vendor::Arista) {
            (false, _, _, true) => "Initialize",
            (false, _, _, _) => "Init",
            (_, true, true, _) => "Active",
            (_, true, _, _) => "Master",
            (_, _, true, _) => if s.next.is_some_and(|x| x.0 == d) { "Standby" } else { "Listen" },
            _ => "Backup",
        };
        let ip = |x: Option<(usize, Ip)>| x.map(|x| if x.0 == d { "local".to_string() } else { x.1.to_string() }).unwrap_or("unknown".into());
        let master = |s: &Stand| s.first.map(|x| x.1.to_string()).unwrap_or("0.0.0.0".into());
        let pre = |f: &Iface, n: u8| f.gates[&n].preempts();
        let mut t: Vec<String> = vec![];
        match (id, dev.vendor.family()) {
            ("sh-standby-brief", _) => {
                t.push("                     P indicates configured to preempt.\n                     |".into());
                t.push(format!("{:<12}{:<5}{:<4}P {:<8}{:<16}{:<16}{}", "Interface", "Grp", "Pri", "State", "Active", "Standby", "Virtual IP"));
                t.extend(mine.iter().map(|(f, i, n, s)| format!("{:<12}{n:<5}{:<4}{} {:<8}{:<16}{:<16}{}", Device::short(&f.name), s.prio, if pre(f, *n) { "P" } else { " " }, state(*i, s), ip(s.first), ip(s.next), s.ip)));
            }
            ("sh-standby", _) => {
                for (f, i, n, s) in &mine {
                    t.push(format!("{} - Group {n}\n  State is {}\n  Virtual IP address is {}\n  Active virtual MAC address is {}", f.name, state(*i, s), s.ip, shared_mac(true, *n).dotted()));
                    t.push(format!("  Hello time 3 sec, hold time 10 sec\n  Preemption {}\n  Active router is {}\n  Standby router is {}\n  Priority {} ({} {})", if pre(f, *n) { "enabled" } else { "disabled" }, ip(s.first), ip(s.next), s.prio, if f.gates[n].prio.is_some() { "configured" } else { "default" }, s.prio));
                }
            }
            (x, Vendor::Huawei) if x.ends_with("brief") => {
                let count = |w: &str| mine.iter().filter(|x| state(x.1, x.3) == w).count();
                t.push(format!("Total:{}     Master:{}     Backup:{}     Non-active:{}", mine.len(), count("Master"), count("Backup"), count("Initialize")));
                t.push(format!("{:<6}{:<13}{:<25}{:<9}{}\n{}", "VRID", "State", "Interface", "Type", "Virtual IP", "-".repeat(68)));
                t.extend(mine.iter().map(|(f, i, n, s)| format!("{n:<6}{:<13}{:<25}{:<9}{}", state(*i, s), f.name, "Normal", s.ip)));
            }
            (_, Vendor::Huawei) => {
                for (f, i, n, s) in &mine {
                    t.push(format!("  {} | Virtual Router {n}\n    State : {}\n    Virtual IP : {}\n    Master IP : {}", f.name, state(*i, s), s.ip, master(s)));
                    let cfg = f.gates[n].prio();
                    let m = s.first.map(|x| all.iter().find(|a| a.0 .0 == x.0 && a.0 .2 == *n && a.1.ip == s.ip).map(|a| a.1.prio).unwrap_or(0)).unwrap_or(0);
                    t.push(format!("    PriorityRun : {}\n    PriorityConfig : {cfg}\n    MasterPriority : {m}\n    Preempt : {}\n    TimerRun : 1 s\n    Virtual MAC : {}", s.prio, if pre(f, *n) { "YES   Delay Time : 0 s" } else { "NO" }, huawei_mac(shared_mac(false, *n))));
                }
            }
            (x, _) if x.ends_with("brief") || dev.vendor == Vendor::Arista => {
                if dev.vendor == Vendor::Arista {
                    t.push(format!("{:<12}{:<5}{:<10}{:<9}{:<13}{:<18}{}\n{}", "Interface", "Id", "Ver", "Pri", "State", "VrIps", "Master", "-".repeat(82)));
                    t.extend(mine.iter().map(|(f, i, n, s)| format!("{:<12}{n:<5}{:<10}{:<9}{:<13}{:<18}{}", Device::short(&f.name), 2, s.prio, state(*i, s), s.ip.to_string(), master(s))));
                } else {
                    t.push(format!("{:<19}{:<4}{:<4}{:<6}{:<4}{:<4}{:<8}{:<16}{}", "Interface", "Grp", "Pri", "Time", "Own", "Pre", "State", "Master addr", "Group addr"));
                    t.extend(mine.iter().map(|(f, i, n, s)| format!("{:<19}{n:<4}{:<4}{:<6}{:<4}{:<4}{:<8}{:<16}{}", Device::short(&f.name), s.prio, 3000 + (256 - s.prio as u32) * 1000 / 256, if s.prio == 255 { "Y" } else { "" }, if pre(f, *n) { "Y" } else { "" }, state(*i, s), master(s), s.ip)));
                }
            }
            _ => {
                for (f, i, n, s) in &mine {
                    t.push(format!("{} - Group {n}\n  State is {}\n  Virtual IP address is {}\n  Virtual MAC address is {}\n  Advertisement interval is 1.000 sec\n  Preemption {}\n  Priority is {}\n  Master Router is {}{}", f.name, state(*i, s), s.ip, shared_mac(false, *n).dotted(), if pre(f, *n) { "enabled" } else { "disabled" }, s.prio, master(s), if s.active { " (local)" } else { "" }));
                }
            }
        }
        t.extend(mine.iter().filter_map(|x| x.3.problem.as_ref().map(|p| format!("% netzy: {}: {p}", x.0.name))));
        Reply { out: t.join("\n"), ..Default::default() }
    }
}

fn huawei_mac(m: Mac) -> String {
    m.dotted().replace('.', "-")
}

/// The lines under an interface.
pub fn config(d: &Device, i: usize) -> Vec<String> {
    let mut t = vec![];
    for (n, g) in &d.ifaces[i].gates {
        let ip = g.ip;
        match (d.vendor.kin(), g.hsrp) {
            (Vendor::Cisco, true) => {
                t.extend(ip.map(|x| format!("standby {n} ip {x}")));
                t.extend(g.prio.map(|p| format!("standby {n} priority {p}")));
                if g.preempts() {
                    t.push(format!("standby {n} preempt"));
                }
            }
            (Vendor::Cisco | Vendor::Arista, _) => {
                let arista = d.vendor == Vendor::Arista;
                t.extend(ip.map(|x| format!("vrrp {n} {} {x}", if arista { "ipv4" } else { "ip" })));
                t.extend(g.prio.map(|p| format!("vrrp {n} {} {p}", if arista { "priority-level" } else { "priority" })));
                if !g.preempts() {
                    t.push(format!("no vrrp {n} preempt"));
                }
            }
            (Vendor::Huawei | Vendor::Comware, _) => {
                t.extend(ip.map(|x| format!("vrrp vrid {n} virtual-ip {x}")));
                t.extend(g.prio.map(|p| format!("vrrp vrid {n} priority {p}")));
                if !g.preempts() {
                    t.push(if d.vendor == Vendor::Comware { format!("undo vrrp vrid {n} preempt-mode") } else { format!("vrrp vrid {n} preempt-mode disable") });
                }
            }
            (Vendor::Aruba, _) => {
                t.push(format!("vrrp {n} address-family ipv4"));
                t.extend(ip.map(|x| format!("    address {x} primary")));
                t.extend(g.prio.map(|p| format!("    priority {p}")));
                if !g.preempts() {
                    t.push("    no preempt".into());
                }
                t.extend(["    no shutdown".to_string(), "    exit".into()]);
            }
            _ => {}
        }
    }
    t
}

impl Lab {
    /// Is it the network card of a shared address?
    pub fn shares(&self, mac: Mac) -> bool {
        mac.0 >> 8 == 0x0000_5e00_01 || mac.0 >> 8 == 0x0000_0c07_ac
    }
}

pub fn convert(n: &mut Device, notes: &mut Vec<String>) {
    if n.ifaces.iter().all(|f| f.gates.is_empty()) {
        return;
    }
    if n.vendor != Vendor::Cisco && n.ifaces.iter().any(|f| f.gates.values().any(|g| g.hsrp)) {
        notes.push("HSRP is Cisco's own; it became VRRP, on both routers it has to be the same".into());
        for f in &mut n.ifaces {
            // VRRP has no group 0.
            f.gates = std::mem::take(&mut f.gates).into_iter().map(|(k, g)| (k.max(1), Group { preempt: (!g.preempts()).then_some(false), hsrp: false, ..g })).collect();
        }
    }
}
