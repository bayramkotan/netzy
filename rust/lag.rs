//! Several cables that work as one (link aggregation, LACP).
//! The members keep their cables; what a port does is decided at the bundle, and one of the members stands for all of them in every table.
use crate::ios::{At, Reply, Session};
use crate::model::*;
use crate::net::*;
use std::collections::BTreeMap;

/// How a member finds out whether the other end bundles as well.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bond {
    /// Without asking.
    On,
    /// LACP, and says so by itself.
    Active,
    /// LACP, when asked.
    Passive,
}
impl Bond {
    pub fn name(self) -> &'static str {
        match self {
            Bond::On => "on",
            Bond::Active => "active",
            Bond::Passive => "passive",
        }
    }
}

/// What became of a member.
#[derive(Clone, Debug, Default)]
pub struct Member {
    pub works: bool,
    /// Why not, where there is more to say than that a cable is missing.
    pub why: Option<String>,
    /// The port that stands for the whole bundle on this side.
    pub face: usize,
}
pub type Members = BTreeMap<(usize, usize), Member>;

impl Vendor {
    /// The names of bundles, the usual one first.
    pub fn lags(self) -> &'static [&'static str] {
        match self {
            Vendor::Cisco => &["Port-channel"],
            Vendor::Arista => &["Port-Channel"],
            Vendor::Ruijie => &["AggregatePort"],
            Vendor::Dell => &["port-channel"],
            Vendor::Zte => &["smartgroup"],
            Vendor::Huawei => &["Eth-Trunk"],
            Vendor::Comware => &["Bridge-Aggregation", "Route-Aggregation"],
            Vendor::Aruba | Vendor::Nokia => &["lag"],
            Vendor::Juniper => &["ae"],
            Vendor::Mikrotik => &["bond"],
            Vendor::Fortinet => &["agg"],
        }
    }
    pub fn lag_name(self, n: u16, routed: bool) -> String {
        let l = self.lags();
        format!("{}{n}", if routed { l.last() } else { l.first() }.unwrap_or(&"lag"))
    }
}

/// The number in a bundle's name, whoever gave it.
pub fn number_of(name: &str) -> Option<u16> {
    let low = name.to_lowercase();
    ["port-channel", "aggregateport", "smartgroup", "eth-trunk", "bridge-aggregation", "route-aggregation", "lag", "bond", "ae"].iter().find_map(|w| low.strip_prefix(w)).and_then(|n| n.parse().ok())
}

impl Vendor {
    /// Is it said once at the bundle, and not at every member, whether LACP is spoken?
    pub fn once(self) -> bool {
        self.family() == Vendor::Huawei || self.written() || self == Vendor::Aruba
    }
}

impl Device {
    /// Ports as a list shows them: a bundle in the place of its members.
    pub fn faces(&self) -> Vec<usize> {
        (0..self.ifaces.len()).filter(|&i| matches!(self.ifaces[i].kind, PortKind::Lag(_)) || i < self.ports && self.ifaces[i].bundle.is_none()).collect()
    }
    pub fn lag(&self, n: u16) -> Option<usize> {
        self.ifaces.iter().position(|f| f.kind == PortKind::Lag(n))
    }
    pub fn lag_members(&self, n: u16) -> Vec<usize> {
        (0..self.ports).filter(|&i| self.ifaces[i].bundle.is_some_and(|b| b.0 == n)).collect()
    }

    /// The bundle decides for its members. True: one of them wanted something else.
    pub fn sync_lags(&mut self) -> bool {
        let mut other = false;
        for i in 0..self.ports {
            let Some((n, how)) = self.ifaces[i].bundle else { continue };
            let Some(l) = self.lag(n) else {
                self.ifaces[i].bundle = None;
                continue;
            };
            let l = self.ifaces[l].clone();
            let f = &mut self.ifaces[i];
            other |= (f.mode, f.access, f.native) != (l.mode, l.access, l.native) || f.allowed != l.allowed || f.untagged != l.untagged || !f.ips.is_empty();
            (f.mode, f.negotiate, f.access, f.native, f.edge, f.stp_cost, f.stp_prio) = (l.mode, l.negotiate, l.access, l.native, l.edge, l.stp_cost, l.stp_prio);
            (f.allowed, f.untagged) = (l.allowed, l.untagged);
            f.ips.clear();
            if self.vendor.once() {
                f.bundle = Some((n, l.bundle.map(|b| b.1).unwrap_or(how)));
            }
        }
        other
    }

    /// Puts a port into a bundle, which is made when it is new.
    fn join_lag(&mut self, i: usize, n: u16, how: Bond) {
        if self.lag(n).is_none() {
            let f = self.ifaces[i].clone();
            let k = self.ensure_iface(&self.vendor.lag_name(n, f.mode == Mode::Routed));
            let l = &mut self.ifaces[k];
            // As the first member was.
            (l.mode, l.negotiate, l.access, l.native, l.allowed, l.untagged) = (f.mode, f.negotiate, f.access, f.native, f.allowed, f.untagged);
            (l.edge, l.stp_cost, l.stp_prio) = (f.edge, f.stp_cost, f.stp_prio);
        }
        self.ifaces[i].bundle = Some((n, how));
        self.ifaces[i].ips.clear();
        self.macs.retain(|_, m| m.iface != i);
        self.arp.retain(|_, a| a.iface != i);
    }
}

impl Lab {
    /// A cable that is in and switched on at both ends, whatever bundles say.
    fn wired(&self, d: usize, i: usize) -> bool {
        let dev = &self.devices[d];
        let f = &dev.ifaces[i];
        dev.on && !f.shutdown && f.peer.is_some_and(|(e, j, _)| self.devices[e].on && !self.devices[e].ifaces[j].shutdown)
    }

    /// Every member of every bundle, and what became of it.
    pub fn members(&self) -> std::sync::Arc<Members> {
        if let Some(m) = &self.memo.lock().unwrap().lags {
            return m.clone();
        }
        let m = std::sync::Arc::new(self.bundle());
        let mut memo = self.memo.lock().unwrap();
        if memo.keep > 0 {
            memo.lags = Some(m.clone());
        }
        m
    }

    fn bundle(&self) -> Members {
        let mut out = Members::new();
        // Who could work: both ends in a bundle, and of the same mind.
        type End = (usize, u16);
        let mut good: Vec<((usize, usize), End, (usize, usize), End)> = vec![];
        for (d, dev) in self.devices.iter().enumerate().filter(|x| x.1.kind != Kind::Host) {
            for i in 0..dev.ports {
                let Some((n, how)) = dev.ifaces[i].bundle else { continue };
                let mut m = Member { face: i, ..Default::default() };
                let closed = dev.lag(n).is_some_and(|l| dev.ifaces[l].shutdown);
                if !closed && self.wired(d, i) {
                    let (e, j, _) = dev.ifaces[i].peer.unwrap();
                    let there = &self.devices[e];
                    let port = format!("{} {}", there.name, Device::short(&there.ifaces[j].name));
                    match there.ifaces[j].bundle.filter(|_| there.kind != Kind::Host) {
                        None => m.why = Some(format!("{port} is in no bundle")),
                        Some((_, h)) if (h == Bond::On) != (how == Bond::On) => m.why = Some(format!("only one side speaks LACP, {port} does {}", if h == Bond::On { "not" } else { "" }).trim_end().to_string()),
                        Some((_, Bond::Passive)) if how == Bond::Passive => m.why = Some(format!("both sides wait for the other to begin (passive), {port} too")),
                        Some((k, _)) => good.push(((d, i), (d, n), (e, j), (e, k))),
                    }
                }
                out.insert((d, i), m);
            }
        }
        // A bundle leads to one other bundle: that of its first cable.
        let partner = |x: End| good.iter().find(|g| g.1 == x).map(|g| g.3);
        for g in &good {
            let works = partner(g.1) == Some(g.3) && partner(g.3) == Some(g.1);
            // Both sides choose the same cable as the face of all.
            let first = good.iter().filter(|h| h.1 == g.1 && h.3 == g.3).min_by_key(|h| if h.0 .0 < h.2 .0 { h.0 .1 } else { h.2 .1 }).unwrap();
            let m = out.get_mut(&g.0).unwrap();
            m.works = works;
            if works {
                m.face = first.0 .1;
            } else {
                m.why = Some(format!("leads to {} {}, but the first cable of the bundle does not", self.devices[g.3 .0].name, self.devices[g.3 .0].lag(g.3 .1).map(|l| Device::short(&self.devices[g.3 .0].ifaces[l].name)).unwrap_or_default()));
            }
        }
        out
    }

    /// False: a member that is not used.
    pub(crate) fn bonded(&self, d: usize, i: usize) -> bool {
        self.devices[d].ifaces[i].bundle.is_none() || self.members().get(&(d, i)).is_some_and(|m| m.works)
    }

    /// The port that stands for this one in every table: itself, or the face of its bundle.
    pub fn face(&self, d: usize, i: usize) -> usize {
        let f = &self.devices[d].ifaces[i];
        if let PortKind::Lag(n) = f.kind {
            let m = self.members();
            return self.devices[d].lag_members(n).into_iter().find_map(|k| m.get(&(d, k)).filter(|x| x.works).map(|x| x.face)).unwrap_or(i);
        }
        if f.bundle.is_none() { i } else { self.members().get(&(d, i)).filter(|m| m.works).map(|m| m.face).unwrap_or(i) }
    }

    /// The name in a table: that of the bundle for its members.
    pub fn shown(&self, d: usize, i: usize) -> &str {
        &self.devices[d].ifaces[self.lag_of(d, i).unwrap_or(i)].name
    }

    /// The bundle a working member belongs to.
    pub fn lag_of(&self, d: usize, i: usize) -> Option<usize> {
        let (n, _) = self.devices[d].ifaces[i].bundle?;
        self.bonded(d, i).then(|| self.devices[d].lag(n))?
    }

    /// Which cable a frame takes: one conversation stays on one cable.
    pub(crate) fn pick(&self, d: usize, i: usize, frame: &Frame) -> usize {
        let f = &self.devices[d].ifaces[i];
        let n = match (f.kind, f.bundle) {
            (PortKind::Lag(n), _) => n,
            (_, Some((n, _))) if self.bonded(d, i) => n,
            _ => return i,
        };
        let m = self.members();
        let all: Vec<usize> = self.devices[d].lag_members(n).into_iter().filter(|k| m.get(&(d, *k)).is_some_and(|x| x.works)).collect();
        if all.is_empty() {
            return i;
        }
        let (a, b) = frame.ends();
        let ports = if let Payload::Ip(p) = &frame.payload { p.ports().map(|p| p.0 as u64 + p.1 as u64).unwrap_or(0) } else { 0 };
        let sum = (frame.src.0 ^ frame.dst.0).wrapping_add((u32::from(a) ^ u32::from(b)) as u64).wrapping_add(ports);
        // The low bits of neighbours differ, the high ones hardly.
        all[((sum ^ sum >> 8) % all.len() as u64) as usize]
    }

    /// Commands: `lg-…` in the tables.
    pub(crate) fn lag_run(&mut self, d: usize, s: &Session, id: &str, a: &[String]) -> Reply {
        let v = self.devices[d].vendor;
        let huawei = v.family() == Vendor::Huawei;
        let no = |t: &str| Reply { out: if huawei { format!("Error: {t}") } else { format!("% {t}") }, error: Some("rejected"), closed: false };
        let At::If(names) = &s.at else { return Reply::default() };
        let mut note = String::new();
        for name in names {
            let dev = &mut self.devices[d];
            let Some(i) = dev.iface(name) else { continue };
            let physical = dev.ifaces[i].kind == PortKind::Physical;
            let n = || a[0].parse::<u16>().unwrap_or(0);
            match id {
                "lg-on" | "lg-active" | "lg-passive" => {
                    if !physical {
                        return no("Only a port with a cable can be a member of a bundle.");
                    }
                    let how = match id {
                        "lg-on" => Bond::On,
                        "lg-active" => Bond::Active,
                        _ => Bond::Passive,
                    };
                    if dev.lag(n()).is_none() {
                        note = format!("Creating a port-channel interface {}", v.lag_name(n(), false));
                    }
                    if dev.lag(n()).is_some_and(|l| (dev.ifaces[l].mode == Mode::Routed) != (dev.ifaces[i].mode == Mode::Routed)) && !dev.kind.switches() {
                        return no("The port and the bundle are of different layers.");
                    }
                    dev.join_lag(i, n(), how);
                }
                "lg-join" | "lg-into" => {
                    if !physical {
                        return no("Only a port with a cable can be a member of a bundle.");
                    }
                    if id == "lg-into" && dev.lag(n()).is_none() {
                        return no(&format!("lag {} does not exist: create it first with interface lag {}", n(), n()));
                    }
                    let Some(l) = dev.lag(n()) else { return no("The bundle does not exist: create its interface first.") };
                    let how = dev.ifaces[l].bundle.map(|b| b.1).unwrap_or(Bond::On);
                    dev.join_lag(i, n(), how);
                }
                // From the bundle's side: trunkport g0/0/1
                "lg-take" => {
                    let PortKind::Lag(n) = dev.ifaces[i].kind else { return no("This is no Eth-Trunk.") };
                    let Some(p) = dev.iface(&a[0]).filter(|p| *p < dev.ports) else { return no("The interface does not exist.") };
                    let how = dev.ifaces[i].bundle.map(|b| b.1).unwrap_or(Bond::On);
                    dev.join_lag(p, n, how);
                }
                "lg-no" => {
                    if dev.ifaces[i].bundle.is_some() && physical {
                        dev.ifaces[i].bundle = None;
                        dev.macs.retain(|_, m| m.iface != i);
                        if matches!(v, Vendor::Arista | Vendor::Huawei | Vendor::Aruba) {
                            // The port was only what the bundle was.
                            let mut f = dev.blank(dev.ifaces[i].name.clone(), PortKind::Physical);
                            (f.mac, f.peer, f.desc, f.shutdown, f.count) = { let o = &dev.ifaces[i]; (o.mac, o.peer, o.desc.clone(), o.shutdown, o.count.clone()) };
                            let off = f.shutdown;
                            dev.port_default(&mut f);
                            f.shutdown = off;
                            dev.ifaces[i] = f;
                        }
                    }
                }
                "lg-lacp" | "lg-static" => {
                    let PortKind::Lag(n) = dev.ifaces[i].kind else { return no("This is said at the bundle, not at a port.") };
                    dev.ifaces[i].bundle = Some((n, if id == "lg-lacp" { Bond::Active } else { Bond::On }));
                }
                _ => {}
            }
        }
        Reply { out: note, ..Default::default() }
    }

    pub(crate) fn lag_show(&self, d: usize, id: &str) -> Reply {
        let dev = &self.devices[d];
        let m = self.members();
        let lags: Vec<(u16, usize)> = {
            let mut v: Vec<(u16, usize)> = dev.ifaces.iter().enumerate().filter_map(|(i, f)| if let PortKind::Lag(n) = f.kind { Some((n, i)) } else { None }).collect();
            v.sort();
            v
        };
        let huawei = dev.vendor.family() == Vendor::Huawei;
        let mut t: Vec<String> = vec![];
        if dev.vendor.written() || dev.vendor == Vendor::Aruba {
            return self.lacp_show(d, &lags);
        }
        if lags.is_empty() {
            return Reply { out: if huawei { "Info: No valid trunk in the system.".into() } else { "Number of channel-groups in use: 0".into() }, ..Default::default() };
        }
        let state = |i: usize| m.get(&(d, i)).cloned().unwrap_or_default();
        let how = |n: u16| dev.lag_members(n).first().and_then(|&i| dev.ifaces[i].bundle).or(dev.lag(n).and_then(|l| dev.ifaces[l].bundle)).map(|b| b.1).unwrap_or(Bond::On);
        if !huawei {
            t.push("Flags:  D - down        P - bundled in port-channel\n        I - stand-alone s - suspended\n        R - Layer3      S - Layer2\n        U - in use      f - failed to allocate aggregator\n".into());
            t.push(format!("Number of channel-groups in use: {}\n\nGroup  Port-channel  Protocol    Ports\n------+-------------+-----------+-----------------------------------------------", lags.len()));
            for &(n, l) in &lags {
                let ports: Vec<String> = dev.lag_members(n).into_iter().map(|i| format!("{}({})", Device::short(&dev.ifaces[i].name), if state(i).works { "P" } else if state(i).why.is_some() { "s" } else { "D" })).collect();
                let flag = format!("Po{n}({}{})", if dev.ifaces[l].mode == Mode::Routed { "R" } else { "S" }, if self.up(d, l) { "U" } else { "D" });
                t.push(format!("{n:<7}{flag:<14}{:<12}{}", if how(n) == Bond::On { "-" } else { "LACP" }, ports.join(" ")));
            }
        } else if dev.vendor == Vendor::Huawei {
            for &(n, l) in &lags {
                let on = dev.lag_members(n).iter().filter(|i| state(**i).works).count();
                t.push(format!("Eth-Trunk{n}'s state information is:\nWorkingMode: {:<12} Hash arithmetic: According to SIP-XOR-DIP\nOperate status: {:<9} Number Of Up Port In Trunk: {on}\n{}\nPortName                      Status      Weight", if how(n) == Bond::On { "NORMAL" } else { "LACP" }, if self.up(d, l) { "up" } else { "down" }, "-".repeat(80)));
                t.extend(dev.lag_members(n).into_iter().map(|i| format!("{:<30}{:<12}1", dev.ifaces[i].name, if how(n) == Bond::On { if state(i).works { "Up" } else { "Down" } } else if state(i).works { "Selected" } else { "Unselect" })));
                t.push(String::new());
            }
        } else {
            t.push(format!("Aggregation Interface Type:\nBAGG -- Bridge-Aggregation, RAGG -- Route-Aggregation\nAggregation Mode: S -- Static, D -- Dynamic\nLoadsharing Type: Shar -- Loadsharing, NonS -- Non-Loadsharing\n\n{:<12}{:<6}{:<24}{:<10}{:<12}{}\n{}", "AGG", "AGG", "Partner ID", "Selected", "Unselected", "Share", "-".repeat(70)));
            for &(n, l) in &lags {
                let all = dev.lag_members(n);
                let on: Vec<&usize> = all.iter().filter(|i| state(**i).works).collect();
                let partner = on.first().and_then(|i| dev.ifaces[**i].peer).map(|p| format!("0x8000, {}", self.devices[p.0].base_mac().dotted())).unwrap_or("None".into());
                t.push(format!("{:<12}{:<6}{:<24}{:<10}{:<12}Shar", format!("{}{n}", if dev.ifaces[l].name.starts_with('R') { "RAGG" } else { "BAGG" }), if how(n) == Bond::On { "S" } else { "D" }, partner, on.len(), all.len() - on.len()));
            }
        }
        let _ = id;
        for &(n, _) in &lags {
            t.extend(dev.lag_members(n).into_iter().filter_map(|i| state(i).why.map(|w| format!("{}netzy: {}: {w}", if huawei { "" } else { "% " }, dev.ifaces[i].name))));
        }
        Reply { out: t.join("\n").trim_end().to_string(), ..Default::default() }
    }
}

impl Lab {
    /// The same at Aruba, Juniper and Nokia.
    fn lacp_show(&self, d: usize, lags: &[(u16, usize)]) -> Reply {
        let dev = &self.devices[d];
        let m = self.members();
        let mut t: Vec<String> = vec![];
        if lags.is_empty() {
            return Reply { out: "There is no bundle of cables here.".into(), ..Default::default() };
        }
        let of = |i: usize| m.get(&(d, i)).cloned().unwrap_or_default();
        let mode = |l: usize| dev.ifaces[l].bundle.map(|b| b.1).unwrap_or(Bond::On);
        let far = |i: usize| dev.ifaces[i].peer.map(|p| (self.devices[p.0].base_mac().to_string(), p.1 + 1));
        match dev.vendor {
            Vendor::Aruba => {
                t.push("State abbreviations :\nA - Active        P - Passive      F - Aggregable I - Individual\nS - Short-timeout L - Long-timeout N - InSync     O - OutofSync\nC - Collecting    D - Distributing\n".into());
                t.push(format!("Actor details of all interfaces:\n{0}\n{1:<13}{2:<11}{3:<6}{4:<8}{5:<9}{6:<19}{7:<8}{8}\n{0}", "-".repeat(90), "Intf", "Aggr", "Port", "Port", "State", "System-ID", "System", "Forwarding"));
                for &(n, l) in lags {
                    for i in dev.lag_members(n) {
                        let x = of(i);
                        t.push(format!("{:<13}{:<11}{:<6}{:<8}{:<9}{:<19}{:<8}{}", dev.ifaces[i].name, format!("lag{n}"), i + 1, 1, if mode(l) == Bond::On { "-" } else if x.works { "ALFNCD" } else { "ALFOE" }, dev.base_mac().to_string(), 65534, if x.works { "up" } else { "down" }));
                    }
                }
            }
            Vendor::Juniper => {
                for &(n, l) in lags {
                    if mode(l) == Bond::On {
                        t.push(format!("Aggregated interface: ae{n}\n    LACP is not configured here\n"));
                        continue;
                    }
                    t.push(format!("Aggregated interface: ae{n}\n    LACP state:       Role   Exp   Def  Dist  Col  Syn  Aggr  Timeout  Activity"));
                    for i in dev.lag_members(n) {
                        let w = if of(i).works { ("No", "Yes") } else { ("Yes", "No") };
                        for role in ["Actor", "Partner"] {
                            t.push(format!("      {:<14}{role:>9}    No{:>6}{:>6}{:>5}{:>5}   Yes     Fast{:>10}", dev.ifaces[i].name, w.0, w.1, w.1, w.1, if mode(l) == Bond::Passive && role == "Actor" { "Passive" } else { "Active" }));
                        }
                    }
                    t.push("    LACP protocol:        Receive State  Transmit State          Mux State".into());
                    t.extend(dev.lag_members(n).into_iter().map(|i| if of(i).works { format!("      {:<20}Current   Fast periodic Collecting distributing", dev.ifaces[i].name) } else { format!("      {:<20}Defaulted Fast periodic           Detached", dev.ifaces[i].name) }));
                    t.push(String::new());
                }
            }
            _ => {
                let line = "-".repeat(100);
                for &(n, l) in lags {
                    let kind = if mode(l) == Bond::On { "static" } else { "lacp" };
                    t.push(format!("{line}\nLACP State for lag{n}\n{line}\nLag Id         : lag{n}\nLag type       : {kind}\nInterval       : FAST\nMode           : {}\nOper state     : {}\n{line}", if mode(l) == Bond::Passive { "PASSIVE" } else { "ACTIVE" }, if self.up(d, l) { "up" } else { "down" }));
                    t.push(format!("{:<16}{:<13}{:<10}{:<12}{:<14}{}", "Members", "Oper state", "Activity", "Timeout", "State", "Partner Id"));
                    for i in dev.lag_members(n) {
                        let x = of(i);
                        t.push(format!("{:<16}{:<13}{:<10}{:<12}{:<14}{}", dev.ifaces[i].name, if x.works { "up" } else { "down" }, "ACTIVE", "SHORT", if x.works { "IN_SYNC/True" } else { "OUT_SYNC" }, far(i).filter(|_| x.works).map(|p| p.0).unwrap_or("-".into())));
                    }
                }
            }
        }
        for &(n, _) in lags {
            t.extend(dev.lag_members(n).into_iter().filter_map(|i| of(i).why.map(|w| format!("% netzy: {}: {w}", dev.ifaces[i].name))));
        }
        Reply { out: t.join("\n").trim_end().to_string(), ..Default::default() }
    }
}

/// The line that makes a port a member, and the one at a bundle that says how.
pub fn iface_config(d: &Device, i: usize) -> Vec<String> {
    let f = &d.ifaces[i];
    let Some((n, how)) = f.bundle else { return vec![] };
    match (d.vendor, f.kind) {
        (Vendor::Huawei, PortKind::Lag(_)) => if how == Bond::On { vec![] } else { vec!["mode lacp".into()] },
        (Vendor::Comware, PortKind::Lag(_)) => if how == Bond::On { vec![] } else { vec!["link-aggregation mode dynamic".into()] },
        (_, PortKind::Lag(_)) => vec![],
        (Vendor::Huawei, _) => vec![format!("eth-trunk {n}")],
        (Vendor::Comware, _) => vec![format!("port link-aggregation group {n}")],
        _ => vec![format!("channel-group {n} mode {}", how.name())],
    }
}

/// Another vendor. Where there are no bundles yet, the first member takes what the bundle had.
pub fn convert(n: &mut Device, notes: &mut Vec<String>) {
    let to = n.vendor;
    if !n.ifaces.iter().any(|f| matches!(f.kind, PortKind::Lag(_))) {
        return;
    }
    if to.lags().is_empty() {
        notes.push(format!("the bundle of cables (LACP) was left out: netzy does not write it for {} yet", to.language()));
        for k in 0..n.ifaces.len() {
            if let PortKind::Lag(g) = n.ifaces[k].kind {
                if let Some(&first) = n.lag_members(g).first() {
                    let l = n.ifaces[k].clone();
                    let f = &mut n.ifaces[first];
                    (f.ips, f.gates, f.acl_in, f.acl_out, f.relay, f.serve) = (l.ips, l.gates, l.acl_in, l.acl_out, l.relay, l.serve);
                    (f.nat_side, f.ospf_area, f.ospf_cost, f.ospf_passive, f.ospf_prio) = (l.nat_side, l.ospf_area, l.ospf_cost, l.ospf_passive, l.ospf_prio);
                    let (old, new) = (l.name, f.name.clone());
                    n.nat.iter_mut().filter(|r| r.out == old).for_each(|r| r.out = new.clone());
                    n.doors.iter_mut().filter(|r| r.at == old).for_each(|r| r.at = new.clone());
                    n.routes.iter_mut().filter(|r| r.out.as_ref() == Some(&old)).for_each(|r| r.out = Some(new.clone()));
                }
            }
        }
        n.ifaces.retain(|f| !matches!(f.kind, PortKind::Lag(_)));
        n.ifaces.iter_mut().for_each(|f| f.bundle = None);
        return;
    }
    for k in 0..n.ifaces.len() {
        let PortKind::Lag(g) = n.ifaces[k].kind else { continue };
        // Huawei and HPE know one way for all members, Cisco one for each.
        let how = n.lag_members(g).iter().filter_map(|&i| n.ifaces[i].bundle).map(|b| b.1).find(|b| *b != Bond::Passive).or(n.ifaces[k].bundle.map(|b| b.1)).unwrap_or(if n.lag_members(g).is_empty() { Bond::On } else { Bond::Active });
        n.ifaces[k].bundle = Some((g, if how == Bond::Passive { Bond::Active } else { how }));
    }
    n.sync_lags();
}
