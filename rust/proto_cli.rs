//! Spanning tree and OSPF in both languages: commands, configuration text and what the devices print about them.
use crate::ios::{At, Reply, Session};
use crate::model::*;
use crate::net::*;
use crate::proto::*;
use std::collections::BTreeMap;

fn ok(out: impl Into<String>) -> Reply {
    Reply { out: out.into(), ..Default::default() }
}
fn rejected(out: impl Into<String>) -> Reply {
    Reply { out: out.into(), error: Some("rejected"), closed: false }
}

fn area(s: &str) -> u32 {
    s.parse().or_else(|_| s.parse::<Ip>().map(u32::from)).unwrap_or(0)
}

/// VLANs by priority, so that equal ones share a line.
fn by_prio(s: &Stp) -> BTreeMap<u16, Vlans> {
    let mut m: BTreeMap<u16, Vlans> = BTreeMap::new();
    for (v, p) in &s.prio {
        let e = m.entry(*p).or_insert(Vlans::none());
        if *v == 0 {
            *e = Vlans::all();
        } else {
            e.set(*v, true);
        }
    }
    m
}

// ---- configuration text ----

pub fn ios_stp_config(d: &Device, compact: bool) -> Vec<String> {
    let mut t = vec![];
    if !d.kind.switches() {
        return t;
    }
    if let Some(t) = crate::kin::stp_config(d, compact) {
        return t;
    }
    if d.vendor == Vendor::Arista {
        if d.stp.off != Vlans::none() {
            t.push("spanning-tree mode none".into());
        } else if !compact || d.stp.mode != "mstp" {
            t.push(format!("spanning-tree mode {}", d.stp.mode));
        }
        if let Some(p) = d.stp.prio.get(&0) {
            t.push(if d.stp.mode == "mstp" { format!("spanning-tree mst 0 priority {p}") } else { format!("spanning-tree priority {p}") });
        }
        if !t.is_empty() {
            t.push("!".into());
        }
        return t;
    }
    if !compact || d.stp.mode != Stp::new(d.vendor).mode {
        t.push(format!("spanning-tree mode {}", d.stp.mode));
    }
    if !compact {
        t.push("spanning-tree extend system-id".into());
    }
    if d.stp.off != Vlans::none() {
        t.push(format!("no spanning-tree vlan {}", d.stp.off));
    }
    // The line for all VLANs first: those for single ones correct it.
    let mut rows: Vec<(u16, Vlans)> = by_prio(&d.stp).into_iter().collect();
    rows.sort_by_key(|r| r.1 != Vlans::all());
    t.extend(rows.into_iter().map(|(p, v)| format!("spanning-tree vlan {v} priority {p}")));
    if !t.is_empty() {
        t.push("!".into());
    }
    t
}

pub fn ios_iface(d: &Device, i: usize) -> Vec<String> {
    let f = &d.ifaces[i];
    let mut t = vec![];
    if let Some(o) = &d.ospf {
        if let Some(a) = f.ospf_area {
            t.push(if d.vendor == Vendor::Arista { format!("ip ospf area {}", area_text(a)) } else { format!("ip ospf {} area {a}", o.process) });
        }
    }
    if let Some(c) = f.ospf_cost {
        t.push(format!("ip ospf cost {c}"));
    }
    if let Some(p) = f.ospf_prio {
        t.push(format!("ip ospf priority {p}"));
    }
    if d.is_switchport(i) {
        if f.edge {
            t.push("spanning-tree portfast".into());
        }
        if let Some(c) = f.stp_cost {
            t.push(format!("spanning-tree cost {c}"));
        }
        if let Some(p) = f.stp_prio {
            t.push(format!("spanning-tree port-priority {p}"));
        }
    }
    t
}

fn silent(d: &Device, how: impl Fn(bool, &str) -> String) -> Vec<String> {
    d.ordered().into_iter().filter_map(|i| d.ifaces[i].ospf_passive.map(|p| how(p, &d.ifaces[i].name))).collect()
}

pub fn ios_ospf_config(d: &Device) -> Vec<String> {
    let Some(o) = &d.ospf else { return vec![] };
    let arista = d.vendor == Vendor::Arista;
    let more = if arista { "" } else { " subnets" };
    let mut t = vec![format!("router ospf {}", o.process)];
    if let Some(id) = o.id {
        t.push(format!(" router-id {id}"));
    }
    if o.connected {
        t.push(format!(" redistribute connected{more}"));
    }
    if o.statics {
        t.push(format!(" redistribute static{more}"));
    }
    let with = |l: String| if matches!(d.vendor, Vendor::Cisco | Vendor::Ruijie) { format!(" {l}{more}") } else { format!(" {l}") };
    t.extend(crate::igp::shares(d, &o.share).into_iter().map(with));
    if o.passive {
        t.push(" passive-interface default".into());
    }
    t.extend(silent(d, |p, n| format!(" {}passive-interface {n}", if p { "" } else { "no " })));
    t.extend(o.nets.iter().map(|(ip, w, a)| match len_of(Ip::from(!u32::from(*w))) {
        Some(len) if arista => format!(" network {ip}/{len} area {}", area_text(*a)),
        _ => format!(" network {ip} {w} area {a}"),
    }));
    if let Some(always) = o.default {
        t.push(format!(" default-information originate{}", if always { " always" } else { "" }));
    }
    if arista {
        t.iter_mut().filter(|l| l.starts_with(' ')).for_each(|l| l.insert_str(0, "  "));
    }
    t.push("!".into());
    t
}

pub fn vrp_stp_config(d: &Device) -> Vec<String> {
    let mut t = vec![];
    if !d.kind.switches() {
        return t;
    }
    if d.stp.off != Vlans::none() {
        t.push(if d.vendor == Vendor::Comware { "undo stp global enable" } else { "undo stp enable" }.into());
    }
    if d.stp.mode != "mstp" {
        t.push(format!("stp mode {}", d.stp.mode));
    }
    if let Some(p) = d.stp.prio.get(&0) {
        t.push(format!("stp instance 0 priority {p}"));
    }
    if !t.is_empty() {
        t.push("#".into());
    }
    t
}

pub fn vrp_iface(d: &Device, i: usize) -> Vec<String> {
    let f = &d.ifaces[i];
    let mut t = vec![];
    if let Some(c) = f.ospf_cost {
        t.push(format!("ospf cost {c}"));
    }
    if let Some(p) = f.ospf_prio {
        t.push(format!("ospf dr-priority {p}"));
    }
    if let (Some(o), Some(a)) = (&d.ospf, f.ospf_area) {
        t.push(format!("ospf {}{} area {}", if d.vendor == Vendor::Comware { "" } else { "enable " }, o.process, area_text(a)));
    }
    if d.is_switchport(i) {
        if let Some(c) = f.stp_cost {
            t.push(format!("stp cost {c}"));
        }
        if let Some(p) = f.stp_prio {
            t.push(format!("stp port priority {p}"));
        }
        if f.edge {
            t.push(if d.vendor == Vendor::Comware { "stp edged-port" } else { "stp edged-port enable" }.into());
        }
    }
    t
}

pub fn vrp_ospf_config(d: &Device) -> Vec<String> {
    let Some(o) = &d.ospf else { return vec![] };
    let mut t = vec![format!("ospf {}{}", o.process, o.id.map(|i| format!(" router-id {i}")).unwrap_or_default())];
    if let Some(always) = o.default {
        t.push(format!(" default-route-advertise{}", if always { " always" } else { "" }));
    }
    if o.connected {
        t.push(" import-route direct".into());
    }
    if o.statics {
        t.push(" import-route static".into());
    }
    t.extend(crate::igp::shares(d, &o.share).into_iter().map(|l| format!(" {l}")));
    if o.passive {
        t.push(" silent-interface all".into());
    }
    t.extend(silent(d, |p, n| format!(" {}silent-interface {n}", if p { "" } else { "undo " })));
    let mut areas: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for (ip, w, a) in &o.nets {
        areas.entry(*a).or_default().push(format!("  network {ip} {w}"));
    }
    for (a, nets) in areas {
        t.push(format!(" area {}", area_text(a)));
        t.extend(nets);
    }
    t.push("#".into());
    t
}

/// What another vendor makes of both protocols.
pub fn convert(n: &mut Device, from: Vendor, notes: &mut Vec<String>) {
    let to = n.vendor;
    // Nobody lives behind a loopback: quiet or not says nothing.
    n.ifaces.iter_mut().filter(|f| f.kind == PortKind::Loopback).for_each(|f| f.ospf_passive = None);
    if matches!(to, Vendor::Aruba | Vendor::Dell) && n.ospf.is_some() {
        // No lines for whole networks: every interface says it itself.
        let areas: Vec<(Option<u32>, bool)> = (0..n.ifaces.len()).map(|i| (area_of(n, i), passive(n, i))).collect();
        for (f, (a, quiet)) in n.ifaces.iter_mut().zip(areas) {
            f.ospf_area = a;
            f.ospf_passive = (quiet && a.is_some() && f.kind != PortKind::Loopback).then_some(true);
        }
        if let Some(o) = &mut n.ospf {
            o.nets.clear();
            o.passive = false;
        }
    }
    if n.kind.switches() {
        let old = std::mem::replace(&mut n.stp, Stp::new(to));
        let lost = to == Vendor::Nokia && old.off != Vlans::all();
        n.stp.off = if to == Vendor::Nokia || from == Vendor::Nokia && old.off == Vlans::all() { Stp::new(to).off } else { old.off };
        n.stp.prio = old.prio;
        n.stp.mode = match (to, old.mode) {
            (Vendor::Cisco, "rstp") => "rapid-pvst",
            (Vendor::Cisco, _) => "pvst",
            (Vendor::Dell, _) => "rapid-pvst",
            (_, "rapid-pvst" | "rstp") => "rstp",
            (Vendor::Mikrotik, "stp") => "stp",
            // One tree for all, and the faster one: nobody chooses the slow one on a new switch.
            (Vendor::Juniper | Vendor::Mikrotik, "pvst" | "stp") => "rstp",
            (Vendor::Huawei | Vendor::Comware, "stp") => "stp",
            _ => "mstp",
        };
        if !to.many_trees() {
            if lost {
                notes.push("spanning tree was left out: SR Linux has none, a ring of cables would let frames go round for ever".into());
                n.stp.prio.clear();
            }
            if n.stp.off != Vlans::none() && n.stp.off != Vlans::all() {
                notes.push(format!("spanning tree was off for VLAN {} only; {} has one switch for all VLANs, it stays on", n.stp.off, to.language()));
                n.stp.off = Vlans::none();
            }
            let mut each: Vec<u16> = n.stp.prio.values().copied().collect();
            each.dedup();
            if n.stp.prio.keys().any(|v| *v != 0) {
                let p = n.stp.prio.get(&1).copied().or(each.iter().min().copied()).unwrap_or(32768);
                notes.push(format!("spanning tree: Cisco has a priority for every VLAN, {} one for all; it is {p} now", to.language()));
                n.stp.prio = BTreeMap::from([(0, p)]);
            }
        }
        for f in &mut n.ifaces {
            if let Some(c) = f.stp_cost {
                // The same speed in the numbers of each vendor.
                let row = |v: Vendor| match v {
                    Vendor::Cisco => [100, 19, 4, 2],
                    Vendor::Comware => [2_000, 200, 20, 2],
                    _ => [2_000_000, 200_000, 20_000, 2_000],
                };
                f.stp_cost = if row(from) == row(to) { Some(c) } else { row(from).iter().position(|x| *x == c).map(|k| row(to)[k]) };
                if f.stp_cost.is_none() {
                    notes.push(format!("{}: spanning tree cost {c} was left out, the vendors count costs differently", f.name));
                }
            }
        }
    }
    if n.ospf.is_some() && to.family() == Vendor::Huawei && from.family() == Vendor::Cisco {
        notes.push("OSPF: Huawei gives a loopback the cost 0, Cisco 1; routes to loopbacks may cost one less".into());
    }
}

// ---- commands ----

fn on_iface(l: &mut Lab, d: usize, s: &Session, mut f: impl FnMut(&mut Device, usize) -> Option<Reply>) -> Reply {
    let At::If(names) = &s.at else { return ok("") };
    for n in names {
        if let Some(i) = l.devices[d].iface(n) {
            if let Some(r) = f(&mut l.devices[d], i) {
                return r;
            }
        }
    }
    ok("")
}

impl Lab {
    /// Commands of both languages end here: `p-…` in the tables.
    pub(crate) fn proto_run(&mut self, d: usize, s: &mut Session, id: &str, a: &[String]) -> Reply {
        let vendor = self.devices[d].vendor;
        let cisco = vendor.family() == Vendor::Cisco;
        let say = |c: &str, h: &str| rejected(if cisco { format!("% {c}") } else { format!("Error: {h}") });
        let num = |i: usize| a[i].parse::<u32>().unwrap_or(0);
        let ip = |i: usize| a[i].parse::<Ip>().unwrap_or(Ip::UNSPECIFIED);
        let last = a.last().cloned().unwrap_or_default();
        let vlans = || a.first().and_then(|v| Vlans::parse(v)).unwrap_or(Vlans::all());
        let one = |l: &Lab, p: u16| l.devices[d].ospf.as_ref().is_some_and(|o| o.process != p);
        let single = || say("netzy runs one OSPF process on a device.", "netzy runs one OSPF process on a device.");
        match id {
            // ---- spanning tree ----
            "p-stp-mode-pvst" | "p-stp-mode-rapid-pvst" | "p-stp-mode-stp" | "p-stp-mode-rstp" | "p-stp-mode-mstp" => {
                if vendor == Vendor::Arista {
                    self.devices[d].stp.off = Vlans::none();
                }
                self.devices[d].stp.mode = ["pvst", "rapid-pvst", "stp", "rstp", "mstp"].into_iter().find(|m| *m == &id[11..]).unwrap_or("pvst");
            }
            "p-stp-on" => vlans().iter().for_each(|v| self.devices[d].stp.off.set(v, false)),
            "p-stp-off" => vlans().iter().for_each(|v| self.devices[d].stp.off.set(v, true)),
            "p-stp-prio" | "p-stp-prio16" | "p-stp-root1" | "p-stp-root2" | "p-stp-no-prio" => {
                let every = if vendor.many_trees() { vlans() == Vlans::all() } else { true };
                let list: Vec<u16> = if every { vec![0] } else { vlans().iter().collect() };
                for v in list {
                    let p = match id {
                        "p-stp-no-prio" => None,
                        "p-stp-prio16" => Some(num(0) as u16 * 4096),
                        "p-stp-root1" if vendor == Vendor::Arista => Some(8192),
                        "p-stp-root2" if vendor == Vendor::Arista => Some(16384),
                        "p-stp-root1" if !cisco => Some(0),
                        "p-stp-root2" if !cisco => Some(4096),
                        "p-stp-root2" => Some(28672),
                        "p-stp-root1" => {
                            // As IOS does it once, when the command is typed: just below the root of now.
                            let v = v.max(1);
                            let t = self.tree(v);
                            let root = t.root.get(&d).map(|r| r.0).filter(|r| *r != d);
                            let now = root.map(|r| self.bridge_id(r, v).0 / 4096 * 4096).unwrap_or(32768);
                            if now == 0 {
                                return say("Failed to make the bridge root: the priority of the root is already 0", "");
                            }
                            Some(if now > 24576 { 24576 } else { now as u16 - 4096 })
                        }
                        _ => {
                            let p: u32 = last.parse().unwrap_or(1);
                            if p % 4096 != 0 {
                                return say(
                                    "Bridge Priority must be in increments of 4096.\n% Allowed values are:\n  0     4096  8192  12288 16384 20480 24576 28672\n  32768 36864 40960 45056 49152 53248 57344 61440",
                                    "The priority must be a multiple of 4096.",
                                );
                            }
                            Some(p as u16)
                        }
                    };
                    let m = &mut self.devices[d].stp.prio;
                    if v == 0 {
                        m.clear();
                    }
                    match p {
                        Some(p) => m.insert(v, p),
                        None => m.remove(&v),
                    };
                }
            }
            "p-edge" | "p-no-edge" | "p-stp-cost" | "p-no-stp-cost" | "p-port-prio" | "p-port-prio16" | "p-no-port-prio" => {
                if id == "p-port-prio" && num(0) % 16 != 0 {
                    return say("Port Priority must be in increments of 16.", "The priority must be a multiple of 16.");
                }
                let mut note = ok("");
                let r = on_iface(self, d, s, |v, i| {
                    if !v.is_switchport(i) {
                        return Some(say("Invalid command for this interface", "The interface is not a layer 2 port."));
                    }
                    let f = &mut v.ifaces[i];
                    match id {
                        "p-edge" => {
                            f.edge = true;
                            if cisco {
                                note = ok("%Warning: portfast should only be enabled on ports connected to a single host.\n Connecting hubs, switches, bridges to this interface can cause temporary loops.\n Use with CAUTION");
                            }
                        }
                        "p-no-edge" => f.edge = false,
                        "p-stp-cost" => f.stp_cost = Some(num(0)),
                        "p-no-stp-cost" => f.stp_cost = None,
                        "p-port-prio" => f.stp_prio = Some(num(0) as u16),
                        "p-port-prio16" => f.stp_prio = Some(num(0) as u16 * 16),
                        _ => f.stp_prio = None,
                    }
                    None
                });
                return if r.error.is_some() { r } else { note };
            }

            // ---- OSPF ----
            "p-ospf" | "p-ospf-id" => {
                let p = a.first().and_then(|x| x.parse().ok()).unwrap_or(1);
                if one(self, p) {
                    return single();
                }
                let v = &mut self.devices[d];
                if cisco && !v.routes_packets() {
                    return say("IP routing not enabled: ip routing", "");
                }
                let o = v.ospf.get_or_insert(Ospf::new(p));
                if id == "p-ospf-id" {
                    o.id = Some(ip(1));
                }
                s.at = At::Router(p);
            }
            "p-no-ospf" => {
                if self.devices[d].ospf.as_ref().is_none_or(|o| o.process as u32 != num(0)) {
                    return say("OSPF process does not exist", "The OSPF process does not exist.");
                }
                self.devices[d].drop_ospf();
                s.at = At::Config;
            }
            "p-if-area" | "p-if-area1" | "p-if-no-area" | "p-if-no-area1" => {
                let p = if id.ends_with('1') { self.devices[d].ospf.as_ref().map(|o| o.process).unwrap_or(1) } else { num(0) as u16 };
                if one(self, p) {
                    return single();
                }
                return on_iface(self, d, s, |v, i| {
                    if v.is_switchport(i) {
                        return Some(say("Invalid command for this interface", "The interface is not a layer 3 interface."));
                    }
                    if !id.starts_with("p-if-no") {
                        if cisco && !v.routes_packets() {
                            return Some(say("IP routing not enabled: ip routing", ""));
                        }
                        v.ospf.get_or_insert(Ospf::new(p));
                    }
                    v.ifaces[i].ospf_area = (!id.starts_with("p-if-no")).then(|| area(&last));
                    None
                });
            }
            "p-if-cost" | "p-if-no-cost" | "p-if-prio" | "p-if-no-prio" | "p-if-quiet" | "p-if-no-quiet" => {
                return on_iface(self, d, s, |v, i| {
                    let f = &mut v.ifaces[i];
                    match id {
                        "p-if-cost" => f.ospf_cost = Some(num(0) as u16),
                        "p-if-no-cost" => f.ospf_cost = None,
                        "p-if-quiet" => f.ospf_passive = Some(true),
                        "p-if-no-quiet" => f.ospf_passive = None,
                        "p-if-prio" => f.ospf_prio = Some(num(0) as u8),
                        _ => f.ospf_prio = None,
                    }
                    None
                });
            }
            "p-area" => {
                let At::Router(p) = s.at else { return ok("") };
                s.at = At::Area(p, area(&last));
            }
            _ => {
                let here = if let At::Area(_, n) = s.at { n } else { 0 };
                let v = &mut self.devices[d];
                let Some(o) = &mut v.ospf else { return ok("") };
                match id {
                    "p-rid" => o.id = Some(ip(0)),
                    "p-no-rid" => o.id = None,
                    "p-net" | "p-no-net" => {
                        let at = if a.len() > 2 { area(&last) } else { here };
                        let wild = u32::from(ip(1));
                        if !cisco && len_of(Ip::from(!wild)).is_none() {
                            return say("", "The wildcard mask is invalid, for example 0.0.0.255.");
                        }
                        let row = (Ip::from(u32::from(ip(0)) & !wild), ip(1), at);
                        let had = o.nets.len();
                        o.nets.retain(|n| (n.0, n.1) != (row.0, row.1));
                        if id == "p-net" {
                            o.nets.push(row);
                        } else if had == o.nets.len() {
                            return say("The network statement does not exist", "The network does not exist.");
                        }
                    }
                    "p-no-area" => o.nets.retain(|n| n.2 != area(&last)),
                    "p-quiet" | "p-no-quiet" => {
                        let on = id == "p-quiet";
                        let same = o.passive == on;
                        let Some(i) = v.iface(&a[0]) else { return say("Interface does not exist", "The interface does not exist.") };
                        v.ifaces[i].ospf_passive = (!same).then_some(on);
                    }
                    "p-quiet-all" | "p-no-quiet-all" => {
                        o.passive = id == "p-quiet-all";
                        v.ifaces.iter_mut().for_each(|f| f.ospf_passive = None);
                    }
                    "p-default" => o.default = Some(false),
                    "p-default-always" => o.default = Some(true),
                    "p-no-default" => o.default = None,
                    "p-static" => o.statics = true,
                    "p-no-static" => o.statics = false,
                    "p-connected" => o.connected = true,
                    "p-no-connected" => o.connected = false,
                    _ => return Reply { out: crate::ios::NOT_YET.into(), error: Some("unsupported"), closed: false },
                }
            }
        }
        ok("")
    }

    // ---- what the devices print ----

    pub(crate) fn state_word(&self, st: &OspfState, d: usize, n: &Neighbor) -> &'static str {
        if n.state == "DROTHER" && st.roles.get(&(d, n.iface)) == Some(&"DROTHER") { "2WAY" } else { "FULL" }
    }

    pub(crate) fn hints(&self, st: &OspfState, d: usize) -> Vec<String> {
        st.problems.get(&d).into_iter().flatten().map(|(i, w)| format!("netzy: {}: {w}", self.devices[d].ifaces[*i].name)).collect()
    }

    /// `spanning-tree` and `ospf` for Cisco's `show`.
    pub(crate) fn ios_proto_show(&self, d: usize, id: &str, a: &[String]) -> Reply {
        let dev = &self.devices[d];
        let mut t: Vec<String> = vec![];
        if id.starts_with("sh-stp") {
            let want: Option<u16> = a.first().and_then(|v| v.parse().ok());
            for &v in dev.vlans.keys().filter(|v| want.is_none_or(|w| w == **v)) {
                let tree = self.tree(v);
                let Some(&(root, cost, port)) = tree.root.get(&d) else { continue };
                let (rp, rm) = self.bridge_id(root, v);
                let own = dev.stp.prio(v);
                let times = "             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec";
                t.push(format!("VLAN{v:04}"));
                t.push(format!("  Spanning tree enabled protocol {}", if dev.stp.mode == "pvst" { "ieee" } else { "rstp" }));
                t.push(format!("  Root ID    Priority    {rp}"));
                t.push(format!("             Address     {}", rm.dotted()));
                match port {
                    None => t.push("             This bridge is the root".into()),
                    Some(p) => {
                        t.push(format!("             Cost        {cost}"));
                        t.push(format!("             Port        {} ({})", p + 1, dev.ifaces[p].name));
                    }
                }
                t.push(format!("{times}\n"));
                t.push(format!("  Bridge ID  Priority    {}  (priority {own} sys-id-ext {v})", own as u32 + v as u32));
                t.push(format!("             Address     {}", dev.base_mac().dotted()));
                t.push(format!("{times}\n             Aging Time  300 sec\n"));
                t.push("Interface           Role Sts Cost      Prio.Nbr Type".into());
                t.push("------------------- ---- --- --------- -------- --------------------------------".into());
                for i in 0..dev.ports {
                    let Some(r) = tree.role.get(&(d, i)) else { continue };
                    let (role, st) = match r {
                        Role::Root => ("Root", "FWD"),
                        Role::Designated => ("Desg", "FWD"),
                        Role::Alternate => ("Altn", "BLK"),
                    };
                    let (p, n) = self.port_id(d, i);
                    let kind = if dev.ifaces[i].edge { "P2p Edge" } else { "P2p" };
                    t.push(format!("{:<20}{role:<5}{st:<4}{:<10}{:<9}{kind}", Device::short(self.shown(d, i)), stp_cost(dev, i), format!("{p}.{n}")));
                }
                t.push(String::new());
            }
            if t.is_empty() {
                return ok(match want {
                    Some(v) => format!("Spanning tree instance(s) for vlan {v} does not exist."),
                    None => "No spanning tree instance exists.".into(),
                });
            }
            return ok(t.join("\n"));
        }
        if let ("sh-protocols", Some(b)) = (id, &dev.bgp) {
            // What OSPF has to say comes first.
            let rest = self.ios_proto_show(d, "sh-protocols2", a).out;
            let own = self.bgp();
            let yes = |x: bool| if x { "enabled" } else { "disabled" };
            t.push(format!("{rest}\n\nRouting Protocol is \"bgp {}\"\n  Outgoing update filter list for all interfaces is not set\n  Incoming update filter list for all interfaces is not set\n  IGP synchronization is disabled\n  Automatic route summarization is disabled\n  Redistributing connected is {}, static is {}, ospf is {}{}\n  Neighbor(s):\n    Address          AS", b.asn, yes(b.connected), yes(b.statics), yes(b.ospf), b.share.iter().map(|s| format!(", {} is enabled", s.name())).collect::<String>()));
            t.extend(b.peers.iter().map(|(i, p)| format!("    {:<17}{}", i.to_string(), p.asn)));
            t.push("  Routing Information Sources:\n    Gateway         Distance      Last Update".into());
            t.extend(own.talks.get(&d).into_iter().flatten().filter(|x| x.why.is_none()).map(|x| format!("    {:<16}{:<14}00:00:00", x.peer.to_string(), if x.external { 20 } else { 200 })));
            t.push("  Distance: external 20 internal 200 local 200".into());
            return ok(t.join("\n"));
        }
        if let ("sh-protocols" | "sh-protocols2", false) = (id, dev.igp.is_empty()) {
            // These first, then OSPF if there is one.
            t.extend(self.igp_protocols(d));
            if dev.ospf.is_some() {
                t.push(String::new());
                t.push(self.ios_proto_show(d, "sh-protocols3", a).out);
            }
            return ok(t.join("\n"));
        }
        let st = self.ospf();
        let Some(o) = &dev.ospf else {
            return ok(if id.starts_with("sh-protocols") { "*** IP Routing is NSF aware ***" } else { "%OSPF: No router process is configured" });
        };
        let rid = st.ids.get(&d).map(|i| i.to_string()).unwrap_or("0.0.0.0".into());
        let mine: Vec<(usize, u32)> = st.active.iter().filter(|(k, _)| k.0 == d).map(|(k, a)| (k.1, *a)).collect();
        let near = st.neighbors.get(&d).cloned().unwrap_or_default();
        match id {
            "sh-ospf" => {
                let areas: std::collections::BTreeSet<u32> = mine.iter().map(|x| x.1).collect();
                t.push(format!(" Routing Process \"ospf {}\" with ID {rid}", o.process));
                if areas.len() > 1 && areas.contains(&0) {
                    t.push(" It is an area border router".into());
                }
                if o.statics || o.connected || o.default.is_some() {
                    t.push(" It is an autonomous system boundary router".into());
                }
                t.push(format!(" Number of areas in this router is {}. {} normal 0 stub 0 nssa", areas.len(), areas.len()));
                t.push(" Reference bandwidth unit is 100 mbps".into());
                for x in areas {
                    t.push(format!("    Area {}", if x == 0 { "BACKBONE(0)".into() } else { x.to_string() }));
                    t.push(format!("        Number of interfaces in this area is {}", mine.iter().filter(|m| m.1 == x).count()));
                }
            }
            "sh-ospf-nei" => {
                t.push("\nNeighbor ID     Pri   State           Dead Time   Address         Interface".into());
                for n in &near {
                    let j = st.active.keys().find(|k| k.0 == n.dev && self.devices[k.0].ifaces[k.1].ips[0].ip == n.ip).map(|k| k.1).unwrap_or(0);
                    let pri = self.devices[n.dev].ifaces[j].ospf_prio.unwrap_or(1);
                    t.push(format!("{:<16}{pri:>3}   {:<16}00:00:40    {:<16}{}", n.id.to_string(), format!("{}/{}", self.state_word(&st, d, n), n.state), n.ip.to_string(), dev.ifaces[n.iface].name));
                }
                t.extend(self.hints(&st, d));
            }
            "sh-ospf-brief" => {
                t.push("Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C".into());
                for (i, x) in &mine {
                    let f = &dev.ifaces[*i];
                    let n: Vec<&Neighbor> = near.iter().filter(|n| n.iface == *i).collect();
                    let full = n.iter().filter(|n| self.state_word(&st, d, n) == "FULL").count();
                    let role = st.roles.get(&(d, *i)).copied().unwrap_or("LOOP");
                    let role = if role == "DROTHER" { "DROTH" } else { role };
                    t.push(format!("{:<13}{:<6}{x:<16}{:<19}{:<6}{role:<6}{full}/{}", Device::short(&f.name), o.process, f.ips[0].to_string(), ospf_cost(dev, *i), n.len()));
                }
            }
            "sh-ospf-if" => {
                for (i, x) in mine.iter().filter(|(i, _)| a.first().is_none_or(|n| *n == dev.ifaces[*i].name)) {
                    let f = &dev.ifaces[*i];
                    t.push(format!("{} is up, line protocol is up", f.name));
                    t.push(format!("  Internet Address {}, Area {x}", f.ips[0]));
                    t.push(format!("  Process ID {}, Router ID {rid}, Network Type {}, Cost: {}", o.process, if f.kind == PortKind::Loopback { "LOOPBACK" } else { "BROADCAST" }, ospf_cost(dev, *i)));
                    if let Some(role) = st.roles.get(&(d, *i)) {
                        t.push(format!("  Transmit Delay is 1 sec, State {role}, Priority {}", f.ospf_prio.unwrap_or(1)));
                        t.push("  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5".into());
                        if passive(dev, *i) {
                            t.push("    No Hellos (Passive interface)".into());
                        }
                        t.push(format!("  Neighbor Count is {}", near.iter().filter(|n| n.iface == *i).count()));
                    }
                }
                if t.is_empty() && !a.is_empty() {
                    t.push(format!("%OSPF: OSPF not enabled on {}", a[0]));
                }
            }
            _ => {
                t.push(format!("Routing Protocol is \"ospf {}\"", o.process));
                t.push(format!("  Router ID {rid}"));
                t.push("  Routing for Networks:".into());
                t.extend(o.nets.iter().map(|(ip, w, x)| format!("    {ip} {w} area {x}")));
                let direct: Vec<usize> = (0..dev.ifaces.len()).filter(|&i| dev.ifaces[i].ospf_area.is_some()).collect();
                if !direct.is_empty() {
                    t.push("  Routing on Interfaces Configured Explicitly:".into());
                    t.extend(direct.iter().map(|&i| format!("    {} area {}", dev.ifaces[i].name, dev.ifaces[i].ospf_area.unwrap_or(0))));
                }
                let quiet: Vec<usize> = (0..dev.ifaces.len()).filter(|&i| dev.ifaces[i].kind != PortKind::Loopback && !dev.is_switchport(i) && passive(dev, i)).collect();
                if !quiet.is_empty() {
                    t.push("  Passive Interface(s):".into());
                    t.extend(quiet.iter().map(|&i| format!("    {}", dev.ifaces[i].name)));
                }
                t.push("  Distance: (default is 110)".into());
            }
        }
        ok(t.join("\n"))
    }

    /// The same for Huawei's `display`.
    pub(crate) fn vrp_proto_display(&self, d: usize, id: &str) -> Reply {
        let dev = &self.devices[d];
        let ge = |n: &str| n.replacen("XGigabitEthernet", "XGE", 1).replacen("GigabitEthernet", "GE", 1);
        let mut t: Vec<String> = vec![];
        if id.starts_with("d-stp") {
            // One tree for all VLANs; next to Cisco switches every VLAN has its own, and VLAN 1 is shown.
            let tree = self.tree(1);
            let Some(&(root, cost, port)) = tree.root.get(&d) else { return ok("Protocol Status    :Disabled") };
            let id_of = |d: usize| format!("{:<5}.{}", self.bridge_id(d, 1).0, self.devices[d].base_mac().dotted().replace('.', "-"));
            let role = |r: &Role| match r {
                Role::Root => ("ROOT", "FORWARDING"),
                Role::Designated => ("DESI", "FORWARDING"),
                Role::Alternate => ("ALTE", "DISCARDING"),
            };
            if id == "d-stp-brief" {
                t.push(" MSTID  Port                        Role  STP State     Protection".into());
                for i in 0..dev.ports {
                    if let Some(r) = tree.role.get(&(d, i)) {
                        t.push(format!("   0    {:<28}{:<6}{:<14}NONE", self.shown(d, i), role(r).0, role(r).1));
                    }
                }
                return ok(t.join("\n"));
            }
            t.push(format!("-------[CIST Global Info][Mode {}]-------", dev.stp.mode.to_uppercase()));
            t.push(format!("CIST Bridge         :{}", id_of(d)));
            t.push("Config Times        :Hello 2s MaxAge 20s FwDly 15s MaxHop 20".into());
            t.push(format!("CIST Root/ERPC      :{} / {cost}", id_of(root)));
            t.push(format!("CIST RootPortId     :{}", port.map(|p| format!("{}.{}", self.port_id(d, p).0, p + 1)).unwrap_or("0.0".into())));
            for i in 0..dev.ports {
                if let Some(r) = tree.role.get(&(d, i)) {
                    let word = match r {
                        Role::Root => "Root Port",
                        Role::Designated => "Designated Port",
                        Role::Alternate => "Alternate Port",
                    };
                    t.push(format!("----[Port{}({})][{}]----", i + 1, self.shown(d, i), role(r).1));
                    t.push(" Port Protocol       :Enabled".into());
                    t.push(format!(" Port Role           :{word}"));
                    t.push(format!(" Port Priority       :{}", self.port_id(d, i).0));
                    t.push(format!(" Port Cost(Dot1T )   :Active={}", stp_cost(dev, i)));
                    t.push(format!(" Port Edged          :Config={}", if dev.ifaces[i].edge { "enabled" } else { "default" }));
                }
            }
            return ok(t.join("\n"));
        }
        let Some(o) = &dev.ospf else { return ok("") };
        let st = self.ospf();
        let rid = st.ids.get(&d).map(|i| i.to_string()).unwrap_or("0.0.0.0".into());
        t.push(format!("\n\t OSPF Process {} with Router ID {rid}", o.process));
        let near = st.neighbors.get(&d).cloned().unwrap_or_default();
        let word = |n: &Neighbor| if self.state_word(&st, d, n) == "FULL" { "Full" } else { "2-Way" };
        match id {
            "d-ospf-brief" => {
                t.push("\t\t  Peer Statistic Information\n ----------------------------------------------------------------------------".into());
                t.push(" Area Id          Interface                        Neighbor id      State".into());
                for n in &near {
                    t.push(format!(" {:<17}{:<33}{:<17}{}", area_text(n.area), dev.ifaces[n.iface].name, n.id.to_string(), word(n)));
                }
                t.push(" ----------------------------------------------------------------------------".into());
                t.extend(self.hints(&st, d));
            }
            "d-ospf-peer" => {
                t.push("\t\t Neighbors".into());
                for n in &near {
                    let f = &dev.ifaces[n.iface];
                    t.push(format!("\n Area {} interface {}({})'s neighbors", area_text(n.area), f.ips[0].ip, f.name));
                    t.push(format!(" Router ID: {}          Address: {}", n.id, n.ip));
                    t.push(format!("   State: {}  Mode:Nbr is  {}", word(n), if n.id > st.ids[&d] { "Master" } else { "Slave" }));
                }
                t.extend(self.hints(&st, d));
            }
            "d-ospf-if" => {
                t.push("\t\t Interfaces".into());
                let mut before = None;
                for ((_, i), x) in st.active.iter().filter(|(k, _)| k.0 == d) {
                    if before != Some(*x) {
                        t.push(format!("\n Area: {}\n {:<16}{:<13}{:<8}{:<6}{:<6}", area_text(*x), "IP Address", "Type", "State", "Cost", "Pri"));
                    }
                    before = Some(*x);
                    let f = &dev.ifaces[*i];
                    let role = st.roles.get(&(d, *i)).copied().unwrap_or("P-2-P");
                    let role = if role == "DROTHER" { "DROther" } else { role };
                    t.push(format!(" {:<16}{:<13}{role:<8}{:<6}{:<6}", f.ips[0].ip.to_string(), if f.kind == PortKind::Loopback { "P2P" } else { "Broadcast" }, ospf_cost(dev, *i), f.ospf_prio.unwrap_or(1)));
                }
            }
            _ => {
                t.push("\t\t  Routing Tables\n\n Routing for Network".into());
                t.push(format!(" {:<20}{:<6}{:<12}{:<16}{}", "Destination", "Cost", "Type", "NextHop", "Interface"));
                let none = vec![];
                let all = st.routes.get(&d).unwrap_or(&none);
                let kind = |s: &str| if s == "IA" { "Inter-area" } else { "Intra-area" };
                for r in all.iter().filter(|r| r.sub != "E2") {
                    t.push(format!(" {:<20}{:<6}{:<12}{:<16}{}", r.net.to_string(), r.metric, kind(r.sub), r.via.map(|v| v.to_string()).unwrap_or_default(), ge(r.out.as_deref().unwrap_or(""))));
                }
                t.push("\n Routing for ASEs".into());
                for r in all.iter().filter(|r| r.sub == "E2") {
                    t.push(format!(" {:<20}{:<6}{:<12}{:<16}{}", r.net.to_string(), r.metric, "Type2", r.via.map(|v| v.to_string()).unwrap_or_default(), ge(r.out.as_deref().unwrap_or(""))));
                }
            }
        }
        ok(t.join("\n"))
    }
}
