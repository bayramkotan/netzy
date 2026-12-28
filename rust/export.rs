//! Configuration text for vendors whose devices are not simulated: MikroTik, Juniper, Nokia SR Linux and Aruba AOS-CX.
//! Written from the vendor-neutral device. What does not carry over is said in the notes, never left out in silence.
use crate::model::*;
use crate::net::*;
use crate::proto::{area_of, area_text, passive};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    /// Simulated as well.
    Live(Vendor),
    Mikrotik,
    Juniper,
    Nokia,
    Aruba,
}

impl Target {
    pub const ALL: [Target; 8] = [
        Target::Live(Vendor::Cisco),
        Target::Live(Vendor::Huawei),
        Target::Live(Vendor::Arista),
        Target::Live(Vendor::Comware),
        Target::Mikrotik,
        Target::Juniper,
        Target::Nokia,
        Target::Aruba,
    ];
    pub fn parse(s: &str) -> Result<Target, String> {
        if let Some(v) = Vendor::parse(s) {
            return Ok(Target::Live(v));
        }
        let s = s.to_lowercase();
        Target::ALL.into_iter().find(|t| t.name() == s).ok_or_else(|| format!("unknown vendor {s}; there are {}", Target::ALL.map(Target::name).join(", ")))
    }
    pub fn name(self) -> &'static str {
        match self {
            Target::Live(v) => v.name(),
            Target::Mikrotik => "mikrotik",
            Target::Juniper => "juniper",
            Target::Nokia => "nokia",
            Target::Aruba => "aruba",
        }
    }
    pub fn language(self) -> &'static str {
        match self {
            Target::Live(v) => v.language(),
            Target::Mikrotik => "MikroTik RouterOS 7",
            Target::Juniper => "Juniper Junos",
            Target::Nokia => "Nokia SR Linux",
            Target::Aruba => "Aruba AOS-CX",
        }
    }
    /// The usual name of the port number `i`, counted from 0.
    pub fn port(self, kind: Kind, i: usize) -> String {
        match self {
            Target::Live(v) => kind.port_name(v, i),
            Target::Mikrotik => format!("ether{}", i + 1),
            Target::Juniper => format!("ge-0/0/{i}"),
            Target::Nokia => format!("ethernet-1/{}", i + 1),
            Target::Aruba => format!("1/1/{}", i + 1),
        }
    }
}

/// An interface as the text needs it.
struct Port<'a> {
    f: &'a Iface,
    name: String,
    area: Option<u32>,
    quiet: bool,
    touched: bool,
}

/// `ports`: names to use instead of the usual ones, in the order of the ports.
pub fn export(d: &Device, to: Target, ports: &[String]) -> (Vec<String>, Vec<String>) {
    let mut notes = vec![];
    if let Target::Live(v) = to {
        let (mut n, notes) = crate::convert::convert(d, v);
        rename(&mut n, ports);
        return (crate::dialect::config(&n, true), notes);
    }
    // One reading of the many forms a switch port can have: Cisco's is the narrowest.
    let (mut n, more) = crate::convert::convert(d, Vendor::Cisco);
    notes.extend(more.into_iter().filter(|x| x.contains("hybrid")));
    let usual: Vec<String> = (0..n.ports).map(|i| ports.get(i).cloned().unwrap_or(to.port(n.kind, i))).collect();
    rename(&mut n, &usual);
    let blank = {
        let mut x = n.clone();
        x.ifaces.iter_mut().for_each(|f| f.peer = None);
        x.factory();
        x
    };
    let list: Vec<Port> = n
        .ordered()
        .into_iter()
        .map(|i| {
            let f = &n.ifaces[i];
            let plain = i < n.ports && blank.ifaces[i].shutdown == f.shutdown && blank.ifaces[i].mode == f.mode && f.ips.is_empty() && f.desc.is_empty() && f.access == 1 && !f.edge;
            Port {
                f,
                name: f.name.clone(),
                area: area_of(&n, i),
                quiet: passive(&n, i),
                touched: !(plain || matches!(f.kind, PortKind::Svi(1)) && f.ips.is_empty()),
            }
        })
        .collect();
    let lines = match to {
        Target::Mikrotik => mikrotik(&n, &list, &mut notes),
        Target::Juniper => juniper(&n, &list, &mut notes),
        Target::Nokia => nokia(&n, &list, &mut notes),
        _ => aruba(&n, &list, &mut notes),
    };
    notes.push(format!("{} devices are not simulated here: read this text before you load it", to.language()));
    (lines, notes)
}

/// Gives the ports other names, also where subinterfaces and routes mention them.
fn rename(d: &mut Device, names: &[String]) {
    for (i, new) in names.iter().enumerate().take(d.ports) {
        let old = std::mem::replace(&mut d.ifaces[i].name, new.clone());
        for f in d.ifaces.iter_mut().filter(|f| matches!(f.kind, PortKind::Sub { parent } if parent == i)) {
            f.name = f.name.replacen(&old, new, 1);
        }
        for o in d.routes.iter_mut().filter_map(|r| r.out.as_mut()) {
            if *o == old || o.starts_with(&format!("{old}.")) {
                *o = o.replacen(&old, new, 1);
            }
        }
    }
}

fn is_null(r: &Static) -> bool {
    r.out.as_deref().is_some_and(|o| o.eq_ignore_ascii_case("null0"))
}
fn no_dash(s: &str) -> String {
    s.replace(' ', "-")
}
/// A text in quotes, with what would end them made harmless.
fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$"))
}
fn trunk(f: &Iface) -> bool {
    matches!(f.mode, Mode::Trunk | Mode::Desirable)
}
/// VLANs of a trunk that exist on the device.
fn members(d: &Device, f: &Iface) -> Vec<u16> {
    d.vlans.keys().copied().filter(|v| f.allowed.has(*v)).collect()
}
fn speed_note(list: &[Port], notes: &mut Vec<String>) {
    for p in list.iter().filter(|p| p.f.speed != "auto" || p.f.duplex != "auto") {
        notes.push(format!("{}: fixed speed and duplex were left out", p.name));
    }
}

fn mikrotik(d: &Device, list: &[Port], notes: &mut Vec<String>) -> Vec<String> {
    let mut t = vec![format!("/system identity set name={}", quoted(&d.hostname))];
    let vlan_name = |v: u16| format!("vlan{v}");
    let iface = |f: &Iface| match f.kind {
        PortKind::Svi(v) => vlan_name(v),
        PortKind::Loopback => f.name.to_lowercase(),
        _ => f.name.clone(),
    };
    let named = |n: &str| list.iter().find(|p| p.name == n).map(|p| iface(p.f)).unwrap_or(n.into());
    for p in list.iter().filter(|p| p.f.kind == PortKind::Physical && p.touched) {
        let mut l = format!("/interface ethernet set [ find default-name={} ] disabled={}", p.name, if p.f.shutdown { "yes" } else { "no" });
        if !p.f.desc.is_empty() {
            l += &format!(" comment={}", quoted(&p.f.desc));
        }
        t.push(l);
    }
    for p in list.iter().filter(|p| p.f.kind == PortKind::Loopback) {
        t.push(format!("/interface bridge add name={}", iface(p.f)));
    }
    if d.kind.switches() {
        t.push(format!("/interface bridge add name=bridge1 protocol-mode={}{}", if d.stp.off == Vlans::all() { "none" } else { "rstp" }, if d.stp.prio(1) != 32768 { format!(" priority=0x{:X}", d.stp.prio(1)) } else { String::new() }));
        let ports: Vec<&Port> = list.iter().filter(|p| p.f.kind == PortKind::Physical && p.f.mode != Mode::Routed).collect();
        for p in &ports {
            let pvid = if trunk(p.f) { p.f.native } else { p.f.access };
            t.push(format!("/interface bridge port add bridge=bridge1 interface={} pvid={pvid}{}", p.name, if p.f.edge { " edge=yes" } else { "" }));
        }
        for v in d.vlans.keys() {
            let of = |tagged: bool| ports.iter().filter(|p| if trunk(p.f) { p.f.allowed.has(*v) && (p.f.native != *v) == tagged } else { p.f.access == *v && !tagged }).map(|p| p.name.clone()).collect::<Vec<_>>();
            let mut tagged = of(true);
            if list.iter().any(|p| p.f.kind == PortKind::Svi(*v) && !p.f.ips.is_empty()) {
                tagged.insert(0, "bridge1".into());
            }
            let plain = of(false);
            let mut l = "/interface bridge vlan add bridge=bridge1".to_string();
            if !tagged.is_empty() {
                l += &format!(" tagged={}", tagged.join(","));
            }
            if !plain.is_empty() {
                l += &format!(" untagged={}", plain.join(","));
            }
            let name = &d.vlans[v];
            t.push(format!("{l} vlan-ids={v}{}", if *name == crate::model::vlan_name(*v) { String::new() } else { format!(" comment={}", quoted(name)) }));
        }
    }
    for p in list {
        match p.f.kind {
            PortKind::Svi(v) if !p.f.ips.is_empty() => t.push(format!("/interface vlan add interface=bridge1 name={} vlan-id={v}", vlan_name(v))),
            PortKind::Sub { parent } => {
                if let Some((v, _)) = p.f.tag {
                    t.push(format!("/interface vlan add interface={} name={} vlan-id={v}", d.ifaces[parent].name, p.name));
                }
            }
            _ => {}
        }
    }
    for p in list {
        t.extend(p.f.ips.iter().map(|n| format!("/ip address add address={n} interface={}", iface(p.f))));
    }
    if let Some(g) = d.gateway {
        t.push(format!("/ip route add dst-address=0.0.0.0/0 gateway={g}"));
    }
    for r in &d.routes {
        let mut l = format!("/ip route add dst-address={}", r.net);
        l += &match (&r.via, &r.out) {
            _ if is_null(r) => " blackhole".to_string(),
            (Some(v), Some(o)) => format!(" gateway={v}%{}", named(o)),
            (Some(v), None) => format!(" gateway={v}"),
            (None, o) => format!(" gateway={}", named(o.as_deref().unwrap_or(""))),
        };
        if r.distance != 1 {
            l += &format!(" distance={}", r.distance);
        }
        if !r.name.is_empty() {
            l += &format!(" comment={}", quoted(&r.name));
        }
        t.push(l);
    }
    if let Some(o) = &d.ospf {
        let mut l = "/routing ospf instance add name=ospf1 version=2".to_string();
        if let Some(id) = o.id {
            l += &format!(" router-id={id}");
        }
        if let Some(always) = o.default {
            l += &format!(" originate-default={}", if always { "always" } else { "if-installed" });
        }
        let share: Vec<&str> = [(o.connected, "connected"), (o.statics, "static")].into_iter().filter(|x| x.0).map(|x| x.1).collect();
        if !share.is_empty() {
            l += &format!(" redistribute={}", share.join(","));
        }
        t.push(l);
        let mut areas: Vec<u32> = list.iter().filter_map(|p| p.area).collect();
        areas.sort();
        areas.dedup();
        for a in &areas {
            t.push(format!("/routing ospf area add name=area{a} area-id={} instance=ospf1", area_text(*a)));
        }
        for p in list {
            if let Some(a) = p.area {
                let mut l = format!("/routing ospf interface-template add interfaces={} area=area{a}", iface(p.f));
                if let Some(c) = p.f.ospf_cost {
                    l += &format!(" cost={c}");
                }
                if let Some(c) = p.f.ospf_prio {
                    l += &format!(" priority={c}");
                }
                t.push(l + if p.quiet { " passive" } else { "" });
            }
        }
    }
    if !d.banner.is_empty() {
        t.push(format!("/system note set show-at-login=yes note={}", quoted(&d.banner).replace('\n', "\\n")));
    }
    if d.kind.switches() {
        // Last: until here a mistake cannot lock anybody out.
        t.push("/interface bridge set bridge1 vlan-filtering=yes".into());
    }
    speed_note(list, notes);
    t
}

fn juniper(d: &Device, list: &[Port], notes: &mut Vec<String>) -> Vec<String> {
    let mut t = vec![format!("set system host-name {}", d.hostname)];
    let vname = |v: u16| if d.vlans.get(&v).is_none_or(|n| *n == vlan_name(v)) { format!("vlan{v}") } else { no_dash(&d.vlans[&v]) };
    let unit = |f: &Iface| match f.kind {
        PortKind::Svi(v) => format!("irb.{v}"),
        PortKind::Loopback => format!("lo0.{}", f.name.trim_start_matches(|c: char| !c.is_ascii_digit())),
        PortKind::Sub { .. } => f.name.clone(),
        PortKind::Physical => format!("{}.0", f.name),
    };
    let set = |f: &Iface| {
        let u = unit(f);
        let (i, n) = u.rsplit_once('.').unwrap_or((&u, "0"));
        format!("set interfaces {i} unit {n}")
    };
    for v in d.vlans.keys().filter(|v| **v != 1) {
        t.push(format!("set vlans {} vlan-id {v}", vname(*v)));
    }
    for p in list {
        let f = p.f;
        match f.kind {
            PortKind::Physical => {
                if !p.touched {
                    continue;
                }
                if !f.desc.is_empty() {
                    t.push(format!("set interfaces {} description {}", p.name, quoted(&f.desc)));
                }
                if f.shutdown {
                    t.push(format!("set interfaces {} disable", p.name));
                }
                if list.iter().any(|s| matches!(s.f.kind, PortKind::Sub { parent } if d.ifaces[parent].name == p.name)) {
                    t.push(format!("set interfaces {} vlan-tagging", p.name));
                }
                if f.mode != Mode::Routed && d.kind.switches() {
                    let base = format!("{} family ethernet-switching", set(f));
                    if trunk(f) {
                        t.push(format!("{base} interface-mode trunk"));
                        if f.allowed == Vlans::all() {
                            t.push(format!("{base} vlan members all"));
                        } else {
                            t.extend(members(d, f).into_iter().filter(|v| *v != 1).map(|v| format!("{base} vlan members {}", vname(v))));
                        }
                        if f.native != 1 {
                            t.push(format!("set interfaces {} native-vlan-id {}", p.name, f.native));
                        }
                    } else {
                        t.push(format!("{base} interface-mode access"));
                        if f.access != 1 {
                            t.push(format!("{base} vlan members {}", vname(f.access)));
                        }
                    }
                }
            }
            PortKind::Svi(v) if !f.ips.is_empty() => t.push(format!("set vlans {} l3-interface irb.{v}", if v == 1 { "default".into() } else { vname(v) })),
            PortKind::Sub { .. } => {
                if let Some((v, _)) = f.tag {
                    t.push(format!("{} vlan-id {v}", set(f)));
                }
            }
            _ => {}
        }
        t.extend(f.ips.iter().map(|n| format!("{} family inet address {n}", set(f))));
    }
    if let Some(g) = d.gateway {
        t.push(format!("set routing-options static route 0.0.0.0/0 next-hop {g}"));
    }
    for r in &d.routes {
        let head = format!("set routing-options static route {}", r.net);
        // Several ways to the same network: the ones with a distance of their own are qualified.
        match (&r.via, is_null(r)) {
            (_, true) => t.push(format!("{head} discard")),
            (Some(v), _) if r.distance == 1 => t.push(format!("{head} next-hop {v}")),
            (Some(v), _) => t.push(format!("{head} qualified-next-hop {v} preference {}", r.distance)),
            (None, _) => t.push(format!("{head} next-hop {}.0", r.out.as_deref().unwrap_or(""))),
        }
    }
    if let Some(o) = &d.ospf {
        if let Some(id) = o.id {
            t.push(format!("set routing-options router-id {id}"));
        }
        for p in list {
            let Some(a) = p.area else { continue };
            let head = format!("set protocols ospf area {} interface {}", area_text(a), unit(p.f));
            t.push(head.clone());
            if p.quiet {
                t.push(format!("{head} passive"));
            }
            if let Some(c) = p.f.ospf_cost {
                t.push(format!("{head} metric {c}"));
            }
            if let Some(c) = p.f.ospf_prio {
                t.push(format!("{head} priority {c}"));
            }
        }
        for (on, name, from) in [(o.statics, "static", "protocol static"), (o.connected, "connected", "protocol direct"), (o.default.is_some(), "default", "route-filter 0.0.0.0/0 exact")] {
            if on {
                t.push(format!("set policy-options policy-statement ospf-{name} term 1 from {from}"));
                t.push(format!("set policy-options policy-statement ospf-{name} term 1 then accept"));
                t.push(format!("set protocols ospf export ospf-{name}"));
            }
        }
        if o.default == Some(true) {
            notes.push("OSPF: Junos announces the default route only while the device has one itself".into());
        }
    }
    if d.kind.switches() {
        if d.stp.off == Vlans::all() {
            t.push("delete protocols rstp".into());
        } else {
            if d.stp.prio(1) != 32768 {
                t.push(format!("set protocols rstp bridge-priority {}", if d.stp.prio(1) == 0 { "0".into() } else { format!("{}k", d.stp.prio(1) / 1024) }));
            }
            for p in list.iter().filter(|p| p.f.kind == PortKind::Physical && p.f.mode != Mode::Routed) {
                t.push(format!("set protocols rstp interface {}{}", p.name, if p.f.edge { " edge" } else { "" }));
            }
        }
    }
    if !d.banner.is_empty() {
        t.push(format!("set system login message {}", quoted(&d.banner).replace('\n', "\\n")));
    }
    speed_note(list, notes);
    t
}

fn nokia(d: &Device, list: &[Port], notes: &mut Vec<String>) -> Vec<String> {
    let mut t = vec![format!("set / system name host-name {}", d.hostname)];
    let unit = |f: &Iface| match f.kind {
        PortKind::Svi(v) => format!("irb0.{v}"),
        PortKind::Loopback => format!("lo{}.0", f.name.trim_start_matches(|c: char| !c.is_ascii_digit())),
        PortKind::Sub { .. } => f.name.clone(),
        PortKind::Physical => format!("{}.0", f.name),
    };
    let set = |u: &str| {
        let (i, n) = u.rsplit_once('.').unwrap_or((u, "0"));
        format!("set / interface {i} subinterface {n}")
    };
    let mut routed: Vec<String> = vec![];
    let mut bridged: Vec<(u16, String)> = vec![];
    for p in list {
        let f = p.f;
        if f.kind == PortKind::Physical {
            if !p.touched {
                continue;
            }
            t.push(format!("set / interface {} admin-state {}", p.name, if f.shutdown { "disable" } else { "enable" }));
            if !f.desc.is_empty() {
                t.push(format!("set / interface {} description {}", p.name, quoted(&f.desc)));
            }
            if f.mode != Mode::Routed && d.kind.switches() {
                t.push(format!("set / interface {} vlan-tagging true", p.name));
                let vlans = if trunk(f) { members(d, f) } else { vec![f.access] };
                for v in vlans {
                    let u = format!("{}.{v}", p.name);
                    let plain = !trunk(f) || v == f.native;
                    t.push(format!("{} type bridged", set(&u)));
                    t.push(format!("{} vlan encap {}", set(&u), if plain { "untagged".into() } else { format!("single-tagged vlan-id {v}") }));
                    bridged.push((v, u));
                }
                continue;
            }
            if list.iter().any(|s| matches!(s.f.kind, PortKind::Sub { parent } if d.ifaces[parent].name == p.name)) {
                t.push(format!("set / interface {} vlan-tagging true", p.name));
            }
        }
        if f.ips.is_empty() {
            continue;
        }
        let u = unit(f);
        if let Some((v, native)) = f.tag {
            t.push(format!("{} vlan encap {}", set(&u), if native { "untagged".into() } else { format!("single-tagged vlan-id {v}") }));
        }
        if let PortKind::Svi(v) = f.kind {
            bridged.push((v, u.clone()));
        }
        t.push(format!("{} ipv4 admin-state enable", set(&u)));
        t.extend(f.ips.iter().map(|n| format!("{} ipv4 address {n}", set(&u))));
        routed.push(u);
    }
    for v in d.vlans.keys().filter(|v| bridged.iter().any(|b| b.0 == **v)) {
        t.push(format!("set / network-instance vlan{v} type mac-vrf"));
        if d.vlans[v] != vlan_name(*v) {
            t.push(format!("set / network-instance vlan{v} description {}", quoted(&d.vlans[v])));
        }
        t.extend(bridged.iter().filter(|b| b.0 == *v).map(|b| format!("set / network-instance vlan{v} interface {}", b.1)));
    }
    let main = "set / network-instance default";
    t.push(format!("{main} type default"));
    t.push(format!("{main} admin-state enable"));
    t.extend(routed.iter().map(|u| format!("{main} interface {u}")));
    let mut routes = d.routes.clone();
    if let Some(g) = d.gateway {
        routes.push(Static { net: Net::new(Ip::UNSPECIFIED, 0), via: Some(g), out: None, distance: 1, name: String::new() });
    }
    for (k, r) in routes.iter().enumerate() {
        let g = format!("route{}", k + 1);
        match (r.via, is_null(r)) {
            (_, true) => t.push(format!("{main} next-hop-groups group {g} blackhole")),
            (Some(v), _) => t.push(format!("{main} next-hop-groups group {g} nexthop 1 ip-address {v}")),
            _ => {
                notes.push(format!("route to {} names only an interface; {} also needs the next hop address on Ethernet", r.net, Target::Nokia.language()));
                continue;
            }
        }
        if routes[..k].iter().any(|x| x.net == r.net) {
            notes.push(format!("route to {}: SR Linux keeps one static route for a network, the one over {} is a second", r.net, r.via.map(|v| v.to_string()).unwrap_or_default()));
            continue;
        }
        t.push(format!("{main} static-routes route {} next-hop-group {g}{}", r.net, if r.distance != 1 { format!(" preference {}", r.distance) } else { String::new() }));
    }
    if let Some(o) = &d.ospf {
        let head = format!("{main} protocols ospf instance main");
        t.push(format!("{head} version ospf-v2"));
        t.push(format!("{head} admin-state enable"));
        if let Some(id) = o.id {
            t.push(format!("{head} router-id {id}"));
        }
        for p in list {
            let Some(a) = p.area else { continue };
            let l = format!("{head} area {} interface {}", area_text(a), unit(p.f));
            t.push(l.clone());
            if p.quiet {
                t.push(format!("{l} passive true"));
            }
            if let Some(c) = p.f.ospf_cost {
                t.push(format!("{l} metric {c}"));
            }
            if let Some(c) = p.f.ospf_prio {
                t.push(format!("{l} priority {c}"));
            }
        }
        if o.statics || o.connected || o.default.is_some() {
            notes.push("OSPF: announcing routes of another origin needs an export policy in SR Linux, it was left out".into());
        }
    }
    if d.kind.switches() && d.stp.prio(1) != 32768 {
        notes.push("spanning tree was left out: SR Linux is meant for networks without rings in layer 2".into());
    }
    if !d.banner.is_empty() {
        t.push(format!("set / system banner login-banner {}", quoted(&d.banner).replace('\n', "\\n")));
    }
    speed_note(list, notes);
    t
}

fn aruba(d: &Device, list: &[Port], notes: &mut Vec<String>) -> Vec<String> {
    let mut t = vec![format!("hostname {}", d.hostname)];
    if !d.banner.is_empty() {
        t.push("banner motd ^".into());
        t.extend(d.banner.split('\n').map(String::from));
        t.push("^".into());
    }
    if d.kind.switches() {
        for (v, n) in d.vlans.iter().filter(|v| *v.0 != 1) {
            t.push(format!("vlan {v}"));
            if *n != vlan_name(*v) {
                t.push(format!("    name {n}"));
            }
        }
        if d.stp.off == Vlans::all() {
            t.push("no spanning-tree".into());
        } else {
            t.push("spanning-tree".into());
            if d.stp.prio(1) != 32768 {
                t.push(format!("spanning-tree priority {}", d.stp.prio(1) / 4096));
            }
        }
    }
    let process = d.ospf.as_ref().map(|o| o.process).unwrap_or(1);
    // The process has to be there before an interface can join it.
    if let Some(o) = &d.ospf {
        t.push(format!("router ospf {process}"));
        if let Some(id) = o.id {
            t.push(format!("    router-id {id}"));
        }
        if o.connected {
            t.push("    redistribute connected".into());
        }
        if o.statics {
            t.push("    redistribute static".into());
        }
        if let Some(always) = o.default {
            t.push(format!("    default-information originate{}", if always { " always" } else { "" }));
        }
        let mut areas: Vec<u32> = list.iter().filter_map(|p| p.area).collect();
        areas.sort();
        areas.dedup();
        t.extend(areas.iter().map(|a| format!("    area {}", area_text(*a))));
    }
    for p in list.iter().filter(|p| p.touched) {
        let f = p.f;
        t.push(match f.kind {
            PortKind::Svi(v) => format!("interface vlan {v}"),
            PortKind::Loopback => format!("interface loopback {}", f.name.trim_start_matches(|c: char| !c.is_ascii_digit())),
            _ => format!("interface {}", p.name),
        });
        let mut own = vec![];
        if !f.desc.is_empty() {
            own.push(format!("description {}", f.desc));
        }
        if f.kind != PortKind::Loopback {
            own.push(if f.shutdown { "shutdown" } else { "no shutdown" }.into());
        }
        if f.kind == PortKind::Physical && f.mode != Mode::Routed && d.kind.switches() {
            own.push("no routing".into());
            if trunk(f) {
                own.push(format!("vlan trunk native {}", f.native));
                own.push(format!("vlan trunk allowed {}", if f.allowed == Vlans::all() { "all".into() } else { f.allowed.to_string() }));
            } else {
                own.push(format!("vlan access {}", f.access));
            }
            if f.edge {
                own.push("spanning-tree port-type admin-edge".into());
            }
        } else if f.kind == PortKind::Physical && d.kind == Kind::L3Switch {
            own.push("routing".into());
        }
        if let Some((v, _)) = f.tag {
            own.push(format!("encapsulation dot1q {v}"));
        }
        own.extend(f.ips.iter().enumerate().map(|(k, n)| format!("ip address {n}{}", if k > 0 { " secondary" } else { "" })));
        if let Some(a) = p.area {
            own.push(format!("ip ospf {process} area {}", area_text(a)));
            if f.kind != PortKind::Loopback {
                own.push(if p.quiet { "ip ospf passive" } else { "no ip ospf passive" }.into());
            }
        }
        if let Some(c) = f.ospf_cost {
            own.push(format!("ip ospf cost {c}"));
        }
        if let Some(c) = f.ospf_prio {
            own.push(format!("ip ospf priority {c}"));
        }
        t.extend(own.into_iter().map(|l| format!("    {l}")));
    }
    if let Some(g) = d.gateway {
        t.push(format!("ip route 0.0.0.0/0 {g}"));
    }
    for r in &d.routes {
        let to = if is_null(r) { "nullroute".into() } else { r.via.map(|v| v.to_string()).or(r.out.clone()).unwrap_or_default() };
        t.push(format!("ip route {} {to}{}", r.net, if r.distance != 1 { format!(" distance {}", r.distance) } else { String::new() }));
    }
    speed_note(list, notes);
    t
}
