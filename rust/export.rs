//! Writes configurations of MikroTik, Juniper, Nokia SR Linux and Aruba AOS-CX from the neutral device.
//! What does not carry over is said in the notes, never left out in silence.
use crate::model::*;
use crate::net::*;
use crate::proto::{area_of, area_text, passive};

/// An interface as the text needs it.
struct Port<'a> {
    f: &'a Iface,
    name: String,
    area: Option<u32>,
    quiet: bool,
    touched: bool,
}

/// The configuration of `d` in the language of `to`. `ports`: names to use instead of the usual ones, in the order of the ports.
pub fn export(d: &Device, to: Vendor, ports: &[String]) -> (Vec<String>, Vec<String>) {
    let (mut n, notes) = crate::convert::convert(d, to);
    if !ports.is_empty() {
        if to.written() {
            n.names = (0..n.ports).map(|i| ports.get(i).cloned().unwrap_or(n.ifaces[i].name.clone())).collect();
            rename(&mut n, ports);
            return (loading(to, crate::dialect::tidy(to, write(&n, true).0)), notes);
        }
        rename(&mut n, ports);
    }
    (loading(to, crate::dialect::config(&n, true)), notes)
}

/// In the order for a device that already runs. MikroTik starts to look at VLANs last: before all ports are said,
/// it would cut off whoever is typing.
pub(crate) fn loading(to: Vendor, mut lines: Vec<String>) -> Vec<String> {
    let on = " vlan-filtering=yes";
    if to == Vendor::Mikrotik {
        for l in lines.iter_mut().filter(|l| l.starts_with("/interface bridge add ") && l.contains(on)) {
            let name = l.split("name=").nth(1).and_then(|x| x.split(' ').next()).unwrap_or("bridge1").to_string();
            *l = l.replace(on, "");
            lines.push(format!("/interface bridge set {name}{on}"));
            break;
        }
    }
    lines
}

/// The text of a device whose vendor is Aruba, Juniper, MikroTik or Nokia. `compact`: without the ports nobody touched.
pub(crate) fn write(n: &Device, compact: bool) -> (Vec<String>, Vec<String>) {
    let mut notes = vec![];
    let blank = if n.vendor.written() {
        n.bare()
    } else {
        let mut x = n.clone();
        x.factory();
        x
    };
    let list: Vec<Port> = n
        .ordered()
        .into_iter()
        .map(|i| {
            let f = &n.ifaces[i];
            let plain = i < n.ports
                && blank.ifaces[i].shutdown == f.shutdown
                && blank.ifaces[i].mode == f.mode
                && f.ips.is_empty()
                && f.desc.is_empty()
                && f.access == 1
                && !f.edge
                && !n.ifaces.iter().any(|s| s.kind == PortKind::Sub { parent: i })
                && (&f.acl_in, &f.acl_out) == (&None, &None)
                && !f.serve
                && f.bundle.is_none()
                && f.six == Default::default()
                && f.gates.is_empty()
                && f.relay.is_empty()
                && (f.stp_cost, f.stp_prio, f.ospf_cost, f.ospf_prio, f.ospf_area) == (None, None, None, None, None)
                && f.igp.is_empty();
            Port { f, name: f.name.clone(), area: area_of(n, i), quiet: passive(n, i), touched: !compact || !(plain || matches!(f.kind, PortKind::Svi(1)) && f.ips.is_empty() && f.six == Default::default()) }
        })
        .collect();
    let lines = match n.vendor {
        Vendor::Mikrotik => mikrotik(n, &list, &mut notes),
        Vendor::Fortinet => crate::forti::write(n, &mut notes),
        Vendor::Juniper => juniper(n, &list, &mut notes),
        Vendor::Nokia => nokia(n, &list, &mut notes),
        _ => aruba(n, &list, &mut notes),
    };
    (lines, notes)
}

/// The number in the name of a loopback or subinterface: lo0.5, loopback5, ether1.20.
pub(crate) fn number(name: &str) -> Option<u32> {
    let t = name.rsplit('.').next().unwrap_or(name);
    t.trim_start_matches(|c: char| !c.is_ascii_digit()).parse().ok()
}

/// Gives the ports other names, also where subinterfaces and routes mention them.
pub(crate) fn rename(d: &mut Device, names: &[String]) {
    for (i, new) in names.iter().enumerate().take(d.ports) {
        let old = std::mem::replace(&mut d.ifaces[i].name, new.clone());
        for f in d.ifaces.iter_mut().filter(|f| matches!(f.kind, PortKind::Sub { parent } if parent == i)) {
            f.name = f.name.replacen(&old, new, 1);
        }
        for o in d.routes.iter_mut().filter_map(|r| r.out.as_mut()).chain(d.routes6.iter_mut().filter_map(|r| r.out.as_mut())).chain(d.nat.iter_mut().map(|r| &mut r.out)).chain(d.policies.values_mut().flatten().map(|m| &mut m.out)) {
            if *o == old || o.starts_with(&format!("{old}.")) {
                *o = o.replacen(&old, new, 1);
            }
        }
    }
}

fn is_null(r: &Static) -> bool {
    r.out.as_deref().is_some_and(|o| Vendor::ALL.iter().any(|v| v.null() == o))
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

fn ros_proto(p: crate::acl::Proto) -> &'static str {
    if p == crate::acl::Proto::Esp { "ipsec-esp" } else { p.name() }
}

/// A port of a switch that speaks for itself: no member of a bundle, and the bundle too.
fn switched(f: &Iface) -> bool {
    f.mode != Mode::Routed && (f.kind == PortKind::Physical && f.bundle.is_none() || matches!(f.kind, PortKind::Lag(_)))
}

fn mikrotik(d: &Device, list: &[Port], notes: &mut Vec<String>) -> Vec<String> {
    let mut t = vec![format!("/system identity set name={}", quoted(&d.hostname))];
    let iface = |f: &Iface| f.name.clone();
    let more = |f: &Iface| format!("{}{}", if f.shutdown { " disabled=yes" } else { "" }, if f.desc.is_empty() { String::new() } else { format!(" comment={}", quoted(&f.desc)) });
    let named = |n: &str| list.iter().find(|p| p.name == n).map(|p| iface(p.f)).unwrap_or(n.into());
    for p in list.iter().filter(|p| p.f.kind == PortKind::Physical && p.touched) {
        // Ports are on from the start; only what differs is said.
        if !more(p.f).is_empty() {
            t.push(format!("/interface ethernet set [ find default-name={} ]{}", p.name, more(p.f)));
        }
    }
    for p in list.iter().filter(|p| p.f.kind == PortKind::Loopback) {
        t.push(format!("/interface bridge add name={}{}", iface(p.f), more(p.f)));
    }
    for p in list {
        let (PortKind::Lag(n), Some((_, how))) = (p.f.kind, p.f.bundle.or(Some((0, crate::lag::Bond::On)))) else { continue };
        let slaves: Vec<String> = d.lag_members(n).into_iter().map(|i| d.ifaces[i].name.clone()).collect();
        t.push(format!("/interface bonding add name={} slaves={} mode={} transmit-hash-policy=layer-2-and-3{}", p.name, slaves.join(","), if how == crate::lag::Bond::On { "balance-xor" } else { "802.3ad" }, more(p.f)));
    }
    if d.kind.switches() {
        t.push(format!("/interface bridge add name=bridge1 protocol-mode={}{}", if d.stp.off == Vlans::all() { "none" } else if matches!(d.stp.mode, "stp" | "mstp") { d.stp.mode } else { "rstp" }, if d.stp.prio(1) != 32768 { format!(" priority=0x{:X}", d.stp.prio(1)) } else { String::new() }));
        let ports: Vec<&Port> = list.iter().filter(|p| switched(p.f)).collect();
        for p in &ports {
            let pvid = if trunk(p.f) { p.f.native } else { p.f.access };
            t.push(format!("/interface bridge port add bridge=bridge1 interface={}{}{}{}{}{}", p.name, if pvid != 1 { format!(" pvid={pvid}") } else { String::new() }, if p.f.edge { " edge=yes" } else { "" }, p.f.stp_cost.map(|c| format!(" path-cost={c}")).unwrap_or_default(), p.f.stp_prio.map(|c| format!(" priority=0x{c:X}")).unwrap_or_default(), if trunk(p.f) && !p.f.allowed.has(p.f.native) { " frame-types=admit-only-vlan-tagged" } else { "" }));
        }
        for v in d.vlans.keys() {
            let of = |tagged: bool| ports.iter().filter(|p| if trunk(p.f) { p.f.allowed.has(*v) && (p.f.native != *v) == tagged } else { p.f.access == *v && !tagged }).map(|p| p.name.clone()).collect::<Vec<_>>();
            let mut tagged = of(true);
            if list.iter().any(|p| p.f.kind == PortKind::Svi(*v) && p.f.numbered()) {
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
            PortKind::Svi(v) if p.f.numbered() => t.push(format!("/interface vlan add interface=bridge1 name={} vlan-id={v}{}", p.name, more(p.f))),
            PortKind::Sub { parent } => {
                if let Some((v, _)) = p.f.tag {
                    t.push(format!("/interface vlan add interface={} name={} vlan-id={v}{}", d.ifaces[parent].name, p.name, more(p.f)));
                }
            }
            _ => {}
        }
    }
    t.extend(crate::tunnel::ros_write(d, &quoted, notes));
    for p in list {
        t.extend(p.f.ips.iter().map(|n| format!("/ip address add address={n} interface={}", iface(p.f))));
        t.extend(p.f.six.nets.iter().map(|n| format!("/ipv6 address add address={n} interface={}{}", iface(p.f), if p.f.six.ra == Some(false) { " advertise=no" } else { "" })));
    }
    for r in &d.routes6 {
        let to = match (r.via, r.out.as_deref()) {
            (_, Some(o)) if Vendor::ALL.iter().any(|v| v.null() == o) => " blackhole".to_string(),
            (Some(v), Some(o)) => format!(" gateway={v}%{}", named(o)),
            (Some(v), None) => format!(" gateway={v}"),
            (None, o) => format!(" gateway={}", named(o.unwrap_or(""))),
        };
        t.push(format!("/ipv6 route add dst-address={}{to}{}", r.net, if r.distance != 1 { format!(" distance={}", r.distance) } else { String::new() }));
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
        if r.distance != d.vendor.static_distance() {
            l += &format!(" distance={}", r.distance);
        }
        if !r.name.is_empty() {
            l += &format!(" comment={}", quoted(&r.name));
        }
        t.push(l);
    }
    if let Some(o) = &d.ospf6 {
        let share: Vec<&str> = [(o.connected, "connected"), (o.statics, "static")].into_iter().filter(|x| x.0).map(|x| x.1).collect();
        t.push(format!(
            "/routing ospf instance add name=ospf-six version=3{}{}{}",
            o.id.map(|i| format!(" router-id={i}")).unwrap_or_default(),
            o.default.map(|a| format!(" originate-default={}", if a { "always" } else { "if-installed" })).unwrap_or_default(),
            if share.is_empty() { String::new() } else { format!(" redistribute={}", share.join(",")) }
        ));
        let mut areas: Vec<u32> = list.iter().filter_map(|p| p.f.six.area).collect();
        areas.sort();
        areas.dedup();
        t.extend(areas.iter().map(|a| format!("/routing ospf area add name=six{a} area-id={} instance=ospf-six", area_text(*a))));
        for p in list {
            if let Some(a) = p.f.six.area {
                t.push(format!("/routing ospf interface-template add interfaces={} area=six{a}{}{}", iface(p.f), p.f.six.cost.map(|c| format!(" cost={c}")).unwrap_or_default(), if p.f.six.quiet { " passive" } else { "" }));
            }
        }
    }
    if let Some(o) = &d.ospf {
        let mut l = "/routing ospf instance add name=ospf1 version=2".to_string();
        if let Some(id) = o.id {
            l += &format!(" router-id={id}");
        }
        if let Some(always) = o.default {
            l += &format!(" originate-default={}", if always { "always" } else { "if-installed" });
        }
        let share: Vec<&str> = [(o.connected, "connected"), (o.statics, "static")].into_iter().filter(|x| x.0).map(|x| x.1).chain(o.share.iter().map(|s| s.name())).collect();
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
    crate::igp::ros_write(d, &iface, &mut t);
    for p in list.iter().filter(|p| !p.f.ips.is_empty()) {
        for (way, a) in [("in", &p.f.acl_in), ("out", &p.f.acl_out)] {
            let Some((name, a)) = a.as_ref().and_then(|a| d.acls.get_key_value(a)) else { continue };
            for r in &a.rules {
                let mut l = format!("/ip firewall filter add chain=forward {way}-interface={}", iface(p.f));
                if r.src.len > 0 {
                    l += &format!(" src-address={}", r.src);
                }
                if r.dst.len > 0 {
                    l += &format!(" dst-address={}", r.dst);
                }
                if r.proto != crate::acl::Proto::Any {
                    l += &format!(" protocol={}", ros_proto(r.proto));
                }
                l += &r.sport.map(|p| format!(" src-port={}", crate::acl::ports_text(p))).unwrap_or_default();
                l += &r.dport.map(|p| format!(" dst-port={}", crate::acl::ports_text(p))).unwrap_or_default();
                t.push(format!("{l} action={}{} comment={name}", if r.permit { "accept" } else { "drop" }, if r.log { " log=yes" } else { "" }));
            }
        }
    }
    crate::fence::ros(d, &|f| iface(f), &mut t);
    for (k, p) in list.iter().enumerate().filter(|p| !p.1.f.relay.is_empty() && !p.1.f.ips.is_empty()) {
        let to = p.f.relay.iter().map(|s| s.to_string()).collect::<Vec<_>>().join(",");
        t.push(format!("/ip dhcp-relay add name=relay{} interface={} dhcp-server={to} local-address={} disabled=no", k + 1, iface(p.f), p.f.ips[0].ip));
    }
    // What is asked from far away belongs to the first interface that serves.
    let mut far = false;
    for (name, p) in &d.pools {
        let r = p.ranges.iter().map(|(a, b)| format!("{a}-{b}")).collect::<Vec<_>>().join(",");
        t.push(format!("/ip pool add name={} ranges={r}", quoted(name)));
        if let Some(n) = p.net {
            let mut l = format!("/ip dhcp-server network add address={n}");
            l += &p.gateway.map(|g| format!(" gateway={g}")).unwrap_or_default();
            if !p.dns.is_empty() {
                l += &format!(" dns-server={}", p.dns.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","));
            }
            t.push(l);
            let near = |f: &Iface| f.ips.first().is_some_and(|x| n.contains(x.ip));
            let to = list.iter().find(|q| near(q.f)).or(list.iter().find(|q| q.f.serve && !d.pools.values().any(|p| p.net.is_some_and(|n| q.f.ips.first().is_some_and(|x| n.contains(x.ip))))));
            match to {
                Some(q) if near(q.f) => t.push(format!("/ip dhcp-server add name={} interface={} address-pool={}{}", quoted(name), iface(q.f), quoted(name), if d.dhcp_on && q.f.serve { " disabled=no" } else { " disabled=yes" })),
                Some(q) => {
                    far = true;
                    // The relay is told apart by its address.
                    let relay = p.gateway.unwrap_or(Ip::UNSPECIFIED);
                    t.push(format!("/ip dhcp-server add name={} interface={} address-pool={} relay={relay} disabled=no", quoted(name), iface(q.f), quoted(name)));
                }
                None => {}
            }
        }
    }
    if far {
        notes.push("DHCP: RouterOS needs the address of the relay for each server; the gateway of the network was taken".into());
    }
    for x in &d.doors {
        let at = d.door_iface(x).map(|i| iface(&d.ifaces[i])).unwrap_or_default();
        let from = x.outside.map(|o| format!("dst-address={o}")).unwrap_or(format!("in-interface={at}"));
        match x.proto {
            Some(p) => t.push(format!("/ip firewall nat add chain=dstnat {from} protocol={} dst-port={} action=dst-nat to-addresses={} to-ports={}", p.name(), x.oport, x.inside, x.iport)),
            None => {
                t.push(format!("/ip firewall nat add chain=dstnat {from} action=dst-nat to-addresses={}", x.inside));
                t.extend(x.outside.map(|o| format!("/ip firewall nat add chain=srcnat src-address={} out-interface={at} action=src-nat to-addresses={o}", x.inside)));
            }
        }
    }
    for r in &d.nat {
        for x in d.acls.get(&r.list).map(|a| a.rules.as_slice()).unwrap_or(&[]) {
            let mut l = format!("/ip firewall nat add chain=srcnat out-interface={}", named(&r.out));
            if x.src.len > 0 {
                l += &format!(" src-address={}", x.src);
            }
            if x.dst.len > 0 {
                l += &format!(" dst-address={}", x.dst);
            }
            if x.proto != crate::acl::Proto::Any {
                l += &format!(" protocol={}", ros_proto(x.proto));
            }
            l += &x.dport.map(|p| format!(" dst-port={}", crate::acl::ports_text(p))).unwrap_or_default();
            t.push(format!("{l} action={} comment={}", if x.permit { "masquerade" } else { "accept" }, r.list));
        }
    }
    crate::peers::ros(d, &mut t, notes);
    if !d.banner.is_empty() {
        t.push(format!("/system note set show-at-login=yes note={}", quoted(&d.banner).replace('\n', "\\n")));
    }
    // A bridge that treats all frames alike needs no filtering.
    if d.kind.switches() && (d.vlans.len() > 1 || list.iter().any(|p| matches!(p.f.kind, PortKind::Svi(_)) && !p.f.ips.is_empty() || switched(p.f) && trunk(p.f))) {
        // Last: until here a mistake cannot lock anybody out.
        t.push("/interface bridge set bridge1 vlan-filtering=yes".into());
    }
    speed_note(list, notes);
    t
}

fn juniper(d: &Device, list: &[Port], notes: &mut Vec<String>) -> Vec<String> {
    let mut t = vec![format!("set system host-name {}", d.hostname)];
    let vname = |v: u16| if v == 1 { "default".into() } else if d.vlans.get(&v).is_none_or(|n| *n == vlan_name(v)) { format!("vlan{v}") } else { no_dash(&d.vlans[&v]) };
    let unit = |f: &Iface| match f.kind {
        PortKind::Svi(v) => format!("irb.{v}"),
        PortKind::Loopback => format!("lo0.{}", number(&f.name).unwrap_or(0)),
        PortKind::Sub { .. } | PortKind::Tunnel(_) => f.name.clone(),
        PortKind::Physical | PortKind::Lag(_) => format!("{}.0", f.name),
    };
    let set = |f: &Iface| {
        let u = unit(f);
        let (i, n) = u.rsplit_once('.').unwrap_or((&u, "0"));
        format!("set interfaces {i} unit {n}")
    };
    if let Some(n) = d.ifaces.iter().filter_map(|f| if let PortKind::Lag(n) = f.kind { Some(n) } else { None }).max() {
        t.push(format!("set chassis aggregated-devices ethernet device-count {}", n + 1));
    }
    for v in d.vlans.keys().filter(|v| **v != 1) {
        t.push(format!("set vlans {} vlan-id {v}", vname(*v)));
    }
    for p in list {
        let f = p.f;
        match f.kind {
            PortKind::Physical | PortKind::Lag(_) => {
                if !p.touched {
                    continue;
                }
                if let (PortKind::Lag(_), Some((_, how))) = (f.kind, f.bundle) {
                    if how != crate::lag::Bond::On {
                        t.push(format!("set interfaces {} aggregated-ether-options lacp {}", p.name, how.name()));
                    }
                }
                if !f.desc.is_empty() {
                    t.push(format!("set interfaces {} description {}", p.name, quoted(&f.desc)));
                }
                if f.shutdown {
                    t.push(format!("set interfaces {} disable", p.name));
                }
                if let (PortKind::Physical, Some((n, _))) = (f.kind, f.bundle) {
                    t.push(format!("set interfaces {} ether-options 802.3ad ae{n}", p.name));
                    continue;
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
                            t.extend(members(d, f).into_iter().map(|v| format!("{base} vlan members {}", vname(v))));
                        }
                        // Without this word frames without a tag are not taken at all.
                        if f.allowed.has(f.native) {
                            t.push(format!("set interfaces {} native-vlan-id {}", p.name, f.native));
                        }
                    } else {
                        t.push(base.clone());
                        if f.access != 1 {
                            t.push(format!("{base} vlan members {}", vname(f.access)));
                        }
                    }
                }
            }
            PortKind::Svi(v) if f.numbered() => t.push(format!("set vlans {} l3-interface irb.{v}", vname(v))),
            PortKind::Sub { .. } => {
                if let Some((v, _)) = f.tag {
                    t.push(format!("{} vlan-id {v}", set(f)));
                }
            }
            _ => {}
        }
        if let Some(x) = f.tunnel.as_ref().filter(|x| x.gre != Some(false)) {
            let from = match &x.from {
                Some(crate::tunnel::From::Ip(i)) => Some(*i),
                Some(crate::tunnel::From::Port(p)) => d.iface(p).and_then(|i| d.ifaces[i].ips.first()).map(|n| n.ip),
                None => None,
            };
            t.extend(from.map(|i| format!("{} tunnel source {i}", set(f))));
            t.extend(x.to.map(|i| format!("{} tunnel destination {i}", set(f))));
        }
        if !matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) && !(!f.numbered() && f.tunnel.is_none() && f.kind != PortKind::Loopback && f.tag.is_none()) {
            if !f.desc.is_empty() {
                t.push(format!("{} description {}", set(f), quoted(&f.desc)));
            }
            if f.shutdown {
                t.push(format!("{} disable", set(f)));
            }
        }
        t.extend(f.ips.iter().map(|n| format!("{} family inet address {n}", set(f))));
        t.extend(f.six.nets.iter().map(|n| format!("{} family inet6 address {n}", set(f))));
    }
    for f in list.iter().map(|p| p.f).filter(|f| f.six.ra == Some(true)) {
        t.extend(f.six.nets.iter().map(|n| format!("set protocols router-advertisement interface {} prefix {}", unit(f), n.network())));
    }
    if let Some(g) = d.gateway {
        t.push(format!("set routing-options static route 0.0.0.0/0 next-hop {g}"));
    }
    for r in &d.routes {
        let head = format!("set routing-options static route {}", r.net);
        // Several ways to the same network: the ones with a distance of their own are qualified.
        match (&r.via, is_null(r)) {
            (_, true) => t.push(format!("{head} discard")),
            (Some(v), _) if r.distance == d.vendor.static_distance() => t.push(format!("{head} next-hop {v}")),
            (Some(v), _) => t.push(format!("{head} qualified-next-hop {v} preference {}", r.distance)),
            (None, _) => t.push(format!("{head} next-hop {}.0", r.out.as_deref().unwrap_or(""))),
        }
    }
    for r in &d.routes6 {
        let head = format!("set routing-options rib inet6.0 static route {}", r.net);
        let null = r.out.as_deref().is_some_and(|o| Vendor::ALL.iter().any(|v| v.null() == o));
        let at = r.out.as_ref().map(|o| d.iface(o).map(|i| unit(&d.ifaces[i])).unwrap_or(o.clone()));
        match (r.via, at) {
            _ if null => t.push(format!("{head} discard")),
            (Some(v), at) if at.is_some() || r.distance != d.vendor.static_distance() => {
                if let Some(o) = at {
                    t.push(format!("{head} qualified-next-hop {v} interface {o}"));
                }
                if r.distance != d.vendor.static_distance() {
                    t.push(format!("{head} qualified-next-hop {v} preference {}", r.distance));
                }
            }
            (Some(v), _) => t.push(format!("{head} next-hop {v}")),
            (None, at) => t.push(format!("{head} next-hop {}", at.unwrap_or_default())),
        }
    }
    if let Some(o) = &d.ospf6 {
        if let Some(id) = o.id.filter(|_| d.ospf.as_ref().is_none_or(|x| x.id.is_none())) {
            t.push(format!("set routing-options router-id {id}"));
        }
        for f in list.iter().map(|p| p.f) {
            let Some(a) = f.six.area else { continue };
            let head = format!("set protocols ospf3 area {} interface {}", area_text(a), unit(f));
            t.push(head.clone());
            if f.six.quiet {
                t.push(format!("{head} passive"));
            }
            if let Some(c) = f.six.cost {
                t.push(format!("{head} metric {c}"));
            }
        }
        // "protocol static" means the default route too, other vendors ask for it separately.
        if o.statics && o.default.is_none() && d.routes6.iter().any(|r| r.net.len == 0) {
            t.push("set policy-options policy-statement ospf3-static term 0 from route-filter ::/0 exact".into());
            t.push("set policy-options policy-statement ospf3-static term 0 then reject".into());
        }
        for (on, name, from) in [(o.statics, "static", "protocol static"), (o.connected, "connected", "protocol direct"), (o.default.is_some(), "default", "route-filter ::/0 exact")] {
            if on {
                t.push(format!("set policy-options policy-statement ospf3-{name} term 1 from {from}"));
                t.push(format!("set policy-options policy-statement ospf3-{name} term 1 then accept"));
                t.push(format!("set protocols ospf3 export ospf3-{name}"));
            }
        }
        if o.default == Some(true) {
            notes.push("OSPFv3: Junos announces the default route only while the device has one itself".into());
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
        let sent = d.routes.iter().any(|r| r.net.len == 0);
        // "protocol static" means the default route too, other vendors ask for it separately.
        if o.statics && o.default.is_none() && sent {
            t.push("set policy-options policy-statement ospf-static term 0 from route-filter 0.0.0.0/0 exact".into());
            t.push("set policy-options policy-statement ospf-static term 0 then reject".into());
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
        if d.stp.off != Vlans::all() {
            let mode = if d.stp.mode == "mstp" { "mstp" } else { "rstp" };
            t.push(format!("set protocols {mode} interface all"));
            if d.stp.prio(1) != 32768 {
                t.push(format!("set protocols {mode} bridge-priority {}", if d.stp.prio(1) == 0 { "0".into() } else { format!("{}k", d.stp.prio(1) / 4096 * 4) }));
            }
            for p in list.iter().filter(|p| switched(p.f)) {
                let head = format!("set protocols {mode} interface {}", p.name);
                if p.f.edge {
                    t.push(format!("{head} edge"));
                }
                if let Some(c) = p.f.stp_cost {
                    t.push(format!("{head} cost {c}"));
                }
                if let Some(c) = p.f.stp_prio {
                    t.push(format!("{head} priority {c}"));
                }
            }
        }
    }
    crate::igp::junos_write(d, &unit, &mut t);
    crate::tunnel::junos_write(d, &unit, &mut t);
    crate::peers::junos(d, &unit, &mut t);
    services_junos(d, list, &unit, &mut t, notes);
    for (name, a) in d.acls.iter().filter(|a| !for_nat(d, a.0)) {
        for r in &a.rules {
            let head = format!("set firewall family inet filter {name} term {}", r.seq);
            if r.src.len > 0 {
                t.push(format!("{head} from source-address {}", r.src));
            }
            if r.dst.len > 0 {
                t.push(format!("{head} from destination-address {}", r.dst));
            }
            if r.proto != crate::acl::Proto::Any {
                t.push(format!("{head} from protocol {}", r.proto.name()));
            }
            t.extend(r.sport.map(|p| format!("{head} from source-port {}", crate::acl::ports_text(p))));
            t.extend(r.dport.map(|p| format!("{head} from destination-port {}", crate::acl::ports_text(p))));
            if r.log {
                t.push(format!("{head} then syslog"));
            }
            t.push(format!("{head} then {}", if r.permit { "accept" } else { "discard" }));
        }
    }
    crate::fence::junos(d, &set, &mut t);
    for p in list {
        for (way, a) in [("input", &p.f.acl_in), ("output", &p.f.acl_out)] {
            if let Some(a) = a.as_ref().filter(|a| d.acls.get(*a).is_some_and(|x| !x.rules.is_empty()) && !p.f.ips.is_empty()) {
                t.push(format!("{} family inet filter {way} {a}", set(p.f)));
            }
        }
    }
    if !d.banner.is_empty() {
        t.push(format!("set system login message {}", quoted(&d.banner).replace('\n', "\\n")));
    }
    speed_note(list, notes);
    t
}

/// A list that only says who is translated.
fn for_nat(d: &Device, name: &str) -> bool {
    d.nat.iter().any(|r| r.list == name) && !d.ifaces.iter().any(|f| [&f.acl_in, &f.acl_out].into_iter().any(|a| a.as_deref() == Some(name)))
}

fn services_junos(d: &Device, list: &[Port], unit: &dyn Fn(&Iface) -> String, t: &mut Vec<String>, notes: &mut Vec<String>) {
    for (name, p) in &d.pools {
        let head = format!("set access address-assignment pool {} family inet", no_dash(name));
        t.extend(p.net.map(|n| format!("{head} network {n}")));
        for (k, (a, b)) in p.ranges.iter().enumerate() {
            t.push(format!("{head} range r{} low {a}", k + 1));
            t.push(format!("{head} range r{} high {b}", k + 1));
        }
        t.extend(p.gateway.map(|g| format!("{head} dhcp-attributes router {g}")));
        t.extend(p.dns.iter().map(|x| format!("{head} dhcp-attributes name-server {x}")));
    }
    t.extend(list.iter().filter(|p| p.f.serve).map(|p| format!("set system services dhcp-local-server group lan interface {}", unit(p.f))));
    let mut groups: Vec<&Vec<Ip>> = vec![];
    for p in list.iter().filter(|p| !p.f.relay.is_empty()) {
        let k = groups.iter().position(|g| **g == p.f.relay).unwrap_or_else(|| {
            groups.push(&p.f.relay);
            let k = groups.len();
            t.extend(p.f.relay.iter().map(|s| format!("set forwarding-options dhcp-relay server-group servers{k} {s}")));
            t.push(format!("set forwarding-options dhcp-relay group relay{k} active-server-group servers{k}"));
            k - 1
        }) + 1;
        t.push(format!("set forwarding-options dhcp-relay group relay{k} interface {}", unit(p.f)));
    }
    let mut used: Vec<String> = vec![];
    for r in &d.nat {
        let (Some(a), Some(out)) = (d.acls.get(&r.list), list.iter().find(|p| p.f.name == r.out)) else { continue };
        let mut name = r.list.clone();
        while used.contains(&name) {
            name += "-2";
        }
        used.push(name.clone());
        let head = format!("set security nat source rule-set {name}");
        t.extend(list.iter().filter(|p| !p.f.ips.is_empty() && p.f.name != r.out && p.f.kind != PortKind::Loopback).map(|p| format!("{head} from interface {}", unit(p.f))));
        t.push(format!("{head} to interface {}", unit(out.f)));
        for x in &a.rules {
            let head = format!("{head} rule r{}", x.seq);
            t.push(format!("{head} match source-address {}", x.src));
            if x.dst.len > 0 {
                t.push(format!("{head} match destination-address {}", x.dst));
            }
            if x.proto != crate::acl::Proto::Any {
                t.push(format!("{head} match protocol {}", x.proto.name()));
            }
            t.extend(x.dport.map(|p| format!("{head} match destination-port {}", crate::acl::ports_text(p))));
            t.push(format!("{head} then source-nat {}", if x.permit { "interface" } else { "off" }));
        }
    }
    if !d.nat.is_empty() {
        notes.push("NAT: written for Juniper SRX; an MX router needs a services card and other words".into());
    }
}

fn nokia(d: &Device, list: &[Port], notes: &mut Vec<String>) -> Vec<String> {
    let mut t = vec![format!("set / system name host-name {}", d.hostname)];
    let unit = |f: &Iface| match f.kind {
        PortKind::Svi(v) => format!("irb0.{v}"),
        PortKind::Loopback => format!("lo{}.0", number(&f.name).unwrap_or(0)),
        PortKind::Sub { .. } | PortKind::Tunnel(_) => f.name.clone(),
        PortKind::Physical | PortKind::Lag(_) => format!("{}.0", f.name),
    };
    let set = |u: &str| {
        let (i, n) = u.rsplit_once('.').unwrap_or((u, "0"));
        format!("set / interface {i} subinterface {n}")
    };
    let mut routed: Vec<String> = vec![];
    let mut bridged: Vec<(u16, String)> = vec![];
    for p in list {
        let f = p.f;
        if matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) {
            if !p.touched {
                continue;
            }
            if let (PortKind::Lag(_), Some((_, how))) = (f.kind, f.bundle) {
                t.push(format!("set / interface {} lag lag-type {}", p.name, if how == crate::lag::Bond::On { "static" } else { "lacp" }));
                if how != crate::lag::Bond::On {
                    t.push(format!("set / interface {} lag lacp lacp-mode {}", p.name, how.name().to_uppercase()));
                }
            }
            t.push(format!("set / interface {} admin-state {}", p.name, if f.shutdown { "disable" } else { "enable" }));
            if !f.desc.is_empty() {
                t.push(format!("set / interface {} description {}", p.name, quoted(&f.desc)));
            }
            if let (PortKind::Physical, Some((n, _))) = (f.kind, f.bundle) {
                t.push(format!("set / interface {} ethernet aggregate-id lag{n}", p.name));
                continue;
            }
            if f.mode != Mode::Routed && d.kind.switches() {
                if trunk(f) {
                    t.push(format!("set / interface {} vlan-tagging true", p.name));
                    for v in members(d, f) {
                        let u = format!("{}.{}", p.name, if v == f.native { 0 } else { v });
                        t.push(format!("{} type bridged", set(&u)));
                        t.push(format!("{} vlan encap {}", set(&u), if v == f.native { "untagged".into() } else { format!("single-tagged vlan-id {v}") }));
                        bridged.push((v, u));
                    }
                } else {
                    let u = format!("{}.0", p.name);
                    t.push(format!("{} type bridged", set(&u)));
                    bridged.push((f.access, u));
                }
                continue;
            }
            if list.iter().any(|s| matches!(s.f.kind, PortKind::Sub { parent } if d.ifaces[parent].name == p.name)) {
                t.push(format!("set / interface {} vlan-tagging true", p.name));
            }
        }
        if !f.numbered() {
            continue;
        }
        let u = unit(f);
        if let Some((v, native)) = f.tag {
            t.push(format!("{} vlan encap {}", set(&u), if native { "untagged".into() } else { format!("single-tagged vlan-id {v}") }));
        }
        if let PortKind::Svi(v) = f.kind {
            bridged.push((v, u.clone()));
        }
        if !matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) {
            if !f.desc.is_empty() {
                t.push(format!("{} description {}", set(&u), quoted(&f.desc)));
            }
            if f.shutdown {
                t.push(format!("{} admin-state disable", set(&u)));
            }
        }
        if !f.ips.is_empty() {
            t.push(format!("{} ipv4 admin-state enable", set(&u)));
        }
        t.extend(f.ips.iter().map(|n| format!("{} ipv4 address {n}", set(&u))));
        if !f.six.nets.is_empty() {
            t.push(format!("{} ipv6 admin-state enable", set(&u)));
            t.extend(f.six.nets.iter().map(|n| format!("{} ipv6 address {n}", set(&u))));
            if f.six.ra == Some(true) {
                t.push(format!("{} ipv6 router-advertisement router-role admin-state enable", set(&u)));
            }
        }
        routed.push(u);
    }
    for v in d.vlans.keys().filter(|v| **v != 1 || bridged.iter().any(|b| b.0 == 1)) {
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
        routes.push(Static { net: Net::new(Ip::UNSPECIFIED, 0), via: Some(g), out: None, distance: d.vendor.static_distance(), name: String::new() });
    }
    for (k, r) in routes.iter().enumerate() {
        // One entry for a network: ways that are equally good share it.
        if let Some(first) = routes[..k].iter().position(|x| x.net == r.net && x.via.is_some()) {
            match r.via {
                Some(v) if routes[first].distance == r.distance => {
                    let n = routes[..k].iter().filter(|x| x.net == r.net && x.via.is_some() && x.distance == r.distance).count() + 1;
                    t.push(format!("{main} next-hop-groups group route{} nexthop {n} ip-address {v}", first + 1));
                }
                _ => notes.push(format!("route to {}: SR Linux keeps one static route for a network, the second one over {} was left out", r.net, r.via.map(|v| v.to_string()).unwrap_or_default())),
            }
            continue;
        }
        let g = format!("route{}", k + 1);
        match (r.via, is_null(r)) {
            (_, true) => t.push(format!("{main} next-hop-groups group {g} blackhole")),
            (Some(v), _) => t.push(format!("{main} next-hop-groups group {g} nexthop 1 ip-address {v}")),
            _ => {
                notes.push(format!("route to {} names only an interface; {} also needs the next hop address on Ethernet", r.net, Vendor::Nokia.language()));
                continue;
            }
        }
        if routes[..k].iter().any(|x| x.net == r.net) {
            notes.push(format!("route to {}: SR Linux keeps one static route for a network, the second one over {} was left out", r.net, r.via.map(|v| v.to_string()).unwrap_or_default()));
            continue;
        }
        t.push(format!("{main} static-routes route {} next-hop-group {g}", r.net));
        if r.distance != d.vendor.static_distance() {
            t.push(format!("{main} static-routes route {} preference {}", r.net, r.distance));
        }
    }
    for (k, r) in d.routes6.iter().enumerate() {
        let g = format!("six{}", k + 1);
        match (r.via, r.out.as_deref().is_some_and(|o| Vendor::ALL.iter().any(|v| v.null() == o))) {
            _ if d.routes6[..k].iter().any(|x| x.net == r.net) => {
                notes.push(format!("route to {}: SR Linux keeps one static route for a network, the second one over {} was left out", r.net, r.via.map(|v| v.to_string()).unwrap_or_default()));
                continue;
            }
            (_, true) => t.push(format!("{main} next-hop-groups group {g} blackhole")),
            (Some(v), _) if !crate::six::is_local(v) => t.push(format!("{main} next-hop-groups group {g} nexthop 1 ip-address {v}")),
            _ => {
                notes.push(format!("route to {} was left out: netzy's SR Linux needs a next hop with a network of its own", r.net));
                continue;
            }
        }
        t.push(format!("{main} static-routes route {} next-hop-group {g}", r.net));
        if r.distance != d.vendor.static_distance() {
            t.push(format!("{main} static-routes route {} preference {}", r.net, r.distance));
        }
    }
    if let Some(o) = &d.ospf6 {
        let head = format!("{main} protocols ospf instance six");
        t.push(format!("{head} version ospf-v3"));
        t.push(format!("{head} address-family ipv6-unicast"));
        t.push(format!("{head} admin-state enable"));
        t.extend(o.id.map(|id| format!("{head} router-id {id}")));
        for f in list.iter().map(|p| p.f) {
            let Some(a) = f.six.area else { continue };
            let l = format!("{head} area {} interface {}", area_text(a), unit(f));
            t.push(l.clone());
            if f.six.quiet {
                t.push(format!("{l} passive true"));
            }
            t.extend(f.six.cost.map(|c| format!("{l} metric {c}")));
        }
        if o.default.is_some() || o.statics || o.connected {
            let y = "set / routing-policy policy ospf3-out";
            t.push(format!("{y} default-action policy-result reject"));
            if o.default.is_some() || o.statics && d.routes6.iter().any(|r| r.net.len == 0) {
                t.push("set / routing-policy prefix-set default-route-6 prefix ::/0 mask-length-range exact".into());
                t.push(format!("{y} statement 10 match prefix-set default-route-6"));
                t.push(format!("{y} statement 10 action policy-result {}", if o.default.is_some() { "accept" } else { "reject" }));
            }
            for (on, n, word) in [(o.statics, 20, "static"), (o.connected, 30, "local")] {
                if on {
                    t.push(format!("{y} statement {n} match protocol {word}"));
                    t.push(format!("{y} statement {n} action policy-result accept"));
                }
            }
            t.push(format!("{head} export-policy ospf3-out"));
            if o.default == Some(true) {
                notes.push("OSPFv3: SR Linux announces the default route only while the device has one itself".into());
            }
        }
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
        if o.statics || o.connected || o.default.is_some() || !o.share.is_empty() {
            // One policy says what else is told to the neighbours.
            let y = "set / routing-policy policy ospf-out";
            let default = d.routes.iter().any(|r| r.net.len == 0);
            t.push(format!("{y} default-action policy-result reject"));
            if o.default.is_some() || o.statics && default {
                t.push("set / routing-policy prefix-set default-route prefix 0.0.0.0/0 mask-length-range exact".into());
                t.push(format!("{y} statement 10 match prefix-set default-route"));
                t.push(format!("{y} statement 10 action policy-result {}", if o.default.is_some() { "accept" } else { "reject" }));
            }
            for (on, n, word) in [(o.statics, 20, "static"), (o.connected, 30, "local"), (o.share.contains(&crate::igp::Src::Isis), 40, "isis")] {
                if on {
                    t.push(format!("{y} statement {n} match protocol {word}"));
                    t.push(format!("{y} statement {n} action policy-result accept"));
                }
            }
            t.push(format!("{head} export-policy ospf-out"));
            if o.default == Some(true) {
                notes.push("OSPF: SR Linux announces the default route only while the device has one itself".into());
            }
        }
    }
    crate::igp::srl_write(d, &unit, &mut t);
    crate::peers::srl(d, &unit, &mut t);
    for p in list.iter().filter(|p| !p.f.ips.is_empty()) {
        t.extend(p.f.relay.iter().map(|s| format!("{} ipv4 dhcp-relay server {s}", set(&unit(p.f)))));
    }
    for (name, a) in d.acls.iter().filter(|a| !a.1.rules.is_empty()) {
        for r in &a.rules {
            let head = format!("set / acl acl-filter {name} type ipv4 entry {}", r.seq.clamp(1, 65535));
            if r.src.len > 0 {
                t.push(format!("{head} match ipv4 source-ip prefix {}", r.src));
            }
            if r.dst.len > 0 {
                t.push(format!("{head} match ipv4 destination-ip prefix {}", r.dst));
            }
            if r.proto != crate::acl::Proto::Any {
                t.push(format!("{head} match ipv4 protocol {}", r.proto.name()));
            }
            for (side, p) in [("source", r.sport), ("destination", r.dport)] {
                match p {
                    Some((a, b)) if a == b => t.push(format!("{head} match transport {side}-port value {a}")),
                    Some((a, b)) => t.extend([format!("{head} match transport {side}-port range start {a}"), format!("{head} match transport {side}-port range end {b}")]),
                    None => {}
                }
            }
            if r.log {
                t.push(format!("{head} action log true"));
            }
            t.push(format!("{head} action {}", if r.permit { "accept" } else { "drop" }));
        }
    }
    crate::fence::srl(d, &unit, &mut t);
    for p in list.iter().filter(|p| !p.f.ips.is_empty()) {
        for (way, a) in [("input", &p.f.acl_in), ("output", &p.f.acl_out)] {
            if let Some(a) = a.as_ref().filter(|a| d.acls.get(*a).is_some_and(|x| !x.rules.is_empty())) {
                t.push(format!("set / acl interface {} {way} acl-filter {a} type ipv4", unit(p.f)));
            }
        }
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
        t.extend(format!("banner motd ^\n{}\n^", d.banner).split('\n').map(String::from));
    }
    t.extend(crate::meet::config(d));
    t.extend(crate::acl::ios_config(d));
    t.extend(crate::fence::config(d));
    t.extend(crate::services::pools_config(d));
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
            if d.stp.mode != "mstp" {
                t.push("spanning-tree mode rapid-pvst".into());
            }
        }
        if d.stp.prio(1) != 32768 {
            t.push(format!("spanning-tree priority {}", d.stp.prio(1) / 4096));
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
        t.extend(crate::igp::shares(d, &o.share).into_iter().map(|l| format!("    {l}")));
        if let Some(always) = o.default {
            t.push(format!("    default-information originate{}", if always { " always" } else { "" }));
        }
        let mut areas: Vec<u32> = list.iter().filter_map(|p| p.area).collect();
        areas.sort();
        areas.dedup();
        t.extend(areas.iter().map(|a| format!("    area {}", area_text(*a))));
    }
    t.extend(crate::igp::ios_config(d));
    t.extend(crate::six::config(d));
    if d.ifaces.iter().any(|f| !f.gates.is_empty()) {
        t.push("router vrrp enable".into());
    }
    for p in list.iter().filter(|p| p.touched) {
        let f = p.f;
        t.push(match f.kind {
            PortKind::Svi(v) => format!("interface vlan {v}"),
            PortKind::Loopback => format!("interface loopback {}", number(&f.name).unwrap_or(0)),
            PortKind::Tunnel(n) => format!("interface tunnel {n} mode gre ipv4"),
            PortKind::Lag(n) => format!("interface lag {n}"),
            _ => format!("interface {}", p.name),
        });
        let mut own = vec![];
        if !f.desc.is_empty() {
            own.push(format!("description {}", f.desc));
        }
        own.extend(crate::meet::iface_config(d, f));
        if f.kind != PortKind::Loopback {
            own.push(if f.shutdown { "shutdown" } else { "no shutdown" }.into());
        }
        if let (PortKind::Physical, Some((n, _))) = (f.kind, f.bundle) {
            own.push(format!("lag {n}"));
            t.extend(own.into_iter().map(|l| format!("    {l}")));
            continue;
        }
        if switched(f) && d.kind.switches() {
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
            if let Some(c) = f.stp_cost {
                own.push(format!("spanning-tree cost {c}"));
            }
            if let Some(c) = f.stp_prio {
                own.push(format!("spanning-tree port-priority {}", c / 16));
            }
        } else if matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) && d.kind == Kind::L3Switch {
            own.push("routing".into());
        }
        if let (PortKind::Lag(_), Some((_, how))) = (f.kind, f.bundle) {
            if how != crate::lag::Bond::On {
                own.push(format!("lacp mode {}", how.name()));
            }
        }
        if let Some((v, _)) = f.tag {
            own.push(format!("encapsulation dot1q {v}"));
        }
        own.extend(f.ips.iter().enumerate().map(|(k, n)| format!("ip address {n}{}", if k > 0 { " secondary" } else { "" })));
        if let Some(i) = d.iface(&p.name) {
            own.extend(crate::tunnel::iface_config(d, i));
            own.extend(crate::six::iface_config(d, i));
            own.extend(crate::gate::config(d, i));
            own.extend(crate::acl::ios_iface(d, i));
            own.extend(crate::fence::iface(d, i));
            own.extend(crate::services::iface_config(d, i));
            own.extend(crate::igp::ios_iface(d, i));
        }
        if let Some(a) = p.area {
            own.push(format!("ip ospf {process} area {}", area_text(a)));
            if p.quiet && f.kind != PortKind::Loopback {
                own.push("ip ospf passive".into());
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
        let to = [r.out.clone(), r.via.map(|v| v.to_string())].into_iter().flatten().collect::<Vec<_>>().join(" ");
        t.push(format!("ip route {} {to}{}", r.net, if r.distance != d.vendor.static_distance() { format!(" distance {}", r.distance) } else { String::new() }));
    }
    t.extend(crate::six::routes_config(d));
    t.extend(crate::rules::config(d));
    t.extend(crate::bgp::config(d));
    speed_note(list, notes);
    t
}
