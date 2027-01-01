//! Tables of Aruba AOS-CX that look different from those of Cisco.
use crate::ios::Reply;
use crate::model::*;
use crate::net::Vlans;
use crate::proto::{stp_cost, Role};
use crate::sim::MAC_AGE;

fn ok(out: String) -> Reply {
    Reply { out, ..Default::default() }
}

impl Lab {
    pub(crate) fn aruba_show(&self, d: usize, id: &str, a: &[String]) -> Reply {
        let dev = &self.devices[d];
        let rule = |n: usize| "-".repeat(n);
        let mut t: Vec<String> = vec![];
        match id {
            "ar-brief" => {
                t.extend([rule(98), "Port       Native  Mode   Type           Enabled Status  Reason                  Speed   Description".into(), "           VLAN                                                                  (Mb/s)".into(), rule(98)]);
                for i in dev.ordered() {
                    let f = &dev.ifaces[i];
                    let up = self.up(d, i);
                    let mode = match f.mode {
                        _ if !dev.is_switchport(i) => "routed",
                        Mode::Trunk => "trunk",
                        _ => "access",
                    };
                    let native = if dev.is_switchport(i) { self.untagged_vlan(d, i).to_string() } else { "--".into() };
                    let kind = if f.kind == PortKind::Physical { "1GbT" } else { "--" };
                    let why = if up { "" } else if f.shutdown { "Administratively down" } else { "Waiting for link" };
                    t.push(format!("{:<11}{native:<8}{mode:<7}{kind:<15}{:<8}{:<8}{why:<24}{:<8}{}", f.name, if f.shutdown { "no" } else { "yes" }, if up { "up" } else { "down" }, if up { "1000" } else { "--" }, if f.desc.is_empty() { "--" } else { &f.desc }));
                }
            }
            "ar-int" => {
                let want = a.first().and_then(|n| dev.iface(n));
                if want.is_none() && !a.is_empty() {
                    return Reply { out: format!("Interface {} does not exist", a[0]), error: Some("rejected"), closed: false };
                }
                for i in dev.ordered().into_iter().filter(|i| want.is_none_or(|w| w == *i)) {
                    let f = &dev.ifaces[i];
                    let on = self.up(d, i);
                    t.push(format!("Interface {} is {}\n Admin state is {}", f.name, if on { "up" } else { "down" }, if f.shutdown { "down" } else { "up" }));
                    if !on && !f.shutdown {
                        t.push(" State information: Waiting for link".into());
                    }
                    t.push(format!(" Description: {}\n Hardware: Ethernet, MAC Address: {}\n MTU 1500", f.desc, f.mac));
                    if f.kind == PortKind::Physical {
                        t.push(" Type 1GbT\n Full-duplex\n Speed 1000 Mb/s".into());
                    }
                    if dev.is_switchport(i) {
                        t.push(match f.mode {
                            Mode::Trunk => format!(" VLAN Mode: native-untagged\n Native VLAN: {}\n Allowed VLAN List: {}", f.native, if f.allowed == Vlans::all() { "all".into() } else { f.allowed.to_string() }),
                            _ => format!(" VLAN Mode: access\n Access VLAN: {}", self.untagged_vlan(d, i)),
                        });
                    }
                    t.extend(f.ips.iter().map(|n| format!(" IPv4 address {n}")));
                    t.extend(self.tunnel_lines(d, i));
                    t.push(format!(" Rx\n   {} total packets\n Tx\n   {} total packets\n", f.count.rx, f.count.tx));
                }
            }
            "ar-vlan" => {
                t.extend([rule(98), "VLAN  Name                              Status  Reason                  Type        Interfaces".into(), rule(98)]);
                for (v, name) in dev.vlans.iter().filter(|(v, _)| a.first().is_none_or(|x| *x == v.to_string())) {
                    let ports: Vec<String> = (0..dev.ports).filter(|&i| dev.is_switchport(i) && self.carries(d, i, *v)).map(|i| dev.ifaces[i].name.clone()).collect();
                    let up = (0..dev.ports).any(|i| dev.is_switchport(i) && self.up(d, i) && self.carries(d, i, *v));
                    let name = if *v == 1 { "DEFAULT_VLAN_1" } else { name };
                    t.push(format!("{v:<6}{name:<34}{:<8}{:<24}{:<12}{}", if up { "up" } else { "down" }, if up { "ok" } else { "no_member_forwarding" }, if *v == 1 { "default" } else { "static" }, ports.join(",")));
                }
            }
            "ar-mac" => {
                let rows: Vec<_> = dev.macs.iter().filter(|(_, l)| self.now - l.at < MAC_AGE && self.up(d, l.iface)).collect();
                t.extend(["MAC age-time            : 300 seconds".into(), format!("Number of MAC addresses : {}\n", rows.len()), "MAC Address          VLAN     Type                      Port".into(), rule(62)]);
                t.extend(rows.into_iter().map(|((v, m), l)| format!("{:<21}{v:<9}dynamic                   {}", m.to_string(), dev.ifaces[l.iface].name)));
            }
            "ar-arp" => {
                t.extend(["\nIPv4 Address     MAC                Port         Physical Port                          State".into(), rule(92)]);
                for (ip, l) in &dev.arp {
                    let on = &dev.ifaces[l.iface];
                    let port = match on.kind {
                        PortKind::Svi(v) => dev.macs.get(&(v, l.mac)).map(|x| dev.ifaces[x.iface].name.clone()).unwrap_or_default(),
                        _ => on.name.clone(),
                    };
                    t.push(format!("{:<17}{:<19}{:<13}{port:<39}reachable", ip.to_string(), l.mac.to_string(), on.name));
                }
                t.push(format!("\nTotal Number Of ARP Entries Listed: {}.", dev.arp.len()));
            }
            "ar-lldp" => {
                t.extend(["\nLLDP Neighbor Information\n=========================\n".into(), "LOCAL-PORT  CHASSIS-ID         PORT-ID                      PORT-DESC                    TTL      SYS-NAME".into(), rule(104)]);
                t.extend(self.neighbours(d).into_iter().map(|(i, p, q)| {
                    let f = &self.devices[p].ifaces[q];
                    format!("{:<12}{:<19}{:<29}{:<29}{:<9}{}", dev.ifaces[i].name, self.devices[p].base_mac().to_string(), f.name, if f.desc.is_empty() { &f.name } else { &f.desc }, 120, self.devices[p].hostname)
                }));
                t.extend(self.silent(d));
            }
            "ar-route" => {
                t.push("\nDisplaying ipv4 routes selected for forwarding\n\nOrigin Codes: C - connected, S - static, L - local\n              R - RIP, B - BGP, O - OSPF\nType Codes:   E - External BGP, I - Internal BGP, V - VPN, EV - EVPN\n              IA - OSPF internal area, E1 - OSPF external type 1\n              E2 - OSPF external type 2\n\nVRF: default\n".into());
                t.extend(["Prefix              Nexthop          Interface     VRF(egress)       Origin/   Distance/    Age".into(), "                                                                     Type      Metric".into(), rule(96)]);
                let all = self.table(d);
                for r in &all {
                    let out = r.hop.map(|h| dev.ifaces[h.0].name.clone()).unwrap_or("nullroute".into());
                    let via = r.via.or(r.hop.and_then(|h| h.1)).map(|v| v.to_string()).unwrap_or("-".into());
                    t.push(format!("{:<20}{via:<17}{out:<14}{:<18}{:<10}{:<13}-", r.net.to_string(), "-", if r.sub.is_empty() { r.code.to_string() } else { format!("{}/{}", r.code, r.sub) }, format!("[{}/{}]", r.distance, r.metric)));
                }
                t.push(format!("\nTotal Route Count : {}", all.len()));
            }
            "ar-ospf-nei" => {
                let Some(o) = &dev.ospf else { return ok("OSPF process is not running on VRF default.".into()) };
                let st = self.ospf();
                let near = st.neighbors.get(&d).cloned().unwrap_or_default();
                t.push(format!("VRF : default                          Process : {}\n===================================================\n\nTotal Number of Neighbors : {}\n", o.process, near.len()));
                t.extend(["Neighbor ID      Priority  State             Nbr Address       Interface".into(), rule(73)]);
                for n in &near {
                    let pri = self.devices[n.dev].ifaces.iter().find(|f| f.ips.first().is_some_and(|x| x.ip == n.ip)).and_then(|f| f.ospf_prio).unwrap_or(1);
                    t.push(format!("{:<17}{pri:<10}{:<18}{:<18}{}", n.id.to_string(), format!("{}/{}", self.state_word(&st, d, n), n.state), n.ip.to_string(), dev.ifaces[n.iface].name));
                }
                t.extend(self.hints(&st, d));
            }
            "ar-stp" => {
                let tree = self.tree(1);
                let Some(&(root, cost, port)) = tree.root.get(&d) else {
                    return ok("Spanning-tree is disabled".into());
                };
                t.push(format!("Spanning tree status        : Enabled Protocol: {}\n", if dev.stp.mode == "mstp" { "MSTP" } else { "RPVST" }));
                t.push(format!("MST0\n  Root ID    Priority   : {}\n             MAC-Address: {}", self.devices[root].stp.prio(1), self.devices[root].base_mac()));
                t.push(match port {
                    None => "             This bridge is the root".into(),
                    Some(p) => format!("             Cost       : {cost}\n             Port       : {}", dev.ifaces[p].name),
                });
                t.push(format!("\n  Bridge ID  Priority   : {}\n             MAC-Address: {}\n", dev.stp.prio(1), dev.base_mac()));
                t.extend(["PORT         ROLE           STATE      COST           PRIORITY   TYPE".into(), rule(66)]);
                for i in 0..dev.ports {
                    let Some(r) = tree.role.get(&(d, i)) else { continue };
                    let (role, st) = match r {
                        Role::Root => ("Root", "Forwarding"),
                        Role::Designated => ("Designated", "Forwarding"),
                        Role::Alternate => ("Alternate", "Blocking"),
                    };
                    t.push(format!("{:<13}{role:<15}{st:<11}{:<15}{:<11}{}", dev.ifaces[i].name, stp_cost(dev, i), self.port_id(d, i).0, if dev.ifaces[i].edge { "P2P Edge" } else { "P2P" }));
                }
            }
            _ => return Reply { out: crate::ios::NOT_YET.into(), error: Some("unsupported"), closed: false },
        }
        ok(t.join("\n"))
    }
}

/// What one types to get from one configuration to another. Every port has all its lines in both.
const AF: &str = "\u{1}";

pub(crate) fn between(old: &[String], new: &[String]) -> Vec<String> {
    // A line belongs to the last one that is not indented; a greeting goes until its sign comes back.
    let split = |t: &[String]| -> Vec<(String, Vec<String>)> {
        let mut out: Vec<(String, Vec<String>)> = vec![];
        let mut inside = false;
        for l in t {
            if inside || l.starts_with("banner motd") {
                if inside {
                    let last = out.last_mut().unwrap();
                    last.0 += &format!("\n{l}");
                } else {
                    out.push((l.clone(), vec![]));
                }
                inside = !(inside && l == "^");
            } else if let Some(x) = l.strip_prefix("    ") {
                let last = out.last_mut().unwrap();
                match x.strip_prefix("    ") {
                    // A shared gateway is one thing with all that belongs to it.
                    Some(y) if last.1.last().is_some_and(|z| z.starts_with("vrrp ")) => *last.1.last_mut().unwrap() += &format!("\n{y}"),
                    // What BGP says of IPv4 is written in a section of its own; the sign puts it back there.
                    Some(y) if last.0.starts_with("router bgp") => last.1.push(format!("{AF}{y}")),
                    _ if last.0.starts_with("router bgp") && x.contains("address-family") => {}
                    _ => last.1.push(x.into()),
                }
            } else {
                out.push((l.clone(), vec![]));
            }
        }
        out
    };
    let (old, new) = (split(old), split(new));
    // The word without its value: enough to take it away.
    let stem = |l: &str| -> String {
        if l.starts_with("vrrp ") {
            return l.split('\n').next().unwrap_or(l).into();
        }
        // Entries of an access list go by their number.
        if l.starts_with(|c: char| c.is_ascii_digit()) {
            return l.split(' ').next().unwrap_or(l).into();
        }
        if l.starts_with("ip prefix-list ") {
            return l.split(' ').take(5).collect::<Vec<_>>().join(" ");
        }
        if let Some((x, _)) = l.split_once(" mode gre") {
            return x.into();
        }
        for s in ["source ip", "destination ip", "tunnel source", "tunnel destination", "tunnel mode", "tunnel ipsec profile", "ip ospf cost", "ip ospf priority", "isis metric", "maximum-paths", "is-type", "net", "spanning-tree cost", "spanning-tree port-priority", "spanning-tree priority", "spanning-tree port-type", "spanning-tree mode", "lacp mode", "set local-preference", "set metric", "set weight", "set as-path prepend", "set ip next-hop", "match ip address prefix-list", "description", "router-id", "name", "banner motd", "hostname", "default-information originate"] {
            if l == s || l.starts_with(&format!("{s} ")) {
                return s.into();
            }
        }
        l.into()
    };
    let take = |l: &str| if let Some(x) = l.strip_prefix("no ") { x.to_string() } else { format!("no {}", stem(l)) };
    let (mut away, mut out) = (vec![], vec![]);
    for (h, _) in old.iter().filter(|o| !new.iter().any(|n| n.0 == o.0)) {
        // Another value takes the place of the old one, and "no spanning-tree" goes when it comes.
        let replaced = new.iter().any(|n| stem(&n.0) == stem(h) && stem(h) != *h) || h.starts_with("no ") || h == "spanning-tree" || h.starts_with("spanning-tree mode");
        if !replaced {
            away.push(take(h));
        }
    }
    // An interface goes before the VLAN it belongs to.
    away.sort_by_key(|l| (!l.starts_with("no interface"), !l.starts_with("no ip route"), l.starts_with("no vlan")));
    for (h, own) in &new {
        let was = old.iter().find(|o| o.0 == *h);
        if h.starts_with("dhcp") && h.contains("server") && !h.contains("ipv4") {
            // Pools lie inside pools of words: the whole server is written anew.
            if was.is_none_or(|w| w.1 != *own) {
                if was.is_some() {
                    out.push(format!("no {h}"));
                }
                out.push(h.clone());
                out.extend(own.iter().map(|l| l.trim_start().to_string()));
            }
            continue;
        }
        if h == "ip security" {
            // Policies and profiles inside, each a section of its own.
            let parts = |l: &[String]| -> Vec<(String, Vec<String>)> {
                let mut t: Vec<(String, Vec<String>)> = vec![];
                for x in l {
                    match x.strip_prefix("    ") {
                        Some(y) if !t.is_empty() => t.last_mut().unwrap().1.push(y.into()),
                        _ => t.push((x.clone(), vec![])),
                    }
                }
                t
            };
            let (a, b) = (was.map(|w| parts(&w.1)).unwrap_or_default(), parts(own));
            let mut c: Vec<String> = a.iter().rev().filter(|x| !b.iter().any(|y| y.0 == x.0)).map(|x| format!("no {}", x.0)).collect();
            for (head, l) in &b {
                let had = a.iter().find(|x| x.0 == *head).map(|x| x.1.clone());
                if had.as_ref() == Some(l) {
                    continue;
                }
                let word = |x: &str| x.split(' ').take(if x.starts_with("esp ") { 2 } else { 1 }).collect::<Vec<_>>().join(" ");
                c.push(head.clone());
                let had = had.unwrap_or_default();
                c.extend(had.iter().filter(|x| !l.iter().any(|y| word(y) == word(x))).map(|x| format!("no {}", word(x))));
                c.extend(l.iter().filter(|x| !had.contains(x)).cloned());
                c.push("exit".into());
            }
            if was.is_none() || !c.is_empty() {
                out.push(h.clone());
                out.extend(c);
                out.push("exit".into());
            }
            continue;
        }
        let none = vec![];
        let had = was.map(|o| &o.1).unwrap_or(&none);
        if h.starts_with("router bgp") {
            // What a line is about: rules count once for each direction.
            let about = |l: &str| -> String {
                let w: Vec<&str> = l.split(' ').collect();
                let rule = matches!(w.get(2), Some(&"route-map" | &"prefix-list"));
                w[..w.len().min(3)].join(" ") + if rule { w.last().unwrap() } else { "" }
            };
            let (mut first, mut c, mut last) = (vec![], vec![], vec![]);
            for l in had.iter().rev().filter(|l| !own.contains(l)) {
                match l.strip_prefix(AF) {
                    Some(x) if own.iter().any(|n| about(n) == about(l)) && x.starts_with("neighbor") => {}
                    Some(x) => first.push(format!("no {}", if x.starts_with("neighbor") && !about(l).ends_with("in") && !about(l).ends_with("out") { x.split(' ').take(3).collect::<Vec<_>>().join(" ") } else { x.to_string() })),
                    // The number of a neighbour is not taken away when another one comes.
                    None if own.iter().any(|n| n.split(' ').take(3).eq(l.split(' ').take(3))) => {}
                    None => c.push(format!("no {}", l.split(' ').take(if l.starts_with("neighbor") { 3 } else { 2 }).collect::<Vec<_>>().join(" "))),
                }
            }
            for l in own.iter().filter(|l| !had.contains(l)) {
                match l.strip_prefix(AF) {
                    Some(x) => last.push(x.to_string()),
                    None => c.push(l.clone()),
                }
            }
            let section = |l: Vec<String>| -> Vec<String> { if l.is_empty() { l } else { ["address-family ipv4 unicast".to_string()].into_iter().chain(l).chain(["exit-address-family".to_string()]).collect() } };
            let all = [section(first), c, section(last)].concat();
            if !all.is_empty() || was.is_none() {
                out.push(h.clone());
                out.extend(all);
            }
            continue;
        }
        let mut c: Vec<String> = vec![];
        let routed = own.iter().any(|l| l == "routing");
        // Backwards: a second address goes before the first.
        for l in had.iter().rev().filter(|l| !own.contains(l)) {
            let gone = !(l.starts_with("vlan ") || l == "routing" || l.starts_with("no ") || l == "shutdown" || routed && l.starts_with("spanning-tree")) && !own.iter().any(|n| stem(n) == stem(l) && stem(l) != **l);
            if gone && !l.starts_with("area ") {
                c.push(take(l));
            }
        }
        for l in own.iter().filter(|l| !had.contains(l)) {
            if let (Some(want), Some(has)) = (l.strip_prefix("vlan trunk allowed "), had.iter().find_map(|x| x.strip_prefix("vlan trunk allowed "))) {
                // From list to list: what is missing comes, what is too much goes.
                if let (Some(w), Some(h)) = (Vlans::parse(want), Vlans::parse(has)) {
                    let only = |a: &Vlans, b: &Vlans| {
                        let mut x = Vlans::none();
                        a.iter().filter(|v| !b.has(*v)).for_each(|v| x.set(v, true));
                        x
                    };
                    let (more, less) = (only(&w, &h), only(&h, &w));
                    if more != Vlans::none() {
                        c.push(format!("vlan trunk allowed {more}"));
                    }
                    if less != Vlans::none() {
                        c.push(format!("no vlan trunk allowed {less}"));
                    }
                    continue;
                }
            }
            if l.starts_with("vrrp ") {
                // Written anew as a whole: what is no longer said would stay otherwise.
                if had.iter().any(|h| stem(h) == stem(l)) {
                    c.push(format!("no {}", stem(l)));
                }
                c.extend(l.split('\n').map(|x| x.trim_start().to_string()));
                continue;
            }
            c.push(l.clone());
        }
        if was.is_none() || !c.is_empty() {
            out.extend(h.split('\n').map(String::from));
            out.extend(c);
        }
    }
    away.extend(out);
    if !away.is_empty() {
        away.insert(0, "configure terminal".into());
        away.push("end".into());
    }
    away
}
