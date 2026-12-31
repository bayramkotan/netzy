//! What Junos and SR Linux print.
use crate::ios::Reply;
use crate::model::*;
use crate::net::*;
use crate::proto::{area_text, ospf_cost, passive, stp_cost, Role};
use crate::sim::*;

fn ok(out: impl Into<String>) -> Reply {
    Reply { out: out.into(), ..Default::default() }
}

fn span(us: u64) -> String {
    let s = us / 1_000_000;
    if s >= 3600 { format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60) } else { format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60) }
}

/// A table with lines around it, as SR Linux draws them.
fn boxed(head: &[&str], rows: &[Vec<String>]) -> String {
    let w: Vec<usize> = (0..head.len()).map(|c| rows.iter().map(|r| r[c].len()).chain([head[c].len()]).max().unwrap_or(0) + 2).collect();
    let rule = |x: char| format!("+{}+", w.iter().map(|n| x.to_string().repeat(*n)).collect::<Vec<_>>().join("+"));
    let line = |r: Vec<&str>| format!("|{}|", r.iter().zip(&w).map(|(t, n)| format!(" {t:<width$}", width = n - 1)).collect::<Vec<_>>().join("|"));
    let mut t = vec![rule('-'), line(head.to_vec()), rule('=')];
    t.extend(rows.iter().map(|r| line(r.iter().map(String::as_str).collect())));
    t.push(rule('-'));
    t.join("\n")
}

impl Lab {
    /// The unit behind an interface: a port with an address or in a VLAN is its unit 0.
    pub(crate) fn unit(&self, d: usize, i: usize) -> String {
        let f = &self.devices[d].ifaces[i];
        if f.name.contains('.') { f.name.clone() } else { format!("{}.0", f.name) }
    }

    /// ping and traceroute the way Unix prints them.
    pub(crate) fn unix_probe(&mut self, d: usize, id: &str, a: &[String]) -> Reply {
        let dst: Ip = a[0].parse().unwrap_or(Ip::UNSPECIFIED);
        let nokia = self.devices[d].vendor == Vendor::Nokia;
        if id == "trace" {
            let hops = self.traceroute(d, ProbeSpec { udp: true, timeout: 3_000_000, size: 60, ..ProbeSpec::to(dst) }, 3, 30);
            let mut t = format!("traceroute to {dst} ({dst}), 30 hops max, {} byte packets", if nokia { 60 } else { 52 });
            for (n, h) in hops.iter().enumerate() {
                let who = h.iter().find_map(|p| p.from);
                let times: Vec<String> = h.iter().map(|p| if p.from.is_some() { format!("{:.3} ms", p.us as f64 / 1000.0) } else { "*".into() }).collect();
                t += &format!("\n{:>2}  {}{}", n + 1, who.map(|w| format!("{w} ({w})  ")).unwrap_or_default(), times.join("  "));
            }
            return ok(t);
        }
        // Without a count a real device goes on until Ctrl+C.
        let count: u16 = a.get(1).and_then(|n| n.parse().ok()).unwrap_or(5);
        let spec = ProbeSpec { size: 84, ..ProbeSpec::to(dst) };
        let probes = self.ping(d, spec, count);
        let mut t = vec![if nokia { format!("Using network instance default\nPING {dst} ({dst}) 56(84) bytes of data.") } else { format!("PING {dst} ({dst}): 56 data bytes") }];
        for (n, p) in probes.iter().enumerate() {
            let k = if nokia { n + 1 } else { n };
            match (p.answer, p.from) {
                (Answer::Reply, _) => t.push(format!("64 bytes from {dst}: icmp_seq={k} ttl={} time={:.3} ms", p.ttl, p.us as f64 / 1000.0)),
                (Answer::Unreachable(_), Some(f)) => t.push(format!("{} from {f}: Destination Host Unreachable", if nokia { format!("From {f} icmp_seq={k}") } else { "36 bytes".into() })),
                (Answer::Exceeded, Some(f)) => t.push(format!("36 bytes from {f}: Time to live exceeded")),
                (Answer::NoRoute, _) => t.push(if nokia { "ping: connect: Network is unreachable".into() } else { "ping: sendto: No route to host".into() }),
                _ => {}
            }
        }
        let good: Vec<f64> = probes.iter().filter(|p| p.answer == Answer::Reply).map(|p| p.us as f64 / 1000.0).collect();
        t.push(format!("\n--- {dst} ping statistics ---"));
        t.push(format!("{count} packets transmitted, {} {}received, {}% packet loss", good.len(), if nokia { "" } else { "packets " }, (count as usize - good.len()) * 100 / count as usize));
        if !good.is_empty() {
            let (lo, hi) = good.iter().fold((f64::MAX, 0f64), |m, x| (m.0.min(*x), m.1.max(*x)));
            let mean = good.iter().sum::<f64>() / good.len() as f64;
            let dev = (good.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / good.len() as f64).sqrt();
            t.push(format!("{} min/avg/max/{} = {lo:.3}/{mean:.3}/{hi:.3}/{dev:.3} ms", if nokia { "rtt" } else { "round-trip" }, if nokia { "mdev" } else { "stddev" }));
        }
        if self.sim.storm {
            t.push("netzy: the switches form a loop and spanning tree is off".into());
        }
        ok(t.join("\n"))
    }

    pub(crate) fn tree_show(&self, d: usize, id: &str, a: &[String]) -> Reply {
        if self.devices[d].vendor == Vendor::Nokia { self.srl_show(d, id, a) } else { self.junos_show(d, id, a) }
    }

    fn junos_show(&self, d: usize, id: &str, a: &[String]) -> Reply {
        let dev = &self.devices[d];
        let state = |i: usize| if self.up(d, i) { "up" } else { "down" };
        let admin = |i: usize| if dev.ifaces[i].shutdown { "down" } else { "up" };
        let mut t: Vec<String> = vec![];
        match id {
            "sh-ver" => {
                t.push(format!("Hostname: {}\nModel: netzy", dev.hostname));
                t.push(format!("Junos: netzy {} simulated device, Juniper Junos command dialect", env!("CARGO_PKG_VERSION")));
                t.push("This is not Juniper software.".into());
            }
            "sh-up" => t.push(format!("System booted: {} ago (simulated time)", span(self.now - dev.booted))),
            "sh-commit" => t.extend((0..=dev.past.len()).map(|n| format!("{n}   by admin via cli"))),
            "sh-terse" => {
                t.push("Interface               Admin Link Proto    Local                 Remote".into());
                for i in dev.ordered() {
                    let f = &dev.ifaces[i];
                    let mut row = |name: &str, proto: &str, addr: String| t.push(format!("{name:<24}{:<6}{:<5}{proto:<9}{addr}", admin(i), state(i)).trim_end().to_string());
                    if matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) {
                        row(&f.name, "", String::new());
                    }
                    if dev.is_switchport(i) {
                        row(&self.unit(d, i), "eth-switch", String::new());
                    } else if !f.ips.is_empty() || !matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) {
                        let mut ips = f.ips.iter();
                        row(&self.unit(d, i), "inet", ips.next().map(|n| if f.kind == PortKind::Loopback { format!("{:<22}--> 0/0", n.ip) } else { n.to_string() }).unwrap_or_default());
                        t.extend(ips.map(|n| format!("{:44}{n}", "")));
                    }
                }
            }
            "sh-desc" => {
                t.push("Interface       Admin Link Description".into());
                t.extend(dev.ordered().into_iter().filter(|&i| !dev.ifaces[i].desc.is_empty()).map(|i| format!("{:<16}{:<6}{:<5}{}", dev.ifaces[i].name, admin(i), state(i), dev.ifaces[i].desc)));
            }
            "sh-int" => {
                let want = a.first().map(|n| dev.iface_name(n));
                if want == Some(None) {
                    return Reply { out: format!("error: device {} not found", a[0]), error: Some("rejected"), closed: false };
                }
                for i in dev.ordered().into_iter().filter(|&i| want.as_ref().is_none_or(|w| w.as_deref() == Some(&dev.ifaces[i].name))) {
                    let f = &dev.ifaces[i];
                    let word = if f.shutdown { "Administratively down" } else { "Enabled" };
                    if matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) {
                        t.push(format!("Physical interface: {}, {word}, Physical link is {}", f.name, if self.up(d, i) { "Up" } else { "Down" }));
                        if !f.desc.is_empty() {
                            t.push(format!("  Description: {}", f.desc));
                        }
                        t.push("  Link-level type: Ethernet, MTU: 1514, Speed: 1000mbps, Loopback: Disabled".into());
                        t.push(format!("  Current address: {}, Hardware address: {}", f.mac, f.mac));
                        t.push(format!("    Input packets : {}\n    Output packets: {}", f.count.rx, f.count.tx));
                    }
                    if !f.ips.is_empty() || dev.is_switchport(i) || !matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) {
                        t.push(format!("\n  Logical interface {}", self.unit(d, i)));
                        t.push(format!("    Flags: {} Encapsulation: {}", if self.up(d, i) { "Up" } else { "Down" }, match f.tag { Some((v, _)) => format!("VLAN-Tag [ 0x8100.{v} ]"), None => "ENET2".into() }));
                        if dev.is_switchport(i) {
                            t.push("    Protocol eth-switch, MTU: 1514".into());
                        } else {
                            t.push("    Protocol inet, MTU: 1500".into());
                            for n in &f.ips {
                                t.push(format!("      Destination: {}/{}, Local: {}, Broadcast: {}", n.network(), n.len, n.ip, Ip::from(u32::from(n.ip) | !u32::from(n.mask()))));
                            }
                        }
                    }
                    t.push(String::new());
                }
            }
            "sh-arp" => {
                t.push("MAC Address       Address         Interface                Flags".into());
                t.extend(dev.arp.iter().map(|(ip, l)| format!("{:<18}{:<16}{:<25}none", l.mac.to_string(), ip.to_string(), self.unit(d, l.iface))));
                t.push(format!("Total entries: {}", dev.arp.len()));
            }
            "sh-route" | "sh-route-to" | "sh-route-static" | "sh-route-direct" | "sh-route-ospf" | "sh-route-bgp" | "sh-route-rip" | "sh-route-isis" => {
                let all = self.table(d);
                let to = a.first().and_then(|x| x.split('/').next()?.parse::<Ip>().ok());
                let best = to.and_then(|x| all.iter().filter(|r| r.net.contains(x)).map(|r| r.net.len).max());
                let shown: Vec<&Route> = all
                    .iter()
                    .filter(|r| match id {
                        "sh-route-to" => to.is_some_and(|x| r.net.contains(x)) && Some(r.net.len) == best,
                        "sh-route-static" => r.code == 'S',
                        "sh-route-direct" => r.code == 'C',
                        "sh-route-ospf" => r.code == 'O',
                        "sh-route-rip" => r.code == 'R',
                        "sh-route-isis" => r.code == 'i',
                        "sh-route-bgp" => r.code == 'B',
                        _ => true,
                    })
                    .collect();
                let mut nets: Vec<Net> = all.iter().map(|r| r.net).collect();
                nets.dedup();
                t.push(format!("\ninet.0: {} destinations, {} routes ({} active, 0 holddown, 0 hidden)\n+ = Active Route, - = Last Active, * = Both\n", nets.len(), all.len(), all.len()));
                let mut last = None;
                for r in shown {
                    let out = r.hop.map(|h| self.unit(d, h.0)).unwrap_or_default();
                    let (proto, pref) = match r.code {
                        'S' => ("Static", r.distance),
                        'O' => ("OSPF", r.distance),
                        'R' => ("RIP", r.distance),
                        'i' => ("IS-IS", r.distance),
                        'B' => ("BGP", r.distance),
                        'L' => ("Local", 0),
                        _ => ("Direct", 0),
                    };
                    let how = match (r.code, r.via, r.hop) {
                        ('L', ..) => format!("Local via {out}"),
                        (_, Some(v), _) => format!("to {v} via {out}"),
                        (_, None, Some((_, Some(v)))) => format!("to {v} via {out}"),
                        (_, None, None) => "Discard".into(),
                        _ => format!("via {out}"),
                    };
                    if last != Some(r.net) {
                        t.push(format!("{:<19}*[{proto}/{pref}] {}{}", r.net.to_string(), span(self.now - dev.booted), if matches!(r.code, 'O' | 'R' | 'i') { format!(", metric {}", r.metric) } else { String::new() }));
                    }
                    t.push(format!("{:20}{} {how}", "", if last == Some(r.net) { " " } else { ">" }));
                    last = Some(r.net);
                }
            }
            "sh-lldp" => {
                t.push("Local Interface    Parent Interface    Chassis Id          Port info          System Name".into());
                for (i, p, pi) in self.neighbours(d) {
                    t.push(format!("{:<19}{:<20}{:<20}{:<19}{}", dev.ifaces[i].name, "-", self.devices[p].base_mac().to_string(), self.devices[p].ifaces[pi].name, self.devices[p].hostname));
                }
                t.extend(self.silent(d));
            }
            "sh-vlan" => {
                t.push("\nRouting instance        VLAN name             Tag          Interfaces".into());
                for (v, name) in &dev.vlans {
                    let name = if *name == vlan_name(*v) && *v != 1 { format!("vlan{v}") } else { name.clone() };
                    if a.first().is_some_and(|w| *w != name && *w != v.to_string()) {
                        continue;
                    }
                    t.push(format!("default-switch          {name:<22}{v}"));
                    for i in dev.faces().into_iter().filter(|&i| dev.is_switchport(i) && self.carries(d, i, *v)) {
                        t.push(format!("{:59}{}{}", "", self.unit(d, i), if self.up(d, i) { "*" } else { "" }));
                    }
                }
            }
            "sh-mac" => {
                let rows: Vec<_> = dev.macs.iter().filter(|(_, l)| self.now - l.at < MAC_AGE && self.up(d, l.iface)).collect();
                t.push(format!("\nMAC flags (S - static MAC, D - dynamic MAC, L - locally learned, P - Persistent static)\n\nEthernet switching table : {} entries, {} learned", rows.len(), rows.len()));
                t.push("Routing instance : default-switch\n   Vlan                MAC                 MAC      Age    Logical\n   name                address             flags           interface".into());
                for ((v, mac), l) in rows {
                    let name = dev.vlans.get(v).filter(|n| **n != vlan_name(*v) || *v == 1).cloned().unwrap_or(format!("vlan{v}"));
                    t.push(format!("   {name:<20}{:<20}D        -      {}", mac.to_string(), self.unit(d, l.iface)));
                }
            }
            "sh-eth" => {
                t.push("Logical          Vlan          TAG   STP state        Tagging".into());
                for i in dev.faces().into_iter().filter(|&i| dev.is_switchport(i)) {
                    t.push(format!("{}", self.unit(d, i)));
                    for (v, name) in dev.vlans.iter().filter(|(v, _)| self.carries(d, i, **v)) {
                        t.push(format!("{:17}{name:<14}{v:<6}{:<17}{}", "", if self.blocked(d, i, *v) { "Discarding" } else { "Forwarding" }, if self.sends_tagged(d, i, *v) { "tagged" } else { "untagged" }));
                    }
                }
            }
            "sh-stp-if" | "sh-stp-br" => {
                let tree = self.tree(1);
                let Some(&(root, cost, port)) = tree.root.get(&d) else {
                    return ok("Spanning tree is not enabled at global level.");
                };
                let id_of = |x: usize| format!("{}.{}", self.devices[x].stp.prio(1), self.devices[x].base_mac());
                if id == "sh-stp-br" {
                    t.push("STP bridge parameters\nRouting instance name               : GLOBAL".into());
                    t.push(format!("Enabled protocol                    : {}", dev.stp.mode.to_uppercase()));
                    t.push(format!("  Root ID                           : {}", id_of(root)));
                    if let Some(p) = port {
                        t.push(format!("  Root cost                         : {cost}\n  Root port                         : {}", dev.ifaces[p].name));
                    }
                    t.push("  Hello time                        : 2 seconds\n  Maximum age                       : 20 seconds\n  Forward delay                     : 15 seconds".into());
                    t.push(format!("  Local parameters\n    Bridge ID                       : {}", id_of(d)));
                } else {
                    t.push("\nSpanning tree interface parameters for instance 0\n\nInterface                  Port ID    Designated         Designated         Port    State  Role\n                                       port ID           bridge ID          Cost".into());
                    for i in dev.faces() {
                        let Some(r) = tree.role.get(&(d, self.face(d, i))) else { continue };
                        let (p, n) = self.port_id(d, i);
                        let (st, role) = match r {
                            Role::Root => ("FWD", "ROOT"),
                            Role::Designated => ("FWD", "DESG"),
                            Role::Alternate => ("BLK", "ALT"),
                        };
                        let of = dev.ifaces[i].peer.filter(|_| *r != Role::Designated).map(|x| x.0).unwrap_or(d);
                        t.push(format!("{:<27}{:<11}{:<11}{:<27}{:<9}{st:<7}{role}", dev.ifaces[i].name, format!("{p}:{n}"), format!("{p}:{n}"), id_of(of), stp_cost(dev, i)));
                    }
                }
            }
            "sh-ospf-nei" | "sh-ospf-if" | "sh-ospf" => {
                let Some(_) = &dev.ospf else { return ok("OSPF instance is not running") };
                let st = self.ospf();
                let near = st.neighbors.get(&d).cloned().unwrap_or_default();
                let mine: Vec<(usize, u32)> = st.active.iter().filter(|(k, _)| k.0 == d).map(|(k, a)| (k.1, *a)).collect();
                if id == "sh-ospf-nei" {
                    t.push("Address          Interface              State           ID               Pri  Dead".into());
                    for n in &near {
                        let pri = self.devices[n.dev].ifaces.iter().find(|f| f.ips.first().is_some_and(|x| x.ip == n.ip)).and_then(|f| f.ospf_prio).unwrap_or(1);
                        let word = match self.state_word(&st, d, n) {
                            "FULL" => "Full",
                            _ => "2Way",
                        };
                        t.push(format!("{:<17}{:<23}{word:<16}{:<17}{pri:<5}38", n.ip.to_string(), self.unit(d, n.iface), n.id.to_string()));
                    }
                    t.extend(self.hints(&st, d));
                } else if id == "sh-ospf-if" {
                    t.push("Interface           State   Area            DR ID           BDR ID          Nbrs".into());
                    for (i, x) in &mine {
                        let role = match st.roles.get(&(d, *i)).copied() {
                            Some("DROTHER") => "DRother",
                            Some(r) => r,
                            None => "DRother",
                        };
                        let who = |r: &str| {
                            if role == r {
                                return st.ids.get(&d).map(|i| i.to_string());
                            }
                            near.iter().find(|n| n.iface == *i && n.state == r).map(|n| n.id.to_string())
                        };
                        t.push(format!("{:<20}{role:<8}{:<16}{:<16}{:<16}{:>4}{}", self.unit(d, *i), area_text(*x), who("DR").unwrap_or("0.0.0.0".into()), who("BDR").unwrap_or("0.0.0.0".into()), near.iter().filter(|n| n.iface == *i).count(), if passive(dev, *i) { "   (passive)" } else { "" }));
                    }
                } else {
                    let mut areas: Vec<u32> = mine.iter().map(|x| x.1).collect();
                    areas.sort();
                    areas.dedup();
                    t.push(format!("Instance: master\n  Router ID: {}", st.ids.get(&d).map(|i| i.to_string()).unwrap_or_default()));
                    t.push("  Route table index: 0\n  Reference bandwidth: 100000000".into());
                    for x in areas {
                        t.push(format!("  Area: {}\n    Stub type: Not Stub\n    Number of interfaces: {}", area_text(x), mine.iter().filter(|m| m.1 == x).count()));
                    }
                }
            }
            _ => return Reply { out: "netzy does not simulate this yet.".into(), error: Some("unsupported"), closed: false },
        }
        ok(t.join("\n"))
    }

    /// Devices on the other end of the cables: own port, device, its port.
    fn srl_show(&self, d: usize, id: &str, a: &[String]) -> Reply {
        let dev = &self.devices[d];
        let state = |i: usize| if self.up(d, i) { "up" } else { "down" };
        let admin = |i: usize| if dev.ifaces[i].shutdown { "disable" } else { "enable" };
        let rule = |c: char| c.to_string().repeat(100);
        let mut t: Vec<String> = vec![];
        match id {
            "sh-ver" => {
                t.push(rule('-'));
                t.push(format!("Hostname             : {}\nChassis Type         : netzy", dev.hostname));
                t.push(format!("Software Version     : netzy {} simulated device, Nokia SR Linux command dialect", env!("CARGO_PKG_VERSION")));
                t.push("                       This is not Nokia software.".into());
                t.push(format!("System HW MAC Address: {}\nLast Booted          : {} ago (simulated time)", dev.base_mac(), span(self.now - dev.booted)));
                t.push(rule('-'));
            }
            "sh-int" => {
                let want = a.first().map(|n| dev.iface_name(n));
                if want == Some(None) {
                    return Reply { out: format!("Error: interface {} does not exist", a[0]), error: Some("rejected"), closed: false };
                }
                t.push(rule('='));
                for i in dev.ordered().into_iter().filter(|&i| want.as_ref().is_none_or(|w| w.as_deref() == Some(&dev.ifaces[i].name))) {
                    let f = &dev.ifaces[i];
                    if want.is_none() && f.shutdown {
                        continue;
                    }
                    if matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) {
                        t.push(format!("{} is {}{}", f.name, state(i), if self.up(d, i) { ", speed 1G, type None".into() } else { format!(", reason {}", if f.shutdown { "port-admin-disabled" } else { "lower-layer-down" }) }));
                    }
                    if !f.ips.is_empty() || dev.is_switchport(i) || !matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) {
                        t.push(format!("  {} is {}", self.unit(d, i), state(i)));
                        t.push(format!("    Network-instances:\n      * Name: {}", if dev.is_switchport(i) { "mac-vrf" } else { "default" }));
                        t.push(format!("    Encapsulation   : {}", f.tag.map(|x| format!("vlan-id {}", x.0)).unwrap_or("null".into())));
                        t.push(format!("    Type            : {}", if dev.is_switchport(i) { "bridged" } else { "routed" }));
                        t.extend(f.ips.iter().map(|n| format!("    IPv4 addr    : {n} (static, preferred)")));
                    }
                    t.push(rule('-'));
                }
                let on = (0..dev.ports).filter(|&i| self.up(d, i)).count();
                t.push(format!("{}\nSummary\n  {on} interfaces up, {} interfaces down\n{}", rule('='), dev.ports - on, rule('=')));
            }
            "sh-brief" => {
                let rows: Vec<Vec<String>> = (0..dev.ports).map(|i| vec![dev.ifaces[i].name.clone(), admin(i).into(), state(i).into(), "1G".into(), dev.ifaces[i].desc.clone()]).collect();
                t.push(boxed(&["Port", "Admin State", "Oper State", "Speed", "Description"], &rows));
            }
            "sh-arp" => {
                let rows: Vec<Vec<String>> = dev
                    .arp
                    .iter()
                    .map(|(ip, l)| {
                        let u = self.unit(d, l.iface);
                        let (p, n) = u.rsplit_once('.').unwrap_or((&u, "0"));
                        vec![p.into(), n.into(), ip.to_string(), "dynamic".into(), l.mac.to_string().to_uppercase()]
                    })
                    .collect();
                t.push(boxed(&["Interface", "Subinterface", "Neighbor", "Origin", "Link layer address"], &rows));
                t.push(format!("  Total entries : {} (0 static, {} dynamic)", rows.len(), rows.len()));
            }
            "sh-lldp" => {
                let rows: Vec<Vec<String>> = self.neighbours(d).into_iter().map(|(i, p, q)| vec![dev.ifaces[i].name.clone(), self.devices[p].base_mac().to_string().to_uppercase(), self.devices[p].hostname.clone(), self.devices[p].ifaces[q].name.clone()]).collect();
                t.push(boxed(&["Name", "Neighbor", "Neighbor System Name", "Neighbor Port"], &rows));
                t.extend(self.silent(d));
            }
            "sh-ni" => {
                let mut rows: Vec<Vec<String>> = vec![vec!["default".into(), "default".into(), "enable".into(), "up".into()]];
                rows.extend(dev.vlans.iter().filter(|(v, _)| **v != 1 || (0..dev.ports).any(|i| dev.is_switchport(i) && self.carries(d, i, 1))).map(|(v, n)| vec![if *n == vlan_name(*v) { format!("vlan{v}") } else { n.clone() }, "mac-vrf".into(), "enable".into(), "up".into()]));
                t.push(boxed(&["Name", "Type", "Admin state", "Oper state"], &rows));
            }
            "sh-ni-if" => {
                for i in dev.ordered().into_iter().filter(|&i| !dev.ifaces[i].ips.is_empty()) {
                    t.push(format!("{}\nNet instance    : default\nInterface       : {}\nOper state      : {}", rule('='), self.unit(d, i), state(i)));
                    t.extend(dev.ifaces[i].ips.iter().map(|n| format!("  {n:<20}  static")));
                }
                t.push(rule('='));
            }
            "sh-route" => {
                let rows: Vec<Vec<String>> = self
                    .table(d)
                    .iter()
                    .map(|r| {
                        let kind = match r.code {
                            'S' => "static",
                            'O' => "ospfv2",
                            'i' => "isis",
                            'B' => "bgp",
                            'L' => "host",
                            _ => "local",
                        };
                        let out = r.hop.map(|h| self.unit(d, h.0)).unwrap_or("blackhole".into());
                        let via = r.via.or(r.hop.and_then(|h| h.1)).map(|v| v.to_string()).unwrap_or(if r.code == 'C' { self.devices[d].ifaces.iter().flat_map(|f| &f.ips).find(|n| n.network() == r.net.ip && n.len == r.net.len).map(|n| n.ip.to_string()).unwrap_or_default() } else { String::new() });
                        vec![r.net.to_string(), kind.into(), "True".into(), "default".into(), r.metric.to_string(), r.distance.to_string(), via, out]
                    })
                    .collect();
                t.push(format!("{}\nIPv4 unicast route table of network instance default\n{}", rule('-'), rule('-')));
                t.push(boxed(&["Prefix", "Route Type", "Active", "Origin Network Instance", "Metric", "Pref", "Next-hop", "Next-hop Interface"], &rows));
                t.push(format!("IPv4 routes total                    : {}", rows.len()));
            }
            "sh-mac" => {
                let rows: Vec<Vec<String>> = dev
                    .macs
                    .iter()
                    .filter(|((v, _), l)| {
                        let name = dev.vlans.get(v).filter(|n| **n != vlan_name(*v)).cloned().unwrap_or(format!("vlan{v}"));
                        name == a[0] && self.now - l.at < MAC_AGE && self.up(d, l.iface)
                    })
                    .map(|((_, m), l)| vec![m.to_string().to_uppercase(), self.unit(d, l.iface), "learnt".into(), "true".into(), "300".into()])
                    .collect();
                t.push(format!("{}\nMac-table of network instance {}\n{}", rule('-'), a[0], rule('-')));
                t.push(boxed(&["Address", "Destination", "Type", "Active", "Aging"], &rows));
                t.push(format!("Total Learnt Macs             : {}", rows.len()));
            }
            "sh-ospf-nei" | "sh-ospf-if" => {
                if dev.ospf.is_none() && dev.ospf6.is_some() {
                    return self.six_show(d, "s6-ospf-near", &[]);
                }
                if dev.ospf.is_none() {
                    return ok("OSPF is not configured in network-instance default");
                }
                let st = self.ospf();
                let near = st.neighbors.get(&d).cloned().unwrap_or_default();
                if id == "sh-ospf-nei" {
                    let rows: Vec<Vec<String>> = near.iter().map(|n| vec![self.unit(d, n.iface), n.id.to_string(), n.ip.to_string(), if self.state_word(&st, d, n) == "FULL" { "full" } else { "two-way" }.into(), n.state.to_lowercase()]).collect();
                    t.push(format!("Net-Inst default OSPFv2 Instance main Neighbors\n{}", boxed(&["Interface-Name", "Rtr Id", "Address", "State", "Role"], &rows)));
                    t.push(format!("No. of Neighbors: {}", rows.len()));
                    t.extend(self.hints(&st, d));
                } else {
                    let rows: Vec<Vec<String>> = st
                        .active
                        .iter()
                        .filter(|(k, _)| k.0 == d)
                        .map(|(k, x)| vec![self.unit(d, k.1), area_text(*x), ospf_cost(dev, k.1).to_string(), st.roles.get(k).copied().unwrap_or("loopback").to_lowercase(), passive(dev, k.1).to_string()])
                        .collect();
                    t.push(boxed(&["Interface", "Area", "Metric", "State", "Passive"], &rows));
                }
            }
            _ => return Reply { out: "netzy does not simulate this yet.".into(), error: Some("unsupported"), closed: false },
        }
        ok(t.join("\n"))
    }
}
