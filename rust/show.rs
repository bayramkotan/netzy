//! What a Cisco device prints: `show` commands, configuration text and the help words.
use crate::ios::Reply;
use crate::model::*;
use crate::net::*;

fn ok(out: String) -> Reply {
    Reply { out, ..Default::default() }
}

/// `compact` leaves out ports nobody touched and says `no shutdown` where it matters,
/// so the text rebuilds the device exactly. Otherwise the text is what the device would print.
pub fn config(d: &Device, compact: bool) -> Vec<String> {
    let mut t = vec![format!("hostname {}", d.hostname), "!".to_string()];
    t.extend(crate::kept::config(d));
    let arista = d.vendor == Vendor::Arista;
    let kin = d.vendor.is_kin();
    if !d.domain_lookup && !arista {
        t.push("no ip domain-lookup".into());
    }
    if d.kind == Kind::L3Switch && d.ip_routing {
        t.push("ip routing".into());
    }
    if !d.domain_lookup && !arista || (d.kind == Kind::L3Switch && d.ip_routing) {
        t.push("!".into());
    }
    // VLANs without a name of their own share a line: vlan 20,100-110
    let mut plain = Vlans::none();
    d.vlans.iter().filter(|(v, n)| **v != 1 && **n == vlan_name(**v)).for_each(|(v, _)| plain.set(*v, true));
    if plain != Vlans::none() {
        t.extend([format!("vlan {plain}"), "!".into()]);
    }
    for (v, name) in d.vlans.iter().filter(|(v, n)| **v != 1 && **n != vlan_name(**v)) {
        t.extend([format!("vlan {v}"), format!(" name {name}"), "!".into()]);
    }
    t.extend(crate::meet::config(d));
    t.extend(crate::services::pools_config(d));
    t.extend(crate::proto_cli::ios_stp_config(d, compact));
    t.extend(crate::six::config(d));
    t.extend(crate::tunnel::config(d));
    let blank = {
        let mut x = d.clone();
        x.factory();
        x
    };
    for i in d.ordered() {
        let lines = iface_config(d, i);
        let f = &d.ifaces[i];
        let off = f.shutdown;
        let rest = off as u8;
        let touched = match (d.kind, f.kind) {
            (_, PortKind::Physical | PortKind::Svi(1)) if arista || kin => blank.iface(&f.name).is_none_or(|b| iface_config(&blank, b) != lines),
            (Kind::Router, PortKind::Physical) => !off || lines.len() as u8 > 2 + rest,
            (_, PortKind::Physical) => lines.len() > 2,
            (_, PortKind::Svi(1)) => !off || lines.len() as u8 > 3 + rest,
            _ => true,
        };
        if !compact || touched {
            t.extend(lines);
            if compact && !off && !arista && !kin && (d.kind == Kind::Router && f.kind == PortKind::Physical || f.kind == PortKind::Svi(1)) {
                let end = t.len() - 1;
                t.insert(end, " no shutdown".into());
            }
        }
    }
    t.extend(crate::proto_cli::ios_ospf_config(d));
    t.extend(crate::igp::ios_config(d));
    t.extend(crate::bgp::config(d));
    if let Some(g) = d.gateway {
        t.push(format!("ip default-gateway {g}"));
    }
    for r in &d.routes {
        let mut l = if arista { format!("ip route {}", r.net) } else { format!("ip route {} {}", r.net.ip, r.net.mask()) };
        if let Some(o) = &r.out {
            l += &format!(" {o}");
        }
        if let Some(v) = r.via {
            l += &format!(" {v}");
        }
        if r.distance != 1 {
            l += &format!(" {}", r.distance);
        }
        if !r.name.is_empty() {
            l += &format!(" name {}", r.name);
        }
        t.push(l);
    }
    if d.gateway.is_some() || !d.routes.is_empty() {
        t.push("!".into());
    }
    t.extend(crate::six::routes_config(d));
    if !d.routes6.is_empty() {
        t.push("!".into());
    }
    t.extend(crate::acl::ios_config(d));
    t.extend(crate::fence::config(d));
    t.extend(crate::rules::config(d));
    t.extend(crate::services::nat_config(d));
    if !d.banner.is_empty() {
        if arista {
            t.push("banner motd".into());
            t.extend(d.banner.split('\n').map(String::from));
            t.push("EOF".into());
        } else {
            t.extend(format!("banner motd ^C{}^C", d.banner).split('\n').map(String::from));
        }
        t.push("!".into());
    }
    if kin { crate::kin::out(d, t) } else { t }
}

pub fn iface_config(d: &Device, i: usize) -> Vec<String> {
    let f = &d.ifaces[i];
    let mut t = vec![format!("interface {}", f.name)];
    let arista = d.vendor == Vendor::Arista;
    let mut p = |s: String| t.push(format!("{}{s}", if arista { "   " } else { " " }));
    if !f.desc.is_empty() {
        p(format!("description {}", f.desc));
    }
    crate::meet::iface_config(d, f).into_iter().for_each(&mut p);
    if let Some((v, native)) = f.tag {
        p(if arista { format!("encapsulation dot1q vlan {v}") } else { format!("encapsulation dot1Q {v}{}", if native { " native" } else { "" }) });
    }
    if matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) && arista && !d.kind.switches() {
        p("no switchport".into()); // every port of EOS is a switch port at first
    }
    // At Arista only the bundle says what its members do.
    let member = f.kind == PortKind::Physical && f.bundle.is_some();
    if matches!(f.kind, PortKind::Physical | PortKind::Lag(_)) && d.kind.switches() && !(member && arista) {
        if f.mode == Mode::Routed {
            p("no switchport".into());
        } else {
            if f.access != 1 {
                p(format!("switchport access vlan {}", f.access));
            }
            if f.native != 1 {
                p(format!("switchport trunk native vlan {}", f.native));
            }
            if f.allowed != Vlans::all() {
                p(format!("switchport trunk allowed vlan {}", f.allowed));
            }
            match f.mode {
                Mode::Access if arista => {}
                Mode::Access => p("switchport mode access".into()),
                Mode::Trunk => p("switchport mode trunk".into()),
                Mode::Desirable => p("switchport mode dynamic desirable".into()),
                _ => {}
            }
            if !f.negotiate && !arista {
                p("switchport nonegotiate".into());
            }
        }
    }
    if !d.is_switchport(i) {
        if f.ips.is_empty() && !arista {
            p("no ip address".into());
        }
        // Secondary addresses come first in the text of a real device; order does not matter to it, but to us it does.
        for (k, n) in f.ips.iter().enumerate() {
            let at = if arista { n.to_string() } else { format!("{} {}", n.ip, n.mask()) };
            p(format!("ip address {at}{}", if k > 0 { " secondary" } else { "" }));
        }
    }
    crate::six::iface_config(d, i).into_iter().for_each(&mut p);
    crate::tunnel::iface_config(d, i).into_iter().for_each(&mut p);
    crate::gate::config(d, i).into_iter().for_each(&mut p);
    crate::acl::ios_iface(d, i).into_iter().for_each(&mut p);
    crate::fence::iface(d, i).into_iter().for_each(&mut p);
    crate::services::iface_config(d, i).into_iter().for_each(&mut p);
    crate::proto_cli::ios_iface(d, i).into_iter().for_each(&mut p);
    crate::igp::ios_iface(d, i).into_iter().for_each(&mut p);
    if f.speed != "auto" {
        p(format!("speed {}", f.speed));
    }
    if f.duplex != "auto" {
        p(format!("duplex {}", f.duplex));
    }
    crate::lag::iface_config(d, i).into_iter().for_each(&mut p);
    if f.shutdown {
        p("shutdown".into());
    }
    t.push("!".into());
    t
}

pub fn running(d: &Device) -> String {
    if d.vendor == Vendor::Aruba {
        return format!("Current configuration:\n!\n!Version ArubaOS-CX, simulated by netzy\n{}", crate::export::write(d, false).0.join("\n"));
    }
    let body = config(d, false).join("\n");
    format!("Building configuration...\n\nCurrent configuration : {} bytes\n!\n{body}\nend", body.len() + 6)
}

fn pad_mode(s: &str) -> String {
    match s {
        "full" => "Full".into(),
        "half" => "Half".into(),
        _ => "Auto".into(),
    }
}

fn span(us: u64) -> String {
    let s = us / 1_000_000;
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

fn mask_name(v: u16) -> String {
    if v == 0 { "all".into() } else { v.to_string() }
}

impl Lab {
    /// A message of the device, with the time it has.
    pub(crate) fn note_down(&mut self, d: usize, t: String) {
        let at = format!("*{}.{:03}: {t}", span(self.now), self.now / 1000 % 1000);
        let j = &mut self.devices[d].journal;
        j.push(at);
        if j.len() > 200 {
            j.remove(0);
        }
    }

    /// "up", "down" or "administratively down".
    pub fn status(&self, d: usize, i: usize) -> &'static str {
        if self.devices[d].ifaces[i].shutdown {
            "administratively down"
        } else if self.up(d, i) {
            "up"
        } else {
            "down"
        }
    }

    pub(crate) fn ios_show(&self, d: usize, id: &str, a: &[String]) -> Reply {
        let dev = &self.devices[d];
        let one = |n: Option<&String>| -> Result<Vec<usize>, Reply> {
            match n {
                None => Ok(dev.ordered()),
                Some(n) => dev.iface(n).map(|i| vec![i]).ok_or_else(|| Reply {
                    out: "% Interface does not exist".into(),
                    error: Some("rejected"),
                    closed: false,
                }),
            }
        };
        let mut t: Vec<String> = vec![];
        match id {
            "sh-ver" => {
                let what = match dev.kind {
                    Kind::Router => "router",
                    Kind::Switch => "layer 2 switch",
                    _ => "layer 3 switch",
                };
                t.push(format!("netzy {} simulated {what}, {} command dialect", env!("CARGO_PKG_VERSION"), dev.vendor.language()));
                t.push(format!("This is not {} software.", match dev.vendor {
                    Vendor::Arista => "Arista",
                    Vendor::Aruba => "HPE Aruba",
                    Vendor::Ruijie => "Ruijie",
                    Vendor::Dell => "Dell",
                    Vendor::Zte => "ZTE",
                    _ => "Cisco",
                }));
                t.push(String::new());
                t.push(format!("{} uptime is {}", dev.hostname, span(self.now - dev.booted)));
                t.push(format!("{} Gigabit Ethernet interfaces", dev.ports));
                t.push(format!("Base ethernet MAC address: {}", dev.base_mac()));
            }
            "sh-clock" => t.push(format!("*{}.{:03} UTC, simulated time since the lab started", span(self.now), self.now / 1000 % 1000)),
            "sh-log" => {
                t.push(format!("Syslog logging: enabled (0 messages dropped, 0 flushes, 0 overruns)\n    Buffer logging: level debugging, {} messages logged\n\nLog Buffer (8192 bytes):", dev.journal.len()));
                t.extend(dev.journal.iter().cloned());
            }
            "sh-arp" => {
                t.push("Protocol  Address          Age (min)  Hardware Addr   Type   Interface".into());
                let mut rows = vec![];
                for (i, f) in dev.ifaces.iter().enumerate().filter(|(i, f)| self.up(d, *i) && f.kind != PortKind::Loopback) {
                    rows.extend(f.ips.iter().map(|n| (n.ip, "-".to_string(), f.mac, i)));
                }
                rows.extend(dev.arp.iter().map(|(ip, l)| (*ip, ((self.now - l.at) / 60_000_000).to_string(), l.mac, l.iface)));
                rows.sort_by_key(|r| r.0);
                for (ip, age, mac, i) in rows {
                    t.push(format!("Internet  {:<15} {age:>8}   {}  ARPA   {}", ip.to_string(), mac.dotted(), dev.ifaces[i].name));
                }
            }
            "sh-int" => {
                let list = match one(a.first()) {
                    Ok(l) => l,
                    Err(r) => return r,
                };
                for i in list {
                    let f = &dev.ifaces[i];
                    let up = self.up(d, i);
                    let line = if up { "up (connected)" } else if self.status(d, i) == "down" { "down (notconnect)" } else { "down (disabled)" };
                    let line = if dev.is_switchport(i) { line } else if up { "up" } else { "down" };
                    t.push(format!("{} is {}, line protocol is {line}", f.name, self.status(d, i)));
                    let hw = match f.kind {
                        PortKind::Physical => "Gigabit Ethernet",
                        PortKind::Sub { .. } => "Gigabit Ethernet",
                        PortKind::Svi(_) => "EtherSVI",
                        PortKind::Loopback => "Loopback",
                        PortKind::Lag(_) => "EtherChannel",
                        PortKind::Tunnel(_) => "Tunnel",
                    };
                    if matches!(f.kind, PortKind::Loopback | PortKind::Tunnel(_)) {
                        t.push(format!("  Hardware is {hw}"));
                    } else {
                        t.push(format!("  Hardware is {hw}, address is {} (bia {})", f.mac.dotted(), f.mac.dotted()));
                    }
                    if !f.desc.is_empty() {
                        t.push(format!("  Description: {}", f.desc));
                    }
                    if let Some(n) = f.ips.first() {
                        t.push(format!("  Internet address is {n}"));
                    }
                    let (bw, delay) = if f.kind == PortKind::Loopback { (8_000_000, 5000) } else if f.tunnel.is_some() { (100, 50_000) } else { (1_000_000, 10) };
                    t.push(format!("  MTU {} bytes, BW {bw} Kbit/sec, DLY {delay} usec,", if f.tunnel.is_some() { 17916 } else { 1500 }));
                    if let Some((v, _)) = f.tag {
                        t.push(format!("  Encapsulation 802.1Q Virtual LAN, Vlan ID  {v}."));
                    } else {
                        t.push(format!("  Encapsulation {}", if f.kind == PortKind::Loopback { "LOOPBACK" } else if f.tunnel.is_some() { "TUNNEL" } else { "ARPA" }));
                    }
                    t.extend(self.tunnel_lines(d, i));
                    if f.kind == PortKind::Physical {
                        t.push(format!("  {}-duplex, {}", pad_mode(&f.duplex), if f.speed == "auto" { "Auto-speed".into() } else { format!("{}Mb/s", f.speed) }));
                        t.push(format!("     {} packets input, {} bytes", f.count.rx, f.count.rx_bytes));
                        t.push(format!("     {} packets output, {} bytes", f.count.tx, f.count.tx_bytes));
                    }
                }
            }
            "sh-int-desc" => {
                t.push("Interface                      Status         Protocol Description".into());
                for i in dev.ordered() {
                    let s = if self.status(d, i).starts_with("admin") { "admin down" } else { self.status(d, i) };
                    let p = if self.up(d, i) { "up" } else { "down" };
                    t.push(format!("{:<31}{s:<15}{p:<9}{}", Device::short(&dev.ifaces[i].name), dev.ifaces[i].desc).trim_end().into());
                }
            }
            "sh-int-status" => {
                t.push("\nPort      Name               Status       Vlan       Duplex  Speed Type".into());
                for i in 0..dev.ports {
                    let f = &dev.ifaces[i];
                    let s = match self.status(d, i) {
                        "up" => "connected",
                        "down" => "notconnect",
                        _ => "disabled",
                    };
                    let v = match f.mode {
                        Mode::Routed => "routed".into(),
                        _ if self.trunking(d, i) => "trunk".into(),
                        _ => f.access.to_string(),
                    };
                    let auto = |s: &str, on: &str| if s == "auto" && self.up(d, i) { on.to_string() } else { s.to_string() };
                    let name: String = f.desc.chars().take(18).collect();
                    t.push(format!("{:<10}{name:<19}{s:<13}{v:<11}{:>6}  {:>5} 10/100/1000BaseTX", Device::short(&f.name), auto(&f.duplex, "a-full"), auto(&f.speed, "a-1000")));
                }
            }
            "sh-int-trunk" => {
                let list: Vec<usize> = (0..dev.ports).filter(|&i| dev.is_switchport(i) && self.up(d, i) && self.trunking(d, i)).collect();
                if list.is_empty() {
                    return ok(String::new());
                }
                t.push("\nPort        Mode             Encapsulation  Status        Native vlan".into());
                for &i in &list {
                    let f = &dev.ifaces[i];
                    let m = match f.mode {
                        Mode::Trunk => "on",
                        Mode::Auto => "auto",
                        _ => "desirable",
                    };
                    t.push(format!("{:<12}{m:<17}{:<15}{:<14}{}", Device::short(&f.name), "802.1q", "trunking", f.native));
                }
                t.push("\nPort        Vlans allowed on trunk".into());
                for &i in &list {
                    t.push(format!("{:<12}{}", Device::short(&dev.ifaces[i].name), dev.ifaces[i].allowed));
                }
                t.push("\nPort        Vlans allowed and active in management domain".into());
                for &i in &list {
                    let mut v = Vlans::none();
                    dev.vlans.keys().filter(|n| dev.ifaces[i].allowed.has(**n)).for_each(|n| v.set(*n, true));
                    t.push(format!("{:<12}{v}", Device::short(&dev.ifaces[i].name)));
                }
            }
            "sh-int-sw" => {
                let list = match one(a.first()) {
                    Ok(l) => l,
                    Err(r) => return r,
                };
                for i in list.into_iter().filter(|&i| dev.ifaces[i].kind == PortKind::Physical) {
                    let f = &dev.ifaces[i];
                    let on = dev.is_switchport(i);
                    t.push(format!("Name: {}", Device::short(&f.name)));
                    t.push(format!("Switchport: {}", if on { "Enabled" } else { "Disabled" }));
                    if on {
                        let m = match f.mode {
                            Mode::Access => "static access",
                            Mode::Trunk => "trunk",
                            Mode::Desirable => "dynamic desirable",
                            _ => "dynamic auto",
                        };
                        let vname = |v: u16| dev.vlans.get(&v).cloned().unwrap_or("Inactive".into());
                        let trunk = self.trunking(d, i);
                        t.push(format!("Administrative Mode: {m}"));
                        t.push(format!("Operational Mode: {}", if !self.up(d, i) { "down" } else if trunk { "trunk" } else { "static access" }));
                        t.push("Administrative Trunking Encapsulation: dot1q".into());
                        t.push(format!("Negotiation of Trunking: {}", if f.negotiate && f.mode != Mode::Access { "On" } else { "Off" }));
                        t.push(format!("Access Mode VLAN: {} ({})", f.access, vname(f.access)));
                        t.push(format!("Trunking Native Mode VLAN: {} ({})", f.native, vname(f.native)));
                        t.push(format!("Trunking VLANs Enabled: {}", if f.allowed == Vlans::all() { "ALL".into() } else { f.allowed.to_string() }));
                    }
                    t.push(String::new());
                }
            }
            "sh-ip-brief" => {
                t.push("Interface              IP-Address      OK? Method Status                Protocol".into());
                for i in dev.ordered() {
                    let f = &dev.ifaces[i];
                    let ip = f.ips.first().map(|n| n.ip.to_string());
                    t.push(format!(
                        "{:<23}{:<16}YES {:<7}{:<22}{}",
                        f.name,
                        ip.clone().unwrap_or("unassigned".into()),
                        if ip.is_some() { "manual" } else { "unset" },
                        self.status(d, i),
                        if self.up(d, i) { "up" } else { "down" }
                    ));
                }
            }
            "sh-route" | "sh-route-s" | "sh-route-c" | "sh-route-o" | "sh-route-b" | "sh-route-r" | "sh-route-e" | "sh-route-i" => {
                if !dev.routes_packets() {
                    t.push(match dev.gateway {
                        Some(g) => format!("Default gateway is {g}\n"),
                        None => "Default gateway is not set\n".into(),
                    });
                    t.push("Host               Gateway           Last Use    Total Uses  Interface\nICMP redirect cache is empty".into());
                    return ok(t.join("\n"));
                }
                self.route_table(d, id, &mut t);
            }
            "sh-route-to" => {
                let dst: Ip = a[0].parse().unwrap_or(Ip::UNSPECIFIED);
                let table = self.table(d);
                let best = table.iter().filter(|r| r.net.len > 0 && r.net.contains(dst)).map(|r| r.net).max_by_key(|n| n.len);
                let Some(net) = best else {
                    return ok("% Network not in table".into());
                };
                t.push(format!("Routing entry for {net}"));
                for (k, r) in table.iter().filter(|r| r.net == net).enumerate() {
                    if k == 0 {
                        let (how, more) = match (r.code, r.sub) {
                            ('S', _) => ("static".to_string(), ""),
                            ('B', _) => (format!("bgp {}", dev.bgp.as_ref().map(|b| b.asn).unwrap_or(0)), if r.distance == 20 { ", type external" } else { ", type internal" }),
                            ('O', x) => {
                                let p = dev.ospf.as_ref().map(|o| o.process).unwrap_or(1);
                                (format!("ospf {p}"), if x == "IA" { ", type inter area" } else if x == "E2" { ", type extern 2" } else { ", type intra area" })
                            }
                            _ => ("connected".into(), " (connected, via interface)"),
                        };
                        t.push(format!("  Known via \"{how}\", distance {}, metric {}{more}", r.distance, r.metric));
                        t.push("  Routing Descriptor Blocks:".into());
                    }
                    let to = match (r.via, &r.out) {
                        (Some(v), Some(o)) => format!("{v}, via {o}"),
                        (Some(v), None) => v.to_string(),
                        (None, o) => format!("directly connected, via {}", o.as_deref().unwrap_or("")),
                    };
                    t.push(format!("  {} {to}", if k == 0 { "*" } else { " " }));
                    t.push(format!("      Route metric is {}, traffic share count is 1", r.metric));
                }
            }
            "sh-mac" | "sh-mac-vlan" | "sh-mac-if" => {
                t.push("          Mac Address Table\n-------------------------------------------\n".into());
                t.push("Vlan    Mac Address       Type        Ports\n----    -----------       --------    -----".into());
                let mut n = 0;
                for ((v, mac), l) in &dev.macs {
                    let skip = id == "sh-mac-vlan" && v.to_string() != a[0] || id == "sh-mac-if" && self.shown(d, l.iface) != a[0];
                    if !skip && self.now - l.at < crate::sim::MAC_AGE && self.up(d, l.iface) {
                        t.push(format!("{:>4}    {}    DYNAMIC     {}", mask_name(*v), mac.dotted(), Device::short(self.shown(d, l.iface))));
                        n += 1;
                    }
                }
                t.push(format!("Total Mac Addresses for this criterion: {n}"));
            }
            "sh-vlan" | "sh-vlan-id" => {
                let want: Option<u16> = a.first().and_then(|v| v.parse().ok());
                if want.is_some_and(|v| !dev.vlans.contains_key(&v)) {
                    return ok(format!("VLAN id {} not found in current VLAN database", a[0]));
                }
                t.push("\nVLAN Name                             Status    Ports".into());
                t.push("---- -------------------------------- --------- -------------------------------".into());
                for (v, name) in dev.vlans.iter().filter(|x| want.is_none_or(|w| w == *x.0)) {
                    let ports: Vec<String> = (0..dev.ports)
                        .filter(|&i| {
                            let trunk = self.trunking(d, i);
                            let here = if want.is_some() { self.carries(d, i, *v) } else { !trunk && dev.ifaces[i].access == *v };
                            dev.is_switchport(i) && here
                        })
                        .map(|i| Device::short(&dev.ifaces[i].name))
                        .collect();
                    let mut rows = ports.chunks(4).map(|c| c.join(", "));
                    t.push(format!("{v:<5}{name:<33}{:<10}{}", "active", rows.next().unwrap_or_default()).trim_end().into());
                    t.extend(rows.map(|r| format!("{:48}{r}", "")));
                }
                if want.is_none() {
                    for (v, n) in [(1002, "fddi-default"), (1003, "token-ring-default"), (1004, "fddinet-default"), (1005, "trnet-default")] {
                        t.push(format!("{v:<5}{n:<33}act/unsup"));
                    }
                }
            }
            _ => return Reply { out: crate::ios::NOT_YET.into(), error: Some("unsupported"), closed: false },
        }
        ok(t.join("\n"))
    }

    fn route_table(&self, d: usize, id: &str, t: &mut Vec<String>) {
        let all = self.table(d);
        t.push(
            "Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP\n       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area\n       i - IS-IS, L1 - IS-IS level-1, L2 - IS-IS level-2\n       E2 - OSPF external type 2\n       * - candidate default, + - replicated route\n"
                .into(),
        );
        let gw = all.iter().find(|r| r.net.len == 0);
        t.push(match gw {
            Some(Route { via: Some(v), .. }) => format!("Gateway of last resort is {v} to network 0.0.0.0\n"),
            Some(_) => "Gateway of last resort is 0.0.0.0 to network 0.0.0.0\n".into(),
            None => "Gateway of last resort is not set\n".into(),
        });
        // Networks are grouped under their class, as IOS does.
        let class = |ip: Ip| Net::new(ip, match ip.octets()[0] { 0..=127 => 8, 128..=191 => 16, _ => 24 });
        let shown: Vec<&Route> = all
            .iter()
            .filter(|r| match id {
                "sh-route-s" => r.code == 'S',
                "sh-route-c" => matches!(r.code, 'C' | 'L'),
                "sh-route-o" => r.code == 'O',
                "sh-route-r" => r.code == 'R',
                "sh-route-e" => r.code == 'D',
                "sh-route-i" => r.code == 'i',
                "sh-route-b" => r.code == 'B',
                _ => true,
            })
            .collect();
        let mut k = 0;
        while k < shown.len() {
            let c = class(shown[k].net.ip);
            let major = Net::new(c.network(), c.len);
            let mut group: Vec<&Route> = shown[k..].iter().copied().take_while(|r| r.net.len > 0 && major.contains(r.net.ip) && r.net.len >= major.len).collect();
            if group.is_empty() {
                group.push(shown[k]);
            }
            k += group.len();
            let mut nets: Vec<Net> = group.iter().map(|r| r.net).collect();
            nets.dedup();
            let mut lens: Vec<u8> = nets.iter().map(|n| n.len).collect();
            lens.sort();
            lens.dedup();
            let sub = nets.iter().any(|n| n.len > major.len) && nets[0].len > 0;
            let s = |n: usize| if n == 1 { "" } else { "s" };
            if sub && lens.len() > 1 {
                t.push(format!("      {major} is variably subnetted, {} subnet{}, {} masks", nets.len(), s(nets.len()), lens.len()));
            } else if sub {
                t.push(format!("      {}/{} is subnetted, {} subnet{}", major.ip, lens[0], nets.len(), s(nets.len())));
            }
            let mut before = None;
            for r in group {
                let star = if r.net.len == 0 { "*" } else { " " };
                let name = if sub && lens.len() == 1 { r.net.ip.to_string() } else { r.net.to_string() };
                let tail = match (r.via, &r.out, r.code) {
                    (_, Some(o), 'C' | 'L') => format!("is directly connected, {o}"),
                    (None, Some(o), _) => format!("is directly connected, {o}"),
                    (Some(v), Some(o), _) => format!("[{}/{}] via {v}, {o}", r.distance, r.metric),
                    (Some(v), None, _) => format!("[{}/{}] via {v}", r.distance, r.metric),
                    _ => String::new(),
                };
                if before == Some((r.net, r.code)) {
                    t.push(format!("{:9}{:width$} {tail}", "", "", width = name.len()));
                } else {
                    t.push(format!("{}{star}{:<6}{name} {tail}", r.code, r.sub));
                }
                before = Some((r.net, r.code));
            }
        }
    }
}

/// Words explained by `?`. The longest matching end of the command line wins.
static HELP: &[(&str, &str)] = &[
    ("detail", "Everything about it"),
    ("prefix-list", "Networks by their address and length"), ("ip prefix-list", "Networks by their address and length"), ("seq", "Its place in the order"), ("ge", "This length or longer"), ("le", "This length or shorter"), ("<0-32>", "Length of a network"),
    ("lldp run", "Speak LLDP on all ports"), ("transmit", "Tell the other end who this is"), ("receive", "Listen to the other end"), ("cdp run", "Speak CDP on all ports"), ("cdp enable", "Speak CDP on this port"), 
    ("neighbor WORD", "A group of neighbours"), ("peer-group", "Neighbours that share their settings"), ("peer", "Neighbours that share their settings"), ("password", "The secret both sides sign with"), ("timers", "How often a sign of life comes, and how long to wait for one"), ("soft-reconfiguration", "Keep what the rules refuse, to look at it"), 
    ("route-reflector-client", "Pass on to it what others inside the AS say"), ("send-community", "Send communities along"), ("both", "Standard and extended"), 
    ("auto-summary", "Classful summary networks"), ("synchronization", "Wait for the routing protocol inside"), ("aggregate-address", "Many networks told as one"), ("summary-only", "Only the large one, not its parts"),
    ("local-preference", "Which way out the whole AS prefers; the highest wins"), ("as-path", "The AS a route came through"), ("prepend", "Make the way look longer"), 
    ("clear ip bgp", "Start sessions anew or ask for the routes again"), ("soft", "Without breaking the session"), ("advertised-routes", "What this router tells it"), ("received-routes", "What it says, before the rules"), ("routes", "What was taken from it"), 
    ("ipv6", "Internet Protocol version 6"), ("X:X::X", "IPv6 address"), ("X:X::X/N", "IPv6 network with its length, 2001:db8:1::/64"), ("neighbors", "Which IPv6 address has which MAC address"), 
    ("eui-64", "The second half comes from the MAC address"), ("link-local", "Only for this cable"), ("nd", "Finding neighbours"), ("ra", "Telling computers the network"),
    ("ospfv3", "OSPF for IPv6"), ("ipv6 address X:X::X/N", "Address with the length of its network, 2001:db8:1::1/64"),
    ("unicast", "Ordinary traffic"), ("address-family", "Settings for one kind of address"), ("exit-address-family", "Back to BGP"), ("router vrrp", "Several routers share one gateway address"), ("router vrrp enable", "Allow it on this device"), ("address A.B.C.D primary", "The one address of the group"),
    ("unicast-routing", "Pass IPv6 packets on and tell computers their network"), ("ipv6 route", "Static route"), ("show ipv6 route", "Routes of IPv6"), ("autoconfig", "Take what a router tells"), ("suppress", "Keep it to yourself"), ("suppress-ra", "Keep it to yourself"), ("suppress all", "Not even when asked"), ("disabled", "Keep it to yourself"),
    ("repeat", "How many times"), ("ipv6 router", "Enable a routing process"), ("ipv6 enable", "Speak IPv6 without an address of your own"), ("ipv6 ospf", "OSPFv3: OSPF for IPv6"), ("show ipv6 interface", "IPv6 on the interfaces"),
    ("bgp", "Border Gateway Protocol: networks of different owners tell each other what they reach"), ("router bgp <1-4294967295>", "The number of your own AS"), ("<1-4294967295>", "A number"), ("log-neighbor-changes", "Say when a neighbour comes or goes"),
    ("neighbor", "A router this one talks BGP with"), ("remote-as", "The number of the AS it belongs to"), ("activate", "Tell it routes"), ("ebgp-multihop", "It may be several routers away"), ("update-source", "Speak from the address of this interface"),
    ("next-hop-self", "Tell it to send everything to this router"), ("weight", "Ways over this neighbour are preferred, the highest wins"), ("<0-65535>", "A number"), ("default-originate", "Give it a default route"), ("neighbor A.B.C.D shutdown", "Do not talk to it for now"),
    ("network A.B.C.D mask", "Mask of the network"), ("redistribute ospf", "Tell what OSPF knows"), ("summary", "Neighbours and how many networks they told"),
    ("crypto", "Encryption"), ("isakmp", "Agree on a key with the other end (IKE)"), ("ipsec", "Encrypt packets"), ("sa", "Agreements that are in use"), ("policy", "What this device proposes for the agreement"), ("<1-10000>", "The lowest number is asked first"), ("key", "The key that both know"), ("crypto isakmp enable", "Agree on keys (always on here)"),
    ("key WORD address", "Whom the key is for"), ("transform-set", "How packets are protected"), ("profile", "Everything that belongs to one kind of encryption"), ("encryption", "The cipher"), ("aes", "AES, with 128 bits unless said otherwise"), ("<128-256>", "Length of the key: 128, 192 or 256"), ("3des", "Triple DES, outdated"), ("des", "DES, broken long ago"), ("hash", "The checksum that nobody can forge: sha256"), ("authentication", "How the two ends know each other"), ("pre-share", "Both know the same key"),
    ("group", "The group for the exchange of keys, 14 or higher"), ("<1-24>", "Number of the group"), ("lifetime", "How long the agreement holds"), ("<60-86400>", "Seconds"), ("mode", "What of a packet is protected, or what a tunnel speaks"), ("transport", "The packet of the tunnel keeps its head"), ("mode tunnel", "The whole packet gets a new head"), ("set", "What the profile uses"), ("pfs", "New keys come from a new exchange: group14"),
    ("tunnel", "Packets inside other packets"), ("tunnel source", "Where the tunnel begins: an address or interface of this device"), ("source", "Where the tunnel begins"), ("destination", "Address of the other end"), ("tunnel mode", "What the tunnel speaks"), ("gre", "Wrap packets, without encryption"), ("ipv4", "IPv4"), ("protection", "Encrypt this tunnel"), ("ttl", "How far its packets may travel"), ("tunnel source interface", "Its address is the source"), ("interface mode", "What the tunnel speaks"),
    ("vrrp", "Several routers share one gateway address"), ("standby", "Several routers share one gateway address (HSRP)"), ("<0-255>", "A number"), ("vrrp <1-255> priority", "The highest priority becomes the gateway"), ("priority-level", "The highest priority becomes the gateway"),
    ("standby priority", "The highest priority becomes the gateway"), ("preempt", "Take the place back after a failure"), ("vrrp <1-255> ip", "The address the computers know"), ("standby ip", "The address the computers know"), ("ipv4", "The address the computers know"), ("standby version", "Version of the messages"), ("<1-2>", "1 or 2"), ("<1-254>", "The highest wins"),
    ("rip", "RIP: routers tell their neighbours how many hops away a network is"), ("eigrp", "EIGRP: Cisco's protocol, it looks at the slowest line and all delays"), ("isis", "IS-IS: every router knows the whole map, like OSPF"), ("bandwidth", "Speed that EIGRP and OSPF count with, in kilobits a second"), ("delay", "Delay that EIGRP counts with, in tens of microseconds"), ("<1-10000000>", "Kilobits a second"), ("<1-16777215>", "A number"), ("<1-16777214>", "Cost"), ("<0-16777214>", "Metric the others get"), ("<1-63>", "Process number"), ("all-ip", "All addresses of this interface"), ("send", "What goes out here"), ("clns", "Neighbours in IS-IS"), ("topology", "All ways that EIGRP knows"), ("variance", "How much worse a way may be and still carry packets"), ("is-type", "On which levels this router works"), ("level-1", "Inside its own area"), ("level-2", "Between the areas"), ("level-2-only", "Between the areas"), ("level-1-2", "Both"), ("metric-style", "How large a metric may be"), ("wide", "Large metrics"), ("narrow", "Metrics up to 63"), ("net", "Address of this router: area, system ID and 00, like 49.0001.0000.0000.0001.00"), ("isis interface", "Interfaces that take part"), ("isis database", "The descriptions of all routers"), ("rip database", "All networks RIP knows"), ("iso", "Speak the language IS-IS uses"), ("level", "Level 1 inside an area, level 2 between areas"), ("level-capability", "On which levels this router works"), ("adjacency", "Neighbours"), ("wide-metrics-only", "Large metrics"), ("isis metric", "What the way through this interface costs"),
    ("show logging", "Messages of the device"), ("logging", "Messages of the device"), ("buffered", "Keep messages in the memory"), ("<4096-2147483647>", "How many bytes are kept"),
    ("community-list", "Lists of communities: marks on routes"), ("bgp-community", "How communities are written"), ("new-format", "As two numbers, such as 65001:100"), ("ip community-list <1-99>", "A list with a number"), ("match community-list <1-99>", "A list with a number"), ("match community", "Which marks the route must have"), ("set community", "Mark the route"), ("community", "Marks of routes"),
    ("maximum-paths", "Use several equally good ways at once"), ("maximum-paths ebgp", "To other networks"), ("maximum-paths ibgp", "Inside the own network"), ("<1-64>", "How many at most"),
    ("spanning-tree", "Spanning tree: no loops between switches"), ("mode pvst", "One tree per VLAN"), ("rapid-pvst", "One tree per VLAN, faster"),
    ("mst", "Several VLANs share a tree"), ("spanning-tree mode", "Which spanning tree protocol"), ("extend", "The VLAN number is part of the bridge ID"),
    ("system-id", "The VLAN number is part of the bridge ID"), ("spanning-tree vlan", "The tree of a VLAN"), ("priority", "The lowest priority wins"),
    ("root", "Make this switch the root of the tree"), ("primary", "The root itself"), ("root secondary", "The root when the first one fails"),
    ("portfast", "Only a computer is connected here"), ("cost", "Cost of the way through this interface"), ("port-priority", "Which of two equal ports is used"),
    ("router", "Enable a routing process"), ("ospf", "Open Shortest Path First: routers tell each other their networks"), ("router-id", "The name of this router in OSPF, written as an address"),
    ("network", "Networks that take part"), ("area", "The OSPF area, 0 is the backbone"), ("passive-interface", "Announce the network, but look for no neighbours there"),
    ("passive-interface default", "All interfaces"), ("default-information", "The default route"), ("originate", "Announce the default route to the others"),
    ("always", "Even without having a default route"), ("redistribute", "Announce routes of another origin"), ("subnets", "Also subnets"),
    ("log-adjacency-changes", "Report changes of neighbours"), ("neighbor", "The neighbours in OSPF"), ("protocols", "Routing protocols of this device"),
    ("<1-65535>", "Number"), ("ospf <1-65535>", "Process number, only used inside this device"), ("cost <1-65535>", "Cost"), ("<0-4294967295>", "Area number"),
    ("<0-61440>", "A multiple of 4096"), ("<0-240>", "A multiple of 16"), ("<0-255>", "Priority, 0 never becomes the designated router"), ("<1-200000000>", "Cost"),
    ("PREFIX", "Address with the length of its network, 10.0.0.1/24"), ("mstp", "One tree for all VLANs, 802.1s"), ("rstp", "One tree for all VLANs, 802.1w"), ("mode none", "No spanning tree"),
    ("<0-0>", "The instance 0"), ("force", "Without asking"), ("Ethernet", "Ethernet interface"), ("spanning-tree root", "Make this switch the root of the tree"), ("mst <0-0>", "The instance 0, all VLANs"),
    ("<cr>", ""), ("enable", "Turn on privileged commands"), ("disable", "Turn off privileged commands"),
    ("exit", "Exit from the current mode"), ("logout", "Exit from the EXEC"), ("end", "Exit from configure mode"),
    ("configure", "Enter configuration mode"), ("configure terminal", "Configure from the terminal"),
    ("ping", "Send echo messages"), ("traceroute", "Trace route to destination"), ("WORD", "Word"), ("LINE", "Text to the end of the line"),
    ("write", "Write running configuration to memory"), ("memory", "Write to NV memory"), ("write erase", "Erase NV memory"),
    ("copy", "Copy from one file to another"), ("running-config", "Current operating configuration"), ("startup-config", "Contents of startup configuration"),
    ("erase", "Erase a filesystem"), ("reload", "Halt and perform a cold restart"), ("clear", "Reset functions"),
    ("arp-cache", "Clear the entire ARP cache"), ("mac", "MAC information"), ("address-table", "MAC address table"), ("dynamic", "Learned entries"),
    ("counters", "Clear counters on all interfaces"), ("terminal", "Set terminal line parameters"), ("length", "Set number of lines on a screen"),
    ("width", "Set width of the display terminal"), ("monitor", "Copy messages to the current terminal"), ("show", "Show running system information"),
    ("version", "System hardware and software status"), ("clock", "Display the simulated clock"), ("history", "Display the session command history"),
    ("arp", "ARP table"), ("ip", "IP information"), ("cdp", "CDP information"), ("neighbors", "Neighboring devices"),
    ("interface", "Select an interface"), ("interfaces", "Interface status and configuration"), ("description", "Interface specific description"),
    ("status", "Show interface line status"), ("trunk", "Trunking information"), ("switchport", "Switching mode characteristics"),
    ("brief", "Brief summary"), ("ip route", "Static routes and the routing table"), ("static", "Static routes"), ("connected", "Connected networks"),
    ("vlan", "VLAN commands"), ("id", "VLAN by its number"), ("do", "Run an EXEC command from here"), ("hostname", "Set the network name of the system"),
    ("no", "Negate a command or set its defaults"), ("range", "Several interfaces at once"), ("default", "Set a command to its defaults"),
    ("banner", "Define a login banner"), ("motd", "Message of the day"), ("domain-lookup", "IP domain name system hostname translation"),
    ("domain", "IP DNS resolver"), ("lookup", "Hostname translation"), ("routing", "Enable IP routing"),
    ("default-gateway", "Default gateway while IP routing is off"), ("route", "Establish static routes"), ("name", "A name for this entry"),
    ("shutdown", "Shutdown the selected interface"), ("address", "Set the IP address of an interface"), ("secondary", "One more address in this interface"),
    ("speed", "Configure speed"), ("duplex", "Configure duplex"), ("auto", "Negotiate automatically"), ("full", "Force full duplex"), ("half", "Force half duplex"),
    ("encapsulation", "Set encapsulation type"), ("dot1Q", "IEEE 802.1Q Virtual LAN"), ("dot1q", "IEEE 802.1Q trunking"), ("native", "The VLAN without a tag"),
    ("mode", "Set trunking mode of the interface"), ("access", "Set access mode characteristics"), ("dynamic auto", "A trunk only if the other end asks for it"),
    ("desirable", "Ask the other end for a trunk"), ("nonegotiate", "Do not negotiate trunking"), ("allowed", "VLANs that may use this trunk"),
    ("add", "Add VLANs to the current list"), ("remove", "Remove VLANs from the current list"), ("except", "All VLANs except the following"),
    ("all", "All VLANs"), ("none", "No VLANs"), ("A.B.C.D", "IP address"), ("VLANS", "VLAN numbers, for example 10,20-25"),
    ("GigabitEthernet", "GigabitEthernet IEEE 802.3z"), ("Loopback", "Loopback interface"), ("Null", "Null interface"), ("Vlan", "Switch virtual interface"),
    ("ip route A.B.C.D", "Destination prefix mask"), ("<1-255>", "Distance metric for this route"), ("<1-4094>", "VLAN number"),
    ("<0-512>", "Number of lines or characters, 0 for no limit"), ("<10-1000>", "10, 100 or 1000 Mbps"),
    // Aruba, Juniper and Nokia
    ("1/1/1", "A port: member of the stack, slot, port"),
    ("system", "The device itself"),
    ("host-name", "Name of the device"),
    ("login", "What people see when they log in"),
    ("message", "Text at the login"),
    ("root-authentication", "Password of root"),
    ("encrypted-password", "Password as a hash"),
    ("services", "Ways to reach the device"),
    ("ssh", "Secure shell"),
    ("netconf", "Management by programs"),
    ("IFACE", "Name of an interface"),
    ("vlan-tagging", "Units of this port have their own VLAN tags"),
    ("flexible-vlan-tagging", "Units of this port have their own VLAN tags"),
    ("native-vlan-id", "VLAN whose frames have no tag"),
    ("unit", "A logical part of the port"),
    ("<0-16385>", "Number of the unit"),
    ("vlan-id", "Number of the VLAN"),
    ("family", "Which protocol"),
    ("inet", "IPv4"),
    ("ethernet-switching", "Switching (layer 2)"),
    ("interface-mode", "One VLAN or several"),
    ("members", "VLANs that pass here"),
    ("vlans", "The VLANs of the switch"),
    ("l3-interface", "Interface with an address in this VLAN"),
    ("routing-options", "Static routes and the router ID"),
    ("next-hop", "The next router"),
    ("discard", "Throw it away without a word"),
    ("reject", "Throw it away and say so"),
    ("preference", "How much the route is trusted, the lowest wins"),
    ("qualified-next-hop", "Another next router with its own preference"),
    ("passive", "Announce the network, but look for no neighbours there"),
    ("metric", "Cost"),
    ("interface-type", "Kind of the network behind the interface"),
    ("p2p", "Only one neighbour, no election"),
    ("export", "Policy that says what is announced"),
    ("bridge-priority", "The lowest priority becomes the root: 0, 4k, 8k, ..."),
    ("edge", "Only a computer is connected here"),
    ("point-to-point", "Only one neighbour, no election"),
    ("lldp", "Neighbours tell each other who they are"),
    ("policy-options", "Policies for routes"),
    ("policy-statement", "A policy"),
    ("from", "Which routes"),
    ("protocol", "Where a route comes from"),
    ("direct", "Networks connected here"),
    ("route-filter", "Routes to a network"),
    ("exact", "Exactly this network"),
    ("then", "What happens to them"),
    ("accept", "Take it"),
    ("term", "A part of the policy"),
    ("login-banner", "Text before the login"),
    ("motd-banner", "Text after the login"),
    ("admin-state", "On or off"),
    ("true", "Yes"),
    ("false", "No"),
    ("subinterface", "A logical part of the port"),
    ("<0-9999>", "Number of the subinterface"),
    ("type", "Which kind"),
    ("bridged", "Switching (layer 2)"),
    ("routed", "Routing (layer 3)"),
    ("encap", "Tag of the frames"),
    ("untagged", "Frames without a tag"),
    ("single-tagged", "Frames with one tag"),
    ("ipv4", "IPv4"),
    ("network-instance", "A router or a switch inside the device"),
    ("ip-vrf", "A router of its own"),
    ("mac-vrf", "A switch: one VLAN"),
    ("static-routes", "Routes entered by hand"),
    ("next-hop-group", "Group with the next router"),
    ("next-hop-groups", "Groups of next routers"),
    ("group", "A group"),
    ("blackhole", "Throw it away"),
    ("generate-icmp", "Tell the sender"),
    ("nexthop", "One of the next routers"),
    ("<0-65535>", "Number"),
    ("ip-address", "Address"),
    ("instance", "A process"),
    ("ospf-v2", "OSPF for IPv4"),
    ("broadcast", "Several neighbours, one is elected"),
    ("exclusive", "Nobody else can change anything meanwhile"),
    ("private", "A draft of one's own"),
    ("quit", "Leave"),
    ("cli", "Command line"),
    ("set", "Set a value"),
    ("screen-length", "Lines of the screen"),
    ("<0-1000>", "Number"),
    ("screen-width", "Width of the screen"),
    ("count", "How many"),
    ("<1-1000>", "Number"),
    ("rapid", "Quickly one after the other"),
    ("request", "Something for the system to do"),
    ("reboot", "Start again"),
    ("zeroize", "Erase everything and start again"),
    ("table", "What was learned"),
    ("statistics", "Counters"),
    ("uptime", "Since when the device runs"),
    ("commit", "Make the draft the configuration"),
    ("configuration", "The configuration"),
    ("terse", "Short table"),
    ("descriptions", "Descriptions of the interfaces"),
    ("no-resolve", "Without names"),
    ("bridge", "This switch and the root"),
    ("overview", "Short overview"),
    ("database", "What OSPF knows"),
    ("log", "Messages of the device"),
    ("messages", "Messages of the device"),
    ("chassis", "The hardware"),
    ("hardware", "The parts"),
    ("traffic", "Traffic as it happens"),
    ("delete", "Take something away"),
    ("edit", "Go to a part of the configuration"),
    ("up", "One level up"),
    ("top", "To the top"),
    ("configuration-mode", "Leave configuration mode"),
    ("check", "Only check, change nothing"),
    ("and-quit", "And leave configuration mode"),
    ("confirmed", "Goes back unless it is confirmed"),
    ("comment", "A note about the change"),
    ("rollback", "An earlier configuration into the draft"),
    ("<0-49>", "0 is the present one, 1 the one before"),
    ("run", "A command of operational mode"),
    ("load", "Read a configuration"),
    ("rename", "Give something another name"),
    ("copy", "The same once more, under another name"),
    ("insert", "Another place among its brothers"),
    ("replace", "One text in place of another"),
    ("pattern", "The text to look for"),
    ("activate", "Switch on again what was switched off"),
    ("deactivate", "Keep it, but switch it off"),
    ("annotate", "A note in the configuration"),
    ("enter", "Change the mode"),
    ("candidate", "The draft"),
    ("running", "The running configuration"),
    ("environment", "Settings of this session"),
    ("cli-engine", "Kind of the command line"),
    ("basic", "Without colours and bars"),
    ("advanced", "With everything"),
    ("back", "Back to the place before"),
    ("pwc", "Where one is"),
    ("info", "Show the configuration from here on"),
    ("-c", "How many"),
    ("save", "Keep it for the next start"),
    ("startup", "The configuration of the next start"),
    ("tools", "Things to do"),
    ("confirmed-accept", "Keep the change"),
    ("confirmed-reject", "Take the change back"),
    ("platform", "The hardware"),
    ("arpnd", "Addresses of neighbours"),
    ("arp-entries", "IP and MAC addresses"),
    ("summary", "Short table"),
    ("route-table", "The routes"),
    ("ipv4-unicast", "IPv4"),
    ("bridge-table", "The switching table"),
    ("mac-table", "Learned MAC addresses"),
    ("aaa", "Who may do what"),
    ("bash", "The Linux below"),
    ("now", "At once, and leave the draft"),
    ("stay", "And go on with the draft"),
    ("validate", "Only check, change nothing"),
    ("timeout", "How long"),
    ("<1-86400>", "Seconds"),
    ("diff", "What the draft changes"),
    ("page", "Stop after every page"),
    ("mac-address-table", "Learned MAC addresses"),
    ("neighbor-info", "Neighbours that said who they are"),
    ("boot", "Start the device again"),
    ("mac-address", "Learned MAC addresses"),
    ("distance", "How much the route is trusted, the lowest wins"),
    ("nullroute", "Throw it away"),
    ("<0-15>", "Steps of 4096 at the switch, of 16 at a port"),
    ("port-type", "What is connected here"),
    ("admin-edge", "Only a computer is connected here"),
    ("access-list", "Which packets may pass"),
    ("ip access-list", "Which packets may pass"),
    ("extended", "Looks at source, destination and protocol"),
    ("standard", "Looks at the source only"),
    ("permit", "Let packets through"),
    ("deny", "Stop packets"),
    ("remark", "A note"),
    ("<1-2147483647>", "Number of the rule, the lowest is asked first"),
    ("inspect", "Firewall: answers to what went out may come back"),
    ("name", "Name"),
    ("sessions", "What the firewall remembers"),
    ("access-group", "Check packets of this interface against a list"),
    ("in", "Packets coming in"),
    ("out", "Packets going out"),
    ("access-lists", "Access lists and how often they matched"),
    ("<1-199>", "1-99 looks at the source, 100-199 at everything"),
    ("apply", "Use a list here"),
    ("routed-in", "Packets coming in to be routed"),
    ("routed-out", "Packets going out after routing"),
    ("hitcounts", "How often the rules matched"),
    ("<2000-3999>", "2000-2999 looks at the source, 3000-3999 at everything"),
    ("<3000-3999>", "Number of an advanced list"),
    ("<2000-2999>", "Number of a basic list"),
    ("acl", "Access lists: which packets may pass"),
    ("MASK", "Mask or its length, 255.255.255.0 or /24"),
    ("dhcp", "Addresses for computers, given by this device"),
    ("server", "The device that gives addresses"),
    ("pool", "Addresses to give away"),
    ("excluded-address", "Addresses that are never given away"),
    ("excluded-address A.B.C.D", "First address that is never given away"),
    ("binding", "Addresses that were given away"),
    ("leases", "Addresses that were given away"),
    ("default-router", "Gateway the computers are told"),
    ("default-gateway", "Gateway the computers are told"),
    ("dns-server", "Name server the computers are told"),
    ("dns", "Name server the computers are told"),
    ("domain-name", "Domain the computers are told"),
    ("lease", "How long an address is lent"),
    ("infinite", "For ever"),
    ("<0-365>", "Days"),
    ("service", "Services of this device"),
    ("service dhcp", "Give addresses (is on anyway)"),
    ("helper-address", "Pass questions for an address on to this server"),
    ("nat", "Many computers behind one address"),
    ("inside", "The side of your own network"),
    ("outside", "The side of the provider"),
    ("inside source", "Change the sender of what goes out"),
    ("source", "Change the sender of what goes out"),
    ("source list", "Who is translated: an access list"),
    ("route-map", "Which packets, by a list and the way they leave"),
    ("match", "What it looks at"),
    ("match interface", "The way the packet leaves"),
    ("match ip", "Something in the packet"),
    ("ip address WORD", "Access list"),
    ("<10-10>", "Number of the step"),
    ("overload", "All of them share one address"),
    ("source dynamic", "By an access list"),
    ("dynamic access-list", "Who is translated"),
    ("translations", "Conversations that are translated now"),
    ("translation", "Conversations that are translated now"),
    ("*", "All of them"),
    ("subnet", "A network with addresses to give away"),
    ("range", "First and last address to give away"),
    ("prefix-len", "Length of the network"),
    ("<1-30>", "Length of the network"),
    ("ipv4", "Give addresses at this interface"),
    ("dhcp-server", "Addresses for computers, given by this device"),
    ("vrf", "A routing table; default is the usual one"),
    ("dhcp-server vrf", "A routing table; default is the usual one"),
    ("enable", "Switch it on"),
    ("disable", "Switch it off"),
    ("number", "By number"),
    ("rule", "A rule: permit or deny, what, from where, to where"),
    ("<0-4294967294>", "Number of the rule, the lowest is asked first"),
    ("traffic-filter", "Check packets of this interface against a list"),
    ("packet-filter", "Check packets of this interface against a list"),
    ("inbound", "Packets coming in"),
    ("outbound", "Packets going out"),
    ("firewall", "Which packets may pass"),
    ("filter", "A filter, or where it is used"),
    ("input", "Packets coming in"),
    ("output", "Packets going out"),
    ("source-address", "Where the packet comes from"),
    ("destination-address", "Where the packet goes"),
    ("channel-group", "Make this port a member of a bundle"),
    ("<1-128>", "Number of the bundle"),
    ("channel-group <1-128> mode", "How it finds out about the other end"),
    ("active", "LACP, and begins to talk"),
    ("passive", "LACP, when the other end begins"),
    ("on", "Without asking the other end"),
    ("802.3ad", "With LACP"),
    ("<1-2000000>", "The cost"),
    ("<1-4093>", "Number of the VLAN"),
    ("AggregatePort", "Several cables as one"),
    ("aggregateport", "Several cables as one"),
    ("switch attribute", "Is it a switch port or a routed one?"),
    ("attribute", "Is it a switch port or a routed one?"),
    ("distribute-list", "A prefix list for the routes of this neighbour"),
    ("edged-port", "A port to a computer: no waiting"),
    ("egress", "Packets that leave"),
    ("encapsulation-dot1q", "The VLAN tag of this subinterface"),
    ("forwarding", "What packets really follow"),
    ("gei-", "A port"),
    ("gre-ipv4", "GRE over IPv4"),
    ("ingress", "Packets that come in"),
    ("internal", "The members and what LACP says of them"),
    ("ipv4-access-group", "Put a list in front of an interface"),
    ("ipv6-access-group", "Put a list for IPv6 in front of an interface"),
    ("ipv6-access-list", "A list of rules for IPv6"),
    ("ipv6-access-lists", "The lists of rules for IPv6"),
    ("ipv4-access-list", "A list of rules"),
    ("ipv4-access-lists", "The lists of rules"),
    ("lacp", "Several cables as one, agreed on with LACP"),
    ("lldp-rx", "Listen to neighbours"),
    ("lldp-tx", "Tell neighbours who this is"),
    ("path-cost", "What the way through this port costs"),
    ("spanning-tree port", "What kind of port it is"),
    ("port-group", "Make this port a member of a bundle"),
    ("running-configuration", "The configuration in use"),
    ("startup-configuration", "The configuration after a restart"),
    ("rx", "Only listen"),
    ("tx", "Only tell"),
    ("txrx", "Both"),
    ("send-ra", "Tell computers which IPv6 network this is"),
    ("smartgroup", "Several cables as one"),
    ("spantree", "Protection against rings of cables"),
    ("sstp", "The slow one of the beginning"),
    ("stp", "The slow one of the beginning"),
    ("switch", "How the port works"),
    ("switchvlan-configuration", "VLANs and the ports in them"),
    ("vlan-configuration", "VLAN tags of subinterfaces"),
    ("virtual-address", "The shared address"),
    ("vlan-name", "A name for this VLAN"),
    ("vrrp-group", "A gateway address shared with another router"),
    ("security", "Encryption of tunnels: keys, packets, profiles"),
    ("ike", "How the two ends agree on a key"),
    ("dh-group", "The group for the exchange of keys, 14 or higher"),
    ("ike-lifetime", "How many hours the agreement holds"),
    ("integrity", "The checksum: sha256 or higher"),
    ("pre-shared", "Both ends know the same key"),
    ("version 1", "The first version of IKE, which all others here speak"),
    ("connection", "The tunnels that encrypt"),
    ("ike-policy", "How the key is agreed on"),
    ("sa-policy", "How packets are encrypted"),
    ("shared-key", "The key both ends know"),
    ("shared-key 0", "The key follows as it is"),
    ("esp", "The packets themselves"),
    ("security-association", "What both ends agreed on"),
    ("plaintext", "The word follows as it is"),
    ("lag", "Several cables as one"),
    ("dpd", "Notice when the other end is gone"),
    ("<1-50>", "Seconds between two questions"),
    ("<10-3600>", "Seconds without an answer"),
    ("hold", "Wait for the other end"),
    ("restart", "Try again at once"),
    ("sa lifetime", "How many hours the keys of the packets hold"),
    ("sa", "How packets are encrypted"),
    ("sa policy", "How packets are encrypted"),
    ("lacp rate", "How often the two ends greet each other"),
    ("rate", "How often the two ends greet each other"),
    ("fast", "Every second"),
    ("slow", "Every 30 seconds"),
    ("aggregates", "Every bundle"),
    ("gre_tunnel", "The end of a tunnel"),
    ("gre-config", "Where tunnels begin and end"),
    ("relay", "Ask a server somewhere else for addresses"),
    ("<1-32>", "Number of the policy"),
    ("<1-16>", "Number of the group of servers"),
    ("agent", "The address this device asks with"),
    ("dhcp-pool", "The pool of this policy"),
    ("exclude", "Addresses that are not given away"),
    ("ip-pool", "The addresses of this pool"),
    ("<1-8>", "Which server in the group"),
    ("user", "Who has which address"),
    ("etherchannel", "Several cables as one"),
    ("port-channel", "Several cables as one"),
    ("dense", "In short"),
    ("extendable", "The same inside device may have several addresses"),
    ("source static", "One fixed address or port"),
    ("source-port", "Port it comes from"),
    ("destination-port", "Port it goes to: 80, http, 8000-8010"),
    ("transport", "Ports of TCP and UDP"),
    ("value", "One port"),
    ("start", "The first port"),
    ("end WORD", "The last port"),
    ("tcp", "TCP"),
    ("udp", "UDP"),
    ("icmp", "Ping and its messages"),
    ("acl-filter", "A list of entries"),
    ("entry", "A rule"),
    ("match", "What it looks at"),
    ("source-ip", "Where the packet comes from"),
    ("destination-ip", "Where the packet goes"),
    ("prefix", "A network"),
    ("action", "What happens to the packet"),
    ("drop", "Throw it away"),
    ("routing-policy", "Which routes are told to others"),
    ("prefix-set", "A group of networks"),
    ("mask-length-range", "How long the mask may be"),
    ("policy", "A policy"),
    ("statement", "A step of the policy"),
    ("default-action", "When no step fits"),
    ("policy-result", "Take it or not"),
    ("export-policy", "Policy that says what else is announced"),
    ("local", "Networks connected here"),
];

pub fn help_text(line: &str, word: &str) -> &'static str {
    let full = format!(" {} {word}", line.trim_end());
    HELP.iter()
        .filter(|(k, _)| *k == word || full.to_lowercase().ends_with(&format!(" {}", k.to_lowercase())))
        .max_by_key(|(k, _)| k.len())
        .map(|(_, v)| *v)
        .unwrap_or("")
}
