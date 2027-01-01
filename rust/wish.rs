//! Changes asked for in Cisco's words, for a device of a vendor whose configuration is one text.
//! The app's simple mode knows only these; the answer is what one would type at the device itself.
use crate::convert::convert;
use crate::ios::{At, Session};
use crate::model::*;
use crate::net::{len_of, Net};
use crate::{dialect, ros, tree};

pub struct Wish {
    pub commands: Vec<String>,
    /// What Cisco's side already refused: the line and why.
    pub refused: Vec<(String, String)>,
    pub notes: Vec<String>,
}

fn same_place(a: &Iface, b: &Iface) -> bool {
    match (a.kind, b.kind) {
        (PortKind::Sub { parent: x }, PortKind::Sub { parent: y }) => x == y && a.tag == b.tag,
        (x, y) => x == y,
    }
}

/// The commands between two texts, tried out on a copy so that the end is `goal`.
fn steps(dev: &Device, goal: &[String], gone: &[String]) -> Vec<String> {
    match dev.vendor {
        Vendor::Mikrotik => ros::between(&dev.text, goal, gone),
        v => tree::between(v, dev.kind, &dev.text, goal, gone),
    }
}

/// Whose simple mode speaks through Cisco's words.
fn wished(v: Vendor) -> bool {
    v.written() || v == Vendor::Aruba || v.is_kin() || v.family() == Vendor::Huawei
}

impl Lab {
    /// Everything but the past: to try something out.
    pub(crate) fn copy(&self) -> Lab {
        let mut l = Lab::new("copy");
        l.devices = self.devices.clone();
        l.links = self.links.clone();
        l.now = self.now;
        l.plan = self.plan.clone();
        l.exam = self.exam.clone();
        l
    }

    pub fn wish(&self, d: usize, lines: &[String]) -> Result<Wish, String> {
        let dev = &self.devices[d];
        if dev.kind == Kind::Host {
            return Err(format!("{} takes its commands as they are", dev.name));
        }
        // Arista has its own words for addresses from a server and for translation.
        let services = |l: &String| {
            let l = l.trim_start().strip_prefix("no ").unwrap_or(l.trim_start());
            ["ip dhcp ", "ip nat ", "service dhcp", "crypto ", "tunnel protection", "tunnel mode ipsec"].iter().any(|w| l.starts_with(w))
        };
        // RIP and IS-IS too.
        let igp = |l: &String| {
            let l = l.trim_start().strip_prefix("no ").unwrap_or(l.trim_start());
            ["router rip", "router isis", "router eigrp", "ip router isis", "isis ", "redistribute rip", "redistribute isis", "redistribute eigrp"].iter().any(|w| l.starts_with(w))
        };
        let arista = dev.vendor == Vendor::Arista && lines.iter().any(|l| services(l) || igp(l) || l.contains("ipv6 traffic-filter ") || l.contains("ipv6 access-list "));
        if !wished(dev.vendor) && !arista {
            // Cisco and Arista are spoken to as they are; only tried out.
            let mut lab = self.copy();
            let mut s = Session { at: At::Config, ..Default::default() };
            // Arista writes networks of routes with their length.
            let short = |l: &String| -> String {
                let w: Vec<&str> = l.split_whitespace().collect();
                if dev.vendor == Vendor::Arista {
                    if let Some(i) = w.windows(4).position(|x| x[0] == "ip" && x[1] == "ospf" && x[3] == "area") {
                        return [&w[..i + 2], &w[i + 3..]].concat().join(" ");
                    }
                }
                if dev.vendor == Vendor::Arista && l.contains("spanning-tree vlan 1-4094 ") {
                    return l.replace("vlan 1-4094 ", "");
                }
                if dev.vendor == Vendor::Arista {
                    let k = usize::from(w.first() == Some(&"no"));
                    match w.get(k..).unwrap_or(&[]) {
                        ["spanning-tree", "vlan", v, "priority", p] => return format!("{}spanning-tree {}priority {p}", if k > 0 { "no " } else { "" }, if *v == "1" { "" } else { "mst 0 " }),
                        ["vrrp", _, "ip", ..] => return l.replacen(" ip", " ipv4", 1),
                        ["vrrp", _, "priority", ..] => return l.replacen(" priority", " priority-level", 1),
                        ["bgp", "router-id", ..] => return l.replacen("bgp ", "", 1),
                        ["redistribute", "ospf", _] => return w[..k + 2].join(" "),
                        ["network", ip, "mask", m] => {
                            if let (Ok(ip), Some(len)) = (ip.parse(), m.parse().ok().and_then(len_of)) {
                                return format!("{}network {}", if k > 0 { "no " } else { "" }, Net::new(ip, len));
                            }
                        }
                        _ => {}
                    }
                }
                if dev.vendor == Vendor::Arista && w.contains(&"redistribute") {
                    return l.replace(" subnets", "");
                }
                if dev.vendor == Vendor::Arista && w.first().is_some_and(|x| x.eq_ignore_ascii_case("encapsulation")) && w.get(2) != Some(&"vlan") {
                    return format!("encapsulation dot1q vlan {}", w[2..].join(" "));
                }
                let k = if w.first() == Some(&"no") { 1 } else { 0 };
                match (w.get(k..k + 2), w.get(k + 2).and_then(|x| x.parse().ok()), w.get(k + 3).and_then(|x| x.parse().ok()).and_then(len_of)) {
                    (Some(["ip", "route"]), Some(ip), Some(len)) if dev.vendor == Vendor::Arista => format!("{} {} {}", w[..k + 2].join(" "), Net::new(ip, len), w[k + 4..].join(" ")).trim().to_string(),
                    _ => l.clone(),
                }
            };
            let lines: Vec<String> = lines.iter().map(short).collect();
            let refused = lines.iter().map(|l| (l.clone(), lab.dev_exec(d, &mut s, l))).filter(|r| r.1.error.is_some()).map(|(l, r)| (l, r.out)).collect();
            let mut commands = vec!["enable".to_string(), "configure terminal".into()];
            commands.extend(lines.iter().cloned());
            commands.push("end".into());
            return Ok(Wish { commands, refused, notes: vec![] });
        }
        let (mut cisco, _) = convert(dev, Vendor::Cisco);
        if dev.kind == Kind::Switch {
            // A Cisco layer 2 switch has no static routes, the others have.
            cisco.kind = Kind::L3Switch;
            cisco.gateway = None;
            cisco.routes = convert(dev, Vendor::Arista).0.routes;
            cisco.ip_routing = true;
        }
        // Costs of the spanning tree stay in the numbers of this device.
        for (a, b) in cisco.ifaces.iter_mut().zip(&dev.ifaces).take(dev.ports) {
            a.stp_cost = b.stp_cost;
        }
        let before = cisco.clone();
        // Names of this device that stand for one of the Cisco side.
        let mut names: Vec<(String, String)> = vec![(dev.vendor.null().into(), Vendor::Cisco.null().into())];
        let loops = |x: &Device| -> Vec<String> { x.ifaces.iter().filter(|f| f.kind == PortKind::Loopback).map(|f| f.name.clone()).collect() };
        for (i, f) in dev.ifaces.iter().enumerate() {
            let other = if i < dev.ports { before.ifaces.get(i) } else { before.ifaces.iter().find(|x| f.kind != PortKind::Loopback && same_place(f, x)) };
            if let Some(o) = other {
                names.push((f.name.to_lowercase(), o.name.clone()));
            }
        }
        names.extend(loops(dev).iter().map(|n| n.to_lowercase()).zip(loops(&before)));
        // The same for lists and pools, where a line is about them.
        let lists: Vec<(String, String)> = dev.acls.iter().map(|(n, a)| (n.clone(), crate::acl::new_name(Vendor::Cisco, n, a.basic))).collect();
        let pools: Vec<(String, String)> = dev.pools.keys().cloned().zip(before.pools.keys().cloned()).collect();
        let mut lab = self.copy();
        lab.devices[d] = cisco;
        let mut s = Session { at: At::Config, ..Default::default() };
        let mut refused = vec![];
        for l in lines {
            let words: Vec<String> = l
                .split(' ')
                .map(|w| {
                    let about = |x: &[&str]| x.iter().any(|x| l.trim_start().trim_start_matches("no ").starts_with(x));
                    let own = if about(&["ip dhcp pool"]) { &pools[..] } else if about(&["ip nat", "ip access"]) { &lists[..] } else { &[] };
                    if let Some(x) = own.iter().find(|x| x.0 == w) {
                        return x.1.clone();
                    }
                    let low = w.to_lowercase();
                    if let Some(x) = names.iter().find(|x| x.0 == low) {
                        return x.1.clone();
                    }
                    // A new subinterface of a port that is known.
                    low.rsplit_once('.').and_then(|(p, n)| names.iter().find(|x| x.0 == p).map(|x| format!("{}.{n}", x.1))).unwrap_or(w.to_string())
                })
                .collect();
            // A text in the line is nobody's port.
            let free = s.banner.is_some() || ["description", "banner", "name", "hostname"].contains(&l.split_whitespace().next().unwrap_or(""));
            let r = lab.dev_exec(d, &mut s, &if free { l.clone() } else { words.join(" ") });
            if r.error.is_some() {
                refused.push((l.clone(), r.out));
            }
        }
        // The way over Cisco and back shows what the lines changed, and only that.
        let named = |mut x: Device| -> (Device, Vec<String>) {
            x.kind = dev.kind;
            let costs: Vec<Option<u32>> = x.ifaces[..x.ports].iter_mut().map(|f| f.stp_cost.take()).collect();
            let (mut n, notes) = convert(&x, dev.vendor);
            for (i, c) in costs.into_iter().enumerate() {
                n.ifaces[i].stp_cost = c;
            }
            let real: Vec<String> = dev.ifaces[..dev.ports].iter().map(|f| f.name.clone()).collect();
            crate::export::rename(&mut n, &real);
            n.names = dev.names.clone();
            if dev.vendor.written() {
                let text = crate::export::write(&n, true).0;
                dialect::settle(&mut n, text);
            }
            (n, notes)
        };
        let ((a, old_notes), (b, notes)) = (named(before), named(lab.devices[d].clone()));
        let mut notes: Vec<String> = notes.into_iter().filter(|n| !old_notes.contains(n)).collect();
        if dev.vendor == Vendor::Nokia && lines.iter().any(|l| l.contains("spanning-tree")) {
            notes.push("SR Linux has no spanning tree".into());
        }
        if arista {
            let full = |x: &Device| -> Vec<String> {
                let wide = |l: String| {
                    let n = l.len() - l.trim_start().len();
                    " ".repeat(n / 3 * 4) + l.trim_start()
                };
                dialect::config(x, false).into_iter().filter(|l| l != "!").map(wide).collect()
            };
            let mut commands = crate::aruba::between(&full(&a), &full(&b));
            if !commands.is_empty() {
                commands.insert(0, "enable".into());
            }
            return Ok(Wish { commands, refused, notes });
        }
        if dev.vendor == Vendor::Aruba {
            let full = |x: &Device| crate::export::write(x, false).0;
            return Ok(Wish { commands: crate::aruba::between(&full(&a), &full(&b)), refused, notes });
        }
        if dev.vendor.is_kin() {
            return Ok(Wish { commands: crate::kin::between(dev.vendor, &dialect::config(&a, true), &dialect::config(&b, true)), refused, notes });
        }
        if dev.vendor.family() == Vendor::Huawei {
            return Ok(Wish { commands: crate::vrp::between(&dialect::config(&a, true), &dialect::config(&b, true)), refused, notes });
        }
        if dev.vendor == Vendor::Fortinet {
            return Ok(Wish { commands: crate::forti::wish(&dev.text, &a.text, &b.text, &mut notes), refused, notes });
        }
        let (a, end) = (a.text, dialect::config(&convert(&b, Vendor::Arista).0, true));
        let b = b.text;
        if a == b {
            return Ok(Wish { commands: vec![], refused, notes });
        }
        let new: Vec<String> = b.iter().filter(|l| !a.contains(l)).cloned().collect();
        let gone: Vec<String> = a.iter().filter(|l| !b.contains(l)).cloned().collect();
        // First only the difference, added to what the device has. If that does not lead there, the whole text.
        let goal: Vec<String> = dev.text.iter().filter(|l| !gone.contains(l)).chain(&new).cloned().collect();
        for (goal, gone) in [(dialect::tidy_as(dev.vendor, dev.kind, goal), &gone), (b.clone(), &dev.text)] {
            let commands = steps(dev, &goal, gone);
            let mut lab = self.copy();
            let mut s = Session::default();
            let fine = commands.iter().all(|c| lab.dev_exec(d, &mut s, c).error.is_none());
            if fine && dialect::config(&convert(&lab.devices[d], Vendor::Arista).0, true) == end {
                return Ok(Wish { commands, refused, notes });
            }
        }
        // As near as it gets.
        Ok(Wish { commands: steps(dev, &b, &dev.text), refused, notes })
    }
}
