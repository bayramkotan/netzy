//! IPv6 for a whole network that already works with IPv4: every network gets a number of its own,
//! and the routers find their way as they do today.

use std::collections::{BTreeMap, BTreeSet};

use crate::ios::Session;
use crate::model::{Device, Kind, Lab};
use crate::net::{Ip, Net};
use crate::proto::{area_of, passive};
use crate::six::{speaks3, tells, Ip6, Net6};

/// What a device has to be told, in Cisco's words; a computer in its own.
pub struct Both {
    pub steps: Vec<(usize, Vec<String>)>,
    /// What does not go over as it is: key and values.
    pub notes: Vec<(&'static str, String)>,
}

impl Lab {
    pub fn both(&self) -> Both {
        let routes = |d: usize| matches!(self.devices[d].kind, Kind::Router | Kind::L3Switch);
        let all: Vec<usize> = (0..self.devices.len()).filter(|&d| routes(d)).collect();
        // The number of every network: the one somebody has given it already, or the next free one.
        let mut six: BTreeMap<Net, Net6> = BTreeMap::new();
        let whole = |n: &Net| Net { ip: n.network(), len: n.len };
        let mut notes = vec![];
        // Rules look at IPv4 only, and behind NAT nobody could come in from outside. IPv6 would open both:
        // such a network stays as it is, unless somebody has given it IPv6 already.
        let mut closed: BTreeSet<Net> = BTreeSet::new();
        for &d in &all {
            for i in self.devices[d].ordered() {
                let f = &self.devices[d].ifaces[i];
                let guarded = f.acl_in.is_some() || f.acl_out.is_some() || f.inspect_in.is_some() || f.inspect_out.is_some() || f.nat_side == Some(false) || self.devices[d].nat.iter().any(|n| n.out == f.name);
                if let Some(n) = f.ips.first().filter(|_| guarded && f.six.nets.is_empty()) {
                    closed.insert(whole(n));
                    notes.push(("closed", format!("{}:{}", self.devices[d].name, Device::short(&f.name))));
                }
            }
        }
        let mut order: Vec<Net> = vec![];
        for &d in &all {
            for i in self.devices[d].ordered() {
                let f = &self.devices[d].ifaces[i];
                // Tunnels carry IPv4 here.
                let Some(n) = f.ips.first().map(whole).filter(|n| !closed.contains(n) && f.tunnel.is_none()) else { continue };
                if let Some(x) = f.six.nets.first() {
                    six.entry(n).or_insert(x.network());
                }
                if !order.contains(&n) {
                    order.push(n);
                }
            }
        }
        let mut used: BTreeSet<Ip6> = six.values().map(|n| n.ip).collect();
        let mut k = 0;
        for n in order {
            if six.contains_key(&n) {
                continue;
            }
            let x = loop {
                k += 1;
                // 10 is written as 10, not as a: easier to find again.
                let Ok(ip) = format!("2001:db8:{k}::").parse::<Ip6>() else { continue };
                if used.insert(ip) {
                    break if n.len == 32 { Net6::new(Ip6::from(u128::from(ip) | 1), 128) } else { Net6::new(ip, 64) };
                }
            };
            six.insert(n, x);
        }
        // The last number stays the same: 192.168.1.1 becomes ...::1.
        let made = |n: Net| -> Option<Net6> {
            let x = six.get(&Net { ip: n.network(), len: n.len })?;
            if n.len == 32 {
                return Some(*x);
            }
            let host = (u32::from(n.ip) & 0xff) as u128;
            let text = format!("{host}");
            let host = u128::from_str_radix(&text, 16).unwrap_or(host);
            Some(Net6::new(Ip6::from(u128::from(x.ip) | host), x.len))
        };
        // Where a device can be reached that has this IPv4 address.
        let there = |ip: Ip| -> Option<Ip6> {
            all.iter().find_map(|&d| {
                self.devices[d].ifaces.iter().find_map(|f| {
                    let n = f.ips.iter().find(|n| n.ip == ip).or_else(|| f.gates.values().any(|g| g.ip == Some(ip)).then(|| f.ips.first()).flatten())?;
                    f.six.nets.first().copied().or_else(|| made(*n)).map(|x| x.ip)
                })
            })
        };
        let inside = |net: Net| -> Vec<Net6> {
            if net.len == 0 {
                return vec![Net6::new(Ip6::UNSPECIFIED, 0)];
            }
            six.iter().filter(|(n, _)| net.len <= n.len && net.contains(n.ip)).map(|x| *x.1).collect()
        };
        let ospf: Vec<usize> = all.iter().copied().filter(|&d| self.devices[d].ospf.is_some()).collect();
        let deaf: Vec<usize> = ospf.iter().copied().filter(|&d| !speaks3(self.devices[d].vendor)).collect();
        for &d in &deaf {
            notes.push(("static", self.devices[d].name.clone()));
        }
        let mut steps = vec![];
        for &d in &all {
            let dev = &self.devices[d];
            let mut out: Vec<String> = vec![];
            let mut own: BTreeSet<Net6> = BTreeSet::new();
            let speaks = dev.ospf.as_ref().filter(|_| deaf.is_empty() && dev.ospf6.is_none());
            if let Some(o) = speaks {
                out.push(format!("ipv6 router ospf {}", o.process));
                out.extend(o.id.map(|i| format!("router-id {i}")));
                // Nobody is told a way out that does not exist.
                let way = dev.routes6.iter().any(|r| r.net.len == 0) || dev.routes.iter().any(|r| r.net.len == 0 && r.via.is_some_and(|v| there(v).is_some()));
                if let Some(always) = o.default.filter(|_| way) {
                    out.push(format!("default-information originate{}", if always { " always" } else { "" }));
                }
                if o.statics {
                    out.push("redistribute static".into());
                }
                if o.connected {
                    out.push("redistribute connected".into());
                }
                for i in dev.ordered() {
                    let f = &dev.ifaces[i];
                    if area_of(dev, i).is_some() && passive(dev, i) && f.kind != crate::model::PortKind::Loopback && !f.six.quiet {
                        out.push(format!("passive-interface {}", f.name));
                    }
                }
                out.push("exit".into());
            }
            for i in dev.ordered() {
                let f = &dev.ifaces[i];
                let Some(x) = f.ips.first().and_then(|n| made(*n)) else { continue };
                own.insert(x.network());
                let mut l = vec![];
                if f.six.nets.is_empty() {
                    l.push(format!("ipv6 address {x}"));
                }
                let computers = self.segment(d, i).iter().any(|&(e, _)| self.devices[e].kind == Kind::Host);
                if computers && !f.six.ra.unwrap_or(tells(dev.vendor)) {
                    l.push("no ipv6 nd ra suppress".into());
                }
                if let (Some(o), Some(a)) = (speaks, area_of(dev, i)) {
                    l.push(format!("ipv6 ospf {} area {a}", o.process));
                    l.extend(f.ospf_cost.map(|c| format!("ipv6 ospf cost {c}")));
                }
                if !l.is_empty() {
                    out.push(format!("interface {}", f.name));
                    out.extend(l);
                    out.push("exit".into());
                }
            }
            // Routes: those written by hand, and those only IPv4 knows how to find.
            let mut ways: Vec<(Net6, String)> = vec![];
            let mut way = |n: Net6, to: String| {
                if !own.contains(&n) && !ways.iter().any(|w| w.0 == n && w.1.split(' ').next() == to.split(' ').next()) && !dev.routes6.iter().any(|r| r.net == n) {
                    ways.push((n, to));
                }
            };
            for r in &dev.routes {
                let to = match (r.via, &r.out) {
                    (Some(v), _) => match there(v) {
                        Some(x) => x.to_string(),
                        None => continue,
                    },
                    (None, Some(o)) => o.clone(),
                    _ => continue,
                };
                for n in inside(r.net) {
                    way(n, if r.distance > 1 && r.distance != dev.vendor.static_distance() { format!("{to} {}", r.distance) } else { to.clone() });
                }
            }
            for r in self.table(d) {
                if matches!(r.code, 'B' | 'R' | 'D' | 'i') || r.code == 'O' && !deaf.is_empty() {
                    if r.code == 'B' && !notes.iter().any(|n| n.0 == "bgp") {
                        notes.push(("bgp", String::new()));
                    }
                    if let Some(x) = r.via.and_then(there) {
                        for n in inside(r.net) {
                            way(n, x.to_string());
                        }
                    }
                }
            }
            // The provider has to know the way back: there is no translation any more.
            if dev.role == "internet" {
                for &e in &all {
                    let Some(at) = self.devices[e].routes.iter().filter(|r| r.net.len == 0).filter_map(|r| r.via).find(|v| dev.ifaces.iter().any(|f| f.ips.iter().any(|n| n.ip == *v))) else { continue };
                    let Some(me) = self.devices[e].ifaces.iter().find_map(|f| f.ips.iter().find(|n| n.contains(at)).map(|n| (n.ip, f))) else { continue };
                    if let Some(x) = there(me.0) {
                        for r in self.table(e).into_iter().filter(|r| r.net.len > 0) {
                            for n in inside(r.net) {
                                way(n, x.to_string());
                            }
                        }
                    }
                }
            }
            out.extend(ways.into_iter().map(|(n, to)| format!("ipv6 route {n} {to}")));
            if !dev.six_routing && !own.is_empty() {
                out.insert(0, "ipv6 unicast-routing".into());
            }
            if !out.is_empty() {
                steps.push((d, out));
            }
        }
        for (d, h) in self.devices.iter().enumerate().filter(|x| x.1.kind == Kind::Host) {
            if !h.ifaces[0].six.auto && h.ifaces[0].six.nets.is_empty() {
                steps.push((d, vec!["ip6 auto".into()]));
            }
        }
        Both { steps, notes }
    }

    /// Types all of it, or with `look` only says what it would type: device, commands, remarks.
    #[allow(clippy::type_complexity)]
    pub fn both_run(&mut self, look: bool) -> Result<(Vec<(usize, Vec<String>, Vec<String>)>, Vec<(&'static str, String)>), String> {
        let b = self.both();
        let mut out = vec![];
        for (d, lines) in b.steps {
            let name = self.devices[d].name.clone();
            let (lines, notes) = if self.devices[d].kind == Kind::Host {
                (lines, vec![])
            } else {
                let w = self.wish(d, &lines)?;
                if let Some((c, e)) = w.refused.first() {
                    return Err(format!("{name}: {c}: {e}"));
                }
                (w.commands, w.notes)
            };
            let mut s = Session::default();
            for l in lines.iter().filter(|_| !look) {
                let r = self.dev_exec(d, &mut s, l);
                if r.error.is_some() {
                    return Err(format!("{name}: {l}: {}", r.out.trim()));
                }
            }
            out.push((d, lines, notes));
        }
        Ok((out, b.notes))
    }
}
