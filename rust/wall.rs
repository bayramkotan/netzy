//! Security devices: nothing passes from one zone to another unless a policy says so, and answers come back by themselves.
use crate::acl::{Ports, Proto};
use crate::model::*;
use crate::net::*;
use crate::services::{Span, Talk};
use std::collections::{BTreeMap, BTreeSet};

/// Interfaces that are treated alike.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Zone {
    pub ports: Vec<String>,
    /// May its own members talk to each other?
    pub open: bool,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Service {
    pub proto: Proto,
    /// Ports it is asked at. None: all.
    pub ports: Option<Ports>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Policy {
    pub id: u32,
    pub name: String,
    /// Interfaces or zones; "any" is every one.
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub src: Vec<Span>,
    pub dst: Vec<Span>,
    pub services: Vec<Service>,
    pub allow: bool,
    /// Goes out with the address of the interface it leaves by.
    pub nat: bool,
    pub off: bool,
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct Wall {
    pub zones: BTreeMap<String, Zone>,
    pub policies: Vec<Policy>,
    /// Interfaces that answer a ping themselves.
    pub answers: BTreeSet<String>,
}

pub const EVERY: Span = (Ip::UNSPECIFIED, Ip::BROADCAST);

impl Wall {
    pub fn zone_of(&self, port: &str) -> Option<(&String, &Zone)> {
        self.zones.iter().find(|z| z.1.ports.iter().any(|p| p == port))
    }
    fn is(&self, list: &[String], port: &str) -> bool {
        list.iter().any(|x| x == "any" || x == port || self.zone_of(port).is_some_and(|z| z.0 == x))
    }
    fn first(&self, from: &str, to: &str, p: &Packet) -> Option<&Policy> {
        let within = |l: &[Span], ip: Ip| l.iter().any(|s| s.0 <= ip && ip <= s.1);
        let (proto, ports) = (p.l4(), p.ports());
        self.policies.iter().filter(|r| !r.off).find(|r| {
            self.is(&r.from, from) && self.is(&r.to, to) && within(&r.src, p.src) && within(&r.dst, p.dst)
                && r.services.iter().any(|s| (s.proto == Proto::Any || s.proto == proto) && s.ports.is_none_or(|x| ports.is_some_and(|q| x.0 <= q.1 && q.1 <= x.1)))
        })
    }
}

impl Lab {
    /// Asks the policies about a packet on its way through. None: it stays here. Otherwise whether it changes its address.
    pub(crate) fn guard(&mut self, d: usize, i: usize, o: usize, p: &Packet) -> Option<bool> {
        let dev = &self.devices[d];
        let Some(w) = &dev.wall else { return Some(false) };
        if self.known_flow(d, p) {
            self.log(d, Some(i), "policy", format!("{} to {} answers what went out: it may pass", p.src, p.dst), None);
            return Some(false);
        }
        let (from, to) = (dev.ifaces[i].name.clone(), dev.ifaces[o].name.clone());
        let named = |x: &str| w.zone_of(x).map(|z| z.0.clone()).unwrap_or(x.to_string());
        let (a, b) = (named(&from), named(&to));
        let inside = i == o || w.zone_of(&from).is_some_and(|z| z.1.open && z.1.ports.contains(&to));
        let (allow, nat, what) = match w.first(&from, &to, p) {
            _ if inside => (true, false, String::new()),
            Some(r) => (r.allow, r.nat, format!("{}{}", r.id, if r.name.is_empty() { String::new() } else { format!(" ({})", r.name) })),
            None => (false, false, String::new()),
        };
        if !allow {
            self.log(d, Some(i), "drop", if what.is_empty() { format!("{} to {}: no policy lets it go from {a} to {b}", p.src, p.dst) } else { format!("{} to {}: policy {what} refuses it from {a} to {b}", p.src, p.dst) }, None);
            return None;
        }
        self.log(d, Some(i), "policy", if inside { format!("{} to {} stays inside {a}: it may pass", p.src, p.dst) } else { format!("{} to {}: policy {what} lets it go from {a} to {b}", p.src, p.dst) }, None);
        self.keep_flow(d, i, p);
        Some(nat)
    }

    /// The address of the interface instead of its own, and a note for the way back.
    pub(crate) fn masquerade(&mut self, d: usize, o: usize, p: &mut Packet) {
        let Some(out) = self.devices[d].ifaces[o].ips.first().map(|n| n.ip).filter(|x| *x != p.src) else { return };
        let s = Talk { inside: p.src, outside: out, to: p.dst, id: p.probe().0, l4: p.l4().name() };
        let t = &mut self.devices[d].nat_table;
        t.retain(|x| !(x.inside == s.inside && x.id == s.id && x.to == s.to));
        t.push(s);
        if t.len() > 500 {
            t.remove(0);
        }
        self.log(d, Some(o), "nat", format!("{} goes out as {out}", p.src), None);
        p.src = out;
    }

    /// Does the device itself keep quiet about a ping at this interface?
    pub(crate) fn mute(&self, d: usize, i: usize, p: &Packet) -> bool {
        let dev = &self.devices[d];
        matches!(p.l4, L4::Echo { .. } | L4::Udp { .. }) && dev.wall.as_ref().is_some_and(|w| !w.answers.contains(&dev.ifaces[i].name))
    }
}
