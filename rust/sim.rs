//! The packet engine: every frame crosses every cable, switch and router one step at a time.
use crate::model::*;
use crate::net::*;
use std::collections::BTreeMap;

/// MAC addresses are forgotten after five minutes, ARP entries after four hours.
pub const MAC_AGE: u64 = 300_000_000;
pub const ARP_AGE: u64 = 14_400_000_000;
/// Frames handled for one packet before it is called a storm.
const BUDGET: usize = 20_000;

#[derive(Default)]
pub struct Queue {
    frames: BTreeMap<(u64, u64), (usize, usize, Frame)>,
    order: u64,
    probe: Option<Outstanding>,
    pub(crate) probe_id: u16,
    pub(crate) asked6: Option<crate::six::Asked6>,
    /// Who got the last message of a program, and from which address.
    pub(crate) heard: Option<(usize, Ip, Ip, u16)>,
    /// The port outside, when a program is asked at another one than its own.
    pub(crate) door: Option<u16>,
    pub storm: bool,
    /// The trees of the last run. When they change, switches forget what they learned.
    trees: Vec<(usize, usize, u16, u8)>,
    /// Who answered for which shared gateway in the last run.
    pub(crate) gates: BTreeMap<(usize, usize, u8), Ip>,
}

struct Outstanding {
    dev: usize,
    id: u16,
    seq: u16,
    answer: Option<(Answer, Ip, u8, u64)>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Answer {
    Reply,
    Exceeded,
    Unreachable(u8),
    /// The sender itself has no way to the destination.
    NoRoute,
    Timeout,
}

#[derive(Clone, Copy, Debug)]
pub struct Probe {
    pub seq: u16,
    pub answer: Answer,
    pub from: Option<Ip>,
    pub ttl: u8,
    pub us: u64,
}

#[derive(Clone, Copy)]
pub struct ProbeSpec {
    pub dst: Ip,
    pub src: Option<Ip>,
    pub size: u16,
    pub ttl: Option<u8>,
    pub timeout: u64,
    pub udp: bool,
}

impl ProbeSpec {
    pub fn to(dst: Ip) -> ProbeSpec {
        ProbeSpec { dst, src: None, size: 100, ttl: None, timeout: 2_000_000, udp: false }
    }
}

impl Lab {
    pub fn advance(&mut self, us: u64) {
        self.now += us;
        let now = self.now;
        for d in &mut self.devices {
            d.macs.retain(|_, m| now - m.at < MAC_AGE);
            d.arp.retain(|_, a| now - a.at < ARP_AGE);
        }
    }

    /// The address a device sends from when it talks to `dst`.
    pub fn source_for(&self, d: usize, dst: Ip) -> Option<Ip> {
        if self.owns(d, dst).is_some() {
            return Some(dst);
        }
        let (i, _) = self.lookup(d, dst, dst)?.hop?;
        self.devices[d].ifaces[i].ips.first().map(|n| n.ip)
    }

    /// Sends probes one after the other and waits for each answer.
    pub fn ping(&mut self, d: usize, spec: ProbeSpec, count: u16) -> Vec<Probe> {
        self.sim.probe_id = self.sim.probe_id.wrapping_add(1);
        self.hold();
        self.watch_trees();
        let r = (1..=count).map(|seq| self.probe(d, spec, seq)).collect();
        self.release();
        r
    }

    fn probe(&mut self, d: usize, spec: ProbeSpec, seq: u16) -> Probe {
        self.sim.storm = false;
        let none = |answer| Probe { seq, answer, from: None, ttl: 0, us: 0 };
        let Some(src) = spec.src.or_else(|| self.source_for(d, spec.dst)) else {
            self.log(d, None, "drop", format!("no route to {}", spec.dst), None);
            return none(Answer::NoRoute);
        };
        let id = self.sim.probe_id;
        let l4 = if spec.udp { L4::Udp { id, seq } } else { L4::Echo { id, seq } };
        let ttl = spec.ttl.unwrap_or(self.first_ttl(d));
        let start = self.now;
        self.sim.probe = Some(Outstanding { dev: d, id, seq, answer: None });
        self.send_ip(d, Packet { src, dst: spec.dst, ttl, size: spec.size, l4 });
        self.settle();
        match self.sim.probe.take().and_then(|p| p.answer) {
            Some((answer, from, ttl, at)) if at - start <= spec.timeout => {
                Probe { seq, answer, from: Some(from), ttl, us: at - start }
            }
            _ => {
                self.now = self.now.max(start + spec.timeout);
                none(Answer::Timeout)
            }
        }
    }

    /// One entry per hop, `tries` probes each.
    pub fn traceroute(&mut self, d: usize, mut spec: ProbeSpec, tries: u16, max: u8) -> Vec<Vec<Probe>> {
        let mut hops = vec![];
        self.hold();
        for ttl in 1..=max {
            spec.ttl = Some(ttl);
            let hop = self.ping(d, spec, tries);
            let end = hop.iter().any(|p| matches!(p.answer, Answer::Reply | Answer::Unreachable(_) | Answer::NoRoute));
            hops.push(hop);
            if end {
                break;
            }
        }
        self.release();
        hops
    }

    fn first_ttl(&self, d: usize) -> u8 {
        if self.devices[d].kind == Kind::Host { 64 } else { 255 }
    }

    /// A change of the tree makes every switch forget its table (a topology change).
    fn watch_trees(&mut self) {
        let mut now = vec![];
        for (d, dev) in self.devices.iter().enumerate().filter(|x| x.1.kind.switches() && x.1.on) {
            for &v in dev.vlans.keys() {
                let t = self.tree(v);
                now.extend((0..dev.ports).filter_map(|i| t.role.get(&(d, i)).map(|r| (d, i, v, *r as u8))).filter(|x| dev.ifaces[x.1].peer.is_some()));
            }
        }
        if now != self.sim.trees {
            let first = self.sim.trees.is_empty();
            self.sim.trees = now;
            if !first {
                self.devices.iter_mut().filter(|d| d.kind.switches()).for_each(|d| d.macs.clear());
            }
        }
        self.watch_gates();
    }

    /// Runs until no frame is under way.
    pub(crate) fn settle(&mut self) {
        let mut left = BUDGET;
        while let Some(((at, _), (d, i, frame))) = self.sim.frames.pop_first() {
            self.now = at;
            self.arrive(d, i, frame);
            left -= 1;
            if left == 0 {
                self.sim.frames.clear();
                self.sim.storm = true;
                self.log(d, Some(i), "storm", "broadcast storm: the switches form a loop, stopped here".into(), None);
            }
        }
        for d in 0..self.devices.len() {
            for (i, ip, p) in std::mem::take(&mut self.devices[d].waiting) {
                self.log(d, Some(i), "drop", format!("nobody answered the ARP request for {ip}"), None);
                self.answer_locally(d, i, &p);
            }
        }
        // What a router tells the sender about it is under way now.
        if self.give_up6() {
            self.settle();
        }
    }

    /// A host whose own ARP failed reports the destination as unreachable itself.
    fn answer_locally(&mut self, d: usize, i: usize, p: &Packet) {
        let me = self.devices[d].ifaces[i].ips.first().map(|n| n.ip);
        let (id, seq) = p.probe();
        if let (Some(me), Some(o)) = (me, &mut self.sim.probe) {
            if o.dev == d && (o.id, o.seq) == (id, seq) && o.answer.is_none() {
                o.answer = Some((Answer::Unreachable(1), me, 0, self.now));
            }
        }
    }

    // ---- sending ----

    pub(crate) fn send_ip(&mut self, d: usize, p: Packet) {
        if let Some(i) = self.owns(d, p.dst) {
            self.log(d, Some(i), "deliver", format!("{} for this device: {}", p.dst, p.info()), None);
            return self.deliver(d, i, p);
        }
        let hop = self.lookup(d, p.src, p.dst);
        match hop {
            Some(Route { hop: Some((i, via)), .. }) => {
                self.remember_flow(d, i, false, &p);
                self.send_via(d, i, via.unwrap_or(p.dst), p)
            }
            Some(_) => self.log(d, None, "drop", format!("{} is routed to the null interface", p.dst), None),
            None => self.log(d, None, "drop", format!("no route to {}", p.dst), None),
        }
    }

    fn send_via(&mut self, d: usize, i: usize, next: Ip, p: Packet) {
        if self.devices[d].ifaces[i].tunnel.is_some() {
            return self.wrap(d, i, p);
        }
        let all = self.devices[d].ifaces[i].ips.iter().any(|n| n.len < 31 && n.broadcast() == next);
        if all || next == Ip::BROADCAST {
            return self.l2_out(d, i, Mac::BROADCAST, Payload::Ip(p));
        }
        let now = self.now;
        if let Some(a) = self.devices[d].arp.get(&next).filter(|a| a.iface == i && now - a.at < ARP_AGE) {
            let mac = a.mac;
            return self.l2_out(d, i, mac, Payload::Ip(p));
        }
        let f = &self.devices[d].ifaces[i];
        // Ask from the address in the same network when the interface has several.
        let sip = f.ips.iter().find(|n| n.contains(next)).or(f.ips.first()).map(|n| n.ip);
        let (Some(sip), smac) = (sip, f.mac) else { return };
        if self.devices[d].kind == Kind::Host {
            self.devices[d].waiting.push((i, next, p));
        } else {
            self.log(d, Some(i), "drop", format!("{} is dropped while the MAC address of {next} is unknown", p.info()), None);
        }
        self.l2_out(d, i, Mac::BROADCAST, Payload::Arp(Arp { request: true, smac, sip, tip: next }));
    }

    pub(crate) fn l2_out(&mut self, d: usize, i: usize, dst: Mac, payload: Payload) {
        self.l2_as(d, i, self.devices[d].ifaces[i].mac, dst, payload)
    }

    /// The same with another sender: the shared network card of a group.
    pub(crate) fn l2_as(&mut self, d: usize, i: usize, src: Mac, dst: Mac, payload: Payload) {
        let f = &self.devices[d].ifaces[i];
        let mut frame = Frame { src, dst, vlan: None, hops: 0, payload };
        match f.kind {
            PortKind::Physical | PortKind::Lag(_) => self.emit(d, i, frame),
            PortKind::Sub { parent } => {
                let Some((v, native)) = f.tag else {
                    return self.log(d, Some(i), "drop", "the subinterface has no VLAN (encapsulation dot1Q)".into(), None);
                };
                frame.vlan = (!native).then_some(v);
                self.emit(d, parent, frame)
            }
            PortKind::Svi(v) => self.switch(d, None, v, frame),
            // Only packets go through a tunnel, see `wrap`.
            PortKind::Loopback | PortKind::Tunnel(_) => {}
        }
    }

    pub(crate) fn emit(&mut self, d: usize, i: usize, mut frame: Frame) {
        // LACP is spoken on every cable of a bundle, everything else on one of them.
        let i = if matches!(&frame.payload, Payload::Say(s) if matches!(s.proto, "lacp" | "lldp" | "cdp")) { i } else { self.pick(d, i, &frame) };
        let peer = self.devices[d].ifaces[i].peer;
        let Some((pd, pi, us)) = peer.filter(|_| self.up(d, i)) else {
            return self.log(d, Some(i), "drop", "the port is down".into(), Some(&frame));
        };
        let c = &mut self.devices[d].ifaces[i].count;
        c.tx += 1;
        c.tx_bytes += frame.size();
        self.log(d, Some(i), "send", frame.info(), Some(&frame));
        frame.hops = frame.hops.saturating_add(1);
        self.sim.order += 1;
        self.sim.frames.insert((self.now + us, self.sim.order), (pd, pi, frame));
    }

    // ---- receiving ----

    fn arrive(&mut self, d: usize, i: usize, frame: Frame) {
        let c = &mut self.devices[d].ifaces[i].count;
        c.rx += 1;
        c.rx_bytes += frame.size();
        self.log(d, Some(i), "receive", frame.info(), Some(&frame));
        if matches!(&frame.payload, Payload::Say(s) if matches!(s.proto, "stp" | "lacp" | "wifi" | "lldp" | "cdp")) {
            // Meant for the next device, never passed on.
            return;
        }
        if !self.up(d, i) && self.devices[d].ifaces[i].bundle.is_some() {
            return self.log(d, Some(i), "drop", "this cable is not used in its bundle".into(), Some(&frame));
        }
        let i = if self.devices[d].is_switchport(i) { self.face(d, i) } else { self.lag_of(d, i).unwrap_or(i) };
        let dev = &self.devices[d];
        if dev.is_switchport(i) {
            let f = &dev.ifaces[i];
            let own = self.untagged_vlan(d, i);
            let vlan = if f.mode == Mode::Hybrid || self.trunking(d, i) { frame.vlan.unwrap_or(own) } else { own };
            let why = if frame.vlan.is_some_and(|v| v != vlan) {
                format!("tagged for VLAN {}, but this is an access port of VLAN {vlan}", frame.vlan.unwrap_or(0))
            } else if !self.carries(d, i, vlan) {
                format!("VLAN {vlan} is not allowed on this {}", if self.trunking(d, i) { "trunk" } else { "port" })
            } else if !dev.vlans.contains_key(&vlan) {
                format!("VLAN {vlan} does not exist on this switch")
            } else if self.blocked(d, i, vlan) {
                format!("VLAN {vlan}: spanning tree keeps this port closed, or there would be a loop")
            } else {
                return self.switch(d, Some(i), vlan, frame);
            };
            return self.log(d, Some(i), "drop", why, Some(&frame));
        }
        // A routed port: the tag chooses the subinterface.
        let sub = (0..dev.ifaces.len()).find(|&s| {
            let f = &dev.ifaces[s];
            f.kind == PortKind::Sub { parent: i }
                && f.tag.is_some_and(|(v, native)| frame.vlan == Some(v) || (native && frame.vlan.is_none()))
        });
        let l3 = match (sub, frame.vlan) {
            (Some(s), _) => s,
            (None, None) => i,
            (None, Some(v)) => {
                let what = if dev.kind == Kind::Host { "a host expects untagged frames".to_string() } else { format!("no subinterface for VLAN {v}") };
                return self.log(d, Some(i), "drop", what, Some(&frame));
            }
        };
        if !self.up(d, l3) {
            return self.log(d, Some(l3), "drop", "the interface is down".into(), Some(&frame));
        }
        if frame.dst != self.devices[d].ifaces[l3].mac && !frame.dst.is_group() && !self.wears(d, l3, frame.dst) {
            return self.log(d, Some(i), "drop", format!("addressed to {}, not to this device", frame.dst), Some(&frame));
        }
        self.l3_in(d, l3, frame);
    }

    /// Moves a frame inside one VLAN of a switch. `from` is empty when the switch itself sends.
    fn switch(&mut self, d: usize, from: Option<usize>, vlan: u16, frame: Frame) {
        let now = self.now;
        if let Some(i) = from {
            let new = Learned { mac: frame.src, iface: i, at: now };
            let old = self.devices[d].macs.insert((vlan, frame.src), new);
            if old.is_none_or(|o| o.iface != i) {
                self.log(d, Some(i), "learn", format!("{} is in VLAN {vlan} behind this port", frame.src), None);
            }
            let svi = self.devices[d].svi(vlan).filter(|&s| self.up(d, s));
            let mine = frame.dst == self.devices[d].base_mac() || svi.is_some_and(|s| self.wears(d, s, frame.dst));
            if let Some(s) = svi.filter(|_| mine || frame.dst.is_group()) {
                self.l3_in(d, s, frame.clone());
            }
            if mine {
                return;
            }
        }
        let known = self.devices[d].macs.get(&(vlan, frame.dst)).filter(|m| now - m.at < MAC_AGE).map(|m| m.iface);
        if let Some(out) = known.filter(|&o| self.up(d, o) && self.carries(d, o, vlan) && !self.blocked(d, o, vlan)) {
            if Some(out) == from {
                return self.log(d, from, "drop", "the destination is behind the port the frame came from".into(), Some(&frame));
            }
            self.log(d, Some(out), "forward", format!("VLAN {vlan}: {} is behind this port", frame.dst), Some(&frame));
            return self.port_out(d, out, vlan, frame);
        }
        let dev = &self.devices[d];
        let ports: Vec<usize> = (0..dev.ports)
            .filter(|&p| Some(p) != from && dev.is_switchport(p) && self.up(d, p) && self.face(d, p) == p && self.carries(d, p, vlan) && !self.blocked(d, p, vlan))
            .collect();
        let names: Vec<String> = ports.iter().map(|&p| Device::short(&dev.ifaces[p].name)).collect();
        let why = if frame.dst.is_group() { "broadcast" } else { "unknown destination" };
        let text = if names.is_empty() {
            format!("VLAN {vlan}: {why}, and no other port is in this VLAN")
        } else {
            format!("VLAN {vlan}: {why}, copied to {}", names.join(", "))
        };
        self.log(d, from, "flood", text, Some(&frame));
        for p in ports {
            self.port_out(d, p, vlan, frame.clone());
        }
    }

    fn port_out(&mut self, d: usize, p: usize, vlan: u16, mut frame: Frame) {
        let tagged = self.sends_tagged(d, p, vlan);
        frame.vlan = tagged.then_some(vlan);
        self.emit(d, p, frame);
    }

    fn l3_in(&mut self, d: usize, i: usize, frame: Frame) {
        match frame.payload {
            // Routers listen; computers do not mind.
            Payload::Say(s) => {
                if s.proto == "ipv6" {
                    self.six_in(d, i, frame.src, &s.body);
                }
            }
            Payload::Arp(a) => self.arp_in(d, i, a),
            Payload::Ip(p) => self.ip_in(d, i, p),
        }
    }

    pub(crate) fn ip_in(&mut self, d: usize, i: usize, mut p: Packet) {
        if !self.passes(d, i, true, &p) {
            return;
        }
        self.unhide(d, i, &mut p);
        self.open_door(d, i, &mut p);
        let f = &self.devices[d].ifaces[i];
        let all = p.dst == Ip::BROADCAST || f.ips.iter().any(|n| n.len < 31 && n.broadcast() == p.dst);
        if all || self.owns(d, p.dst).is_some() {
            if self.mute(d, i, &p) {
                return self.log(d, Some(i), "drop", format!("{} does not answer a ping here: it is not in allowaccess", self.devices[d].ifaces[i].name), None);
            }
            self.log(d, Some(i), "deliver", format!("{} for this device: {}", p.dst, p.info()), None);
            return self.deliver(d, i, p);
        }
        if !self.devices[d].routes_packets() {
            return self.log(d, Some(i), "drop", format!("{} is not an address of this device, and it does not route", p.dst), None);
        }
        self.route(d, i, p)
    }

    fn arp_in(&mut self, d: usize, i: usize, a: Arp) {
        let now = self.now;
        // The shared address of a group has a network card of its own.
        let shared = self.stands_for(d, a.tip).filter(|x| x.0 == i).map(|x| crate::gate::shared_mac(x.2, x.1));
        let f = &self.devices[d].ifaces[i];
        let (own, mac, mine) = (f.mac, shared.unwrap_or(f.mac), shared.is_some() || f.ips.iter().any(|n| n.ip == a.tip) || self.devices[d].door_answers(i, a.tip));
        if f.ips.iter().any(|n| n.ip == a.sip) && a.smac != own && !self.gates().iter().any(|(k, s)| shared_group(k.2, s) == a.smac) {
            self.log(d, Some(i), "conflict", format!("{} is also used by {}", a.sip, a.smac), None);
            return;
        }
        if mine || self.devices[d].arp.contains_key(&a.sip) {
            let new = Learned { mac: a.smac, iface: i, at: now };
            if self.devices[d].arp.insert(a.sip, new).is_none_or(|o| o.mac != a.smac) {
                self.log(d, Some(i), "arp", format!("{} is at {}", a.sip, a.smac), None);
            }
        }
        // Whoever takes over a shared address asks for it; the one before keeps quiet.
        if a.request && a.sip == a.tip && self.shares(a.smac) {
            return;
        }
        if a.request {
            let proxy = !mine
                && self.devices[d].routes_packets()
                && self.lookup(d, a.tip, a.tip).and_then(|r| r.hop).is_some_and(|(o, _)| o != i);
            if proxy {
                self.log(d, Some(i), "arp", format!("answers for {}, which it can reach (proxy ARP)", a.tip), None);
            }
            if mine || proxy {
                let reply = Arp { request: false, smac: mac, sip: a.tip, tip: a.sip };
                self.l2_as(d, i, mac, a.smac, Payload::Arp(reply));
            }
            return;
        }
        let (go, wait) = std::mem::take(&mut self.devices[d].waiting).into_iter().partition(|w| w.0 == i && w.1 == a.sip);
        self.devices[d].waiting = wait;
        let go: Vec<(usize, Ip, Packet)> = go;
        for (_, _, p) in go {
            self.l2_out(d, i, a.smac, Payload::Ip(p));
        }
    }

    fn route(&mut self, d: usize, i: usize, mut p: Packet) {
        let me = self.devices[d].ifaces[i].ips.first().map(|n| n.ip);
        let (id, seq) = p.probe();
        if p.ttl <= 1 {
            self.log(d, Some(i), "drop", format!("TTL of the packet to {} ran out", p.dst), None);
            return self.complain(d, me, &p, L4::Exceeded { id, seq, to: p.dst, probe: p.carries() });
        }
        p.ttl -= 1;
        match self.lookup(d, p.src, p.dst) {
            Some(Route { net, code, sub, hop: Some((o, via)), .. }) => {
                let next = via.map(|v| format!("next hop {v}")).unwrap_or("directly connected".into());
                self.log(d, Some(o), "route", format!("{} matches {code}{}{sub} {net}, {next}", p.dst, if sub.is_empty() { "" } else { " " }), None);
                let Some(nat) = self.guard(d, i, o, &p) else { return };
                if nat {
                    self.masquerade(d, o, &mut p);
                } else if !self.close_door(d, i, o, &mut p) {
                    self.hide(d, i, o, &mut p);
                }
                if !self.passes(d, o, false, &p) {
                    return;
                }
                self.send_via(d, o, via.unwrap_or(p.dst), p)
            }
            r => {
                let why = if r.is_some() { format!("{} is routed to the null interface", p.dst) } else { format!("no route to {}", p.dst) };
                self.log(d, Some(i), "drop", why, None);
                self.complain(d, me, &p, L4::Unreachable { code: 1, id, seq, to: p.dst, probe: p.carries() })
            }
        }
    }

    pub(crate) fn complain(&mut self, d: usize, me: Option<Ip>, about: &Packet, l4: L4) {
        if about.is_error() {
            return; // never an error about an error
        }
        if let Some(src) = me {
            let ttl = self.first_ttl(d);
            self.send_ip(d, Packet { src, dst: about.src, ttl, size: 56, l4 });
        }
    }

    fn deliver(&mut self, d: usize, i: usize, p: Packet) {
        let me = if self.owns(d, p.dst).is_some() { Some(p.dst) } else { self.devices[d].ifaces[i].ips.first().map(|n| n.ip) };
        let ttl = self.first_ttl(d);
        let back = |l4, size| me.map(|src| Packet { src, dst: p.src, ttl, size, l4 });
        if let L4::Dhcp(m) = p.l4.clone() {
            return self.dhcp_in(d, i, p, *m);
        }
        if let L4::Wrap(w) = p.l4 {
            return self.unwrap(d, p.src, p.dst, *w);
        }
        let answer = match p.l4 {
            L4::Dhcp(_) | L4::Wrap(_) => return,
            L4::App(ref a) => {
                self.sim.heard = Some((d, p.src, p.dst, a.dport));
                return;
            }
            L4::Echo { id, seq } => {
                if let Some(r) = back(L4::Reply { id, seq }, p.size) {
                    self.send_ip(d, r);
                }
                return;
            }
            L4::Udp { id, seq } => {
                if let Some(r) = back(L4::Unreachable { code: 3, id, seq, to: p.dst, probe: true }, 56) {
                    self.send_ip(d, r);
                }
                return;
            }
            L4::Reply { .. } => Answer::Reply,
            L4::Exceeded { .. } => Answer::Exceeded,
            L4::Unreachable { code, .. } => Answer::Unreachable(code),
        };
        let now = self.now;
        if let Some(o) = &mut self.sim.probe {
            if o.dev == d && (o.id, o.seq) == p.probe() && o.answer.is_none() {
                o.answer = Some((answer, p.src, p.ttl, now));
            }
        }
    }
}

fn shared_group(n: u8, s: &crate::gate::Stand) -> Mac {
    crate::gate::shared_mac(s.hsrp, n)
}
