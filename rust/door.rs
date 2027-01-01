//! Doors from outside to one device inside: port forwarding, and an address of its own for a server (static NAT).
use crate::acl::Proto;
use crate::ios::{At, Reply, Session};
use crate::model::*;
use crate::net::*;

/// Who asks the outside address at the outside port reaches the inside one.
#[derive(Clone, PartialEq, Debug)]
pub struct Door {
    /// TCP or UDP. None: every packet to that address.
    pub proto: Option<Proto>,
    /// None: the address of the interface itself.
    pub outside: Option<Ip>,
    pub oport: u16,
    pub inside: Ip,
    pub iport: u16,
    /// The interface it is at. Empty: every outside interface (Cisco).
    pub at: String,
}

impl Device {
    /// The interface of a door, or where its outside address lies.
    pub fn door_iface(&self, x: &Door) -> Option<usize> {
        self.iface(&x.at)
            .or_else(|| x.outside.and_then(|o| self.ifaces.iter().position(|f| f.ips.iter().any(|n| n.contains(o)))))
            .or_else(|| self.ifaces.iter().position(|f| f.nat_side == Some(false)))
    }
    fn door_address(&self, x: &Door) -> Option<Ip> {
        x.outside.or_else(|| self.ifaces[self.door_iface(x)?].ips.first().map(|n| n.ip))
    }
    fn door_here(&self, x: &Door, i: usize) -> bool {
        if self.vendor.sides() && self.ifaces[i].nat_side != Some(false) {
            return false;
        }
        x.at.is_empty() || self.ifaces[i].name == x.at
    }
    /// Answers for an outside address no interface carries.
    pub fn door_answers(&self, i: usize, ip: Ip) -> bool {
        self.doors.iter().any(|x| x.outside == Some(ip) && self.door_here(x, i))
    }
}

impl Lab {
    /// From outside: a door for this packet?
    pub(crate) fn open_door(&mut self, d: usize, i: usize, p: &mut Packet) {
        let dev = &self.devices[d];
        if dev.doors.is_empty() || p.is_error() {
            return;
        }
        let (proto, ports) = (p.l4(), p.ports());
        let Some(x) = dev.doors.iter().find(|x| dev.door_here(x, i) && dev.door_address(x) == Some(p.dst) && x.proto.is_none_or(|q| q == proto && ports.is_some_and(|q| q.1 == x.oport))).cloned() else { return };
        let text = if x.proto.is_some() { format!("{}:{} is a door to {}:{}", p.dst, x.oport, x.inside, x.iport) } else { format!("{} is a door to {}", p.dst, x.inside) };
        self.log(d, Some(i), "nat", text, None);
        p.dst = x.inside;
        if let (true, L4::App(a)) = (x.proto.is_some(), &mut p.l4) {
            a.dport = x.iport;
        }
    }

    /// From inside: what belongs to a door goes out with its address. True: it did.
    pub(crate) fn close_door(&mut self, d: usize, i: usize, o: usize, p: &mut Packet) -> bool {
        let dev = &self.devices[d];
        if dev.doors.is_empty() || p.is_error() || dev.vendor.sides() && dev.ifaces[i].nat_side != Some(true) {
            return false;
        }
        let (proto, ports) = (p.l4(), p.ports());
        // The answer of a server, or anything from who has an address of its own.
        let answer = matches!(&p.l4, L4::App(a) if !a.up);
        let Some(x) = dev.doors.iter().find(|x| dev.door_here(x, o) && x.inside == p.src && x.proto.is_none_or(|q| answer && q == proto && ports.is_some_and(|q| q.0 == x.iport))).cloned() else { return false };
        let Some(out) = dev.door_address(&x) else { return false };
        self.log(d, Some(o), "nat", format!("{} goes out as {out}", p.src), None);
        p.src = out;
        if let (true, L4::App(a)) = (x.proto.is_some(), &mut p.l4) {
            a.sport = x.oport;
        }
        true
    }

    /// Who really answers when somebody asks this address at this port.
    pub fn behind_door(&self, ip: Ip, port: u16) -> Option<usize> {
        let dev = self.devices.iter().find(|d| d.on && d.doors.iter().any(|x| d.door_address(x) == Some(ip)))?;
        let x = dev.doors.iter().filter(|x| dev.door_address(x) == Some(ip)).find(|x| x.proto.is_none() || x.oport == port)?;
        self.owner(x.inside)
    }
    pub fn owner(&self, ip: Ip) -> Option<usize> {
        (0..self.devices.len()).find(|&d| self.owns(d, ip).is_some())
    }

    /// Commands of the Cisco and the Huawei family: `dr-…` in the tables, `dr-no-…` takes away.
    /// The words tell what follows: t/u protocol, 1 one address for one device, i the address of an interface.
    pub(crate) fn door_run(&mut self, d: usize, s: &Session, id: &str, a: &[String]) -> Reply {
        let huawei = self.devices[d].vendor.family() == Vendor::Huawei;
        let no = |t: String| Reply { out: if huawei { format!("Error: {t}") } else { format!("% {t}") }, error: Some("rejected"), closed: false };
        let ip = |k: usize| a[k].parse::<Ip>().unwrap_or(Ip::UNSPECIFIED);
        let port = |k: usize| a[k].parse::<u16>().unwrap_or(0);
        let (off, what) = match id.strip_prefix("dr-no-") {
            Some(w) => (true, w),
            None => (false, &id[3..]),
        };
        if what == "show" {
            return Reply { out: self.door_show(d), ..Default::default() };
        }
        let proto = match what.chars().next() {
            Some('t') => Some(Proto::Tcp),
            Some('u') => Some(Proto::Udp),
            _ => None,
        };
        let own = what.ends_with('i');
        let zte = self.devices[d].vendor == Vendor::Zte;
        let x = |at: String| match (huawei, proto) {
            // Cisco: inside first. Arista the same, under the interface.
            (false, None) => Door { proto, outside: Some(ip(1)), oport: 0, inside: ip(0), iport: 0, at },
            (false, _) if own => Door { proto, outside: None, oport: port(3), inside: ip(0), iport: port(1), at: a[2].clone() },
            (false, _) if zte => Door { proto, outside: Some(ip(0)), oport: port(1), inside: ip(2), iport: port(3), at },
            (false, _) => Door { proto, outside: Some(ip(2)), oport: port(3), inside: ip(0), iport: port(1), at },
            // Huawei: outside first.
            (true, None) => Door { proto, outside: Some(ip(0)), oport: 0, inside: ip(1), iport: 0, at },
            (true, _) if own => Door { proto, outside: None, oport: port(0), inside: ip(1), iport: port(2), at },
            (true, _) => Door { proto, outside: Some(ip(0)), oport: port(1), inside: ip(2), iport: port(3), at },
        };
        let places: Vec<String> = match &s.at {
            At::If(n) => n.clone(),
            _ => vec![String::new()],
        };
        for at in places {
            let x = x(at);
            let dev = &mut self.devices[d];
            if off {
                let n = dev.doors.len();
                dev.doors.retain(|y| *y != x);
                if n == dev.doors.len() {
                    return no("There is no such translation.".into());
                }
                continue;
            }
            if !x.at.is_empty() && dev.iface(&x.at).is_none_or(|i| dev.is_switchport(i)) {
                return no("this needs an interface with an address, not a switch port".into());
            }
            if dev.doors.contains(&x) {
                continue;
            }
            if let Some(y) = dev.doors.iter().find(|y| (y.outside, y.oport, y.proto) == (x.outside, x.oport, x.proto) && y.at == x.at) {
                return no(format!("this outside address and port already lead to {}", y.inside));
            }
            dev.doors.push(x);
        }
        Reply::default()
    }

    fn door_show(&self, d: usize) -> String {
        let dev = &self.devices[d];
        let mut t = vec![format!("{:<6}{:<24}{:<24}{}", "Proto", "Outside", "Inside", "Interface")];
        for x in &dev.doors {
            let p = |i: Option<Ip>, p: u16| i.map(|i| i.to_string()).unwrap_or("-".into()) + &if x.proto.is_some() { format!(":{p}") } else { String::new() };
            t.push(format!("{:<6}{:<24}{:<24}{}", x.proto.map(Proto::name).unwrap_or("any"), p(dev.door_address(x), x.oport), p(Some(x.inside), x.iport), dev.door_iface(x).map(|i| dev.ifaces[i].name.clone()).unwrap_or_default()));
        }
        t.join("\n")
    }
}

/// `show ip nat translations` lists what is fixed as well.
pub fn fixed(d: &Device) -> Vec<String> {
    d.doors
        .iter()
        .filter_map(|x| {
            let o = d.door_address(x)?;
            let p = |i: Ip, p: u16| if x.proto.is_some() { format!("{i}:{p}") } else { i.to_string() };
            Some(format!("{:<5}{:<22}{:<22}{:<22}---", x.proto.map(Proto::name).unwrap_or("---"), p(o, x.oport), p(x.inside, x.iport), "---"))
        })
        .collect()
}

/// Cisco: global lines.
pub fn config(d: &Device) -> Vec<String> {
    if !d.vendor.sides() {
        return vec![];
    }
    let zte = d.vendor == Vendor::Zte;
    d.doors
        .iter()
        .map(|x| match (x.proto, x.outside) {
            (None, o) => format!("ip nat inside source static {} {}", x.inside, o.unwrap_or(Ip::UNSPECIFIED)),
            // ZTE writes the outside first.
            (Some(p), _) if zte => format!("ip nat inside source static {} {} {} {} {}", p.name(), d.door_address(x).unwrap_or(Ip::UNSPECIFIED), x.oport, x.inside, x.iport),
            (Some(p), Some(o)) => format!("ip nat inside source static {} {} {} {o} {}", p.name(), x.inside, x.iport, x.oport),
            (Some(p), None) => format!("ip nat inside source static {} {} {} interface {} {}", p.name(), x.inside, x.iport, x.at, x.oport),
        })
        .collect()
}

/// Arista, Huawei and HPE: under the interface.
pub fn iface_config(d: &Device, i: usize) -> Vec<String> {
    if d.vendor.sides() {
        return vec![];
    }
    let huawei = d.vendor.family() == Vendor::Huawei;
    let own = d.ifaces[i].ips.first().map(|n| n.ip).unwrap_or(Ip::UNSPECIFIED);
    d.doors
        .iter()
        .filter(|x| x.at == d.ifaces[i].name)
        .map(|x| match (huawei, x.proto) {
            (true, None) => format!("nat server global {} inside {}", x.outside.unwrap_or(own), x.inside),
            (true, Some(p)) => format!("nat server protocol {} global {} {} inside {} {}", p.name(), x.outside.map(|o| o.to_string()).unwrap_or("current-interface".into()), x.oport, x.inside, x.iport),
            (false, None) => format!("ip nat source static {} {}", x.inside, x.outside.unwrap_or(own)),
            (false, Some(p)) => format!("ip nat source static {} {} {} {} protocol {}", x.inside, x.iport, x.outside.unwrap_or(own), x.oport, p.name()),
        })
        .collect()
}

/// Another vendor: names of interfaces, and what it cannot say.
pub fn convert(n: &mut Device, old: &Device, notes: &mut Vec<String>) {
    if n.doors.is_empty() {
        return;
    }
    let to = n.vendor;
    if !matches!(to, Vendor::Cisco | Vendor::Arista | Vendor::Huawei | Vendor::Comware | Vendor::Mikrotik | Vendor::Ruijie | Vendor::Zte | Vendor::Fortinet) {
        notes.push(format!("port forwarding was left out: netzy does not write it for {} yet", to.language()));
        n.doors.clear();
        return;
    }
    for x in &mut n.doors {
        let Some(i) = old.door_iface(x) else { continue };
        let own = old.ifaces[i].ips.first().map(|a| a.ip);
        // Only Cisco has doors without an interface, and only for an address that is written out.
        x.at = if to.sides() && (x.outside.is_some() || to == Vendor::Zte) { String::new() } else { n.ifaces[i].name.clone() };
        if matches!(to, Vendor::Arista | Vendor::Zte) && x.outside.is_none() {
            x.outside = own;
        }
        if to.sides() {
            // Whoever has no list of sides yet: the door is outside, the rest inside.
            if n.ifaces.iter().all(|f| f.nat_side.is_none()) {
                for (k, f) in n.ifaces.iter_mut().enumerate() {
                    if !f.ips.is_empty() && f.kind != PortKind::Loopback {
                        f.nat_side = Some(k != i);
                    }
                }
            } else if n.ifaces[i].nat_side != Some(false) {
                n.ifaces[i].nat_side = Some(false);
            }
        }
    }
}
