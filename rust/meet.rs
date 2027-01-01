//! Devices introduce themselves to whatever hangs on the other end of a cable: LLDP, spoken by all, and CDP of Cisco.
use crate::ios::{At, Reply, Session};
use crate::model::*;

/// What an interface leaves out.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct Shy {
    pub tx: bool,
    pub rx: bool,
    pub cdp: bool,
}

impl Vendor {
    /// Does a new device speak LLDP?
    pub fn greets(self) -> bool {
        !matches!(self, Vendor::Cisco | Vendor::Huawei | Vendor::Comware)
    }
}

impl Device {
    pub fn lldp_on(&self) -> bool {
        self.lldp.unwrap_or(self.vendor.greets())
    }

    fn set_lldp(&mut self, on: bool) {
        self.lldp = (on != self.vendor.greets()).then_some(on);
    }

    fn caps(&self) -> (&'static str, &'static str) {
        match self.kind {
            Kind::Router => ("R", "Router"),
            Kind::L3Switch => ("B,R", "Bridge Router"),
            _ => ("B", "Bridge"),
        }
    }
}

/// The lines of the whole device.
pub fn config(d: &Device) -> Vec<String> {
    let mut t = vec![];
    if let Some(on) = d.lldp {
        t.extend(match (d.vendor, on) {
            (Vendor::Cisco, true) => Some("lldp run"),
            (Vendor::Arista, false) => Some("no lldp run"),
            (Vendor::Ruijie | Vendor::Dell | Vendor::Zte, false) => Some("no lldp enable"),
            (Vendor::Aruba, false) => Some("no lldp"),
            (Vendor::Huawei, true) => Some("lldp enable"),
            (Vendor::Comware, true) => Some("lldp global enable"),
            _ => None,
        });
    }
    if d.no_cdp && d.vendor == Vendor::Cisco {
        t.push("no cdp run");
    }
    let sign = if d.vendor.family() == Vendor::Huawei { "#" } else { "!" };
    if !t.is_empty() && d.vendor != Vendor::Aruba {
        t.push(sign);
    }
    t.into_iter().map(String::from).collect()
}

/// The lines of an interface, without their indentation.
pub fn iface_config(d: &Device, f: &Iface) -> Vec<String> {
    let s = &f.shy;
    let mut t: Vec<&str> = vec![];
    match d.vendor {
        Vendor::Cisco | Vendor::Arista | Vendor::Aruba | Vendor::Dell => {
            if s.tx {
                t.push("no lldp transmit");
            }
            if s.rx {
                t.push("no lldp receive");
            }
            if s.cdp && d.vendor == Vendor::Cisco {
                t.push("no cdp enable");
            }
        }
        Vendor::Ruijie => t.extend(match (s.tx, s.rx) {
            (true, true) => Some("no lldp enable"),
            (true, false) => Some("lldp mode rx"),
            (false, true) => Some("lldp mode tx"),
            _ => None,
        }),
        Vendor::Huawei | Vendor::Comware => t.extend(match (s.tx, s.rx) {
            (true, true) => Some("undo lldp enable"),
            (true, false) => Some("lldp admin-status rx"),
            (false, true) => Some("lldp admin-status tx"),
            _ => None,
        }),
        _ => {}
    }
    t.into_iter().map(String::from).collect()
}

pub fn convert(n: &mut Device, from: Vendor) {
    let to = n.vendor;
    if from != to {
        if n.lldp == Some(to.greets()) {
            n.lldp = None;
        }
        if to != Vendor::Cisco {
            n.no_cdp = false;
            n.ifaces.iter_mut().for_each(|f| f.shy.cdp = false);
        }
        if to.written() {
            n.lldp = None;
            n.ifaces.iter_mut().for_each(|f| f.shy = Default::default());
        }
    }
}

impl Lab {
    /// Who hangs on the other end of every cable that works.
    fn cabled(&self, d: usize) -> Vec<(usize, usize, usize)> {
        let dev = &self.devices[d];
        (0..dev.ports).filter(|&i| self.up(d, i)).filter_map(|i| dev.ifaces[i].peer.map(|(p, q, _)| (i, p, q))).filter(|x| self.devices[x.1].kind != Kind::Host).collect()
    }

    /// Who tells this device with LLDP that it is there: own interface, device, its interface.
    pub(crate) fn neighbours(&self, d: usize) -> Vec<(usize, usize, usize)> {
        let dev = &self.devices[d];
        if !dev.lldp_on() {
            return vec![];
        }
        self.cabled(d).into_iter().filter(|&(i, p, q)| !dev.ifaces[i].shy.rx && self.devices[p].lldp_on() && !self.devices[p].ifaces[q].shy.tx).collect()
    }

    /// The same with CDP, which only Cisco and MikroTik speak.
    pub(crate) fn cisco_near(&self, d: usize) -> Vec<(usize, usize, usize)> {
        let speaks = |d: usize, i: usize| {
            let x = &self.devices[d];
            matches!(x.vendor, Vendor::Cisco | Vendor::Mikrotik) && !x.no_cdp && !x.ifaces[i].shy.cdp
        };
        self.cabled(d).into_iter().filter(|&(i, p, q)| speaks(d, i) && speaks(p, q)).collect()
    }

    /// RouterOS listens to both.
    pub(crate) fn near_all(&self, d: usize) -> Vec<(usize, usize, usize)> {
        let mut l = self.neighbours(d);
        l.extend(self.cisco_near(d));
        l.sort();
        l.dedup();
        l
    }

    /// Why somebody at the other end is missing from the list.
    pub(crate) fn silent(&self, d: usize) -> Vec<String> {
        self.cabled(d)
            .into_iter()
            .filter(|&(_, p, q)| !self.devices[p].lldp_on() || self.devices[p].ifaces[q].shy.tx)
            .map(|(i, p, _)| {
                let x = &self.devices[p];
                let word = match x.vendor {
                    Vendor::Huawei | Vendor::Ruijie | Vendor::Dell => "lldp enable",
                    Vendor::Zte => "lldp, lldp enable",
                    Vendor::Comware => "lldp global enable",
                    Vendor::Aruba => "lldp",
                    _ => "lldp run",
                };
                format!("% netzy: {} at {} does not speak LLDP; there: {}", x.name, self.devices[d].ifaces[i].name, if x.lldp_on() { "lldp transmit" } else { word })
            })
            .collect()
    }

    pub(crate) fn meet_run(&mut self, d: usize, s: &mut Session, id: &str) -> Reply {
        let dev = &mut self.devices[d];
        match id {
            "ll-on" => dev.set_lldp(true),
            "ll-off" => dev.set_lldp(false),
            "ll-cdp" => dev.no_cdp = false,
            "ll-no-cdp" => dev.no_cdp = true,
            _ => {
                let At::If(names) = &s.at else { return Reply::default() };
                for i in names.iter().filter_map(|n| dev.iface(n)).collect::<Vec<_>>() {
                    let f = &mut dev.ifaces[i];
                    if f.kind != PortKind::Physical {
                        return Reply { out: format!("{}{} is no port with a cable", if dev.vendor.family() == Vendor::Huawei { "Error: " } else { "% " }, f.name), error: Some("rejected"), closed: false };
                    }
                    match id {
                        "ll-tx" => f.shy.tx = false,
                        "ll-no-tx" => f.shy.tx = true,
                        "ll-rx" => f.shy.rx = false,
                        "ll-no-rx" => f.shy.rx = true,
                        "ll-if-cdp" => f.shy.cdp = false,
                        "ll-if-no-cdp" => f.shy.cdp = true,
                        "ll-both" => (f.shy.tx, f.shy.rx) = (false, false),
                        "ll-none" => (f.shy.tx, f.shy.rx) = (true, true),
                        "ll-only-tx" => (f.shy.tx, f.shy.rx) = (false, true),
                        "ll-only-rx" => (f.shy.tx, f.shy.rx) = (true, false),
                        _ => {}
                    }
                }
            }
        }
        Reply::default()
    }

    pub(crate) fn meet_show(&self, d: usize, id: &str, a: &[String]) -> Reply {
        let dev = &self.devices[d];
        let vrp = dev.vendor.family() == Vendor::Huawei;
        let ok = |t: Vec<String>| Reply { out: t.join("\n"), ..Default::default() };
        let no = |t: &str| Reply { out: t.into(), error: Some("rejected"), closed: false };
        let mut t: Vec<String> = vec![];
        let about = |p: usize| format!("netzy {}, simulated {}", env!("CARGO_PKG_VERSION"), self.devices[p].vendor.language());
        let address = |p: usize| self.devices[p].ifaces.iter().find_map(|f| f.ips.first()).map(|n| n.ip.to_string());
        let wanted = |i: usize| a.first().is_none_or(|n| *n == dev.ifaces[i].name || n == "*");

        if id.starts_with("lc-") {
            if dev.no_cdp {
                return no("% CDP is not enabled");
            }
            let sp = |n: &str| Device::short(n).replacen("Gi", "Gig ", 1);
            let near = self.cisco_near(d);
            match id {
                "lc-all" => t.push("Global CDP information:\n        Sending CDP packets every 60 seconds\n        Sending a holdtime value of 180 seconds\n        Sending CDPv2 advertisements is  enabled".into()),
                "lc-near" => {
                    t.push("Capability Codes: R - Router, S - Switch\n".into());
                    t.push("Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID".into());
                    for (i, p, q) in &near {
                        let x = &self.devices[*p];
                        let cap = match x.kind {
                            Kind::Router => "R",
                            Kind::L3Switch => "R S",
                            _ => "S",
                        };
                        t.push(format!("{:<17}{:<18}{:<14}{cap:<9}{:<10}{}", x.hostname, sp(&dev.ifaces[*i].name), 180, "netzy", sp(&x.ifaces[*q].name)));
                    }
                    t.push(format!("\nTotal cdp entries displayed : {}", near.len()));
                    let others = self.cabled(d).len() - near.len();
                    if others > 0 {
                        t.push(format!("% netzy: {others} more on the cables, without CDP; LLDP finds devices of all vendors"));
                    }
                }
                _ => {
                    for (i, p, q) in near.iter().filter(|x| id == "lc-detail" || a.first().is_none_or(|n| n == "*" || self.devices[x.1].hostname.eq_ignore_ascii_case(n))) {
                        let x = &self.devices[*p];
                        t.push(format!("-------------------------\nDevice ID: {}\nEntry address(es):", x.hostname));
                        t.extend(address(*p).map(|n| format!("  IP address: {n}")));
                        t.push(format!("Platform: netzy,  Capabilities: {}\nInterface: {},  Port ID (outgoing port): {}\nHoldtime : 180 sec\n\nVersion :\n{}\n\nadvertisement version: 2\nDuplex: full\n", match x.kind { Kind::Router => "Router", Kind::L3Switch => "Router Switch", _ => "Switch" }, dev.ifaces[*i].name, x.ifaces[*q].name, about(*p)));
                    }
                    t.push(format!("Total cdp entries displayed : {}", near.len()));
                }
            }
            return ok(t);
        }

        if !dev.lldp_on() {
            return no(match dev.vendor {
                Vendor::Huawei => "Info: LLDP is not enabled globally. (lldp enable)",
                Vendor::Comware => "LLDP is not enabled globally. (lldp global enable)",
                _ => "% LLDP is not enabled",
            });
        }
        let near: Vec<(usize, usize, usize)> = self.neighbours(d).into_iter().filter(|x| wanted(x.0)).collect();
        let mac = |p: usize| {
            let m = self.devices[p].base_mac();
            if vrp { m.dotted().replace('.', "-") } else { m.dotted() }
        };
        let desc = |p: usize, q: usize| {
            let f = &self.devices[p].ifaces[q];
            if f.desc.is_empty() { f.name.clone() } else { f.desc.clone() }
        };
        let arista = dev.vendor == Vendor::Arista;
        match (id, dev.vendor) {
            ("ls-all", _) if !vrp => t.push("Global LLDP Information:\n    Status: ACTIVE\n    LLDP advertisements are sent every 30 seconds\n    LLDP hold time advertised is 120 seconds\n    LLDP interface reinitialisation delay is 2 seconds".into()),
            ("ls-all", _) => t.push(format!("Global status of LLDP: Enable\nThe current number of LLDP neighbors: {}\nTransmit interval              : 30s\nHold multiplier                : 4\nSystem name                    : {}\nChassis ID                     : {}", near.len(), dev.hostname, dev.base_mac().dotted().replace('.', "-"))),
            ("ls-if", _) => {
                for i in (0..dev.ports).filter(|i| wanted(*i)) {
                    let f = &dev.ifaces[i];
                    let on = |x: bool| if x { "disabled" } else { "enabled" };
                    t.push(format!("{}:\n    Tx: {}\n    Rx: {}\n    Tx state: {}\n    Rx state: {}\n", f.name, on(f.shy.tx), on(f.shy.rx), if self.up(d, i) { "IDLE" } else { "INIT" }, if self.up(d, i) { "WAIT FOR FRAME" } else { "WAIT PORT OPER" }));
                }
            }
            ("ls-near", _) if arista => {
                t.push(format!("Number of table inserts : {}\n\nPort          Neighbor Device ID        Neighbor Port ID          TTL\n------------- ------------------------- ------------------------- ---", near.len()));
                t.extend(near.iter().map(|(i, p, q)| format!("{:<14}{:<26}{:<26}120", Device::short(&dev.ifaces[*i].name), self.devices[*p].hostname, self.devices[*p].ifaces[*q].name)));
            }
            ("ls-near", Vendor::Huawei) => {
                t.push(format!("{:<23}{:<27}{:<27}{}", "Local Intf", "Neighbor Dev", "Neighbor Intf", "Exptime (sec)"));
                t.extend(near.iter().map(|(i, p, q)| format!("{:<23}{:<27}{:<27}120", dev.ifaces[*i].name, self.devices[*p].hostname, self.devices[*p].ifaces[*q].name)));
            }
            ("ls-near", Vendor::Comware) => {
                t.push("Chassis ID : * -- -- Nearest nontpmr bridge neighbor\n             # -- -- Nearest customer bridge neighbor\n             Default -- -- Nearest bridge neighbor".into());
                t.push(format!("{:<16}{:<17}{:<27}{}", "Local Interface", "Chassis ID", "Port ID", "System Name"));
                t.extend(near.iter().map(|(i, p, q)| format!("{:<16}{:<17}{:<27}{}", Device::short(&dev.ifaces[*i].name), mac(*p), self.devices[*p].ifaces[*q].name, self.devices[*p].hostname)));
            }
            ("ls-near", _) => {
                t.push("Capability codes:\n    (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device\n    (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other\n".into());
                t.push(format!("{:<20}{:<15}{:<11}{:<16}{}", "Device ID", "Local Intf", "Hold-time", "Capability", "Port ID"));
                t.extend(near.iter().map(|(i, p, q)| format!("{:<20}{:<15}{:<11}{:<16}{}", self.devices[*p].hostname, Device::short(&dev.ifaces[*i].name), 120, self.devices[*p].caps().0, Device::short(&self.devices[*p].ifaces[*q].name))));
                t.push(format!("\nTotal entries displayed: {}", near.len()));
            }
            (_, Vendor::Huawei) => {
                for (i, p, q) in &near {
                    let x = &self.devices[*p];
                    t.push(format!("{} has 1 neighbor(s):\n\nNeighbor index :1\nChassis type   :macAddress\nChassis ID     :{}\nPort ID type   :interfaceName\nPort ID        :{}\nPort description    :{}\nSystem name         :{}\nSystem description  :{}\nSystem capabilities supported   :{}\nSystem capabilities enabled     :{}\nManagement address type  :ipv4\nManagement address value :{}\nExpired time   :120s\n", dev.ifaces[*i].name, mac(*p), x.ifaces[*q].name, desc(*p, *q), x.hostname, about(*p), x.caps().1.to_lowercase(), x.caps().1.to_lowercase(), address(*p).unwrap_or("--".into())));
                }
            }
            (_, Vendor::Comware) => {
                for (i, p, q) in &near {
                    let x = &self.devices[*p];
                    t.push(format!("LLDP neighbor-information of port {}[{}]:\nLLDP agent nearest-bridge:\n LLDP neighbor index : 1\n ChassisID/subtype   : {}/MAC address\n PortID/subtype      : {}/Interface name\n Capabilities        : {}\n Port description    : {}\n System name         : {}\n System description  : {}\n", i + 1, dev.ifaces[*i].name, mac(*p), x.ifaces[*q].name, x.caps().1.replace(' ', ", "), desc(*p, *q), x.hostname, about(*p)));
                }
            }
            _ => {
                for (i, p, q) in &near {
                    let x = &self.devices[*p];
                    t.push(format!("------------------------------------------------\nLocal Intf: {}\nChassis id: {}\nPort id: {}\nPort Description: {}\nSystem Name: {}\n\nSystem Description:\n{}\n\nTime remaining: 120 seconds\nSystem Capabilities: {}\nEnabled Capabilities: {}\nManagement Addresses:{}\n", Device::short(&dev.ifaces[*i].name), mac(*p), Device::short(&x.ifaces[*q].name), desc(*p, *q), x.hostname, about(*p), x.caps().0, x.caps().0, address(*p).map(|n| format!("\n    IP: {n}")).unwrap_or(" - not advertised".into())));
                }
                t.push(format!("\nTotal entries displayed: {}", near.len()));
            }
        }
        if !matches!(id, "ls-all" | "ls-if") && a.is_empty() {
            t.extend(self.silent(d));
        }
        ok(t)
    }
}
